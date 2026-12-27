//! `\Device\Tcp`, by which `wshtcpip` and `iphlpapi` ask about the network.
//!
//! `wshtcpip` reads the list of the entities of TCP/IP at each `bind`, whatever
//! the socket, and makes it fail without one. It takes the last transport of
//! the list for the socket's own: the list has the interfaces first
//! (`interfaces`), then each bound socket, the last one last.
//!
//! `setsockopt` of TCP_NODELAY comes by here too, for the socket that `wshtcpip`
//! took from the list.
//!
//! Pas encore : les options d'IP que `wshtcpip` donne par là (IP_TTL…).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::mib::SetAddress;
use abi::ntstatus::{
    NtStatus, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS,
};
use abi::tdi::*;
use io_manager::device_file::{Control, DeviceControl, Driver};
use io_manager::request::{Completed, Io, Request};

use crate::interfaces::Interfaces;
use crate::sockets::{Sockets, State};

/// The driver of `\Device\Tcp`.
#[derive(Clone)]
pub struct Tcp {
    pub sockets: Arc<Sockets>,
    /// The name of the card, by which the registry has its settings
    /// (`Services\Tcpip\Parameters\Interfaces`): a GUID between braces.
    pub card: &'static str,
}

impl Driver for Tcp {
    /// The device itself; there is nothing under it.
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        if !remaining.trim_start_matches('\\').is_empty() {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        Ok(Arc::new(TcpFile(self.clone())))
    }
}

struct TcpFile(Tcp);

impl TcpFile {
    fn interfaces<'a>(&self, state: &'a mut State) -> Interfaces<'a> {
        Interfaces { stack: &mut state.stack, name: self.0.card }
    }

    /// Changes the interfaces, under the lock: the thread of the network then sees
    /// what it has to do.
    fn change<T>(&self, work: impl FnOnce(&mut Interfaces) -> Result<T, NtStatus>) -> Result<T, NtStatus> {
        let answer = self.0.sockets.with(|state, _| work(&mut self.interfaces(state)))?;
        self.0.sockets.wake();
        Ok(answer)
    }

    /// The entities: the interfaces, then the sockets that have an address, in the
    /// order they got it.
    fn entities(&self) -> Vec<u8> {
        let kind = |udp| if udp { CL_TL_ENTITY } else { CO_TL_ENTITY };
        self.0.sockets.with(|state, _| {
            let sockets = state.endpoints.values();
            let mut sockets: Vec<(u32, u32)> =
                sockets.filter_map(|socket| Some((socket.address()?.number, kind(socket.is_udp())))).collect();
            sockets.sort_unstable();
            let sockets = sockets.into_iter().map(|(number, kind)| entity(kind, number));
            self.interfaces(state).entities().chain(sockets).flatten().collect()
        })
    }

    /// InfoTdiSetInformationEx: a route, or TCP_NODELAY of a socket.
    fn set(&self, control: &Control) -> Result<Completed, NtStatus> {
        let set = SetInformation::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let route = (CL_NL_ENTITY, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, IP_MIB_ARPTABLE_ENTRY_ID);
        if (set.entity, set.class, set.kind, set.id) == route {
            return match self.change(|interfaces| interfaces.set_route(set.instance, set.value)) {
                Ok(()) => Ok(Completed::status(STATUS_SUCCESS, 0)),
                Err(STATUS_NOT_IMPLEMENTED) => Err(refuse(control.code)),
                Err(status) => Err(status),
            };
        }
        let no_delay = (CO_TL_ENTITY, INFO_CLASS_PROTOCOL, INFO_TYPE_CONNECTION, TCP_SOCKET_NODELAY);
        if (set.entity, set.class, set.kind, set.id) != no_delay {
            return Err(refuse(control.code));
        }
        // A BOOL, or its first byte only: `wshtcpip` lets both through.
        let value = set.value.first().ok_or(STATUS_INVALID_PARAMETER)?;
        self.0.sockets.with(|state, _| {
            let mut streams = state.endpoints.values_mut().filter_map(|socket| socket.stream.as_mut());
            let stream = streams.find(|stream| stream.address.number == set.instance);
            stream.ok_or(STATUS_INVALID_PARAMETER)?.set_no_delay(*value != 0, &mut state.stack);
            Ok(Completed::status(STATUS_SUCCESS, 0))
        })
    }

    /// InfoTdiQueryInformationEx: the whole answer, or only its size when the
    /// buffer is too short, without an error.
    fn query(&self, control: &Control) -> Result<Completed, NtStatus> {
        let query = QueryInformation::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let list = (INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_LIST_ID);
        let answer = if (query.class, query.kind, query.id) == list {
            self.entities()
        } else {
            let answer = self.0.sockets.with(|state, _| self.interfaces(state).query(&query));
            answer.unwrap_or_else(|| Err(refuse(control.code)))?
        };
        let information = answer.len() as u32;
        let data = if answer.len() <= control.output.len() { answer } else { Vec::new() };
        Ok(Completed::new(STATUS_SUCCESS, information, data))
    }

    /// AddIPAddress: the status block says the context of the address.
    fn set_address(&self, control: &Control) -> Result<Completed, NtStatus> {
        let set = SetAddress::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let context = self.change(|interfaces| interfaces.set_address(set))?;
        Ok(Completed::status(STATUS_SUCCESS, context))
    }

    /// DeleteIPAddress.
    fn delete_address(&self, control: &Control) -> Result<Completed, NtStatus> {
        let context = control.input.first_chunk().ok_or(STATUS_INVALID_PARAMETER)?;
        let now = self.0.sockets.now();
        self.change(|interfaces| interfaces.delete_address(u16::from_le_bytes(*context), now))?;
        Ok(Completed::status(STATUS_SUCCESS, 0))
    }
}

impl DeviceControl for TcpFile {
    fn control(&self, control: &Control, _request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_TCP_QUERY_INFORMATION_EX => self.query(control).map(Io::Done),
            IOCTL_TCP_SET_INFORMATION_EX => self.set(control).map(Io::Done),
            IOCTL_SET_IP_ADDRESS => self.set_address(control).map(Io::Done),
            IOCTL_DELETE_IP_ADDRESS => self.delete_address(control).map(Io::Done),
            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }
}

/// A request that is known and not served, logged the first time.
fn refuse(code: u32) -> NtStatus {
    static TOLD: AtomicBool = AtomicBool::new(false);
    if !TOLD.swap(true, Ordering::Relaxed) {
        log::warn!("[afd] {TCP_DEVICE_NAME}: control {code:#x}, not implemented for this request");
    }
    STATUS_NOT_IMPLEMENTED
}
