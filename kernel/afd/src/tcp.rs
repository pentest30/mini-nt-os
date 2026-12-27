//! `\Device\Tcp`, by which `wshtcpip` and `iphlpapi` ask about the network.
//!
//! `wshtcpip` reads the list of the entities of TCP/IP at each `bind`, whatever
//! the socket, and makes it fail without one. It takes the last transport of
//! the list for the socket's own: the list has each bound socket, the last one
//! last.
//!
//! Pas encore : le reste, que demande `iphlpapi` (étape 5), et les options que
//! `wshtcpip` donne par là (IP_TTL…).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::ntstatus::{
    NtStatus, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS,
};
use abi::tdi::*;
use io_manager::device_file::{Control, DeviceControl, Driver};
use io_manager::request::{Completed, Io, Request};

use crate::sockets::Sockets;

/// The driver of `\Device\Tcp`.
pub struct Tcp(pub Arc<Sockets>);

impl Driver for Tcp {
    /// The device itself; there is nothing under it.
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        if !remaining.trim_start_matches('\\').is_empty() {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        Ok(Arc::new(TcpFile(self.0.clone())))
    }
}

struct TcpFile(Arc<Sockets>);

impl TcpFile {
    /// The entities: the UDP sockets that have an address, in the order they got
    /// it.
    fn entities(&self) -> Vec<u8> {
        let mut numbers: Vec<u32> = self.0.with(|state, _| {
            state.endpoints.values().filter_map(|endpoint| endpoint.bound.as_ref().map(|bound| bound.number)).collect()
        });
        numbers.sort_unstable();
        numbers.into_iter().flat_map(|number| entity(CL_TL_ENTITY, number)).collect()
    }

    /// InfoTdiQueryInformationEx: the whole answer, or only its size when the
    /// buffer is too short, without an error.
    fn query(&self, control: &Control) -> Result<Completed, NtStatus> {
        let query = QueryInformation::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let list = (INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_LIST_ID);
        if (query.class, query.kind, query.id) != list {
            return Err(refuse(control.code));
        }
        let answer = self.entities();
        let information = answer.len() as u32;
        let data = if answer.len() <= control.output.len() { answer } else { Vec::new() };
        Ok(Completed::new(STATUS_SUCCESS, information, data))
    }
}

impl DeviceControl for TcpFile {
    fn control(&self, control: &Control, _request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_TCP_QUERY_INFORMATION_EX => self.query(control).map(Io::Done),
            IOCTL_TCP_SET_INFORMATION_EX => Err(refuse(control.code)),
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
