//! A file of AFD: a socket, once its extended attribute is given, and what its
//! controls read and set.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::afd::*;
use abi::file::ExtendedAttribute;
use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};
use alloc::sync::Arc;
use io_manager::device_file::{Control, DeviceControl};
use io_manager::request::{Completed, Io, Request};
use ke::KGuardedMutex;

/// SO_RCVBUF and SO_SNDBUF of a new socket, as on XP.
const DEFAULT_WINDOW: u32 = 8192;

/// What a socket is, from the extended attribute that opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    /// `AFD_ENDPOINT_*`.
    pub flags: u32,
    pub group: u32,
    /// The device of its transport: `\Device\Udp`.
    pub transport: String,
}

struct State {
    /// `None`: a control file.
    socket: Option<Socket>,
    /// Its calls fail rather than wait.
    non_blocking: bool,
    /// SO_OOBINLINE.
    inline: bool,
    receive_window: u32,
    send_window: u32,
    /// What `msafd` keeps here, once it has.
    context: Option<Vec<u8>>,
}

/// A file of AFD, as Io knows it.
pub struct Endpoint {
    state: KGuardedMutex<State>,
}

impl Default for Endpoint {
    fn default() -> Self {
        let state = State {
            socket: None,
            non_blocking: false,
            inline: false,
            receive_window: DEFAULT_WINDOW,
            send_window: DEFAULT_WINDOW,
            context: None,
        };
        Self { state: KGuardedMutex::new(state) }
    }
}

/// The end of a control that has nothing to say but that it is done.
fn done() -> Completed {
    Completed::status(STATUS_SUCCESS, 0)
}

/// `bytes`, copied for the file to keep them.
fn kept(bytes: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

impl Endpoint {
    /// What the socket is; `None` for a control file.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn socket(&self) -> Option<Socket> {
        self.state.lock().socket.clone()
    }

    /// AfdGetInfo: the value goes in the caller's structure, whose other bytes
    /// stay as they are.
    fn get_info(&self, control: &Control) -> Result<Completed, NtStatus> {
        let asked = AfdInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let mut out = control.output.get(..size_of::<AfdInfo>()).ok_or(STATUS_BUFFER_TOO_SMALL)?.to_vec();
        let state = self.state.lock();
        let ulong = |value: u32| value.to_le_bytes().to_vec();
        let value = match asked.class {
            AFD_INFO_INLINING_MODE => Vec::from([state.inline.into()]),
            AFD_INFO_BLOCKING_MODE => Vec::from([state.non_blocking.into()]),
            AFD_INFO_RECEIVE_WINDOW_SIZE => ulong(state.receive_window),
            AFD_INFO_SEND_WINDOW_SIZE => ulong(state.send_window),
            // Nothing is sent nor received yet.
            AFD_INFO_SENDS_IN_PROGRESS | AFD_INFO_RECEIVE_CONTENT_SIZE => ulong(0),
            // The type of a group, in the high half, is 0: none of its own.
            AFD_INFO_GROUP_ID_TYPE => {
                u64::from(state.socket.as_ref().map_or(0, |socket| socket.group)).to_le_bytes().to_vec()
            }
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        out[AfdInfo::VALUE..][..value.len()].copy_from_slice(&value);
        Ok(Completed::new(STATUS_SUCCESS, 0, out))
    }

    /// AfdSetInfo. ReactOS sets the size of a buffer only on a socket without
    /// connection, or once connected; a program sets it before, as XP lets it.
    fn set_info(&self, control: &Control) -> Result<Completed, NtStatus> {
        let info = AfdInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let mut state = self.state.lock();
        match info.class {
            AFD_INFO_INLINING_MODE => state.inline = info.boolean(),
            AFD_INFO_BLOCKING_MODE => state.non_blocking = info.boolean(),
            AFD_INFO_RECEIVE_WINDOW_SIZE => state.receive_window = info.ulong(),
            AFD_INFO_SEND_WINDOW_SIZE => state.send_window = info.ulong(),
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        Ok(done())
    }

    /// AfdGetContextSize: 0 without a context.
    fn context_size(&self, control: &Control) -> Result<Completed, NtStatus> {
        if control.output.len() < 4 {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let size = self.state.lock().context.as_ref().map_or(0, Vec::len) as u32;
        Ok(Completed::new(STATUS_SUCCESS, 4, size.to_le_bytes().to_vec()))
    }

    /// AfdGetContext: as much of the context as the buffer holds.
    fn context(&self, control: &Control) -> Result<Completed, NtStatus> {
        let state = self.state.lock();
        let context = state.context.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
        let bytes = kept(&context[..context.len().min(control.output.len())])?;
        Ok(Completed::new(STATUS_SUCCESS, bytes.len() as u32, bytes))
    }

    /// AfdSetContext, in the place of the one before.
    fn set_context(&self, control: &Control) -> Result<Completed, NtStatus> {
        let context = kept(control.input)?;
        let before = self.state.lock().context.replace(context);
        drop(before);
        Ok(done())
    }
}

impl DeviceControl for Endpoint {
    /// The attribute that makes a socket of the file (AfdCreateSocket).
    fn set_extended_attributes(&self, list: &[u8]) -> Result<(), NtStatus> {
        let value = ExtendedAttribute::find(list, OPEN_PACKET).ok_or(STATUS_INVALID_PARAMETER)?;
        let packet = CreatePacket::parse(value).ok_or(STATUS_INVALID_PARAMETER)?;
        let transport = char::decode_utf16(packet.transport_units())
            .collect::<Result<String, _>>()
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        let socket = Socket { flags: packet.endpoint_flags, group: packet.group, transport };
        self.state.lock().socket = Some(socket);
        Ok(())
    }

    fn control(&self, control: &Control, _request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_AFD_GET_INFO => self.get_info(control),
            IOCTL_AFD_SET_INFO => self.set_info(control),
            IOCTL_AFD_GET_CONTEXT_SIZE => self.context_size(control),
            IOCTL_AFD_GET_CONTEXT => self.context(control),
            IOCTL_AFD_SET_CONTEXT => self.set_context(control),
            code => Err(refuse(code)),
        }
        .map(Io::Done)
    }
}

/// The controls refused so far, a bit for each operation: each is logged once.
static REFUSED: AtomicU64 = AtomicU64::new(0);

fn refuse(code: u32) -> NtStatus {
    let Some(operation) = operation(code) else { return STATUS_NOT_SUPPORTED };
    let bit = 1u64.checked_shl(operation).unwrap_or(1 << 63);
    if REFUSED.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        log::warn!("[afd] control {code:#x}, operation {operation}: not implemented");
    }
    STATUS_NOT_IMPLEMENTED
}
