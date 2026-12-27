//! A file of AFD: a socket, once its extended attribute is given, and what the
//! controls of every socket read and set.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::afd::*;
use abi::file::ExtendedAttribute;
use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};
use io_manager::device_file::{Control, DeviceControl};
use io_manager::request::{Completed, Deferred, Io, Request};
use net::Stack;

use crate::address::Address;
use crate::datagram::{self, Bound};
use crate::select::Selection;
use crate::sockets::Sockets;
use crate::stream::{self, Stream};

/// SO_RCVBUF and SO_SNDBUF of a new socket, as on XP.
const DEFAULT_WINDOW: u32 = 8192;
/// The most that they can be: a program asks for what it wants, and the kernel's
/// memory is everyone's.
const LARGEST_WINDOW: u32 = 256 * 1024;

/// The devices of UDP and TCP, as `msafd` names a socket's transport.
const UDP: &str = r"\Device\Udp";
const TCP: &str = abi::tdi::TCP_DEVICE_NAME;

/// What a socket is, from the extended attribute that opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Socket {
    /// `AFD_ENDPOINT_*`.
    pub(crate) flags: u32,
    pub(crate) group: u32,
    /// The device of its transport.
    pub(crate) transport: String,
}

impl Socket {
    fn is_udp(&self) -> bool {
        self.flags & (AFD_ENDPOINT_CONNECTIONLESS | AFD_ENDPOINT_RAW) == AFD_ENDPOINT_CONNECTIONLESS
            && self.transport.eq_ignore_ascii_case(UDP)
    }

    fn is_tcp(&self) -> bool {
        self.flags & (AFD_ENDPOINT_CONNECTIONLESS | AFD_ENDPOINT_MESSAGE_ORIENTED | AFD_ENDPOINT_RAW) == 0
            && self.transport.eq_ignore_ascii_case(TCP)
    }
}

/// What a request waits for.
pub(crate) enum Work {
    /// Of a UDP socket.
    Receive(datagram::Receive),
    Send(datagram::Send),
    /// Of a TCP socket.
    Connect,
    /// ConnectEx: what leaves first, once connected.
    ConnectAndSend(stream::Send),
    Accept,
    Read(stream::Receive),
    Write(stream::Send),
}

/// A request that waits.
pub(crate) struct Waiting {
    pub(crate) request: Arc<Request>,
    pub(crate) work: Work,
}

impl Waiting {
    pub(crate) fn is_send(&self) -> bool {
        matches!(self.work, Work::Send(_) | Work::Write(_) | Work::ConnectAndSend(_))
    }

    /// Whether the stack has a part of what it sends, and not the rest.
    pub(crate) fn is_cut(&self) -> bool {
        matches!(&self.work, Work::Write(send) | Work::ConnectAndSend(send) if send.is_cut())
    }

    /// Whether it asked for the connection.
    pub(crate) fn is_call(&self) -> bool {
        matches!(self.work, Work::Connect | Work::ConnectAndSend(_))
    }
}

/// A file of AFD, under the lock of [`Sockets`].
pub(crate) struct Endpoint {
    /// `None`: a control file.
    pub(crate) socket: Option<Socket>,
    /// Its calls fail rather than wait.
    pub(crate) non_blocking: bool,
    /// SO_OOBINLINE.
    inline: bool,
    pub(crate) receive_window: u32,
    pub(crate) send_window: u32,
    /// What `msafd` keeps here, once it has.
    context: Option<Vec<u8>>,
    /// What it is once it has an address: a UDP socket, or a TCP one.
    pub(crate) bound: Option<Bound>,
    pub(crate) stream: Option<Stream>,
    /// The requests that wait, the first come first.
    pub(crate) waiting: VecDeque<Waiting>,
    /// `shutdown`: it sends, it receives, no more.
    pub(crate) send_closed: bool,
    pub(crate) receive_closed: bool,
    /// Its `WSAEventSelect`.
    pub(crate) selection: Option<Selection>,
    /// Its level when a `select` last looked at it, and which look it was
    /// ([`State::looks`](crate::sockets::State::looks)).
    pub(crate) level: u32,
    pub(crate) looked: u64,
}

impl Default for Endpoint {
    fn default() -> Self {
        Self {
            socket: None,
            non_blocking: false,
            inline: false,
            receive_window: DEFAULT_WINDOW,
            send_window: DEFAULT_WINDOW,
            context: None,
            bound: None,
            stream: None,
            waiting: VecDeque::new(),
            send_closed: false,
            receive_closed: false,
            selection: None,
            level: 0,
            looked: 0,
        }
    }
}

/// The end of a control that has nothing to say but that it is done.
pub(crate) fn done() -> Completed {
    Completed::status(STATUS_SUCCESS, 0)
}

/// The end of a control that gives `data`, whole or not at all.
pub(crate) fn answer(control: &Control, data: &[u8]) -> Result<Completed, NtStatus> {
    if control.output.len() < data.len() {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    Ok(Completed::new(STATUS_SUCCESS, data.len() as u32, data.to_vec()))
}

/// `bytes`, copied for the file to keep them.
pub(crate) fn kept(bytes: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

impl Endpoint {
    pub(crate) fn is_udp(&self) -> bool {
        self.socket.as_ref().is_some_and(Socket::is_udp)
    }

    pub(crate) fn is_tcp(&self) -> bool {
        self.socket.as_ref().is_some_and(Socket::is_tcp)
    }

    pub(crate) fn address(&self) -> Option<&Address> {
        let datagrams = self.bound.as_ref().map(|bound| &bound.address);
        datagrams.or(self.stream.as_ref().map(|stream| &stream.address))
    }

    /// The program did what `events` call for ([`Selection::rearm`]).
    pub(crate) fn rearm(&mut self, events: u32) {
        if let Some(selection) = &mut self.selection {
            selection.rearm(events);
        }
    }

    /// Finishes the requests that can be, in their order, the receives and the
    /// sends apart; whether something was given to the stack to send.
    pub(crate) fn serve(&mut self, stack: &mut Stack, now: u64, deferred: &mut Deferred) -> bool {
        if let Some(stream) = &mut self.stream {
            return stream.serve(&mut self.waiting, self.receive_closed, stack, now, deferred);
        }
        if self.waiting.is_empty() {
            return false;
        }
        let window = self.send_window;
        let Some(bound) = &self.bound else { return false };
        let (mut receives, mut sends, mut sent) = (true, true, false);
        for waiting in core::mem::take(&mut self.waiting) {
            if waiting.request.abandoned() {
                deferred.drop_later(waiting.request);
                continue;
            }
            let end = match &waiting.work {
                // Once one finds nothing, the next ones would not either: a poll
                // looks once, however many wait.
                Work::Receive(receive) if receives => {
                    let end = receive.take(stack, bound);
                    receives = end.is_some();
                    end
                }
                // A small one does not go before a long one that has no room.
                Work::Send(send) if sends => {
                    let end = send.give(stack, bound, window, now);
                    sends = end.is_some();
                    sent |= sends;
                    end
                }
                _ => None,
            };
            match end {
                Some(completed) => deferred.finish(waiting.request, completed),
                None => self.waiting.push_back(waiting),
            }
        }
        sent
    }

    /// AfdGetInfo: the value goes in the caller's structure, whose other bytes
    /// stay as they are.
    fn info(&self, stack: &mut Stack, control: &Control) -> Result<Completed, NtStatus> {
        let asked = AfdInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let mut out = control.output.get(..size_of::<AfdInfo>()).ok_or(STATUS_BUFFER_TOO_SMALL)?.to_vec();
        let ulong = |value: u32| value.to_le_bytes().to_vec();
        let value = match asked.class {
            AFD_INFO_INLINING_MODE => Vec::from([self.inline.into()]),
            AFD_INFO_BLOCKING_MODE => Vec::from([self.non_blocking.into()]),
            AFD_INFO_RECEIVE_WINDOW_SIZE => ulong(self.receive_window),
            AFD_INFO_SEND_WINDOW_SIZE => ulong(self.send_window),
            AFD_INFO_SENDS_IN_PROGRESS => {
                let waiting = self.waiting.iter().filter(|waiting| waiting.is_send()).count();
                let datagrams = self.bound.as_ref().map_or(0, |bound| stack.unsent_udp(&bound.port));
                // SO_LINGER waits for them: until the other machine has it all.
                let unsent = self.stream.as_ref().is_some_and(|stream| stream.has_unsent(stack));
                ulong((waiting + datagrams + usize::from(unsent)) as u32)
            }
            // FIONREAD: all that waits, not the next datagram only.
            AFD_INFO_RECEIVE_CONTENT_SIZE => {
                let datagrams = self.bound.as_ref().map_or(0, |bound| stack.received_udp(&bound.port));
                ulong((datagrams + self.stream.as_ref().map_or(0, |stream| stream.received(stack))) as u32)
            }
            // The type of a group, in the high half, is 0: none of its own.
            AFD_INFO_GROUP_ID_TYPE => {
                u64::from(self.socket.as_ref().map_or(0, |socket| socket.group)).to_le_bytes().to_vec()
            }
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        out[AfdInfo::VALUE..][..value.len()].copy_from_slice(&value);
        Ok(Completed::new(STATUS_SUCCESS, 0, out))
    }

    /// AfdSetInfo. ReactOS sets the size of a buffer only on a socket without
    /// connection, or once connected; a program sets it before, as XP lets it.
    fn set_info(&mut self, stack: &mut Stack, control: &Control) -> Result<Completed, NtStatus> {
        let info = AfdInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        match info.class {
            AFD_INFO_INLINING_MODE => self.inline = info.boolean(),
            AFD_INFO_BLOCKING_MODE => self.non_blocking = info.boolean(),
            AFD_INFO_RECEIVE_WINDOW_SIZE => {
                self.receive_window = info.ulong().min(LARGEST_WINDOW);
                if let Some(bound) = &self.bound {
                    stack.set_udp_window(&bound.port, self.receive_window as usize);
                }
            }
            AFD_INFO_SEND_WINDOW_SIZE => self.send_window = info.ulong().min(LARGEST_WINDOW),
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        Ok(done())
    }

    /// SOCKET_STATE.
    fn state(&self) -> u32 {
        match (&self.stream, &self.bound) {
            (Some(stream), _) if stream.is_connected() => SOCKET_CONNECTED,
            (None, None) => SOCKET_OPEN,
            _ => SOCKET_BOUND,
        }
    }

    /// AfdGetContext: as much of the context as the buffer holds. In a buffer of
    /// the size of a SOCK_SHARED_INFO, that of the context, with the state that the
    /// socket has now.
    fn context(&self, control: &Control) -> Result<Completed, NtStatus> {
        let context = self.context.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
        if let (SHARED_INFO_BYTES, Some(info)) = (control.output.len(), context.get(..SHARED_INFO_BYTES)) {
            let mut info = info.to_vec();
            info[..4].copy_from_slice(&self.state().to_le_bytes());
            return answer(control, &info);
        }
        let bytes = kept(&context[..context.len().min(control.output.len())])?;
        Ok(Completed::new(STATUS_SUCCESS, bytes.len() as u32, bytes))
    }
}

/// A file of AFD, as Io knows it.
pub(crate) struct EndpointFile {
    pub(crate) sockets: Arc<Sockets>,
    pub(crate) id: u64,
}

impl EndpointFile {
    pub(crate) fn open(sockets: &Arc<Sockets>) -> Self {
        Self { sockets: sockets.clone(), id: sockets.open() }
    }

    /// Does `work` on the file's own data and the stack.
    pub(crate) fn with<T>(
        &self,
        work: impl FnOnce(&mut Endpoint, &mut Stack) -> Result<T, NtStatus>,
    ) -> Result<T, NtStatus> {
        self.sockets.with(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            work(endpoint, stack)
        })
    }

    /// What `control` does on a UDP socket.
    fn datagram(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_AFD_BIND => self.bind(control).map(Io::Done),
            IOCTL_AFD_CONNECT => self.connect(control).map(Io::Done),
            IOCTL_AFD_SEND | IOCTL_AFD_SEND_DATAGRAM => self.send(control, request),
            IOCTL_AFD_RECV | IOCTL_AFD_RECV_DATAGRAM => self.receive(control, request),
            IOCTL_AFD_DISCONNECT => self.disconnect(control).map(Io::Done),
            IOCTL_AFD_GET_SOCK_NAME => self.name(control).map(Io::Done),
            IOCTL_AFD_GET_PEER_NAME => self.peer_name(control).map(Io::Done),
            code => Err(refuse(code)),
        }
    }

    /// What `control` does on a TCP socket.
    fn stream(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_AFD_BIND => self.bind(control).map(Io::Done),
            IOCTL_AFD_CONNECT => self.call(control, request),
            IOCTL_AFD_SUPER_CONNECT => self.call_and_send(control, request),
            // The handles that `connect` and `bind` say are 0 too: there are none.
            IOCTL_AFD_GET_TDI_HANDLES => answer(control, &[0; 8]).map(Io::Done),
            IOCTL_AFD_START_LISTEN => self.listen(control).map(Io::Done),
            IOCTL_AFD_WAIT_FOR_LISTEN => self.wait_for_connection(control, request),
            IOCTL_AFD_ACCEPT => self.accept(control).map(Io::Done),
            IOCTL_AFD_DEFER_ACCEPT => self.defer(control).map(Io::Done),
            IOCTL_AFD_SEND => self.write(control, request),
            IOCTL_AFD_RECV => self.read(control, request),
            IOCTL_AFD_DISCONNECT => self.shut_down(control).map(Io::Done),
            IOCTL_AFD_GET_SOCK_NAME => self.stream_name(control).map(Io::Done),
            IOCTL_AFD_GET_PEER_NAME => self.stream_peer(control).map(Io::Done),
            code => Err(refuse(code)),
        }
    }
}

impl DeviceControl for EndpointFile {
    /// The attribute that makes a socket of the file (AfdCreateSocket).
    fn set_extended_attributes(&self, list: &[u8]) -> Result<(), NtStatus> {
        let value = ExtendedAttribute::find(list, OPEN_PACKET).ok_or(STATUS_INVALID_PARAMETER)?;
        let packet = CreatePacket::parse(value).ok_or(STATUS_INVALID_PARAMETER)?;
        let transport = char::decode_utf16(packet.transport_units())
            .collect::<Result<String, _>>()
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        let socket = Socket { flags: packet.endpoint_flags, group: packet.group, transport };
        self.with(|endpoint, _| {
            endpoint.socket = Some(socket);
            Ok(())
        })
    }

    fn control(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_AFD_GET_INFO => self.with(|endpoint, stack| endpoint.info(stack, control)),
            IOCTL_AFD_SET_INFO => self.with(|endpoint, stack| endpoint.set_info(stack, control)),
            IOCTL_AFD_GET_CONTEXT_SIZE => {
                let size = self.with(|endpoint, _| Ok(endpoint.context.as_ref().map_or(0, Vec::len) as u32))?;
                answer(control, &size.to_le_bytes())
            }
            IOCTL_AFD_GET_CONTEXT => self.with(|endpoint, _| endpoint.context(control)),
            IOCTL_AFD_SET_CONTEXT => {
                let context = kept(control.input)?;
                let before = self.with(|endpoint, _| Ok(endpoint.context.replace(context)))?;
                drop(before);
                Ok(done())
            }
            IOCTL_AFD_SELECT => return self.select(control, request),
            IOCTL_AFD_EVENT_SELECT => self.event_select(control),
            IOCTL_AFD_ENUM_NETWORK_EVENTS => self.network_events(control),
            code => {
                return match self.with(|endpoint, _| Ok((endpoint.is_udp(), endpoint.is_tcp())))? {
                    (true, _) => self.datagram(control, request),
                    (_, true) => self.stream(control, request),
                    _ => Err(refuse(code)),
                }
            }
        }
        .map(Io::Done)
    }

    fn cancel(&self, thread: u32) {
        let now = self.sockets.now();
        // An error: the file is closed, and nothing of it waits.
        let _ = self.sockets.with_poll(|state, deferred| {
            state.cancel_polls_of(self.id, thread, deferred);
            let (endpoint, stack) = state.endpoint(self.id)?;
            let mut cut = false;
            for waiting in core::mem::take(&mut endpoint.waiting) {
                if waiting.request.requester().thread_id() == thread {
                    cut |= waiting.is_cut();
                    deferred.finish_status(waiting.request, STATUS_CANCELLED, 0);
                } else {
                    endpoint.waiting.push_back(waiting);
                }
            }
            if let Some(stream) = &mut endpoint.stream {
                stream.give_up(cut, &endpoint.waiting, stack, now);
            }
            Ok(())
        });
    }

    fn cleanup(&self) {
        self.sockets.close(self.id);
    }
}

impl Drop for EndpointFile {
    /// A file that never had a handle has no cleanup.
    fn drop(&mut self) {
        self.sockets.close(self.id);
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
