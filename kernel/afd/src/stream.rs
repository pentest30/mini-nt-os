//! What a TCP socket does with its address: it calls or listens, then sends,
//! receives and ends.
//!
//! - **Calling.** `connect` always waits, even for this machine: `msafd` says
//!   WSAEWOULDBLOCK of one that waits on a socket that does not, as XP does.
//!   Without its request any more, the call is given up. A second `connect` to
//!   the same end waits with the first, and succeeds once connected: `msafd`
//!   has no status for WSAEALREADY nor WSAEISCONN. ConnectEx carries what leaves
//!   first, and is over once the stack has it all; it is refused on a socket that
//!   calls or is connected, since its data would leave twice, or in the middle.
//! - **Accepting.** `accept` asks twice: IOCTL_AFD_WAIT_FOR_LISTEN shows a
//!   connection, with a number, so that the program may turn it down;
//!   IOCTL_AFD_ACCEPT gives it to a new socket. A connection that is shown is
//!   not shown to another thread, unless it comes back
//!   (IOCTL_AFD_DEFER_ACCEPT).
//! - **Sending.** The kernel keeps the data of a send that waits; it is over
//!   once the stack has it all. Those of all the programs have
//!   [`SENDING`] bytes: past them, WSAENOBUFS, as on XP. One that ends before its
//!   time, half given to the stack, cuts the connection: the other machine must
//!   not take the rest of the data for what follows.
//! - **Ending.** `shutdown` of the sends ends the connection after those that
//!   wait. That of the receives cuts it if something comes, as on XP. A socket
//!   that closes while a send waits cuts it too.
//!
//! The stack has no out-of-band data: what the other machine sends so comes with
//! the rest.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicUsize, Ordering};

use abi::afd::*;
use abi::ntstatus::{
    NtStatus, STATUS_ADDRESS_ALREADY_EXISTS, STATUS_BUFFER_TOO_SMALL, STATUS_END_OF_FILE, STATUS_FILE_CLOSED,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_ADDRESS, STATUS_INVALID_CONNECTION, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_IO_TIMEOUT, STATUS_LOCAL_DISCONNECT, STATUS_NETWORK_UNREACHABLE,
    STATUS_NOT_IMPLEMENTED, STATUS_REMOTE_NOT_LISTENING, STATUS_SUCCESS, STATUS_TIMEOUT,
};
use abi::tdi::{address_info, TransportAddress, WILDCARD};
use io_manager::device_file::Control;
use io_manager::request::{Completed, Deferred, Io, Request, UserWrite};
use net::{ConnectError, SocketAddrV4, Stack, TcpConnection, TcpListener, TcpState};

use crate::address::{ip, Address};
use crate::endpoint::{answer, done, kept, EndpointFile, Waiting, Work};
use crate::select::{Level, Selection};
use crate::transfer::{buffers, buffers_to_fill, end_or_wait, is_full, spread, total};

/// The most bytes that the sends of all the programs keep in the kernel.
const SENDING: usize = 16 * 1024 * 1024;
/// The most that a send that does not wait gives at once: the stack has no room
/// for more.
const IMMEDIATE_SEND: usize = 16 * 1024;

/// What the sends that wait keep in the kernel.
#[derive(Clone, Default)]
pub(crate) struct Sending(Arc<AtomicUsize>);

/// A part of [`Sending`], given back when it is dropped.
struct Share {
    of: Sending,
    bytes: usize,
}

impl Sending {
    fn share(&self, bytes: usize) -> Option<Share> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |kept| {
                kept.checked_add(bytes).filter(|&kept| kept <= SENDING)
            })
            .ok()?;
        Some(Share { of: self.clone(), bytes })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.of.0.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// A TCP socket that has an address.
pub(crate) struct Stream {
    pub(crate) address: Address,
    phase: Phase,
    /// How the last `connect` failed, until the next one.
    failed: Option<NtStatus>,
    /// TCP_NODELAY.
    no_delay: bool,
    /// `shutdown`: its end leaves once no send waits.
    finishing: bool,
}

enum Phase {
    /// It has an address, and nothing more.
    Bound,
    /// Its `connect` waits.
    Connecting(TcpConnection),
    Connected {
        connection: TcpConnection,
        /// By its own `connect`, not by an `accept`.
        called: bool,
    },
    Listening(Listening),
    /// It cut its connection.
    Cut,
}

/// A socket that listens.
struct Listening {
    port: TcpListener,
    /// Those that came back: the next `accept` has them first.
    returned: VecDeque<TcpConnection>,
    /// Those shown to a program, with their numbers.
    shown: Vec<(u32, TcpConnection)>,
    last: u32,
}

impl Listening {
    /// The connection shown as `number`: it is not shown any more.
    fn take(&mut self, number: u32) -> Option<TcpConnection> {
        let at = self.shown.iter().position(|&(shown, _)| shown == number)?;
        Some(self.shown.swap_remove(at).1)
    }
}

/// A receive: where its data goes.
pub(crate) struct Receive {
    buffers: Vec<WsaBuffer>,
    /// The data stays for the next one.
    peek: bool,
}

impl Receive {
    fn parse(control: &Control) -> Result<(Self, TransferInfo), NtStatus> {
        let info = TransferInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        if info.tdi_flags & TDI_RECEIVE_EXPEDITED != 0 {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let buffers = buffers_to_fill(control, &info)?;
        Ok((Self { buffers, peek: info.tdi_flags & TDI_RECEIVE_PEEK != 0 }, info))
    }

    /// The end of the receive: what is there, else the end of the connection, 0
    /// byte if the other machine has nothing more to send. One without room waits
    /// for something, and takes nothing.
    fn take(&self, stream: &Stream, stack: &mut Stack) -> Option<Completed> {
        if let Phase::Connected { connection, .. } = &stream.phase {
            let there = stack.received_tcp(connection);
            if there > 0 {
                return Some(self.complete(connection, there.min(total(&self.buffers)), stack));
            }
            if stack.has_ended_tcp(connection) {
                return Some(done());
            }
        }
        stream.broken(stack).map(|status| Completed::status(status, 0))
    }

    /// Takes `length` bytes of those that are there.
    fn complete(&self, connection: &TcpConnection, length: usize, stack: &mut Stack) -> Completed {
        let mut data = Vec::new();
        if data.try_reserve_exact(length).is_err() {
            return Completed::status(STATUS_INSUFFICIENT_RESOURCES, 0);
        }
        data.resize(length, 0);
        let taken =
            if self.peek { stack.peek_tcp(connection, &mut data) } else { stack.receive_tcp(connection, &mut data) };
        data.truncate(taken);
        let writes = match self.buffers[..] {
            [buffer] if taken > 0 => Vec::from([UserWrite { address: buffer.address, bytes: data }]),
            _ => spread(&self.buffers, &data).0,
        };
        Completed { writes, ..Completed::status(STATUS_SUCCESS, taken as u32) }
    }
}

/// A send: its data, and how much of it the stack has.
pub(crate) struct Send {
    data: Vec<u8>,
    given: usize,
    _share: Share,
}

impl Send {
    fn parse(control: &Control, sending: &Sending) -> Result<(Self, TransferInfo), NtStatus> {
        let info = TransferInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        if info.tdi_flags & TDI_SEND_EXPEDITED != 0 {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let buffers = buffers(control, &info)?;
        let mut left = total(&buffers);
        if info.immediate(false) {
            left = left.min(IMMEDIATE_SEND);
        }
        let share = sending.share(left).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let mut data = Vec::new();
        data.try_reserve_exact(left).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for buffer in &buffers {
            let length = left.min(buffer.length as usize);
            data.extend(control.user.read(buffer.address, length)?);
            left -= length;
        }
        Ok((Self { data, given: 0, _share: share }, info))
    }

    /// What ConnectEx sends: the buffer of its control.
    fn first(control: &Control, sending: &Sending) -> Result<Self, NtStatus> {
        let share = sending.share(control.output.len()).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { data: kept(control.output)?, given: 0, _share: share })
    }

    /// Gives the stack what it has room for: the end of the send, once it has it
    /// all.
    fn give(&mut self, stream: &Stream, stack: &mut Stack) -> Option<Completed> {
        if let Phase::Connected { connection, .. } = &stream.phase {
            self.given += stack.send_tcp(connection, &self.data[self.given..]);
            if self.given == self.data.len() && stream.broken(stack).is_none() {
                return Some(self.complete());
            }
        }
        stream.broken(stack).map(|status| Completed::status(status, 0))
    }

    fn complete(&self) -> Completed {
        Completed::status(STATUS_SUCCESS, self.given as u32)
    }

    /// Whether the stack has some of it, and not the rest.
    pub(crate) fn is_cut(&self) -> bool {
        self.given > 0 && self.given < self.data.len()
    }
}

impl Stream {
    pub(crate) fn new(address: Address) -> Self {
        Self { address, phase: Phase::Bound, failed: None, no_delay: false, finishing: false }
    }

    fn connection(&self) -> Option<&TcpConnection> {
        match &self.phase {
            Phase::Connecting(connection) | Phase::Connected { connection, .. } => Some(connection),
            _ => None,
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected { .. })
    }

    /// Why nothing goes through it, now that it is over, or not yet.
    fn broken(&self, stack: &Stack) -> Option<NtStatus> {
        match &self.phase {
            Phase::Connected { connection, .. } => match stack.state_tcp(connection) {
                TcpState::Connected => None,
                TcpState::Silent => Some(STATUS_LOCAL_DISCONNECT),
                _ => Some(STATUS_FILE_CLOSED),
            },
            Phase::Cut => Some(STATUS_LOCAL_DISCONNECT),
            Phase::Bound | Phase::Connecting(_) | Phase::Listening(_) => Some(STATUS_INVALID_CONNECTION),
        }
    }

    /// Looks at the call that waits: it is answered, or it failed and the socket
    /// can call again.
    fn advance(&mut self, stack: &mut Stack, now: u64) {
        let Phase::Connecting(connection) = &self.phase else { return };
        let failed = match stack.state_tcp(connection) {
            TcpState::Connecting => return,
            TcpState::Connected => None,
            TcpState::Refused => Some(STATUS_REMOTE_NOT_LISTENING),
            TcpState::Silent => Some(STATUS_TIMEOUT),
            TcpState::Reset => Some(STATUS_FILE_CLOSED),
        };
        let Phase::Connecting(connection) = core::mem::replace(&mut self.phase, Phase::Bound) else { return };
        self.failed = failed;
        if failed.is_none() {
            self.phase = Phase::Connected { connection, called: true };
        } else {
            stack.close_tcp(connection, now);
        }
    }

    /// The end of `connect`, once it is answered.
    fn called(&self) -> Option<Completed> {
        match (&self.phase, self.failed) {
            (Phase::Connecting(_), _) => None,
            (Phase::Connected { .. }, _) => Some(done()),
            (_, failed) => Some(Completed::status(failed.unwrap_or(STATUS_INVALID_CONNECTION), 0)),
        }
    }

    /// How ConnectEx fails, if it is not connected yet. Its end is read as the
    /// status of an I/O, where STATUS_TIMEOUT is a success.
    fn call_failed(&self) -> Option<Completed> {
        self.called().map(|end| match end.status {
            STATUS_TIMEOUT => Completed::status(STATUS_IO_TIMEOUT, 0),
            _ => end,
        })
    }

    /// Shows the oldest connection that waits to be accepted.
    fn show(&mut self, stack: &mut Stack) -> Option<Completed> {
        let Phase::Listening(listening) = &mut self.phase else {
            return Some(Completed::status(STATUS_INVALID_PARAMETER, 0));
        };
        let connection = listening.returned.pop_front().or_else(|| stack.accept_tcp(&listening.port))?;
        let from = stack.ends_tcp(&connection).map_or(WILDCARD, |(_, remote)| remote);
        listening.last = listening.last.wrapping_add(1);
        listening.shown.push((listening.last, connection));
        let data = received_connection(listening.last, from).to_vec();
        Some(Completed::new(STATUS_SUCCESS, data.len() as u32, data))
    }

    /// Cuts the connection, or gives up the call.
    fn cut(&mut self, stack: &mut Stack, now: u64) {
        self.phase = match core::mem::replace(&mut self.phase, Phase::Cut) {
            Phase::Connecting(connection) => {
                stack.abort_tcp(connection, now);
                Phase::Bound
            }
            Phase::Connected { connection, .. } => {
                stack.abort_tcp(connection, now);
                Phase::Cut
            }
            other => other,
        };
    }

    /// Sends the end of the connection, if it must and if no send `waits` before
    /// it; whether it did.
    fn finish(&mut self, waiting: &VecDeque<Waiting>, stack: &mut Stack) -> bool {
        let Phase::Connected { connection, .. } = &self.phase else { return false };
        if !self.finishing || waiting.iter().any(Waiting::is_send) {
            return false;
        }
        self.finishing = false;
        stack.finish_tcp(connection);
        true
    }

    /// Some of its requests are over before their time; `cut`: a send among them
    /// was half given.
    pub(crate) fn give_up(&mut self, cut: bool, waiting: &VecDeque<Waiting>, stack: &mut Stack, now: u64) {
        let called = matches!(self.phase, Phase::Connecting(_));
        let given_up = called && !waiting.iter().any(Waiting::is_call);
        if cut || given_up {
            self.cut(stack, now);
        }
    }

    /// Finishes the requests that can be, as
    /// [`Endpoint::serve`](crate::endpoint::Endpoint::serve); whether the stack
    /// has something to do.
    pub(crate) fn serve(
        &mut self,
        waiting: &mut VecDeque<Waiting>,
        receive_closed: bool,
        stack: &mut Stack,
        now: u64,
        deferred: &mut Deferred,
    ) -> bool {
        self.advance(stack, now);
        let mut moved = false;
        if let Phase::Connected { connection, .. } = &self.phase {
            // What comes after `shutdown` has no one to go to: the other machine
            // must not think that it was read.
            if receive_closed && stack.received_tcp(connection) > 0 {
                self.cut(stack, now);
                moved = true;
            }
        }
        let (mut receives, mut sends, mut cut) = (true, true, false);
        for mut waiter in core::mem::take(waiting) {
            if waiter.request.abandoned() {
                cut |= waiter.is_cut();
                deferred.drop_later(waiter.request);
                continue;
            }
            let end = match &mut waiter.work {
                Work::Connect => self.called(),
                Work::ConnectAndSend(_) if !matches!(self.phase, Phase::Connected { .. } | Phase::Cut) => {
                    self.call_failed()
                }
                Work::Accept => self.show(stack),
                Work::Read(_) if receive_closed => Some(Completed::status(STATUS_END_OF_FILE, 0)),
                // Each takes its turn: the first one that waits stops the next ones.
                Work::Read(receive) if receives => {
                    let end = receive.take(self, stack);
                    receives = end.is_some();
                    moved |= receives;
                    end
                }
                Work::Write(send) | Work::ConnectAndSend(send) if sends => {
                    let before = send.given;
                    let end = send.give(self, stack);
                    sends = end.is_some();
                    moved |= send.given > before;
                    end
                }
                _ => None,
            };
            match end {
                Some(completed) => deferred.finish(waiter.request, completed),
                None => waiting.push_back(waiter),
            }
        }
        self.give_up(cut, waiting, stack, now);
        self.finish(waiting, stack) || cut || moved
    }

    /// What can be done with it now. `sends`: none waits, and the socket still
    /// sends.
    pub(crate) fn level(&self, sends: bool, receive_closed: bool, stack: &Stack) -> Level {
        let mut level = Level::default();
        match &self.phase {
            Phase::Bound => {
                if let Some(failed) = self.failed {
                    level.events = AFD_EVENT_CONNECT_FAIL;
                    level.connect = failed;
                }
            }
            Phase::Connecting(_) => {}
            Phase::Listening(listening) => {
                if !listening.returned.is_empty() || stack.has_ready_tcp(&listening.port) {
                    level.events = AFD_EVENT_ACCEPT;
                }
            }
            Phase::Connected { connection, called } => {
                let broken = self.broken(stack);
                if !receive_closed && stack.received_tcp(connection) > 0 {
                    level.events |= AFD_EVENT_RECEIVE;
                }
                if stack.has_ended_tcp(connection) {
                    level.events |= AFD_EVENT_DISCONNECT;
                }
                if let Some(status) = broken {
                    level.events |= AFD_EVENT_CLOSE;
                    level.close = status;
                }
                // A send on a connection that is over does not wait: it fails.
                if sends && (broken.is_some() || stack.has_room_tcp(connection)) {
                    level.events |= AFD_EVENT_SEND;
                    // `msafd` says that a socket is writable for either: with room
                    // only, or a program that waits for some would wait no more.
                    if *called {
                        level.events |= AFD_EVENT_CONNECT;
                    }
                }
            }
            Phase::Cut => {
                level.events = AFD_EVENT_ABORT;
                level.close = STATUS_LOCAL_DISCONNECT;
            }
        }
        level
    }

    /// The bytes that wait to be read.
    pub(crate) fn received(&self, stack: &Stack) -> usize {
        self.connection().map_or(0, |connection| stack.received_tcp(connection))
    }

    /// Whether the other machine has not acknowledged all it was sent.
    pub(crate) fn has_unsent(&self, stack: &Stack) -> bool {
        self.connection().is_some_and(|connection| stack.unsent_tcp(connection) > 0)
    }

    /// TCP_NODELAY.
    pub(crate) fn set_no_delay(&mut self, no_delay: bool, stack: &mut Stack) {
        self.no_delay = no_delay;
        if let Some(connection) = self.connection() {
            stack.set_no_delay_tcp(connection, no_delay);
        }
    }

    #[cfg(test)]
    pub(crate) fn no_delay(&self) -> bool {
        self.no_delay
    }

    /// Its socket closes. `sending`: a send waits.
    pub(crate) fn close(mut self, sending: bool, stack: &mut Stack, now: u64) {
        if sending {
            self.cut(stack, now);
        }
        match self.phase {
            Phase::Bound | Phase::Cut => {}
            Phase::Connecting(connection) => stack.abort_tcp(connection, now),
            Phase::Connected { connection, .. } => stack.close_tcp(connection, now),
            Phase::Listening(Listening { port, returned, shown, .. }) => {
                let shown = shown.into_iter().map(|(_, connection)| connection);
                returned.into_iter().chain(shown).for_each(|connection| stack.abort_tcp(connection, now));
                stack.close_listener(port, now);
            }
        }
    }
}

/// What the caller hears of a call that could not even be made.
fn refused(error: ConnectError) -> NtStatus {
    match error {
        ConnectError::Address | ConnectError::Source => STATUS_INVALID_ADDRESS,
        ConnectError::Unreachable => STATUS_NETWORK_UNREACHABLE,
        ConnectError::InUse => STATUS_ADDRESS_ALREADY_EXISTS,
        ConnectError::Full => STATUS_INSUFFICIENT_RESOURCES,
    }
}

impl EndpointFile {
    /// AfdStreamSocketConnect. The status block says 0, as for
    /// [`EndpointFile::bind`].
    pub(crate) fn call(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        self.dial(ip(connect_address(control.input))?, Work::Connect, request)
    }

    /// AfdStreamSocketSuperConnect: ConnectEx. The status block says how much of
    /// the data left, all of it.
    pub(crate) fn call_and_send(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let to = ip(super_connect_address(control.input))?;
        let first = Send::first(control, &self.sockets.sending)?;
        self.dial(to, Work::ConnectAndSend(first), request)
    }

    fn dial(&self, to: SocketAddrV4, work: Work, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let now = self.sockets.now();
        let again = matches!(work, Work::Connect);
        self.sockets.with_poll(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            let there = stream.connection().filter(|_| again).and_then(|connection| stack.ends_tcp(connection));
            let end = match (&stream.phase, there) {
                (Phase::Connecting(_), Some((_, remote))) if remote == to => None,
                (Phase::Connected { .. }, Some((_, remote))) if remote == to => Some(done()),
                (Phase::Bound, _) => {
                    let connection = stack.connect_tcp(stream.address.end, to, now).map_err(refused)?;
                    stack.set_no_delay_tcp(&connection, stream.no_delay);
                    stream.phase = Phase::Connecting(connection);
                    stream.failed = None;
                    endpoint.rearm(u32::MAX);
                    None
                }
                _ => return Err(STATUS_INVALID_PARAMETER),
            };
            end_or_wait(endpoint, end, false, request, work)
        })
    }

    /// AfdListenSocket.
    pub(crate) fn listen(&self, control: &Control) -> Result<Completed, NtStatus> {
        let backlog = backlog(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        self.with(|endpoint, stack| {
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            if !matches!(stream.phase, Phase::Bound) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let end = stream.address.end;
            let address = (!end.ip().is_unspecified()).then_some(*end.ip());
            let port = stack.listen_tcp(address, end.port(), backlog as usize);
            let listening = Listening { port, returned: VecDeque::new(), shown: Vec::new(), last: 0 };
            stream.phase = Phase::Listening(listening);
            Ok(done())
        })
    }

    /// AfdWaitForListen: a connection, and its number.
    pub(crate) fn wait_for_connection(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        if control.output.len() < RECEIVED_CONNECTION_BYTES {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        self.with(|endpoint, stack| {
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            let queued = endpoint.waiting.iter().any(|waiting| matches!(waiting.work, Work::Accept));
            let end = if queued { None } else { stream.show(stack) };
            endpoint.rearm(AFD_EVENT_ACCEPT);
            end_or_wait(endpoint, end, endpoint.non_blocking, request, Work::Accept)
        })
    }

    /// AfdAccept: the connection shown goes to the new socket, which is what the
    /// one that listens is: it waits or not, and has the same `WSAEventSelect`.
    pub(crate) fn accept(&self, control: &Control) -> Result<Completed, NtStatus> {
        let asked = AcceptData::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let file = control.user.device_file(asked.handle)?;
        let new: &dyn Any = file.control();
        let new = new.downcast_ref::<EndpointFile>().ok_or(STATUS_INVALID_HANDLE)?.id;
        self.sockets.with(|state, _| {
            let socket = state.endpoints.get(&new).ok_or(STATUS_INVALID_HANDLE)?;
            if !socket.is_tcp() || socket.stream.is_some() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let (endpoint, stack) = state.endpoint(self.id)?;
            let non_blocking = endpoint.non_blocking;
            let selection = endpoint.selection.as_ref().map(Selection::again);
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            let Phase::Listening(listening) = &mut stream.phase else { return Err(STATUS_INVALID_PARAMETER) };
            let connection = listening.take(asked.sequence).ok_or(STATUS_INVALID_PARAMETER)?;
            stack.set_no_delay_tcp(&connection, stream.no_delay);
            let end = stack.ends_tcp(&connection).map_or(stream.address.end, |(local, _)| local);
            let (shared, no_delay) = (stream.address.shared, stream.no_delay);
            let address = Address { end, shared, bound: false, number: state.number() };
            let (socket, _) = state.endpoint(new)?;
            let phase = Phase::Connected { connection, called: false };
            socket.stream = Some(Stream { phase, no_delay, ..Stream::new(address) });
            socket.non_blocking = non_blocking;
            socket.selection = selection;
            Ok(done())
        })
    }

    /// The program does not take the connection shown: never, or not now.
    pub(crate) fn defer(&self, control: &Control) -> Result<Completed, NtStatus> {
        let asked = DeferData::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let now = self.sockets.now();
        self.sockets.with_poll(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            let Phase::Listening(listening) = &mut stream.phase else { return Err(STATUS_INVALID_PARAMETER) };
            let connection = listening.take(asked.sequence).ok_or(STATUS_INVALID_PARAMETER)?;
            if asked.reject != 0 {
                stack.abort_tcp(connection, now);
            } else {
                listening.returned.push_front(connection);
            }
            Ok(done())
        })
    }

    /// AfdConnectedSocketWriteData. One that does not wait gives what there is room
    /// for.
    pub(crate) fn write(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let (mut send, info) = Send::parse(control, &self.sockets.sending)?;
        self.sockets.with_poll(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            if endpoint.send_closed {
                return Err(STATUS_END_OF_FILE);
            }
            let stream = endpoint.stream.as_ref().ok_or(STATUS_INVALID_CONNECTION)?;
            let immediate = info.immediate(endpoint.non_blocking);
            // Refused before the stack has a part of it, which would leave without
            // the program knowing.
            if !immediate && is_full(endpoint) {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            // Those that wait go first. Before that of ConnectEx leaves, the
            // socket is not connected.
            let queued = stream.is_connected() && endpoint.waiting.iter().any(Waiting::is_send);
            let mut end = if queued { None } else { send.give(stream, stack) };
            if end.is_none() && immediate && send.given > 0 {
                end = Some(send.complete());
            }
            if end.is_none() {
                endpoint.rearm(AFD_EVENT_SEND);
            }
            end_or_wait(endpoint, end, immediate, request, Work::Write(send))
        })
    }

    /// AfdConnectedSocketReadData. The stack then tells the other machine that
    /// there is room again.
    pub(crate) fn read(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let (receive, info) = Receive::parse(control)?;
        self.sockets.with_poll(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            if endpoint.receive_closed {
                return Err(STATUS_END_OF_FILE);
            }
            let stream = endpoint.stream.as_ref().ok_or(STATUS_INVALID_CONNECTION)?;
            let queued = endpoint.waiting.iter().any(|waiting| matches!(waiting.work, Work::Read(_)));
            let end = if queued { None } else { receive.take(stream, stack) };
            endpoint.rearm(AFD_EVENT_RECEIVE);
            let immediate = info.immediate(endpoint.non_blocking);
            end_or_wait(endpoint, end, immediate, request, Work::Read(receive))
        })
    }

    /// AfdDisconnect: `shutdown`, and `closesocket` of a connected socket. It does
    /// not wait for the other machine.
    pub(crate) fn shut_down(&self, control: &Control) -> Result<Completed, NtStatus> {
        let kind = control.input.first_chunk().map(|kind| u32::from_le_bytes(*kind)).ok_or(STATUS_INVALID_PARAMETER)?;
        let now = self.sockets.now();
        self.sockets.with_poll(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            let stream = endpoint.stream.as_mut().ok_or(STATUS_INVALID_CONNECTION)?;
            if !matches!(stream.phase, Phase::Connected { .. } | Phase::Cut) {
                return Err(STATUS_INVALID_CONNECTION);
            }
            if kind & AFD_DISCONNECT_ABORT != 0 {
                stream.cut(stack, now);
            }
            if kind & AFD_DISCONNECT_SEND != 0 && !endpoint.send_closed {
                endpoint.send_closed = true;
                stream.finishing = true;
                stream.finish(&endpoint.waiting, stack);
            }
            endpoint.receive_closed |= kind & AFD_DISCONNECT_RECV != 0;
            Ok(done())
        })
    }

    /// AfdGetSockName: once connected, the address that talks to the other
    /// machine.
    pub(crate) fn stream_name(&self, control: &Control) -> Result<Completed, NtStatus> {
        let end = self.with(|endpoint, stack| {
            let stream = endpoint.stream.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
            let ends = stream.connection().and_then(|connection| stack.ends_tcp(connection));
            Ok(ends.map_or(stream.address.end, |(local, _)| local))
        })?;
        answer(control, &address_info(end))
    }

    /// AfdGetPeerName.
    pub(crate) fn stream_peer(&self, control: &Control) -> Result<Completed, NtStatus> {
        let peer: SocketAddrV4 = self.with(|endpoint, stack| {
            let phase = endpoint.stream.as_ref().map(|stream| &stream.phase);
            let Some(Phase::Connected { connection, .. }) = phase else { return Err(STATUS_INVALID_CONNECTION) };
            stack.ends_tcp(connection).map(|(_, remote)| remote).ok_or(STATUS_INVALID_CONNECTION)
        })?;
        answer(control, &TransportAddress::of(peer))
    }
}
