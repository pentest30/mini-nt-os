//! What a UDP socket does: its address, its peer, its datagrams.
//!
//! What a control names in its caller's memory is read, or probed, before the
//! lock is taken: a page fault may wait. What a receive writes there goes with
//! the end of its request ([`Completed::writes`]).

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::afd::*;
use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_VIOLATION, STATUS_ADDRESS_ALREADY_EXISTS, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_CANT_WAIT, STATUS_END_OF_FILE, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_ADDRESS,
    STATUS_INVALID_CONNECTION, STATUS_INVALID_PARAMETER, STATUS_NETWORK_UNREACHABLE, STATUS_NOT_IMPLEMENTED,
    STATUS_PROTOCOL_NOT_SUPPORTED, STATUS_SUCCESS,
};
use abi::tdi::{address_info, sockaddr, TransportAddress, SOCKADDR_BYTES, TRANSPORT_ADDRESS_BYTES};
use io_manager::device_file::Control;
use io_manager::request::{Completed, Io, Request, UserWrite};
use net::{Datagram, Ipv4Addr, SendError, SocketAddrV4, Stack, UdpPort, DATAGRAM_BYTES};

use crate::endpoint::{answer, done, Endpoint, EndpointFile, Waiting, Work};
use crate::sockets::State;

/// The ports that AFD chooses among (RFC 6335), and how many they are.
const FIRST_FREE_PORT: u16 = 49152;
const FREE_PORTS: u16 = u16::MAX - FIRST_FREE_PORT + 1;
/// The most requests that wait on a socket: each keeps its data in the kernel.
const WAITING: usize = 1024;
/// The most buffers of one call.
const BUFFERS: u32 = 1024;
/// The most that one receive takes: past the longest datagram there can be.
const LARGEST_RECEIVE: usize = 64 * 1024;

/// The address of a socket.
pub(crate) struct Bound {
    pub(crate) port: UdpPort,
    /// 0.0.0.0: all the addresses of the machine.
    end: SocketAddrV4,
    /// SO_REUSEADDR: another socket that has it too can take the same address.
    shared: bool,
    /// Its rank among the addresses given.
    pub(crate) number: u32,
    /// The peer of `connect`, and the address of the machine that talks to it.
    peer: Option<(SocketAddrV4, Ipv4Addr)>,
}

/// The end that `address` names, if it is an IPv4 one.
fn ip(address: Option<TransportAddress>) -> Result<SocketAddrV4, NtStatus> {
    match address.ok_or(STATUS_INVALID_PARAMETER)? {
        TransportAddress::Ip(end) => Ok(end),
        TransportAddress::Other(_) => Err(STATUS_PROTOCOL_NOT_SUPPORTED),
    }
}

impl State {
    /// Whether another socket has `end`, or a part of it, for itself.
    fn is_taken(&self, end: SocketAddrV4, shared: bool) -> bool {
        self.endpoints.values().filter_map(|endpoint| endpoint.bound.as_ref()).any(|bound| {
            let everywhere = bound.end.ip().is_unspecified() || end.ip().is_unspecified();
            bound.end.port() == end.port() && (everywhere || bound.end.ip() == end.ip()) && !(shared && bound.shared)
        })
    }

    /// `address` with a port that no socket has there.
    fn choose(&mut self, address: Ipv4Addr, now: u64) -> Option<SocketAddrV4> {
        let start = (self.random(now) >> 48) as u16 % FREE_PORTS;
        (0..FREE_PORTS)
            .map(|step| SocketAddrV4::new(address, FIRST_FREE_PORT + (start + step) % FREE_PORTS))
            .find(|&end| !self.is_taken(end, false))
    }
}

/// The buffers of a call, read from its caller.
fn buffers(control: &Control, info: &TransferInfo) -> Result<Vec<WsaBuffer>, NtStatus> {
    if info.buffers > BUFFERS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = control.user.read(info.array, info.buffers as usize * WsaBuffer::BYTES)?;
    Ok(WsaBuffer::all(&bytes).collect())
}

/// A receive: where its datagram goes.
pub(crate) struct Receive {
    buffers: Vec<WsaBuffer>,
    /// The datagram stays for the next one.
    peek: bool,
    /// Where the sender's `sockaddr` goes, and its length.
    from: Option<(u32, u32)>,
}

impl Receive {
    /// The receive that `control` asks for, and the call's own words, whose
    /// flags say whether it waits.
    fn parse(control: &Control) -> Result<(Self, TransferInfo), NtStatus> {
        let (info, from) = if control.code == IOCTL_AFD_RECV_DATAGRAM {
            let asked = ReceiveDatagram::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
            let wanted = asked.address != 0 && asked.address_length != 0;
            (asked.info, wanted.then_some((asked.address, asked.address_length)))
        } else {
            (TransferInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?, None)
        };
        // UDP has no out-of-band data.
        if info.tdi_flags & TDI_RECEIVE_EXPEDITED != 0 {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let mut buffers = buffers(control, &info)?;
        let mut room = LARGEST_RECEIVE;
        for buffer in &mut buffers {
            buffer.length = buffer.length.min(room as u32);
            room -= buffer.length as usize;
            control.user.probe(buffer.address, buffer.length as usize)?;
        }
        if let Some((address, length)) = from {
            let given = control.user.read(length, 4)?;
            if u32::from_le_bytes([given[0], given[1], given[2], given[3]]) < SOCKADDR_BYTES as u32 {
                // WSAEFAULT.
                return Err(STATUS_ACCESS_VIOLATION);
            }
            control.user.probe(address, SOCKADDR_BYTES)?;
        }
        Ok((Self { buffers, peek: info.tdi_flags & TDI_RECEIVE_PEEK != 0, from }, info))
    }

    /// The end of the receive, if a datagram is there for it.
    pub(crate) fn take(&self, stack: &mut Stack, bound: &Bound) -> Option<Completed> {
        let datagram = if self.peek { stack.peek_udp(&bound.port) } else { stack.receive_udp(&bound.port) };
        datagram.map(|datagram| self.complete(&datagram))
    }

    /// `datagram` spread over the buffers. What does not fit is lost, and said to
    /// be (WSAEMSGSIZE).
    fn complete(&self, datagram: &Datagram) -> Completed {
        let mut rest = &datagram.data[..];
        let mut writes = Vec::new();
        for buffer in &self.buffers {
            let (bytes, after) = rest.split_at(rest.len().min(buffer.length as usize));
            if !bytes.is_empty() {
                writes.push(UserWrite { address: buffer.address, bytes: bytes.into() });
            }
            rest = after;
        }
        if let Some((address, length)) = self.from {
            writes.push(UserWrite { address, bytes: sockaddr(datagram.from).into() });
            writes.push(UserWrite { address: length, bytes: (SOCKADDR_BYTES as u32).to_le_bytes().into() });
        }
        let status = if rest.is_empty() { STATUS_SUCCESS } else { STATUS_BUFFER_OVERFLOW };
        let information = (datagram.data.len() - rest.len()) as u32;
        Completed { writes, ..Completed::status(status, information) }
    }
}

/// A send: a datagram, and where it goes (`None`: to the peer).
pub(crate) struct Send {
    data: Vec<u8>,
    to: Option<SocketAddrV4>,
}

impl Send {
    fn parse(control: &Control) -> Result<(Self, TransferInfo), NtStatus> {
        let (info, to) = if control.code == IOCTL_AFD_SEND_DATAGRAM {
            let asked = SendDatagram::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
            let length = (asked.address_length as usize).min(TRANSPORT_ADDRESS_BYTES);
            let address = control.user.read(asked.address, length)?;
            (asked.info, Some(ip(TransportAddress::parse(&address))?))
        } else {
            (TransferInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?, None)
        };
        if info.tdi_flags & TDI_SEND_EXPEDITED != 0 {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let buffers = buffers(control, &info)?;
        // Before anything is read: Mino makes no fragments (WSAEMSGSIZE).
        let length = buffers.iter().fold(0usize, |sum, buffer| sum.saturating_add(buffer.length as usize));
        if length > DATAGRAM_BYTES {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let mut data = Vec::with_capacity(length);
        for buffer in &buffers {
            data.extend(control.user.read(buffer.address, buffer.length as usize)?);
        }
        Ok((Self { data, to }, info))
    }

    /// Gives the datagram to the stack: the end of the send, or `None` if there
    /// is no room for it among those that wait to leave.
    pub(crate) fn give(&self, stack: &mut Stack, bound: &Bound, window: u32, now: u64) -> Option<Completed> {
        if !stack.has_room_udp(&bound.port, self.data.len(), window as usize) {
            return None;
        }
        let Some(to) = self.to.or(bound.peer.map(|(peer, _)| peer)) else {
            return Some(Completed::status(STATUS_INVALID_CONNECTION, 0));
        };
        let length = self.data.len() as u32;
        let status = match stack.send_udp(&bound.port, bound.end, to, self.data.clone(), now) {
            Ok(()) => return Some(Completed::status(STATUS_SUCCESS, length)),
            Err(SendError::Full) => return None,
            Err(SendError::Address | SendError::Source) => STATUS_INVALID_ADDRESS,
            Err(SendError::Unreachable) => STATUS_NETWORK_UNREACHABLE,
            Err(SendError::Length) => STATUS_BUFFER_TOO_SMALL,
        };
        Some(Completed::status(status, 0))
    }
}

/// What a call does that can wait: its end, or its place among those that wait.
fn end_or_wait(
    endpoint: &mut Endpoint,
    end: Option<Completed>,
    immediate: bool,
    request: &Arc<Request>,
    work: Work,
) -> Result<Io, NtStatus> {
    match end {
        // An error found at once is the call's own.
        Some(completed) if completed.status.0 >> 30 == 3 => Err(completed.status),
        Some(completed) => Ok(Io::Done(completed)),
        None if immediate => Err(STATUS_CANT_WAIT),
        None if endpoint.waiting.len() >= WAITING => Err(STATUS_INSUFFICIENT_RESOURCES),
        None => {
            endpoint.waiting.push_back(Waiting { request: request.clone(), work });
            Ok(Io::Pending)
        }
    }
}

impl EndpointFile {
    /// AfdBindSocket. The status block says 0: `msafd` takes what it says for the
    /// handle of a TDI address, which it closes with the socket.
    pub(crate) fn bind(&self, control: &Control) -> Result<Completed, NtStatus> {
        let data = BindData::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let end = ip(Some(data.address))?;
        let shared = data.share == AFD_SHARE_REUSE;
        let now = self.sockets.now();
        self.sockets.with(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            let window = endpoint.receive_window as usize;
            if endpoint.bound.is_some() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if !end.ip().is_unspecified() && !stack.owns(*end.ip()) {
                return Err(STATUS_INVALID_ADDRESS);
            }
            let end = match end.port() {
                0 => state.choose(*end.ip(), now).ok_or(STATUS_INSUFFICIENT_RESOURCES)?,
                _ if state.is_taken(end, shared) => return Err(STATUS_ADDRESS_ALREADY_EXISTS),
                _ => end,
            };
            let address = (!end.ip().is_unspecified()).then_some(*end.ip());
            let port = state.stack.open_udp(address, end.port(), window).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            state.bindings = state.bindings.wrapping_add(1);
            let bound = Bound { port, end, shared, number: state.bindings, peer: None };
            state.endpoint(self.id)?.0.bound = Some(bound);
            Ok(done())
        })
    }

    /// `connect`: the peer that `send` sends to, and the only one heard from now
    /// on. 0.0.0.0, or the port 0: no peer any more. Nothing leaves.
    pub(crate) fn connect(&self, control: &Control) -> Result<Completed, NtStatus> {
        let to = ip(connect_address(control.input))?;
        self.with(|endpoint, stack| {
            let bound = endpoint.bound.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
            bound.peer = if to.ip().is_unspecified() || to.port() == 0 {
                None
            } else {
                let source = stack.source_for(*to.ip()).ok_or(STATUS_NETWORK_UNREACHABLE)?;
                if bound.end.ip().is_loopback() && !stack.owns(*to.ip()) {
                    return Err(STATUS_INVALID_ADDRESS);
                }
                Some((to, source))
            };
            stack.connect_udp(&bound.port, bound.peer.map(|(peer, _)| peer));
            Ok(done())
        })
    }

    /// AfdPacketSocketWriteData, and `send` on a connected socket. Done as soon as
    /// the stack has the datagram.
    pub(crate) fn send(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let (send, info) = Send::parse(control)?;
        let now = self.sockets.now();
        self.sockets.with_poll(|state| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            if endpoint.send_closed {
                return Err(STATUS_END_OF_FILE);
            }
            let bound = endpoint.bound.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
            // Those that wait go first.
            let queued = endpoint.waiting.iter().any(|waiting| matches!(waiting.work, Work::Send(_)));
            let end = if queued { None } else { send.give(stack, bound, endpoint.send_window, now) };
            if end.is_none() {
                endpoint.rearm(AFD_EVENT_SEND);
            }
            let immediate = info.immediate(endpoint.non_blocking);
            end_or_wait(endpoint, end, immediate, request, Work::Send(send))
        })
    }

    /// AfdPacketSocketReadData, and `recv`.
    pub(crate) fn receive(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let (receive, info) = Receive::parse(control)?;
        self.with(|endpoint, stack| {
            if endpoint.receive_closed {
                return Err(STATUS_END_OF_FILE);
            }
            let bound = endpoint.bound.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
            let queued = endpoint.waiting.iter().any(|waiting| matches!(waiting.work, Work::Receive(_)));
            let end = if queued { None } else { receive.take(stack, bound) };
            endpoint.rearm(AFD_EVENT_RECEIVE);
            let immediate = info.immediate(endpoint.non_blocking);
            end_or_wait(endpoint, end, immediate, request, Work::Receive(receive))
        })
    }

    /// AfdDisconnect: `shutdown`, and `closesocket` of a connected socket.
    /// Nothing goes to the peer: UDP has nothing to say to it.
    pub(crate) fn disconnect(&self, control: &Control) -> Result<Completed, NtStatus> {
        let kind = control.input.first_chunk().map(|kind| u32::from_le_bytes(*kind)).ok_or(STATUS_INVALID_PARAMETER)?;
        self.sockets.with(|state, deferred| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            endpoint.send_closed |= kind & AFD_DISCONNECT_SEND != 0;
            endpoint.receive_closed |= kind & (AFD_DISCONNECT_RECV | AFD_DISCONNECT_ABORT) != 0;
            if kind & AFD_DISCONNECT_DATAGRAM != 0 {
                if let Some(bound) = &mut endpoint.bound {
                    bound.peer = None;
                    stack.connect_udp(&bound.port, None);
                }
            }
            for waiting in core::mem::take(&mut endpoint.waiting) {
                let closed = match waiting.work {
                    Work::Receive(_) => endpoint.receive_closed,
                    Work::Send(_) => endpoint.send_closed,
                };
                if closed {
                    deferred.finish_status(waiting.request, STATUS_END_OF_FILE, 0);
                } else {
                    endpoint.waiting.push_back(waiting);
                }
            }
            Ok(done())
        })
    }

    /// AfdGetSockName: once connected, the address that talks to the peer.
    pub(crate) fn name(&self, control: &Control) -> Result<Completed, NtStatus> {
        let end = self.with(|endpoint, _| {
            let bound = endpoint.bound.as_ref().ok_or(STATUS_INVALID_PARAMETER)?;
            Ok(match bound.peer {
                Some((_, source)) if bound.end.ip().is_unspecified() => SocketAddrV4::new(source, bound.end.port()),
                _ => bound.end,
            })
        })?;
        answer(control, &address_info(end))
    }

    /// AfdGetPeerName.
    pub(crate) fn peer_name(&self, control: &Control) -> Result<Completed, NtStatus> {
        let peer = self.with(|endpoint, _| Ok(endpoint.bound.as_ref().and_then(|bound| bound.peer)))?;
        let (peer, _) = peer.ok_or(STATUS_INVALID_CONNECTION)?;
        answer(control, &TransportAddress::of(peer))
    }
}
