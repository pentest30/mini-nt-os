//! UDP: the ports that receive, and the datagrams that wait to leave.
//!
//! **Receiving.** Each open port has a socket of `smoltcp`, with room for one
//! datagram, emptied after each frame in a queue of Mino's: a queue whose limit
//! can change, and whose bytes are counted for all the ports together.
//!
//! **Sending.** A socket of `smoltcp` keeps a datagram until it knows the
//! Ethernet address of its next hop, and holds all those behind it: one to a
//! machine that is not there would stop its socket for good. The datagrams
//! therefore wait in one queue of Mino's, and pass one at a time by a socket
//! made for that one ([`Lane`]). Those that wait for a neighbour let the others
//! by, and are lost after [`LIFE`], as when a cable is out.
//!
//! `smoltcp` asks for one address a second, all neighbours together. The
//! datagrams to the one it asked for go behind the others, whose turn comes
//! then.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::{udp, Socket};
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

use crate::wire::Wire;

/// The most data of a datagram: an Ethernet frame of 1 500 bytes, less the IPv4
/// and UDP headers. Mino makes no fragments.
pub const DATAGRAM_BYTES: usize = 1472;
/// What a datagram counts for beside its data, its headers: empty ones too have
/// a limit.
const OVERHEAD: usize = 28;
/// What waits to be read at most, for all the ports together.
const RECEIVED_BYTES: usize = 4 * 1024 * 1024;
/// What waits to leave at most, for all the ports together.
const OUTGOING_BYTES: usize = 1024 * 1024;
/// How long a datagram waits for its next hop to answer (3 s, in 100 ns).
const LIFE: u64 = 30_000_000;
/// The most ports open at once.
const PORTS: usize = 1024;

/// A datagram that arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub from: SocketAddrV4,
    pub data: Vec<u8>,
}

/// An open port: given back once, by [`Stack::close_udp`](crate::Stack::close_udp).
#[derive(Debug, PartialEq, Eq)]
pub struct UdpPort(u32);

/// Why a datagram does not leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// No machine has this address, or no program this port.
    Address,
    /// No route leads to this address.
    Unreachable,
    /// The port is bound to an address that cannot reach this one (127.0.0.1).
    Source,
    /// More than [`DATAGRAM_BYTES`].
    Length,
    /// Too many datagrams wait already.
    Full,
}

struct Port {
    socket: SocketHandle,
    /// The only end it hears, once connected.
    peer: Option<SocketAddrV4>,
    received: VecDeque<Datagram>,
    /// The cost of `received`, and the most it can be.
    held: usize,
    window: usize,
    /// The cost of what it sent that has not left.
    sent: usize,
}

/// A datagram that waits to leave.
struct Outgoing {
    port: u32,
    from: SocketAddrV4,
    to: SocketAddrV4,
    /// The neighbour it goes to first.
    hop: Ipv4Addr,
    data: Vec<u8>,
    /// When it is lost, in 100 ns.
    end: u64,
}

pub(crate) struct Udp {
    /// By their identifier.
    ports: BTreeMap<u32, Port>,
    /// The last port's; an identifier is never given twice.
    last: u32,
    held: usize,
    outgoing: VecDeque<Outgoing>,
    outgoing_bytes: usize,
    lane: Lane,
}

fn cost(data: &[u8]) -> usize {
    data.len() + OVERHEAD
}

pub(crate) fn endpoint(end: SocketAddrV4) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(*end.ip()), end.port())
}

impl Udp {
    pub(crate) fn new() -> Self {
        Self {
            ports: BTreeMap::new(),
            last: 0,
            held: 0,
            outgoing: VecDeque::new(),
            outgoing_bytes: 0,
            lane: Lane { set: SocketSet::new(Vec::new()), socket: Some(Lane::socket()) },
        }
    }

    /// Opens `port` on `address`, or on all of them; `None` if too many are open.
    pub(crate) fn open(
        &mut self,
        sockets: &mut SocketSet<'static>,
        address: Option<Ipv4Addr>,
        port: u16,
        window: usize,
    ) -> Option<UdpPort> {
        if self.ports.len() >= PORTS || port == 0 {
            return None;
        }
        let one = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; DATAGRAM_BYTES]);
        let mut socket = udp::Socket::new(one, udp::PacketBuffer::new(Vec::new(), Vec::new()));
        socket.bind(IpListenEndpoint { addr: address.map(IpAddress::Ipv4), port }).ok()?;
        self.last = self.last.checked_add(1)?;
        let socket = sockets.add(socket);
        let port = Port { socket, peer: None, received: VecDeque::new(), held: 0, window, sent: 0 };
        self.ports.insert(self.last, port);
        Some(UdpPort(self.last))
    }

    /// Closes `port`: what it received is lost, what it sent still leaves.
    pub(crate) fn close(&mut self, sockets: &mut SocketSet<'static>, port: UdpPort) {
        if let Some(port) = self.ports.remove(&port.0) {
            sockets.remove(port.socket);
            self.held -= port.held;
        }
    }

    fn port(&mut self, port: &UdpPort) -> Option<&mut Port> {
        self.ports.get_mut(&port.0)
    }

    pub(crate) fn set_window(&mut self, port: &UdpPort, window: usize) {
        if let Some(port) = self.port(port) {
            port.window = window;
        }
    }

    /// `port` hears only `peer` from now on, or everyone; what waits from others
    /// is lost.
    pub(crate) fn connect(&mut self, port: &UdpPort, peer: Option<SocketAddrV4>) {
        let Some(port) = self.port(port) else { return };
        port.peer = peer;
        let before = port.held;
        port.received.retain(|datagram| peer.is_none_or(|peer| datagram.from == peer));
        port.held = port.received.iter().map(|datagram| cost(&datagram.data)).sum();
        let lost = before - port.held;
        self.held -= lost;
    }

    /// The next datagram of `port`, which `peek` leaves there.
    pub(crate) fn receive(&mut self, port: &UdpPort, peek: bool) -> Option<Datagram> {
        let port = self.port(port)?;
        if peek {
            return port.received.front().cloned();
        }
        let datagram = port.received.pop_front()?;
        port.held -= cost(&datagram.data);
        self.held -= cost(&datagram.data);
        Some(datagram)
    }

    /// The bytes of data that wait in `port`.
    pub(crate) fn waiting(&mut self, port: &UdpPort) -> usize {
        self.port(port).map_or(0, |port| port.received.iter().map(|datagram| datagram.data.len()).sum())
    }

    /// Whether a datagram, which may be empty, waits in `port`.
    pub(crate) fn is_readable(&self, port: &UdpPort) -> bool {
        self.ports.get(&port.0).is_some_and(|port| !port.received.is_empty())
    }

    /// Takes the datagrams of a frame out of the sockets. One that has no room is
    /// lost; an empty queue has room for any.
    pub(crate) fn collect(&mut self, sockets: &mut SocketSet<'static>) {
        for port in self.ports.values_mut() {
            let socket = sockets.get_mut::<udp::Socket>(port.socket);
            while let Ok((data, metadata)) = socket.recv() {
                let IpAddress::Ipv4(address) = metadata.endpoint.addr;
                let from = SocketAddrV4::new(address, metadata.endpoint.port);
                let fits = port.received.is_empty() || port.held + cost(data) <= port.window;
                if !fits || self.held + cost(data) > RECEIVED_BYTES || port.peer.is_some_and(|peer| peer != from) {
                    continue;
                }
                port.held += cost(data);
                self.held += cost(data);
                port.received.push_back(Datagram { from, data: data.into() });
            }
        }
    }

    /// Whether `port`, which may have `window` bytes on their way, can send
    /// `length` more now. One that has none can always.
    pub(crate) fn has_room(&self, port: &UdpPort, length: usize, window: usize) -> bool {
        let sent = self.ports.get(&port.0).map_or(0, |port| port.sent);
        let cost = length + OVERHEAD;
        (sent == 0 || sent + cost <= window) && self.outgoing_bytes + cost <= OUTGOING_BYTES
    }

    /// The datagrams of `port` that have not left.
    pub(crate) fn unsent(&self, port: &UdpPort) -> usize {
        self.outgoing.iter().filter(|datagram| datagram.port == port.0).count()
    }

    /// Queues a datagram, whose `hop` the stack chose.
    pub(crate) fn send(
        &mut self,
        port: &UdpPort,
        (from, to): (SocketAddrV4, SocketAddrV4),
        hop: Ipv4Addr,
        data: Vec<u8>,
        now: u64,
    ) -> Result<(), SendError> {
        if self.outgoing_bytes + cost(&data) > OUTGOING_BYTES {
            return Err(SendError::Full);
        }
        self.outgoing_bytes += cost(&data);
        if let Some(port) = self.port(port) {
            port.sent += cost(&data);
        }
        self.outgoing.push_back(Outgoing { port: port.0, from, to, hop, data, end: now + LIFE });
        Ok(())
    }

    /// Whether datagrams wait to leave.
    pub(crate) fn has_outgoing(&self) -> bool {
        !self.outgoing.is_empty()
    }

    /// Sends what can leave by `wire`, and loses what waited too long.
    pub(crate) fn send_all(&mut self, interface: &mut Interface, wire: &mut Wire, time: Instant, now: u64) {
        let mut silent: Vec<Ipv4Addr> = Vec::new();
        let mut asked = None;
        let mut at = 0;
        while let Some(datagram) = self.outgoing.get(at) {
            let hop = datagram.hop;
            let gone = if now >= datagram.end {
                true
            } else if silent.contains(&hop) || !wire.ready() {
                false
            } else {
                let sent = wire.sent();
                let gone = self.lane.pass(interface, wire, time, datagram);
                if !gone {
                    silent.push(hop);
                    // A frame left all the same: `smoltcp` asked who has `hop`.
                    if wire.sent() != sent {
                        asked = Some(hop);
                    }
                }
                gone
            };
            if gone {
                let datagram = self.outgoing.remove(at).expect("it was there");
                self.outgoing_bytes -= cost(&datagram.data);
                // It may be closed since.
                if let Some(port) = self.ports.get_mut(&datagram.port) {
                    port.sent -= cost(&datagram.data);
                }
            } else {
                at += 1;
            }
        }
        if let Some(hop) = asked {
            let (behind, mut before): (VecDeque<_>, VecDeque<_>) =
                self.outgoing.drain(..).partition(|datagram| datagram.hop == hop);
            before.extend(behind);
            self.outgoing = before;
        }
    }
}

/// The socket by which the datagrams leave, one at a time. It is in its set only
/// while one passes: a set silences for a second a socket whose neighbour did
/// not answer, whatever it sends next.
struct Lane {
    set: SocketSet<'static>,
    socket: Option<udp::Socket<'static>>,
}

impl Lane {
    fn socket() -> udp::Socket<'static> {
        let one = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; DATAGRAM_BYTES]);
        udp::Socket::new(udp::PacketBuffer::new(Vec::new(), Vec::new()), one)
    }

    /// Gives `datagram` to `smoltcp`; whether it left.
    fn pass(&mut self, interface: &mut Interface, wire: &mut Wire, time: Instant, datagram: &Outgoing) -> bool {
        let mut socket = self.socket.take().unwrap_or_else(Self::socket);
        socket.close();
        let from = IpListenEndpoint { addr: Some(IpAddress::Ipv4(*datagram.from.ip())), port: datagram.from.port() };
        let given = socket.bind(from).is_ok() && socket.send_slice(&datagram.data, endpoint(datagram.to)).is_ok();
        let handle = self.set.add(socket);
        interface.poll_egress(time, wire, &mut self.set);
        let Socket::Udp(socket) = self.set.remove(handle) else { return true };
        // One that `smoltcp` refuses is lost: [`Stack::send_udp`] checked it. The
        // buffer holds one datagram: `send_queue`, which counts bytes, would take
        // an empty one that waits for its neighbour for gone.
        let gone = !given || socket.can_send();
        self.socket = Some(socket);
        gone
    }
}
