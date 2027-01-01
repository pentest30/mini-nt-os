//! The TCP/IP stack: one interface, its addresses, its sockets, moved forward
//! by [`Stack::poll`].

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::icmp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, Ipv4Cidr};

use crate::tcp::{asked, ConnectError, Tcp, TcpConnection, TcpListener, TcpState};
use crate::udp::{Datagram, SendError, Udp, UdpPort, DATAGRAM_BYTES};
use crate::wire::{Link, MacAddress, Traffic, Wire};

/// 127.0.0.1/8, which every stack has.
const LOOPBACK: (Ipv4Addr, u8) = (Ipv4Addr::LOCALHOST, 8);
/// The Ethernet address of a stack without a card: a locally administered one,
/// that no card has.
const NO_CARD: MacAddress = [0x02, 0, 0, 0, 0, 1];

/// Frames that one [`Stack::poll`] receives at most: its caller holds the
/// stack, and a neighbour may send without end.
const FRAMES_PER_POLL: usize = 64;
/// How many frames each socket sends at most in one [`Stack::poll`].
const SENDS_PER_POLL: usize = 16;

/// How long a stack that has something to send, and no room on its card, waits
/// before trying again (1 ms, in 100 ns).
const RETRY: u64 = 10_000;

/// How often the stack hears its own addresses ([`Wire::introduce`]), when it
/// is polled: well before it forgets them (60 s), and soon again if a
/// neighbour filled its table with others (1 s, in 100 ns).
const INTRODUCTION: u64 = 10_000_000;

/// How often the stack tries again the datagrams whose next hop has not answered
/// (250 ms, in 100 ns).
const NEIGHBOUR: u64 = 2_500_000;

/// How long an address that is taken away serves what was open (2 s, in 100 ns):
/// ReactOS's DHCP client takes it away and gives it back when it renews its lease.
const FAREWELL: u64 = 20_000_000;

/// The identifier of Mino's echo requests, and how many of them, or of their
/// replies, wait at most.
const ECHO_IDENTIFIER: u16 = 0x4D4E;
const ECHOES: usize = 8;
/// The most data that an echo request carries here (the usual 1 500 bytes of an
/// Ethernet frame, less the IPv4 and ICMP headers).
pub const ECHO_DATA_BYTES: usize = 1472;
/// The ICMP header of an echo.
const ECHO_HEADER: usize = 8;

/// When to call [`Stack::poll`] again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// At once: frames may still wait.
    Now,
    /// At this time (100 ns, the clock given to `poll`), or before if a frame
    /// arrives or something is asked of the stack.
    At(u64),
    /// When a frame arrives or something is asked of the stack.
    Idle,
}

/// Why [`Stack::set_address`] refused its addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Not one that a machine can have: 0.0.0.0, a loopback, multicast or
    /// broadcast address, or the network's own.
    Address,
    /// Not from 1 to 32 bits.
    Prefix,
    /// The gateway is not a machine of the address's own network.
    Gateway,
}

/// The card of a stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardState {
    pub address: MacAddress,
    /// In bits a second; `None` when its cable is out.
    pub speed: Option<u64>,
    pub sent: Traffic,
    pub received: Traffic,
}

/// Why [`Stack::send_echo`] sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoError {
    /// No machine has this address.
    Address,
    /// More than [`ECHO_DATA_BYTES`].
    Length,
    /// Too many requests wait already.
    Full,
}

/// The reply to an echo request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Echo {
    pub from: Ipv4Addr,
    pub sequence: u16,
    pub data: Vec<u8>,
}

pub struct Stack {
    wire: Wire,
    interface: Interface,
    sockets: SocketSet<'static>,
    echo: SocketHandle,
    udp: Udp,
    tcp: Tcp,
    /// The address on the card's network, its prefix, and the gateway.
    network: Option<(Ipv4Cidr, Option<Ipv4Addr>)>,
    /// When the address that was taken away is lost for good, in 100 ns: until
    /// then it is there, for what was open only.
    farewell: Option<u64>,
    /// When its own addresses are due again, in 100 ns.
    introduction: u64,
}

/// The clock of `smoltcp`, from a time in 100 ns.
fn instant(time: u64) -> Instant {
    Instant::from_micros((time / 10) as i64)
}

/// Whether a machine of any network can have `address`.
fn is_a_machine(address: Ipv4Addr) -> bool {
    !(address.is_unspecified() || address.is_multicast() || address.is_broadcast())
}

/// Whether a machine of `network` can have `address`.
fn is_of(network: Ipv4Cidr, address: Ipv4Addr) -> bool {
    // A network of one or two addresses (/32, /31) has none to spare.
    let reserved = [Some(network.network().address()), network.broadcast()];
    is_a_machine(address)
        && !address.is_loopback()
        && network.contains_addr(&address)
        && (network.prefix_len() > 30 || !reserved.contains(&Some(address)))
}

/// A socket for Mino's echo requests and their replies.
fn echo_socket() -> icmp::Socket<'static> {
    let buffer = || {
        let bytes = ECHOES * (ECHO_HEADER + ECHO_DATA_BYTES);
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; ECHOES], vec![0; bytes])
    };
    let mut socket = icmp::Socket::new(buffer(), buffer());
    socket.bind(icmp::Endpoint::Ident(ECHO_IDENTIFIER)).expect("a new socket, a valid endpoint");
    socket
}

impl Stack {
    /// A stack on `link`, or with the local loop only, without an address but
    /// 127.0.0.1. `seed` starts its random numbers: two boots must not give the
    /// same. `now` is in 100 ns.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (it allocates), as every method.
    ///
    /// # Panics
    /// If the card's address is a group's.
    pub fn new(link: Option<Box<dyn Link>>, seed: u64, now: u64) -> Self {
        let address = link.as_ref().map_or(NO_CARD, |link| link.address());
        let mut wire = Wire::new(link, address);
        let mut config = Config::new(EthernetAddress(address).into());
        config.random_seed = seed;
        let interface = Interface::new(config, &mut wire, instant(now));
        let mut sockets = SocketSet::new(Vec::new());
        let echo = sockets.add(echo_socket());
        let (udp, tcp) = (Udp::new(), Tcp::new());
        let mut stack =
            Self { wire, interface, sockets, echo, udp, tcp, network: None, farewell: None, introduction: 0 };
        stack.install(&[LOOPBACK]);
        stack
    }

    /// Gives the stack another card than the one it had, if it had one, and without an
    /// address: what was open by the old one is cut. 127.0.0.1 goes on, but the frames
    /// that were on their way there are lost, as a network may lose them. Its caller
    /// polls it after this.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    ///
    /// # Panics
    /// If the card's address is a group's.
    pub fn plug(&mut self, link: Box<dyn Link>) {
        self.interface.set_hardware_addr(EthernetAddress(link.address()).into());
        self.wire.plug(link);
        self.unplug();
    }

    /// The network of the card is gone: so is the address, at once, for a card that
    /// comes back may be on another network ([`Stack::remove_address`] is for one that
    /// stays). The card itself stays, as one whose cable is out: it says so
    /// ([`Link::speed`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn unplug(&mut self) {
        (self.network, self.farewell) = (None, None);
        self.wire.set_named(false);
        self.route_by(None);
        self.install(&[LOOPBACK]);
    }

    /// Gives the stack exactly these addresses, and 127.0.0.1's frames to the
    /// loop. The first is the source of what goes out by the gateway.
    fn install(&mut self, addresses: &[(Ipv4Addr, u8)]) {
        self.interface.update_ip_addrs(|list| {
            list.clear();
            for &(address, prefix) in addresses {
                list.push(IpCidr::Ipv4(Ipv4Cidr::new(address, prefix))).expect("two addresses at most");
            }
        });
        self.wire.set_own(addresses.iter().map(|&(address, _)| address).collect());
        self.tcp.lose_addresses(&mut self.sockets, |address| self.wire.owns(address));
        // `update_ip_addrs` emptied the table of neighbours.
        self.introduction = 0;
    }

    /// Gives the stack its address on the card's network, and the gateway to
    /// the others; what it had is forgotten.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn set_address(
        &mut self,
        address: Ipv4Addr,
        prefix: u8,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), AddressError> {
        if !(1..=32).contains(&prefix) {
            return Err(AddressError::Prefix);
        }
        let network = Ipv4Cidr::new(address, prefix);
        if !is_of(network, address) {
            return Err(AddressError::Address);
        }
        if gateway.is_some_and(|gateway| gateway == address || !is_of(network, gateway)) {
            return Err(AddressError::Gateway);
        }
        self.install(&[(address, prefix), LOOPBACK]);
        self.network = Some((network, None));
        self.farewell = None;
        self.wire.set_named(true);
        self.route_by(gateway);
        Ok(())
    }

    /// What is not for the network goes by `gateway`, one of its machines.
    fn route_by(&mut self, gateway: Option<Ipv4Addr>) {
        let routes = self.interface.routes_mut();
        routes.remove_default_ipv4_route();
        if let Some(gateway) = gateway {
            routes.add_default_ipv4_route(gateway).expect("the only route");
        }
        if let Some((_, old)) = &mut self.network {
            *old = gateway;
        }
    }

    /// Changes the gateway only, or takes it away. A new one is asked for at once:
    /// the first connection does not wait for its answer.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn set_gateway(&mut self, gateway: Option<Ipv4Addr>) -> Result<(), AddressError> {
        let reaches =
            |gateway| self.network.is_some_and(|(network, _)| gateway != network.address() && is_of(network, gateway));
        if !gateway.is_none_or(reaches) {
            return Err(AddressError::Gateway);
        }
        self.route_by(gateway);
        if let (Some((network, _)), Some(gateway)) = (self.network, gateway) {
            self.wire.call(network.address(), gateway);
        }
        Ok(())
    }

    /// Takes the address of the card away, and the gateway. What was open goes on
    /// for 2 s, and longer if the same address comes back in that time. `now` is
    /// the clock of [`Stack::poll`], to call after this.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn remove_address(&mut self, now: u64) {
        if self.network.take().is_some() {
            self.farewell = Some(now + FAREWELL);
            self.wire.set_named(false);
        }
    }

    /// The address of the card, and the bits of its network.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn network(&self) -> Option<(Ipv4Addr, u8)> {
        self.network.map(|(network, _)| (network.address(), network.prefix_len()))
    }

    /// The machine by which the others are reached.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.network?.1
    }

    /// The machines of the card's network that told Mino their Ethernet address
    /// since it has its own, the last heard at the end; those of long ago too.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn neighbours(&self) -> impl Iterator<Item = (Ipv4Addr, MacAddress)> + '_ {
        self.wire.heard().filter(|&(address, _)| self.network.is_some_and(|(network, _)| is_of(network, address)))
    }

    /// The card, or `None` without one.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn card(&self) -> Option<CardState> {
        let (speed, sent, received) = self.wire.card()?;
        Some(CardState { address: self.wire.address(), speed, sent, received })
    }

    /// Receives the frames that wait, [`FRAMES_PER_POLL`] at most, and sends
    /// what the sockets have to send. `now` is in 100 ns and never goes back.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Does not wait.
    pub fn poll(&mut self, now: u64) -> Next {
        let time = instant(now);
        self.wire.set_time(now);
        self.interface.poll_maintenance(time);
        if self.farewell.is_some_and(|end| now >= end) {
            self.farewell = None;
            self.route_by(None);
            self.install(&[LOOPBACK]);
        }
        if now >= self.introduction && self.wire.introduce() {
            self.introduction = now + INTRODUCTION;
        }
        let mut received = 0;
        while received < FRAMES_PER_POLL {
            let Some(frame) = self.wire.look() else { break };
            self.tcp.hear_caller(&self.sockets, frame);
            if let Some((local, remote)) = asked(frame).filter(|(local, _)| self.wire.owns(*local.ip())) {
                self.tcp.open_door(&mut self.sockets, local, remote);
            }
            let result = self.interface.poll_ingress_single(time, &mut self.wire, &mut self.sockets);
            self.tcp.close_door(&mut self.sockets, now);
            if result == PollIngressSingleResult::SocketStateChanged {
                self.udp.collect(&mut self.sockets);
            }
            received += 1;
        }
        self.tcp.update(&mut self.sockets, now);
        self.udp.send_all(&mut self.interface, &mut self.wire, time, now);
        self.ask_for_neighbours();
        // One frame of each socket at a time.
        for _ in 0..SENDS_PER_POLL {
            let result = self.interface.poll_egress(time, &mut self.wire, &mut self.sockets);
            if result == PollResult::None || !self.wire.ready() {
                break;
            }
        }
        self.tcp.expire(&mut self.sockets);
        if received == FRAMES_PER_POLL || self.wire.holds_local_frames() {
            return Next::Now;
        }
        if !self.wire.ready() {
            return Next::At(now + RETRY);
        }
        let retry = self.udp.has_outgoing().then_some(now + NEIGHBOUR);
        let end = self.tcp.next();
        let own = [retry, end, self.farewell].into_iter().flatten();
        match self.interface.poll_at(time, &self.sockets) {
            Some(due) if due <= time => Next::Now,
            due => match due.map(|due| due.total_micros() as u64 * 10).into_iter().chain(own).min() {
                Some(due) => Next::At(due),
                None => Next::Idle,
            },
        }
    }

    /// Asks for the neighbours that the connections go by, and those that the
    /// datagrams which could not leave wait for, each in its own time: `smoltcp`
    /// asks for one a second, whoever it is.
    fn ask_for_neighbours(&mut self) {
        let Some((network, _)) = self.network else { return };
        let ways = self.tcp.remotes().filter_map(|to| self.way_to(to));
        let hops = ways.map(|(_, hop)| hop).chain(self.udp.hops());
        let neighbours = hops.filter(|&hop| !self.wire.owns(hop) && !self.is_shared(hop)).collect();
        self.wire.ask(network.address(), &neighbours);
    }

    /// The connections that the stack holds, whoever's they are.
    #[cfg(test)]
    pub(crate) fn connections(&self) -> usize {
        self.tcp.count()
    }

    /// Whether `address` is one of the stack's own.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn owns(&self, address: Ipv4Addr) -> bool {
        address == LOOPBACK.0 || self.network().is_some_and(|(own, _)| own == address)
    }

    /// Whether every machine of a network hears `address`: a broadcast or a
    /// multicast one.
    fn is_shared(&self, address: Ipv4Addr) -> bool {
        address.is_multicast()
            || address.is_broadcast()
            || self.network.is_some_and(|(network, _)| network.broadcast() == Some(address))
    }

    /// How a packet reaches `to`: the address of Mino's that it leaves by, and
    /// the neighbour it goes to first. `None` if no route leads there.
    fn way_to(&self, to: Ipv4Addr) -> Option<(Ipv4Addr, Ipv4Addr)> {
        if self.owns(to) {
            return Some((to, to));
        }
        if self.network.is_none() && to.is_broadcast() && self.wire.card().is_some() {
            // It asks everyone for an address, from none.
            return Some((Ipv4Addr::UNSPECIFIED, to));
        }
        let (network, gateway) = self.network?;
        if to.is_loopback() {
            return None;
        }
        if self.is_shared(to) || network.contains_addr(&to) {
            return Some((network.address(), to));
        }
        Some((network.address(), gateway?))
    }

    /// The address of Mino's by which it talks to `to`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn source_for(&self, to: Ipv4Addr) -> Option<Ipv4Addr> {
        self.way_to(to).map(|(source, _)| source)
    }

    /// Opens a UDP port, not 0, on `address`, one of the stack's own, or on all
    /// of them. It keeps `window` bytes of what arrives, headers included, and at
    /// least one datagram. The caller opens an address and a port once: of two,
    /// the first hears everything. `None` if too many are open.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn open_udp(&mut self, address: Option<Ipv4Addr>, port: u16, window: usize) -> Option<UdpPort> {
        self.udp.open(&mut self.sockets, address, port, window)
    }

    /// Closes `port`. What it received is lost; what it sent still leaves.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn close_udp(&mut self, port: UdpPort) {
        self.udp.close(&mut self.sockets, port);
    }

    /// Changes how much `port` keeps; what it has stays.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn set_udp_window(&mut self, port: &UdpPort, window: usize) {
        self.udp.set_window(port, window);
    }

    /// From now on, `port` hears `peer` only, or everyone; what waits from others
    /// is lost.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn connect_udp(&mut self, port: &UdpPort, peer: Option<SocketAddrV4>) {
        self.udp.connect(port, peer);
    }

    /// The next datagram that `port` received, or `None` when none waits.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn receive_udp(&mut self, port: &UdpPort) -> Option<Datagram> {
        self.udp.receive(port, false)
    }

    /// A copy of the next datagram that `port` received, which stays there.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn peek_udp(&mut self, port: &UdpPort) -> Option<Datagram> {
        self.udp.receive(port, true)
    }

    /// The bytes of data that wait in `port`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn received_udp(&mut self, port: &UdpPort) -> usize {
        self.udp.waiting(port)
    }

    /// The datagrams of `port` that have not left yet.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn unsent_udp(&self, port: &UdpPort) -> usize {
        self.udp.unsent(port)
    }

    /// Whether `port`, which may have `window` bytes on their way, headers
    /// included, can send `length` more now. One that has none on their way can.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn has_room_udp(&self, port: &UdpPort, length: usize, window: usize) -> bool {
        self.udp.has_room(port, length, window)
    }

    /// Whether a datagram, which may be empty, waits in `port`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn is_readable_udp(&self, port: &UdpPort) -> bool {
        self.udp.is_readable(port)
    }

    /// Whether something from `from`, 0.0.0.0 if any address will do, can go to
    /// `to`: its two ends, and its next hop.
    fn route(
        &self,
        from: SocketAddrV4,
        to: SocketAddrV4,
    ) -> Result<((SocketAddrV4, SocketAddrV4), Ipv4Addr), SendError> {
        if to.ip().is_unspecified() || to.port() == 0 || from.port() == 0 {
            return Err(SendError::Address);
        }
        let (source, hop) = self.way_to(*to.ip()).ok_or(SendError::Unreachable)?;
        let bound = *from.ip();
        if bound.is_loopback() && !self.wire.owns(*to.ip()) {
            return Err(SendError::Source);
        }
        let source = if bound.is_unspecified() { source } else { bound };
        Ok(((SocketAddrV4::new(source, from.port()), to), hop))
    }

    /// Sends `data` from `port`, bound to `from` (0.0.0.0: any address will do),
    /// to `to`, by the next [`Stack::poll`] that can; `now` is its clock. It is
    /// lost if its next hop does not answer in 3 s.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn send_udp(
        &mut self,
        port: &UdpPort,
        from: SocketAddrV4,
        to: SocketAddrV4,
        data: Vec<u8>,
        now: u64,
    ) -> Result<(), SendError> {
        if data.len() > DATAGRAM_BYTES {
            return Err(SendError::Length);
        }
        let (ends, hop) = self.route(from, to)?;
        self.udp.send(port, ends, hop, data, now)
    }

    /// Asks `to` for a connection from `from` (0.0.0.0: any address will do), by
    /// the next [`Stack::poll`]; `now` is its clock. It is
    /// [`TcpState::Connecting`] until the other machine answers, or for 21 s.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn connect_tcp(
        &mut self,
        from: SocketAddrV4,
        to: SocketAddrV4,
        now: u64,
    ) -> Result<TcpConnection, ConnectError> {
        if self.is_shared(*to.ip()) {
            return Err(ConnectError::Address);
        }
        let (ends, _) = self.route(from, to).map_err(|error| match error {
            SendError::Unreachable => ConnectError::Unreachable,
            SendError::Source => ConnectError::Source,
            _ => ConnectError::Address,
        })?;
        // To itself: the two would never agree on who called.
        if ends.0 == ends.1 {
            return Err(ConnectError::Address);
        }
        self.tcp.connect(&mut self.sockets, &mut self.interface, ends, now)
    }

    /// Listens on a TCP port, not 0, of `address`, one of the stack's own, or of
    /// all of them. `backlog` connections, from 1 to 200, wait there to be
    /// accepted; the next ones are refused. The caller listens on an address and
    /// a port once: of two, one has them all.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn listen_tcp(&mut self, address: Option<Ipv4Addr>, port: u16, backlog: usize) -> TcpListener {
        self.tcp.listen(address, port, backlog)
    }

    /// Whether a connection has `port` on Mino's side, be it one that ends after
    /// [`Stack::close_tcp`].
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn holds_tcp(&self, port: u16) -> bool {
        self.tcp.holds(port)
    }

    /// Whether a connection waits to be accepted.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn has_ready_tcp(&self, listener: &TcpListener) -> bool {
        self.tcp.has_ready(listener)
    }

    /// The oldest connection that waits to be accepted: the caller's from now on.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn accept_tcp(&mut self, listener: &TcpListener) -> Option<TcpConnection> {
        self.tcp.accept(listener)
    }

    /// Stops listening. The connections that wait to be accepted are reset.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn close_listener(&mut self, listener: TcpListener, now: u64) {
        self.tcp.close_listener(&mut self.sockets, listener, now);
    }

    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn state_tcp(&self, connection: &TcpConnection) -> TcpState {
        self.tcp.state(connection)
    }

    /// Mino's end of the connection, and the other's.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn ends_tcp(&self, connection: &TcpConnection) -> Option<(SocketAddrV4, SocketAddrV4)> {
        self.tcp.ends(connection)
    }

    /// Takes the start of `data`, as much as there is room for, to send it by the
    /// next [`Stack::poll`]; how much. None after [`Stack::finish_tcp`].
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn send_tcp(&mut self, connection: &TcpConnection, data: &[u8]) -> usize {
        self.tcp.send(&mut self.sockets, connection, data)
    }

    /// Whether what is sent leaves at once, however little (TCP_NODELAY), rather
    /// than wait for the other machine to acknowledge what left before it.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn set_no_delay_tcp(&mut self, connection: &TcpConnection, no_delay: bool) {
        self.tcp.set_no_delay(&mut self.sockets, connection, no_delay);
    }

    /// Whether [`Stack::send_tcp`] would take something.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn has_room_tcp(&self, connection: &TcpConnection) -> bool {
        self.tcp.has_room(&self.sockets, connection)
    }

    /// The bytes sent that the other machine has not acknowledged.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn unsent_tcp(&self, connection: &TcpConnection) -> usize {
        self.tcp.unsent(&self.sockets, connection)
    }

    /// Copies what was received in `buffer`; how much. The next
    /// [`Stack::poll`] tells the other machine that there is room again.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn receive_tcp(&mut self, connection: &TcpConnection, buffer: &mut [u8]) -> usize {
        self.tcp.receive(&mut self.sockets, connection, buffer, false)
    }

    /// The same, but what is copied stays there for the next one.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn peek_tcp(&mut self, connection: &TcpConnection, buffer: &mut [u8]) -> usize {
        self.tcp.receive(&mut self.sockets, connection, buffer, true)
    }

    /// The bytes received that wait to be read.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn received_tcp(&self, connection: &TcpConnection) -> usize {
        self.tcp.received(&self.sockets, connection)
    }

    /// Whether the other machine has nothing more to send, and all it sent was
    /// read.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn has_ended_tcp(&self, connection: &TcpConnection) -> bool {
        self.tcp.has_ended(&self.sockets, connection)
    }

    /// Nothing more will be sent (`shutdown`): the other machine hears it after
    /// what waits, and can still send.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn finish_tcp(&mut self, connection: &TcpConnection) {
        self.tcp.finish(&mut self.sockets, connection);
    }

    /// Closes the connection. What was sent still leaves; one with data that no
    /// one read is reset.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn close_tcp(&mut self, connection: TcpConnection, now: u64) {
        self.tcp.close(&mut self.sockets, connection, now);
    }

    /// Resets the connection: what was not sent is lost.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn abort_tcp(&mut self, connection: TcpConnection, now: u64) {
        self.tcp.abort(&mut self.sockets, connection, now);
    }

    /// Asks `to` for an echo (`ping`) of `data`: sent by the next
    /// [`Stack::poll`], once the Ethernet address of `to`, or of the gateway,
    /// is known. One that never answers holds the requests after it: a caller
    /// that stops waiting calls [`Stack::cancel_echoes`].
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn send_echo(&mut self, to: Ipv4Addr, sequence: u16, data: &[u8]) -> Result<(), EchoError> {
        if !is_a_machine(to) {
            return Err(EchoError::Address);
        }
        if data.len() > ECHO_DATA_BYTES {
            return Err(EchoError::Length);
        }
        let request = Icmpv4Repr::EchoRequest { ident: ECHO_IDENTIFIER, seq_no: sequence, data };
        let socket = self.sockets.get_mut::<icmp::Socket>(self.echo);
        let packet = socket.send(request.buffer_len(), IpAddress::Ipv4(to)).map_err(|_| EchoError::Full)?;
        request.emit(&mut Icmpv4Packet::new_unchecked(packet), &ChecksumCapabilities::default());
        Ok(())
    }

    /// Forgets the echo requests that wait to be sent, and the replies that
    /// wait to be read.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn cancel_echoes(&mut self) {
        self.sockets.remove(self.echo);
        self.echo = self.sockets.add(echo_socket());
    }

    /// The next reply to an echo request, or `None` when none waits.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn receive_echo(&mut self) -> Option<Echo> {
        let socket = self.sockets.get_mut::<icmp::Socket>(self.echo);
        // The socket also gets the requests that carry its identifier: Mino's
        // own to itself, or a neighbour's. The interface has answered them.
        while let Ok((packet, IpAddress::Ipv4(from))) = socket.recv() {
            let parsed = Icmpv4Packet::new_checked(packet)
                .and_then(|packet| Icmpv4Repr::parse(&packet, &ChecksumCapabilities::default()));
            if let Ok(Icmpv4Repr::EchoReply { seq_no, data, .. }) = parsed {
                return Some(Echo { from, sequence: seq_no, data: data.into() });
            }
        }
        None
    }
}
