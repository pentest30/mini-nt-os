//! The TCP/IP stack: one interface, its addresses, its sockets, moved forward
//! by [`Stack::poll`].

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface, PollIngressSingleResult, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::icmp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, Ipv4Cidr};

use crate::wire::{Link, MacAddress, Wire};

/// 127.0.0.1/8, which every stack has.
const LOOPBACK: (Ipv4Addr, u8) = (Ipv4Addr::LOCALHOST, 8);
/// The Ethernet address of a stack without a card: a locally administered one,
/// that no card has.
const NO_CARD: MacAddress = [0x02, 0, 0, 0, 0, 1];

/// Frames that one [`Stack::poll`] receives at most: its caller holds the
/// stack, and a neighbour may send without end.
const FRAMES_PER_POLL: usize = 64;

/// How long a stack that has something to send, and no room on its card, waits
/// before trying again (1 ms, in 100 ns).
const RETRY: u64 = 10_000;

/// How often the stack hears its own addresses ([`Wire::introduce`]), when it
/// is polled: well before it forgets them (60 s), and soon again if a
/// neighbour filled its table with others (1 s, in 100 ns).
const INTRODUCTION: u64 = 10_000_000;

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
        let mut stack = Self { wire, interface, sockets, echo, introduction: 0 };
        stack.install(&[LOOPBACK]);
        stack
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
        // A network of one or two addresses (/32, /31) has none to spare.
        let reserved = [Some(network.network().address()), network.broadcast()];
        let usable = |address: Ipv4Addr| {
            is_a_machine(address) && !address.is_loopback() && (prefix > 30 || !reserved.contains(&Some(address)))
        };
        if !usable(address) {
            return Err(AddressError::Address);
        }
        if gateway.is_some_and(|gateway| !usable(gateway) || !network.contains_addr(&gateway) || gateway == address) {
            return Err(AddressError::Gateway);
        }
        self.install(&[(address, prefix), LOOPBACK]);
        let routes = self.interface.routes_mut();
        routes.remove_default_ipv4_route();
        if let Some(gateway) = gateway {
            routes.add_default_ipv4_route(gateway).expect("the only route");
        }
        Ok(())
    }

    /// Receives the frames that wait, [`FRAMES_PER_POLL`] at most, and sends
    /// what the sockets have to send. `now` is in 100 ns and never goes back.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Does not wait.
    pub fn poll(&mut self, now: u64) -> Next {
        let time = instant(now);
        self.interface.poll_maintenance(time);
        if now >= self.introduction && self.wire.introduce() {
            self.introduction = now + INTRODUCTION;
        }
        let mut received = 0;
        while received < FRAMES_PER_POLL {
            match self.interface.poll_ingress_single(time, &mut self.wire, &mut self.sockets) {
                PollIngressSingleResult::None => break,
                _ => received += 1,
            }
        }
        self.interface.poll_egress(time, &mut self.wire, &mut self.sockets);
        if !self.wire.ready() {
            return Next::At(now + RETRY);
        }
        if received == FRAMES_PER_POLL || self.wire.holds_local_frames() {
            return Next::Now;
        }
        match self.interface.poll_at(time, &self.sockets) {
            None => Next::Idle,
            Some(due) if due <= time => Next::Now,
            Some(due) => Next::At(due.total_micros() as u64 * 10),
        }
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
