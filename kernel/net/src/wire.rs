//! What the stack takes for its card: Mino's card, if it has one, and the
//! local loop.
//!
//! A frame the stack sends to its own Ethernet address comes back to it, as a
//! card in loopback mode would do. 127.0.0.1 and Mino's own address therefore
//! work without a card, and never reach one.
//!
//! The stack has to know its own Ethernet address for that, as it knows a
//! neighbour's. [`Wire::introduce`] tells it by ARP replies: `smoltcp` sends
//! one ARP request a second, all addresses together, and a program that calls
//! 127.0.0.1 would wait for that second after any other request. If it asks
//! all the same, the request comes back to it, and it answers itself.
//!
//! The card is not trusted: a frame from it that claims to come from Mino, or
//! that names 127.0.0.0/8, is dropped (RFC 1122, 3.2.1.3). Otherwise a
//! neighbour could reach what listens on 127.0.0.1 only, or take over Mino's
//! traffic to itself by an ARP reply.
//!
//! **The neighbours.** `smoltcp` asks for one a second, always that of its first
//! socket that lacks one: calls to a machine that is not there would keep all the
//! others from their neighbours. Mino asks itself for those of its connections
//! ([`Wire::ask`]), each once a second, and `smoltcp` learns them from the
//! replies. Its own requests leave too, unless Mino has just asked.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, IpProtocol,
    Ipv4Packet, UdpPacket,
};

/// An Ethernet address.
pub type MacAddress = [u8; 6];

/// The longest frame, header included, without its check sequence.
pub const MAXIMUM_FRAME: usize = 1514;

/// Frames of the local loop that wait to be received: past it, the stack
/// sends nothing until it has read some.
const LOCAL_FRAMES: usize = 64;

/// How long a neighbour has to answer before it is asked for again (100 ns). The
/// sockets that wait for one try again after a second, which `smoltcp` counts in
/// whole microseconds: they must not come just before.
const ANSWER: u64 = 10_000_000 - 10;
/// How long a neighbour that was heard is not asked for: `smoltcp` forgets it
/// after 60 s (50 s, in 100 ns).
const FRESH: u64 = 500_000_000;

/// A network card, as the stack uses it: whole Ethernet frames, without their
/// check sequence.
///
/// # IRQL
/// PASSIVE_LEVEL, for every method; none waits.
pub trait Link: Send {
    /// Its station address, a unicast one.
    fn address(&self) -> MacAddress;

    /// Whether [`Link::send`] would take a frame now. A card whose cable is
    /// out says yes, and loses the frames: they must not hold the local loop.
    fn ready(&self) -> bool;

    /// How fast it is (bits a second); `None` when its cable is out.
    fn speed(&self) -> Option<u64>;

    /// Sends `frame`, of [`MAXIMUM_FRAME`] bytes at most. Called once `ready`.
    fn send(&mut self, frame: &[u8]);

    /// Copies the next frame received in `buffer`, of [`MAXIMUM_FRAME`] bytes;
    /// its length, or `None` when none waits.
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize>;
}

/// What went by the card in one direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub frames: u64,
    pub bytes: u64,
}

impl Traffic {
    fn count(&mut self, frame: usize) {
        self.frames += 1;
        self.bytes += frame as u64;
    }
}

/// The port of DHCP's clients (RFC 2131).
const DHCP_CLIENT: u16 = 68;

/// How many machines [`Wire::heard`] tells at most: as many as `smoltcp` knows.
const HEARD: usize = 32;

pub(crate) struct Wire {
    port: Port,
    /// The frame being received: apart, for the stack reads it while it sends
    /// the answer.
    buffer: Box<[u8; MAXIMUM_FRAME]>,
    /// The length of the frame there, that the stack has not taken yet.
    looked: Option<usize>,
}

/// Where the frames go and come from.
struct Port {
    link: Option<Box<dyn Link>>,
    address: MacAddress,
    /// The stack's own IPv4 addresses.
    own: Vec<Ipv4Addr>,
    /// The frames the stack sent to itself.
    local: VecDeque<Vec<u8>>,
    /// The neighbours that the connections go by, those that datagrams wait for,
    /// and whom `smoltcp` asked for since [`Wire::ask`].
    neighbours: BTreeMap<Ipv4Addr, Neighbour>,
    /// Who told the stack where it is, the last at the end, [`HEARD`] at most.
    heard: VecDeque<(Ipv4Addr, MacAddress)>,
    /// The time of the poll, in 100 ns.
    now: u64,
    /// The card has no address yet, or no more.
    unnamed: bool,
    /// What the card sent, and what it received.
    traffic: (Traffic, Traffic),
}

/// When a neighbour was last asked for, and when `smoltcp` last heard where it is.
#[derive(Clone, Copy, Default)]
struct Neighbour {
    asked: Option<u64>,
    heard: Option<u64>,
}

impl Neighbour {
    /// Whether it still has time to answer.
    fn is_asked(&self, now: u64) -> bool {
        self.asked.is_some_and(|asked| now < asked + ANSWER)
    }

    fn is_known(&self, now: u64) -> bool {
        self.heard.is_some_and(|heard| now < heard + FRESH)
    }
}

/// Where a frame that the stack sends goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Local,
    Card,
    Nowhere,
}

impl Wire {
    pub(crate) fn new(link: Option<Box<dyn Link>>, address: MacAddress) -> Self {
        let port = Port {
            link,
            address,
            own: Vec::new(),
            local: VecDeque::new(),
            neighbours: BTreeMap::new(),
            heard: VecDeque::new(),
            now: 0,
            unnamed: true,
            traffic: Default::default(),
        };
        Self { port, buffer: Box::new([0; MAXIMUM_FRAME]), looked: None }
    }

    /// Changes the card for `link`: what the old one sent and heard is forgotten.
    pub(crate) fn plug(&mut self, link: Box<dyn Link>) {
        let address = link.address();
        *self = Self::new(Some(link), address);
    }

    /// The stack's addresses change to `own`, and it forgets its neighbours; those
    /// of the same addresses are told all the same ([`Wire::heard`]).
    pub(crate) fn set_own(&mut self, own: Vec<Ipv4Addr>) {
        if self.port.own != own {
            self.port.heard.clear();
        }
        self.port.own = own;
        self.port.neighbours.clear();
    }

    /// Whether the card has an address, that everything it hears must be for.
    pub(crate) fn set_named(&mut self, named: bool) {
        self.port.unnamed = !named;
    }

    /// The speed of the card, what it sent and what it received; `None` without
    /// one.
    pub(crate) fn card(&self) -> Option<(Option<u64>, Traffic, Traffic)> {
        let (sent, received) = self.port.traffic;
        self.port.link.as_ref().map(|link| (link.speed(), sent, received))
    }

    /// The time of what follows, in 100 ns.
    pub(crate) fn set_time(&mut self, now: u64) {
        self.port.now = now;
    }

    /// Asks, from `own`, for those of `neighbours` that are not known, and that
    /// have not been asked for within a second. The others are not followed any
    /// more. Without room on the card, the next poll asks.
    pub(crate) fn ask(&mut self, own: Ipv4Addr, neighbours: &BTreeSet<Ipv4Addr>) {
        let port = &mut self.port;
        port.neighbours.retain(|address, _| neighbours.contains(address));
        for &address in neighbours {
            let neighbour = *port.neighbours.entry(address).or_default();
            if neighbour.is_known(port.now) || neighbour.is_asked(port.now) {
                continue;
            }
            if !port.ready() {
                break;
            }
            port.send(&request((port.address, own), address));
        }
    }

    /// Asks, from `own`, for a neighbour that nothing goes by yet. Without room on
    /// the card, nobody is asked.
    pub(crate) fn call(&mut self, own: Ipv4Addr, neighbour: Ipv4Addr) {
        if self.port.ready() {
            self.port.send(&request((self.port.address, own), neighbour));
        }
    }

    /// Who told the stack where it is, by an ARP packet, since it has its
    /// addresses.
    pub(crate) fn heard(&self) -> impl Iterator<Item = (Ipv4Addr, MacAddress)> + '_ {
        self.port.heard.iter().copied()
    }

    /// Tells the stack, by the local loop, that its own addresses are at its
    /// own Ethernet address. Whether it was done: not while frames wait there.
    pub(crate) fn introduce(&mut self) -> bool {
        let Port { local, own, address, .. } = &mut self.port;
        if !local.is_empty() {
            return false;
        }
        local.extend(own.iter().map(|&own| introduction(*address, own)));
        true
    }

    /// The Ethernet address of the stack.
    pub(crate) fn address(&self) -> MacAddress {
        self.port.address
    }

    /// Whether `address` is one of the stack's own.
    pub(crate) fn owns(&self, address: Ipv4Addr) -> bool {
        self.port.own.contains(&address)
    }

    /// The next frame that the stack will take.
    ///
    /// Without the room to answer it, a frame waits on the card. One of the local
    /// loop never waits: it leaves its own room to its answer, which goes there
    /// too, and a full loop empties itself only here.
    pub(crate) fn look(&mut self) -> Option<&mut [u8]> {
        if self.looked.is_none() && (self.holds_local_frames() || self.ready()) {
            self.looked = self.port.receive(&mut self.buffer);
        }
        self.looked.map(|length| &mut self.buffer[..length])
    }

    /// Whether a frame can be sent, wherever it goes.
    pub(crate) fn ready(&self) -> bool {
        self.port.ready()
    }

    /// Whether frames of the local loop wait to be received.
    pub(crate) fn holds_local_frames(&self) -> bool {
        !self.port.local.is_empty()
    }
}

impl Port {
    fn ready(&self) -> bool {
        self.local.len() < LOCAL_FRAMES && self.link.as_ref().is_none_or(|link| link.ready())
    }

    fn way(&self, frame: &[u8]) -> Way {
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else { return Way::Nowhere };
        if ethernet.dst_addr() == EthernetAddress(self.address) {
            return Way::Local;
        }
        let ends = Ends::of(&ethernet);
        if ends.arp_request && ends.to.is_some_and(|to| self.own.contains(&to)) {
            return Way::Local;
        }
        if ends.name_the_loop() {
            return Way::Nowhere;
        }
        Way::Card
    }

    /// Whether `frame`, that would leave by the card, asks for a neighbour that has
    /// just been asked for. If not, it has been now.
    fn asks_again(&mut self, frame: &[u8]) -> bool {
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else { return false };
        let Ends { arp_request: true, to: Some(to), .. } = Ends::of(&ethernet) else { return false };
        let neighbour = self.neighbours.entry(to).or_default();
        let again = neighbour.is_asked(self.now);
        if !again {
            neighbour.asked = Some(self.now);
        }
        again
    }

    fn send(&mut self, frame: &[u8]) {
        match self.way(frame) {
            Way::Local => self.local.push_back(frame.into()),
            Way::Card if self.asks_again(frame) => {}
            Way::Card => {
                if let Some(link) = &mut self.link {
                    link.send(frame);
                    self.traffic.0.count(frame.len());
                }
            }
            Way::Nowhere => {}
        }
    }

    /// Whether a frame from the card may go to the stack. If it says where a
    /// neighbour is, `smoltcp` will know it.
    fn admits(&mut self, frame: &[u8]) -> bool {
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else { return false };
        let ends = Ends::of(&ethernet);
        if ends.name_the_loop() || ends.from.is_some_and(|from| self.own.contains(&from)) {
            return false;
        }
        let station = ethernet.dst_addr();
        let hears = station == EthernetAddress(self.address) || !station.is_unicast();
        if let Some((from, station, _)) = told(&ethernet).filter(|(.., to)| hears && self.own.contains(to)) {
            if let Some(neighbour) = self.neighbours.get_mut(&from) {
                neighbour.heard = Some(self.now);
            }
            self.heard.retain(|&(address, _)| address != from);
            if self.heard.len() == HEARD {
                self.heard.pop_front();
            }
            self.heard.push_back((from, station));
        }
        true
    }

    /// The next frame for the stack, copied in `buffer`: its length.
    fn receive(&mut self, buffer: &mut [u8; MAXIMUM_FRAME]) -> Option<usize> {
        if let Some(frame) = self.local.pop_front() {
            buffer[..frame.len()].copy_from_slice(&frame);
            return Some(frame.len());
        }
        let length = self.link.as_mut()?.receive(buffer)?.min(MAXIMUM_FRAME);
        self.traffic.1.count(length);
        if self.unnamed {
            readdress(&mut buffer[..length], self.address);
        }
        // A refused frame becomes an empty one, which the stack ignores: it
        // still counts in its caller's budget.
        Some(if self.admits(&buffer[..length]) { length } else { 0 })
    }
}

/// Makes a broadcast of a datagram for the DHCP client of `station`, a machine
/// without an address. A server that is not asked to answer to everyone answers to
/// the address it offers (RFC 2131, 4.1), that the stack has never heard of; whom
/// a datagram was for, nobody asks. A damaged one is left as it is, and lost.
fn readdress(frame: &mut [u8], station: MacAddress) {
    let Ok(mut ethernet) = EthernetFrame::new_checked(frame) else { return };
    if ethernet.dst_addr() != EthernetAddress(station) || ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return;
    }
    let Ok(mut packet) = Ipv4Packet::new_checked(ethernet.payload_mut()) else { return };
    let whole = !packet.more_frags() && packet.frag_offset() == 0;
    if packet.next_header() != IpProtocol::Udp || !whole || !packet.verify_checksum() {
        return;
    }
    let (from, to) = (packet.src_addr(), packet.dst_addr());
    let Ok(mut datagram) = UdpPacket::new_checked(packet.payload_mut()) else { return };
    if datagram.dst_port() != DHCP_CLIENT || !datagram.verify_checksum(&from.into(), &to.into()) {
        return;
    }
    datagram.fill_checksum(&from.into(), &Ipv4Addr::BROADCAST.into());
    packet.set_dst_addr(Ipv4Addr::BROADCAST);
    packet.fill_checksum();
}

/// Whom an ARP packet tells the place of, that place, and to whom, if `smoltcp` believes it:
/// it ignores an unknown operation, and a group's address.
fn told(frame: &EthernetFrame<&[u8]>) -> Option<(Ipv4Addr, MacAddress, Ipv4Addr)> {
    if frame.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    match ArpRepr::parse(&ArpPacket::new_checked(frame.payload()).ok()?).ok()? {
        ArpRepr::EthernetIpv4 { operation: ArpOperation::Unknown(_), .. } => None,
        ArpRepr::EthernetIpv4 { source_hardware_addr, source_protocol_addr, target_protocol_addr, .. } => {
            let told = (source_protocol_addr, source_hardware_addr.0, target_protocol_addr);
            source_hardware_addr.is_unicast().then_some(told)
        }
        _ => None,
    }
}

/// An ARP reply from `address`, at the Ethernet address `station`, to itself.
fn introduction(station: MacAddress, address: Ipv4Addr) -> Vec<u8> {
    let station = EthernetAddress(station);
    arp(
        station,
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: station,
            source_protocol_addr: address,
            target_hardware_addr: station,
            target_protocol_addr: address,
        },
    )
}

/// An ARP request for `address`, from an Ethernet address and the IPv4 one there.
fn request((station, own): (MacAddress, Ipv4Addr), address: Ipv4Addr) -> Vec<u8> {
    arp(
        EthernetAddress::BROADCAST,
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(station),
            source_protocol_addr: own,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: address,
        },
    )
}

/// The frame that carries `arp` from its sender to the station `to`.
fn arp(to: EthernetAddress, arp: ArpRepr) -> Vec<u8> {
    let ArpRepr::EthernetIpv4 { source_hardware_addr: from, .. } = arp else { return Vec::new() };
    let header = EthernetRepr { src_addr: from, dst_addr: to, ethertype: EthernetProtocol::Arp };
    let mut bytes = vec![0; header.buffer_len() + arp.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
    header.emit(&mut frame);
    arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
    bytes
}

/// The IPv4 addresses that a frame names: those of its IPv4 or ARP packet.
#[derive(Default)]
struct Ends {
    from: Option<Ipv4Addr>,
    to: Option<Ipv4Addr>,
    arp_request: bool,
}

impl Ends {
    fn of(frame: &EthernetFrame<&[u8]>) -> Self {
        match frame.ethertype() {
            EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(frame.payload()).map(|packet| Self {
                from: Some(packet.src_addr()),
                to: Some(packet.dst_addr()),
                arp_request: false,
            }),
            EthernetProtocol::Arp => ArpPacket::new_checked(frame.payload()).map(|packet| {
                let address = |bytes: &[u8]| bytes.try_into().ok().map(<[u8; 4]>::into);
                Self {
                    from: address(packet.source_protocol_addr()),
                    to: address(packet.target_protocol_addr()),
                    arp_request: packet.operation() == ArpOperation::Request,
                }
            }),
            _ => return Self::default(),
        }
        .unwrap_or_default()
    }

    fn name_the_loop(&self) -> bool {
        [self.from, self.to].into_iter().flatten().any(|address| address.is_loopback())
    }
}

impl Device for Wire {
    type RxToken<'a> = Received<'a>;
    type TxToken<'a> = Sender<'a>;

    /// A frame, and the room to answer it.
    fn receive(&mut self, _now: Instant) -> Option<(Received<'_>, Sender<'_>)> {
        self.look()?;
        let length = self.looked.take()?;
        Some((Received { frame: &self.buffer[..length] }, Sender { port: &mut self.port }))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Sender<'_>> {
        self.ready().then_some(Sender { port: &mut self.port })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MAXIMUM_FRAME;
        capabilities
    }
}

pub(crate) struct Received<'a> {
    frame: &'a [u8],
}

impl RxToken for Received<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(self.frame)
    }
}

pub(crate) struct Sender<'a> {
    port: &'a mut Port,
}

impl TxToken for Sender<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut frame = [0; MAXIMUM_FRAME];
        let result = write(&mut frame[..length]);
        self.port.send(&frame[..length]);
        result
    }
}
