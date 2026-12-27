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

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Ipv4Packet,
};

/// An Ethernet address.
pub type MacAddress = [u8; 6];

/// The longest frame, header included, without its check sequence.
pub const MAXIMUM_FRAME: usize = 1514;

/// Frames of the local loop that wait to be received: past it, the stack
/// sends nothing until it has read some.
const LOCAL_FRAMES: usize = 64;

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

    /// Sends `frame`, of [`MAXIMUM_FRAME`] bytes at most. Called once `ready`.
    fn send(&mut self, frame: &[u8]);

    /// Copies the next frame received in `buffer`, of [`MAXIMUM_FRAME`] bytes;
    /// its length, or `None` when none waits.
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize>;
}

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
    /// The frames the stack sent, wherever they went.
    sent: u64,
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
        let port = Port { link, address, own: Vec::new(), local: VecDeque::new(), sent: 0 };
        Self { port, buffer: Box::new([0; MAXIMUM_FRAME]), looked: None }
    }

    /// The stack's addresses change to `own`.
    pub(crate) fn set_own(&mut self, own: Vec<Ipv4Addr>) {
        self.port.own = own;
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

    /// How many frames the stack has sent.
    pub(crate) fn sent(&self) -> u64 {
        self.port.sent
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

    fn send(&mut self, frame: &[u8]) {
        self.sent += 1;
        match self.way(frame) {
            Way::Local => self.local.push_back(frame.into()),
            Way::Card => {
                if let Some(link) = &mut self.link {
                    link.send(frame);
                }
            }
            Way::Nowhere => {}
        }
    }

    /// Whether a frame from the card may go to the stack.
    fn admits(&self, frame: &[u8]) -> bool {
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else { return false };
        let ends = Ends::of(&ethernet);
        !ends.name_the_loop() && !ends.from.is_some_and(|from| self.own.contains(&from))
    }

    /// The next frame for the stack, copied in `buffer`: its length.
    fn receive(&mut self, buffer: &mut [u8; MAXIMUM_FRAME]) -> Option<usize> {
        if let Some(frame) = self.local.pop_front() {
            buffer[..frame.len()].copy_from_slice(&frame);
            return Some(frame.len());
        }
        let length = self.link.as_mut()?.receive(buffer)?.min(MAXIMUM_FRAME);
        // A refused frame becomes an empty one, which the stack ignores: it
        // still counts in its caller's budget.
        Some(if self.admits(&buffer[..length]) { length } else { 0 })
    }
}

/// An ARP reply from `address`, at the Ethernet address `station`, to itself.
fn introduction(station: MacAddress, address: Ipv4Addr) -> Vec<u8> {
    let station = EthernetAddress(station);
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: station,
        source_protocol_addr: address,
        target_hardware_addr: station,
        target_protocol_addr: address,
    };
    let header = EthernetRepr { src_addr: station, dst_addr: station, ethertype: EthernetProtocol::Arp };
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
