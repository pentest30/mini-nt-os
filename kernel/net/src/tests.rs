//! The stack against another one, or against frames made by hand, on a cable
//! in memory.

use std::boxed::Box;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use smoltcp::phy::{ChecksumCapabilities, Device, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv4Packet,
    Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};

use super::wire::Wire;
use super::*;

mod dhcp;
mod tcp;
mod udp;

const MINO: MacAddress = [0x52, 0x54, 0, 0, 0, 1];
const OTHER: MacAddress = [0x52, 0x54, 0, 0, 0, 2];
const MINO_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// A millisecond, and the length of the tests' waits, in 100 ns.
const MILLISECOND: u64 = 10_000;
const SECOND: u64 = 1_000 * MILLISECOND;
const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// A machine that is not there.
const SILENT: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 99);

/// One end of a cable: what it receives, what it sends.
#[derive(Clone, Default)]
struct Cable {
    toward: Arc<Mutex<VecDeque<Vec<u8>>>>,
    from: Arc<Mutex<VecDeque<Vec<u8>>>>,
    /// The card takes no frame.
    full: Arc<Mutex<bool>>,
    /// The cable is out.
    out: Arc<Mutex<bool>>,
}

impl Cable {
    fn other_end(&self) -> Self {
        Self { toward: self.from.clone(), from: self.toward.clone(), ..Self::default() }
    }

    /// The frames sent into the cable, taken out of it.
    fn sent(&self) -> Vec<Vec<u8>> {
        self.from.lock().unwrap().drain(..).collect()
    }

    fn give(&self, frame: Vec<u8>) {
        self.toward.lock().unwrap().push_back(frame);
    }
}

struct Card {
    cable: Cable,
    address: MacAddress,
}

impl Link for Card {
    fn address(&self) -> MacAddress {
        self.address
    }

    fn ready(&self) -> bool {
        !*self.cable.full.lock().unwrap()
    }

    fn speed(&self) -> Option<u64> {
        (!*self.cable.out.lock().unwrap()).then_some(1_000_000_000)
    }

    fn send(&mut self, frame: &[u8]) {
        assert!(self.ready() && frame.len() <= MAXIMUM_FRAME);
        self.cable.from.lock().unwrap().push_back(frame.into());
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let frame = self.cable.toward.lock().unwrap().pop_front()?;
        buffer[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }
}

/// The addresses that `cable` was asked for, in order.
fn asked(cable: &Cable) -> Vec<Ipv4Addr> {
    let requests = cable.sent().into_iter().filter_map(|frame| {
        let frame = EthernetFrame::new_checked(&frame[..]).unwrap();
        let ArpRepr::EthernetIpv4 { operation, target_protocol_addr, .. } =
            ArpRepr::parse(&ArpPacket::new_checked(frame.payload()).ok()?).ok()?
        else {
            return None;
        };
        (frame.ethertype() == EthernetProtocol::Arp && operation == ArpOperation::Request)
            .then_some(target_protocol_addr)
    });
    requests.collect()
}

fn stack(cable: &Cable, address: MacAddress) -> Stack {
    Stack::new(Some(Box::new(Card { cable: cable.clone(), address })), 1, 0)
}

/// Mino at 10.0.2.15/24, its gateway 10.0.2.2, and its end of the cable.
fn mino() -> (Stack, Cable) {
    let cable = Cable::default();
    let mut stack = stack(&cable, MINO);
    stack.set_address(MINO_IP, 24, Some(OTHER_IP)).unwrap();
    (stack, cable)
}

/// Polls `stack` until it has nothing to do at `now`.
fn settle(stack: &mut Stack, now: u64) -> Next {
    for _ in 0..1000 {
        match stack.poll(now) {
            Next::Now => {}
            next => return next,
        }
    }
    panic!("a stack that never rests");
}

fn end(address: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(address, port)
}

/// Mino and the other machine, 10.0.2.2/24, on a cable.
fn two() -> (Stack, Stack) {
    let (mino, cable) = mino();
    let mut other = stack(&cable.other_end(), OTHER);
    other.set_address(OTHER_IP, 24, None).unwrap();
    (mino, other)
}

/// Polls both until neither has something for the other at `now`.
fn exchange(mino: &mut Stack, other: &mut Stack, now: u64) {
    for _ in 0..8 {
        settle(mino, now);
        settle(other, now);
    }
}

fn ethernet(from: MacAddress, to: MacAddress, kind: EthernetProtocol, payload: &[u8]) -> Vec<u8> {
    let repr = EthernetRepr { src_addr: EthernetAddress(from), dst_addr: EthernetAddress(to), ethertype: kind };
    let mut bytes = std::vec![0; 14 + payload.len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
    repr.emit(&mut frame);
    frame.payload_mut().copy_from_slice(payload);
    bytes
}

/// An ARP packet from the other machine, `sender` its address, to Mino.
fn arp(operation: ArpOperation, sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation,
        source_hardware_addr: EthernetAddress(OTHER),
        source_protocol_addr: sender,
        target_hardware_addr: EthernetAddress(MINO),
        target_protocol_addr: target,
    };
    let mut bytes = std::vec![0; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut bytes[..]));
    ethernet(OTHER, MINO, EthernetProtocol::Arp, &bytes)
}

/// The same, from the machine `number` of the network, to all.
fn arp_of(number: u8) -> Vec<u8> {
    let mut frame = arp(ArpOperation::Request, Ipv4Addr::new(10, 0, 2, number), MINO_IP);
    // Its Ethernet address, in the header and in the packet.
    (frame[11], frame[27]) = (number, number);
    frame
}

/// An echo request or reply from the other machine to Mino.
fn echo(from: Ipv4Addr, to: Ipv4Addr, icmp: Icmpv4Repr) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let ip = Ipv4Repr {
        src_addr: from,
        dst_addr: to,
        next_header: IpProtocol::Icmp,
        payload_len: icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut bytes = std::vec![0; ip.buffer_len() + icmp.buffer_len()];
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut packet, &checksums);
    icmp.emit(&mut Icmpv4Packet::new_unchecked(packet.payload_mut()), &checksums);
    ethernet(OTHER, MINO, EthernetProtocol::Ipv4, &bytes)
}

/// A datagram from port 9 of the other machine to `port` of Mino.
fn datagram(port: u16, data: &[u8]) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr { src_port: 9, dst_port: port };
    let ip = Ipv4Repr {
        src_addr: OTHER_IP,
        dst_addr: MINO_IP,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + data.len(),
        hop_limit: 64,
    };
    let mut bytes = std::vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut packet, &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &OTHER_IP.into(),
        &MINO_IP.into(),
        data.len(),
        |payload| payload.copy_from_slice(data),
        &checksums,
    );
    ethernet(OTHER, MINO, EthernetProtocol::Ipv4, &bytes)
}

fn request(from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
    echo(from, to, Icmpv4Repr::EchoRequest { ident: 7, seq_no: 1, data: b"hello" })
}

/// The Ethernet destination and the IPv4 destination of an IPv4 frame.
fn ipv4_ends(frame: &[u8]) -> Option<(MacAddress, Ipv4Addr)> {
    let frame = EthernetFrame::new_checked(frame).unwrap();
    (frame.ethertype() == EthernetProtocol::Ipv4)
        .then(|| (frame.dst_addr().0, Ipv4Packet::new_checked(frame.payload()).unwrap().dst_addr()))
}

#[test]
fn two_machines_ping_each_other() {
    let (mut mino, cable) = mino();
    let mut other = stack(&cable.other_end(), OTHER);
    other.set_address(OTHER_IP, 24, None).unwrap();
    let data: Vec<u8> = (0..ECHO_DATA_BYTES).map(|n| n as u8).collect();
    let mut now = 0;
    for sequence in 0..40 {
        mino.send_echo(OTHER_IP, sequence, &data).unwrap();
        other.send_echo(MINO_IP, sequence, b"back").unwrap();
        for _ in 0..4 {
            now += MILLISECOND;
            settle(&mut mino, now);
            settle(&mut other, now);
        }
        assert_eq!(mino.receive_echo(), Some(Echo { from: OTHER_IP, sequence, data: data.clone() }));
        assert_eq!(other.receive_echo(), Some(Echo { from: MINO_IP, sequence, data: b"back".into() }));
        assert_eq!((mino.receive_echo(), other.receive_echo()), (None, None));
    }
    assert_eq!(settle(&mut mino, now), Next::Idle, "nothing left to do");
}

#[test]
fn mino_answers_itself_without_a_card_and_without_the_card() {
    let mut alone = Stack::new(None, 1, 0);
    alone.send_echo(Ipv4Addr::LOCALHOST, 1, b"loop").unwrap();
    assert_eq!(settle(&mut alone, MILLISECOND), Next::Idle);
    assert_eq!(alone.receive_echo(), Some(Echo { from: Ipv4Addr::LOCALHOST, sequence: 1, data: b"loop".into() }));

    let (mut mino, cable) = mino();
    for (sequence, to) in [Ipv4Addr::LOCALHOST, MINO_IP].into_iter().enumerate() {
        mino.send_echo(to, sequence as u16, b"loop").unwrap();
        settle(&mut mino, MILLISECOND);
        assert_eq!(mino.receive_echo(), Some(Echo { from: to, sequence: sequence as u16, data: b"loop".into() }));
        assert_eq!(mino.receive_echo(), None, "its own request is not a reply");
    }
    assert_eq!(cable.sent(), Vec::<Vec<u8>>::new(), "nothing on the cable, not even the ARP requests");
}

/// The stack forgets an address after a minute, and sends one ARP request a
/// second, whatever it asks for.
#[test]
fn mino_reaches_itself_at_once_whatever_it_asked_before() {
    let (mut mino, _cable) = mino();
    for (sequence, minutes) in [0, 2, 7, 60].into_iter().enumerate() {
        let now = (60_000 * minutes + 1) * MILLISECOND;
        mino.cancel_echoes();
        mino.send_echo(Ipv4Addr::new(10, 0, 2, 99), 0, b"?").unwrap();
        settle(&mut mino, now);
        mino.cancel_echoes();
        mino.send_echo(Ipv4Addr::LOCALHOST, sequence as u16, b"now").unwrap();
        settle(&mut mino, now + MILLISECOND);
        assert_eq!(mino.receive_echo().map(|echo| echo.sequence), Some(sequence as u16), "after {minutes} minutes");
    }
}

#[test]
fn mino_reaches_itself_when_its_neighbours_fill_the_table() {
    for own in [Ipv4Addr::LOCALHOST, MINO_IP] {
        let (mut mino, cable) = mino();
        for host in 100..200 {
            cable.give(arp(ArpOperation::Request, Ipv4Addr::new(10, 0, 2, host), MINO_IP));
        }
        settle(&mut mino, MILLISECOND);
        assert_eq!(cable.sent().len(), 100, "each neighbour has its answer");
        mino.send_echo(own, 1, b"now").unwrap();
        settle(&mut mino, 2 * MILLISECOND);
        assert_eq!(mino.receive_echo().map(|echo| echo.from), Some(own));
        assert_eq!(cable.sent(), Vec::<Vec<u8>>::new(), "it asked nobody else");
    }
}

#[test]
fn the_rest_of_the_loopback_network_stays_off_the_cable() {
    let (mut mino, cable) = mino();
    mino.send_echo(Ipv4Addr::new(127, 0, 0, 2), 1, b"loop").unwrap();
    settle(&mut mino, MILLISECOND);
    assert_eq!(mino.receive_echo(), None, "only 127.0.0.1 answers");
    assert_eq!(cable.sent(), Vec::<Vec<u8>>::new());
}

#[test]
fn another_network_goes_by_the_gateway() {
    let (mut mino, cable) = mino();
    let far = Ipv4Addr::new(192, 0, 2, 1);
    mino.send_echo(far, 1, b"far").unwrap();
    settle(&mut mino, MILLISECOND);
    let asked = cable.sent();
    assert_eq!(asked.len(), 1);
    let asked = EthernetFrame::new_checked(&asked[0][..]).unwrap();
    assert_eq!(asked.ethertype(), EthernetProtocol::Arp);
    assert_eq!(ArpPacket::new_checked(asked.payload()).unwrap().target_protocol_addr(), OTHER_IP.octets());
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    settle(&mut mino, 2 * MILLISECOND);
    assert_eq!(cable.sent().iter().map(|frame| ipv4_ends(frame)).collect::<Vec<_>>(), [Some((OTHER, far))]);
}

#[test]
fn a_program_is_told_the_neighbours_that_mino_heard() {
    let (mut mino, cable) = mino();
    assert_eq!(mino.neighbours().count(), 0);
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    cable.give(arp_of(77));
    // Of another network, and for another machine: `smoltcp` believes neither.
    cable.give(arp(ArpOperation::Reply, Ipv4Addr::new(192, 0, 2, 1), MINO_IP));
    cable.give(arp(ArpOperation::Reply, Ipv4Addr::new(10, 0, 2, 78), SILENT));
    settle(&mut mino, MILLISECOND);
    let heard = [(OTHER_IP, OTHER), (Ipv4Addr::new(10, 0, 2, 77), [0x52, 0x54, 0, 0, 0, 77])];
    assert_eq!(mino.neighbours().collect::<Vec<_>>(), heard);

    // A lease that is renewed, then another address.
    mino.remove_address(2 * MILLISECOND);
    settle(&mut mino, 2 * MILLISECOND);
    assert_eq!(mino.neighbours().count(), 0, "no network");
    mino.set_address(MINO_IP, 24, None).unwrap();
    assert_eq!(mino.neighbours().collect::<Vec<_>>(), heard);
    mino.set_address(Ipv4Addr::new(10, 0, 2, 16), 24, None).unwrap();
    assert_eq!(mino.neighbours().count(), 0);
}

#[test]
fn the_neighbours_heard_last_are_the_ones_told() {
    let (mut mino, cable) = mino();
    (100..=140).for_each(|number| cable.give(arp_of(number)));
    // Heard again, the first of those left comes last.
    cable.give(arp_of(109));
    settle(&mut mino, MILLISECOND);
    let told = mino.neighbours().map(|(address, _)| address.octets()[3]).collect::<Vec<_>>();
    assert_eq!(told, (110..=140).chain([109]).collect::<Vec<_>>());
}

#[test]
fn a_new_gateway_is_asked_for_at_once() {
    let (mut mino, cable) = mino();
    settle(&mut mino, MILLISECOND);
    assert_eq!(asked(&cable), Vec::<Ipv4Addr>::new());
    mino.set_gateway(Some(OTHER_IP)).unwrap();
    assert_eq!(asked(&cable), [OTHER_IP]);
    mino.set_gateway(None).unwrap();
    assert_eq!(asked(&cable), Vec::<Ipv4Addr>::new());
}

#[test]
fn mino_answers_the_machines_of_its_network_only_once_it_has_an_address() {
    let cable = Cable::default();
    let mut mino = stack(&cable, MINO);
    cable.give(arp(ArpOperation::Request, OTHER_IP, MINO_IP));
    cable.give(request(OTHER_IP, MINO_IP));
    settle(&mut mino, MILLISECOND);
    assert_eq!(cable.sent(), Vec::<Vec<u8>>::new());

    mino.set_address(MINO_IP, 24, None).unwrap();
    cable.give(arp(ArpOperation::Request, OTHER_IP, MINO_IP));
    cable.give(request(OTHER_IP, MINO_IP));
    settle(&mut mino, 2 * MILLISECOND);
    let sent = cable.sent();
    assert_eq!(sent.len(), 2, "its Ethernet address, then the echo");
    assert_eq!(ipv4_ends(&sent[1]), Some((OTHER, OTHER_IP)));
}

#[test]
fn a_neighbour_does_not_reach_the_loopback_address() {
    let (mut mino, cable) = mino();
    cable.give(arp(ArpOperation::Request, OTHER_IP, MINO_IP));
    settle(&mut mino, MILLISECOND);
    cable.sent();
    let loops = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 1, 2, 3)];
    for address in loops {
        cable.give(request(OTHER_IP, address));
        cable.give(request(address, MINO_IP));
        cable.give(arp(ArpOperation::Request, OTHER_IP, address));
        cable.give(arp(ArpOperation::Request, address, MINO_IP));
        // To Mino's own socket: neither end may be the loop's.
        let reply = Icmpv4Repr::EchoReply { ident: 0x4D4E, seq_no: 1, data: b"in" };
        cable.give(echo(OTHER_IP, address, reply));
        cable.give(echo(address, MINO_IP, reply));
    }
    settle(&mut mino, 2 * MILLISECOND);
    assert_eq!(cable.sent(), Vec::<Vec<u8>>::new());
    assert_eq!(mino.receive_echo(), None, "nothing came in either");
}

#[test]
fn a_neighbour_does_not_take_minos_own_traffic() {
    let (mut mino, cable) = mino();
    for operation in [ArpOperation::Reply, ArpOperation::Request] {
        cable.give(arp(operation, MINO_IP, MINO_IP));
        cable.give(arp(operation, Ipv4Addr::LOCALHOST, MINO_IP));
    }
    cable.give(request(MINO_IP, MINO_IP));
    settle(&mut mino, MILLISECOND);
    mino.send_echo(MINO_IP, 1, b"mine").unwrap();
    mino.send_echo(Ipv4Addr::LOCALHOST, 2, b"mine").unwrap();
    settle(&mut mino, 2 * MILLISECOND);
    assert_eq!(mino.receive_echo().map(|echo| echo.from), Some(MINO_IP));
    assert_eq!(mino.receive_echo().map(|echo| echo.from), Some(Ipv4Addr::LOCALHOST));
    assert_eq!(cable.sent(), Vec::<Vec<u8>>::new());
    assert_eq!(mino.neighbours().count(), 0, "nobody else has its address");
}

#[test]
fn a_flood_does_not_hold_the_caller() {
    let (mut mino, cable) = mino();
    for _ in 0..1000 {
        cable.give(request(OTHER_IP, MINO_IP));
    }
    assert_eq!(mino.poll(MILLISECOND), Next::Now);
    let left = cable.toward.lock().unwrap().len();
    assert!((900..1000).contains(&left), "{left} frames left for the next polls");
}

#[test]
fn a_full_card_delays_a_frame_and_loses_none() {
    let (mut mino, cable) = mino();
    cable.give(arp(ArpOperation::Request, OTHER_IP, MINO_IP));
    settle(&mut mino, MILLISECOND);
    cable.sent();
    *cable.full.lock().unwrap() = true;
    mino.send_echo(OTHER_IP, 1, b"wait").unwrap();
    cable.give(request(OTHER_IP, MINO_IP));
    let now = 2 * MILLISECOND;
    assert_eq!(mino.poll(now), Next::At(now + MILLISECOND), "a rest, not a loop without end");
    assert_eq!(cable.toward.lock().unwrap().len(), 1, "a request that cannot be answered waits on the card");
    *cable.full.lock().unwrap() = false;
    settle(&mut mino, now + MILLISECOND);
    assert_eq!(cable.sent().len(), 2, "the echo and the answer");
}

#[test]
fn a_full_card_does_not_hold_the_local_loop() {
    let (mut mino, cable) = mino();
    settle(&mut mino, MILLISECOND);
    mino.send_echo(Ipv4Addr::LOCALHOST, 1, b"loop").unwrap();
    // The request leaves with this poll; the next ones must read it, and its
    // reply, whatever the card says.
    mino.poll(2 * MILLISECOND);
    *cable.full.lock().unwrap() = true;
    settle(&mut mino, 3 * MILLISECOND);
    assert_eq!(mino.receive_echo().map(|echo| echo.sequence), Some(1));
}

/// Only reading empties the local loop: it must be possible when it is full.
#[test]
fn a_full_local_loop_can_still_be_read() {
    let mut wire = Wire::new(None, MINO);
    let mut frame = ethernet(MINO, MINO, EthernetProtocol::Unknown(0x88B5), &[0; 46]);
    let mut sent = 0;
    while let Some(room) = wire.transmit(Instant::ZERO) {
        frame[14] = sent;
        room.consume(frame.len(), |bytes| bytes.copy_from_slice(&frame));
        sent += 1;
        assert!(sent < 200, "a bound");
    }
    assert!(!wire.ready() && sent >= 32);
    for number in 0..sent {
        let (received, _room) = wire.receive(Instant::ZERO).expect("a frame that waits");
        received.consume(|bytes| assert_eq!(bytes[14], number, "in order"));
    }
    assert!(wire.receive(Instant::ZERO).is_none() && wire.ready());
}

#[test]
fn a_silent_machine_is_asked_again_then_forgotten() {
    let (mut mino, cable) = mino();
    let silent = Ipv4Addr::new(10, 0, 2, 99);
    mino.send_echo(silent, 1, b"?").unwrap();
    let Next::At(again) = settle(&mut mino, MILLISECOND) else { panic!("it asks again") };
    assert!((1..=1000 * MILLISECOND).contains(&(again - MILLISECOND)));
    settle(&mut mino, again);
    assert_eq!(cable.sent().len(), 2, "one ARP request a second");
    mino.cancel_echoes();
    assert_eq!(settle(&mut mino, again), Next::Idle);
    mino.send_echo(Ipv4Addr::LOCALHOST, 2, b"!").unwrap();
    settle(&mut mino, again);
    assert_eq!(mino.receive_echo().map(|echo| echo.sequence), Some(2));
}

#[test]
fn too_many_echoes_or_too_long_a_one_are_refused() {
    let (mut mino, _cable) = mino();
    assert_eq!(mino.send_echo(OTHER_IP, 0, &[0; ECHO_DATA_BYTES + 1]), Err(EchoError::Length));
    for address in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
        assert_eq!(mino.send_echo(address, 0, b""), Err(EchoError::Address), "{address}");
    }
    let accepted = (0..100).take_while(|&n| mino.send_echo(OTHER_IP, n, b"x").is_ok()).count();
    assert_eq!(accepted, 8);
    assert_eq!(mino.send_echo(OTHER_IP, 0, b"x"), Err(EchoError::Full));
}

#[test]
fn an_address_no_machine_can_have_is_refused() {
    let cable = Cable::default();
    let mut mino = stack(&cable, MINO);
    for address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "10.0.2.255", "10.0.2.0"] {
        assert_eq!(mino.set_address(address.parse().unwrap(), 24, None), Err(AddressError::Address), "{address}");
    }
    for prefix in [0, 33, 255] {
        assert_eq!(mino.set_address(MINO_IP, prefix, None), Err(AddressError::Prefix));
    }
    for gateway in ["10.0.3.1", "0.0.0.0", "10.0.2.255", "10.0.2.15"] {
        let gateway = Some(gateway.parse().unwrap());
        assert_eq!(mino.set_address(MINO_IP, 24, gateway), Err(AddressError::Gateway), "{gateway:?}");
    }
    assert_eq!(mino.set_address(MINO_IP, 31, None), Ok(()), "a network of two machines");
}

fn correct_checksums(frame: &mut [u8]) {
    let Ok(mut frame) = EthernetFrame::new_checked(frame) else { return };
    let Ok(mut packet) = Ipv4Packet::new_checked(frame.payload_mut()) else { return };
    packet.fill_checksum();
    let (from, to) = (packet.src_addr().into(), packet.dst_addr().into());
    if packet.next_header() == IpProtocol::Udp {
        if let Ok(mut udp) = UdpPacket::new_checked(packet.payload_mut()) {
            udp.fill_checksum(&from, &to);
        }
    } else if let Ok(mut icmp) = Icmpv4Packet::new_checked(packet.payload_mut()) {
        icmp.fill_checksum();
    }
}

/// Frames that a hostile neighbour would try: good ones with some bytes
/// changed, cut, or made longer. None may stop the system (a panic), and Mino
/// still answers after them.
#[test]
fn damaged_frames_change_nothing() {
    let (mut mino, cable) = mino();
    let port = mino.open_udp(None, 2000, 4096).unwrap();
    let reply = Icmpv4Repr::EchoReply { ident: 0x4D4E, seq_no: 9, data: b"reply" };
    let good = [
        request(OTHER_IP, MINO_IP),
        request(OTHER_IP, Ipv4Addr::BROADCAST),
        echo(OTHER_IP, MINO_IP, reply),
        arp(ArpOperation::Request, OTHER_IP, MINO_IP),
        arp(ArpOperation::Reply, OTHER_IP, MINO_IP),
        datagram(2000, b"for a socket"),
        datagram(2001, b"for nobody"),
    ];
    // xorshift64: the same frames at every run.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let (mut now, mut answered, mut received) = (0, 0, 0);
    for _ in 0..50_000 {
        let mut frame = good[random(good.len())].clone();
        for _ in 0..random(4) {
            // The headers, where the lengths and the types are, more often.
            let at = if random(4) == 0 { random(frame.len()) } else { random(42.min(frame.len())) };
            frame[at] = random(256) as u8;
        }
        match random(6) {
            0 => frame.truncate(random(frame.len() + 1)),
            1 => frame.resize(random(MAXIMUM_FRAME + 1), 0xFF),
            _ => {}
        }
        // Half of them with good checksums, to go past the first checks.
        if random(2) == 0 {
            correct_checksums(&mut frame);
        }
        cable.give(frame);
        now += MILLISECOND;
        settle(&mut mino, now);
        while mino.receive_echo().is_some() {}
        while let Some(datagram) = mino.receive_udp(&port) {
            assert!(datagram.data.len() <= DATAGRAM_BYTES);
            received += 1;
        }
        answered += cable.sent().len();
    }
    assert!((5_000..50_000).contains(&answered), "{answered} answers: some frames pass every check, some do not");
    assert!((1_000..10_000).contains(&received), "{received} datagrams: some are good, some are not");
    cable.give(arp(ArpOperation::Request, OTHER_IP, MINO_IP));
    cable.give(request(OTHER_IP, MINO_IP));
    settle(&mut mino, now + MILLISECOND);
    assert_eq!(cable.sent().len(), 2, "it still answers");
}
