//! A machine that gets its address from the network: before it has one, when it
//! changes, and when its lease is renewed.

use super::*;

const WINDOW: usize = 8192;
const CLIENT: u16 = 68;
const SERVER: u16 = 67;

/// Mino without an address, a port open for DHCP, and its end of the cable.
fn unnamed() -> (Stack, UdpPort, Cable) {
    let cable = Cable::default();
    let mut stack = stack(&cable, MINO);
    let port = stack.open_udp(None, CLIENT, WINDOW).unwrap();
    (stack, port, cable)
}

/// A datagram from the port 67 of the other machine, in a frame for `station`.
fn from_the_server(station: MacAddress, to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let udp = UdpRepr { src_port: SERVER, dst_port: to.port() };
    let ip = Ipv4Repr {
        src_addr: OTHER_IP,
        dst_addr: *to.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + data.len(),
        hop_limit: 64,
    };
    let ethernet = EthernetRepr {
        src_addr: EthernetAddress(OTHER),
        dst_addr: EthernetAddress(station),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut bytes = std::vec![0; ethernet.buffer_len() + ip.buffer_len() + ip.payload_len];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
    ethernet.emit(&mut frame);
    let mut packet = Ipv4Packet::new_unchecked(frame.payload_mut());
    ip.emit(&mut packet, &ChecksumCapabilities::default());
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        data.len(),
        |payload| payload.copy_from_slice(data),
        &ChecksumCapabilities::default(),
    );
    bytes
}

#[test]
fn a_machine_without_an_address_asks_everyone() {
    let (mut mino, port, cable) = unnamed();
    let everyone = end(Ipv4Addr::BROADCAST, SERVER);
    mino.send_udp(&port, end(ANY, CLIENT), everyone, b"an address?".to_vec(), 0).unwrap();
    settle(&mut mino, 0);
    let frames = cable.sent();
    assert_eq!(frames.len(), 1, "nobody is asked where everyone is");
    let frame = EthernetFrame::new_checked(&frames[0][..]).unwrap();
    assert_eq!((frame.src_addr(), frame.dst_addr()), (EthernetAddress(MINO), EthernetAddress::BROADCAST));
    let packet = Ipv4Packet::new_checked(frame.payload()).unwrap();
    assert_eq!((packet.src_addr(), packet.dst_addr()), (ANY, Ipv4Addr::BROADCAST));
    let udp = UdpPacket::new_checked(packet.payload()).unwrap();
    assert_eq!((udp.src_port(), udp.dst_port(), udp.payload()), (CLIENT, SERVER, &b"an address?"[..]));
    // Nobody else can be reached, and nothing can without a card.
    let to_one = mino.send_udp(&port, end(ANY, CLIENT), end(OTHER_IP, SERVER), Vec::new(), 0);
    assert_eq!(to_one, Err(SendError::Unreachable));
    let mut alone = Stack::new(None, 1, 0);
    let port = alone.open_udp(None, CLIENT, WINDOW).unwrap();
    let sent = alone.send_udp(&port, end(ANY, CLIENT), everyone, Vec::new(), 0);
    assert_eq!(sent, Err(SendError::Unreachable));
}

/// A server answers to everyone, or to the address that it offers: the machine
/// has not said that it cannot hear it (RFC 2131, 4.1; ReactOS's client never
/// does).
#[test]
fn a_machine_without_an_address_hears_the_server() {
    let (mut mino, port, cable) = unnamed();
    let answers = [
        (MacAddress::from([0xFF; 6]), end(Ipv4Addr::BROADCAST, CLIENT), &b"to everyone"[..]),
        (MINO, end(Ipv4Addr::BROADCAST, CLIENT), &b"to its station"[..]),
        (MINO, end(MINO_IP, CLIENT), &b"to the address offered"[..]),
    ];
    for (station, to, data) in answers {
        cable.give(from_the_server(station, to, data));
        settle(&mut mino, 0);
        let datagram = mino.receive_udp(&port).unwrap_or_else(|| panic!("{:?}", std::str::from_utf8(data)));
        assert_eq!(datagram, Datagram { from: end(OTHER_IP, SERVER), data: data.to_vec() });
    }
}

/// Only that: another port, another machine's frame, a damaged one, and all of
/// it once the machine has its address.
#[test]
fn a_machine_without_an_address_hears_nothing_else() {
    let (mut mino, port, cable) = unnamed();
    let other_port = mino.open_udp(None, 2000, WINDOW).unwrap();
    let good = from_the_server(MINO, end(MINO_IP, CLIENT), b"an offer");
    let damaged = |at: usize| {
        let mut frame = good.clone();
        frame[at] ^= 1;
        frame
    };
    cable.give(from_the_server(MINO, end(MINO_IP, 2000), b"another port"));
    cable.give(from_the_server(OTHER, end(MINO_IP, CLIENT), b"another station"));
    // The time to live, that the header's checksum covers, and the data.
    cable.give(damaged(14 + 8));
    cable.give(damaged(good.len() - 1));
    for length in 0..good.len() {
        cable.give(good[..length].to_vec());
    }
    settle(&mut mino, 0);
    assert_eq!((mino.receive_udp(&port), mino.receive_udp(&other_port)), (None, None));
    assert!(cable.sent().is_empty(), "nor does it answer");

    mino.set_address(Ipv4Addr::new(10, 0, 2, 16), 24, None).unwrap();
    cable.give(good);
    settle(&mut mino, 0);
    assert_eq!(mino.receive_udp(&port), None, "another machine's address");
}

/// A connection from Mino to the port 80 of the other machine, established.
fn connected(mino: &mut Stack, other: &mut Stack) -> (TcpConnection, TcpConnection) {
    let door = other.listen_tcp(None, 80, 1);
    let mine = mino.connect_tcp(end(ANY, 2000), end(OTHER_IP, 80), 0).unwrap();
    exchange(mino, other, 0);
    let theirs = other.accept_tcp(&door).unwrap();
    assert_eq!(mino.state_tcp(&mine), TcpState::Connected);
    (mine, theirs)
}

/// ReactOS's client takes the address away and gives it back each time it renews
/// its lease.
#[test]
fn an_address_that_comes_back_keeps_its_connections() {
    let (mut mino, mut other) = two();
    let (mine, theirs) = connected(&mut mino, &mut other);
    mino.remove_address(SECOND);
    assert_eq!((mino.network(), mino.gateway(), mino.owns(MINO_IP)), (None, None, false));
    let new = mino.connect_tcp(end(ANY, 2001), end(OTHER_IP, 80), SECOND);
    assert_eq!(new.err(), Some(ConnectError::Unreachable), "nothing new leaves from it");
    assert_eq!(mino.send_tcp(&mine, b"still here"), 10);
    exchange(&mut mino, &mut other, SECOND);
    let mut buffer = [0; 16];
    assert_eq!(other.receive_tcp(&theirs, &mut buffer), 10, "what was open goes on");

    mino.set_address(MINO_IP, 24, Some(OTHER_IP)).unwrap();
    assert_eq!((mino.network(), mino.gateway()), (Some((MINO_IP, 24)), Some(OTHER_IP)));
    exchange(&mut mino, &mut other, 20 * SECOND);
    assert_eq!(mino.state_tcp(&mine), TcpState::Connected);
    assert_eq!(other.send_tcp(&theirs, b"me too"), 6);
    exchange(&mut mino, &mut other, 21 * SECOND);
    assert_eq!(mino.receive_tcp(&mine, &mut buffer), 6);
}

#[test]
fn an_address_that_does_not_come_back_is_lost() {
    let (mut mino, mut other) = two();
    let (mine, _theirs) = connected(&mut mino, &mut other);
    mino.remove_address(SECOND);
    let Next::At(due) = settle(&mut mino, SECOND) else { panic!("the stack must come back to it") };
    assert!(due > SECOND && due <= 4 * SECOND, "{due}");
    assert_eq!(mino.state_tcp(&mine), TcpState::Connected);
    settle(&mut mino, due);
    assert_eq!(mino.state_tcp(&mine), TcpState::Reset);
    mino.close_tcp(mine, due);
    assert_eq!(settle(&mut mino, due), Next::Idle);
    // Taken away twice, or when there is none: nothing.
    mino.remove_address(due);
    assert_eq!(settle(&mut mino, due), Next::Idle);
}

#[test]
fn another_address_cuts_the_connections_of_the_first() {
    let (mut mino, mut other) = two();
    let (mine, _theirs) = connected(&mut mino, &mut other);
    mino.remove_address(0);
    mino.set_address(Ipv4Addr::new(10, 0, 2, 16), 24, None).unwrap();
    assert_eq!(mino.state_tcp(&mine), TcpState::Reset);
    assert_eq!(settle(&mut mino, 60 * SECOND), Next::Idle, "the first one is not taken away again");
    assert_eq!(mino.network(), Some((Ipv4Addr::new(10, 0, 2, 16), 24)));
}

/// DHCP gives the gateway after the address.
#[test]
fn the_gateway_comes_after_the_address() {
    let (mut mino, port, cable) = unnamed();
    let far = end(Ipv4Addr::new(192, 0, 2, 1), 53);
    assert_eq!(mino.set_gateway(Some(OTHER_IP)), Err(AddressError::Gateway), "of no network");
    mino.set_address(MINO_IP, 24, None).unwrap();
    assert_eq!(mino.send_udp(&port, end(ANY, CLIENT), far, Vec::new(), 0), Err(SendError::Unreachable));
    for gateway in [MINO_IP, ANY, Ipv4Addr::BROADCAST, Ipv4Addr::new(10, 0, 2, 255), Ipv4Addr::new(10, 0, 3, 2)] {
        assert_eq!(mino.set_gateway(Some(gateway)), Err(AddressError::Gateway), "{gateway}");
    }
    mino.set_gateway(Some(OTHER_IP)).unwrap();
    assert_eq!(mino.gateway(), Some(OTHER_IP));
    mino.send_udp(&port, end(ANY, CLIENT), far, Vec::new(), 0).unwrap();
    settle(&mut mino, 0);
    assert_eq!(asked(&cable), [OTHER_IP], "the way out");
    mino.set_gateway(None).unwrap();
    assert_eq!((mino.gateway(), mino.network()), (None, Some((MINO_IP, 24))));
    assert_eq!(mino.send_udp(&port, end(ANY, CLIENT), far, Vec::new(), 0), Err(SendError::Unreachable));
}

#[test]
fn the_card_tells_its_state_and_its_traffic() {
    assert_eq!(Stack::new(None, 1, 0).card(), None);
    let (mut mino, port, cable) = unnamed();
    let silent =
        CardState { address: MINO, speed: Some(1_000_000_000), sent: Traffic::default(), received: Traffic::default() };
    assert_eq!(mino.card(), Some(silent));
    mino.send_udp(&port, end(ANY, CLIENT), end(Ipv4Addr::BROADCAST, SERVER), std::vec![0; 58], 0).unwrap();
    mino.send_udp(&port, end(ANY, CLIENT), end(Ipv4Addr::LOCALHOST, SERVER), std::vec![0; 58], 0).unwrap();
    let frame = from_the_server(MINO, end(MINO_IP, CLIENT), b"an offer");
    let bytes = frame.len() as u64;
    cable.give(frame);
    settle(&mut mino, 0);
    let one = |bytes| Traffic { frames: 1, bytes };
    // The local loop is not the card.
    assert_eq!(mino.card(), Some(CardState { sent: one(100), received: one(bytes), ..silent }));
    *cable.out.lock().unwrap() = true;
    assert_eq!(mino.card().unwrap().speed, None);
}

/// A phone plugged into a computer without a card: it plays one.
#[test]
fn a_card_may_come_to_a_stack_without_one() {
    let mut mino = Stack::new(None, 1, 0);
    let port = mino.open_udp(None, CLIENT, WINDOW).unwrap();
    let door = mino.listen_tcp(None, 80, 1);
    let here = mino.connect_tcp(end(ANY, 2000), end(Ipv4Addr::LOCALHOST, 80), 0).unwrap();
    settle(&mut mino, 0);
    let there = mino.accept_tcp(&door).expect("a call to itself");

    let cable = Cable::default();
    mino.plug(Box::new(Card { cable: cable.clone(), address: OTHER }));
    assert_eq!(mino.card().map(|card| card.address), Some(OTHER));
    assert_eq!(mino.network(), None);
    mino.send_udp(&port, end(ANY, CLIENT), end(Ipv4Addr::BROADCAST, SERVER), Vec::new(), SECOND).unwrap();
    settle(&mut mino, SECOND);
    let sent = cable.sent();
    assert_eq!(EthernetFrame::new_checked(&sent[0][..]).unwrap().src_addr(), EthernetAddress(OTHER));
    cable.give(from_the_server(OTHER, end(MINO_IP, CLIENT), b"an offer"));
    settle(&mut mino, SECOND);
    assert_eq!(mino.receive_udp(&port).map(|datagram| datagram.data), Some(b"an offer".to_vec()));
    mino.set_address(MINO_IP, 24, Some(OTHER_IP)).unwrap();

    // What the computer says to itself went on, and goes to its new address.
    assert_eq!(mino.send_tcp(&here, b"still here"), 10);
    for second in 2..8 {
        settle(&mut mino, second * SECOND);
    }
    let mut buffer = [0; 16];
    assert_eq!(mino.receive_tcp(&there, &mut buffer), 10);
    assert!(cable.sent().iter().all(|frame| frame[..6] != OTHER), "never by the card");
}

/// Its cable pulled out, then plugged into another network, as another station.
#[test]
fn an_unplugged_card_loses_its_address_at_once() {
    let (mut mino, mut other) = two();
    let (mine, _theirs) = connected(&mut mino, &mut other);
    mino.unplug();
    assert_eq!((mino.network(), mino.gateway(), mino.owns(MINO_IP)), (None, None, false));
    assert_eq!(mino.state_tcp(&mine), TcpState::Reset, "nobody waits for what cannot come");
    let call = mino.connect_tcp(end(ANY, 2001), end(OTHER_IP, 80), 0);
    assert_eq!(call.err(), Some(ConnectError::Unreachable));
    mino.close_tcp(mine, 0);
    assert_eq!(settle(&mut mino, 0), Next::Idle);
    assert_eq!(mino.card().map(|card| card.address), Some(MINO), "it is still there, as it was");

    let port = mino.open_udp(None, CLIENT, WINDOW).unwrap();
    let cable = Cable::default();
    let station = [0x02, 0x1A, 0x11, 0, 0, 7];
    mino.plug(Box::new(Card { cable: cable.clone(), address: station }));
    cable.give(from_the_server(MINO, end(MINO_IP, CLIENT), b"for the old station"));
    cable.give(from_the_server(station, end(Ipv4Addr::new(192, 168, 42, 9), CLIENT), b"an offer"));
    settle(&mut mino, SECOND);
    assert_eq!(mino.receive_udp(&port).map(|datagram| datagram.data), Some(b"an offer".to_vec()));
    assert_eq!(mino.receive_udp(&port), None);
}
