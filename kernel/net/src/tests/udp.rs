//! Datagrams: between two stacks, by the local loop, to machines that are not
//! there.

use super::*;

const WINDOW: usize = 8192;
const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const SECOND: u64 = 1_000 * MILLISECOND;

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

#[test]
fn two_machines_send_each_other_datagrams() {
    let (mut mino, mut other) = two();
    let mine = mino.open_udp(None, 2000, WINDOW).unwrap();
    let theirs = other.open_udp(Some(OTHER_IP), 69, WINDOW).unwrap();
    let longest: Vec<u8> = (0..DATAGRAM_BYTES).map(|at| at as u8).collect();
    let datagrams = [b"first".to_vec(), Vec::new(), longest];
    for data in &datagrams {
        mino.send_udp(&mine, end(ANY, 2000), end(OTHER_IP, 69), data.clone(), 0).unwrap();
    }
    exchange(&mut mino, &mut other, 0);
    assert_eq!(other.received_udp(&theirs), 5 + DATAGRAM_BYTES);
    assert_eq!(other.peek_udp(&theirs).unwrap().data, b"first");
    for data in datagrams {
        // From the address by which Mino goes there.
        assert_eq!(other.receive_udp(&theirs), Some(Datagram { from: end(MINO_IP, 2000), data }));
    }
    assert_eq!(other.receive_udp(&theirs), None);

    other.send_udp(&theirs, end(OTHER_IP, 69), end(MINO_IP, 2000), b"answer".to_vec(), 0).unwrap();
    exchange(&mut mino, &mut other, 0);
    assert_eq!(mino.receive_udp(&mine), Some(Datagram { from: end(OTHER_IP, 69), data: b"answer".to_vec() }));
    assert_eq!(settle(&mut mino, 0), Next::Idle, "nothing is left to do");
}

/// Its neighbour is not known yet: an empty datagram waits for it like another,
/// though it has no byte in `smoltcp`'s buffer.
#[test]
fn an_empty_datagram_waits_for_its_neighbour() {
    let (mut mino, mut other) = two();
    let mine = mino.open_udp(None, 2000, WINDOW).unwrap();
    let theirs = other.open_udp(None, 69, WINDOW).unwrap();
    mino.send_udp(&mine, end(ANY, 2000), end(OTHER_IP, 69), Vec::new(), 0).unwrap();
    assert!(!other.is_readable_udp(&theirs));
    exchange(&mut mino, &mut other, 0);
    assert!(other.is_readable_udp(&theirs), "it has no byte, and it is there");
    assert_eq!(other.receive_udp(&theirs), Some(Datagram { from: end(MINO_IP, 2000), data: Vec::new() }));
    assert!(!other.is_readable_udp(&theirs));
    assert_eq!(settle(&mut mino, 0), Next::Idle);
}

#[test]
fn a_machine_sends_itself_datagrams_without_a_card() {
    let mut alone = Stack::new(None, 1, 0);
    let everywhere = alone.open_udp(None, 1000, WINDOW).unwrap();
    let here = alone.open_udp(Some(Ipv4Addr::LOCALHOST), 1001, WINDOW).unwrap();
    // More than the local loop holds at once.
    let mut waiting = Vec::new();
    for number in 0..200u8 {
        alone.send_udp(&everywhere, end(ANY, 1000), end(Ipv4Addr::LOCALHOST, 1001), std::vec![number], 0).unwrap();
        settle(&mut alone, 0);
        waiting.push(alone.receive_udp(&here).unwrap());
    }
    assert!(waiting.iter().enumerate().all(|(at, datagram)| {
        *datagram == Datagram { from: end(Ipv4Addr::LOCALHOST, 1000), data: std::vec![at as u8] }
    }));
    let unreachable = alone.send_udp(&everywhere, end(ANY, 1000), end(OTHER_IP, 1), Vec::new(), 0);
    assert_eq!(unreachable, Err(SendError::Unreachable));
    assert_eq!(alone.source_for(OTHER_IP), None);
    assert_eq!(settle(&mut alone, 0), Next::Idle);
}

#[test]
fn a_port_of_the_loop_is_not_heard_from_the_cable_and_does_not_reach_it() {
    let (mut mino, mut other) = two();
    let here = mino.open_udp(Some(Ipv4Addr::LOCALHOST), 53, WINDOW).unwrap();
    let theirs = other.open_udp(None, 2000, WINDOW).unwrap();
    other.send_udp(&theirs, end(ANY, 2000), end(MINO_IP, 53), b"?".to_vec(), 0).unwrap();
    exchange(&mut mino, &mut other, 0);
    assert_eq!(mino.receive_udp(&here), None);
    let from = end(Ipv4Addr::LOCALHOST, 53);
    assert_eq!(mino.send_udp(&here, from, end(OTHER_IP, 2000), Vec::new(), 0), Err(SendError::Source));
    assert_eq!(mino.send_udp(&here, from, end(MINO_IP, 2000), Vec::new(), 0), Ok(()));
}

#[test]
fn a_datagram_that_cannot_go_is_refused() {
    let (mut mino, _cable) = mino();
    let port = mino.open_udp(None, 2000, WINDOW).unwrap();
    let mut send = |to, length| mino.send_udp(&port, end(ANY, 2000), to, std::vec![0; length], 0);
    assert_eq!(send(end(OTHER_IP, 1), DATAGRAM_BYTES + 1), Err(SendError::Length));
    assert_eq!(send(end(OTHER_IP, 0), 1), Err(SendError::Address));
    assert_eq!(send(end(ANY, 1), 1), Err(SendError::Address));
    assert_eq!(send(end(Ipv4Addr::new(127, 0, 0, 2), 1), 1), Err(SendError::Unreachable));
    assert_eq!(mino.open_udp(None, 0, WINDOW), None);
}

/// Every machine hears a broadcast, whose datagram waits for no neighbour.
#[test]
fn a_broadcast_leaves_at_once() {
    let (mut mino, mut other) = two();
    let mine = mino.open_udp(None, 68, WINDOW).unwrap();
    let theirs = other.open_udp(None, 67, WINDOW).unwrap();
    for to in [Ipv4Addr::BROADCAST, Ipv4Addr::new(10, 0, 2, 255)] {
        mino.send_udp(&mine, end(ANY, 68), end(to, 67), b"who?".to_vec(), 0).unwrap();
        settle(&mut mino, 0);
        assert_eq!(mino.unsent_udp(&mine), 0);
        settle(&mut other, 0);
        assert_eq!(other.receive_udp(&theirs).map(|datagram| datagram.from), Some(end(MINO_IP, 68)));
    }
    // It needs no gateway either, and the other machine has none.
    let everyone = [Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 251)];
    for to in everyone {
        assert_eq!(other.send_udp(&theirs, end(ANY, 67), end(to, 68), b"me".to_vec(), 0), Ok(()));
    }
    exchange(&mut mino, &mut other, 0);
    assert_eq!(other.unsent_udp(&theirs), 0);
    assert_eq!(mino.receive_udp(&mine).map(|datagram| datagram.from), Some(end(OTHER_IP, 67)));
}

/// Of three neighbours, two are not there: the third gets its datagram as soon
/// as `smoltcp` may ask for it, whatever waits before.
#[test]
fn a_silent_neighbour_holds_nobody_but_itself() {
    let (mut mino, cable) = mino();
    let port = mino.open_udp(None, 2000, WINDOW).unwrap();
    let silent = [Ipv4Addr::new(10, 0, 2, 98), Ipv4Addr::new(10, 0, 2, 99)];
    for to in [silent[0], silent[1], silent[0], OTHER_IP] {
        mino.send_udp(&port, end(ANY, 2000), end(to, 9), b"x".to_vec(), 0).unwrap();
    }
    let mut asked_for = Vec::new();
    let mut now = 0;
    while mino.unsent_udp(&port) == 4 {
        assert!(now < 3 * SECOND, "the third neighbour waits for the others");
        let next = settle(&mut mino, now);
        let requests = asked(&cable);
        if requests.contains(&OTHER_IP) {
            cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
            settle(&mut mino, now);
        }
        asked_for.extend(requests);
        let Next::At(due) = next else { panic!("datagrams wait: {next:?}") };
        now = due.max(now + 1);
    }
    assert_eq!(asked_for, [silent[0], silent[1], OTHER_IP], "each in its turn");
    assert_eq!(cable.sent().iter().filter_map(|frame| ipv4_ends(frame)).count(), 1);

    // The others are lost, and nothing remains to be done.
    assert_eq!(settle(&mut mino, 3 * SECOND), Next::Idle);
    assert_eq!(mino.unsent_udp(&port), 0);
}

#[test]
fn what_nobody_reads_has_a_limit() {
    let mut alone = Stack::new(None, 1, 0);
    let from = alone.open_udp(None, 1000, WINDOW).unwrap();
    let to = alone.open_udp(None, 1001, 100).unwrap();
    let send = |alone: &mut Stack, length: usize| {
        alone.send_udp(&from, end(ANY, 1000), end(Ipv4Addr::LOCALHOST, 1001), std::vec![7; length], 0).unwrap();
        settle(alone, 0);
    };
    // The first is longer than the window: it is kept, alone.
    send(&mut alone, 300);
    send(&mut alone, 0);
    assert_eq!(alone.received_udp(&to), 300);
    assert_eq!(alone.receive_udp(&to).unwrap().data.len(), 300);
    assert_eq!(alone.receive_udp(&to), None, "the second was lost");
    // Empty ones count too.
    (0..50).for_each(|_| send(&mut alone, 0));
    let kept = std::iter::from_fn(|| alone.receive_udp(&to)).count();
    assert_eq!(kept, 3);
    alone.set_udp_window(&to, 1000);
    (0..50).for_each(|_| send(&mut alone, 0));
    assert_eq!(std::iter::from_fn(|| alone.receive_udp(&to)).count(), 35);
}

#[test]
fn a_connected_port_hears_only_its_peer() {
    let mut alone = Stack::new(None, 1, 0);
    let here = |port| end(Ipv4Addr::LOCALHOST, port);
    let ports: Vec<_> = (1000..1003).map(|port| alone.open_udp(None, port, WINDOW).unwrap()).collect();
    let both = |alone: &mut Stack| {
        for (at, port) in [(1, 1001), (2, 1002)] {
            alone.send_udp(&ports[at], end(ANY, port), here(1000), std::vec![at as u8], 0).unwrap();
        }
        settle(alone, 0);
    };
    let senders = |alone: &mut Stack| -> Vec<u16> {
        std::iter::from_fn(|| alone.receive_udp(&ports[0])).map(|datagram| datagram.from.port()).collect()
    };
    both(&mut alone);
    alone.connect_udp(&ports[0], Some(here(1002)));
    both(&mut alone);
    assert_eq!(senders(&mut alone), [1002, 1002]);
    alone.connect_udp(&ports[0], None);
    both(&mut alone);
    assert_eq!(senders(&mut alone), [1001, 1002]);
}

#[test]
fn a_port_closed_right_after_sending_has_sent() {
    let (mut mino, mut other) = two();
    let theirs = other.open_udp(None, 9, WINDOW).unwrap();
    let mine = mino.open_udp(None, 2000, WINDOW).unwrap();
    mino.send_udp(&mine, end(ANY, 2000), end(OTHER_IP, 9), b"last words".to_vec(), 0).unwrap();
    mino.close_udp(mine);
    exchange(&mut mino, &mut other, 0);
    assert_eq!(other.receive_udp(&theirs).unwrap().data, b"last words");
    // Its number is free again, and what comes for it meanwhile is lost.
    other.send_udp(&theirs, end(ANY, 9), end(MINO_IP, 2000), b"late".to_vec(), 0).unwrap();
    exchange(&mut mino, &mut other, 0);
    let again = mino.open_udp(None, 2000, WINDOW).unwrap();
    assert_eq!(mino.receive_udp(&again), None);
}

/// Programs that never read, each with a large buffer.
#[test]
fn all_the_ports_together_have_a_limit() {
    let mut alone = Stack::new(None, 1, 0);
    let from = alone.open_udp(None, 1000, WINDOW).unwrap();
    let ports: Vec<_> = (0..80).map(|n| alone.open_udp(None, 1001 + n, 1 << 20).unwrap()).collect();
    for n in 0..80 {
        for _ in 0..40 {
            let data = std::vec![0; DATAGRAM_BYTES];
            alone.send_udp(&from, end(ANY, 1000), end(Ipv4Addr::LOCALHOST, 1001 + n), data, 0).unwrap();
            settle(&mut alone, 0);
        }
    }
    let kept: usize = ports.iter().map(|port| alone.received_udp(port)).sum();
    // 4 MiB, each datagram counted with its headers.
    assert_eq!(kept / DATAGRAM_BYTES, 4 * 1024 * 1024 / 1500);
}

/// What ports held when they closed counts no more: the limit common to all
/// would otherwise close the network little by little.
#[test]
fn a_closed_port_gives_back_what_it_held() {
    let mut alone = Stack::new(None, 1, 0);
    let from = alone.open_udp(None, 1000, WINDOW).unwrap();
    // 40 datagrams of 1 500 bytes in 80 ports: 4.8 MB, past the 4 MiB of all.
    for _ in 0..80 {
        let to = alone.open_udp(None, 1001, 1 << 20).unwrap();
        for _ in 0..40 {
            let data = std::vec![0; DATAGRAM_BYTES];
            alone.send_udp(&from, end(ANY, 1000), end(Ipv4Addr::LOCALHOST, 1001), data, 0).unwrap();
            settle(&mut alone, 0);
        }
        assert_eq!(alone.received_udp(&to), 40 * DATAGRAM_BYTES);
        alone.close_udp(to);
    }
}

#[test]
fn a_port_has_a_budget_while_its_datagrams_wait() {
    let (mut mino, cable) = mino();
    let port = mino.open_udp(None, 2000, WINDOW).unwrap();
    let other = mino.open_udp(None, 2001, WINDOW).unwrap();
    assert!(mino.has_room_udp(&port, DATAGRAM_BYTES, 10), "the first always");
    mino.send_udp(&port, end(ANY, 2000), end(OTHER_IP, 9), std::vec![0; 72], 0).unwrap();
    assert!(mino.has_room_udp(&port, 72, 200) && !mino.has_room_udp(&port, 73, 200));
    assert!(mino.has_room_udp(&other, 73, 200), "each its own");
    // The card takes nothing, then all.
    settle(&mut mino, 0);
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    *cable.full.lock().unwrap() = true;
    assert_eq!(settle(&mut mino, 0), Next::At(MILLISECOND));
    assert_eq!(mino.unsent_udp(&port), 1);
    *cable.full.lock().unwrap() = false;
    settle(&mut mino, MILLISECOND);
    assert_eq!(mino.unsent_udp(&port), 0);
    assert!(mino.has_room_udp(&port, 1000, 200));

    // All ports together have one too.
    let mut sent = 0;
    while mino.has_room_udp(&other, DATAGRAM_BYTES, usize::MAX) {
        let to = end(Ipv4Addr::new(10, 0, 2, 99), 9);
        mino.send_udp(&other, end(ANY, 2001), to, std::vec![0; DATAGRAM_BYTES], 0).unwrap();
        sent += 1;
    }
    assert_eq!(sent, 1024 * 1024 / 1500);
    let more = mino.send_udp(&port, end(ANY, 2000), end(OTHER_IP, 9), std::vec![0; DATAGRAM_BYTES], 0);
    assert_eq!(more, Err(SendError::Full));
}
