//! Connections: between two stacks, by the local loop, on a cable that loses
//! frames, with machines that are not there or that lie.

use smoltcp::wire::{IpAddress, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};

use super::*;
use crate::tcp::ConnectError;

const MINUTE: u64 = 60 * SECOND;

/// Mino, the other machine, their cable, and the time.
struct Machines {
    mino: Stack,
    other: Stack,
    cable: Cable,
    now: u64,
}

impl Machines {
    fn new() -> Self {
        let (mino, cable) = mino();
        let mut other = stack(&cable.other_end(), OTHER);
        other.set_address(OTHER_IP, 24, None).unwrap();
        Self { mino, other, cable, now: SECOND }
    }

    fn exchange(&mut self) {
        exchange(&mut self.mino, &mut self.other, self.now);
    }

    /// Lets `time` pass, each stack polled when it asked to be.
    fn pass(&mut self, time: u64) {
        let end = self.now + time;
        loop {
            self.exchange();
            let nexts = [settle(&mut self.mino, self.now), settle(&mut self.other, self.now)];
            let due = nexts.iter().filter_map(|next| if let Next::At(due) = next { Some(*due) } else { None }).min();
            self.now = due.map_or(end, |due| due.max(self.now + MILLISECOND)).min(end);
            if self.now == end {
                return self.exchange();
            }
        }
    }

    /// The same, but the other machine is off.
    fn pass_alone(&mut self, time: u64) {
        let end = self.now + time;
        while self.now < end {
            self.now = match settle(&mut self.mino, self.now) {
                Next::At(due) => due.max(self.now + MILLISECOND).min(end),
                _ => end,
            };
        }
        settle(&mut self.mino, self.now);
        self.cable.sent();
    }

    fn call(&mut self, port: u16) -> TcpConnection {
        self.mino.connect_tcp(end(ANY, port), end(OTHER_IP, 80), self.now).unwrap()
    }

    /// A connection from `port` of Mino to `listener` of the other machine, on its
    /// port 80: its two ends.
    fn connected(&mut self, listener: &TcpListener, port: u16) -> (TcpConnection, TcpConnection) {
        let here = self.call(port);
        self.exchange();
        assert_eq!(self.mino.state_tcp(&here), TcpState::Connected);
        (here, self.other.accept_tcp(listener).expect("it waits"))
    }

    /// The other machine listens on its port 80, and Mino is connected to it.
    fn pair() -> (Self, TcpConnection, TcpConnection) {
        let mut machines = Self::new();
        let listener = machines.other.listen_tcp(None, 80, 5);
        let (here, there) = machines.connected(&listener, 2000);
        machines.other.close_listener(listener, machines.now);
        (machines, here, there)
    }
}

/// Bytes that say where they are.
fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at ^ (at >> 8) ^ (at >> 16)) as u8).collect()
}

fn read(stack: &mut Stack, connection: &TcpConnection) -> Vec<u8> {
    let mut data = std::vec![0; stack.received_tcp(connection)];
    let length = stack.receive_tcp(connection, &mut data);
    assert_eq!(length, data.len());
    data
}

#[test]
fn two_machines_talk_and_part() {
    let (mut machines, here, there) = Machines::pair();
    assert_eq!(machines.mino.ends_tcp(&here), Some((end(MINO_IP, 2000), end(OTHER_IP, 80))));
    assert_eq!(machines.other.ends_tcp(&there), Some((end(OTHER_IP, 80), end(MINO_IP, 2000))));
    assert_eq!(machines.mino.send_tcp(&here, b"question"), 8);
    assert_eq!(machines.mino.unsent_tcp(&here), 8);
    machines.pass(20 * MILLISECOND);
    assert_eq!(machines.mino.unsent_tcp(&here), 0);

    // A look leaves it there, and a short buffer leaves the rest.
    let mut start = [0; 3];
    assert_eq!(machines.other.peek_tcp(&there, &mut start), 3);
    assert_eq!((&start, machines.other.received_tcp(&there)), (b"que", 8));
    assert_eq!(machines.other.receive_tcp(&there, &mut start), 3);
    assert_eq!((&start, read(&mut machines.other, &there)), (b"que", b"stion".to_vec()));
    assert!(!machines.other.has_ended_tcp(&there));

    // Mino has nothing more to say, and still hears the answer.
    machines.mino.finish_tcp(&here);
    assert_eq!(machines.mino.send_tcp(&here, b"more"), 0);
    assert!(!machines.mino.has_room_tcp(&here));
    machines.pass(MINUTE);
    assert!(machines.other.has_ended_tcp(&there) && machines.other.has_room_tcp(&there));
    assert_eq!(machines.other.send_tcp(&there, b"answer"), 6);
    machines.other.close_tcp(there, machines.now);
    machines.pass(20 * MILLISECOND);
    assert!(!machines.mino.has_ended_tcp(&here), "there is something to read before");
    assert_eq!(machines.other.connections(), 0, "Mino has acknowledged all of it");

    // It is still there once `smoltcp` has forgotten the connection.
    machines.pass(MINUTE);
    assert_eq!((machines.mino.state_tcp(&here), machines.mino.received_tcp(&here)), (TcpState::Connected, 6));
    assert_eq!(machines.mino.peek_tcp(&here, &mut start), 3);
    assert_eq!((machines.mino.receive_tcp(&here, &mut start), &start), (3, b"ans"));
    assert_eq!(read(&mut machines.mino, &here), b"wer");
    assert!(machines.mino.has_ended_tcp(&here));
    machines.mino.close_tcp(here, machines.now);
    assert_eq!(machines.mino.connections(), 0);
    assert_eq!(settle(&mut machines.mino, machines.now), Next::Idle);
}

#[test]
fn a_port_where_no_one_listens_refuses() {
    let mut machines = Machines::new();
    let here = machines.call(2000);
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Connecting);
    assert_eq!((machines.mino.send_tcp(&here, b"early"), machines.mino.has_room_tcp(&here)), (0, false));
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Refused);
    machines.mino.close_tcp(here, machines.now);
    machines.pass(2 * SECOND);
    assert_eq!(machines.mino.connections(), 0);
}

#[test]
fn a_machine_that_is_not_there_has_21_seconds() {
    for there in [OTHER_IP, Ipv4Addr::new(1, 1, 1, 1)] {
        let mut machines = Machines::new();
        // The second one is behind a gateway that is there and says nothing.
        machines.cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
        let here = machines.mino.connect_tcp(end(ANY, 2000), end(there, 80), machines.now).unwrap();
        machines.pass_alone(20 * SECOND);
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Connecting);
        machines.pass_alone(2 * SECOND);
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Silent);
        machines.mino.close_tcp(here, machines.now);
        assert_eq!(machines.mino.connections(), 0);
        assert_eq!(settle(&mut machines.mino, machines.now), Next::Idle);
    }
}

/// `smoltcp` asks for one neighbour a second, that of its first socket: the
/// calls to a machine that is not there would take each turn.
#[test]
fn a_machine_that_is_not_there_holds_nobody_but_itself() {
    let mut machines = Machines::new();
    let listener = machines.other.listen_tcp(None, 80, 5);
    let to_nobody = |machines: &mut Machines, port| {
        machines.mino.connect_tcp(end(ANY, port), end(SILENT, 80), machines.now).unwrap()
    };
    let mut silent = to_nobody(&mut machines, 2000);
    machines.pass(SECOND / 2);
    let (here, there) = machines.connected(&listener, 80);

    // Nor a connection whose neighbour was forgotten since.
    for port in 2001..2008 {
        machines.pass(22 * SECOND);
        assert_eq!(machines.mino.state_tcp(&silent), TcpState::Silent);
        machines.mino.close_tcp(silent, machines.now);
        silent = to_nobody(&mut machines, port);
        machines.pass(SECOND / 2);
    }
    assert_eq!(machines.mino.send_tcp(&here, b"after minutes"), 13);
    machines.exchange();
    assert_eq!(read(&mut machines.other, &there), b"after minutes");
}

/// Nor do datagrams to a machine that is not there hold a call.
#[test]
fn datagrams_that_wait_do_not_hold_a_call() {
    let mut machines = Machines::new();
    let _listener = machines.other.listen_tcp(None, 80, 5);
    let port = machines.mino.open_udp(None, 2000, 8192).unwrap();
    let mut here = None;
    for turn in 0..12 {
        machines.mino.send_udp(&port, end(ANY, 2000), end(SILENT, 9), b"x".to_vec(), machines.now).unwrap();
        machines.pass(SECOND / 4);
        if turn == 1 {
            here = Some(machines.call(2000));
        }
    }
    assert_eq!(machines.mino.state_tcp(&here.unwrap()), TcpState::Connected);
}

/// Each neighbour is asked for once a second until it answers.
#[test]
fn a_neighbour_is_asked_for_once_a_second() {
    let mut machines = Machines::new();
    let others: Vec<Ipv4Addr> = (100..140).map(|host| Ipv4Addr::new(10, 0, 2, host)).collect();
    // The first is behind the gateway.
    let calls: Vec<_> = [Ipv4Addr::new(1, 1, 1, 1), SILENT]
        .iter()
        .chain(&others)
        .zip(3000..)
        .map(|(&to, port)| machines.mino.connect_tcp(end(ANY, port), end(to, 80), machines.now).unwrap())
        .collect();
    let mut asked_for = Vec::new();
    for turn in 0..30 {
        settle(&mut machines.mino, machines.now);
        let mut requests = asked(&machines.cable);
        if turn == 1 {
            machines.cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
        }
        requests.sort();
        asked_for.push(requests);
        machines.now += SECOND / 10;
    }
    let all: Vec<_> = [&[OTHER_IP, SILENT][..], &others].concat();
    for (turn, requests) in asked_for.iter().enumerate() {
        let expected = match turn {
            0 => &all[..],
            10 | 20 => &all[1..],
            _ => &[],
        };
        assert_eq!(requests, expected, "after {turn} tenths of a second");
    }
    calls.into_iter().for_each(|call| machines.mino.close_tcp(call, machines.now));

    // The times that the stack gives are in whole microseconds.
    let mut machines = Machines::new();
    machines.now += 7;
    let end_of_test = machines.now + 10 * SECOND;
    let _call = machines.mino.connect_tcp(end(ANY, 2000), end(SILENT, 80), machines.now).unwrap();
    while machines.now < end_of_test {
        let Next::At(due) = settle(&mut machines.mino, machines.now) else { panic!("it waits") };
        machines.now = due;
    }
    assert_eq!(asked(&machines.cable), [SILENT; 11], "at once, then after each second");
}

/// An ARP packet that `smoltcp` does not believe tells nothing to Mino either: it
/// asks again.
#[test]
fn a_neighbour_that_lies_is_asked_for_again() {
    // The operation, the start of the sender's Ethernet address, that of the
    // station the frame goes to.
    for (at, lie) in [(14 + 6, [0, 9]), (14 + 8, [0xFF, 0xFF]), (0, [0x52, 0x55])] {
        let mut machines = Machines::new();
        let _silent = machines.mino.connect_tcp(end(ANY, 2000), end(SILENT, 80), machines.now).unwrap();
        let here = machines.call(2001);
        settle(&mut machines.mino, machines.now);
        assert_eq!(asked(&machines.cable), [OTHER_IP, SILENT]);
        let mut frame = arp(ArpOperation::Reply, OTHER_IP, MINO_IP);
        frame[at..at + 2].copy_from_slice(&lie);
        machines.cable.give(frame);
        machines.now += SECOND;
        settle(&mut machines.mino, machines.now);
        assert_eq!(asked(&machines.cable), [OTHER_IP, SILENT], "{lie:?}");
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Connecting);
    }
}

#[test]
fn a_call_that_cannot_go_is_refused() {
    let (mut mino, _cable) = mino();
    let mut call = |from: SocketAddrV4, to: SocketAddrV4| mino.connect_tcp(from, to, 0).err();
    let any = end(ANY, 2000);
    assert_eq!(call(any, end(ANY, 80)), Some(ConnectError::Address));
    assert_eq!(call(any, end(OTHER_IP, 0)), Some(ConnectError::Address));
    assert_eq!(call(any, end(Ipv4Addr::BROADCAST, 80)), Some(ConnectError::Address));
    assert_eq!(call(any, end(Ipv4Addr::new(10, 0, 2, 255), 80)), Some(ConnectError::Address));
    assert_eq!(call(any, end(Ipv4Addr::LOCALHOST, 2000)), Some(ConnectError::Address), "to itself");
    assert_eq!(call(end(Ipv4Addr::LOCALHOST, 2000), end(OTHER_IP, 80)), Some(ConnectError::Source));
    assert_eq!(call(any, end(OTHER_IP, 80)), None);
    assert_eq!(call(any, end(OTHER_IP, 80)), Some(ConnectError::InUse));
    assert_eq!(call(any, end(OTHER_IP, 81)), None, "another end");
    let mut alone = Stack::new(None, 1, 0);
    assert_eq!(alone.connect_tcp(any, end(OTHER_IP, 80), 0).err(), Some(ConnectError::Unreachable));
}

#[test]
fn a_port_has_as_many_waiting_as_it_said() {
    let mut machines = Machines::new();
    let listener = machines.other.listen_tcp(None, 80, 2);
    assert!(!machines.other.has_ready_tcp(&listener));
    let calls: Vec<_> = (2000..2004).map(|port| machines.call(port)).collect();
    machines.exchange();
    let states: Vec<_> = calls.iter().map(|call| machines.mino.state_tcp(call)).collect();
    use TcpState::{Connected, Refused};
    assert_eq!(states, [Connected, Connected, Refused, Refused]);
    assert!(machines.other.has_ready_tcp(&listener));

    // The oldest first; each one accepted leaves its place.
    let first = machines.other.accept_tcp(&listener).unwrap();
    assert_eq!(machines.other.ends_tcp(&first).unwrap().1, end(MINO_IP, 2000));
    let (_, second) = machines.connected(&listener, 2004);
    assert_eq!(machines.other.ends_tcp(&second).unwrap().1, end(MINO_IP, 2001));

    // The listener closes: the one that waits is cut, not those accepted.
    machines.other.close_listener(listener, machines.now);
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&calls[0]), Connected);
    assert_eq!(machines.mino.state_tcp(&calls[1]), Connected);
    assert_eq!(machines.other.connections(), 2);
    let late = machines.call(2005);
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&late), Refused);
}

#[test]
fn a_call_goes_to_the_listener_of_its_address() {
    let (mut mino, cable) = mino();
    let everywhere = mino.listen_tcp(None, 80, 5);
    let here = mino.listen_tcp(Some(MINO_IP), 80, 5);
    let local = mino.listen_tcp(Some(Ipv4Addr::LOCALHOST), 81, 5);
    let mut other = stack(&cable.other_end(), OTHER);
    other.set_address(OTHER_IP, 24, None).unwrap();
    let _a = other.connect_tcp(end(ANY, 1), end(MINO_IP, 80), 0).unwrap();
    let hidden = other.connect_tcp(end(ANY, 2), end(MINO_IP, 81), 0).unwrap();
    let _b = mino.connect_tcp(end(ANY, 3), end(Ipv4Addr::LOCALHOST, 80), 0).unwrap();
    let _c = mino.connect_tcp(end(ANY, 4), end(Ipv4Addr::LOCALHOST, 81), 0).unwrap();
    exchange(&mut mino, &mut other, 0);
    assert_eq!(other.state_tcp(&hidden), TcpState::Refused, "it listens on 127.0.0.1 only");
    let mut callers = |listener: &TcpListener| {
        let caller = mino.accept_tcp(listener).map(|connection| mino.ends_tcp(&connection).unwrap().1.port());
        assert!(!mino.has_ready_tcp(listener));
        caller
    };
    assert_eq!((callers(&here), callers(&everywhere), callers(&local)), (Some(1), Some(3), Some(4)));
}

/// A pseudo-random number, the next one of `state`.
fn chance(state: &mut u32) -> u32 {
    *state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    *state >> 16
}

/// What a bad cable does to the frames of `queue`.
fn spoil(queue: &Mutex<VecDeque<Vec<u8>>>, state: &mut u32) {
    let mut queue = queue.lock().unwrap();
    let mut after = VecDeque::new();
    for mut frame in queue.drain(..) {
        match chance(state) % 100 {
            0..4 => {}
            4..8 => after.extend([frame.clone(), frame]),
            8..12 => after.push_front(frame),
            12..16 => {
                let at = chance(state) as usize % frame.len();
                frame[at] ^= 1 << (chance(state) % 8);
                after.push_back(frame);
            }
            _ => after.push_back(frame),
        }
    }
    *queue = after;
}

/// Sends `data` on, as much as there is room for, and reads what came.
fn work(stack: &mut Stack, connection: &TcpConnection, data: &[u8], sent: &mut usize, received: &mut Vec<u8>) {
    *sent += stack.send_tcp(connection, &data[*sent..]);
    received.extend(read(stack, connection));
}

#[test]
fn a_cable_that_loses_doubles_and_spoils_frames_changes_nothing() {
    let data = bytes(200_000);
    for seed in 1..=4 {
        let (mut machines, here, there) = Machines::pair();
        let mut state = seed;
        let (mut sent, mut received) = ([0; 2], [Vec::new(), Vec::new()]);
        let limit = machines.now + 60 * MINUTE;
        while received.iter().any(|received| received.len() < data.len()) {
            assert!(machines.now < limit, "seed {seed}: {sent:?} sent");
            work(&mut machines.mino, &here, &data, &mut sent[0], &mut received[0]);
            work(&mut machines.other, &there, &data, &mut sent[1], &mut received[1]);
            settle(&mut machines.mino, machines.now);
            spoil(&machines.cable.from, &mut state);
            settle(&mut machines.other, machines.now);
            spoil(&machines.cable.toward, &mut state);
            machines.now += 5 * MILLISECOND;
        }
        assert!(received.iter().all(|received| *received == data), "seed {seed}");
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Connected);
        machines.mino.close_tcp(here, machines.now);
        machines.other.close_tcp(there, machines.now);
        machines.pass(2 * MINUTE);
        assert_eq!((machines.mino.connections(), machines.other.connections()), (0, 0));
    }
}

#[test]
fn a_machine_talks_to_itself() {
    let mut alone = Stack::new(None, 1, 0);
    let listener = alone.listen_tcp(None, 80, 5);
    let call = alone.connect_tcp(end(ANY, 2000), end(Ipv4Addr::LOCALHOST, 80), 0).unwrap();
    settle(&mut alone, 0);
    let answer = alone.accept_tcp(&listener).unwrap();
    let data = bytes(1_000_000);
    let (mut sent, mut received) = ([0; 2], [Vec::new(), Vec::new()]);
    let mut now = 0;
    while received.iter().any(|received| received.len() < data.len()) {
        assert!(now < 100 * SECOND);
        work(&mut alone, &call, &data, &mut sent[0], &mut received[0]);
        work(&mut alone, &answer, &data, &mut sent[1], &mut received[1]);
        now = match alone.poll(now) {
            Next::At(due) => due,
            _ => now,
        };
    }
    assert!(received.iter().all(|received| *received == data));
    // Nothing waits for a clock while there is something to send.
    assert!(now < SECOND, "{} ms", now / MILLISECOND);
}

#[test]
fn a_reader_that_stops_holds_its_sender_without_cutting_it() {
    let (mut machines, here, there) = Machines::pair();
    let data = bytes(300_000);
    let mut sent = 0;
    for _ in 0..100 {
        sent += machines.mino.send_tcp(&here, &data[sent..]);
        machines.pass(100 * MILLISECOND);
    }
    assert!(sent < 100_000 && !machines.mino.has_room_tcp(&here), "{sent} bytes went");
    machines.pass(10 * MINUTE);
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Connected);
    let mut received = Vec::new();
    for _ in 0..1000 {
        received.extend(read(&mut machines.other, &there));
        sent += machines.mino.send_tcp(&here, &data[sent..]);
        machines.pass(100 * MILLISECOND);
    }
    assert!(received == data);
}

/// Two small sends: the second waits for the first to be acknowledged, unless the
/// program is in a hurry.
#[test]
fn a_small_send_waits_for_the_one_before_it_or_not() {
    for (no_delay, first) in [(false, &b"one"[..]), (true, b"one, two")] {
        let (mut machines, here, there) = Machines::pair();
        machines.mino.set_no_delay_tcp(&here, no_delay);
        for data in [&b"one"[..], b", two"] {
            assert_eq!(machines.mino.send_tcp(&here, data), data.len());
            machines.exchange();
        }
        assert_eq!(read(&mut machines.other, &there), first, "in a hurry: {no_delay}");
        machines.pass(20 * MILLISECOND);
        assert_eq!(read(&mut machines.other, &there), b"one, two"[first.len()..]);
    }
}

#[test]
fn what_no_one_reads_resets_the_connection() {
    // Data was there when it closed.
    let (mut machines, here, there) = Machines::pair();
    machines.mino.send_tcp(&here, b"lost");
    machines.exchange();
    machines.other.close_tcp(there, machines.now);
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Reset);
    assert_eq!((machines.mino.send_tcp(&here, b"x"), machines.mino.has_ended_tcp(&here)), (0, false));
    assert_eq!(machines.other.connections(), 0);

    // It came after.
    let (mut machines, here, there) = Machines::pair();
    machines.other.close_tcp(there, machines.now);
    machines.exchange();
    assert!(machines.mino.has_ended_tcp(&here));
    machines.mino.send_tcp(&here, b"late");
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Reset);
    assert_eq!(machines.other.connections(), 0);
}

#[test]
fn a_reset_leaves_what_came_before_it() {
    let (mut machines, here, there) = Machines::pair();
    machines.other.send_tcp(&there, b"last words");
    machines.exchange();
    machines.other.abort_tcp(there, machines.now);
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Reset);
    assert_eq!(read(&mut machines.mino, &here), b"last words");
    assert!(!machines.mino.has_ended_tcp(&here), "it did not end: it was cut");
}

#[test]
fn a_closed_connection_sends_what_waits() {
    let (mut machines, here, there) = Machines::pair();
    let data = bytes(16 * 1024);
    assert_eq!(machines.mino.send_tcp(&here, &data), data.len());
    machines.mino.close_tcp(here, machines.now);
    machines.pass(SECOND);
    assert_eq!(read(&mut machines.other, &there), data);
    assert!(machines.other.has_ended_tcp(&there));
    machines.other.close_tcp(there, machines.now);
    machines.pass(5 * SECOND);
    assert_eq!((machines.mino.connections(), machines.other.connections()), (1, 0), "Mino hears late segments");
    machines.pass(6 * SECOND);
    assert_eq!(machines.mino.connections(), 0);
}

#[test]
fn a_quiet_connection_lives_and_ends_well() {
    let (mut machines, here, there) = Machines::pair();
    machines.mino.send_tcp(&here, b"one");
    machines.pass(180 * MINUTE);
    machines.mino.send_tcp(&here, b"two");
    machines.pass(180 * MINUTE);
    assert_eq!(read(&mut machines.other, &there), b"onetwo");
    // It ends, it is not cut.
    machines.mino.close_tcp(here, machines.now);
    machines.exchange();
    assert_eq!(machines.other.state_tcp(&there), TcpState::Connected);
    assert!(machines.other.has_ended_tcp(&there));
}

#[test]
fn a_machine_that_goes_away_has_a_minute_or_two() {
    // With data on its way, or with the end of the connection.
    for (finish, time) in [(false, 130), (true, 60)] {
        let (mut machines, here, _there) = Machines::pair();
        machines.pass(180 * MINUTE);
        if finish {
            machines.mino.finish_tcp(&here);
        } else {
            machines.mino.send_tcp(&here, b"anyone?");
        }
        machines.pass_alone((time - 1) * SECOND);
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Connected);
        machines.pass_alone(2 * SECOND);
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Silent);
        machines.mino.close_tcp(here, machines.now);
        machines.pass_alone(2 * SECOND);
        assert_eq!(machines.mino.connections(), 0);
    }
}

#[test]
fn a_closed_connection_does_not_wait_for_ever() {
    // The other machine is gone.
    let (mut machines, here, _there) = Machines::pair();
    machines.mino.send_tcp(&here, b"anyone?");
    machines.mino.close_tcp(here, machines.now);
    machines.pass_alone(59 * SECOND);
    assert_eq!(machines.mino.connections(), 1);
    machines.pass_alone(4 * SECOND);
    assert_eq!(machines.mino.connections(), 0);

    // It is there, and never ends.
    let (mut machines, here, there) = Machines::pair();
    machines.mino.close_tcp(here, machines.now);
    machines.pass(59 * SECOND);
    assert_eq!((machines.mino.connections(), machines.other.state_tcp(&there)), (1, TcpState::Connected));
    machines.pass(4 * SECOND);
    assert_eq!((machines.mino.connections(), machines.other.state_tcp(&there)), (0, TcpState::Reset));

    // It never reads.
    let (mut machines, _there, _) = closed_with_much_to_send();
    machines.pass(5 * MINUTE);
    assert_eq!(machines.mino.connections(), 0);
}

/// Mino closed a connection whose other machine has no room for what waits: the
/// two, the other end, and how much was sent.
fn closed_with_much_to_send() -> (Machines, TcpConnection, usize) {
    let (mut machines, here, there) = Machines::pair();
    let mut sent = 0;
    while machines.mino.has_room_tcp(&here) || sent < 65_536 {
        sent += machines.mino.send_tcp(&here, &bytes(4096));
        machines.pass(100 * MILLISECOND);
    }
    machines.mino.close_tcp(here, machines.now);
    (machines, there, sent)
}

#[test]
fn a_slow_reader_has_its_minute_again_each_time_it_reads() {
    let (mut machines, there, sent) = closed_with_much_to_send();
    let mut received = 0;
    for _ in 0..4 {
        machines.pass(50 * SECOND);
        received += machines.other.receive_tcp(&there, &mut [0; 4096]);
    }
    assert_eq!(received, 4 * 4096);
    machines.pass(SECOND);
    while machines.other.received_tcp(&there) > 0 {
        received += read(&mut machines.other, &there).len();
        machines.pass(SECOND);
    }
    assert_eq!((received, machines.other.has_ended_tcp(&there)), (sent, true));
}

#[test]
fn the_last_one_to_end_is_not_cut() {
    let (mut machines, here, there) = Machines::pair();
    machines.other.finish_tcp(&there);
    machines.pass(20 * MILLISECOND);
    assert!(machines.mino.has_ended_tcp(&here));
    machines.mino.finish_tcp(&here);
    machines.pass(20 * MILLISECOND);
    assert_eq!((machines.mino.state_tcp(&here), machines.mino.has_ended_tcp(&here)), (TcpState::Connected, true));
}

#[test]
fn a_lost_address_cuts_its_connections() {
    let (mut machines, here, there) = Machines::pair();
    let listener = machines.mino.listen_tcp(None, 80, 5);
    let local = machines.mino.connect_tcp(end(ANY, 3000), end(Ipv4Addr::LOCALHOST, 80), machines.now).unwrap();
    let _waiting = machines.other.connect_tcp(end(ANY, 3000), end(MINO_IP, 80), machines.now).unwrap();
    machines.other.send_tcp(&there, b"before");
    machines.exchange();
    assert_eq!(machines.mino.connections(), 4);
    machines.mino.set_address(MINO_IP, 24, None).unwrap();
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Connected, "the same address");

    machines.mino.set_address(Ipv4Addr::new(10, 0, 2, 16), 24, None).unwrap();
    machines.exchange();
    assert_eq!(machines.mino.state_tcp(&here), TcpState::Reset);
    assert_eq!(read(&mut machines.mino, &here), b"before");
    assert_eq!(machines.mino.state_tcp(&local), TcpState::Connected);
    let caller =
        machines.mino.accept_tcp(&listener).map(|call| machines.mino.ends_tcp(&call).unwrap().1.ip().is_loopback());
    assert_eq!((caller, machines.mino.has_ready_tcp(&listener)), (Some(true), false));
}

#[test]
fn the_same_ends_serve_again() {
    let mut machines = Machines::new();
    let listener = machines.other.listen_tcp(None, 80, 5);
    for turn in 0..20 {
        let (here, there) = machines.connected(&listener, 2000);
        // Each closes first in its turn: it is the one that waits for late segments.
        if turn % 2 == 0 {
            machines.mino.close_tcp(here, machines.now);
            machines.exchange();
            machines.other.close_tcp(there, machines.now);
        } else {
            machines.other.close_tcp(there, machines.now);
            machines.exchange();
            machines.mino.close_tcp(here, machines.now);
        }
        machines.exchange();
        assert_eq!(machines.mino.connections() + machines.other.connections(), 1, "turn {turn}");
    }
}

/// A machine whose end was not acknowledged still has the connection when a call
/// comes from the same ends: it does not answer it, but says its end again, which the
/// caller refuses.
#[test]
fn the_same_ends_serve_again_though_the_last_word_was_lost() {
    // The other machine says its end alone, after an answer, or as Mino says its own.
    for (answer, at_once) in [(0, false), (6, false), (0, true)] {
        let mut machines = Machines::new();
        let listener = machines.other.listen_tcp(None, 80, 5);
        let (here, there) = machines.connected(&listener, 2000);
        machines.mino.finish_tcp(&here);
        if at_once {
            settle(&mut machines.mino, machines.now);
        } else {
            machines.exchange();
        }
        assert_eq!(machines.other.send_tcp(&there, &b"answer"[..answer]), answer);
        machines.other.close_tcp(there, machines.now);
        settle(&mut machines.other, machines.now);
        // What Mino acknowledges is lost.
        machines.pass_alone(20 * MILLISECOND);
        assert_eq!(read(&mut machines.mino, &here).len(), answer);
        assert!(machines.mino.has_ended_tcp(&here));
        machines.mino.close_tcp(here, machines.now);
        assert_eq!(machines.other.connections(), 1);

        let here = machines.call(2000);
        machines.pass(5 * SECOND);
        assert_eq!(machines.mino.state_tcp(&here), TcpState::Connected, "{answer} bytes, {at_once}");
        let there = machines.other.accept_tcp(&listener).unwrap();
        assert_eq!(machines.other.send_tcp(&there, b"again"), 5);
        machines.exchange();
        assert_eq!(read(&mut machines.mino, &here), b"again");
    }
}

/// A segment for a call without an answer loses its end and its data's push, and only
/// if it is whole: a damaged one is not repaired.
#[test]
fn what_comes_to_a_call_is_refused_or_ignored() {
    let (mut mino, cable) = mino();
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    let call = mino.connect_tcp(end(MINO_IP, 80), end(OTHER_IP, 9), 0).unwrap();
    settle(&mut mino, 0);
    assert_eq!(answers(&cable), [(true, false, false)]);
    for control in [TcpControl::None, TcpControl::Psh, TcpControl::Fin] {
        let old = segment(end(OTHER_IP, 9), control, 100, Some(7));
        let mut damaged = old.clone();
        // The last byte of its window.
        damaged[14 + 20 + 15] ^= 1;
        cable.give(damaged);
        settle(&mut mino, 0);
        assert_eq!(answers(&cable), [], "{control:?}");
        cable.give(segment(end(OTHER_IP, 10), control, 100, None));
        settle(&mut mino, 0);
        answers(&cable);
        cable.give(old);
        settle(&mut mino, 0);
        assert_eq!(answers(&cable), [(false, false, true)], "{control:?}");
    }
    assert_eq!(mino.state_tcp(&call), TcpState::Connecting);
}

/// The end of a connection is acknowledged even when there is no room to wait for
/// late segments: one that has waited longer goes instead.
#[test]
fn the_last_word_leaves_without_room_for_the_dead() {
    let mut machines = Machines::new();
    let listener = machines.other.listen_tcp(None, 80, 200);
    let close = |machines: &mut Machines, (here, there): (TcpConnection, TcpConnection)| {
        machines.mino.close_tcp(here, machines.now);
        machines.exchange();
        machines.other.close_tcp(there, machines.now);
        machines.exchange();
    };
    let ends: Vec<_> = (0..10).map(|turn| machines.connected(&listener, 1000 + turn)).collect();
    for port in 2000..2300 {
        let ends = machines.connected(&listener, port);
        close(&mut machines, ends);
    }
    assert_eq!((machines.mino.connections(), machines.other.connections()), (256, 10));
    for (left, (here, there)) in (0..10).rev().zip(ends) {
        machines.mino.finish_tcp(&here);
        machines.exchange();
        machines.other.close_tcp(there, machines.now);
        machines.exchange();
        assert!(machines.mino.has_ended_tcp(&here));
        assert_eq!((machines.mino.connections(), machines.other.connections()), (256, left));
    }
}

#[test]
fn connections_have_a_limit_that_the_dead_ones_do_not_count_in() {
    let mut machines = Machines::new();
    let listener = machines.other.listen_tcp(None, 80, 200);
    let mut kept = Vec::new();
    for port in 1000..1200 {
        kept.push(machines.connected(&listener, port));
    }
    // More than there is room for, closed at once.
    for port in 2000..2200 {
        let (here, there) = machines.connected(&listener, port);
        machines.mino.close_tcp(here, machines.now);
        machines.exchange();
        machines.other.close_tcp(there, machines.now);
        machines.exchange();
    }
    assert_eq!((machines.mino.connections(), machines.other.connections()), (256, 200));
    for port in 3000..3056 {
        kept.push(machines.connected(&listener, port));
    }
    let more = machines.mino.connect_tcp(end(ANY, 4000), end(OTHER_IP, 80), machines.now);
    assert_eq!(more, Err(ConnectError::Full));
    assert!(kept.iter().all(|(here, _)| machines.mino.state_tcp(here) == TcpState::Connected));
}

/// A segment without data from a machine to port 80 of Mino.
fn segment(from: SocketAddrV4, control: TcpControl, sequence: i32, acknowledged: Option<i32>) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let tcp = TcpRepr {
        src_port: from.port(),
        dst_port: 80,
        control,
        seq_number: TcpSeqNumber(sequence),
        ack_number: acknowledged.map(TcpSeqNumber),
        window_len: 1000,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: *from.ip(),
        dst_addr: MINO_IP,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut bytes = std::vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut packet, &checksums);
    let ends = (IpAddress::Ipv4(*from.ip()), IpAddress::Ipv4(MINO_IP));
    tcp.emit(&mut TcpPacket::new_unchecked(packet.payload_mut()), &ends.0, &ends.1, &checksums);
    ethernet(OTHER, MINO, EthernetProtocol::Ipv4, &bytes)
}

/// The control bits of the segments that Mino sent: SYN, ACK, RST.
fn answers(cable: &Cable) -> Vec<(bool, bool, bool)> {
    let segments = cable.sent().into_iter().filter_map(|frame| {
        let frame = EthernetFrame::new_checked(&frame[..]).unwrap();
        let packet = Ipv4Packet::new_checked(frame.payload()).ok()?;
        let segment = TcpPacket::new_checked(packet.payload()).ok()?;
        (frame.ethertype() == EthernetProtocol::Ipv4).then(|| (segment.syn(), segment.ack(), segment.rst()))
    });
    segments.collect()
}

const ACCEPTED: (bool, bool, bool) = (true, true, false);
const REFUSED: (bool, bool, bool) = (false, true, true);

#[test]
fn a_late_copy_of_a_call_does_not_take_its_connection() {
    let (mut mino, cable) = mino();
    // A hole in the sockets, before that of the connection.
    let gone = mino.open_udp(None, 7, 100).unwrap();
    let listener = mino.listen_tcp(None, 80, 5);
    let mut other = stack(&cable.other_end(), OTHER);
    other.set_address(OTHER_IP, 24, None).unwrap();
    let call = other.connect_tcp(end(ANY, 9), end(MINO_IP, 80), 0).unwrap();
    // The neighbours find each other, then the call leaves.
    settle(&mut other, 0);
    settle(&mut mino, 0);
    settle(&mut other, 0);
    let copy = cable.toward.lock().unwrap().iter().find(|frame| ipv4_ends(frame).is_some()).cloned().unwrap();
    exchange(&mut mino, &mut other, 0);
    let answer = mino.accept_tcp(&listener).unwrap();
    mino.close_udp(gone);

    cable.give(copy);
    exchange(&mut mino, &mut other, SECOND);
    assert_eq!(mino.connections(), 1);
    other.send_tcp(&call, b"still here");
    exchange(&mut mino, &mut other, SECOND);
    assert_eq!(read(&mut mino, &answer), b"still here");
    assert_eq!((other.state_tcp(&call), mino.state_tcp(&answer)), (TcpState::Connected, TcpState::Connected));
}

#[test]
fn calls_that_no_one_makes_fill_a_port_for_a_while_only() {
    let (mut mino, cable) = mino();
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    let listener = mino.listen_tcp(None, 80, 3);
    let caller = |port| end(Ipv4Addr::new(1, 1, 1, 1), port);
    for port in 1..=5 {
        cable.give(segment(caller(port), TcpControl::Syn, 100, None));
    }
    settle(&mut mino, 0);
    assert_eq!(answers(&cable).iter().filter(|&&answer| answer == REFUSED).count(), 2);
    assert_eq!(mino.connections(), 3);

    // One of them says that it did not call: its place is free, once.
    cable.give(segment(caller(2), TcpControl::Rst, 101, None));
    cable.give(segment(caller(6), TcpControl::Syn, 100, None));
    cable.give(segment(caller(7), TcpControl::Syn, 100, None));
    settle(&mut mino, SECOND / 2);
    assert_eq!(answers(&cable).iter().filter(|&&answer| answer == ACCEPTED).count(), 1);
    assert_eq!(mino.connections(), 3);

    settle(&mut mino, 22 * SECOND);
    assert_eq!((mino.connections(), mino.has_ready_tcp(&listener)), (0, false));
    answers(&cable);
    cable.give(segment(caller(1), TcpControl::Syn, 100, None));
    settle(&mut mino, 23 * SECOND);
    assert_eq!(answers(&cable), [ACCEPTED]);
}

#[test]
fn a_frame_that_only_looks_like_a_call_opens_nothing() {
    let (mut mino, cable) = mino();
    cable.give(arp(ArpOperation::Reply, OTHER_IP, MINO_IP));
    let _listener = mino.listen_tcp(None, 80, 5);
    let call = segment(end(OTHER_IP, 9), TcpControl::Syn, 100, None);
    settle(&mut mino, 0);
    // Whatever bit changed after the Ethernet header, a checksum says so.
    for at in 14..call.len() {
        for bit in 0..8 {
            let mut frame = call.clone();
            frame[at] ^= 1 << bit;
            assert_eq!(crate::tcp::asked(&frame), None, "no socket is made for it");
            cable.give(frame);
        }
        settle(&mut mino, 0);
        assert_eq!(mino.connections(), 0, "byte {at}");
    }
    for length in 0..call.len() {
        cable.give(call[..length].to_vec());
    }
    cable.give(segment(end(OTHER_IP, 9), TcpControl::Syn, 100, Some(5)));
    cable.give(segment(end(OTHER_IP, 9), TcpControl::None, 100, Some(5)));
    settle(&mut mino, 0);
    assert_eq!(mino.connections(), 0);
    cable.give(call);
    settle(&mut mino, 0);
    assert_eq!(mino.connections(), 1);
}
