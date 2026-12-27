//! `select` and `WSAEventSelect`, as `msafd` asks for them.

use abi::afd::{PollHandle, PollInfo};

use super::*;

const READ: u32 = AFD_EVENT_RECEIVE;
const WRITE: u32 = AFD_EVENT_SEND;
/// `select` without a time.
const ENDLESS: i64 = i64::MAX;
/// A second, in 100 ns.
const SECOND: u64 = 10_000_000;

/// What a `select` says of its sockets.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Said {
    pub(super) status: NtStatus,
    /// The handle of each, and what came to it.
    pub(super) sockets: Vec<(u32, u32)>,
}

fn said(completed: &Completed) -> Said {
    let (info, sockets) = PollInfo::parse(&completed.data).unwrap();
    assert_eq!(completed.information as usize, completed.data.len());
    assert_eq!(completed.data.len(), 16 + 12 * info.count as usize);
    Said { status: completed.status, sockets: sockets.map(|socket| (socket.handle, socket.events)).collect() }
}

fn question(timeout: i64, exclusive: u32, sockets: &[(u32, u32)]) -> Vec<u8> {
    let mut bytes = PollInfo { timeout, count: sockets.len() as u32, exclusive }.to_bytes().to_vec();
    for &(handle, events) in sockets {
        bytes.extend(PollHandle { handle, events, status: 0 }.to_bytes());
    }
    bytes
}

impl Caller {
    /// Gives the program handles to `others`, from 4.
    pub(super) fn knows(&self, others: &[&Caller]) {
        *self.program.files.borrow_mut() = others.iter().map(|other| DeviceFile::create(other.file.clone())).collect();
    }

    pub(super) fn select_as(&self, thread: u32, bytes: &[u8]) -> Result<Option<Said>, NtStatus> {
        Ok(self.ask_as(thread, IOCTL_AFD_SELECT, bytes, bytes)?.map(|completed| said(&completed)))
    }

    pub(super) fn select(&self, timeout: i64, sockets: &[(u32, u32)]) -> Option<Said> {
        self.select_as(4, &question(timeout, 0, sockets)).unwrap()
    }

    /// The ends of the `select`s that waited.
    pub(super) fn selected(&self) -> Vec<Said> {
        self.ends().iter().map(said).collect()
    }

    pub(super) fn event_select(&self, event: u32, events: u32) -> Result<Completed, NtStatus> {
        self.ask(IOCTL_AFD_EVENT_SELECT, &words(&[event, events]), &[])
    }

    /// `WSAEnumNetworkEvents`: what came; the answer is where the question was.
    pub(super) fn came(&self, event: u32) -> Result<u32, NtStatus> {
        let (events, status) = self.came_how(event)?;
        assert_eq!(status, [0; 10]);
        Ok(events)
    }

    /// The same, and how each ended.
    pub(super) fn came_how(&self, event: u32) -> Result<(u32, [u32; 10]), NtStatus> {
        let mut question = [0xEE; 48];
        question[..4].copy_from_slice(&event.to_le_bytes());
        self.program.put(ARRAY, &question);
        let completed = self.ask(IOCTL_AFD_ENUM_NETWORK_EVENTS, &question, &[])?;
        assert_eq!((completed.information, completed.data.len()), (0, 0));
        let answer = self.program.at(ARRAY, 48);
        let word = |at: usize| u32::from_le_bytes(answer[4 * at..][..4].try_into().unwrap());
        assert_eq!(word(0), event);
        Ok((word(1), core::array::from_fn(|at| word(at + 2))))
    }

    /// A new event of the program, whose handle is the first.
    fn event(&self) -> Arc<Event> {
        let event = Arc::new(Event::default());
        self.program.events.borrow_mut().push(event.clone());
        event
    }
}

impl Event {
    /// Whether it is set, and how often it was.
    fn state(&self) -> (bool, u32) {
        (self.signalled.load(Ordering::Relaxed), self.sets.load(Ordering::Relaxed))
    }
}

fn success(sockets: &[(u32, u32)]) -> Said {
    Said { status: STATUS_SUCCESS, sockets: sockets.to_vec() }
}

#[test]
fn a_select_says_what_each_socket_has_now() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    one.knows(&[&one, &two]);
    let nothing = Said { status: STATUS_TIMEOUT, sockets: vec![(4, 0), (8, 0)] };
    assert_eq!(one.select(0, &[(4, READ), (8, READ)]), Some(nothing));
    assert_eq!(one.select(ENDLESS, &[(4, READ), (8, READ | WRITE)]), Some(success(&[(4, 0), (8, WRITE)])));
    // An empty datagram is one, and it is not taken.
    one.send_to(end(LOOP, 2000), b"", 0).unwrap();
    settle(&sockets);
    for _ in 0..2 {
        let answer = one.select(ENDLESS, &[(4, READ | WRITE), (8, READ | WRITE | 0x400)]);
        assert_eq!(answer, Some(success(&[(4, WRITE), (8, READ | WRITE)])));
    }
    two.receive().unwrap();
    assert_eq!(one.select(0, &[(8, READ)]).unwrap().status, STATUS_TIMEOUT);

    // A socket without an address has room; a control file has nothing.
    let new = Caller::udp(&sockets);
    new.knows(&[&new]);
    assert_eq!(new.select(0, &[(4, READ | WRITE)]), Some(success(&[(4, WRITE)])));
    let control = Caller::control(&sockets);
    control.knows(&[&control, &one]);
    assert_eq!(control.select(0, &[(4, u32::MAX)]).unwrap().status, STATUS_TIMEOUT);
    assert_eq!(control.select(0, &[(8, WRITE)]), Some(success(&[(8, WRITE)])), "it asks for others");
}

#[test]
fn a_select_waits_for_a_socket_or_for_its_time() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    one.knows(&[&one, &two]);
    two.knows(&[&two]);
    NOW.set(5 * SECOND);
    assert_eq!(one.select(ENDLESS, &[(4, READ), (8, READ)]), None);
    assert_eq!((sockets.poll(), WOKEN.get()), (net::Next::Idle, 0), "nobody has to end it");
    assert_eq!(one.select(-(2 * SECOND as i64), &[(4, READ)]), None);
    assert_eq!(WOKEN.get(), 1, "its thread sleeps till then");
    assert_eq!(two.select(-(SECOND as i64), &[(4, READ)]), None);
    assert_eq!(sockets.poll(), net::Next::At(6 * SECOND), "the first of them");
    NOW.set(6 * SECOND - 1);
    assert_eq!(sockets.poll(), net::Next::At(6 * SECOND));
    assert_eq!((one.selected(), two.selected()), (vec![], vec![]));
    NOW.set(6 * SECOND);
    assert_eq!(sockets.poll(), net::Next::At(7 * SECOND));
    assert_eq!(two.selected(), [Said { status: STATUS_TIMEOUT, sockets: vec![(4, 0)] }]);

    // A datagram ends all those that wait for it, and those only.
    two.send_to(end(LOOP, 1000), b"now", 0).unwrap();
    settle(&sockets);
    assert_eq!(one.selected(), [success(&[(4, READ), (8, 0)]), success(&[(4, READ)])]);
    NOW.set(9 * SECOND);
    assert_eq!((sockets.poll(), one.selected()), (net::Next::Idle, vec![]), "once");
}

#[test]
fn a_select_sees_what_the_programs_change() {
    let sockets = timed_sockets();
    let socket = Caller::udp_at(&sockets, 1000);
    socket.knows(&[&socket]);
    // Smaller than the longest datagram: room again once nothing is on its way.
    set(&*socket.file, AFD_INFO_SEND_WINDOW_SIZE, 100).unwrap();
    let full = sockets.with(|state, _| {
        let (endpoint, stack) = state.endpoint(1).unwrap();
        stack.send_udp(&endpoint.bound.as_ref().unwrap().port, end(ANY, 1000), end(LOOP, 9), vec![0; 90], 0)
    });
    assert!(full.is_ok());
    assert_eq!(socket.select(ENDLESS, &[(4, WRITE)]), None);
    set(&*socket.file, AFD_INFO_SEND_WINDOW_SIZE, 200).unwrap();
    assert_eq!(socket.selected(), [], "room for a small one only");
    set(&*socket.file, AFD_INFO_SEND_WINDOW_SIZE, 100_000).unwrap();
    assert_eq!(socket.selected(), [success(&[(4, WRITE)])], "at once: its thread was not needed");

    // Shut down, it neither sends nor receives any more.
    settle(&sockets);
    socket.send_to(end(LOOP, 1000), b"to itself", 0).unwrap();
    settle(&sockets);
    let ready = |socket: &Caller| socket.select(0, &[(4, READ | WRITE)]).unwrap().sockets[0].1;
    assert_eq!(ready(&socket), READ | WRITE);
    socket.ask(IOCTL_AFD_DISCONNECT, &[&words(&[AFD_DISCONNECT_SEND])[..], &[0; 12]].concat(), &[]).unwrap();
    assert_eq!(ready(&socket), READ);
    socket.ask(IOCTL_AFD_DISCONNECT, &[&words(&[AFD_DISCONNECT_RECV])[..], &[0; 12]].concat(), &[]).unwrap();
    assert_eq!(ready(&socket), 0);
}

#[test]
fn a_send_that_waits_leaves_no_room() {
    let mut stack = net::Stack::new(Some(Box::new(Deserted)), 1, 0);
    stack.set_address(Ipv4Addr::new(10, 0, 2, 15), 24, None).unwrap();
    let sockets = Sockets::new(stack, 1, || NOW.get(), || {});
    let socket = Caller::udp_at(&sockets, 1000);
    socket.knows(&[&socket]);
    let event = socket.event();
    socket.event_select(EVENTS, WRITE).unwrap();
    assert_eq!((event.state(), socket.came(EVENTS)), ((true, 1), Ok(WRITE)));

    let nobody = end(Ipv4Addr::new(10, 0, 2, 99), 9);
    while socket.send_to(nobody, &[0; 1472], 0).unwrap().is_some() {}
    // Room enough for it, but it would go after the one that waits.
    set(&*socket.file, AFD_INFO_SEND_WINDOW_SIZE, 100_000).unwrap();
    assert_eq!(socket.select(ENDLESS, &[(4, WRITE)]), None);
    assert_eq!((event.state(), socket.came(0)), ((false, 1), Ok(0)));
    settle(&sockets);
    assert_eq!(socket.ends().len(), 2, "the send, then the select");
    assert_eq!((event.state(), socket.came(0)), ((true, 2), Ok(WRITE)), "a send had no room: FD_WRITE again");
}

#[test]
fn a_select_ends_with_what_it_is_asked_on() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    let asker = Caller::udp_at(&sockets, 3000);
    asker.knows(&[&one, &two]);
    let both = question(ENDLESS, 0, &[(4, READ), (8, READ)]);
    let cancelled = |sockets: &[(u32, u32)]| Said { status: STATUS_CANCELLED, sockets: sockets.to_vec() };
    for thread in [4, 8] {
        assert_eq!(asker.select_as(thread, &both), Ok(None));
    }
    one.file.cancel(4);
    assert_eq!(asker.selected(), [], "cancelled on another file");
    asker.file.cancel(4);
    assert_eq!(asker.selected(), [cancelled(&[(4, 0), (8, 0)])]);
    // One of its sockets closes: the other's datagram ends nothing more.
    two.file.cleanup();
    assert_eq!(asker.selected(), [cancelled(&[(4, 0), (8, 0)])]);
    assert_eq!(asker.select_as(4, &both), Err(STATUS_INVALID_HANDLE), "it is closed");
    assert_eq!(asker.select(ENDLESS, &[(4, READ)]), None);
    asker.file.cleanup();
    assert_eq!(asker.selected(), [cancelled(&[(4, 0)])]);
}

#[test]
fn an_exclusive_select_takes_the_place_of_the_last() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    one.knows(&[&one, &two]);
    let ask = |exclusive, handle| one.select_as(4, &question(ENDLESS, exclusive, &[(handle, READ)]));
    for (exclusive, handle) in [(1, 4), (1, 8), (0, 4)] {
        assert_eq!((ask(exclusive, handle), one.selected()), (Ok(None), vec![]));
    }
    assert_eq!(ask(1, 4), Ok(None));
    assert_eq!(one.selected(), [Said { status: STATUS_CANCELLED, sockets: vec![(4, 0)] }]);
    two.send_to(end(LOOP, 1000), b"", 0).unwrap();
    settle(&sockets);
    assert_eq!(one.selected(), [success(&[(4, READ)]), success(&[(4, READ)])], "the plain one, and the last");
}

#[test]
fn a_select_that_makes_no_sense_is_refused() {
    let sockets = timed_sockets();
    let socket = Caller::udp_at(&sockets, 1000);
    socket.knows(&[&socket]);
    /// A file that is not AFD's.
    struct Other;
    impl DeviceControl for Other {
        fn control(&self, _: &Control, _: &Arc<Request>) -> Result<Io, NtStatus> {
            Err(STATUS_NOT_SUPPORTED)
        }
    }
    socket.program.files.borrow_mut().push(DeviceFile::create(Arc::new(Other)));
    let of = |handle| question(0, 0, &[(handle, READ)]);
    assert_eq!(socket.select_as(4, &of(8)), Err(STATUS_INVALID_HANDLE), "another driver's");
    assert_eq!(socket.select_as(4, &of(12)), Err(STATUS_INVALID_HANDLE));
    assert_eq!(socket.select_as(4, &question(0, 0, &[])), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(socket.select_as(4, &of(4)[..27]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(socket.ask_as(4, IOCTL_AFD_SELECT, &of(4), &[0; 27]), Err(STATUS_BUFFER_TOO_SMALL));
    // `WSAAsyncSelect` gives more than its one socket takes.
    let padded = [&of(4)[..], &[0; 4]].concat();
    assert_eq!(socket.select_as(4, &padded).unwrap().unwrap().sockets, [(4, 0)]);

    // As many as a call takes, as often as they are kept.
    let many = question(ENDLESS, 0, &[(4, READ); 1024]);
    assert_eq!(socket.select_as(4, &question(ENDLESS, 0, &[(4, READ); 1025])), Err(STATUS_INVALID_PARAMETER));
    for _ in 0..16 {
        assert_eq!(socket.select_as(4, &many), Ok(None));
    }
    assert_eq!(socket.select_as(4, &of(4)).unwrap().unwrap().status, STATUS_TIMEOUT, "it does not wait");
    let one_more = question(ENDLESS, 0, &[(4, READ)]);
    assert_eq!(socket.select_as(4, &one_more), Err(STATUS_INSUFFICIENT_RESOURCES));
    socket.file.cancel(4);
    assert_eq!(socket.selected().len(), 16);
    assert_eq!(socket.select_as(4, &one_more), Ok(None));
}

#[test]
fn an_event_says_once_what_came_until_the_program_answers_it() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    let event = one.event();
    let send = || {
        two.send_to(end(LOOP, 1000), b"datagram", 0).unwrap();
        settle(&sockets);
    };
    assert_eq!(one.came(0), Ok(0), "no selection");
    one.event_select(EVENTS, READ).unwrap();
    assert_eq!(event.state(), (false, 0), "there is room to send, which nobody asked for");
    send();
    assert_eq!(event.state(), (true, 1));
    // The second one adds nothing, before the first is known and after.
    send();
    assert_eq!((event.state(), one.came(EVENTS), event.state()), ((true, 1), Ok(READ), (false, 1)));
    send();
    assert_eq!((event.state(), one.came(EVENTS)), ((false, 1), Ok(0)));
    // A receive answers it: another one waits, which is said at once.
    one.receive().unwrap();
    assert_eq!((event.state(), one.came(0), event.state()), ((true, 2), Ok(READ), (true, 2)), "not reset");
    one.receive().unwrap();
    assert_eq!((event.state(), one.came(EVENTS)), ((true, 3), Ok(READ)));
    one.receive().unwrap();
    assert_eq!((event.state(), one.came(EVENTS)), ((false, 3), Ok(0)), "nothing more waits");
    send();
    assert_eq!(event.state(), (true, 4));
}

#[test]
fn another_selection_forgets_the_last() {
    let sockets = timed_sockets();
    let (one, two) = (Caller::udp_at(&sockets, 1000), Caller::udp_at(&sockets, 2000));
    let (first, second) = (one.event(), one.event());
    one.event_select(EVENTS, READ | WRITE).unwrap();
    assert_eq!(first.state(), (true, 1), "room to send, now");
    two.send_to(end(LOOP, 1000), b"datagram", 0).unwrap();
    settle(&sockets);
    assert_eq!(first.state(), (true, 2));
    one.event_select(EVENTS + 4, READ).unwrap();
    assert_eq!((second.state(), one.came(0)), ((true, 1), Ok(READ)), "what waits is said again, FD_WRITE is not");
    // The program's last reference to an event is its own.
    assert_eq!(Arc::strong_count(&first), 2);
    for (event, events) in [(0, READ), (EVENTS, 0)] {
        one.event_select(EVENTS, WRITE).unwrap();
        assert_eq!(Arc::strong_count(&first), 3);
        one.event_select(event, events).unwrap();
        assert_eq!((Arc::strong_count(&first), one.came(0)), (2, Ok(0)));
    }
    assert_eq!(one.event_select(0x2000, READ), Err(STATUS_INVALID_HANDLE));
    assert_eq!(one.came(0x2000), Err(STATUS_INVALID_HANDLE));
    assert_eq!(one.ask(IOCTL_AFD_EVENT_SELECT, &[0; 7], &[]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(one.ask(IOCTL_AFD_ENUM_NETWORK_EVENTS, &[0; 47], &[]), Err(STATUS_INVALID_PARAMETER));
    one.event_select(EVENTS, READ).unwrap();
    one.file.cleanup();
    assert_eq!(Arc::strong_count(&first), 2, "nor does a closed socket keep one");
}
