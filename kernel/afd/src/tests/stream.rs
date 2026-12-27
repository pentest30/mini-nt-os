//! TCP sockets of one machine, which call each other by its local loop.

use super::*;

const ALL: u32 = AFD_EVENT_RECEIVE
    | AFD_EVENT_SEND
    | AFD_EVENT_DISCONNECT
    | AFD_EVENT_ABORT
    | AFD_EVENT_CLOSE
    | AFD_EVENT_CONNECT
    | AFD_EVENT_ACCEPT
    | AFD_EVENT_CONNECT_FAIL;
const SECOND: u64 = 10_000_000;

impl Caller {
    fn tcp_at(sockets: &Arc<Sockets>, port: u16) -> Self {
        Self::tcp(sockets).at(port)
    }

    /// Listens on `port`.
    fn listening(sockets: &Arc<Sockets>, port: u16) -> Self {
        let socket = Self::tcp_at(sockets, port);
        socket.listen(5).unwrap();
        socket
    }

    fn listen(&self, backlog: u32) -> Result<Completed, NtStatus> {
        self.ask(IOCTL_AFD_START_LISTEN, &words(&[0, backlog, 0]), &[])
    }

    /// `connect`, which always waits.
    fn call(&self, to: SocketAddrV4) -> Result<Option<Completed>, NtStatus> {
        self.ask_as(4, IOCTL_AFD_CONNECT, &[&[0; 12][..], &TransportAddress::of(to)].concat(), &[])
    }

    /// ConnectEx: a call, and what leaves first.
    fn call_with(&self, thread: u32, to: SocketAddrV4, data: &[u8]) -> Result<Option<Completed>, NtStatus> {
        let completed =
            self.ask_as(thread, IOCTL_AFD_SUPER_CONNECT, &[&[0; 4][..], &TransportAddress::of(to)].concat(), data);
        assert_eq!(completed, completed.clone().map(|_| None), "it waits, or is refused");
        completed
    }

    /// SO_UPDATE_CONNECT_CONTEXT: what the first bytes of the context say.
    fn state(&self) -> Vec<u8> {
        self.ask(IOCTL_AFD_GET_CONTEXT, &[], &[0; SHARED_INFO_BYTES]).unwrap().data
    }

    /// The first half of `accept`: the number of a connection, and who called.
    fn show(&self) -> Result<Option<(u32, SocketAddrV4)>, NtStatus> {
        Ok(self.ask_as(4, IOCTL_AFD_WAIT_FOR_LISTEN, &[], &[0; 26])?.as_ref().map(shown))
    }

    /// Its other half: the connection goes to `new`.
    fn give(&self, number: u32, new: &Caller) -> Result<Completed, NtStatus> {
        *self.program.files.borrow_mut() = vec![DeviceFile::create(new.file.clone())];
        self.ask(IOCTL_AFD_ACCEPT, &words(&[0, number, 4]), &[])
    }

    fn accept(&self, sockets: &Arc<Sockets>) -> Caller {
        let (number, _) = self.show().unwrap().expect("a connection waits");
        let new = Caller::tcp(sockets);
        self.give(number, &new).unwrap();
        new
    }

    fn write_as(&self, thread: u32, data: &[u8], flags: u32) -> Result<Option<Completed>, NtStatus> {
        self.program.put(DATA, data);
        self.program.put(ARRAY, &words(&[data.len() as u32, DATA]));
        self.ask_as(thread, IOCTL_AFD_SEND, &words(&[ARRAY, 1, flags, 0]), &[])
    }

    /// How much of `data` a send that does not wait takes.
    fn write(&self, data: &[u8]) -> Result<usize, NtStatus> {
        let completed = self.write_as(4, data, AFD_IMMEDIATE)?.expect("an immediate call waits");
        assert_eq!(completed.status, STATUS_SUCCESS);
        Ok(completed.information as usize)
    }

    fn read_as(&self, thread: u32, length: u32, flags: u32, tdi: u32) -> Result<Option<Completed>, NtStatus> {
        self.program.put(ARRAY, &words(&[length, DATA]));
        self.ask_as(thread, IOCTL_AFD_RECV, &words(&[ARRAY, 1, flags, tdi]), &[])
    }

    /// What a receive of `length` bytes that does not wait has.
    fn read(&self, length: u32) -> Result<Vec<u8>, NtStatus> {
        let completed = self.read_as(4, length, AFD_IMMEDIATE, 0)?.expect("an immediate call waits");
        assert_eq!(completed.status, STATUS_SUCCESS);
        Ok(self.program.at(DATA, completed.information as usize))
    }

    /// `shutdown`.
    fn shut(&self, kind: u32) -> Result<Completed, NtStatus> {
        self.ask(IOCTL_AFD_DISCONNECT, &words(&[kind, 0, 0, 0]), &[])
    }

    fn peer(&self) -> Result<SocketAddrV4, NtStatus> {
        let completed = self.ask(IOCTL_AFD_GET_PEER_NAME, &[], &[0; 64])?;
        match TransportAddress::parse(&completed.data) {
            Some(TransportAddress::Ip(end)) => Ok(end),
            other => panic!("{other:?}"),
        }
    }

    /// The statuses of the requests that ended, and how much each did.
    fn over(&self) -> Vec<(NtStatus, u32)> {
        self.ends().iter().map(|end| (end.status, end.information)).collect()
    }

    /// What a `select` for everything says of it now.
    fn level(&self) -> u32 {
        *self.program.files.borrow_mut() = vec![DeviceFile::create(self.file.clone())];
        self.select(0, &[(4, ALL)]).unwrap().sockets[0].1
    }
}

fn shown(completed: &Completed) -> (u32, SocketAddrV4) {
    assert_eq!((completed.status, completed.information, completed.data.len()), (STATUS_SUCCESS, 26, 26));
    match TransportAddress::parse(&completed.data[4..]) {
        Some(TransportAddress::Ip(from)) => (u32::from_le_bytes(completed.data[..4].try_into().unwrap()), from),
        other => panic!("{other:?}"),
    }
}

const OK: (NtStatus, u32) = (STATUS_SUCCESS, 0);

/// Moves the stack, and its clock for the little that an acknowledgement waits.
fn flow(sockets: &Sockets) {
    let start = NOW.get();
    loop {
        match sockets.poll() {
            net::Next::Now => {}
            net::Next::At(time) if time <= start + SECOND / 10 => NOW.set(time),
            _ => return,
        }
    }
}

/// One that called, and the other end: port 2000 to port 80.
fn pair(sockets: &Arc<Sockets>) -> (Caller, Caller) {
    let server = Caller::listening(sockets, 80);
    let client = Caller::tcp_at(sockets, 2000);
    assert_eq!(client.call(end(LOOP, 80)), Ok(None));
    flow(sockets);
    assert_eq!(client.over(), [OK]);
    let other = server.accept(sockets);
    (client, other)
}

/// `length` bytes that do not repeat soon.
fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8 ^ (at >> 8) as u8).collect()
}

#[test]
fn a_program_calls_another_and_they_talk() {
    let sockets = timed_sockets();
    let server = Caller::listening(&sockets, 80);
    assert_eq!(server.show(), Ok(None), "nobody calls yet");
    let client = Caller::tcp_at(&sockets, 2000);
    assert_eq!(client.peer(), Err(STATUS_INVALID_CONNECTION));
    assert_eq!(client.call(end(LOOP, 80)), Ok(None), "`msafd` waits for it, or says WSAEWOULDBLOCK");
    flow(&sockets);
    // `msafd` would close what the information says.
    assert_eq!(client.over(), [OK]);
    let (number, from) = shown(&server.ends()[0]);
    assert_eq!(from, end(LOOP, 2000));
    let other = Caller::tcp(&sockets);
    assert_eq!(server.give(number, &other), Ok(Completed::status(STATUS_SUCCESS, 0)));
    assert_eq!((client.name(), client.peer()), (Ok(end(LOOP, 2000)), Ok(end(LOOP, 80))));
    assert_eq!((other.name(), other.peer()), (Ok(end(LOOP, 80)), Ok(end(LOOP, 2000))));

    assert_eq!(client.write(b"a question"), Ok(10));
    flow(&sockets);
    assert_eq!(get(&*other.file, AFD_INFO_RECEIVE_CONTENT_SIZE).unwrap() as u32, 10);
    // A stream: the bytes come as they are asked for.
    assert_eq!(other.read(2), Ok(b"a ".to_vec()));
    assert_eq!(other.read(100), Ok(b"question".to_vec()));
    assert_eq!(other.read(100), Err(STATUS_CANT_WAIT));
    assert_eq!(other.write(b"an answer"), Ok(9));
    flow(&sockets);
    assert_eq!(client.read(100), Ok(b"an answer".to_vec()));
    // In several buffers.
    client.send(b"two halves").unwrap();
    other.program.put(DATA, &[0; 0x200]);
    flow(&sockets);
    other.program.put(ARRAY, &words(&[3, DATA, 0, 0, 100, DATA + 0x100]));
    let two = other.ask(IOCTL_AFD_RECV, &words(&[ARRAY, 3, 0, 0]), &[]).unwrap();
    assert_eq!((two.status, two.information), (STATUS_SUCCESS, 10));
    assert_eq!(
        (other.program.at(DATA, 4), other.program.at(DATA + 0x100, 8)),
        (b"two\0".to_vec(), b" halves\0".to_vec())
    );
}

#[test]
fn a_connection_is_shown_to_one_thread_and_can_come_back() {
    let sockets = timed_sockets();
    let server = Caller::listening(&sockets, 80);
    assert_eq!(server.show(), Ok(None));
    assert_eq!(server.show(), Ok(None));
    let clients: Vec<Caller> = (2000..2004).map(|port| Caller::tcp_at(&sockets, port)).collect();
    for client in &clients {
        client.call(end(LOOP, 80)).unwrap();
        flow(&sockets);
    }
    // Two threads waited: each has its own; the others come one by one.
    let mut all: Vec<_> = server.ends().iter().map(shown).collect();
    assert_eq!(all.len(), 2);
    all.extend([server.show().unwrap().unwrap(), server.show().unwrap().unwrap()]);
    assert_eq!(all.iter().map(|(_, from)| from.port()).collect::<Vec<_>>(), [2000, 2001, 2002, 2003]);
    assert_eq!(server.show(), Ok(None));
    server.file.cancel(4);
    assert_eq!(server.over(), [(STATUS_CANCELLED, 0)]);

    let later = Caller::tcp_at(&sockets, 2004);
    later.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    // Not now: the next `accept` has it, before those that came after.
    let defer = |number: u32, reject: u32| server.ask(IOCTL_AFD_DEFER_ACCEPT, &words(&[number, reject]), &[]);
    defer(all[1].0, 0).unwrap();
    assert_eq!(server.level(), AFD_EVENT_ACCEPT);
    let again = server.show().unwrap().unwrap();
    assert_eq!(again.1.port(), 2001);
    assert_eq!(server.show().unwrap().unwrap().1.port(), 2004);
    assert_eq!(server.level(), 0);
    // Its former number is nobody's.
    assert_eq!(defer(all[1].0, 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(server.give(all[1].0, &Caller::tcp(&sockets)), Err(STATUS_INVALID_PARAMETER));
    // Never: it is cut.
    defer(again.0, 1).unwrap();
    flow(&sockets);
    assert_eq!(clients[1].read(1), Err(STATUS_FILE_CLOSED));
    // Those that no one took are cut with the socket that listens, whether they
    // came back or not.
    defer(all[3].0, 0).unwrap();
    let kept = Caller::tcp(&sockets);
    server.give(all[0].0, &kept).unwrap();
    server.file.cleanup();
    flow(&sockets);
    assert_eq!(clients[0].read(1), Err(STATUS_CANT_WAIT), "accepted: it goes on");
    assert_eq!(clients[2].read(1), Err(STATUS_FILE_CLOSED));
    assert_eq!(clients[3].read(1), Err(STATUS_FILE_CLOSED));
}

#[test]
fn a_call_that_nobody_takes_fails_and_can_be_made_again() {
    let sockets = timed_sockets();
    let client = Caller::tcp_at(&sockets, 2000);
    assert_eq!(client.level(), 0);
    client.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_REMOTE_NOT_LISTENING, 0)]);
    assert_eq!(client.level(), AFD_EVENT_CONNECT_FAIL);
    assert_eq!(client.write(b"x"), Err(STATUS_INVALID_CONNECTION));
    // The machine has no card: no call can leave.
    assert_eq!(client.call(end(Ipv4Addr::new(10, 0, 2, 2), 80)), Err(STATUS_NETWORK_UNREACHABLE));
    assert_eq!(client.call(end(LOOP, 0)), Err(STATUS_INVALID_ADDRESS));
    assert_eq!(client.call(end(LOOP, 2000)), Err(STATUS_INVALID_ADDRESS), "itself");

    let _server = Caller::listening(&sockets, 80);
    client.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    assert_eq!(client.over(), [OK]);
    assert_eq!(client.level(), AFD_EVENT_SEND | AFD_EVENT_CONNECT, "no failure any more");
    // Once more to the same end: it is there already. To another: no.
    assert_eq!(client.call(end(LOOP, 80)), Ok(Some(Completed::status(STATUS_SUCCESS, 0))));
    assert_eq!(client.call(end(LOOP, 81)), Err(STATUS_INVALID_PARAMETER));
}

/// The sockets of a machine whose network has nobody else.
fn deserted() -> Arc<Sockets> {
    let mut stack = net::Stack::new(Some(Box::new(Deserted)), 1, 0);
    stack.set_address(Ipv4Addr::new(10, 0, 2, 15), 24, None).unwrap();
    Sockets::new(stack, 1, || NOW.get(), || {})
}

#[test]
fn a_call_that_no_machine_answers_has_its_time() {
    let sockets = deserted();
    let client = Caller::tcp_at(&sockets, 2000);
    let nobody = end(Ipv4Addr::new(10, 0, 2, 99), 80);
    assert_eq!(client.call(nobody), Ok(None));
    // Asked again, as Winsock 1.1 programs do: it waits with the first.
    assert_eq!(client.call(nobody), Ok(None));
    assert_eq!(client.call(end(Ipv4Addr::new(10, 0, 2, 98), 80)), Err(STATUS_INVALID_PARAMETER));
    assert_eq!((client.level(), client.name()), (0, Ok(end(Ipv4Addr::new(10, 0, 2, 15), 2000))));
    assert_eq!((client.peer(), client.read(1)), (Err(STATUS_INVALID_CONNECTION), Err(STATUS_INVALID_CONNECTION)));
    for (time, over) in [(20 * SECOND, &[][..]), (21 * SECOND, &[(STATUS_TIMEOUT, 0); 2][..])] {
        NOW.set(time);
        flow(&sockets);
        assert_eq!(client.over(), over);
    }
    assert_eq!(client.level(), AFD_EVENT_CONNECT_FAIL);

    // Cancelled, it is given up once no request waits for it.
    client.ask_as(8, IOCTL_AFD_CONNECT, &[&[0; 12][..], &TransportAddress::of(nobody)].concat(), &[]).unwrap();
    client.call(nobody).unwrap();
    client.file.cancel(4);
    assert_eq!((client.over(), client.level()), (vec![(STATUS_CANCELLED, 0)], 0));
    assert_eq!(client.name(), Ok(end(Ipv4Addr::new(10, 0, 2, 15), 2000)), "the other thread's still waits");
    client.file.cancel(8);
    assert_eq!((client.over(), client.name()), (vec![(STATUS_CANCELLED, 0)], Ok(end(ANY, 2000))));
    assert_eq!(client.level(), 0, "the failure was that of the first call");
    assert_eq!(client.call(nobody), Ok(None), "it can call again");
}

#[test]
fn a_call_carries_what_leaves_first() {
    let sockets = timed_sockets();
    let server = Caller::listening(&sockets, 80);
    let client = Caller::tcp(&sockets);
    let to = end(LOOP, 80);
    assert_eq!(client.call_with(4, to, b"x"), Err(STATUS_INVALID_PARAMETER), "it has no address");
    let client = client.at(2000);
    // More than the two buffers of the stack.
    let data = bytes(120 * 1024);
    assert_eq!(client.call_with(4, to, &data), Ok(None));
    flow(&sockets);
    assert_eq!((client.over(), client.peer()), (vec![], Ok(to)), "connected, and not over");
    // Once more would send it twice; `connect` finds it done.
    assert_eq!(client.call_with(4, to, b"x"), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(client.call(to), Ok(Some(Completed::status(STATUS_SUCCESS, 0))));
    // What is sent next leaves next, and the end last.
    assert_eq!((client.level(), client.write(b"x")), (0, Err(STATUS_CANT_WAIT)));
    assert_eq!(client.write_as(4, b", then this", 0), Ok(None));
    client.shut(AFD_DISCONNECT_SEND).unwrap();
    let other = server.accept(&sockets);
    let mut read = Vec::new();
    loop {
        match other.read(50_000) {
            Ok(part) if part.is_empty() => break,
            Ok(part) => read.extend(part),
            Err(status) => assert_eq!(status, STATUS_CANT_WAIT),
        }
        flow(&sockets);
    }
    assert_eq!(client.over(), [(STATUS_SUCCESS, 120 * 1024), (STATUS_SUCCESS, 11)]);
    assert!(read == [&data[..], b", then this"].concat(), "{} bytes", read.len());

    // With nothing to send, it is a `connect` that wants an address.
    let client = Caller::tcp_at(&sockets, 2001);
    client.call_with(4, to, b"").unwrap();
    flow(&sockets);
    assert_eq!((client.over(), client.level()), (vec![OK], AFD_EVENT_SEND | AFD_EVENT_CONNECT));
}

#[test]
fn a_call_with_data_fails_as_an_operation_does() {
    let sockets = deserted();
    let client = Caller::tcp_at(&sockets, 2000);
    let nobody = end(Ipv4Addr::new(10, 0, 2, 99), 80);
    client.call_with(4, end(LOOP, 80), b"lost").unwrap();
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_REMOTE_NOT_LISTENING, 0)]);
    assert_eq!(client.level(), AFD_EVENT_CONNECT_FAIL);

    // The socket calls again. One that calls already does not take the data.
    client.call(nobody).unwrap();
    assert_eq!(client.call_with(4, nobody, b"x"), Err(STATUS_INVALID_PARAMETER));
    client.file.cancel(4);
    assert_eq!(client.over(), [(STATUS_CANCELLED, 0)]);
    client.call_with(4, nobody, b"lost").unwrap();
    assert_eq!(client.call(nobody), Ok(None), "`connect` waits with it");
    for flags in [0, AFD_IMMEDIATE, AFD_OVERLAPPED] {
        assert_eq!(client.write_as(4, b"x", flags), Err(STATUS_INVALID_CONNECTION), "a send does not");
    }
    // STATUS_TIMEOUT would be a success for whoever reads the end of an I/O.
    NOW.set(NOW.get() + 22 * SECOND);
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_IO_TIMEOUT, 0), (STATUS_TIMEOUT, 0)]);

    // Cancelled, it is given up with the last that waits for it.
    client.call_with(4, nobody, b"lost").unwrap();
    client.ask_as(8, IOCTL_AFD_CONNECT, &[&[0; 12][..], &TransportAddress::of(nobody)].concat(), &[]).unwrap();
    client.file.cancel(8);
    assert_eq!(client.call(end(LOOP, 80)), Err(STATUS_INVALID_PARAMETER), "it still calls");
    client.file.cancel(4);
    assert_eq!(client.over(), [(STATUS_CANCELLED, 0); 2]);
    assert_eq!(client.name(), Ok(end(ANY, 2000)));
}

#[test]
fn a_call_whose_data_stops_half_way_cuts() {
    let sockets = timed_sockets();
    let server = Caller::listening(&sockets, 80);
    let client = Caller::tcp_at(&sockets, 2000);
    client.call_with(4, end(LOOP, 80), &bytes(120 * 1024)).unwrap();
    flow(&sockets);
    let other = server.accept(&sockets);
    client.file.cancel(4);
    assert_eq!((client.over(), client.level()), (vec![(STATUS_CANCELLED, 0)], AFD_EVENT_ABORT));
    flow(&sockets);
    while other.read(0x1_0000).is_ok_and(|part| !part.is_empty()) {}
    assert_eq!(other.read(1), Err(STATUS_FILE_CLOSED));

    // The other machine cuts, and the data waits: it failed.
    let client = Caller::tcp_at(&sockets, 2001);
    client.call_with(4, end(LOOP, 80), &bytes(120 * 1024)).unwrap();
    flow(&sockets);
    server.accept(&sockets).shut(AFD_DISCONNECT_ABORT).unwrap();
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_FILE_CLOSED, 0)]);
    // This one does.
    let client = Caller::tcp_at(&sockets, 2002);
    client.call_with(4, end(LOOP, 80), &bytes(120 * 1024)).unwrap();
    flow(&sockets);
    client.shut(AFD_DISCONNECT_ABORT).unwrap();
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_LOCAL_DISCONNECT, 0)]);
}

#[test]
fn a_program_hears_that_its_call_with_data_connected() {
    let sockets = timed_sockets();
    let _server = Caller::listening(&sockets, 80);
    let client = Caller::tcp(&sockets);
    // What `msafd` left, longer than the part it asks for.
    let context: Vec<u8> = (0..200).map(|at| at as u8 | 1).collect();
    let mut told = context[..SHARED_INFO_BYTES].to_vec();
    let mut told = |state: u8| {
        told[..4].copy_from_slice(&[state, 0, 0, 0]);
        told.clone()
    };
    assert_eq!(client.ask(IOCTL_AFD_GET_CONTEXT, &[], &[0; SHARED_INFO_BYTES]), Err(STATUS_INVALID_PARAMETER));
    client.ask(IOCTL_AFD_SET_CONTEXT, &context, &[]).unwrap();
    assert_eq!(client.state(), told(0));
    let client = client.at(2000);
    assert_eq!(client.state(), told(1));
    client.call_with(4, end(LOOP, 80), b"").unwrap();
    flow(&sockets);
    assert_eq!(client.state(), told(3));
    assert_eq!(client.ask(IOCTL_AFD_GET_CONTEXT, &[], &[0; 256]).unwrap().data, context, "all of it, as it was given");
    // It has no handle to say.
    let handles = client.ask(IOCTL_AFD_GET_TDI_HANDLES, &words(&[3]), &[0xEE; 8]).unwrap();
    assert_eq!((handles.status, handles.data), (STATUS_SUCCESS, vec![0; 8]));
    // A context too short for that is not one of `msafd`.
    client.ask(IOCTL_AFD_SET_CONTEXT, b"short", &[]).unwrap();
    assert_eq!(client.state(), b"short");
}

/// Moves two machines, and the frames between them.
fn flow_both(machines: &[Arc<Sockets>; 2]) {
    (0..20).for_each(|_| machines.iter().for_each(|sockets| flow(sockets)));
}

#[test]
fn a_machine_that_goes_silent_is_lost() {
    let (machines, out) = cabled();
    let [here, there] = &machines;
    let server = Caller::listening(there, 80);
    let client = Caller::tcp_at(here, 2000);
    assert_eq!(client.call(end(MACHINES[1], 80)), Ok(None));
    flow_both(&machines);
    assert_eq!(client.over(), [OK]);
    let (number, from) = server.show().unwrap().unwrap();
    assert_eq!(from, end(MACHINES[0], 2000), "a call by the card");
    let other = Caller::tcp(there);
    server.give(number, &other).unwrap();
    client.write(b"by the cable").unwrap();
    flow_both(&machines);
    assert_eq!(other.read(100), Ok(b"by the cable".to_vec()));

    // The cable comes out: a connection at rest does not see it, one that sends
    // does.
    out.store(true, Ordering::Relaxed);
    NOW.set(1000 * SECOND);
    flow_both(&machines);
    assert_eq!((client.read(1), other.read(1)), (Err(STATUS_CANT_WAIT), Err(STATUS_CANT_WAIT)));
    client.write(b"lost").unwrap();
    assert_eq!(client.read_as(4, 9, 0, 0), Ok(None));
    for time in 1000..1200 {
        NOW.set(time * SECOND);
        flow(here);
    }
    assert_eq!(client.over(), [(STATUS_LOCAL_DISCONNECT, 0)]);
    assert_eq!(client.level(), AFD_EVENT_CLOSE | AFD_EVENT_SEND | AFD_EVENT_CONNECT);
    assert_eq!(client.write(b"x"), Err(STATUS_LOCAL_DISCONNECT));
}

#[test]
fn a_long_send_waits_for_the_other_end_to_read() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    // More than the two buffers of the stack.
    let data = bytes(120 * 1024);
    assert_eq!(client.write_as(4, &data, 0), Ok(None));
    assert_eq!(client.write_as(4, b", then this", 0), Ok(None), "it does not go first");
    assert_eq!(client.write_as(4, b"", 0), Ok(None), "nor does an empty one");
    flow(&sockets);
    assert_eq!(client.over(), []);
    assert_eq!(client.write(b"nor this"), Err(STATUS_CANT_WAIT));
    assert_eq!(get(&*client.file, AFD_INFO_SENDS_IN_PROGRESS).unwrap() as u32, 4, "and what the stack has");
    let mut read = Vec::new();
    while let Ok(part) = server.read(50_000) {
        read.extend(part);
        flow(&sockets);
    }
    assert_eq!(client.over(), [(STATUS_SUCCESS, 120 * 1024), (STATUS_SUCCESS, 11), OK]);
    assert!(read == [&data[..], b", then this"].concat(), "{} bytes", read.len());
    NOW.set(SECOND);
    flow(&sockets);
    assert_eq!(get(&*client.file, AFD_INFO_SENDS_IN_PROGRESS).unwrap() as u32, 0, "all is acknowledged");
}

#[test]
fn a_send_that_does_not_wait_takes_what_it_can() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    let data = bytes(100 * 1024);
    let mut sent = client.write(&data).unwrap();
    assert_eq!(sent, 16 * 1024);
    while sent < data.len() {
        flow(&sockets);
        match client.write(&data[sent..data.len().min(sent + 9999)]) {
            Ok(more) => sent += more,
            Err(status) => {
                assert_eq!((status, client.level()), (STATUS_CANT_WAIT, 0), "no room: nothing says that it can send");
                break;
            }
        }
    }
    assert!((64 * 1024..100 * 1024).contains(&sent), "{sent} bytes");
    let mut read = server.read(0x1_0000).unwrap();
    flow(&sockets);
    assert_eq!(client.level(), AFD_EVENT_SEND | AFD_EVENT_CONNECT);
    while let Ok(part) = server.read(0x1_0000) {
        read.extend(part);
        flow(&sockets);
    }
    assert!(read == data[..sent]);
    // An overlapped one waits, whatever the mode of its socket.
    set(&*client.file, AFD_INFO_BLOCKING_MODE, 1).unwrap();
    assert_eq!(client.write_as(4, &data, AFD_IMMEDIATE | AFD_OVERLAPPED), Ok(None));
    assert_eq!(client.write_as(4, &data, 0), Err(STATUS_CANT_WAIT));
}

#[test]
fn receives_wait_for_their_turn() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    // One without room waits for something, and takes nothing.
    for length in [0, 3, 100] {
        assert_eq!(server.read_as(4, length, 0, 0), Ok(None));
    }
    client.write(b"abcde").unwrap();
    flow(&sockets);
    assert_eq!(server.over(), [(STATUS_SUCCESS, 0), (STATUS_SUCCESS, 3), (STATUS_SUCCESS, 2)]);
    assert_eq!(server.program.at(DATA, 3), b"dec", "both wrote at the same place");
    // Looked at, it stays.
    client.write(b"fgh").unwrap();
    flow(&sockets);
    for tdi in [TDI_RECEIVE_PEEK, TDI_RECEIVE_PEEK, 0] {
        assert_eq!(server.read_as(4, 2, 0, tdi).unwrap().unwrap().information, 2);
        assert_eq!(server.program.at(DATA, 2), b"fg");
    }
    assert_eq!(server.read(9), Ok(b"h".to_vec()));

    // The end: no byte, to each that waits, and from now on.
    assert_eq!((server.read_as(4, 9, 0, 0), server.read_as(4, 9, 0, 0)), (Ok(None), Ok(None)));
    client.shut(AFD_DISCONNECT_SEND).unwrap();
    flow(&sockets);
    assert_eq!(server.over(), [OK, OK]);
    assert_eq!(server.read(9), Ok(vec![]));
    assert_eq!(server.level(), AFD_EVENT_DISCONNECT | AFD_EVENT_SEND);
    // The other half still works.
    assert_eq!(client.write(b"x"), Err(STATUS_END_OF_FILE));
    server.write(b"still heard").unwrap();
    flow(&sockets);
    assert_eq!(client.level(), AFD_EVENT_RECEIVE);
    assert_eq!(client.read(100), Ok(b"still heard".to_vec()));
    server.file.cleanup();
    flow(&sockets);
    assert_eq!((client.read(100), client.level()), (Ok(vec![]), AFD_EVENT_DISCONNECT));
}

#[test]
fn an_end_goes_after_the_sends_that_wait() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    let data = bytes(120 * 1024);
    client.write_as(4, &data, 0).unwrap();
    client.shut(AFD_DISCONNECT_SEND).unwrap();
    client.shut(AFD_DISCONNECT_SEND).unwrap();
    assert_eq!(client.over(), []);
    let mut read = Vec::new();
    loop {
        flow(&sockets);
        match server.read(0x1_0000).unwrap() {
            part if part.is_empty() => break,
            part => read.extend(part),
        }
    }
    assert!(read == data, "{} bytes", read.len());
    assert_eq!(client.over(), [(STATUS_SUCCESS, 120 * 1024)]);
    // It has nothing more to send, even to hear that it cannot.
    assert_eq!(client.level(), 0);
    server.shut(AFD_DISCONNECT_ABORT).unwrap();
    flow(&sockets);
    assert_eq!(client.level(), AFD_EVENT_CLOSE);
}

#[test]
fn what_comes_after_the_end_of_the_receives_cuts() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    assert_eq!(server.read_as(4, 9, 0, 0), Ok(None));
    server.shut(AFD_DISCONNECT_RECV).unwrap();
    assert_eq!(server.over(), [(STATUS_END_OF_FILE, 0)], "the one that waited");
    assert_eq!(server.read(9), Err(STATUS_END_OF_FILE));
    server.write(b"it still sends").unwrap();
    flow(&sockets);
    assert_eq!(client.read(100), Ok(b"it still sends".to_vec()));
    client.write(b"to nobody").unwrap();
    flow(&sockets);
    assert_eq!(client.read(100), Err(STATUS_FILE_CLOSED));
    assert_eq!((server.write(b"x"), server.level()), (Err(STATUS_LOCAL_DISCONNECT), AFD_EVENT_ABORT));

    // What is there already, and that no one read, too.
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    client.write(b"unread").unwrap();
    flow(&sockets);
    server.shut(AFD_DISCONNECT_RECV | AFD_DISCONNECT_SEND).unwrap();
    flow(&sockets);
    assert_eq!(client.read(100), Err(STATUS_FILE_CLOSED));
}

#[test]
fn a_connection_that_is_cut_says_so_after_what_it_had() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    server.write(b"the last").unwrap();
    flow(&sockets);
    client.write_as(4, &bytes(120 * 1024), 0).unwrap();
    assert_eq!(server.shut(AFD_DISCONNECT_ABORT), Ok(Completed::status(STATUS_SUCCESS, 0)));
    flow(&sockets);
    assert_eq!(client.over(), [(STATUS_FILE_CLOSED, 0)], "the send that waited");
    assert_eq!(client.level(), AFD_EVENT_RECEIVE | AFD_EVENT_CLOSE | AFD_EVENT_SEND | AFD_EVENT_CONNECT);
    assert_eq!(client.read(100), Ok(b"the last".to_vec()));
    assert_eq!((client.read(100), client.write(b"x")), (Err(STATUS_FILE_CLOSED), Err(STATUS_FILE_CLOSED)));
    assert_eq!(client.write(b""), Err(STATUS_FILE_CLOSED));
    assert_eq!((server.read(100), server.write(b"x")), (Err(STATUS_LOCAL_DISCONNECT), Err(STATUS_LOCAL_DISCONNECT)));
    assert_eq!(server.shut(AFD_DISCONNECT_SEND), Ok(Completed::status(STATUS_SUCCESS, 0)));
}

/// A program must not take a part of what the other sent for the whole.
#[test]
fn a_send_that_stops_half_way_cuts() {
    let data = bytes(120 * 1024);
    for closed in [false, true] {
        let sockets = timed_sockets();
        let (client, server) = pair(&sockets);
        client.write_as(4, &data, 0).unwrap();
        flow(&sockets);
        if closed {
            client.file.cleanup();
        } else {
            client.file.cancel(4);
        }
        assert_eq!(client.over(), [(STATUS_CANCELLED, 0)]);
        flow(&sockets);
        while server.read(0x1_0000).is_ok_and(|part| !part.is_empty()) {}
        assert_eq!(server.read(1), Err(STATUS_FILE_CLOSED), "closed: {closed}");
    }
    // Its program ended.
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    client.write_as(4, &data, 0).unwrap();
    flow(&sockets);
    client.dead.store(true, Ordering::Relaxed);
    let mut status = Ok(vec![0]);
    while status.as_ref().is_ok_and(|part| !part.is_empty()) {
        status = server.read(0x1_0000);
        flow(&sockets);
    }
    assert_eq!((status, client.over()), (Err(STATUS_FILE_CLOSED), vec![(STATUS_CANCELLED, 0)]));
    // One of which nothing left yet can be cancelled without harm.
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    client.write_as(8, &data, 0).unwrap();
    flow(&sockets);
    client.write_as(4, b"never sent", 0).unwrap();
    client.file.cancel(4);
    let mut read = 0;
    while let Ok(part) = server.read(0x1_0000) {
        read += part.len();
        flow(&sockets);
    }
    assert_eq!((read, server.read(1)), (data.len(), Err(STATUS_CANT_WAIT)));
}

/// Nothing of it may leave: the program would not know, and send it again.
#[test]
fn a_send_that_has_no_place_to_wait_sends_nothing() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    for _ in 0..1024 {
        assert_eq!(client.read_as(8, 1, 0, 0), Ok(None));
    }
    let data = bytes(120 * 1024);
    assert_eq!(client.write_as(4, &data, 0), Err(STATUS_INSUFFICIENT_RESOURCES));
    flow(&sockets);
    assert_eq!(server.read(100), Err(STATUS_CANT_WAIT));
    // One that does not wait says how much it sent.
    assert_eq!(client.write(&data), Ok(16 * 1024));
    flow(&sockets);
    assert!(server.read(0x1_0000).unwrap() == data[..16 * 1024]);
    // Once there is a place, it waits there.
    client.file.cancel(8);
    assert_eq!(client.write_as(4, &data, 0), Ok(None));
}

/// `closesocket` of `msafd` ends the sends, then closes the handle: the stack may
/// have sent the end by then. The reset still follows.
#[test]
fn the_end_may_come_before_the_reset_of_a_socket_that_closes() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    client.write(b"never read").unwrap();
    flow(&sockets);
    server.shut(AFD_DISCONNECT_SEND).unwrap();
    flow(&sockets);
    assert_eq!(client.read(100), Ok(vec![]));
    server.file.cleanup();
    flow(&sockets);
    assert_eq!((client.read(100), client.write(b"x")), (Err(STATUS_FILE_CLOSED), Err(STATUS_FILE_CLOSED)));
}

#[test]
fn a_socket_that_closes_ends_its_connection() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    client.write(b"goodbye").unwrap();
    client.file.cleanup();
    flow(&sockets);
    assert_eq!(server.read(100), Ok(b"goodbye".to_vec()));
    assert_eq!(server.read(100), Ok(vec![]), "a whole end");

    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    server.write(b"unread").unwrap();
    flow(&sockets);
    assert_eq!(server.read_as(4, 9, 0, 0), Ok(None));
    client.file.cleanup();
    flow(&sockets);
    assert_eq!(server.over(), [(STATUS_FILE_CLOSED, 0)], "the program never read what it was sent");
}

#[test]
fn the_ports_of_tcp_are_not_those_of_udp() {
    let sockets = timed_sockets();
    let _datagrams = Caller::udp_at(&sockets, 80);
    let (client, server) = pair(&sockets);
    // `pair` closed the socket that listened; that of the connection has its
    // address, and keeps no one from it.
    assert_eq!(server.name(), Ok(end(LOOP, 80)));
    let next = Caller::listening(&sockets, 80);
    let taken = Caller::tcp(&sockets);
    assert_eq!(taken.bind(AFD_SHARE_UNIQUE, end(LOOP, 80)), Err(STATUS_ADDRESS_ALREADY_EXISTS));
    assert_eq!(taken.bind(AFD_SHARE_UNIQUE, end(ANY, 2000)), Err(STATUS_ADDRESS_ALREADY_EXISTS), "the caller's own");
    client.write(b"still there").unwrap();
    flow(&sockets);
    assert_eq!(server.read(100), Ok(b"still there".to_vec()));
    // On one address of the machine only.
    next.file.cleanup();
    taken.bind(AFD_SHARE_UNIQUE, end(LOOP, 80)).unwrap();
    taken.listen(u32::MAX).unwrap();
    let another = Caller::tcp(&sockets).at(0);
    assert!(another.name().unwrap().port() >= 49152);
    another.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    assert_eq!(another.over(), [OK]);
}

/// A call from the port of a connection that ends would be refused, if it goes to
/// the same machine: AFD does not choose that port.
#[test]
fn a_port_whose_connection_still_ends_is_not_chosen() {
    let sockets = timed_sockets();
    let server = Caller::listening(&sockets, 80);
    let client = Caller::tcp_at(&sockets, 50_000);
    client.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    let other = server.accept(&sockets);
    // The program is gone; the other end keeps the connection half open.
    client.file.cleanup();
    flow(&sockets);
    let chosen =
        |udp| sockets.with(|state, _| (0..200_000).any(|_| state.choose(udp, LOOP, 0).unwrap().port() == 50_000));
    assert!(chosen(true), "that many draws give each port");
    assert!(!chosen(false));
    let again = Caller::tcp_at(&sockets, 50_000);
    assert_eq!(again.call(end(LOOP, 80)), Err(STATUS_ADDRESS_ALREADY_EXISTS), "why not");
    // Once it is over, the port serves again.
    again.file.cleanup();
    other.file.cleanup();
    flow(&sockets);
    NOW.set(NOW.get() + 70 * SECOND);
    flow(&sockets);
    assert!(chosen(false));
}

#[test]
fn what_a_socket_is_not_ready_for_is_refused() {
    let sockets = timed_sockets();
    let new = Caller::tcp(&sockets);
    let connect = [&[0; 12][..], &TransportAddress::of(end(LOOP, 80))].concat();
    assert_eq!(new.ask(IOCTL_AFD_CONNECT, &connect, &[]), Err(STATUS_INVALID_PARAMETER), "`msafd` binds it first");
    assert_eq!(new.listen(5), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(new.show(), Err(STATUS_INVALID_PARAMETER));
    assert_eq!((new.read(1), new.write(b"x")), (Err(STATUS_INVALID_CONNECTION), Err(STATUS_INVALID_CONNECTION)));
    assert_eq!((new.name(), new.peer()), (Err(STATUS_INVALID_PARAMETER), Err(STATUS_INVALID_CONNECTION)));
    assert_eq!(new.shut(AFD_DISCONNECT_SEND), Err(STATUS_INVALID_CONNECTION));
    let bound = Caller::tcp_at(&sockets, 1000);
    assert_eq!((bound.show(), bound.read(1)), (Err(STATUS_INVALID_PARAMETER), Err(STATUS_INVALID_CONNECTION)));
    assert_eq!(bound.shut(AFD_DISCONNECT_SEND), Err(STATUS_INVALID_CONNECTION));
    assert_eq!(bound.bind(AFD_SHARE_UNIQUE, end(ANY, 1001)), Err(STATUS_INVALID_PARAMETER));

    let (client, _other) = pair(&sockets);
    let server = Caller::listening(&sockets, 80);
    assert_eq!((server.listen(5), client.listen(5)), (Err(STATUS_INVALID_PARAMETER), Err(STATUS_INVALID_PARAMETER)));
    assert_eq!(server.call(end(LOOP, 1000)), Err(STATUS_INVALID_PARAMETER));
    assert_eq!((server.read(1), server.write(b"x")), (Err(STATUS_INVALID_CONNECTION), Err(STATUS_INVALID_CONNECTION)));
    assert_eq!(server.ask(IOCTL_AFD_WAIT_FOR_LISTEN, &[], &[0; 25]), Err(STATUS_BUFFER_TOO_SMALL));
    set(&*server.file, AFD_INFO_BLOCKING_MODE, 1).unwrap();
    assert_eq!(server.show(), Err(STATUS_CANT_WAIT));
    let third = Caller::tcp(&sockets).at(0);
    third.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    let (number, _) = server.show().unwrap().unwrap();
    // Only a new TCP socket takes a connection.
    for wrong in [&server, &client, &bound, &Caller::udp(&sockets), &Caller::control(&sockets)] {
        assert_eq!(server.give(number, wrong), Err(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(server.give(number + 1, &new), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(server.ask(IOCTL_AFD_ACCEPT, &words(&[0, number, 8]), &[]), Err(STATUS_INVALID_HANDLE));
    server.give(number, &new).unwrap();
    // Out-of-band data has no way there.
    third.program.put(ARRAY, &words(&[1, DATA]));
    let words = words(&[ARRAY, 1, 0, TDI_SEND_EXPEDITED]);
    assert_eq!(third.ask(IOCTL_AFD_SEND, &words, &[]), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(third.read_as(4, 1, 0, TDI_RECEIVE_EXPEDITED), Err(STATUS_NOT_IMPLEMENTED));
}

/// A program gives what it wants: nothing of it stops the kernel, nor takes all
/// its memory.
#[test]
fn a_send_has_real_buffers_and_not_too_many() {
    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    let mib = 1024 * 1024;
    // The same MiB again and again: AFD counts the bytes.
    let ask_so = |length: u32, times: u32, flags: u32| {
        client.program.put(ARRAY, &words(&vec![[length, DATA]; times as usize].concat()));
        client.ask_as(4, IOCTL_AFD_SEND, &words(&[ARRAY, times, flags, 0]), &[])
    };
    let ask = |length: u32, times: u32| ask_so(length, times, 0);
    // One that does not wait keeps nothing: it reads what there is room for.
    assert_eq!(ask_so(0x1_0000, 300, AFD_IMMEDIATE).unwrap().unwrap().information, 16 * 1024);
    assert_eq!(client.program.taken.get(), 300 * 8 + 16 * 1024, "the list of the buffers, and the data");
    assert_eq!(ask(u32::MAX, 3), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(ask(mib, 1), Err(STATUS_ACCESS_VIOLATION), "past the memory of the program");
    // 15 MiB, then the rest of 16.
    assert_eq!(ask(0x1_0000, 15 * 16), Ok(None));
    assert_eq!(ask(0x1_0000, 17), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(ask(0x1_0000, 16), Ok(None));
    assert_eq!(server.write_as(4, b"x", 0), Err(STATUS_INSUFFICIENT_RESOURCES), "of all the programs");
    client.file.cancel(4);
    assert_eq!(client.over(), [(STATUS_CANCELLED, 0); 2]);
    for end in [&client, &server] {
        end.file.cleanup();
        flow(&sockets);
    }
    let (client, _server) = pair(&sockets);
    assert_eq!(client.write_as(4, b"x", 0).unwrap().unwrap().information, 1, "given back");

    // Of a receive, 64 KiB count, and not the buffers past them.
    client.program.put(ARRAY, &words(&[0x1_0000, DATA, 5, 1]));
    assert_eq!(client.ask_as(8, IOCTL_AFD_RECV, &words(&[ARRAY, 2, 0, 0]), &[]), Ok(None));
    client.program.put(ARRAY, &words(&[5, 1]));
    for code in [IOCTL_AFD_RECV, IOCTL_AFD_SEND] {
        assert_eq!(client.ask(code, &words(&[ARRAY, 1, 0, 0]), &[]), Err(STATUS_ACCESS_VIOLATION));
        assert_eq!(client.ask(code, &words(&[ARRAY, 1025, 0, 0]), &[]), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(client.ask(code, &[0; 15], &[]), Err(STATUS_INVALID_PARAMETER));
    }
    let short = [
        (IOCTL_AFD_CONNECT, 33),
        (IOCTL_AFD_START_LISTEN, 11),
        (IOCTL_AFD_ACCEPT, 11),
        (IOCTL_AFD_DEFER_ACCEPT, 7),
        (IOCTL_AFD_DISCONNECT, 3),
    ];
    for (code, length) in short {
        assert_eq!(client.ask(code, &vec![0; length], &[]), Err(STATUS_INVALID_PARAMETER), "{code:#x}");
    }
}

#[test]
fn the_events_of_a_connection_come_once_with_what_they_say() {
    let sockets = timed_sockets();
    let event = |socket: &Caller| {
        let event = socket.event();
        socket.event_select(EVENTS, ALL).unwrap();
        event
    };
    let how = |connect: NtStatus, close: NtStatus| {
        let mut status = [0; 10];
        (status[FD_CONNECT_BIT], status[FD_CLOSE_BIT]) = (connect.0, close.0);
        status
    };
    let fine = how(STATUS_SUCCESS, STATUS_SUCCESS);
    let client = Caller::tcp_at(&sockets, 2000);
    let called = event(&client);
    client.call(end(LOOP, 80)).unwrap();
    flow(&sockets);
    assert_eq!(called.sets.load(Ordering::Relaxed), 1);
    let failed = (AFD_EVENT_CONNECT_FAIL, how(STATUS_REMOTE_NOT_LISTENING, STATUS_SUCCESS));
    assert_eq!((client.came_how(EVENTS), client.came_how(EVENTS)), (Ok(failed), Ok((0, fine))));

    let server = Caller::listening(&sockets, 80);
    set(&*server.file, AFD_INFO_BLOCKING_MODE, 1).unwrap();
    let calls = event(&server);
    for socket in [&client, &Caller::tcp_at(&sockets, 2001)] {
        socket.call(end(LOOP, 80)).unwrap();
        flow(&sockets);
    }
    assert_eq!(client.came(EVENTS), Ok(AFD_EVENT_CONNECT | AFD_EVENT_SEND));
    // One FD_ACCEPT until the program accepts, then one for the next.
    assert_eq!((calls.sets.load(Ordering::Relaxed), server.came(EVENTS)), (1, Ok(AFD_EVENT_ACCEPT)));
    let other = server.accept(&sockets);
    assert_eq!((server.came(EVENTS), server.came(EVENTS)), (Ok(AFD_EVENT_ACCEPT), Ok(0)));

    // The new socket is as the one that listens: the same event, and its calls do
    // not wait.
    *other.program.events.borrow_mut() = vec![calls.clone()];
    assert_eq!(other.came(EVENTS), Ok(AFD_EVENT_SEND), "it did not call");
    assert_eq!(get(&*other.file, AFD_INFO_BLOCKING_MODE).unwrap() as u8, 1);
    client.write(b"x").unwrap();
    flow(&sockets);
    assert!(calls.signalled.load(Ordering::Relaxed));
    assert_eq!(other.came(EVENTS), Ok(AFD_EVENT_RECEIVE));
    other.read(1).unwrap();
    // Again after a receive that left some.
    client.write(b"yz").unwrap();
    flow(&sockets);
    assert_eq!((other.came(EVENTS), other.came(EVENTS)), (Ok(AFD_EVENT_RECEIVE), Ok(0)));
    other.read(1).unwrap();
    assert_eq!(other.came(EVENTS), Ok(AFD_EVENT_RECEIVE));
    other.read(1).unwrap();

    // The end of the other machine, then nothing more, even once it is cut.
    client.shut(AFD_DISCONNECT_SEND).unwrap();
    flow(&sockets);
    assert_eq!(other.came_how(EVENTS), Ok((AFD_EVENT_DISCONNECT, fine)));
    client.shut(AFD_DISCONNECT_ABORT).unwrap();
    flow(&sockets);
    assert_eq!((other.came(EVENTS), other.read(1)), (Ok(0), Err(STATUS_FILE_CLOSED)));
    assert_eq!(client.came_how(EVENTS), Ok((AFD_EVENT_ABORT, how(STATUS_SUCCESS, STATUS_LOCAL_DISCONNECT))));

    let sockets = timed_sockets();
    let (client, server) = pair(&sockets);
    event(&server);
    assert_eq!(server.came(EVENTS), Ok(AFD_EVENT_SEND));
    // FD_WRITE again only after a send that found no room, once there is some.
    while server.write(&[0; 9999]).is_ok() {
        flow(&sockets);
        assert_eq!(server.came(EVENTS), Ok(0));
    }
    assert_eq!(server.came(EVENTS), Ok(0));
    while client.read(0x1_0000).is_ok() {
        flow(&sockets);
    }
    assert_eq!((server.came(EVENTS), server.came(EVENTS)), (Ok(AFD_EVENT_SEND), Ok(0)));
    client.shut(AFD_DISCONNECT_ABORT).unwrap();
    flow(&sockets);
    assert_eq!(server.came_how(EVENTS), Ok((AFD_EVENT_CLOSE, how(STATUS_SUCCESS, STATUS_FILE_CLOSED))));
}

#[test]
fn an_option_of_tcp_reaches_its_socket() {
    let sockets = timed_sockets();
    let _datagrams = Caller::udp_at(&sockets, 7);
    let socket = Caller::tcp_at(&sockets, 2000);
    let tcp = crate::Tcp { sockets: sockets.clone(), card: CARD }.create("").unwrap();
    let mut query = vec![0; 36];
    (query[9], query[13]) = (1, 1);
    let list = ask(&*tcp, IOCTL_TCP_QUERY_INFORMATION_EX, &query, &[0; 64]).unwrap().data;
    let sockets_only = [entity(CL_TL_ENTITY, 1), entity(CO_TL_ENTITY, 2)].concat();
    assert_eq!(list[24..], sockets_only, "in the order of the binds, after the loopback");

    let set = |entity: u32, instance: u32, id: u32, value: &[u8]| {
        let head = words(&[entity, instance, INFO_CLASS_PROTOCOL, INFO_TYPE_CONNECTION, id, value.len() as u32]);
        ask(&*tcp, IOCTL_TCP_SET_INFORMATION_EX, &[&head[..], value].concat(), &[])
    };
    let no_delay = |socket: &Caller| {
        let id = *(&*socket.file as &dyn core::any::Any).downcast_ref::<EndpointFile>().map(|file| &file.id).unwrap();
        sockets.with(|state, _| state.endpoints[&id].stream.as_ref().unwrap().no_delay())
    };
    assert!(!no_delay(&socket));
    assert_eq!(set(CO_TL_ENTITY, 2, TCP_SOCKET_NODELAY, &[1, 0, 0, 0]), Ok(Completed::status(STATUS_SUCCESS, 0)));
    assert!(no_delay(&socket));
    socket.listen(5).unwrap();
    let client = Caller::tcp_at(&sockets, 2001);
    client.call(end(LOOP, 2000)).unwrap();
    flow(&sockets);
    let accepted = socket.accept(&sockets);
    assert!(no_delay(&accepted), "as the one that listens");
    // How much of two small sends is there before the first is acknowledged.
    let there = |from: &Caller, to: &Caller| {
        assert_eq!((from.write(b"a"), from.write(b"b")), (Ok(1), Ok(1)));
        settle(&sockets);
        let there = get(&*to.file, AFD_INFO_RECEIVE_CONTENT_SIZE).unwrap() as u32;
        flow(&sockets);
        assert_eq!(to.read(9), Ok(b"ab".to_vec()));
        there
    };
    assert_eq!((there(&accepted, &client), there(&client, &accepted)), (2, 1));
    // Asked for before the call.
    let hasty = Caller::tcp_at(&sockets, 2002);
    set(CO_TL_ENTITY, 5, TCP_SOCKET_NODELAY, &[1]).unwrap();
    assert!(no_delay(&hasty));
    hasty.call(end(LOOP, 2000)).unwrap();
    flow(&sockets);
    assert_eq!(there(&hasty, &socket.accept(&sockets)), 2);
    set(CO_TL_ENTITY, 2, TCP_SOCKET_NODELAY, &[0]).unwrap();
    assert!(!no_delay(&socket));
    // Not a TCP socket, not one that is there, not a value, not an option.
    assert_eq!(set(CO_TL_ENTITY, 1, TCP_SOCKET_NODELAY, &[1]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set(CO_TL_ENTITY, 9, TCP_SOCKET_NODELAY, &[1]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set(CO_TL_ENTITY, 2, TCP_SOCKET_NODELAY, &[]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set(CO_TL_ENTITY, 2, 2, &[1]), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(set(CL_TL_ENTITY, 1, TCP_SOCKET_NODELAY, &[1]), Err(STATUS_NOT_IMPLEMENTED));
}
