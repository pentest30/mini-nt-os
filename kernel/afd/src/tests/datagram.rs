//! UDP sockets of one machine, which talk to each other by its local loop: what
//! `msafd` gives, laid in a memory of the test.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use abi::tdi::*;
use io_manager::device_file::{UserEvent, UserMemory};
use io_manager::DeviceFile;
use net::{Ipv4Addr, SocketAddrV4};

use super::*;
use crate::Tcp;

mod select;

const LOOP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// Where the memory of the program starts.
const BASE: u32 = 0x1_0000;
const BYTES: usize = 0x2_0000;

/// An event of a program: what it is, and how often it was set. AFD touches it
/// under the lock of its sockets only, with the record that goes with it: another
/// thread's WSAEnumNetworkEvents would come between the two.
struct Event {
    sockets: Arc<Sockets>,
    signalled: AtomicBool,
    sets: AtomicU32,
}

impl UserEvent for Event {
    fn set(&self, increment: u8) {
        assert!(self.sockets.is_locked(), "set without the lock");
        assert_eq!(increment, ke::dispatcher::IO_NETWORK_INCREMENT);
        self.signalled.store(true, Ordering::Relaxed);
        self.sets.fetch_add(1, Ordering::Relaxed);
    }
    fn reset(&self) {
        assert!(self.sockets.is_locked(), "reset without the lock");
        self.signalled.store(false, Ordering::Relaxed);
    }
}

/// The memory of a program, and its handles: its files from 4, its events from
/// [`EVENTS`].
struct Program {
    memory: RefCell<Vec<u8>>,
    files: RefCell<Vec<Arc<ob::Object<DeviceFile>>>>,
    events: RefCell<Vec<Arc<Event>>>,
}

/// The handle of a program's first event.
const EVENTS: u32 = 0x1000;

impl Program {
    fn new() -> Self {
        Self { memory: RefCell::new(vec![0; BYTES]), files: RefCell::default(), events: RefCell::default() }
    }

    fn put(&self, address: u32, bytes: &[u8]) {
        let at = (address - BASE) as usize;
        self.memory.borrow_mut()[at..][..bytes.len()].copy_from_slice(bytes);
    }

    /// What the end of a request writes.
    fn finish(&self, completed: &Completed) {
        completed.writes.iter().for_each(|write| self.put(write.address, &write.bytes));
    }

    fn at(&self, address: u32, length: usize) -> Vec<u8> {
        self.read(address, length).unwrap()
    }
}

impl UserMemory for Program {
    fn read(&self, address: u32, length: usize) -> Result<Vec<u8>, NtStatus> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let at = address.checked_sub(BASE).ok_or(STATUS_ACCESS_VIOLATION)? as usize;
        self.memory.borrow().get(at..at + length).map(Vec::from).ok_or(STATUS_ACCESS_VIOLATION)
    }
    fn device_file(&self, handle: u32) -> Result<Arc<ob::Object<DeviceFile>>, NtStatus> {
        let at = (handle as usize / 4).checked_sub(1).ok_or(STATUS_INVALID_HANDLE)?;
        self.files.borrow().get(at).cloned().ok_or(STATUS_INVALID_HANDLE)
    }
    fn event(&self, handle: u32) -> Result<Arc<dyn UserEvent>, NtStatus> {
        let at = handle.checked_sub(EVENTS).ok_or(STATUS_INVALID_HANDLE)? as usize / 4;
        self.events.borrow().get(at).map(|event| event.clone() as _).ok_or(STATUS_INVALID_HANDLE)
    }
}

type Ends = Arc<Mutex<Vec<Completed>>>;

/// A thread whose requests may wait.
struct Thread {
    id: u32,
    ends: Ends,
}

impl Requester for Thread {
    fn thread_id(&self) -> u32 {
        self.id
    }
    fn abandoned(&self) -> bool {
        false
    }
    fn deliver(&self, completed: &Completed, increment: u8) {
        assert_eq!(increment, ke::dispatcher::IO_NETWORK_INCREMENT);
        self.ends.lock().unwrap().push(completed.clone());
    }
}

/// A UDP socket of a program, and the ends of its requests that waited.
struct Udp {
    file: Arc<dyn DeviceControl>,
    program: Program,
    ends: Ends,
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn end(address: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(address, port)
}

/// Where the program keeps the buffers of a call, an address and its length.
const ARRAY: u32 = BASE;
const ADDRESS: u32 = BASE + 0x100;
const LENGTH: u32 = BASE + 0x140;
const DATA: u32 = BASE + 0x1000;

impl Udp {
    fn new(sockets: &Arc<Sockets>) -> Self {
        let file = Afd(sockets.clone()).create(r"\Endpoint").unwrap();
        file.set_extended_attributes(&attribute(OPEN_PACKET, 0x11, 0, r"\Device\Udp")).unwrap();
        Self { file, program: Program::new(), ends: Ends::default() }
    }

    /// Bound to `port` of all the addresses.
    fn bound(sockets: &Arc<Sockets>, port: u16) -> Self {
        let socket = Self::new(sockets);
        socket.bind(AFD_SHARE_UNIQUE, end(ANY, port)).unwrap();
        socket
    }

    /// `None`: the request waits.
    fn ask_as(&self, thread: u32, code: u32, input: &[u8], output: &[u8]) -> Result<Option<Completed>, NtStatus> {
        let request = Request::new(1, Box::new(Thread { id: thread, ends: self.ends.clone() }));
        match self
            .file
            .control(&Control { code, input, input_address: ARRAY, output, user: &self.program }, &request)?
        {
            Io::Done(completed) => {
                self.program.finish(&completed);
                Ok(Some(completed))
            }
            Io::Pending => Ok(None),
        }
    }

    fn ask(&self, code: u32, input: &[u8], output: &[u8]) -> Result<Completed, NtStatus> {
        self.ask_as(4, code, input, output).map(|end| end.expect("the request waits"))
    }

    fn bind(&self, share: u32, to: SocketAddrV4) -> Result<(), NtStatus> {
        let input = [&share.to_le_bytes()[..], &TransportAddress::of(to)].concat();
        let completed = self.ask(IOCTL_AFD_BIND, &input, &[0; 64])?;
        // `msafd` would close it.
        assert_eq!((completed.information, completed.data.len()), (0, 0));
        Ok(())
    }

    fn connect(&self, to: SocketAddrV4) -> Result<Completed, NtStatus> {
        self.ask(IOCTL_AFD_CONNECT, &[&[0; 12][..], &TransportAddress::of(to)].concat(), &[])
    }

    fn name(&self) -> Result<SocketAddrV4, NtStatus> {
        let completed = self.ask(IOCTL_AFD_GET_SOCK_NAME, &[], &[0; 64])?;
        assert_eq!(completed.information, 26);
        match TransportAddress::parse(&completed.data[4..]) {
            Some(TransportAddress::Ip(end)) => Ok(end),
            other => panic!("{other:?}"),
        }
    }

    /// Lays `data` in the program, in two buffers, and says where: the words of
    /// the call.
    fn lay(&self, data: &[u8], flags: u32) -> Vec<u8> {
        let (first, second) = data.split_at(data.len() / 2);
        self.program.put(DATA, first);
        self.program.put(DATA + 0x2000, second);
        self.program.put(ARRAY, &words(&[first.len() as u32, DATA, second.len() as u32, DATA + 0x2000]));
        words(&[ARRAY, 2, flags, 0])
    }

    /// `sendto`.
    fn send_to(&self, to: SocketAddrV4, data: &[u8], flags: u32) -> Result<Option<Completed>, NtStatus> {
        self.program.put(ADDRESS, &TransportAddress::of(to));
        let mut input = self.lay(data, flags);
        input.resize(48, 0xEE);
        input.extend(words(&[22, ADDRESS]));
        self.ask_as(4, IOCTL_AFD_SEND_DATAGRAM, &input, &[])
    }

    /// `send`.
    fn send(&self, data: &[u8]) -> Result<Option<Completed>, NtStatus> {
        self.ask_as(4, IOCTL_AFD_SEND, &self.lay(data, 0), &[])
    }

    /// `recvfrom`, in buffers of 3 bytes, then `more`.
    fn receive_as(&self, thread: u32, more: u32, flags: u32, tdi: u32) -> Result<Option<Completed>, NtStatus> {
        self.program.put(ARRAY, &words(&[3, DATA, more, DATA + 0x2000]));
        self.program.put(LENGTH, &words(&[16]));
        let input = words(&[ARRAY, 2, flags, tdi, ADDRESS, LENGTH]);
        self.ask_as(thread, IOCTL_AFD_RECV_DATAGRAM, &input, &[])
    }

    fn receive(&self) -> Result<(Vec<u8>, SocketAddrV4), NtStatus> {
        let completed = self.receive_as(4, 2000, AFD_IMMEDIATE, 0)?.expect("an immediate call waits");
        assert_eq!(completed.status, STATUS_SUCCESS);
        Ok(self.received(&completed))
    }

    /// What a receive left in the program.
    fn received(&self, completed: &Completed) -> (Vec<u8>, SocketAddrV4) {
        let length = completed.information as usize;
        let mut data = self.program.at(DATA, length.min(3));
        data.extend(self.program.at(DATA + 0x2000, length - data.len()));
        assert_eq!(self.program.at(LENGTH, 4), [16, 0, 0, 0]);
        let name = self.program.at(ADDRESS, 16);
        assert_eq!((&name[..2], &name[8..]), (&[2, 0][..], &[0; 8][..]));
        let address: [u8; 4] = name[4..8].try_into().unwrap();
        (data, end(address.into(), u16::from_be_bytes([name[2], name[3]])))
    }

    /// The ends of the requests that waited, with what they wrote.
    fn ends(&self) -> Vec<Completed> {
        let ends: Vec<_> = self.ends.lock().unwrap().drain(..).collect();
        ends.iter().for_each(|completed| self.program.finish(completed));
        ends
    }
}

/// Moves the stack until it rests, as its thread does.
fn settle(sockets: &Sockets) {
    while sockets.poll() == net::Next::Now {}
}

#[test]
fn a_datagram_goes_from_a_socket_to_another() {
    let sockets = sockets();
    let (server, client) = (Udp::new(&sockets), Udp::bound(&sockets, 2000));
    server.bind(AFD_SHARE_UNIQUE, end(LOOP, 1000)).unwrap();
    for data in [&b"a question"[..], b"", b"no", &[7; 1472]] {
        let sent = client.send_to(end(LOOP, 1000), data, 0).unwrap().unwrap();
        assert_eq!((sent.status, sent.information), (STATUS_SUCCESS, data.len() as u32));
        settle(&sockets);
        assert_eq!(get(&*server.file, AFD_INFO_RECEIVE_CONTENT_SIZE).unwrap() as u32, data.len() as u32);
        assert_eq!(server.receive(), Ok((data.to_vec(), end(LOOP, 2000))));
    }
    assert_eq!(server.receive(), Err(STATUS_CANT_WAIT), "nothing more");
}

#[test]
fn what_does_not_fit_is_lost_and_said_to_be() {
    let sockets = sockets();
    let (server, client) = (Udp::bound(&sockets, 1000), Udp::bound(&sockets, 2000));
    client.send_to(end(LOOP, 1000), b"eight by", 0).unwrap();
    client.send_to(end(LOOP, 1000), b"next", 0).unwrap();
    settle(&sockets);
    // Looked at, it stays.
    for tdi in [TDI_RECEIVE_PEEK, 0] {
        let cut = server.receive_as(4, 2, AFD_IMMEDIATE, tdi).unwrap().unwrap();
        assert_eq!((cut.status, cut.information), (STATUS_BUFFER_OVERFLOW, 5));
        assert_eq!(server.received(&cut).0, b"eight");
        assert_eq!(server.program.at(DATA + 0x2002, 1), [0], "past the buffer");
    }
    assert_eq!(server.receive().unwrap().0, b"next");
}

#[test]
fn a_receive_waits_for_its_datagram_and_each_has_its_own() {
    let sockets = sockets();
    let (server, client) = (Udp::bound(&sockets, 1000), Udp::bound(&sockets, 2000));
    assert_eq!(server.receive_as(4, 2000, 0, 0), Ok(None));
    assert_eq!(server.receive_as(8, 2000, AFD_IMMEDIATE | AFD_OVERLAPPED, 0), Ok(None), "its caller does not");
    client.send_to(end(LOOP, 1000), b"first", 0).unwrap();
    settle(&sockets);
    let ends = server.ends();
    assert_eq!(ends.len(), 1);
    assert_eq!(server.received(&ends[0]), (b"first".to_vec(), end(LOOP, 2000)));
    client.send_to(end(LOOP, 1000), b"second", 0).unwrap();
    settle(&sockets);
    let ends = server.ends();
    assert_eq!(server.received(&ends[0]).0, b"second");

    // The mode of the socket makes the plain call an immediate one.
    set(&*server.file, AFD_INFO_BLOCKING_MODE, 1).unwrap();
    assert_eq!(server.receive_as(4, 2000, 0, 0), Err(STATUS_CANT_WAIT));
    assert_eq!(server.receive_as(4, 2000, AFD_OVERLAPPED, 0), Ok(None));
}

#[test]
fn what_waits_ends_when_its_thread_cancels_and_when_the_socket_closes() {
    let sockets = sockets();
    let server = Udp::bound(&sockets, 1000);
    for thread in [4, 8, 4] {
        assert_eq!(server.receive_as(thread, 2000, 0, 0), Ok(None));
    }
    let statuses = |ends: Vec<Completed>| ends.iter().map(|end| end.status).collect::<Vec<_>>();
    server.file.cancel(4);
    assert_eq!(statuses(server.ends()), [STATUS_CANCELLED; 2]);
    server.file.cleanup();
    assert_eq!(statuses(server.ends()), [STATUS_CANCELLED]);
    // Closed, it does nothing more, and its port is free.
    assert_eq!(server.receive_as(4, 2000, 0, 0), Err(STATUS_INVALID_PARAMETER));
    server.file.cleanup();
    let next = Udp::bound(&sockets, 1000);
    drop(server);
    assert_eq!(next.name(), Ok(end(ANY, 1000)), "the second close is not the next one's");
    next.send_to(end(LOOP, 1000), b"to itself", 0).unwrap();
    settle(&sockets);
    assert_eq!(next.receive().unwrap().0, b"to itself", "the closed one hears nothing any more");
}

#[test]
fn an_address_belongs_to_one_socket() {
    let sockets = sockets();
    let first = Udp::new(&sockets);
    assert_eq!(first.name(), Err(STATUS_INVALID_PARAMETER), "no address yet");
    first.bind(AFD_SHARE_UNIQUE, end(LOOP, 1000)).unwrap();
    assert_eq!(first.name(), Ok(end(LOOP, 1000)));
    assert_eq!(first.bind(AFD_SHARE_UNIQUE, end(LOOP, 1001)), Err(STATUS_INVALID_PARAMETER), "it has one");

    let second = Udp::new(&sockets);
    for (share, address) in [(AFD_SHARE_UNIQUE, LOOP), (AFD_SHARE_REUSE, LOOP), (AFD_SHARE_EXCLUSIVE, ANY)] {
        assert_eq!(second.bind(share, end(address, 1000)), Err(STATUS_ADDRESS_ALREADY_EXISTS));
    }
    let elsewhere = second.bind(AFD_SHARE_UNIQUE, end(Ipv4Addr::new(10, 0, 2, 15), 1000));
    assert_eq!(elsewhere, Err(STATUS_INVALID_ADDRESS), "not this machine's");
    let mut other_family = [&[0; 4][..], &TransportAddress::of(end(ANY, 1000))].concat();
    other_family[10] = 23;
    assert_eq!(second.ask(IOCTL_AFD_BIND, &other_family, &[]), Err(STATUS_PROTOCOL_NOT_SUPPORTED));
    assert_eq!(second.ask(IOCTL_AFD_BIND, &other_family[..11], &[]), Err(STATUS_INVALID_PARAMETER));

    // Two that both say so share it.
    second.bind(AFD_SHARE_REUSE, end(ANY, 2000)).unwrap();
    let third = Udp::new(&sockets);
    assert_eq!(third.bind(AFD_SHARE_UNIQUE, end(ANY, 2000)), Err(STATUS_ADDRESS_ALREADY_EXISTS));
    third.bind(AFD_SHARE_REUSE, end(ANY, 2000)).unwrap();
}

#[test]
fn a_port_that_is_left_to_afd_is_a_free_one() {
    let sockets = sockets();
    let files: Vec<Udp> = (0..200).map(|_| Udp::bound(&sockets, 0)).collect();
    let mut ports: Vec<u16> = files.iter().map(|file| file.name().unwrap().port()).collect();
    assert!(ports.iter().all(|&port| port >= 49152));
    assert!(!ports.is_sorted(), "they follow each other");
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 200);
}

#[test]
fn a_connected_socket_has_one_peer() {
    let sockets = sockets();
    let sockets3 = [1000, 2000, 3000].map(|port| Udp::bound(&sockets, port));
    let [one, two, three] = &sockets3;
    assert_eq!(one.send(b"to whom?"), Err(STATUS_INVALID_CONNECTION));
    let peer = |socket: &Udp| socket.ask(IOCTL_AFD_GET_PEER_NAME, &[], &[0; 22]);
    assert_eq!(peer(one), Err(STATUS_INVALID_CONNECTION));

    assert_eq!(one.connect(end(LOOP, 2000)), Ok(Completed::status(STATUS_SUCCESS, 0)));
    assert_eq!(peer(one).unwrap().data, TransportAddress::of(end(LOOP, 2000)));
    assert_eq!(one.ask(IOCTL_AFD_GET_PEER_NAME, &[], &[0; 21]), Err(STATUS_BUFFER_TOO_SMALL));
    assert_eq!(one.name(), Ok(end(LOOP, 1000)), "the address that talks to it");
    one.send(b"hello").unwrap();
    three.send_to(end(LOOP, 1000), b"not the peer", 0).unwrap();
    two.send_to(end(LOOP, 1000), b"the peer", 0).unwrap();
    settle(&sockets);
    assert_eq!(two.receive().unwrap().0, b"hello");
    assert_eq!(one.receive().unwrap().0, b"the peer");
    assert_eq!(one.receive(), Err(STATUS_CANT_WAIT));

    // Without a card, no other machine; and the peer stays.
    assert_eq!(one.connect(end(Ipv4Addr::new(10, 0, 2, 2), 1)), Err(STATUS_NETWORK_UNREACHABLE));
    // Nobody any more.
    one.connect(end(ANY, 0)).unwrap();
    assert_eq!((peer(one), one.name()), (Err(STATUS_INVALID_CONNECTION), Ok(end(ANY, 1000))));
}

#[test]
fn a_socket_that_is_shut_down_says_so() {
    let sockets = sockets();
    let (one, two) = (Udp::bound(&sockets, 1000), Udp::bound(&sockets, 2000));
    let disconnect = |kind: u32| one.ask(IOCTL_AFD_DISCONNECT, &[&words(&[kind])[..], &[0; 12]].concat(), &[]);
    one.connect(end(LOOP, 2000)).unwrap();
    disconnect(AFD_DISCONNECT_SEND).unwrap();
    assert_eq!(one.send(b"x"), Err(STATUS_END_OF_FILE));
    two.send_to(end(LOOP, 1000), b"still heard", 0).unwrap();
    settle(&sockets);
    assert_eq!(one.receive().unwrap().0, b"still heard");
    assert_eq!(one.receive_as(4, 2000, 0, 0), Ok(None));
    disconnect(AFD_DISCONNECT_RECV).unwrap();
    assert_eq!(one.ends()[0].status, STATUS_END_OF_FILE, "the one that waited");
    assert_eq!(one.receive(), Err(STATUS_END_OF_FILE));
    assert_eq!(one.ask(IOCTL_AFD_DISCONNECT, &[1, 0, 0], &[]), Err(STATUS_INVALID_PARAMETER));
}

/// A program gives what it wants: nothing of it stops the kernel, and a
/// datagram is not lost for a buffer that is not there.
#[test]
fn pointers_that_lead_nowhere_are_refused_before_anything_is_taken() {
    let sockets = sockets();
    let (server, client) = (Udp::bound(&sockets, 1000), Udp::bound(&sockets, 2000));
    client.send_to(end(LOOP, 1000), b"kept", 0).unwrap();
    settle(&sockets);
    let receive = |array: u32, count: u32, address: u32, length: u32| {
        server.ask_as(4, IOCTL_AFD_RECV_DATAGRAM, &words(&[array, count, 0, 0, address, length]), &[])
    };
    server.program.put(LENGTH, &words(&[16, 15]));
    server.program.put(ARRAY, &words(&[100, DATA, 100, 0x10]));
    let end_of_memory = BASE + BYTES as u32;
    for (array, count, address, length) in [
        (0, 1, 0, 0),
        (ARRAY, 2, 0, 0),
        (ARRAY, 1, 0x10, LENGTH),
        (ARRAY, 1, ADDRESS, 0x10),
        // An address of 15 bytes: no `sockaddr` fits.
        (ARRAY, 1, ADDRESS, LENGTH + 4),
        (ARRAY, 1, end_of_memory - 15, LENGTH),
        (u32::MAX - 3, 1, 0, 0),
    ] {
        assert_eq!(receive(array, count, address, length), Err(STATUS_ACCESS_VIOLATION));
    }
    assert_eq!(receive(ARRAY, u32::MAX, 0, 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(server.ask(IOCTL_AFD_RECV_DATAGRAM, &[0; 23], &[]), Err(STATUS_INVALID_PARAMETER));
    // A length past all memory is cut to what a datagram can be: its first
    // 64 KiB are there.
    server.program.put(ARRAY, &words(&[u32::MAX, DATA]));
    assert_eq!(receive(ARRAY, 1, 0, 0).unwrap().unwrap().information, 4);
    assert_eq!(server.program.at(DATA, 4), b"kept");

    let send =
        |array: u32, count: u32, tdi: u32| client.ask_as(4, IOCTL_AFD_SEND, &words(&[array, count, 0, tdi]), &[]);
    client.connect(end(LOOP, 1000)).unwrap();
    client.program.put(ARRAY, &words(&[1, 0x10, u32::MAX, DATA, 1473, DATA]));
    assert_eq!(send(ARRAY, 1, 0), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(send(ARRAY + 8, 1, 0), Err(STATUS_BUFFER_TOO_SMALL));
    assert_eq!(send(ARRAY + 16, 1, 0), Err(STATUS_BUFFER_TOO_SMALL));
    assert_eq!(send(ARRAY, 0, TDI_SEND_EXPEDITED), Err(STATUS_NOT_IMPLEMENTED));
    let nowhere = [words(&[ARRAY, 0]), vec![0; 40], words(&[22, 0x10])].concat();
    assert_eq!(client.ask(IOCTL_AFD_SEND_DATAGRAM, &nowhere, &[]), Err(STATUS_ACCESS_VIOLATION));
    let no_address = [words(&[ARRAY, 0]), vec![0; 40], words(&[0, 0])].concat();
    assert_eq!(client.ask(IOCTL_AFD_SEND_DATAGRAM, &no_address, &[]), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_socket_has_a_limit_to_what_waits() {
    let sockets = sockets();
    let server = Udp::bound(&sockets, 1000);
    let waiting = (0..).take_while(|_| server.receive_as(4, 1, 0, 0) == Ok(None)).count();
    assert_eq!(waiting, 1024);
    assert_eq!(server.receive_as(4, 1, 0, 0), Err(STATUS_INSUFFICIENT_RESOURCES));
}

#[test]
fn the_device_of_tcp_lists_the_sockets_that_have_an_address() {
    let sockets = sockets();
    let tcp = Tcp(sockets.clone());
    assert!(matches!(tcp.create(r"\Something"), Err(STATUS_OBJECT_NAME_NOT_FOUND)));
    let file = tcp.create("").unwrap();
    let mut query = [0; 36];
    query[8..12].copy_from_slice(&INFO_CLASS_GENERIC.to_le_bytes());
    query[12..16].copy_from_slice(&INFO_TYPE_PROVIDER.to_le_bytes());
    let list = |room: usize| {
        let completed = ask(&*file, IOCTL_TCP_QUERY_INFORMATION_EX, &query, &vec![0; room]).unwrap();
        (completed.information, completed.data)
    };
    assert_eq!(list(64), (0, vec![]));
    let _unbound = Udp::new(&sockets);
    let first = Udp::bound(&sockets, 1000);
    let _second = Udp::bound(&sockets, 1001);
    assert_eq!(list(0), (16, vec![]), "its size only");
    assert_eq!(list(15), (16, vec![]));
    assert_eq!(list(64), (16, [entity(CL_TL_ENTITY, 1), entity(CL_TL_ENTITY, 2)].concat()));
    first.file.cleanup();
    assert_eq!(list(8), (8, entity(CL_TL_ENTITY, 2).to_vec()));

    query[16] = 1;
    assert_eq!(ask(&*file, IOCTL_TCP_QUERY_INFORMATION_EX, &query, &[]), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(ask(&*file, IOCTL_TCP_QUERY_INFORMATION_EX, &query[..35], &[]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(ask(&*file, IOCTL_TCP_SET_INFORMATION_EX, &query, &[]), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(ask(&*file, IOCTL_AFD_BIND, &query, &[]), Err(STATUS_NOT_SUPPORTED));
}

/// Raw and TCP sockets open, and do nothing yet.
#[test]
fn the_other_transports_are_not_there_yet() {
    let sockets = sockets();
    for (flags, transport) in [(0, r"\Device\Tcp"), (0x111, r"\Device\RawIp\1"), (0x111, r"\Device\Udp")] {
        let file = Afd(sockets.clone()).create(r"\Endpoint").unwrap();
        file.set_extended_attributes(&attribute(OPEN_PACKET, flags, 0, transport)).unwrap();
        assert_eq!(ask(&*file, IOCTL_AFD_BIND, &[0; 26], &[]), Err(STATUS_NOT_IMPLEMENTED));
    }
}

std::thread_local! {
    /// The clock of the stack, and how often its thread was woken.
    static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static WOKEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// A card whose network has nobody else.
struct Deserted;

impl net::Link for Deserted {
    fn address(&self) -> net::MacAddress {
        [0x52, 0x54, 0, 0, 0, 1]
    }
    fn ready(&self) -> bool {
        true
    }
    fn send(&mut self, _frame: &[u8]) {}
    fn receive(&mut self, _buffer: &mut [u8]) -> Option<usize> {
        None
    }
}

#[test]
fn a_send_waits_for_its_room() {
    let mut stack = net::Stack::new(Some(Box::new(Deserted)), 1, 0);
    let address = Ipv4Addr::new(10, 0, 2, 15);
    stack.set_address(address, 24, None).unwrap();
    let sockets = Sockets::new(stack, 1, || NOW.get(), || WOKEN.set(WOKEN.get() + 1));
    let socket = Udp::bound(&sockets, 1000);
    let nobody = end(Ipv4Addr::new(10, 0, 2, 99), 9);
    let mut sent = 0;
    // SO_SNDBUF is 8 KiB: five datagrams of 1 500 bytes.
    while let Some(completed) = socket.send_to(nobody, &[0; 1472], 0).unwrap() {
        assert_eq!((completed.status, completed.information), (STATUS_SUCCESS, 1472));
        sent += 1;
    }
    assert_eq!(sent, 5);
    assert!(WOKEN.get() >= 5, "the thread of the stack has their neighbour to look for");
    assert_eq!(get(&*socket.file, AFD_INFO_SENDS_IN_PROGRESS).unwrap() as u32, 6);
    // A small one would fit: it waits behind the one before.
    assert_eq!(socket.send_to(nobody, b"", AFD_IMMEDIATE), Err(STATUS_CANT_WAIT));
    assert_eq!(socket.send_to(nobody, b"", 0), Ok(None));
    settle(&sockets);
    assert_eq!(socket.ends(), []);

    // The neighbour never answers: the five are lost, and the two others take
    // their place.
    NOW.set(30_000_000);
    settle(&sockets);
    let ends: Vec<_> = socket.ends().iter().map(|end| (end.status, end.information)).collect();
    assert_eq!(ends, [(STATUS_SUCCESS, 1472), (STATUS_SUCCESS, 0)]);
    assert_eq!(get(&*socket.file, AFD_INFO_SENDS_IN_PROGRESS).unwrap() as u32, 2);

    // No route beyond this network.
    assert_eq!(socket.send_to(end(Ipv4Addr::new(192, 0, 2, 1), 9), b"", 0), Err(STATUS_NETWORK_UNREACHABLE));
    // The address of a connected socket is the one that its peer sees.
    socket.connect(nobody).unwrap();
    assert_eq!(socket.name(), Ok(end(address, 1000)));
}
