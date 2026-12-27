//! A program of the tests: its memory, its handles, its threads, and the
//! controls that `msafd` makes of its calls, whatever the socket.

use std::cell::RefCell;
pub(super) use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

pub(super) use abi::tdi::*;
use io_manager::device_file::{UserEvent, UserMemory};
pub(super) use io_manager::DeviceFile;
pub(super) use net::{Ipv4Addr, SocketAddrV4};

use super::*;

pub(super) const LOOP: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub(super) const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// Where the memory of the program starts.
pub(super) const BASE: u32 = 0x1_0000;
pub(super) const BYTES: usize = 0x2_0000;

/// An event of a program: what it is, and how often it was set. AFD touches it
/// under the lock of its sockets only, with the record that goes with it: another
/// thread's WSAEnumNetworkEvents would come between the two.
pub(super) struct Event {
    sockets: Arc<Sockets>,
    pub(super) signalled: AtomicBool,
    pub(super) sets: AtomicU32,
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
pub(super) struct Program {
    memory: RefCell<Vec<u8>>,
    pub(super) files: RefCell<Vec<Arc<ob::Object<DeviceFile>>>>,
    pub(super) events: RefCell<Vec<Arc<Event>>>,
}

/// The handle of a program's first event.
pub(super) const EVENTS: u32 = 0x1000;

impl Program {
    fn new() -> Self {
        Self { memory: RefCell::new(vec![0; BYTES]), files: RefCell::default(), events: RefCell::default() }
    }

    pub(super) fn put(&self, address: u32, bytes: &[u8]) {
        let at = (address - BASE) as usize;
        self.memory.borrow_mut()[at..][..bytes.len()].copy_from_slice(bytes);
    }

    /// What the end of a request writes.
    pub(super) fn finish(&self, completed: &Completed) {
        completed.writes.iter().for_each(|write| self.put(write.address, &write.bytes));
    }

    pub(super) fn at(&self, address: u32, length: usize) -> Vec<u8> {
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

pub(super) type Ends = Arc<Mutex<Vec<Completed>>>;

/// A thread whose requests may wait.
pub(super) struct Thread {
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

/// A socket of a program, and the ends of its requests that waited.
pub(super) struct Caller {
    pub(super) file: Arc<dyn DeviceControl>,
    pub(super) program: Program,
    ends: Ends,
    sockets: Arc<Sockets>,
}

pub(super) fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

pub(super) fn end(address: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(address, port)
}

/// Where the program keeps the buffers of a call, an address and its length.
pub(super) const ARRAY: u32 = BASE;
pub(super) const ADDRESS: u32 = BASE + 0x100;
pub(super) const LENGTH: u32 = BASE + 0x140;
pub(super) const DATA: u32 = BASE + 0x1000;

impl Caller {
    fn new(sockets: &Arc<Sockets>, flags: u32, transport: &str) -> Self {
        let file = Afd(sockets.clone()).create(r"\Endpoint").unwrap();
        file.set_extended_attributes(&attribute(OPEN_PACKET, flags, 0, transport)).unwrap();
        Self { file, program: Program::new(), ends: Ends::default(), sockets: sockets.clone() }
    }

    /// A control file.
    pub(super) fn control(sockets: &Arc<Sockets>) -> Self {
        let file = Arc::new(EndpointFile::open(sockets));
        Self { file, program: Program::new(), ends: Ends::default(), sockets: sockets.clone() }
    }

    pub(super) fn udp(sockets: &Arc<Sockets>) -> Self {
        Self::new(sockets, 0x11, r"\Device\Udp")
    }

    pub(super) fn tcp(sockets: &Arc<Sockets>) -> Self {
        Self::new(sockets, 0, r"\Device\Tcp")
    }

    /// Bound to `port` of all the addresses.
    pub(super) fn at(self, port: u16) -> Self {
        self.bind(AFD_SHARE_UNIQUE, end(ANY, port)).unwrap();
        self
    }

    pub(super) fn udp_at(sockets: &Arc<Sockets>, port: u16) -> Self {
        Self::udp(sockets).at(port)
    }

    /// A new event of the program, whose handle is the first.
    pub(super) fn event(&self) -> Arc<Event> {
        let (sockets, signalled, sets) = (self.sockets.clone(), AtomicBool::new(false), AtomicU32::new(0));
        let event = Arc::new(Event { sockets, signalled, sets });
        self.program.events.borrow_mut().push(event.clone());
        event
    }

    /// `None`: the request waits.
    pub(super) fn ask_as(
        &self,
        thread: u32,
        code: u32,
        input: &[u8],
        output: &[u8],
    ) -> Result<Option<Completed>, NtStatus> {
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

    #[track_caller]
    pub(super) fn ask(&self, code: u32, input: &[u8], output: &[u8]) -> Result<Completed, NtStatus> {
        Ok(self.ask_as(4, code, input, output)?.expect("the request waits"))
    }

    pub(super) fn bind(&self, share: u32, to: SocketAddrV4) -> Result<(), NtStatus> {
        let input = [&share.to_le_bytes()[..], &TransportAddress::of(to)].concat();
        let completed = self.ask(IOCTL_AFD_BIND, &input, &[0; 64])?;
        // `msafd` would close it.
        assert_eq!((completed.information, completed.data.len()), (0, 0));
        Ok(())
    }

    pub(super) fn name(&self) -> Result<SocketAddrV4, NtStatus> {
        let completed = self.ask(IOCTL_AFD_GET_SOCK_NAME, &[], &[0; 64])?;
        assert_eq!(completed.information, 26);
        match TransportAddress::parse(&completed.data[4..]) {
            Some(TransportAddress::Ip(end)) => Ok(end),
            other => panic!("{other:?}"),
        }
    }

    /// Lays `data` in the program, in two buffers, and says where: the words of
    /// the call.
    pub(super) fn lay(&self, data: &[u8], flags: u32) -> Vec<u8> {
        let (first, second) = data.split_at(data.len() / 2);
        self.program.put(DATA, first);
        self.program.put(DATA + 0x2000, second);
        self.program.put(ARRAY, &words(&[first.len() as u32, DATA, second.len() as u32, DATA + 0x2000]));
        words(&[ARRAY, 2, flags, 0])
    }

    /// `send`.
    pub(super) fn send(&self, data: &[u8]) -> Result<Option<Completed>, NtStatus> {
        self.ask_as(4, IOCTL_AFD_SEND, &self.lay(data, 0), &[])
    }

    /// The ends of the requests that waited, with what they wrote.
    pub(super) fn ends(&self) -> Vec<Completed> {
        let ends: Vec<_> = self.ends.lock().unwrap().drain(..).collect();
        ends.iter().for_each(|completed| self.program.finish(completed));
        ends
    }
}

/// Moves the stack until it rests, as its thread does.
pub(super) fn settle(sockets: &Sockets) {
    while sockets.poll() == net::Next::Now {}
}

std::thread_local! {
    /// The clock of the stack, and how often its thread was woken.
    pub(super) static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(super) static WOKEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// A card whose network has nobody else.
pub(super) struct Deserted;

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

/// The sockets of a machine without a card, whose clock is the test's.
pub(super) fn timed_sockets() -> Arc<Sockets> {
    Sockets::new(net::Stack::new(None, 1, 0), 1, || NOW.get(), || WOKEN.set(WOKEN.get() + 1))
}
