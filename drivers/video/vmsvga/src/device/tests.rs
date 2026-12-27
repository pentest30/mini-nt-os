//! Le périphérique devant une fausse carte (`crate::fake`), qui suit chaque
//! page et chaque numéro qu'elle connaît : durées de vie, attentes, tampons
//! hostiles.

extern crate std;

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::vec;

use abi::ntstatus::{STATUS_ACCESS_VIOLATION, STATUS_NO_MEMORY};
use hal::sync::KSpinLock;
use io_manager::device_file::{NoUserMemory, UserMemory};
use io_manager::request::Requester;

use super::*;
use crate::card::NUMBERS_PER_FILE;
use crate::fake::{FakePorts, Machine};
use crate::memory::PAGE_SIZE;
use crate::mob::Pages;
use crate::tests::{clock, pass};
use crate::vmware::d3::*;
use crate::vmware::*;

const BUDGET: Budget = Budget { memory: 64 << 20, surfaces: 64 << 20 };

struct Bench {
    machine: Machine,
    device: Device<FakePorts>,
}

type Opened = Arc<dyn DeviceControl>;

/// How a request ended, once it did.
type Ended = Arc<KSpinLock<Option<Completed>>>;

struct Caller {
    thread: u32,
    ended: Ended,
    times: Arc<AtomicU32>,
    /// Its thread is ending.
    gone: bool,
}

impl Requester for Caller {
    fn thread_id(&self) -> u32 {
        self.thread
    }
    fn abandoned(&self) -> bool {
        self.gone
    }
    fn deliver(&self, completed: &Completed, _increment: u8) {
        assert_eq!(self.times.fetch_add(1, Ordering::SeqCst), 0, "a request ends once");
        *self.ended.lock() = Some(completed.clone());
    }
}

fn request_of(thread: u32) -> (Arc<Request>, Ended) {
    request_by(thread, false)
}

fn request_by(thread: u32, gone: bool) -> (Arc<Request>, Ended) {
    let ended = Ended::new(KSpinLock::new(None));
    let caller = Caller { thread, ended: ended.clone(), times: Arc::default(), gone };
    (Request::new(1, Box::new(caller)), ended)
}

/// The memory of a process: `commands` at 0x1000, which another of its
/// threads changes to `after` as soon as they are read.
struct Process {
    commands: RefCell<Vec<u32>>,
    after: Option<Vec<u32>>,
    reads: Cell<usize>,
}

impl Process {
    fn with(commands: &[u32]) -> Self {
        Self { commands: RefCell::new(commands.to_vec()), after: None, reads: Cell::new(0) }
    }
}

impl UserMemory for Process {
    fn read(&self, address: u32, length: usize) -> Result<Vec<u8>, NtStatus> {
        self.reads.set(self.reads.get() + 1);
        let bytes: Vec<u8> = self.commands.borrow().iter().flat_map(|word| word.to_le_bytes()).collect();
        if let Some(after) = &self.after {
            *self.commands.borrow_mut() = after.clone();
        }
        let start = address.checked_sub(0x1000).ok_or(STATUS_ACCESS_VIOLATION)? as usize;
        bytes.get(start..start + length).map(<[u8]>::to_vec).ok_or(STATUS_ACCESS_VIOLATION)
    }
}

impl Bench {
    fn new() -> Self {
        let machine = Machine::new();
        let mut registers = Registers::new(FakePorts(machine.clone()));
        let offer = Offer::negotiate(&mut registers).unwrap();
        let fifo = crate::memory::tests::block(4);
        let device = Device::new(registers, &offer, fifo, clock, Arc::new(machine.clone()), BUDGET);
        Self { machine, device }
    }

    /// With a card that does nothing until [`Machine::run`].
    fn slow() -> Self {
        let bench = Self::new();
        bench.machine.world().at_once = false;
        bench
    }

    fn open(&self) -> Opened {
        self.device.driver().create("").unwrap()
    }

    /// The card does all it has, again and again, until the device has nothing
    /// more to do; then the device is left alone long enough to go off.
    fn settle(&self) {
        while self.device.serve().is_some() {
            self.machine.run(usize::MAX);
            pass(LINGER);
        }
    }

    #[track_caller]
    fn check(&self) {
        let world = self.machine.world();
        assert!(world.faults.is_empty(), "{:#?}", world.faults);
    }

    /// All is closed: nothing is left, neither with the card nor with Mm.
    #[track_caller]
    fn check_empty(&self) {
        self.settle();
        self.check();
        {
            let world = self.machine.world();
            assert_eq!((world.mobs.len(), world.surfaces.len(), world.contexts.len()), (0, 0, 0));
            assert_eq!((world.tables.len(), world.live_pages(), world.is_enabled()), (0, 0, false));
        }
        let state = self.device.shared.state.lock();
        assert_eq!(state.card.census(), ([0; 3], Budget { memory: 0, surfaces: 0 }));
        assert!(state.waiters.is_empty() && state.files.is_empty());
    }

    /// The numbers and the bodies of the commands `id` that the card did.
    fn done(&self, id: u32) -> Vec<Vec<u32>> {
        self.machine.world().done.iter().filter(|(done, ..)| *done == id).map(|(_, body, _)| body.clone()).collect()
    }
}

fn ask(file: &Opened, code: u32, input: &[u8], output: usize, user: &dyn UserMemory) -> (Result<Io, NtStatus>, Ended) {
    let (request, ended) = request_of(8);
    let output = vec![0; output];
    (file.control(&Control { code, input, input_address: 0, output: &output, user }, &request), ended)
}

/// A request that ends at once.
fn call(file: &Opened, code: u32, input: &[u8], output: usize) -> Result<Vec<u8>, NtStatus> {
    match ask(file, code, input, output, &NoUserMemory).0? {
        Io::Done(completed) => {
            assert_eq!(completed.information as usize, completed.data.len());
            Ok(completed.data)
        }
        Io::Pending => panic!("the request waits"),
    }
}

fn buffer(file: &Opened, bytes: u32) -> Result<u32, NtStatus> {
    let input = SvgaBufferRequest { bytes }.to_bytes();
    call(file, IOCTL_SVGA_CREATE_BUFFER, &input, 8).map(|data| SvgaBuffer::from_bytes(&data).unwrap().handle)
}

/// A render target of 64 by 64 pixels: 16 KiB.
fn surface(file: &Opened) -> Result<u32, NtStatus> {
    let asked = SvgaSurfaceRequest {
        flags: SURFACE_BIND_RENDER_TARGET,
        format: FORMAT_B8G8R8A8_UNORM,
        width: 64,
        height: 64,
        depth: 1,
        levels: 1,
        layers: 1,
    };
    call(file, IOCTL_SVGA_CREATE_SURFACE, &asked.to_bytes(), 8).map(|data| {
        let made = SvgaSurface::from_bytes(&data).unwrap();
        assert_eq!(made.bytes, 16384);
        made.handle
    })
}

fn context(file: &Opened) -> Result<u32, NtStatus> {
    call(file, IOCTL_SVGA_CREATE_CONTEXT, &[], 4).map(|data| SvgaObject::from_bytes(&data).unwrap().handle)
}

fn destroy(file: &Opened, code: u32, handle: u32) -> Result<(), NtStatus> {
    call(file, code, &SvgaObject { handle }.to_bytes(), 0).map(drop)
}

fn execution(context: u32, bytes: usize) -> [u8; 16] {
    SvgaExecution { commands: 0x1000, bytes: bytes as u32, context, flags: 0 }.to_bytes()
}

/// Executes `commands`; the fence.
fn execute(file: &Opened, context: u32, commands: &[u32]) -> Result<u64, NtStatus> {
    let input = execution(context, commands.len() * 4);
    match ask(file, IOCTL_SVGA_EXECUTE, &input, 16, &Process::with(commands)).0? {
        Io::Done(completed) => Ok(SvgaFences::from_bytes(&completed.data).unwrap().given),
        Io::Pending => panic!("the execution waits"),
    }
}

fn bind(surface: u32, buffer: u32) -> [u32; 4] {
    [CMD_BIND_GB_SURFACE, 8, surface, buffer]
}

const NOP: [u32; 2] = [CMD_NOP, 0];

fn wait(file: &Opened, fence: u64, timeout_us: u32) -> (Result<Io, NtStatus>, Ended) {
    let input = SvgaWait { fence, timeout_us, flags: 0 }.to_bytes();
    ask(file, IOCTL_SVGA_WAIT_FENCE, &input, 16, &NoUserMemory)
}

fn status(ended: &Ended) -> Option<NtStatus> {
    ended.lock().as_ref().map(|completed| completed.status)
}

#[test]
fn the_card_is_on_only_for_files() {
    let bench = Bench::new();
    assert_eq!(bench.device.serve(), None);
    assert!(!bench.machine.world().is_enabled());
    let file = bench.open();
    {
        let world = bench.machine.world();
        assert!(world.is_enabled());
        assert_eq!(world.tables.keys().copied().collect::<Vec<_>>(), [OTABLE_MOB, OTABLE_SURFACE, OTABLE_DXCONTEXT]);
        assert_eq!([REG_WIDTH, REG_HEIGHT, REG_BITS_PER_PIXEL].map(|r| world.register(r)), [1024, 768, 32]);
    }
    file.cleanup();
    drop(file);
    // Another file soon after finds it on.
    for _ in 0..3 {
        assert!(bench.device.serve().is_some(), "it goes off later");
    }
    let file = bench.open();
    assert_eq!(bench.machine.world().switches, 1);
    file.cleanup();
    bench.check_empty();
    assert_eq!(bench.machine.world().switches, 2);
    // And on again after it went off.
    let file = bench.open();
    assert!(bench.machine.world().is_enabled());
    drop(file);
    bench.check_empty();
}

#[test]
fn a_file_opened_while_the_card_goes_off_finds_its_tables() {
    let bench = Bench::slow();
    drop(bench.open());
    bench.machine.run(usize::MAX);
    pass(2 * LINGER);
    // The tables are on their way out.
    assert_eq!(bench.device.serve(), Some(POLL));
    assert_eq!(bench.machine.world().pending(), 1);
    // It stays on until it has given them back.
    assert_eq!(bench.device.serve(), Some(POLL));
    assert!(bench.machine.world().is_enabled());
    let file = bench.open();
    bench.machine.run(usize::MAX);
    assert_eq!(bench.machine.world().tables.len(), 3);
    assert!(buffer(&file, 4096).is_ok());
    bench.machine.run(usize::MAX);
    bench.check();
    drop(file);
    bench.check_empty();
}

#[test]
fn only_so_many_files_are_open() {
    let bench = Bench::new();
    let mut files: Vec<Opened> = (0..FILES).map(|_| bench.open()).collect();
    assert_eq!(bench.device.driver().create("").err(), Some(STATUS_INSUFFICIENT_RESOURCES));
    files.pop();
    assert!(bench.device.driver().create("").is_ok());
}

#[test]
fn there_is_nothing_under_the_device() {
    let bench = Bench::new();
    assert_eq!(bench.device.driver().create("\\Wave").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert!(bench.device.driver().create("\\").is_ok());
}

#[test]
fn the_card_answers_for_what_the_verifier_knows() {
    let bench = Bench::new();
    let file = bench.open();
    let parameter = |number: u32| {
        call(&file, IOCTL_SVGA_GET_PARAMETER, &number.to_le_bytes(), 8)
            .map(|data| u64::from_le_bytes(data.try_into().unwrap()))
    };
    let values = [0, 2, 3, 4, 5].map(|number| parameter(number).unwrap());
    assert_eq!(values, [1, 40, 256 << 20, 64 << 20, 65472]);
    assert_eq!(parameter(1), Ok(0x9DF6_C2E2));
    assert_eq!(parameter(6), Err(STATUS_INVALID_PARAMETER));

    let capabilities = call(&file, IOCTL_SVGA_GET_CAPABILITIES, &[], 4 * 300).unwrap();
    let capability = |index: u32| {
        let at = index as usize * 4;
        u32::from_le_bytes(capabilities[at..at + 4].try_into().unwrap())
    };
    assert_eq!(capabilities.len(), 4 * 261);
    assert_eq!((capability(DEVCAP_MAX_TEXTURE_WIDTH), capability(DEVCAP_DXCONTEXT)), (16384, 1));
    // The card has 4.1 and 5, and surfaces of several samples.
    assert_eq!((capability(DEVCAP_SM41), capability(DEVCAP_SM5)), (0, 0));
    assert_eq!(capability(DEVCAP_DXFMT_B8G8R8A8_UNORM), 0x1F7);
    // As many as fit.
    assert_eq!(call(&file, IOCTL_SVGA_GET_CAPABILITIES, &[], 11).unwrap(), capabilities[..8]);
}

#[test]
fn a_request_that_is_not_whole_makes_nothing() {
    let bench = Bench::new();
    let file = bench.open();
    let before = bench.machine.world().live_pages();
    let codes = [
        (IOCTL_SVGA_CREATE_BUFFER, 4, 8),
        (IOCTL_SVGA_CREATE_SURFACE, 28, 8),
        (IOCTL_SVGA_EXECUTE, 16, 16),
        (IOCTL_SVGA_WAIT_FENCE, 16, 16),
        (IOCTL_SVGA_GET_PARAMETER, 4, 8),
        (IOCTL_SVGA_CREATE_CONTEXT, 0, 4),
        (IOCTL_SVGA_GET_CAPABILITIES, 0, 4),
        (IOCTL_SVGA_QUERY_FENCE, 0, 16),
        (IOCTL_SVGA_DESTROY_CONTEXT, 4, 0),
        (IOCTL_SVGA_DESTROY_BUFFER, 4, 0),
        (IOCTL_SVGA_DESTROY_SURFACE, 4, 0),
    ];
    for (code, input, output) in codes {
        // Ones: a buffer of 1 byte, a surface of a pixel of format 1.
        let input: Vec<u8> = [1u32; 7].iter().flat_map(|word| word.to_le_bytes()).take(input).collect();
        if output > 0 {
            let refused = call(&file, code, &input, output - 1);
            assert_eq!(refused, Err(STATUS_BUFFER_TOO_SMALL), "{code:#x}");
        }
        if !input.is_empty() {
            let refused = call(&file, code, &input[..input.len() - 1], output);
            assert_eq!(refused, Err(STATUS_INVALID_PARAMETER), "{code:#x}");
        }
    }
    assert_eq!(call(&file, IOCTL_SVGA_QUERY_FENCE + 4, &[], 16), Err(STATUS_INVALID_DEVICE_REQUEST));
    assert_eq!(bench.machine.world().live_pages(), before);
    assert_eq!(bench.device.shared.state.lock().card.census().0, [0; 3]);
}

#[test]
fn the_tables_of_a_buffer_name_its_pages_in_order() {
    for bytes in [1, 4096, 4097, 2 << 20, (2 << 20) + 1, 5 << 20] {
        let machine = Machine::new();
        let pages = machine.section(bytes).unwrap();
        let mob = Mob::new(&machine, pages.clone(), bytes).unwrap();
        let tables = machine.world().live_pages() - pages.numbers().len();
        assert_eq!(mob.footprint(), ((pages.numbers().len() + tables) * PAGE_SIZE) as u64);
        let [low, high] = mob.base();
        assert!(high != 0 || low >= 0x12_3000);
        // The card's own reading.
        let bench = Bench::new();
        let file = bench.open();
        let handle = buffer(&file, bytes).unwrap();
        assert_ne!(handle, 0);
        let world = bench.machine.world();
        let known = world.mobs.values().next().unwrap();
        assert_eq!(known.bytes, bytes);
        let distinct: BTreeSet<u64> = known.pages.iter().copied().collect();
        assert_eq!(distinct.len(), known.pages.len() - usize::from(bytes <= 4096 && known.pages.len() > 1));
        assert_eq!(distinct.len(), pages.numbers().len() + tables, "{bytes} bytes");
    }
}

/// Pages of these numbers.
struct Numbered(Vec<u64>);

impl Pages for Numbered {
    fn numbers(&self) -> &[u64] {
        &self.0
    }

    fn open(&self) -> Result<u32, NtStatus> {
        Err(STATUS_NO_MEMORY)
    }
}

#[test]
fn a_memory_object_is_the_size_of_its_pages() {
    let machine = Machine::new();
    let mob = |pages: &[u64], bytes| Mob::new(&machine, Arc::new(Numbered(pages.to_vec())), bytes);
    // The card would read past them, or past the end of their table.
    for (pages, bytes) in [(&[5][..], 4097), (&[5, 6], 8193), (&[5, 6], 4096), (&[], 0), (&[5], 0)] {
        assert_eq!(mob(pages, bytes).err(), Some(STATUS_INVALID_PARAMETER), "{bytes} bytes");
    }
    // The number of a page takes two words.
    assert_eq!(mob(&[0x1_2345_6789], 4096).unwrap().base(), [0x2345_6789, 1]);
    let two = mob(&[0x1_2345_6789, 7], 8192).unwrap();
    let table = u64::from(two.base()[0]);
    assert_eq!(machine.world().page(table)[..5], [0x2345_6789, 1, 7, 0, 0]);
}

#[test]
fn the_pages_of_a_buffer_outlive_what_names_them() {
    let bench = Bench::slow();
    let file = bench.open();
    let (image, content) = (surface(&file).unwrap(), buffer(&file, 16384).unwrap());
    execute(&file, 0, &bind(image, content)).unwrap();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    let with_buffer = bench.machine.world().live_pages();

    // Given back by the process, but the surface has its content there.
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, content).unwrap();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    assert_eq!(bench.machine.world().live_pages(), with_buffer);
    assert_eq!(destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, content), Err(STATUS_INVALID_HANDLE));

    // The surface goes, and the buffer with it, once the card did it.
    destroy(&file, IOCTL_SVGA_DESTROY_SURFACE, image).unwrap();
    bench.device.serve();
    assert_eq!(bench.machine.world().live_pages(), with_buffer);
    bench.machine.run(usize::MAX);
    bench.device.serve();
    // Four pages and their table.
    assert_eq!(bench.machine.world().live_pages(), with_buffer - 5);
    bench.check();
    drop(file);
    bench.check_empty();
}

#[test]
fn a_buffer_replaced_goes_after_the_commands_that_replace_it() {
    let bench = Bench::slow();
    let file = bench.open();
    let (image, first, second) =
        (surface(&file).unwrap(), buffer(&file, 16384).unwrap(), buffer(&file, 16384).unwrap());
    execute(&file, 0, &bind(image, first)).unwrap();
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, first).unwrap();
    let mut words = [CMD_UPDATE_GB_SURFACE, 4, image].to_vec();
    words.extend(bind(image, second));
    execute(&file, 0, &words).unwrap();
    while bench.device.serve().is_some() {
        bench.machine.run(1);
    }
    bench.check();
    let order: Vec<u32> = bench.machine.world().done.iter().map(|(id, ..)| *id).collect();
    let last = |id| order.iter().rposition(|done| *done == id).unwrap();
    assert!(last(CMD_BIND_GB_SURFACE) < last(CMD_DESTROY_GB_MOB));
    assert_eq!(bench.done(CMD_DESTROY_GB_MOB), [[bench.done(CMD_BIND_GB_SURFACE)[0][1]]]);
}

#[test]
fn what_is_verified_is_what_the_card_gets() {
    let bench = Bench::new();
    let file = bench.open();
    let image = surface(&file).unwrap();
    let honest = [CMD_INVALIDATE_GB_SURFACE, 4, image];
    // Memory objects are the kernel's: a process that could define one would
    // have all the memory.
    let hostile = [CMD_DESTROY_GB_MOB, 4, 1];
    let process = Process { after: Some(hostile.to_vec()), ..Process::with(&honest) };
    let (first, _) = ask(&file, IOCTL_SVGA_EXECUTE, &execution(0, 12), 16, &process);
    assert!(matches!(first, Ok(Io::Done(_))));
    assert_eq!(process.reads.get(), 1, "read once: nothing to change between the check and the use");
    assert_eq!(*process.commands.borrow(), hostile);
    assert_eq!((bench.done(CMD_INVALIDATE_GB_SURFACE).len(), bench.done(CMD_DESTROY_GB_MOB).len()), (1, 0));
    // The same memory, given again, is refused whole.
    let (second, _) = ask(&file, IOCTL_SVGA_EXECUTE, &execution(0, 12), 16, &process);
    assert_eq!(second, Err(STATUS_INVALID_PARAMETER));
    assert_eq!(bench.done(CMD_DESTROY_GB_MOB).len(), 0);
}

#[test]
fn a_refused_buffer_leaves_no_trace() {
    let bench = Bench::new();
    let file = bench.open();
    let (image, content) = (surface(&file).unwrap(), buffer(&file, 16384).unwrap());
    let small = buffer(&file, 4096).unwrap();
    let mut words = bind(image, content).to_vec();
    words.extend(bind(image, small));
    let done = bench.machine.world().done.len();
    assert_eq!(execute(&file, 0, &words), Err(STATUS_INVALID_PARAMETER));
    // Neither sent, nor a size that is not of words, nor too long, nor out of
    // the process's memory.
    let refused = |bytes, commands| {
        let input = SvgaExecution { commands, bytes, context: 0, flags: 0 }.to_bytes();
        ask(&file, IOCTL_SVGA_EXECUTE, &input, 16, &Process::with(&NOP)).0
    };
    // One word and a half: refused for its size, before any word is read.
    assert_eq!(refused(6, 0x10), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(refused(65476, 0x1000), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(refused(8, 0x10), Err(STATUS_ACCESS_VIOLATION));
    let flagged = SvgaExecution { commands: 0x1000, bytes: 8, context: 0, flags: 1 }.to_bytes();
    let flagged = ask(&file, IOCTL_SVGA_EXECUTE, &flagged, 16, &Process::with(&NOP)).0;
    assert_eq!(flagged, Err(STATUS_INVALID_PARAMETER));
    assert_eq!(bench.machine.world().done.len(), done);
    // The surface is not bound: the buffer goes at once.
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, content).unwrap();
    assert_eq!(bench.done(CMD_DESTROY_GB_MOB).len(), 1);
    // And the file goes on.
    assert!(execute(&file, 0, &NOP).is_ok());
}

#[test]
fn a_handle_means_nothing_in_another_file() {
    let bench = Bench::new();
    let (mine, theirs) = (bench.open(), bench.open());
    let image = surface(&mine).unwrap();
    let content = buffer(&mine, 16384).unwrap();
    let drawing = context(&mine).unwrap();
    // Those of the other file have other numbers, but for its first ones.
    for _ in 0..5 {
        surface(&theirs).unwrap();
    }
    let foreign = surface(&theirs).unwrap();
    assert_eq!(execute(&mine, 0, &bind(foreign, content)), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(execute(&mine, foreign, &NOP), Err(STATUS_INVALID_PARAMETER));
    for code in [IOCTL_SVGA_DESTROY_BUFFER, IOCTL_SVGA_DESTROY_SURFACE, IOCTL_SVGA_DESTROY_CONTEXT] {
        assert_eq!(destroy(&mine, code, foreign), Err(STATUS_INVALID_HANDLE));
    }
    // A handle of the wrong kind either.
    assert_eq!(destroy(&mine, IOCTL_SVGA_DESTROY_BUFFER, image), Err(STATUS_INVALID_HANDLE));
    assert_eq!(destroy(&mine, IOCTL_SVGA_DESTROY_SURFACE, drawing), Err(STATUS_INVALID_HANDLE));
    // The same handle, the other file's object: the card gets the number of
    // the file's own.
    execute(&mine, 0, &bind(image, content)).unwrap();
    let their_content = buffer(&theirs, 16384).unwrap();
    execute(&theirs, 0, &bind(image, their_content)).unwrap();
    let bound = bench.done(CMD_BIND_GB_SURFACE);
    assert!(bound[0][0] != bound[1][0] && bound[0][1] != bound[1][1], "{bound:?}");
}

#[test]
fn a_number_stays_with_its_file() {
    let bench = Bench::new();
    let (mine, theirs) = (bench.open(), bench.open());
    let (image, content) = (surface(&mine).unwrap(), buffer(&mine, 4096).unwrap());
    destroy(&mine, IOCTL_SVGA_DESTROY_SURFACE, image).unwrap();
    destroy(&mine, IOCTL_SVGA_DESTROY_BUFFER, content).unwrap();
    bench.device.serve();
    // The card may still have a view of it in a context of the first file:
    // the other does not get the number, the first may.
    surface(&theirs).unwrap();
    buffer(&theirs, 4096).unwrap();
    surface(&mine).unwrap();
    buffer(&mine, 4096).unwrap();
    let numbers = |id| bench.done(id).iter().map(|body| body[0]).collect::<Vec<_>>();
    assert_eq!(numbers(CMD_DEFINE_GB_SURFACE_V2), [1, 2, 1]);
    assert_eq!(numbers(CMD_DEFINE_GB_MOB64), [1, 2, 1]);
    drop(mine);
    bench.device.serve();
    // Closed, its numbers are anyone's.
    surface(&theirs).unwrap();
    assert_eq!(numbers(CMD_DEFINE_GB_SURFACE_V2), [1, 2, 1, 1]);
    drop(theirs);
    bench.check_empty();
}

#[test]
fn a_context_has_its_memory_and_its_tables() {
    let bench = Bench::new();
    let file = bench.open();
    let drawing = context(&file).unwrap();
    {
        let world = bench.machine.world();
        assert_eq!((world.contexts.len(), world.mobs.len()), (1, 12));
    }
    let tables = bench.done(CMD_DX_SET_COTABLE);
    assert_eq!(tables.iter().map(|body| body[2]).collect::<Vec<_>>(), (0..11).collect::<Vec<_>>());
    for body in tables {
        let bytes = bench.machine.world().mobs[&body[1]].bytes;
        assert_eq!(bytes, crate::objects::Table::ALL[body[2] as usize].bytes());
    }
    // Its commands go with it.
    execute(&file, drawing, &NOP).unwrap();
    assert_eq!(bench.machine.world().done.last().unwrap().2, 1);
    destroy(&file, IOCTL_SVGA_DESTROY_CONTEXT, drawing).unwrap();
    assert_eq!(execute(&file, drawing, &NOP), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(bench.machine.world().mobs.len(), 0);
    for _ in 0..CONTEXTS_PER_FILE {
        context(&file).unwrap();
    }
    assert_eq!(context(&file), Err(STATUS_INSUFFICIENT_RESOURCES));
    drop(file);
    bench.check_empty();
}

#[test]
fn a_file_leaves_numbers_to_the_others() {
    let bench = Bench::new();
    let (greedy, other) = (bench.open(), bench.open());
    let point = SvgaSurfaceRequest {
        format: FORMAT_B8G8R8A8_UNORM,
        width: 1,
        height: 1,
        depth: 1,
        levels: 1,
        layers: 1,
        flags: 0,
    };
    let point = || call(&greedy, IOCTL_SVGA_CREATE_SURFACE, &point.to_bytes(), 8);
    for _ in 0..NUMBERS_PER_FILE {
        buffer(&greedy, 1).unwrap();
        point().unwrap();
    }
    assert_eq!(buffer(&greedy, 1), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(point(), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert!(context(&other).is_ok() && surface(&other).is_ok());
    drop((greedy, other));
    bench.check_empty();
}

#[test]
fn a_context_without_a_number_costs_nothing() {
    let bench = Bench::new();
    let file = bench.open();
    bench.device.shared.state.lock().card.limit_contexts(1);
    let only = context(&file).unwrap();
    let live = bench.machine.world().live_pages();
    assert_eq!(context(&file), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(bench.machine.world().live_pages(), live);
    assert_eq!(bench.machine.world().mobs.len(), 12);
    destroy(&file, IOCTL_SVGA_DESTROY_CONTEXT, only).unwrap();
    assert!(context(&file).is_ok());
    drop(file);
    bench.check_empty();
}

#[test]
fn a_shader_keeps_its_code() {
    let bench = Bench::new();
    let file = bench.open();
    let (drawing, code) = (context(&file).unwrap(), buffer(&file, 4096).unwrap());
    let words = [CMD_DX_DEFINE_SHADER, 12, 3, SHADERTYPE_VS, 64, CMD_DX_BIND_SHADER, 16, drawing, 3, code, 0];
    execute(&file, drawing, &words).unwrap();
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, code).unwrap();
    assert_eq!(bench.machine.world().mobs.len(), 13);
    destroy(&file, IOCTL_SVGA_DESTROY_CONTEXT, drawing).unwrap();
    assert_eq!(bench.machine.world().mobs.len(), 0);
    bench.check();
}

#[test]
fn a_query_keeps_its_result() {
    let bench = Bench::new();
    let file = bench.open();
    let (drawing, result) = (context(&file).unwrap(), buffer(&file, 4096).unwrap());
    let words = [CMD_DX_DEFINE_QUERY, 12, 2, 3, 0, CMD_DX_BIND_QUERY, 8, 2, result];
    execute(&file, drawing, &words).unwrap();
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, result).unwrap();
    assert_eq!(bench.machine.world().mobs.len(), 13);
    destroy(&file, IOCTL_SVGA_DESTROY_CONTEXT, drawing).unwrap();
    assert_eq!(bench.machine.world().mobs.len(), 0);
    bench.check();
}

#[test]
fn a_wait_ends_when_the_card_passes_the_fence() {
    let bench = Bench::slow();
    let file = bench.open();
    let (first, second) = (execute(&file, 0, &NOP).unwrap(), execute(&file, 0, &NOP).unwrap());
    assert!(first < second);
    // Only a look.
    assert_eq!(wait(&file, second, 0).0, Err(STATUS_IO_TIMEOUT));
    let (one, one_ended) = wait(&file, first, 1000);
    let (two, two_ended) = wait(&file, second, 1000);
    assert_eq!((one, two), (Ok(Io::Pending), Ok(Io::Pending)));
    assert_eq!(bench.device.serve(), Some(POLL));
    assert_eq!((status(&one_ended), status(&two_ended)), (None, None));
    // The tables, then the first one.
    bench.machine.run(2);
    bench.device.serve();
    assert_eq!((status(&one_ended), status(&two_ended)), (Some(STATUS_SUCCESS), None));
    let fences = SvgaFences::from_bytes(&one_ended.lock().as_ref().unwrap().data).unwrap();
    assert_eq!(fences, SvgaFences { given: second, passed: first });
    pass(10_000);
    bench.device.serve();
    assert_eq!(status(&two_ended), Some(STATUS_IO_TIMEOUT));
    bench.machine.run(1);
    assert!(matches!(wait(&file, second, 0).0, Ok(Io::Done(_))));
    // One that was never given would never be passed.
    assert_eq!(wait(&file, second + 1, 1000).0, Err(STATUS_INVALID_PARAMETER));
    let flagged = SvgaWait { fence: second, timeout_us: 0, flags: 1 }.to_bytes();
    let flagged = ask(&file, IOCTL_SVGA_WAIT_FENCE, &flagged, 16, &NoUserMemory).0;
    assert_eq!(flagged, Err(STATUS_INVALID_PARAMETER));
    let fences = SvgaFences::from_bytes(&call(&file, IOCTL_SVGA_QUERY_FENCE, &[], 16).unwrap()).unwrap();
    assert_eq!(fences, SvgaFences { given: second, passed: second });
    // Nothing left to look at.
    assert_eq!(bench.device.serve(), None);
}

#[test]
fn a_wait_is_cancelled_with_its_thread_or_its_file() {
    let bench = Bench::slow();
    let file = bench.open();
    let other = bench.open();
    let fence = execute(&file, 0, &NOP).unwrap();
    let input = SvgaWait { fence, timeout_us: 1000, flags: 0 }.to_bytes();
    let output = [0; 16];
    let control =
        Control { code: IOCTL_SVGA_WAIT_FENCE, input: &input, input_address: 0, output: &output, user: &NoUserMemory };
    let (request, ended) = request_of(12);
    assert_eq!(file.control(&control, &request), Ok(Io::Pending));
    let (_, kept) = wait(&file, fence, 1000);
    other.cancel(12);
    assert_eq!(status(&ended), None, "another file's thread");
    file.cancel(12);
    assert_eq!((status(&ended), status(&kept)), (Some(STATUS_CANCELLED), None));
    // A thread already ending has cancelled its requests: no more of them.
    let (late, late_ended) = request_by(12, true);
    assert_eq!(file.control(&control, &late), Err(STATUS_CANCELLED));
    assert_eq!(status(&late_ended), None);
    file.cleanup();
    assert_eq!(status(&kept), Some(STATUS_CANCELLED));
    assert_eq!(wait(&file, fence, 1000).0, Err(STATUS_INVALID_HANDLE));
    assert_eq!(buffer(&file, 4096), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn a_file_has_only_so_many_waits() {
    let bench = Bench::slow();
    let (file, other) = (bench.open(), bench.open());
    let (fence, others) = (execute(&file, 0, &NOP).unwrap(), execute(&other, 0, &NOP).unwrap());
    for _ in 0..WAITERS_PER_FILE {
        assert_eq!(wait(&file, fence, u32::MAX).0, Ok(Io::Pending));
    }
    assert_eq!(wait(&file, fence, u32::MAX).0, Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(wait(&other, others, u32::MAX).0, Ok(Io::Pending));
}

#[test]
fn a_file_cannot_get_far_ahead_of_the_card() {
    let bench = Bench::slow();
    let file = bench.open();
    for _ in 0..BACKLOG {
        execute(&file, 0, &NOP).unwrap();
    }
    let ahead = || ask(&file, IOCTL_SVGA_EXECUTE, &execution(0, 8), 16, &Process::with(&NOP));
    let waiting: Vec<Ended> = (BACKLOG..MOST_BACKLOG)
        .map(|_| {
            let (answer, ended) = ahead();
            assert_eq!(answer, Ok(Io::Pending));
            ended
        })
        .collect();
    assert_eq!(ahead().0, Err(STATUS_DEVICE_BUSY));
    // Another file is not held back.
    let other = bench.open();
    execute(&other, 0, &NOP).unwrap();
    // The tables and one: one more may end.
    bench.machine.run(2);
    bench.device.serve();
    let over = waiting.iter().filter(|ended| status(ended).is_some()).count();
    assert_eq!((over, status(&waiting[0])), (1, Some(STATUS_SUCCESS)));
    let fences = SvgaFences::from_bytes(&waiting[0].lock().as_ref().unwrap().data).unwrap();
    assert!(fences.given > fences.passed);
    while bench.device.serve().is_some() {
        bench.machine.run(3);
    }
    assert!(waiting.iter().all(|ended| status(ended) == Some(STATUS_SUCCESS)));
    assert_eq!(bench.done(CMD_NOP).len(), MOST_BACKLOG + 1);
    bench.check();
}

#[test]
fn a_file_closed_midway_gives_everything_back() {
    let bench = Bench::slow();
    let file = bench.open();
    let (drawing, image) = (context(&file).unwrap(), surface(&file).unwrap());
    let content = buffer(&file, 3 << 20).unwrap();
    execute(&file, drawing, &bind(image, content)).unwrap();
    // More than the card takes at once.
    for _ in 0..20 {
        execute(&file, drawing, &[CMD_INVALIDATE_GB_SURFACE, 4, image]).unwrap();
    }
    bench.machine.run(5);
    file.cleanup();
    let live = bench.machine.world().live_pages();
    assert!(live > 700, "the card still has them");
    bench.check_empty();
    // What it did not have yet never went to it.
    assert!(bench.done(CMD_INVALIDATE_GB_SURFACE).len() < 20);
}

#[test]
fn commands_that_the_card_refuses_condemn_their_file_only() {
    let bench = Bench::slow();
    let (bad, good) = (bench.open(), bench.open());
    let (image, content) = (surface(&bad).unwrap(), buffer(&bad, 16384).unwrap());
    execute(&bad, 0, &bind(image, content)).unwrap();
    bench.machine.world().refuses = Some(CMD_INVALIDATE_GB_SURFACE);
    let fence = execute(&bad, 0, &[CMD_INVALIDATE_GB_SURFACE, 4, image]).unwrap();
    let (_, ended) = wait(&bad, fence, 1000);
    let fine = execute(&good, 0, &NOP).unwrap();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    assert_eq!(status(&ended), Some(STATUS_IO_DEVICE_ERROR));
    assert_eq!(execute(&bad, 0, &NOP), Err(STATUS_IO_DEVICE_ERROR));
    assert_eq!(buffer(&bad, 4096), Err(STATUS_IO_DEVICE_ERROR));
    assert!(matches!(wait(&good, fine, 0).0, Ok(Io::Done(_))));
    assert!(execute(&good, 0, &NOP).is_ok());
    drop((bad, good));
    bench.check_empty();
}

#[test]
fn a_lost_card_keeps_the_memory_it_may_know() {
    let bench = Bench::slow();
    let file = bench.open();
    let content = buffer(&file, 16384).unwrap();
    let fence = execute(&file, 0, &NOP).unwrap();
    let (_, ended) = wait(&file, fence, 1000);
    bench.machine.world().refuses = Some(CMD_DEFINE_GB_MOB64);
    let live = bench.machine.world().live_pages();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    assert_eq!(status(&ended), Some(STATUS_IO_DEVICE_ERROR));
    assert_eq!(destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, content), Err(STATUS_IO_DEVICE_ERROR));
    assert_eq!(bench.device.driver().create("").err(), Some(STATUS_IO_DEVICE_ERROR));
    drop(file);
    assert_eq!(bench.device.serve(), None);
    pass(2 * LINGER);
    assert_eq!(bench.device.serve(), None);
    assert_eq!(bench.machine.world().live_pages(), live);
    bench.check();
}

#[test]
fn memory_that_the_card_does_not_give_back_is_kept() {
    let bench = Bench::slow();
    let file = bench.open();
    let content = buffer(&file, 16384).unwrap();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    let live = bench.machine.world().live_pages();
    bench.machine.world().refuses = Some(CMD_DESTROY_GB_MOB);
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, content).unwrap();
    bench.machine.run(usize::MAX);
    bench.device.serve();
    // The card still has it, and nothing says for how long.
    assert_eq!(bench.machine.world().live_pages(), live);
    assert_eq!(buffer(&file, 4096), Err(STATUS_IO_DEVICE_ERROR));
    bench.check();
}

#[test]
fn a_buffer_that_cannot_be_made_costs_nothing() {
    let bench = Bench::new();
    let file = bench.open();
    let before = bench.machine.world().live_pages();
    for bytes in [0, (256 << 20) + 1] {
        assert_eq!(buffer(&file, bytes), Err(STATUS_INVALID_PARAMETER));
    }
    // Over the budget of all the files, before Mm is asked for anything.
    let last = bench.machine.world().last_page();
    assert_eq!(buffer(&file, 65 << 20), Err(STATUS_NO_MEMORY));
    assert_eq!(bench.machine.world().last_page(), last);
    // Mm has no more pages, for the buffer, then for its table.
    for more in [3, 4] {
        bench.machine.world().most_pages = before + more;
        assert!(buffer(&file, 16384).is_err());
        assert_eq!(bench.machine.world().live_pages(), before);
    }
    assert_eq!(context(&file), Err(STATUS_NO_MEMORY));
    assert_eq!(bench.machine.world().live_pages(), before);
    bench.machine.world().most_pages = usize::MAX;
    // No room in the table of handles of the process.
    bench.machine.world().refuses_handles = true;
    assert_eq!(buffer(&file, 16384), Err(STATUS_NO_MEMORY));
    bench.device.serve();
    assert_eq!(bench.machine.world().live_pages(), before);
    bench.machine.world().refuses_handles = false;
    // The budget is what is there, not what was asked.
    let large = buffer(&file, 40 << 20).unwrap();
    assert_eq!(buffer(&file, 40 << 20), Err(STATUS_NO_MEMORY));
    // A buffer counts until the card is done with it: a fence tells.
    bench.machine.world().at_once = false;
    destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, large).unwrap();
    assert_eq!(buffer(&file, 40 << 20), Err(STATUS_NO_MEMORY));
    let fence = execute(&file, 0, &[]).unwrap();
    bench.machine.run(usize::MAX);
    assert!(matches!(wait(&file, fence, 0).0, Ok(Io::Done(_))));
    assert!(buffer(&file, 40 << 20).is_ok());
    drop(file);
    bench.check_empty();
}

#[test]
fn surfaces_have_a_budget_on_the_host() {
    let bench = Bench::new();
    let file = bench.open();
    // 64 MiB: all of it.
    let asked = SvgaSurfaceRequest {
        format: FORMAT_B8G8R8A8_UNORM,
        width: 4096,
        height: 4096,
        depth: 1,
        levels: 1,
        layers: 1,
        flags: 0,
    };
    let make = |asked: SvgaSurfaceRequest| call(&file, IOCTL_SVGA_CREATE_SURFACE, &asked.to_bytes(), 8);
    let whole = SvgaSurface::from_bytes(&make(asked).unwrap()).unwrap();
    assert_eq!(surface(&file), Err(STATUS_NO_MEMORY));
    destroy(&file, IOCTL_SVGA_DESTROY_SURFACE, whole.handle).unwrap();
    bench.device.serve();
    assert!(surface(&file).is_ok());
    // A shape that cannot be.
    assert_eq!(make(SvgaSurfaceRequest { format: 0, ..asked }), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn the_card_that_cannot_start_stays_off() {
    let bench = Bench::new();
    bench.machine.world().most_pages = 20;
    assert_eq!(bench.device.driver().create("").err(), Some(STATUS_NO_MEMORY));
    {
        let world = bench.machine.world();
        assert_eq!((world.live_pages(), world.switches), (0, 0));
    }
    bench.machine.world().most_pages = usize::MAX;
    drop(bench.open());
    bench.check_empty();
}

#[test]
fn the_mode_of_the_screen_goes_to_a_card_that_is_on() {
    let bench = Bench::new();
    let mode = || [REG_WIDTH, REG_HEIGHT].map(|register| bench.machine.world().register(register));
    bench.device.set_mode(800, 600);
    assert_eq!(mode(), [1024, 768]);
    let _file = bench.open();
    bench.device.set_mode(800, 600);
    assert_eq!(mode(), [800, 600]);
}

/// Ghost Recon in VirtualBox's window, on 2026-12-26: the card, on in
/// 1024x768, kept lines of 4096 bytes in 640x480, where the display driver
/// draws lines of 2560. The window showed the picture sheared, five times.
#[test]
fn the_lines_of_a_new_mode_have_its_width() {
    let bench = Bench::new();
    let line = || bench.machine.world().register(REG_BYTES_PER_LINE);
    let file = bench.open();
    assert_eq!(line(), 1024 * 4);
    bench.device.set_mode(640, 480);
    assert_eq!(line(), 640 * 4);
    bench.device.set_mode(1024, 768);
    assert_eq!(line(), 1024 * 4);
    file.cleanup();
    drop(file);
    bench.check_empty();
    // The mode changes while the card is off: only the VGA knows.
    for (register, value) in [(REG_WIDTH, 800), (REG_HEIGHT, 600), (REG_BYTES_PER_LINE, 800 * 4)] {
        bench.machine.world().set_register(register, value);
    }
    let _file = bench.open();
    assert_eq!(line(), 800 * 4);
    bench.device.set_mode(640, 480);
    assert_eq!(line(), 640 * 4);
}

/// VirtualBox's window stayed black under Ghost Recon, on 2026-12-26: win32k
/// drew in the framebuffer, and the card, on for the first time, did not
/// watch it.
#[test]
fn what_win32k_draws_shows_while_the_card_is_on() {
    let bench = Bench::new();
    for _ in 0..2 {
        assert!(bench.machine.world().shows_the_framebuffer());
        let file = bench.open();
        assert!(bench.machine.world().shows_the_framebuffer());
        file.cleanup();
        drop(file);
        bench.check_empty();
    }
}

/// A generator of numbers, the same at each run (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }

    /// One of `list`, or a number that is nothing.
    fn among(&mut self, list: &[u32]) -> u32 {
        list.get(self.below(list.len() + 1)).copied().unwrap_or(0xDEAD)
    }
}

/// Whatever programs do, in whatever order, and however late the card is, it
/// never knows a page that Mm has, and all goes back at the end.
#[test]
fn no_page_goes_back_while_the_card_knows_it() {
    #[derive(Default)]
    struct Program {
        file: Option<Opened>,
        buffers: Vec<u32>,
        surfaces: Vec<u32>,
        contexts: Vec<u32>,
    }
    fn forget(list: &mut Vec<u32>, handle: u32) {
        list.retain(|known| *known != handle);
    }
    let (mut executed, mut refused) = (0, 0);
    for seed in 1..=40 {
        let mut random = Random(seed * 0x9E37_79B9);
        let bench = Bench::slow();
        let mut programs: [Program; 3] = Default::default();
        for _ in 0..400 {
            let program = &mut programs[random.below(3)];
            let file = program.file.get_or_insert_with(|| bench.open()).clone();
            match random.below(16) {
                0..=2 => program.buffers.extend(buffer(&file, 1 + random.below(40_000) as u32)),
                3 | 4 => program.surfaces.extend(surface(&file)),
                5 => program.contexts.extend(context(&file)),
                6 | 7 => {
                    let handle = random.among(&program.buffers);
                    let _ = destroy(&file, IOCTL_SVGA_DESTROY_BUFFER, handle);
                    forget(&mut program.buffers, handle);
                }
                8 => {
                    let handle = random.among(&program.surfaces);
                    let _ = destroy(&file, IOCTL_SVGA_DESTROY_SURFACE, handle);
                    forget(&mut program.surfaces, handle);
                }
                9 => {
                    let handle = random.among(&program.contexts);
                    let _ = destroy(&file, IOCTL_SVGA_DESTROY_CONTEXT, handle);
                    forget(&mut program.contexts, handle);
                }
                10..=13 => {
                    let drawing = random.among(&program.contexts);
                    let mut words = Vec::new();
                    for _ in 0..random.below(4) {
                        let place = random.below(3) as u32;
                        let code = random.among(&program.buffers);
                        words.extend(match random.below(4) {
                            0 | 1 => bind(random.among(&program.surfaces), code).to_vec(),
                            2 => vec![CMD_DX_DEFINE_SHADER, 12, place, SHADERTYPE_VS, 64],
                            _ => vec![CMD_DX_BIND_SHADER, 16, drawing, place, code, 0],
                        });
                    }
                    let input = execution(drawing, words.len() * 4);
                    match ask(&file, IOCTL_SVGA_EXECUTE, &input, 16, &Process::with(&words)).0 {
                        Ok(_) => executed += 1,
                        Err(_) => refused += 1,
                    }
                }
                14 => {
                    bench.machine.run(random.below(6));
                    bench.device.serve();
                }
                _ => {
                    if random.below(4) == 0 {
                        file.cleanup();
                        *program = Program::default();
                    }
                }
            }
            bench.check();
        }
        drop(programs);
        bench.check_empty();
    }
    // The programs did something, and were wrong now and then.
    assert!(executed > 500 && refused > 500, "{executed} executed, {refused} refused");
}
