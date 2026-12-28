//! A controller in memory, for the tests: it reads the commands by the addresses
//! that the driver gave it, as the real one by DMA, and has two namespaces, the
//! second with sectors.

use std::alloc::{alloc_zeroed, Layout};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::vec;
use std::vec::Vec;

use hal::disk::Host;
use hal::dma::Dma;
use hal::mmio::Registers;

use crate::controller::*;
use crate::disk::*;
use crate::identity::BYTES;
use crate::queue::{ANSWER_BYTES, COMMAND_BYTES, DOORBELLS};

pub const BAR: usize = 0x4000;
/// The doorbells are 8 bytes apart (CAP.DSTRD = 1).
const STRIDE: usize = 8;
/// The entries of a queue: fewer than Mino wants (CAP.MQES).
const MOST_ENTRIES: u32 = 4;
/// The namespace that has sectors.
pub const NAMESPACE: u32 = 2;

/// What goes wrong with the next command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A status.
    Refuses(u16),
    Silent,
    /// CSTS says that the controller failed.
    Fails,
    /// The answer has the number of another command.
    WrongNumber,
    /// The controller is pulled out.
    Gone,
    /// No answer, and the controller does not stop: it still has the command, and
    /// does it when the test says so ([`Fake::finish`]).
    Late,
}

/// A queue, as the controller knows it.
#[derive(Clone, Copy)]
struct Pair {
    commands: u64,
    answers: u64,
    entries: u32,
    head: u32,
    tail: u32,
    phase: u32,
    /// Where the driver is in the answers.
    taken: u32,
}

pub struct State {
    registers: Mutex<BTreeMap<usize, u32>>,
    queues: Mutex<[Option<Pair>; 2]>,
    /// The answers of a queue that the driver did not create yet.
    created: Mutex<Option<(u64, u32)>>,
    pub sectors: Mutex<Vec<u8>>,
    /// The commands of the sectors: the code, the LBA, the sectors.
    pub commands: Mutex<Vec<(u8, u64, u32)>>,
    pub admin: Mutex<Vec<u8>>,
    pub faults: Mutex<Vec<Fault>>,
    /// The command that the controller still has ([`Fault::Late`]).
    late: Mutex<Option<Vec<u32>>>,
    /// The power of two of the most pages of a command.
    pub limit: Mutex<u8>,
    gone: AtomicBool,
    clock: AtomicU64,
}

/// The controller, shared by the driver and the test.
#[derive(Clone)]
pub struct Fake(pub Arc<State>);

/// The answer to Identify of the controller, whose commands have 2^`limit` pages
/// at most.
pub fn controller(limit: u8) -> [u8; BYTES] {
    let mut data = [0; BYTES];
    data[24..64].fill(b' ');
    data[24..38].copy_from_slice(b"MINO TEST DISK");
    data[77] = limit;
    data[516] = 2;
    data
}

/// That of a namespace, of sectors of 2^`power` bytes and `metadata` more.
pub fn namespace(sectors: u64, power: u8, metadata: u16) -> [u8; BYTES] {
    let mut data = [0; BYTES];
    data[..8].copy_from_slice(&sectors.to_le_bytes());
    data[128..130].copy_from_slice(&metadata.to_le_bytes());
    data[130] = power;
    data
}

impl Fake {
    pub fn new(sectors: usize) -> Self {
        // The firmware left it running, with queues of its own.
        let capabilities = 1u64 << 37 | 1 << 32 | 2 << 24 | u64::from(MOST_ENTRIES - 1);
        let registers = BTreeMap::from([
            (CAP, capabilities as u32),
            (CAP + 4, (capabilities >> 32) as u32),
            (CC, 0x0046_0001),
            (CSTS, READY),
        ]);
        Self(Arc::new(State {
            registers: Mutex::new(registers),
            queues: Mutex::default(),
            created: Mutex::default(),
            sectors: Mutex::new((0..sectors * 512).map(|at| (at / 512) as u8).collect()),
            commands: Mutex::default(),
            admin: Mutex::default(),
            faults: Mutex::default(),
            late: Mutex::default(),
            limit: Mutex::new(0),
            gone: AtomicBool::new(false),
            clock: AtomicU64::new(0),
        }))
    }

    pub fn get(&self, offset: usize) -> u32 {
        self.0.registers.lock().unwrap().get(&offset).copied().unwrap_or(0)
    }

    pub fn set(&self, offset: usize, value: u32) {
        self.0.registers.lock().unwrap().insert(offset, value);
    }

    pub fn fail(&self, faults: &[Fault]) {
        self.0.faults.lock().unwrap().extend(faults);
    }

    pub fn commands(&self) -> Vec<(u8, u64, u32)> {
        std::mem::take(&mut *self.0.commands.lock().unwrap())
    }

    /// Does the command that the controller still has, with what its memory holds now.
    pub fn finish(&self) {
        let words = self.0.late.lock().unwrap().take().expect("a command that it still has");
        self.transfer(&words);
    }

    pub fn clock(&self) -> u64 {
        self.0.clock.load(Ordering::Relaxed)
    }

    pub fn kernel(&self) -> Kernel {
        Kernel(std::boxed::Box::leak(std::boxed::Box::new(self.0.clone())))
    }

    /// The memory at a physical address, which is the host's here.
    fn at(physical: u64, bytes: usize) -> Dma {
        Dma { physical, address: physical as *mut u8, bytes }
    }

    fn configure(&self, value: u32) {
        let old = self.get(CC);
        self.set(CC, value);
        if value & !old & ENABLE != 0 {
            assert_eq!(self.get(CSTS) & READY, 0, "7.6.1: started before it stopped");
            assert_eq!(value & 0x00FF_3FF0, 0x0046_0000);
            let (size, commands, answers) = (self.get(AQA), self.read64(ASQ), self.read64(ACQ));
            assert_eq!(size >> 16, size & 0xFFFF);
            *self.0.queues.lock().unwrap() = [Some(Pair::new(commands, answers, (size & 0xFFF) + 1)), None];
            self.set(CSTS, READY);
        } else if old & !value & ENABLE != 0 {
            assert_ne!(self.get(CSTS) & READY, 0, "3.1.5: stopped before it started");
            if self.0.late.lock().unwrap().is_some() {
                return;
            }
            *self.0.queues.lock().unwrap() = [None; 2];
            self.set(CSTS, 0);
        }
        if value & SHUTDOWN != 0 {
            self.set(CSTS, self.get(CSTS) | SHUT_DOWN);
        }
    }

    fn doorbell(&self, index: usize, value: u32) {
        let mut pair = self.0.queues.lock().unwrap()[index / 2].expect("a doorbell without a queue");
        assert!(value < pair.entries);
        if index % 2 == 1 {
            assert_eq!(value, (pair.taken + 1) % pair.entries, "one answer at a time");
            pair.taken = value;
            self.0.queues.lock().unwrap()[index / 2] = Some(pair);
            return;
        }
        assert_eq!(value, (pair.tail + 1) % pair.entries, "one command at a time");
        assert_eq!(self.get(CSTS) & (READY | SHUT_DOWN), READY, "a command for a controller that does not run");
        let command = Self::at(pair.commands + (pair.tail as usize * COMMAND_BYTES) as u64, COMMAND_BYTES);
        pair.tail = value;
        let words: Vec<u32> = (0..16).map(|word| command.read32(4 * word)).collect();
        assert_eq!(words[0] & 0xFF00, 0, "pages, not fused");
        assert_eq!([words[2], words[3], words[4], words[5], words[13], words[14], words[15]], [0; 7]);
        let mut faults = self.0.faults.lock().unwrap();
        // Only the commands of the sectors fail.
        let fault = if index == 0 || faults.is_empty() { None } else { Some(faults.remove(0)) };
        if index != 0 {
            self.0.commands.lock().unwrap().push((
                words[0] as u8,
                u64::from(words[10]) | u64::from(words[11]) << 32,
                words[12],
            ));
        }
        let (mut id, mut status) = (words[0] >> 16, 0);
        match fault {
            Some(Fault::Silent) => {
                self.0.queues.lock().unwrap()[index / 2] = Some(pair);
                return;
            }
            Some(Fault::Late) => {
                self.0.queues.lock().unwrap()[index / 2] = Some(pair);
                *self.0.late.lock().unwrap() = Some(words);
                return;
            }
            Some(Fault::Fails) => return self.set(CSTS, READY | FAILED),
            Some(Fault::Gone) => return self.0.gone.store(true, Ordering::Relaxed),
            Some(Fault::Refuses(why)) => status = u32::from(why),
            Some(Fault::WrongNumber) => id ^= 1,
            None if index == 0 => self.administer(&words),
            None => self.transfer(&words),
        }
        let answer = Self::at(pair.answers + (pair.head as usize * ANSWER_BYTES) as u64, ANSWER_BYTES);
        answer.write32(12, status << 17 | pair.phase << 16 | id);
        pair.head = (pair.head + 1) % pair.entries;
        pair.phase ^= u32::from(pair.head == 0);
        self.0.queues.lock().unwrap()[index / 2] = Some(pair);
    }

    fn administer(&self, words: &[u32]) {
        let code = words[0] as u8;
        self.0.admin.lock().unwrap().push(code);
        let page = u64::from(words[6]) | u64::from(words[7]) << 32;
        let size = (words[10] >> 16) + 1;
        match code {
            IDENTIFY => {
                let sectors = self.0.sectors.lock().unwrap().len() as u64 / 512;
                let data = match (words[10], words[1]) {
                    (1, 0) => controller(*self.0.limit.lock().unwrap()),
                    (0, NAMESPACE) => namespace(sectors, 9, 0),
                    (0, _) => [0; BYTES],
                    other => panic!("an identity that Mino does not need: {other:?}"),
                };
                Self::at(page, BYTES).copy_in(0, &data);
            }
            SET_FEATURES => assert_eq!((words[10], words[11]), (NUMBER_OF_QUEUES, 0)),
            CREATE_ANSWERS => {
                assert_eq!((words[10] & 0xFFFF, words[11]), (1, 1), "contiguous, without interrupts");
                *self.0.created.lock().unwrap() = Some((page, size));
            }
            CREATE_COMMANDS => {
                assert_eq!((words[10] & 0xFFFF, words[11]), (1, 1 << 16 | 1));
                let (answers, entries) = self.0.created.lock().unwrap().take().expect("the answers first");
                assert!(entries == size && size <= MOST_ENTRIES);
                self.0.queues.lock().unwrap()[1] = Some(Pair::new(page, answers, size));
            }
            other => panic!("an admin command that is not in the list: {other:#x}"),
        }
    }

    fn transfer(&self, words: &[u32]) {
        assert_eq!(words[1], NAMESPACE);
        let code = words[0] as u8;
        let mut sectors = self.0.sectors.lock().unwrap();
        if code == FLUSH {
            return assert_eq!(words[6..13], [0; 7]);
        }
        let lba = words[10] as usize | (words[11] as usize) << 32;
        let bytes = (words[12] as usize + 1) * 512;
        let limit = *self.0.limit.lock().unwrap();
        assert!(limit == 0 || bytes <= 4096 << limit, "more than the controller takes");
        let [first, second] = [6, 8].map(|at| u64::from(words[at]) | u64::from(words[at + 1]) << 32);
        let pages = bytes.div_ceil(4096);
        let mut addresses = vec![first];
        match pages {
            1 => assert_eq!(second, 0),
            2 => addresses.push(second),
            _ => {
                let list = Self::at(second, 4096);
                addresses.extend(
                    (0..pages - 1)
                        .map(|page| u64::from(list.read32(8 * page)) | u64::from(list.read32(8 * page + 4)) << 32),
                );
            }
        }
        for (page, address) in addresses.into_iter().enumerate() {
            assert!(address.is_multiple_of(4096) && address != 0);
            let at = lba * 512 + page * 4096;
            let run = &mut sectors[at..(at + 4096).min(lba * 512 + bytes)];
            match code {
                READ => Self::at(address, 4096).copy_in(0, run),
                WRITE => Self::at(address, 4096).copy_out(0, run),
                other => panic!("a command that is not in the list: {other:#x}"),
            }
        }
    }
}

impl Pair {
    fn new(commands: u64, answers: u64, entries: u32) -> Self {
        assert!(commands.is_multiple_of(4096) && answers.is_multiple_of(4096));
        Self { commands, answers, entries, head: 0, tail: 0, phase: 1, taken: 0 }
    }
}

impl Registers for Fake {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset < BAR);
        if self.0.gone.load(Ordering::Relaxed) {
            return u32::MAX;
        }
        self.get(offset)
    }

    fn write(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset < BAR);
        match offset {
            _ if self.0.gone.load(Ordering::Relaxed) => {}
            CC => self.configure(value),
            DOORBELLS.. => {
                assert!((offset - DOORBELLS).is_multiple_of(STRIDE));
                self.doorbell((offset - DOORBELLS) / STRIDE, value);
            }
            _ => self.set(offset, value),
        }
    }
}

/// The kernel of the tests: each look at the clock takes a millisecond.
#[derive(Clone, Copy)]
pub struct Kernel(&'static Arc<State>);

impl Host for Kernel {
    fn memory(&self, order: usize) -> Option<Dma> {
        let bytes = 4096 << order;
        // SAFETY: a layout that is not empty; the block is the test's for good.
        let address = unsafe { alloc_zeroed(Layout::from_size_align(bytes, bytes).unwrap()) };
        Some(Dma { physical: address as u64, address, bytes })
    }

    fn now(&self) -> u64 {
        self.0.clock.fetch_add(1, Ordering::Relaxed)
    }
}
