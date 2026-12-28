//! A controller in memory, for the tests: it reads the commands by the addresses
//! that the driver gave it, as the real one by DMA, and has a disk in its port 1.

use std::alloc::{alloc_zeroed, Layout};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use hal::disk::Host;
use hal::dma::Dma;
use hal::mmio::Registers;

use crate::disk::{DISK, FLUSH_CACHE, FLUSH_CACHE_EXT, IDENTIFY, READ_DMA_EXT, WRITE_DMA_EXT};
use crate::port::*;
use crate::{BOHC, CAP2, FIRMWARE_BUSY, FIRMWARE_OWNS, HANDOFF, PI, SYSTEM_OWNS};

pub const BAR: usize = 0x1100;
pub const PORT: u8 = 1;
const BASE: usize = REGISTERS + 0x80;
/// The status of a disk that waits for a command.
const READY: u32 = 0x50;

/// The controller, shared by the driver and the test.
#[derive(Clone)]
pub struct Fake(pub Arc<State>);

/// What goes wrong with the next command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The disk says no; `true`: and stays busy until it is reset.
    Refuses(bool),
    LinkFails,
    PassesHalf,
    Silent,
    Unplugged,
    /// No answer, and the port does not stop: it still has the command, a write, and
    /// does it when the test says so ([`Fake::finish`]).
    Late,
}

pub struct State {
    registers: Mutex<BTreeMap<usize, u32>>,
    pub sectors: Mutex<Vec<u8>>,
    /// The commands that it got: the code, the LBA, the sectors.
    pub commands: Mutex<Vec<(u8, u64, u16)>>,
    pub faults: Mutex<Vec<Fault>>,
    /// The write that the port still has ([`Fault::Late`]): its LBA, and its data.
    late: Mutex<Option<(u64, Dma)>>,
    pub resets: AtomicU64,
    /// CMD: bits that the port does not clear when told to stop.
    pub stuck: Mutex<u32>,
    clock: AtomicU64,
}

/// The answer to IDENTIFY DEVICE of a disk of `sectors` sectors.
pub fn identity(sectors: u64) -> [u8; 512] {
    let mut words = [0u16; 256];
    words[49] = 0x0300;
    words[83] = 1 << 14 | 1 << 13 | 1 << 10;
    words[106] = 1 << 14;
    (0..4).for_each(|i| words[100 + i] = (sectors >> (16 * i)) as u16);
    let mut data = [0; 512];
    data.chunks_mut(2).zip(words).for_each(|(to, word)| to.copy_from_slice(&word.to_le_bytes()));
    data[54..94].fill(b' ');
    b"IMONT SE TIDKS".iter().zip(54..).for_each(|(&c, at)| data[at] = c);
    data
}

impl Fake {
    pub fn new(sectors: usize) -> Self {
        let registers = BTreeMap::from([
            // Two ports are there, the second with a disk, which the firmware left
            // running.
            (PI, 0b11),
            (CAP2, HANDOFF),
            (BOHC, FIRMWARE_OWNS),
            (BASE + CMD, START | RUNNING | RECEIVE | RECEIVING | SPIN_UP | POWER),
            (BASE + IE, 0xFF),
            (BASE + SSTS, 0x133),
            (BASE + SIG, DISK),
            (BASE + TFD, READY),
        ]);
        Self(Arc::new(State {
            registers: Mutex::new(registers),
            sectors: Mutex::new((0..sectors * 512).map(|at| (at / 512) as u8).collect()),
            commands: Mutex::default(),
            faults: Mutex::default(),
            late: Mutex::default(),
            resets: AtomicU64::new(0),
            stuck: Mutex::new(0),
            clock: AtomicU64::new(0),
        }))
    }

    pub fn get(&self, offset: usize) -> u32 {
        self.0.registers.lock().unwrap().get(&offset).copied().unwrap_or(0)
    }

    pub fn set(&self, offset: usize, value: u32) {
        self.0.registers.lock().unwrap().insert(offset, value);
    }

    pub fn port(&self, register: usize) -> u32 {
        self.get(BASE + register)
    }

    pub fn set_port(&self, register: usize, value: u32) {
        self.set(BASE + register, value);
    }

    pub fn fail(&self, faults: &[Fault]) {
        self.0.faults.lock().unwrap().extend(faults);
    }

    pub fn commands(&self) -> Vec<(u8, u64, u16)> {
        std::mem::take(&mut *self.0.commands.lock().unwrap())
    }

    /// Does the write that the port still has, with what its memory holds now.
    pub fn finish(&self) {
        let (lba, data) = self.0.late.lock().unwrap().take().expect("a command that it still has");
        data.copy_out(0, &mut self.0.sectors.lock().unwrap()[lba as usize * 512..][..data.bytes]);
    }

    /// The memory at a physical address, which is the host's here.
    fn at(physical: u64, bytes: usize) -> Dma {
        Dma { physical, address: physical as *mut u8, bytes }
    }

    fn address(memory: &Dma, at: usize) -> u64 {
        u64::from(memory.read32(at)) | u64::from(memory.read32(at + 4)) << 32
    }

    /// Does the command of the slot 0.
    fn execute(&self) {
        let cmd = self.port(CMD);
        assert!(cmd & RUNNING != 0 && cmd & RECEIVING != 0, "a command for a port that does not run");
        assert!(self.port(TFD) & (BUSY | DATA) == 0, "a command for a device that is not ready");
        let list = Self::at(u64::from(self.port(CLB)) | u64::from(self.port(CLB + 4)) << 32, 1024);
        assert!(list.physical.is_multiple_of(1024) && self.port(FB).is_multiple_of(256));
        let header = list.read32(0);
        assert_eq!(header & 0x1F, 5, "a frame of 5 words");
        assert_eq!(list.read32(4), 0, "the count of bytes starts at 0");
        let table = Self::at(Self::address(&list, 8), 0x90);
        assert!(table.physical.is_multiple_of(128));
        let mut frame = [0; 20];
        table.copy_out(0, &mut frame);
        assert_eq!(frame[..2], [0x27, 0x80], "a command, from the host to the device");
        assert_eq!((frame[7], frame[3], frame[11], frame[15]), (0x40, 0, 0, 0));
        let lba = [4, 5, 6, 8, 9, 10].iter().rev().fold(0, |lba, &at| lba << 8 | u64::from(frame[at]));
        let count = u16::from_le_bytes([frame[12], frame[13]]);
        self.0.commands.lock().unwrap().push((frame[2], lba, count));

        let mut bytes = 0;
        let mut buffer = None;
        if header >> 16 != 0 {
            assert_eq!(header >> 16, 1);
            bytes = (table.read32(0x8C) & 0x3F_FFFF) as usize + 1;
            buffer = Some(Self::at(Self::address(&table, 0x80), bytes));
        }
        let mut faults = self.0.faults.lock().unwrap();
        let fault = if faults.is_empty() { None } else { Some(faults.remove(0)) };
        match fault {
            Some(Fault::Refuses(stays_busy)) => {
                self.set_port(TFD, 0x4051 | if stays_busy { BUSY } else { 0 });
                return self.set_port(IS, REFUSED);
            }
            Some(Fault::LinkFails) => return self.set_port(IS, LINK_FAILED),
            Some(Fault::Silent) => return self.set_port(TFD, READY | BUSY),
            Some(Fault::Late) => {
                *self.0.stuck.lock().unwrap() = RUNNING;
                *self.0.late.lock().unwrap() = buffer.map(|data| (lba, data));
                return self.set_port(TFD, READY | BUSY);
            }
            Some(Fault::Unplugged) => return self.set_port(SSTS, 0),
            Some(Fault::PassesHalf) => {
                list.write32(4, bytes as u32 / 2);
                return self.set_port(CI, 0);
            }
            None => {}
        }
        let mut sectors = self.0.sectors.lock().unwrap();
        let range = lba as usize * 512..(lba as usize + usize::from(count)) * 512;
        assert_eq!(header & 1 << 6 != 0, frame[2] == WRITE_DMA_EXT, "the way of the data");
        match (frame[2], &buffer) {
            (IDENTIFY, Some(buffer)) => buffer.copy_in(0, &identity(sectors.len() as u64 / 512)),
            (READ_DMA_EXT, Some(buffer)) => buffer.copy_in(0, &sectors[range]),
            (WRITE_DMA_EXT, Some(buffer)) => buffer.copy_out(0, &mut sectors[range]),
            (FLUSH_CACHE | FLUSH_CACHE_EXT, None) => {}
            other => panic!("a command that is not in the list: {other:?}"),
        }
        list.write32(4, bytes as u32);
        self.set_port(TFD, READY);
        self.set_port(CI, 0);
    }

    fn command_register(&self, value: u32) {
        let old = self.port(CMD);
        let stuck = *self.0.stuck.lock().unwrap();
        assert!(value & RECEIVE != 0 || value & START == 0, "the commands without the answers");
        assert!(old & RECEIVE == 0 || value & RECEIVE != 0 || old & RUNNING == 0, "10.3.2: ST and CR first");
        if value & START != 0 && old & START == 0 {
            assert!(old & RUNNING == 0 && old & RECEIVING != 0, "10.3.1");
            assert!(self.port(SSTS) & 0xF == 3 && self.port(TFD) & (BUSY | DATA) == 0, "10.3.1: a device is ready");
        }
        let mut now = value & !(RUNNING | RECEIVING);
        now |= if value & START != 0 { RUNNING } else { old & stuck & RUNNING };
        now |= if value & RECEIVE != 0 { RECEIVING } else { old & stuck & RECEIVING };
        if value & START == 0 {
            self.set_port(CI, 0);
        }
        self.set_port(CMD, now);
    }
}

impl Registers for Fake {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset < BAR);
        self.get(offset)
    }

    fn write(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset < BAR);
        assert!(!(REGISTERS..BASE).contains(&offset) && offset < BASE + 0x80, "a port without a device");
        if offset == BOHC && value & SYSTEM_OWNS != 0 {
            // A firmware that says it is busy lets go later, by itself.
            let held = if value & FIRMWARE_BUSY != 0 { value } else { value & !FIRMWARE_OWNS };
            return self.set(offset, held);
        }
        match offset.wrapping_sub(BASE) {
            CMD => self.command_register(value),
            IS | SERR => self.set(offset, self.get(offset) & !value),
            CLB | FB if self.port(CMD) & RECEIVING != 0 => panic!("the memory of a port that runs"),
            CI => {
                self.set(offset, value);
                self.execute();
            }
            SCTL => {
                if value & 0xF == 1 {
                    assert_eq!(self.port(CMD) & START, 0, "10.4.2: ST first");
                    self.0.resets.fetch_add(1, Ordering::Relaxed);
                    self.0.stuck.lock().unwrap().clone_from(&0);
                    let still = self.port(CMD);
                    self.set_port(CMD, still & !if still & START == 0 { RUNNING } else { 0 });
                    self.set_port(TFD, 0x7F);
                } else if self.get(offset) & 0xF == 1 {
                    self.set_port(TFD, READY);
                    self.set_port(SIG, DISK);
                    self.set_port(SSTS, 0x133);
                }
                self.set(offset, value);
            }
            _ => self.set(offset, value),
        }
    }
}

/// The kernel of the tests: each look at the clock takes a millisecond.
#[derive(Clone)]
pub struct Kernel(pub &'static State);

impl Copy for Kernel {}

impl Fake {
    pub fn kernel(&self) -> Kernel {
        let state: &'static Arc<State> = std::boxed::Box::leak(std::boxed::Box::new(self.0.clone()));
        Kernel(state)
    }

    pub fn clock(&self) -> u64 {
        self.0.clock.load(Ordering::Relaxed)
    }
}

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
