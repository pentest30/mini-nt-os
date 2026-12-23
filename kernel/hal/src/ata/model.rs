//! A modelled IDE channel for the host tests: the secondary one, its master a
//! small disk, reached through the port functions of `super::port`.
//!
//! It keeps the rules that the driver depends on, as QEMU 11.1
//! (`hw/ide/core.c`) and VirtualBox 7.2 (`DevATA.cpp`) apply them: a command
//! or a register written while BSY or DRQ is set is ignored, and ERR stays
//! until the next command. One model per test thread.

extern crate std;

use core::cell::RefCell;
use std::sync::{Mutex, MutexGuard};
use std::vec;
use std::vec::Vec;

use super::*;

/// The port reads of the drive's status during which it stays busy after a
/// reset.
const RESET_READS: u32 = 3;
/// The nanoseconds that a reading of the clock takes.
const CLOCK_READ_NS: u64 = 20;

const CONTROL_SRST: u8 = 0x04;

/// What goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// This sector cannot be read or written, whatever the command.
    Sector(u32),
}

/// The command that the drive is carrying out.
enum Work {
    Idle,
    /// It gives `data` by blocks of `block` bytes, from `at`.
    In {
        data: Vec<u8>,
        at: usize,
        block: usize,
    },
    /// It takes `left` bytes by blocks of `block` bytes, for `lba` on.
    Out {
        lba: u32,
        left: usize,
        block: usize,
    },
    /// It resets: busy for that many more reads of its status.
    Reset(u32),
}

pub struct Model {
    pub disk: Vec<u8>,
    pub identity: [u16; 256],
    pub fault: Fault,
    /// The commands that the drive accepted: their byte, LBA and sectors.
    pub commands: Vec<(u8, u32, u16)>,
    /// The port instructions executed, a string for one.
    pub accesses: usize,
    /// The nanoseconds that a port access takes.
    pub access_ns: u64,
    /// No TSC: the clock is the interrupt time, still here.
    pub coarse_clock: bool,
    /// The least time between a selection or a command and a status read.
    pub soonest_status_ns: u64,
    time: u64,
    /// When the drive was last selected or given a command.
    told: u64,
    status: u8,
    error: u8,
    count: u8,
    lba: [u8; 3],
    device: u8,
    control: u8,
    multiple: usize,
    work: Work,
}

std::thread_local! {
    static CHANNEL: RefCell<Option<Model>> = const { RefCell::new(None) };
}

/// The state of a channel (its lock, its modes) is shared by the test
/// threads: one test at a time uses the drives.
static TURN: Mutex<()> = Mutex::new(());

/// The turn of a test that takes the channels' locks.
pub fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The sectors of the modelled disk: more than a command moves.
pub const DISK_SECTORS: usize = 600;

/// What the disk holds at first: each sector its own bytes.
pub fn pattern(lba: usize) -> [u8; SECTOR] {
    core::array::from_fn(|i| (lba.wrapping_mul(31) ^ i.wrapping_mul(7) ^ (i >> 8)) as u8)
}

impl Model {
    /// A disk of [`DISK_SECTORS`] sectors that takes blocks of 16.
    pub fn new() -> Self {
        let mut identity = [0u16; 256];
        identity[47] = 0x8010;
        identity[60] = DISK_SECTORS as u16;
        Self {
            disk: (0..DISK_SECTORS).flat_map(pattern).collect(),
            identity,
            fault: Fault::None,
            commands: Vec::new(),
            accesses: 0,
            access_ns: 1_000,
            coarse_clock: false,
            soonest_status_ns: u64::MAX,
            time: 0,
            told: 0,
            status: 0x50,
            error: 0,
            count: 0,
            lba: [0; 3],
            device: 0,
            control: 0,
            multiple: 0,
            work: Work::Idle,
        }
    }

    /// The same disk, where `fault` goes wrong.
    pub fn failing(fault: Fault) -> Self {
        Self { fault, ..Self::new() }
    }

    /// Runs `test` with the master of the secondary channel, this model.
    /// Gives the model back.
    pub fn run(self, test: impl FnOnce(AtaDrive)) -> Self {
        let _turn = turn();
        for block in SECONDARY.blocks() {
            block.store(0, Ordering::Relaxed);
        }
        SECONDARY.previous().store(0, Ordering::Relaxed);
        CHANNEL.with(|channel| *channel.borrow_mut() = Some(self));
        test(AtaDrive::new(SECONDARY, false));
        CHANNEL.with(|channel| channel.borrow_mut().take().expect("the model"))
    }

    fn access(&mut self) {
        self.accesses += 1;
        self.time += self.access_ns;
    }

    fn lba28(&self) -> u32 {
        u32::from(self.lba[0])
            | u32::from(self.lba[1]) << 8
            | u32::from(self.lba[2]) << 16
            | (u32::from(self.device) & 0x0F) << 24
    }

    fn set_lba28(&mut self, lba: u32) {
        self.lba = [lba as u8, (lba >> 8) as u8, (lba >> 16) as u8];
        self.device = self.device & 0xF0 | (lba >> 24) as u8 & 0x0F;
    }

    /// The bytes of `sectors` sectors from `lba`.
    pub fn sectors(&self, lba: usize, sectors: usize) -> &[u8] {
        &self.disk[lba * SECTOR..(lba + sectors) * SECTOR]
    }

    /// The drive ends its command with an error.
    fn fail(&mut self, error: u8, lba: u32) {
        self.status = 0x51;
        self.error = error;
        self.set_lba28(lba);
        self.work = Work::Idle;
    }

    /// The bad sector among `bytes` bytes from `lba`, if there is one.
    fn bad(&self, lba: u32, bytes: usize) -> Option<u32> {
        match self.fault {
            Fault::Sector(bad) if (lba..lba + (bytes / SECTOR) as u32).contains(&bad) => Some(bad),
            _ => None,
        }
    }

    /// The next block of a read: offered, unless it holds the bad sector.
    fn offer(&mut self) {
        let Work::In { data, at, block } = &self.work else { unreachable!("not reading") };
        let (at, left) = (*at, data.len() - *at);
        if left == 0 {
            self.status = 0x50;
            self.work = Work::Idle;
            return;
        }
        let start = self.commands.last().expect("a read").1 + (at / SECTOR) as u32;
        match self.bad(start, left.min(*block)) {
            Some(bad) => self.fail(0x40, bad),
            None => self.status = 0x58,
        }
    }

    fn command(&mut self, command: u8) {
        let sectors = if self.count == 0 { 256 } else { usize::from(self.count) };
        let lba = self.lba28();
        self.commands.push((command, lba, sectors as u16));
        self.error = 0;
        self.status = 0x50;
        match command {
            COMMAND_IDENTIFY => {
                let data: Vec<u8> = self.identity.iter().flat_map(|word| word.to_le_bytes()).collect();
                self.work = Work::In { data, at: 0, block: SECTOR };
                self.status = 0x58;
            }
            COMMAND_SET_MULTIPLE_MODE => self.multiple = usize::from(self.count),
            COMMAND_READ_SECTORS | COMMAND_READ_MULTIPLE => {
                let block = if command == COMMAND_READ_MULTIPLE { self.multiple } else { 1 } * SECTOR;
                assert!(block > 0, "READ MULTIPLE without SET MULTIPLE MODE");
                let data = self.sectors(lba as usize, sectors).to_vec();
                self.work = Work::In { data, at: 0, block };
                self.offer();
            }
            COMMAND_WRITE_SECTORS | COMMAND_WRITE_MULTIPLE => {
                let block = if command == COMMAND_WRITE_MULTIPLE { self.multiple } else { 1 } * SECTOR;
                assert!(block > 0, "WRITE MULTIPLE without SET MULTIPLE MODE");
                self.work = Work::Out { lba, left: sectors * SECTOR, block };
                self.status = 0x58;
            }
            COMMAND_FLUSH_CACHE => {}
            _ => self.fail(0x04, lba),
        }
    }

    /// The status of the drive, which a reset ends by being read.
    fn read_status(&mut self) -> u8 {
        self.soonest_status_ns = self.soonest_status_ns.min(self.time - self.told);
        if let Work::Reset(left) = &mut self.work {
            // While SRST is set, the drive stays busy.
            if self.control & CONTROL_SRST == 0 {
                match left.checked_sub(1) {
                    Some(less) => *left = less,
                    None => {
                        self.work = Work::Idle;
                        self.status = 0x50;
                    }
                }
            }
        }
        self.status
    }

    fn write_control(&mut self, value: u8) {
        if value & CONTROL_SRST != 0 {
            self.work = Work::Reset(RESET_READS);
            self.status = 0xD0;
            self.error = 1;
            self.multiple = 0;
            self.count = 1;
            self.device = 0;
            self.lba = [1, 0, 0];
        }
        self.control = value;
    }

    fn take(&mut self, block: &[u8]) {
        let Work::Out { lba, left, block: most } = &mut self.work else { panic!("no data asked for") };
        assert_eq!(block.len(), (*left).min(*most), "the drive takes whole blocks");
        let at = *lba;
        *lba += (block.len() / SECTOR) as u32;
        *left -= block.len();
        let done = *left == 0;
        if let Some(bad) = self.bad(at, block.len()) {
            return self.fail(0x10, bad);
        }
        self.disk[at as usize * SECTOR..][..block.len()].copy_from_slice(block);
        if done {
            self.status = 0x50;
            self.work = Work::Idle;
        }
    }
}

/// Runs `f` on the model of this thread, as one port access.
fn access<R>(f: impl FnOnce(&mut Model) -> R) -> R {
    with(|model| {
        model.access();
        f(model)
    })
}

/// Runs `f` on the model of this thread.
pub fn with<R>(f: impl FnOnce(&mut Model) -> R) -> R {
    CHANNEL.with(|channel| f(channel.borrow_mut().as_mut().expect("a port access without a model")))
}

pub unsafe fn inb(port: u16) -> u8 {
    access(|model| match port {
        0x171 => model.error,
        0x172 => model.count,
        0x173..=0x175 => model.lba[usize::from(port - 0x173)],
        0x176 => model.device,
        0x177 | 0x376 => model.read_status(),
        _ => panic!("a byte read from port {port:#x}"),
    })
}

pub unsafe fn outb(port: u16, value: u8) {
    access(|model| {
        // As QEMU: the command block is not written while a command runs.
        let busy = model.status & (STATUS_BSY | STATUS_DRQ) != 0;
        if port == 0x176 || port == 0x177 {
            model.told = model.time;
        }
        match port {
            0x171..=0x177 if busy => {}
            0x172 => model.count = value,
            0x173..=0x175 => model.lba[usize::from(port - 0x173)] = value,
            0x176 => model.device = value,
            0x177 => model.command(value),
            0x376 => model.write_control(value),
            _ => panic!("a byte written to port {port:#x}"),
        }
    });
}

pub unsafe fn insw(port: u16, block: &mut [u8]) {
    assert_eq!(port, 0x170);
    access(|model| {
        assert_eq!(model.status, 0x58, "the data register read without DRQ");
        let Work::In { data, at, block: most } = &mut model.work else { panic!("no data offered") };
        assert_eq!(block.len(), (data.len() - *at).min(*most), "the drive gives whole blocks");
        block.copy_from_slice(&data[*at..*at + block.len()]);
        *at += block.len();
        model.offer();
    });
}

pub unsafe fn outsw(port: u16, block: &[u8]) {
    assert_eq!(port, 0x170);
    access(|model| {
        assert_eq!(model.status, 0x58, "the data register written without DRQ");
        model.take(block);
    });
}

/// A clock in nanoseconds; without a TSC, the interrupt time.
pub fn clock() -> (u64, u64) {
    with(|model| {
        if model.coarse_clock {
            return (0, 10_000_000);
        }
        model.time += CLOCK_READ_NS;
        (model.time, 1_000_000_000)
    })
}

/// A buffer of `sectors` sectors that hold nothing of the disk.
pub fn blank(sectors: usize) -> Vec<u8> {
    vec![0xEE; sectors * SECTOR]
}

/// The bytes of `sectors` sectors that a test writes at `lba`.
pub fn written(lba: usize, sectors: usize) -> Vec<u8> {
    (lba..lba + sectors).flat_map(|lba| pattern(lba + 1000)).collect()
}
