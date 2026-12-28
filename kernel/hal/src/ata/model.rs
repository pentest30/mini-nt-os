//! A modelled IDE channel for the host tests: the secondary one, its master a
//! small disk, reached through the port functions of `super::port`, and the
//! bus master of the PIIX that serves it.
//!
//! It keeps the rules that the driver depends on, as QEMU 11.1
//! (`hw/ide/core.c`, `hw/ide/pci.c`) and VirtualBox 7.2 (`DevATA.cpp`) apply
//! them, and the PIIX4 datasheet (290562): a command or a register written
//! while BSY or DRQ is set is ignored; ERR stays until the next command; the
//! bus master starts when its Start bit rises, and stays active when its table
//! says more than the drive moves. One model per test thread.

extern crate std;

use core::cell::RefCell;
use std::sync::{Mutex, MutexGuard};
use std::vec;
use std::vec::Vec;

use super::packet_tests::PacketModel;
use super::*;

/// The port reads of the drive's status during which it stays busy after a
/// reset.
const RESET_READS: u32 = 3;
/// The nanoseconds that a reading of the clock takes.
const CLOCK_READ_NS: u64 = 20;

const CONTROL_SRST: u8 = 0x04;

/// The bus master registers of the secondary channel.
const BUS_MASTER: u16 = 0xD008;
const BUS_MASTER_COMMAND: u16 = BUS_MASTER;
const BUS_MASTER_STATUS: u16 = BUS_MASTER + 2;
const BUS_MASTER_TABLE: u16 = BUS_MASTER + 4;

const START: u8 = 0x01;
const TO_MEMORY: u8 = 0x08;
const ACTIVE: u8 = 0x01;
const BUS_ERROR: u8 = 0x02;
/// The bits that the firmware sets for the drives that do DMA.
const DRIVES_CAPABLE: u8 = 0x60;

/// What goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// This sector cannot be read or written, whatever the command.
    Sector(u32),
    /// The drive reports an error for every DMA command.
    Cable,
    /// The bus master cannot reach the memory: it stops with an error, the
    /// drive still waiting for the transfer.
    Memory,
    /// A DMA transfer never moves.
    Stuck,
    /// The drive is always busy.
    Busy,
}

/// The status of the drive during a DMA transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// DRQ, without BSY.
    Qemu,
    /// BSY, then neither BSY nor DRQ between two pieces of the transfer.
    VirtualBox,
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
    /// It waits for the bus master to move `left` bytes, for `lba` on.
    Dma {
        lba: u32,
        left: usize,
        write: bool,
    },
    /// It ends a DMA write: busy for that many more reads of its status, then
    /// done, or failed at a sector.
    Ending(u32, Option<u32>),
    /// It resets: busy for that many more reads of its status.
    Reset(u32),
}

/// A block of the memory that the bus master reaches.
struct Memory {
    physical: u32,
    /// Zeroed 64-bit words, for the alignment of the descriptors.
    address: *mut u64,
    words: usize,
}

impl Memory {
    fn new(physical: u32, bytes: usize) -> Self {
        let words = bytes / 8;
        let block: std::boxed::Box<[u64]> = vec![0u64; words].into_boxed_slice();
        Self { physical, address: std::boxed::Box::into_raw(block).cast(), words }
    }

    fn block(&self) -> DmaBlock {
        DmaBlock { physical: u64::from(self.physical), address: self.address.cast(), bytes: self.words * 8 }
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: the box of `new`, whose words nothing uses any more: the
        // driver has let its bus master go (`Model::run`).
        drop(unsafe { std::boxed::Box::from_raw(core::ptr::slice_from_raw_parts_mut(self.address, self.words)) });
    }
}

pub struct Model {
    pub disk: Vec<u8>,
    pub identity: [u16; 256],
    pub fault: Fault,
    pub machine: Machine,
    /// The bus master stays active when the drive reports an error, as the
    /// datasheet has it.
    pub active_after_error: bool,
    /// The software resets of the channel.
    pub resets: usize,
    /// The descriptors that the bus master has read.
    pub descriptors: usize,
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
    /// The nanoseconds since the start.
    pub time: u64,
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
    /// The table of descriptors and the buffer; none: no bus master.
    memory: Vec<Memory>,
    bus_command: u8,
    bus_status: u8,
    bus_table: u32,
    /// The next descriptor.
    bus_next: u32,
    /// A CD drive, the slave of the channel; none: nothing answers for it, the
    /// disk does not mind which drive is selected.
    pub packet: Option<PacketModel>,
    /// What every port of the channel reads when nothing is there: a machine
    /// without an IDE controller.
    pub empty: Option<u8>,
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
            machine: Machine::Qemu,
            active_after_error: false,
            resets: 0,
            descriptors: 0,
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
            memory: Vec::new(),
            bus_command: 0,
            bus_status: DRIVES_CAPABLE,
            bus_table: 0,
            bus_next: 0,
            packet: None,
            empty: None,
        }
    }

    /// The same disk, where `fault` goes wrong.
    pub fn failing(fault: Fault) -> Self {
        Self { fault, ..Self::new() }
    }

    /// A disk that does DMA (its identity as QEMU gives it: Ultra DMA mode 5
    /// selected), and a bus master whose buffer is at physical address
    /// `buffer`.
    pub fn with_dma_at(machine: Machine, buffer: u32) -> Self {
        let mut model = Self::new();
        model.identity[49] = 0x0300;
        model.identity[53] = 0x0007;
        model.identity[63] = 0x0007;
        model.identity[88] = 0x203F;
        model.machine = machine;
        // As a firmware could leave them: a transfer abandoned after an error.
        model.bus_command = START | TO_MEMORY;
        model.bus_status = DRIVES_CAPABLE | 0x06 | ACTIVE;
        model.memory = vec![Memory::new(0x0012_3000, 4096), Memory::new(buffer, MAX_SECTORS * SECTOR)];
        model
    }

    /// The same, the buffer in two regions of 64 KiB.
    pub fn with_dma(machine: Machine) -> Self {
        Self::with_dma_at(machine, 0x0060_0000)
    }

    /// The same, where `fault` goes wrong.
    pub fn failing_dma(fault: Fault) -> Self {
        // Slow ports: a wait of ten seconds is a hundred thousand reads.
        Self { fault, access_ns: 100_000, ..Self::with_dma(Machine::Qemu) }
    }

    /// Runs `test` with the master of the secondary channel, this model.
    /// Gives the model back.
    pub fn run(self, test: impl FnOnce(AtaDrive)) -> Self {
        let _turn = turn();
        for block in SECONDARY.blocks() {
            block.store(0, Ordering::Relaxed);
        }
        SECONDARY.previous().store(0, Ordering::Relaxed);
        *SECONDARY.state().lock() = State::new();
        let blocks: Vec<DmaBlock> = self.memory.iter().map(Memory::block).collect();
        CHANNEL.with(|channel| *channel.borrow_mut() = Some(self));
        if let [table, buffer] = blocks[..] {
            // SAFETY: the registers and the memory of this model, which the
            // channel lets go below, before the model does.
            let master = unsafe { BusMaster::new(BUS_MASTER, table, buffer) };
            SECONDARY.attach(master.expect("the model's memory"));
        }
        test(AtaDrive::new(SECONDARY, false));
        *SECONDARY.state().lock() = State::new();
        CHANNEL.with(|channel| channel.borrow_mut().take().expect("the model"))
    }

    /// The CD drive, when it is the one selected.
    fn selected(&mut self) -> Option<&mut PacketModel> {
        self.packet.as_mut().filter(|_| self.device & 0x10 != 0)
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
        if self.fault == Fault::Busy && command != COMMAND_IDENTIFY && command != COMMAND_SET_MULTIPLE_MODE {
            self.status = 0xD0;
            return;
        }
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
            COMMAND_READ_DMA | COMMAND_WRITE_DMA if !self.memory.is_empty() => {
                self.work = Work::Dma { lba, left: sectors * SECTOR, write: command == COMMAND_WRITE_DMA };
                self.status = if self.machine == Machine::Qemu { 0x58 } else { 0xD0 };
            }
            COMMAND_FLUSH_CACHE => {}
            _ => self.fail(0x04, lba),
        }
    }

    /// `bytes` bytes of the memory at `physical`, which one block holds.
    fn memory(&self, physical: u32, bytes: usize) -> *mut u8 {
        let block = self.memory.iter().find(|block| {
            physical >= block.physical && (physical - block.physical) as usize + bytes <= block.words * 8
        });
        let block = block.unwrap_or_else(|| panic!("DMA of {bytes} bytes at {physical:#x}, not the driver's"));
        // SAFETY: inside the block, just checked.
        unsafe { block.address.cast::<u8>().add((physical - block.physical) as usize) }
    }

    /// The bus master moves the region of its next descriptor, if it runs and
    /// the drive has a DMA command.
    fn move_region(&mut self) {
        let Work::Dma { lba, left, write } = self.work else { return };
        if self.bus_status & ACTIVE == 0 || self.fault == Fault::Stuck {
            return;
        }
        if self.fault == Fault::Memory {
            self.bus_status = self.bus_status & !ACTIVE | BUS_ERROR;
            return;
        }
        if self.fault == Fault::Cable {
            return self.fail_dma(0x84, lba);
        }
        let at = self.bus_table + 8 * self.bus_next;
        assert_eq!(at / 4096, self.bus_table / 4096, "a table of descriptors crosses 4 KiB");
        // SAFETY: a descriptor of the driver's table (`memory`), aligned.
        let descriptor = unsafe { self.memory(at, 8).cast::<u64>().read_volatile() };
        self.bus_next += 1;
        self.descriptors += 1;
        let physical = descriptor as u32;
        let region = match (descriptor >> 32) as u16 {
            0 => 0x1_0000,
            bytes => usize::from(bytes),
        };
        let last = descriptor >> 63 != 0;
        assert_eq!(physical % 4, 0, "a region that is not aligned");
        assert!(physical as usize % 0x1_0000 + region <= 0x1_0000, "a region crosses 64 KiB");
        let bytes = region.min(left);
        let bad = self.bad(lba, bytes);
        let good = bad.map_or(bytes, |bad| (bad - lba) as usize * SECTOR);
        let memory = self.memory(physical, bytes);
        let disk = &mut self.disk[lba as usize * SECTOR..][..good];
        // SAFETY: `good` bytes of the driver's buffer (`memory`), which it
        // leaves to the bus master until the end of the transfer.
        unsafe {
            if write {
                core::ptr::copy_nonoverlapping(memory, disk.as_mut_ptr(), good);
            } else {
                core::ptr::copy_nonoverlapping(disk.as_ptr(), memory, good);
            }
        }
        if let (Some(bad), false) = (bad, write) {
            return self.fail_dma(0x40, bad);
        }
        let (lba, left) = (lba + (bytes / SECTOR) as u32, left - bytes);
        if last {
            self.bus_status &= !ACTIVE;
        }
        if left > 0 && bad.is_none() {
            self.work = Work::Dma { lba, left, write };
            self.status = if self.machine == Machine::Qemu { 0x58 } else { 0x50 };
        } else if write {
            // The data has left the memory, not yet reached the medium.
            self.work = Work::Ending(RESET_READS, bad);
            self.status = 0xD0;
        } else {
            self.work = Work::Idle;
            self.status = 0x50;
        }
    }

    /// The drive ends its DMA command with an error.
    fn fail_dma(&mut self, error: u8, lba: u32) {
        self.fail(error, lba);
        if !self.active_after_error {
            self.bus_status &= !ACTIVE;
        }
    }

    fn write_bus_command(&mut self, value: u8) {
        // As QEMU: only a change of the Start bit starts or stops.
        let changed = (value ^ self.bus_command) & START != 0;
        if self.bus_status & ACTIVE != 0 && value & START != 0 {
            assert_eq!(value & TO_MEMORY, self.bus_command & TO_MEMORY, "the direction changed during a transfer");
        }
        self.bus_command = value;
        if !changed {
            return;
        }
        if value & START == 0 {
            self.bus_status &= !ACTIVE;
            return;
        }
        if let Work::Dma { write, .. } = self.work {
            assert_eq!(value & TO_MEMORY == 0, write, "VirtualBox stops the machine for the wrong direction");
        }
        self.bus_status |= ACTIVE;
        self.bus_next = 0;
    }

    /// The status of the drive, which a reset ends by being read.
    fn read_status(&mut self) -> u8 {
        self.soonest_status_ns = self.soonest_status_ns.min(self.time - self.told);
        if self.fault == Fault::Busy && self.status & STATUS_BSY != 0 {
            return self.status;
        }
        if let Work::Ending(left, bad) = &mut self.work {
            let bad = *bad;
            match left.checked_sub(1) {
                Some(less) => *left = less,
                None => {
                    self.work = Work::Idle;
                    self.status = 0x50;
                    if let Some(bad) = bad {
                        self.fail(0x10, bad);
                    }
                }
            }
        }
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
            self.resets += usize::from(self.control & CONTROL_SRST == 0);
            self.work = Work::Reset(RESET_READS);
            self.status = 0xD0;
            self.error = 1;
            self.multiple = 0;
            self.count = 1;
            self.device = 0;
            self.lba = [1, 0, 0];
            if let Some(packet) = &mut self.packet {
                packet.reset();
            }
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
        _ if model.empty.is_some() => model.empty.expect("an empty channel"),
        0x171..=0x175 | 0x177 | 0x376 if model.selected().is_some() => {
            model.selected().expect("the CD drive").inb(port)
        }
        0x171 => model.error,
        0x172 => model.count,
        0x173..=0x175 => model.lba[usize::from(port - 0x173)],
        0x176 => model.device,
        0x177 | 0x376 => model.read_status(),
        BUS_MASTER_STATUS => {
            // The transfer goes on between two looks at it.
            model.move_region();
            model.bus_status
        }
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
            0x177 if model.empty.is_some() => model.commands.push((value, 0, 0)),
            0x376 if model.empty.is_some() => model.resets += usize::from(value & CONTROL_SRST != 0),
            _ if model.empty.is_some() => {}
            0x171..=0x175 | 0x177 if model.selected().is_some() => {
                model.selected().expect("the CD drive").outb(port, value);
            }
            0x171..=0x177 if busy => {}
            0x172 => model.count = value,
            0x173..=0x175 => model.lba[usize::from(port - 0x173)] = value,
            0x176 => model.device = value,
            0x177 => model.command(value),
            0x376 => model.write_control(value),
            BUS_MASTER_COMMAND => model.write_bus_command(value),
            BUS_MASTER_STATUS => {
                let cleared = value & 0x06;
                model.bus_status =
                    value & DRIVES_CAPABLE | model.bus_status & ACTIVE | model.bus_status & 0x06 & !cleared;
            }
            _ => panic!("a byte written to port {port:#x}"),
        }
    });
}

pub unsafe fn outl(port: u16, value: u32) {
    assert_eq!(port, BUS_MASTER_TABLE);
    access(|model| {
        assert_eq!(model.bus_status & ACTIVE, 0, "the table changed during a transfer");
        model.bus_table = value;
    });
}

pub unsafe fn insw(port: u16, block: &mut [u8]) {
    assert_eq!(port, 0x170);
    access(|model| {
        if let Some(value) = model.empty {
            return block.fill(value);
        }
        if let Some(packet) = model.selected() {
            return packet.insw(block);
        }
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
        if let Some(packet) = model.selected() {
            return packet.outsw(block);
        }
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

/// The status of the bus master, unread by the driver.
pub fn bus_status(model: &Model) -> u8 {
    model.bus_status
}

/// A buffer of `sectors` sectors that hold nothing of the disk.
pub fn blank(sectors: usize) -> Vec<u8> {
    vec![0xEE; sectors * SECTOR]
}

/// The bytes of `sectors` sectors that a test writes at `lba`.
pub fn written(lba: usize, sectors: usize) -> Vec<u8> {
    (lba..lba + sectors).flat_map(|lba| pattern(lba + 1000)).collect()
}
