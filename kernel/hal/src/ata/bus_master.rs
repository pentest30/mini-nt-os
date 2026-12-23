//! Bus master IDE: the DMA half of a PCI IDE controller (PIIX3 under QEMU,
//! PIIX4 under VirtualBox), written from the PIIX4 datasheet (Intel 290562,
//! "Bus Master IDE Function").
//!
//! Each channel has three registers, at the base address of BAR 4 for the
//! primary one and 8 further for the secondary one: a command (start, and the
//! direction), a status (active, error, interrupt) and the physical address
//! of a table of descriptors. A descriptor is a region of memory: its
//! address, its bytes, and whether it ends the table. A region may not cross
//! 64 KiB, nor the table 4 KiB; the controller reaches 4 GiB.
//!
//! The sectors go through a buffer of the bus master's own ([`BusMaster`]): a
//! caller's buffer is only a virtual address here, on pages that need not
//! follow each other, nor be below 4 GiB. `hal` allocates nothing: the kernel
//! gives the table and the buffer (`ntoskrnl::disk`).
//!
//! The end of a transfer is polled. With the drives' interrupts off (nIEN),
//! the status never shows one; it does say when the controller stops being
//! active, and then every byte of a read is in memory. The timings of the
//! controller (PIIX: IDETIM, UDMACTL) are the firmware's.

use core::fmt;

use super::{port, Channel, PRIMARY, SECTOR};
use crate::pci::{self, Function};

/// The most sectors of a DMA command.
pub const MAX_SECTORS: usize = 256;

/// What a descriptor covers at most, and may not cross.
const REGION: usize = 0x1_0000;
/// The descriptors of the largest transfer: one more than its regions, for a
/// buffer that is not aligned on them.
const DESCRIPTORS: usize = MAX_SECTORS * SECTOR / REGION + 1;
const TABLE_BYTES: usize = DESCRIPTORS * size_of::<u64>();
/// What the table may not cross.
const TABLE_BOUNDARY: u64 = 4096;
/// A descriptor's last bit: it ends the table.
const END_OF_TABLE: u64 = 1 << 63;

/// The registers of a channel.
const COMMAND: u16 = 0;
const STATUS: u16 = 2;
const TABLE: u16 = 4;

const COMMAND_START: u8 = 1 << 0;
/// The controller writes the memory: the drive is read. VirtualBox stops the
/// machine when it is not the direction of the drive's command; QEMU ignores
/// it.
const COMMAND_TO_MEMORY: u8 = 1 << 3;

const STATUS_ACTIVE: u8 = 1 << 0;
/// Cleared by writing it, as the interrupt.
const STATUS_ERROR: u8 = 1 << 1;
const STATUS_INTERRUPT: u8 = 1 << 2;
/// The drives that do DMA, which the firmware notes there for a driver.
const STATUS_DRIVES: u8 = 0b11 << 5;

/// A block of memory that the bus master reads and writes: its physical
/// address and where the kernel reaches it.
#[derive(Clone, Copy, Debug)]
pub struct DmaBlock {
    pub physical: u64,
    pub address: *mut u8,
    pub bytes: usize,
}

/// The descriptors of a transfer of `bytes` bytes at the physical address
/// `start`: the address in the low 32 bits, the bytes in the next 16 (0 for
/// 64 KiB), the end of the table in the last bit. They cover the transfer
/// and no more: a longer table leaves the controller active after its end,
/// and a shorter one leaves the drive waiting.
fn descriptors(start: u32, bytes: usize) -> impl Iterator<Item = u64> {
    let mut at = u64::from(start);
    let mut left = bytes;
    core::iter::from_fn(move || {
        if left == 0 {
            return None;
        }
        let region = left.min(REGION - at as usize % REGION);
        let descriptor = at | (region as u64 & 0xFFFF) << 32;
        at += region as u64;
        left -= region;
        Some(if left == 0 { descriptor | END_OF_TABLE } else { descriptor })
    })
}

/// The bus master of a channel, its table and its buffer
/// ([`Channel::attach`]). Its functions are called under the channel's lock.
pub struct BusMaster {
    port: u16,
    table: DmaBlock,
    buffer: DmaBlock,
    /// The bits of the status that name the drives doing DMA.
    drives: u8,
}

// SAFETY: the two blocks are the bus master's alone (`new`), wherever the
// processor that reaches them.
unsafe impl Send for BusMaster {}

impl BusMaster {
    /// The bus master whose registers start at `port`, with the memory for
    /// its table of descriptors and for a transfer of [`MAX_SECTORS`]
    /// sectors. `None` if the controller cannot use that memory: above 4 GiB,
    /// not aligned, too small, or a table across two pages.
    ///
    /// # Safety
    /// `port` is the first bus master register of the channel that it will be
    /// attached to. The two blocks are at those physical addresses, and
    /// nothing else uses them from now on.
    ///
    /// # IRQL
    /// Any level.
    pub unsafe fn new(port: u16, table: DmaBlock, buffer: DmaBlock) -> Option<Self> {
        let reached = |block: &DmaBlock, bytes: usize| {
            block.bytes >= bytes
                && block.physical.is_multiple_of(align_of::<u64>() as u64)
                && block.physical.checked_add(bytes as u64).is_some_and(|end| end <= 1 << 32)
        };
        let fits = reached(&table, TABLE_BYTES)
            && table.physical % TABLE_BOUNDARY + TABLE_BYTES as u64 <= TABLE_BOUNDARY
            && reached(&buffer, MAX_SECTORS * SECTOR);
        fits.then_some(Self { port, table, buffer, drives: 0 })
    }

    fn write(&self, register: u16, value: u8) {
        // SAFETY: a register of this channel's bus master (`new`), under the
        // channel's lock. A transfer that it starts is that of the table,
        // inside the buffer.
        unsafe { port::outb(self.port + register, value) }
    }

    fn status(&self) -> u8 {
        // SAFETY: as in `write`; the read has no effect on the controller.
        unsafe { port::inb(self.port + STATUS) }
    }

    /// Takes the controller over from the firmware: stopped (Start only acts
    /// when it changes), its drives' bits kept.
    pub(super) fn take_over(&mut self) {
        self.stop();
        self.drives = self.status() & STATUS_DRIVES;
    }

    /// Its buffer, for the processor: no transfer is under way.
    fn buffer(&mut self) -> &mut [u8] {
        // SAFETY: `new`'s memory, of that size, which only this bus master
        // uses; the controller is stopped.
        unsafe { core::slice::from_raw_parts_mut(self.buffer.address, self.buffer.bytes) }
    }

    /// Puts `data`, to be written to the drive, into the buffer.
    pub(super) fn fill(&mut self, data: &[u8]) {
        self.buffer()[..data.len()].copy_from_slice(data);
    }

    /// Copies what the drive gave into `out`.
    pub(super) fn take(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.buffer()[..out.len()]);
    }

    /// Prepares a transfer of `bytes` bytes: the table, the direction, the
    /// status cleared. The drive's command comes next, then [`start`].
    ///
    /// [`start`]: Self::start
    pub(super) fn prepare(&mut self, to_memory: bool, bytes: usize) {
        debug_assert!(bytes <= MAX_SECTORS * SECTOR);
        for (i, descriptor) in descriptors(self.buffer.physical as u32, bytes).take(DESCRIPTORS).enumerate() {
            // SAFETY: one of the DESCRIPTORS entries of the table (`new`),
            // aligned; the controller is stopped.
            unsafe { self.table.address.cast::<u64>().add(i).write_volatile(descriptor) };
        }
        // SAFETY: as in `write`.
        unsafe { port::outl(self.port + TABLE, self.table.physical as u32) };
        self.write(COMMAND, direction(to_memory));
        self.write(STATUS, self.drives | STATUS_ERROR | STATUS_INTERRUPT);
    }

    /// Starts the transfer: the drive has its command.
    pub(super) fn start(&mut self, to_memory: bool) {
        self.write(COMMAND, direction(to_memory) | COMMAND_START);
    }

    /// Ends the transfer, or abandons it.
    pub(super) fn stop(&mut self) {
        self.write(COMMAND, 0);
    }

    /// Where the transfer is: one look at the controller, then one at the
    /// drive, by its `status` and, if it reports an error, its `error`
    /// register. `None`: under way.
    ///
    /// The order matters. Once the controller is no longer active, the
    /// drive's status is that of the end of the command. Read before, it could
    /// be the one between two pieces of the transfer, where VirtualBox shows a
    /// drive neither busy nor waiting, and hide an error of the last one.
    pub(super) fn look(&self, status: impl FnOnce() -> u8, error: impl FnOnce() -> u8) -> Option<Result<(), DmaFault>> {
        let controller = self.status();
        let drive = status();
        if controller & STATUS_ERROR != 0 {
            return Some(Err(DmaFault::Bus { controller, drive }));
        }
        if drive & (super::STATUS_BSY | super::STATUS_DRQ) != 0 {
            return None;
        }
        if drive & (super::STATUS_ERR | super::STATUS_DF) != 0 {
            return Some(Err(DmaFault::Drive(drive, error())));
        }
        (controller & STATUS_ACTIVE == 0).then_some(Ok(()))
    }

    /// The transfer that has not ended in time.
    pub(super) fn timeout(&self, drive: u8) -> DmaFault {
        DmaFault::Timeout { controller: self.status(), drive }
    }
}

fn direction(to_memory: bool) -> u8 {
    if to_memory {
        COMMAND_TO_MEMORY
    } else {
        0
    }
}

/// Why a DMA transfer stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DmaFault {
    /// The drive reports an error: its status and its error register.
    Drive(u8, u8),
    /// The controller could not reach the memory: its status, the drive's.
    Bus { controller: u8, drive: u8 },
    /// No end in time: the status of the controller, the drive's.
    Timeout { controller: u8, drive: u8 },
}

impl fmt::Display for DmaFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            DmaFault::Drive(status, error) => write!(f, "device error (status {status:#04X}, error {error:#04X})"),
            DmaFault::Bus { controller, drive } => {
                write!(f, "bus master error (controller {controller:#04X}, drive {drive:#04X})")
            }
            DmaFault::Timeout { controller, drive } => {
                write!(f, "timeout (controller {controller:#04X}, drive {drive:#04X})")
            }
        }
    }
}

/// The PCI IDE controller, and the bus master of each legacy channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub function: Function,
    ports: [Option<u16>; 2],
}

impl Controller {
    /// The IDE controller of the machine, if it is a bus master: allowed to
    /// answer its ports and to reach the memory.
    ///
    /// # IRQL
    /// That of [`crate::pci`]: at boot, one caller.
    pub fn find() -> Option<Self> {
        const MASS_STORAGE: u8 = 0x01;
        const IDE: u8 = 0x01;
        let (function, interface) = pci::find_class(MASS_STORAGE, IDE)?;
        let controller = Self::of(function, interface, pci::io_bar(function, 4))?;
        pci::enable_io_bus_master(function);
        Some(controller)
    }

    /// The IDE function `function`, by its programming interface and the port
    /// of its BAR 4: `None` if it is not a bus master, or if the firmware gave
    /// it no port. A channel in native mode has ports of its own: the driver's
    /// legacy ones are not its.
    fn of(function: Function, interface: u8, bar: Option<u16>) -> Option<Self> {
        const BUS_MASTER: u8 = 1 << 7;
        const NATIVE: [u8; 2] = [1 << 0, 1 << 2];
        let port = bar.filter(|&port| port != 0 && interface & BUS_MASTER != 0)?;
        let of = |channel: usize| (interface & NATIVE[channel] == 0).then_some(port + 8 * channel as u16);
        Some(Self { function, ports: [of(0), of(1)] })
    }

    /// The first bus master register of `channel`, if it has one.
    ///
    /// # IRQL
    /// Any level.
    pub fn bus_master(&self, channel: Channel) -> Option<u16> {
        self.ports[usize::from(channel != PRIMARY)]
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::SECONDARY;
    use super::*;
    use std::vec::Vec;

    /// The address, the bytes and the end bit of each descriptor, its
    /// reserved bits checked.
    fn table(start: u32, bytes: usize) -> Vec<(u32, usize, bool)> {
        let read = |entry: u64| {
            assert_eq!(entry & 0x7FFF_0000_0000_0000, 0, "reserved bits of {entry:#x}");
            let bytes = if (entry >> 32) as u16 == 0 { 0x1_0000 } else { usize::from((entry >> 32) as u16) };
            (entry as u32, bytes, entry >> 63 != 0)
        };
        descriptors(start, bytes).map(read).collect()
    }

    #[test]
    fn a_transfer_inside_64_kib_is_one_descriptor_that_ends_the_table() {
        assert_eq!(table(0x0060_0000, 512), [(0x0060_0000, 512, true)]);
        assert_eq!(table(0x0060_1000, 0xF000), [(0x0060_1000, 0xF000, true)], "up to the boundary");
    }

    #[test]
    fn a_whole_region_is_written_as_0_bytes() {
        assert_eq!(descriptors(0x0060_0000, 0x1_0000).collect::<Vec<_>>(), [0x8000_0000_0060_0000]);
    }

    #[test]
    fn no_descriptor_crosses_64_kib_and_only_the_last_one_ends() {
        assert_eq!(table(0x0060_0000, 0x2_0000), [(0x0060_0000, 0x1_0000, false), (0x0061_0000, 0x1_0000, true)]);
        assert_eq!(
            table(0x0060_F000, 0x2_0000),
            [(0x0060_F000, 0x1000, false), (0x0061_0000, 0x1_0000, false), (0x0062_0000, 0xF000, true)]
        );
        assert_eq!(table(0x0060_FE00, 1024), [(0x0060_FE00, 512, false), (0x0061_0000, 512, true)]);
        // Up to the last byte below 4 GiB.
        assert_eq!(table(0xFFFE_0000, 0x2_0000), [(0xFFFE_0000, 0x1_0000, false), (0xFFFF_0000, 0x1_0000, true)]);
    }

    /// The controller of the memory that `new` takes: its table in one page,
    /// its buffer aligned and whole, both below 4 GiB.
    #[test]
    fn memory_that_the_controller_does_not_reach_is_refused() {
        let taken = |table: (u64, usize), buffer: (u64, usize)| {
            let block = |(physical, bytes)| DmaBlock { physical, address: core::ptr::null_mut(), bytes };
            // SAFETY: nothing is transferred.
            unsafe { BusMaster::new(0xD008, block(table), block(buffer)) }.is_some()
        };
        let whole = MAX_SECTORS * SECTOR;
        assert!(taken((0x12_3000, 4096), (0x60_0000, whole)));
        assert!(taken((0x12_3FE8, 24), (0xFFFE_0000, whole)), "the last places that serve");
        assert!(!taken((0x12_3FF0, 32), (0x60_0000, whole)), "a table across two pages");
        assert!(!taken((0x12_3002, 64), (0x60_0000, whole)), "a table that is not aligned");
        assert!(!taken((0x12_3000, 16), (0x60_0000, whole)), "a table too small for three regions");
        assert!(!taken((0x1_0012_3000, 4096), (0x60_0000, whole)), "a table above 4 GiB");
        assert!(!taken((0x12_3000, 4096), (0x60_0002, whole)), "a buffer that is not aligned");
        assert!(!taken((0x12_3000, 4096), (0x60_0000, whole - 512)), "a buffer too small");
        assert!(!taken((0x12_3000, 4096), (0xFFFF_0000, whole)), "a buffer across 4 GiB");
        assert!(!taken((0x12_3000, 4096), (0x1_0000_0000, whole)), "a buffer above 4 GiB");
    }

    #[test]
    fn each_legacy_channel_has_its_half_of_the_bus_master() {
        let function = Function { bus: 0, device: 1, function: 1 };
        let ports = |interface, bar| {
            Controller::of(function, interface, bar).map(|c| (c.bus_master(PRIMARY), c.bus_master(SECONDARY)))
        };
        // QEMU says 0x80, VirtualBox 0x8A: both channels at the legacy ports.
        for interface in [0x80, 0x8A] {
            assert_eq!(ports(interface, Some(0xD000)), Some((Some(0xD000), Some(0xD008))));
        }
        assert_eq!(ports(0x8F, Some(0xD000)), Some((None, None)), "both channels at ports of their own");
        assert_eq!(ports(0x81, Some(0xD000)), Some((None, Some(0xD008))), "the primary one alone");
        assert_eq!(ports(0x0A, Some(0xD000)), None, "not a bus master");
        assert_eq!(ports(0x80, Some(0)), None, "no port given to the bar");
        assert_eq!(ports(0x80, None), None, "a bar of memory");
    }
}
