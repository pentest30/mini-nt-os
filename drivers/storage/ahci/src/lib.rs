//! AHCI, the controller of the SATA disks and CD drives of a PC (M9,
//! `docs/compat/m9-disques.md`, `docs/compat/m9-cd.md`), written from public
//! specifications: "Serial ATA Advanced Host Controller Interface", revision 1.3.1
//! (cited as AHCI), "ATA/ATAPI Command Set" (cited as ACS), and ATA/ATAPI-6 for
//! the CD drives.
//!
//! [`bring_up`] takes the controller from the firmware and gives what is plugged
//! into each port: a disk, a [`hal::disk::Drive`], or a CD drive, a
//! [`hal::optical::OpticalDrive`]. Each has one command at a time, in the slot 0 of
//! its port, whose bytes pass through a buffer under 4 GiB; the driver waits for its
//! end by looking at the port. No interrupt.
//!
//! The commands are closed lists. For a disk ([`disk`]): IDENTIFY DEVICE, READ DMA
//! EXT, WRITE DMA EXT and FLUSH CACHE. For a CD drive ([`cd`]): IDENTIFY PACKET
//! DEVICE and packets that only read. Nothing here formats, erases, burns or
//! configures.
//!
//! Not yet: port multipliers, a device plugged in after the start, a disk of
//! 4096-byte logical sectors, a CD drive without DMA.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;

use hal::disk::{wait_for, Failure, Host, BUFFER_ORDER};
use hal::mmio::Registers;
use hal::pci::Function;

pub mod cd;
pub mod disk;
mod engine;
mod identity;
mod port;

#[cfg(test)]
mod fake;

use cd::CdDrive;
use disk::Disk;
use engine::Engine;
use port::Port;

/// The registers of the controller (AHCI 3.1).
const CAP: usize = 0x00;
const GHC: usize = 0x04;
const PI: usize = 0x0C;
const CAP2: usize = 0x24;
const BOHC: usize = 0x28;

/// CAP: the ports wait to be told to spin their disk up.
const STAGGERED: u32 = 1 << 27;
/// GHC: the registers are AHCI's, not those of an IDE controller. The bit that
/// lets the controller interrupt is left at 0.
const AHCI_ENABLE: u32 = 1 << 31;
/// CAP2: the firmware may hold the controller.
const HANDOFF: u32 = 1;
/// BOHC: who holds it, and whether the firmware is still at work.
const FIRMWARE_OWNS: u32 = 1;
const SYSTEM_OWNS: u32 = 1 << 1;
const FIRMWARE_BUSY: u32 = 1 << 4;

/// How long the firmware may take to let go, then to finish (AHCI 10.6.3).
const HANDOFF_MS: u64 = 25;
const FIRMWARE_WORK_MS: u64 = 2_000;

/// What is plugged into a port.
pub enum Device<R, H> {
    Disk(Disk<R, H>),
    CdDrive(CdDrive<R, H>),
}

/// The device of a port, or why what is there is left alone.
pub type Found<R, H> = (u8, Result<Device<R, H>, Failure>);

/// Takes the controller at `place`, whose registers are the `bytes` bytes of
/// `registers`, and gives what is plugged into its ports.
///
/// # Errors
/// A controller that does not answer.
///
/// # IRQL
/// PASSIVE_LEVEL, once per controller. Waits by looking at it: a few seconds per
/// disk that does not come.
pub fn bring_up<R: Registers + Copy, H: Host>(
    registers: R,
    bytes: usize,
    place: Function,
    host: H,
) -> Result<Vec<Found<R, H>>, Failure> {
    if bytes < port::REGISTERS || registers.read(CAP) == u32::MAX {
        return Err("its registers do not answer".into());
    }
    take_from_the_firmware(&registers, &host);
    registers.write(GHC, AHCI_ENABLE);
    let staggered = registers.read(CAP) & STAGGERED != 0;
    let implemented = registers.read(PI);
    let ports = (0..32).filter(|&number| implemented & 1 << number != 0 && port::end(number) <= bytes);
    let found = ports.filter_map(|number| {
        let port = Port::new(registers, number, host);
        port.is_plugged(staggered).then(|| (number, start(port, place)))
    });
    Ok(found.collect())
}

/// Makes `port`, of a controller at `place`, ready, and asks its device what it is.
fn start<R: Registers, H: Host>(mut port: Port<R, H>, place: Function) -> Result<Device<R, H>, Failure> {
    let memory = port.host.memory(0).ok_or("no memory for its commands")?;
    port.prepare(&memory)?;
    match port.signature() {
        disk::DISK => Disk::identify(Engine::start(port, memory, BUFFER_ORDER)?, place).map(Device::Disk),
        cd::PACKET_DEVICE => {
            CdDrive::identify(Engine::start(port, memory, cd::BUFFER_ORDER)?, place).map(Device::CdDrive)
        }
        status => Err(Failure { what: "not a disk", status }),
    }
}

/// A firmware that holds the controller lets go when asked (AHCI 10.6.3), or
/// loses it when its time is over.
fn take_from_the_firmware(registers: &impl Registers, host: &impl Host) {
    if registers.read(CAP2) & HANDOFF == 0 {
        return;
    }
    registers.write(BOHC, registers.read(BOHC) | SYSTEM_OWNS);
    let free = || registers.read(BOHC) & FIRMWARE_OWNS == 0;
    if !wait_for(host, HANDOFF_MS, free) && registers.read(BOHC) & FIRMWARE_BUSY != 0 {
        wait_for(host, FIRMWARE_WORK_MS, free);
    }
}
