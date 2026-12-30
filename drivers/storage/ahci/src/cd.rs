//! The CD drive of a port, and all that Mino asks of it: IDENTIFY PACKET DEVICE
//! once, then the packets of [`hal::optical::Command`], a closed list that writes
//! nothing, and REQUEST SENSE after each refusal.
//!
//! The PACKET command is that of ATA/ATAPI-6 (T13/1410D, revision 3a: 8.23, and
//! 8.16 for the identity); the controller takes the packet in the table of the
//! command and gives it when the drive asks (AHCI 4.2.3.2, 5.6.2.4, 5.6.3.4).
//!
//! The sectors come by DMA: AHCI discourages the PIO of long answers, of which a
//! controller may only know the first block (5.6.3). The short ones, of a block,
//! come by PIO, which every drive has.
//!
//! A drive that stops answering, as before a scratched disc, is taken again at the
//! next command ([`Engine::revive`]). A drive says once that its disc has changed: a
//! reset may make it forget, and an answer that was lost may have said it. The driver
//! then says it in its place ([`Engine::in_doubt`]), and Io verifies the disc
//! (`io_manager::optical`).

use alloc::string::String;
use core::{fmt, mem};

use hal::disk::{Failure, Host, SECTOR_BYTES as BLOCK};
use hal::mmio::Registers;
use hal::optical::{
    self, OpticalDrive, Refusal, Sense, MOST_SECTORS, PACKET_BYTES, REQUEST_SENSE, SECTOR_BYTES, SENSE_BYTES,
};
use hal::pci::Function;
use hal::sync::KSpinLock;

use crate::engine::Engine;
use crate::identity::CdIdentity;
use crate::port::{Command, Request, Trouble};

pub(crate) const IDENTIFY_PACKET: u8 = 0xA1;

/// The signature of a device that takes packets.
pub(crate) const PACKET_DEVICE: u32 = 0xEB14_0101;

/// The order of the block of memory that holds the longest answer.
pub(crate) const BUFFER_ORDER: usize = 4;
const _: () = assert!(4096 << BUFFER_ORDER == MOST_SECTORS * SECTOR_BYTES);

/// The features of a PACKET whose bytes come by DMA; and, for a drive that wants to
/// be told, that they come from it (DMADIR, ATA/ATAPI-7 volume 1, 6.25.4).
pub(crate) const BY_DMA: u8 = 1;
pub(crate) const FROM_THE_DRIVE: u8 = 1 << 2;

/// What a drive says of a reset (MMC-6 table F.1), or the driver in its place: the
/// disc is to be verified.
const MAY_HAVE_CHANGED: Sense = Sense { key: 6, code: 0x29, qualifier: 0 };

/// How long a drive may take to answer, as for `hal::ata::PacketDrive`.
const ANSWER_MS: u64 = 10_000;

pub struct CdDrive<R, H> {
    place: Function,
    model: String,
    /// The features of a PACKET that reads sectors.
    by_dma: u8,
    /// Orders the commands, and the use of the memory.
    engine: KSpinLock<Engine<R, H>>,
    number: u8,
}

impl<R: Registers, H: Host> CdDrive<R, H> {
    /// Asks the device of `engine`, on a controller at `place`, what it is.
    pub(crate) fn identify(mut engine: Engine<R, H>, place: Function) -> Result<Self, Failure> {
        let request = Request::Ata { code: IDENTIFY_PACKET, lba: 0, sectors: 0, to_device: false };
        let mut data = [0; BLOCK];
        engine.run(&Command { request, bytes: data.len(), milliseconds: ANSWER_MS }).map_err(Trouble::failure)?;
        engine.buffer.copy_out(0, &mut data);
        let CdIdentity { model, wants_direction } = CdIdentity::read(&data)?;
        let by_dma = if wants_direction { BY_DMA | FROM_THE_DRIVE } else { BY_DMA };
        let number = engine.port.number;
        Ok(Self { place, model, by_dma, engine: KSpinLock::new(engine), number })
    }

    /// Its name, as it gives it.
    pub fn model(&self) -> &str {
        &self.model
    }
}

impl<R: Registers, H: Host> Engine<R, H> {
    /// Gives `packet` to the drive, which answers `bytes` bytes at most, by PIO without
    /// `features`; how many came.
    fn exchange(&mut self, packet: [u8; PACKET_BYTES], bytes: usize, features: u8) -> Result<usize, Trouble> {
        self.run(&Command { request: Request::Packet { packet, features }, bytes, milliseconds: ANSWER_MS })
    }

    /// Asks `command` of the drive, whose answer goes to `out`, but if the disc is in
    /// doubt after it; `by_dma`: the features of a PACKET that reads sectors.
    fn ask(&mut self, command: optical::Command, by_dma: u8, out: &mut [u8]) -> Result<(), Refusal> {
        let features = if matches!(command, optical::Command::Read { .. }) { by_dma } else { 0 };
        match self.exchange(command.packet(), out.len(), features) {
            Err(Trouble::Link(failure) | Trouble::Lost(failure)) => Err(Refusal::Failed(failure)),
            // Whatever it says, its caller has the disc verified first.
            _ if self.in_doubt => Ok(()),
            Ok(came) if came == out.len() => {
                self.buffer.copy_out(0, out);
                Ok(())
            }
            Ok(came) => Err(Refusal::Failed(Failure { what: "a short answer", status: came as u32 })),
            Err(Trouble::Refused(_)) => Err(self.reason()),
        }
    }

    /// Why the drive refused the command that it was just given.
    fn reason(&mut self) -> Refusal {
        let mut data = [0; SENSE_BYTES];
        match self.exchange(REQUEST_SENSE, data.len(), 0) {
            Ok(came) => {
                self.buffer.copy_out(0, &mut data[..came.min(SENSE_BYTES)]);
                Sense::parse(&data).map_or(Refusal::Failed("a refusal without a reason".into()), Refusal::Sense)
            }
            Err(Trouble::Refused(_)) => Refusal::Failed("the reason of a refusal, refused".into()),
            Err(trouble) => Refusal::Failed(trouble.failure()),
        }
    }
}

impl<R, H> fmt::Display for CdDrive<R, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ATAPI, AHCI {} port {}", self.place, self.number)
    }
}

impl<R: Registers + Send + Sync, H: Host> OpticalDrive for CdDrive<R, H> {
    fn run(&self, command: optical::Command, out: &mut [u8]) -> Result<(), Refusal> {
        if out.len() != command.answer() || out.len() > MOST_SECTORS * SECTOR_BYTES {
            return Err(Refusal::Failed("a buffer of the wrong size".into()));
        }
        let mut engine = self.engine.lock();
        engine.revive(PACKET_DEVICE).map_err(Refusal::Failed)?;
        let result = if engine.in_doubt { Ok(()) } else { engine.ask(command, self.by_dma, out) };
        match result {
            Err(Refusal::Failed(_)) => result,
            _ if mem::take(&mut engine.in_doubt) => Err(Refusal::Sense(MAY_HAVE_CHANGED)),
            _ => result,
        }
    }
}

#[cfg(test)]
mod tests;
