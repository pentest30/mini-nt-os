//! The disk of a port, and all that Mino asks of it.

use alloc::string::String;
use core::fmt;

use hal::disk::{takes, Drive, Failure, Host, SECTOR_BYTES};
use hal::mmio::Registers;
use hal::pci::Function;
use hal::sync::KSpinLock;

use crate::engine::Engine;
use crate::identity::Identity;
use crate::port::{Command, Request, Trouble};

/// The commands (ACS). No other is ever given to a disk.
pub(crate) const IDENTIFY: u8 = 0xEC;
pub(crate) const READ_DMA_EXT: u8 = 0x25;
pub(crate) const WRITE_DMA_EXT: u8 = 0x35;
pub(crate) const FLUSH_CACHE: u8 = 0xE7;
pub(crate) const FLUSH_CACHE_EXT: u8 = 0xEA;

/// The signature of a disk.
pub(crate) const DISK: u32 = 0x0000_0101;

/// How long a disk may take to say what it is; to read, write, or empty its
/// cache, as for `hal::ata`.
const IDENTIFY_MS: u64 = 5_000;
const TRANSFER_MS: u64 = 10_000;
const FLUSH_MS: u64 = 30_000;

pub struct Disk<R, H> {
    place: Function,
    sectors: u64,
    model: String,
    flush: u8,
    /// Orders the commands, and the use of the memory.
    engine: KSpinLock<Engine<R, H>>,
    number: u8,
}

impl<R: Registers, H: Host> Disk<R, H> {
    /// Asks the disk of `engine`, on a controller at `place`, what it is.
    pub(crate) fn identify(mut engine: Engine<R, H>, place: Function) -> Result<Self, Failure> {
        let request = Request::Ata { code: IDENTIFY, lba: 0, sectors: 0, to_device: false };
        let mut data = [0; SECTOR_BYTES];
        engine.finish(Command { request, bytes: data.len(), milliseconds: IDENTIFY_MS })?;
        engine.buffer.copy_out(0, &mut data);
        let Identity { sectors, model, flushes_ext } = Identity::read(&data)?;
        let flush = if flushes_ext { FLUSH_CACHE_EXT } else { FLUSH_CACHE };
        let number = engine.port.number;
        Ok(Self { place, sectors, model, flush, engine: KSpinLock::new(engine), number })
    }

    /// Its name, as it gives it.
    pub fn model(&self) -> &str {
        &self.model
    }

    fn transfer(code: u8, lba: u64, bytes: usize) -> Command {
        let sectors = (bytes / SECTOR_BYTES) as u16;
        let request = Request::Ata { code, lba, sectors, to_device: code == WRITE_DMA_EXT };
        Command { request, bytes, milliseconds: TRANSFER_MS }
    }
}

impl<R: Registers, H: Host> Engine<R, H> {
    /// Puts `data` in the buffer, for a write. Not for a disk that is lost: its port
    /// could write them where the command that it still has goes.
    fn fill(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.check()?;
        self.buffer.copy_in(0, data);
        Ok(())
    }

    fn finish(&mut self, command: Command) -> Result<(), Failure> {
        self.run(&command).map(|_| ()).map_err(Trouble::failure)
    }
}

impl<R, H> fmt::Display for Disk<R, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AHCI {} port {}", self.place, self.number)
    }
}

impl<R: Registers + Send + Sync, H: Host> Drive for Disk<R, H> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), Failure> {
        if !takes(lba, out.len(), self.sectors) {
            return Err("a request outside the disk".into());
        }
        let mut engine = self.engine.lock();
        engine.finish(Self::transfer(READ_DMA_EXT, lba, out.len()))?;
        engine.buffer.copy_out(0, out);
        Ok(())
    }

    fn write(&self, lba: u64, data: &[u8]) -> Result<(), Failure> {
        if !takes(lba, data.len(), self.sectors) {
            return Err("a request outside the disk".into());
        }
        let mut engine = self.engine.lock();
        engine.fill(data)?;
        engine.finish(Self::transfer(WRITE_DMA_EXT, lba, data.len()))
    }

    fn flush(&self) -> Result<(), Failure> {
        let request = Request::Ata { code: self.flush, lba: 0, sectors: 0, to_device: false };
        self.engine.lock().finish(Command { request, bytes: 0, milliseconds: FLUSH_MS })
    }
}

#[cfg(test)]
mod tests;
