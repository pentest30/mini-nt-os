//! The disk of a port, and all that Mino asks of it.

use alloc::string::String;
use core::fmt;

use hal::disk::{takes, Drive, Failure, Host, BUFFER_ORDER, SECTOR_BYTES};
use hal::dma::Dma;
use hal::mmio::Registers;
use hal::pci::Function;
use hal::sync::KSpinLock;

use crate::identity::Identity;
use crate::port::{Command, Port, Trouble, SIG};

/// The commands (ACS). No other is ever given to a disk.
pub(crate) const IDENTIFY: u8 = 0xEC;
pub(crate) const READ_DMA_EXT: u8 = 0x25;
pub(crate) const WRITE_DMA_EXT: u8 = 0x35;
pub(crate) const FLUSH_CACHE: u8 = 0xE7;
pub(crate) const FLUSH_CACHE_EXT: u8 = 0xEA;

/// The signature of a disk; that of a CD drive.
pub(crate) const DISK: u32 = 0x0000_0101;
const CD_DRIVE: u32 = 0xEB14_0101;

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

struct Engine<R, H> {
    port: Port<R, H>,
    memory: Dma,
    buffer: Dma,
    /// Why the disk takes no more commands.
    lost: Option<Failure>,
}

impl<R: Registers, H: Host> Disk<R, H> {
    /// Makes the port of a controller at `place` ready, and asks the disk what it is.
    pub(crate) fn start(port: Port<R, H>, place: Function) -> Result<Self, Failure> {
        let memory = port.host.memory(0).ok_or("no memory for its commands")?;
        port.prepare(&memory)?;
        match port.read(SIG) {
            DISK => {}
            CD_DRIVE => return Err("a CD drive".into()),
            status => return Err(Failure { what: "not a disk", status }),
        }
        let buffer = port.host.memory(BUFFER_ORDER).ok_or("no memory for its sectors")?;
        port.start();
        let number = port.number;
        let mut engine = Engine { port, memory, buffer, lost: None };
        let mut data = [0; SECTOR_BYTES];
        let (bytes, milliseconds) = (data.len(), IDENTIFY_MS);
        engine.run(Command { code: IDENTIFY, lba: 0, sectors: 0, bytes, to_device: false, milliseconds })?;
        engine.buffer.copy_out(0, &mut data);
        let Identity { sectors, model, flushes_ext } = Identity::read(&data)?;
        let flush = if flushes_ext { FLUSH_CACHE_EXT } else { FLUSH_CACHE };
        Ok(Self { place, sectors, model, flush, engine: KSpinLock::new(engine), number })
    }

    /// Its name, as it gives it.
    pub fn model(&self) -> &str {
        &self.model
    }

    fn transfer(code: u8, lba: u64, bytes: usize) -> Command {
        let sectors = (bytes / SECTOR_BYTES) as u16;
        Command { code, lba, sectors, bytes, to_device: code == WRITE_DMA_EXT, milliseconds: TRANSFER_MS }
    }
}

impl<R: Registers, H: Host> Engine<R, H> {
    /// Whether the disk still takes commands. Of one that is lost, the port may not
    /// have stopped: the memory that it reads must no longer change.
    fn check(&self) -> Result<(), Failure> {
        self.lost.map_or(Ok(()), Err)
    }

    /// Puts `data` in the buffer, for a write. Not for a disk that is lost: its port
    /// could write them where the command that it still has goes.
    fn fill(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.check()?;
        self.buffer.copy_in(0, data);
        Ok(())
    }

    /// A command whose link failed is given once more.
    fn run(&mut self, command: Command) -> Result<(), Failure> {
        self.check()?;
        let mut result = self.port.run(&command, &self.memory, &self.buffer);
        if let Err(Trouble::Link(_)) = result {
            result = self.port.run(&command, &self.memory, &self.buffer);
        }
        result.map_err(|trouble| match trouble {
            Trouble::Refused(failure) | Trouble::Link(failure) => failure,
            Trouble::Lost(failure) => *self.lost.insert(failure),
        })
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
        engine.run(Self::transfer(READ_DMA_EXT, lba, out.len()))?;
        engine.buffer.copy_out(0, out);
        Ok(())
    }

    fn write(&self, lba: u64, data: &[u8]) -> Result<(), Failure> {
        if !takes(lba, data.len(), self.sectors) {
            return Err("a request outside the disk".into());
        }
        let mut engine = self.engine.lock();
        engine.fill(data)?;
        engine.run(Self::transfer(WRITE_DMA_EXT, lba, data.len()))
    }

    fn flush(&self) -> Result<(), Failure> {
        let (code, milliseconds) = (self.flush, FLUSH_MS);
        self.engine.lock().run(Command { code, lba: 0, sectors: 0, bytes: 0, to_device: false, milliseconds })
    }
}

#[cfg(test)]
mod tests;
