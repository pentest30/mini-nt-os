//! The disk of a controller, and all that Mino asks of it.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use hal::disk::{takes, Drive, Failure, Host, BUFFER_ORDER, SECTOR_BYTES};
use hal::dma::Dma;
use hal::mmio::Registers;
use hal::pci::Function;
use hal::sync::KSpinLock;

use crate::controller::{Controller, Trouble};
use crate::identity::{self, Identity};
use crate::queue::{Command, Queue};

/// The commands of the admin queue (NVMe 5). No other is ever given.
pub(crate) const CREATE_COMMANDS: u8 = 0x01;
pub(crate) const CREATE_ANSWERS: u8 = 0x05;
pub(crate) const IDENTIFY: u8 = 0x06;
pub(crate) const SET_FEATURES: u8 = 0x09;
/// Those of the queue of the sectors (6).
pub(crate) const FLUSH: u8 = 0x00;
pub(crate) const WRITE: u8 = 0x01;
pub(crate) const READ: u8 = 0x02;

/// Identify: a namespace, or the controller.
const NAMESPACE: u32 = 0;
const CONTROLLER: u32 = 1;
/// Set Features: the only feature that Mino sets, the number of queues: here one
/// for the commands and one for the answers, counted from 0.
pub(crate) const NUMBER_OF_QUEUES: u32 = 7;
/// The number of the queue of the sectors; it is contiguous.
const SECTORS: u32 = 1;
const CONTIGUOUS: u32 = 1;

const PAGE: usize = 4096;
/// The numbers of namespaces that Mino tries: a PC's disk has one.
const MOST_NAMESPACES: u32 = 16;

/// How long the controller may take for a command of its own; to read or write; to
/// empty its cache: as for `hal::ata`.
const ADMIN_MS: u64 = 5_000;
const TRANSFER_MS: u64 = 10_000;
const FLUSH_MS: u64 = 30_000;

pub struct Disk<R, H> {
    place: Function,
    namespace: u32,
    sectors: u64,
    model: String,
    /// The most bytes of a command.
    most_bytes: usize,
    /// How long the shutdown may take.
    shutdown_ms: u64,
    /// Orders the commands, and the use of the memory.
    engine: KSpinLock<Engine<R, H>>,
}

struct Engine<R, H> {
    controller: Controller<R, H>,
    admin: Queue,
    sectors: Queue,
    /// The sectors of a command, and the list of the pages after its first.
    buffer: Dma,
    list: Dma,
    /// Why the disk takes no more commands.
    lost: Option<Failure>,
}

impl<R: Registers, H: Host> Disk<R, H> {
    /// Starts the controller at `place`, whose registers are the `bytes` bytes of
    /// `registers`, and takes its first namespace that has sectors.
    ///
    /// # Errors
    /// A controller that does not start, or a disk that Mino does not know how to
    /// read.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, once per controller. Waits by looking at it.
    pub fn bring_up(registers: R, bytes: usize, place: Function, host: H) -> Result<Self, Failure> {
        let (controller, capabilities) = Controller::new(registers, bytes, host)?;
        if !controller.disable(controller.timeout) {
            return Err("it does not stop".into());
        }
        let memory = |order| host.memory(order).ok_or(Failure::from("no memory for it"));
        let (entries, stride) = (capabilities.entries, capabilities.stride);
        let queue = |number| Ok::<_, Failure>(Queue::new(number, stride, entries, memory(0)?, memory(0)?));
        let (admin, sectors) = (queue(0)?, queue(SECTORS as usize)?);
        let (buffer, list) = (memory(BUFFER_ORDER)?, memory(0)?);
        for (index, page) in (1..buffer.bytes / PAGE).enumerate() {
            let address = buffer.physical + (page * PAGE) as u64;
            list.write32(8 * index, address as u32);
            list.write32(8 * index + 4, (address >> 32) as u32);
        }
        let started = controller.enable(&admin, entries);
        let mut engine = Engine { controller, admin, sectors, buffer, list, lost: None };
        match started.and_then(|()| engine.identify(entries)) {
            Ok((identity, namespace, sectors)) => Ok(Self {
                place,
                namespace,
                sectors,
                most_bytes: identity.most_bytes.unwrap_or(buffer.bytes).min(buffer.bytes),
                shutdown_ms: identity.shutdown_ms,
                model: identity.model,
                engine: KSpinLock::new(engine),
            }),
            // Nobody will use it: it stops reading and writing the memory.
            Err(failure) => {
                engine.controller.disable(engine.controller.timeout);
                Err(failure)
            }
        }
    }

    /// Its name, as it gives it.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The command that reads or writes `bytes` from `lba`, by the buffer.
    fn transfer(&self, engine: &Engine<R, H>, code: u8, lba: u64, bytes: usize) -> Command {
        let count = (bytes / SECTOR_BYTES) as u32;
        let words = [lba as u32, (lba >> 32) as u32, count - 1];
        Command { code, namespace: self.namespace, pages: engine.pages(bytes), words }
    }

    /// The parts of a request of `bytes` from `lba`: where each begins, on the disk
    /// and in the request, and its size.
    fn parts(&self, lba: u64, bytes: usize) -> impl Iterator<Item = (u64, usize, usize)> {
        let most = self.most_bytes;
        (0..bytes).step_by(most).map(move |at| (lba + (at / SECTOR_BYTES) as u64, at, most.min(bytes - at)))
    }
}

impl<R: Registers, H: Host> Engine<R, H> {
    /// The two addresses of `bytes` of the buffer (NVMe 4.3): the first page, then
    /// the second, or the list of the others.
    fn pages(&self, bytes: usize) -> [u64; 2] {
        let first = self.buffer.physical;
        let second = match bytes.div_ceil(PAGE) {
            0 | 1 => 0,
            2 => first + PAGE as u64,
            _ => self.list.physical,
        };
        [first, second]
    }

    /// Creates the queue of the sectors, and finds the first namespace that has
    /// some: the controller's identity, the namespace's number and its sectors.
    fn identify(&mut self, entries: u16) -> Result<(Identity, u32, u64), Failure> {
        let identity = Identity::read(&self.ask(0, CONTROLLER)?);
        self.admin(Command { code: SET_FEATURES, words: [NUMBER_OF_QUEUES, 0, 0], ..Command::default() })?;
        let [commands, answers] = self.sectors.addresses();
        let size = u32::from(entries - 1) << 16 | SECTORS;
        let create = |code, page, how| Command { code, pages: [page, 0], words: [size, how, 0], ..Command::default() };
        self.admin(create(CREATE_ANSWERS, answers, CONTIGUOUS))?;
        self.admin(create(CREATE_COMMANDS, commands, SECTORS << 16 | CONTIGUOUS))?;
        for namespace in 1..=identity.namespaces.min(MOST_NAMESPACES) {
            if let Some(sectors) = identity::sectors(&self.ask(namespace, NAMESPACE)?)? {
                return Ok((identity, namespace, sectors));
            }
        }
        Err("it has no namespace".into())
    }

    fn ask(&mut self, namespace: u32, what: u32) -> Result<Vec<u8>, Failure> {
        let pages = self.pages(identity::BYTES);
        self.admin(Command { code: IDENTIFY, namespace, pages, words: [what, 0, 0] })?;
        let mut data = vec![0; identity::BYTES];
        self.buffer.copy_out(0, &mut data);
        Ok(data)
    }

    fn admin(&mut self, command: Command) -> Result<(), Failure> {
        self.controller.run(&mut self.admin, &command, ADMIN_MS).map_err(|trouble| match trouble {
            Trouble::Refused(failure, _) | Trouble::Lost(failure) => failure,
        })
    }

    /// Whether the disk still takes commands. Of one that is lost, the controller
    /// may not have stopped: the memory that it reads must no longer change.
    fn check(&self) -> Result<(), Failure> {
        self.lost.map_or(Ok(()), Err)
    }

    /// Puts `data` in the buffer, for a write. Not for a disk that is lost: its
    /// controller could write them where the command that it still has goes.
    fn fill(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.check()?;
        self.buffer.copy_in(0, data);
        Ok(())
    }

    /// A command that the controller says may pass is given once more.
    fn run(&mut self, command: &Command, milliseconds: u64) -> Result<(), Failure> {
        self.check()?;
        let mut result = self.controller.run(&mut self.sectors, command, milliseconds);
        if let Err(Trouble::Refused(_, true)) = result {
            result = self.controller.run(&mut self.sectors, command, milliseconds);
        }
        result.map_err(|trouble| match trouble {
            Trouble::Refused(failure, _) => failure,
            Trouble::Lost(failure) => *self.lost.insert(failure),
        })
    }
}

impl<R, H> fmt::Display for Disk<R, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NVMe {} namespace {}", self.place, self.namespace)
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
        for (lba, at, bytes) in self.parts(lba, out.len()) {
            let command = self.transfer(&engine, READ, lba, bytes);
            engine.run(&command, TRANSFER_MS)?;
            engine.buffer.copy_out(0, &mut out[at..at + bytes]);
        }
        Ok(())
    }

    fn write(&self, lba: u64, data: &[u8]) -> Result<(), Failure> {
        if !takes(lba, data.len(), self.sectors) {
            return Err("a request outside the disk".into());
        }
        let mut engine = self.engine.lock();
        for (lba, at, bytes) in self.parts(lba, data.len()) {
            engine.fill(&data[at..at + bytes])?;
            let command = self.transfer(&engine, WRITE, lba, bytes);
            engine.run(&command, TRANSFER_MS)?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Failure> {
        let command = Command { code: FLUSH, namespace: self.namespace, ..Command::default() };
        self.engine.lock().run(&command, FLUSH_MS)
    }

    fn shut_down(&self) -> Result<(), Failure> {
        let mut engine = self.engine.lock();
        engine.check()?;
        engine.lost = Some("it was shut down".into());
        engine.controller.shut_down(self.shutdown_ms)
    }
}

#[cfg(test)]
mod tests;
