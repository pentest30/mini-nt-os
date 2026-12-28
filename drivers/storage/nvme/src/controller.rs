//! The controller: its registers (NVMe 3.1), how it starts and stops (7.6), and
//! one command at a time in one of its two queues.

use hal::disk::{wait_for, Failure, Host};
use hal::mmio::Registers;

use crate::queue::{Command, Queue, DOORBELLS, DO_NOT_RETRY};

pub const CAP: usize = 0x00;
pub const INTMS: usize = 0x0C;
pub const CC: usize = 0x14;
pub const CSTS: usize = 0x1C;
pub const AQA: usize = 0x24;
pub const ASQ: usize = 0x28;
pub const ACQ: usize = 0x30;

/// CC: enabled; a normal shutdown is asked; the sizes of the commands (2^6) and of
/// the answers (2^4). The other fields at 0: pages of 4 KiB, the commands of
/// disks, the queues in turn.
pub const ENABLE: u32 = 1;
pub const SHUTDOWN: u32 = 1 << 14;
const SIZES: u32 = 4 << 20 | 6 << 16;

/// CSTS: ready; it failed; the shutdown is over.
pub const READY: u32 = 1;
pub const FAILED: u32 = 1 << 1;
const SHUTDOWN_STATE: u32 = 0b11 << 2;
pub const SHUT_DOWN: u32 = 0b10 << 2;

/// The entries of a queue: one command at a time does not need more.
pub const ENTRIES: u16 = 8;

/// How long a shutdown may take: the most that Mino gives it.
const SHUTDOWN_MS: u64 = 5_000;
/// How long a controller that no longer answers has to stop: the caller waits.
const LOST_MS: u64 = 1_000;

/// How a command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The controller said no; `true`: the same command may pass.
    Refused(Failure, bool),
    /// The controller no longer answers.
    Lost(Failure),
}

pub struct Controller<R, H> {
    pub registers: R,
    pub host: H,
    /// How long it may take to start or to stop, in milliseconds.
    pub timeout: u64,
}

/// What the controller says of itself in CAP.
pub struct Capabilities {
    pub entries: u16,
    pub stride: usize,
}

impl<R: Registers, H: Host> Controller<R, H> {
    /// Reads what the `bytes` bytes of `registers` can do.
    pub fn new(registers: R, bytes: usize, host: H) -> Result<(Self, Capabilities), Failure> {
        let cap = if bytes >= DOORBELLS { registers.read64(CAP) } else { u64::MAX };
        if cap == u64::MAX {
            return Err("its registers do not answer".into());
        }
        if cap >> 37 & 1 == 0 {
            return Err("it has no commands for a disk".into());
        }
        if cap >> 48 & 0xF != 0 {
            return Err("its pages are larger than 4 KiB".into());
        }
        let stride = 4 << (cap >> 32 & 0xF);
        // The doorbells of two pairs of queues.
        if DOORBELLS + 4 * stride > bytes {
            return Err("its doorbells are outside its registers".into());
        }
        // The size of a queue is given minus one, and is 2 at least.
        let entries = (cap as u16).clamp(1, ENTRIES - 1) + 1;
        let timeout = (cap >> 24 & 0xFF).max(1) * 500;
        Ok((Self { registers, host, timeout }, Capabilities { entries, stride }))
    }

    fn status(&self) -> u32 {
        self.registers.read(CSTS)
    }

    /// It failed, or is no longer there: its registers then read as ones.
    fn is_broken(&self) -> bool {
        self.status() & FAILED != 0
    }

    /// Stops the controller, whatever it was doing, `milliseconds` at most; whether
    /// it did: it then no longer reads nor writes the memory.
    pub fn disable(&self, milliseconds: u64) -> bool {
        let ready = || self.status() & READY != 0;
        let gone = || self.status() == u32::MAX;
        let config = self.registers.read(CC);
        if config & ENABLE != 0 {
            // It must have started before it is stopped (NVMe 3.1.5).
            wait_for(&self.host, milliseconds, || ready() || self.is_broken());
            self.registers.write(CC, config & !(ENABLE | 0b11 << 14));
        }
        wait_for(&self.host, milliseconds, || !ready() || gone()) && !gone()
    }

    /// Starts the controller, stopped, with `admin` as its first queue.
    pub fn enable(&self, admin: &Queue, entries: u16) -> Result<(), Failure> {
        let last = u32::from(entries - 1);
        let [commands, answers] = admin.addresses();
        self.registers.write(INTMS, u32::MAX);
        self.registers.write(AQA, last << 16 | last);
        self.registers.write64(ASQ, commands);
        self.registers.write64(ACQ, answers);
        self.registers.write(CC, SIZES);
        self.registers.write(CC, SIZES | ENABLE);
        wait_for(&self.host, self.timeout, || self.status() & (READY | FAILED) != 0);
        match self.status() {
            status if status & (READY | FAILED) == READY => Ok(()),
            status => Err(Failure { what: "it does not start", status }),
        }
    }

    /// Gives `command` to the controller by `queue`, and waits for its answer,
    /// `milliseconds` at most. After a [`Trouble::Lost`], the controller is
    /// stopped, and takes no other command.
    pub fn run(&self, queue: &mut Queue, command: &Command, milliseconds: u64) -> Result<(), Trouble> {
        let id = queue.push(&self.registers, command);
        wait_for(&self.host, milliseconds, || queue.is_answered() || self.is_broken());
        let what = match queue.pop(&self.registers) {
            Some(answer) if answer.id == id => {
                let failure = Failure { what: "it refused", status: u32::from(answer.status) };
                return match answer.status {
                    0 => Ok(()),
                    status => Err(Trouble::Refused(failure, status & DO_NOT_RETRY == 0)),
                };
            }
            Some(_) => "it answered to another command",
            None if self.is_broken() => "it failed",
            None => "it stopped answering",
        };
        let status = self.status();
        self.disable(LOST_MS);
        Err(Trouble::Lost(Failure { what, status }))
    }

    /// Lets the controller finish its work before the power goes (NVMe 7.6.2).
    pub fn shut_down(&self) -> Result<(), Failure> {
        self.registers.write(CC, self.registers.read(CC) & !(0b11 << 14) | SHUTDOWN);
        if wait_for(&self.host, SHUTDOWN_MS, || self.status() & SHUTDOWN_STATE == SHUT_DOWN) {
            return Ok(());
        }
        Err(Failure { what: "it does not shut down", status: self.status() })
    }
}
