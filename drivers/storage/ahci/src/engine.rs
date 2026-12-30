//! What a disk and a CD drive have in common: a port that runs one command at a
//! time, and the memory that the controller reads and writes for it.

use hal::disk::{Failure, Host};
use hal::dma::Dma;
use hal::mmio::Registers;

use crate::port::{Command, Port, Trouble};

pub(crate) struct Engine<R, H> {
    pub port: Port<R, H>,
    memory: Dma,
    pub buffer: Dma,
    state: State,
    /// An answer was lost, or the device reset, since this was last set back to
    /// `false`: what the device had to say then, it may not say again.
    pub in_doubt: bool,
}

/// Whether the device takes commands.
#[derive(Clone, Copy)]
enum State {
    Running,
    /// It stopped answering, or was unplugged.
    Lost(Failure),
    /// So it did, and a reset did not bring it back.
    Dead(Failure),
}

impl<R: Registers, H: Host> Engine<R, H> {
    /// Lets the commands run on `port`, prepared with `memory`; their bytes pass
    /// through a buffer of 2^`order` pages.
    pub fn start(port: Port<R, H>, memory: Dma, order: usize) -> Result<Self, Failure> {
        let buffer = port.host.memory(order).ok_or("no memory for its sectors")?;
        port.start();
        Ok(Self { port, memory, buffer, state: State::Running, in_doubt: false })
    }

    /// Whether the device still takes commands. Of one that is lost, the port may not
    /// have stopped: the memory that it uses must no longer change.
    pub fn check(&self) -> Result<(), Failure> {
        match self.state {
            State::Running => Ok(()),
            State::Lost(failure) | State::Dead(failure) => Err(failure),
        }
    }

    /// Makes a device that is lost take commands again, as `signature` says what it
    /// is: its port is stopped, and the device reset if it is still at work, so that
    /// nothing of the lost command can reach the memory any more. One that was
    /// unplugged is not waited for; one that does not come back is not tried again.
    ///
    /// For a device that Mino only reads: of a disk, a write may have been lost.
    pub fn revive(&mut self, signature: u32) -> Result<(), Failure> {
        let State::Lost(failure) = self.state else { return self.check() };
        if !self.port.is_plugged(false) {
            return Err(failure);
        }
        if self.port.prepare(&self.memory).is_err() || self.port.signature() != signature {
            self.state = State::Dead(failure);
            return Err(failure);
        }
        self.port.start();
        self.state = State::Running;
        Ok(())
    }

    /// Runs `command`, and gives the bytes that passed; one whose link failed is
    /// given once more.
    pub fn run(&mut self, command: &Command) -> Result<usize, Trouble> {
        self.check().map_err(Trouble::Lost)?;
        self.port.was_reset = false;
        let mut result = self.port.run(command, &self.memory, &self.buffer);
        if let Err(Trouble::Link(_)) = result {
            self.in_doubt = true;
            result = self.port.run(command, &self.memory, &self.buffer);
        }
        if let Err(Trouble::Lost(failure)) = result {
            self.state = State::Lost(failure);
            self.in_doubt = true;
        }
        self.in_doubt |= self.port.was_reset;
        result
    }
}
