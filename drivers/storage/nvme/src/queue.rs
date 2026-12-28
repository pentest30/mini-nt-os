//! A pair of queues in memory (NVMe 4): the driver writes commands in one, the
//! controller writes answers in the other, each after the last. A doorbell
//! register says how far each side went.

use core::sync::atomic::{fence, Ordering};

use hal::dma::Dma;
use hal::mmio::Registers;

pub const COMMAND_BYTES: usize = 64;
pub const ANSWER_BYTES: usize = 16;
/// Where the doorbells begin (NVMe 3.1.25).
pub const DOORBELLS: usize = 0x1000;

/// A command (NVMe 4.2): the words that Mino fills in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Command {
    pub code: u8,
    pub namespace: u32,
    /// The first page of the data, then the second one or the list of the others.
    pub pages: [u64; 2],
    /// The words 10, 11 and 12.
    pub words: [u32; 3],
}

/// An answer whose turn has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub id: u16,
    /// 0: done. The status code, its type from the bit 8, and the bit 14 for a
    /// command that would fail again (4.6.1).
    pub status: u16,
}

/// The status of a command that would fail again.
pub const DO_NOT_RETRY: u16 = 1 << 14;

pub struct Queue {
    commands: Dma,
    answers: Dma,
    entries: u16,
    /// The doorbells of the commands and of the answers.
    doorbells: [usize; 2],
    /// Where the next command and the next answer go.
    tail: u16,
    head: u16,
    /// The phase of a new answer: it changes at each turn of the queue.
    phase: u32,
    last_id: u16,
}

impl Queue {
    /// The queue `number` of a controller whose doorbells are `stride` bytes apart,
    /// in two zeroed pages.
    pub fn new(number: usize, stride: usize, entries: u16, commands: Dma, answers: Dma) -> Self {
        let doorbells = [2 * number, 2 * number + 1].map(|index| DOORBELLS + index * stride);
        Self { commands, answers, entries, doorbells, tail: 0, head: 0, phase: 1, last_id: 0 }
    }

    /// The physical addresses of the commands and of the answers.
    pub fn addresses(&self) -> [u64; 2] {
        [self.commands.physical, self.answers.physical]
    }

    /// Gives `command` to the controller; its number.
    pub fn push(&mut self, registers: &impl Registers, command: &Command) -> u16 {
        self.last_id = self.last_id.wrapping_add(1);
        let [first, second] = command.pages;
        let [w10, w11, w12] = command.words;
        let head = u32::from(command.code) | u32::from(self.last_id) << 16;
        let (low, high) = (|address: u64| address as u32, |address: u64| (address >> 32) as u32);
        let data = [low(first), high(first), low(second), high(second)];
        let words = [head, command.namespace, 0, 0, 0, 0].into_iter().chain(data).chain([w10, w11, w12, 0, 0, 0]);
        let at = usize::from(self.tail) * COMMAND_BYTES;
        (at..).step_by(4).zip(words).for_each(|(at, word)| self.commands.write32(at, word));
        self.tail = (self.tail + 1) % self.entries;
        // The controller reads the command, and the data of a write, from here on.
        fence(Ordering::SeqCst);
        registers.write(self.doorbells[0], u32::from(self.tail));
        self.last_id
    }

    /// Whether the next answer came.
    pub fn is_answered(&self) -> bool {
        self.answers.read32(usize::from(self.head) * ANSWER_BYTES + 12) >> 16 & 1 == self.phase
    }

    /// Takes the next answer, if it came.
    pub fn pop(&mut self, registers: &impl Registers) -> Option<Answer> {
        if !self.is_answered() {
            return None;
        }
        // Its other words, and the data of a read, are read after its phase.
        fence(Ordering::SeqCst);
        let last = self.answers.read32(usize::from(self.head) * ANSWER_BYTES + 12);
        self.head += 1;
        if self.head == self.entries {
            self.head = 0;
            self.phase ^= 1;
        }
        registers.write(self.doorbells[1], u32::from(self.head));
        Some(Answer { id: last as u16, status: (last >> 17) as u16 })
    }
}
