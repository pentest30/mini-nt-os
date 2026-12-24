//! La file de commandes (FIFO) : un anneau de mots dans la mémoire de la
//! carte (sa barre 2), précédé de ses registres. Le pilote y met les
//! commandes 2D et les barrières, puis sonne ([`Fifo::ring`]) ; la carte
//! avance sa position (STOP) à mesure qu'elle les traite. Les commandes 3D
//! passent par les tampons de commandes (`command_buffer`), mais la carte ne
//! traite rien tant que la file n'est pas posée.
//!
//! # IRQL
//! Tout niveau, un seul appelant à la fois ; les attentes tournent, et ne se
//! font donc qu'à PASSIVE_LEVEL.

use crate::memory::{Memory, PAGE_SIZE};
use crate::registers::{Ports, Registers};
use crate::vmware::*;
use crate::{wait_until, Clock, Error};

/// The card's command FIFO.
pub struct Fifo {
    memory: Memory,
    /// The bounds of the commands, in words.
    first: usize,
    end: usize,
    next: usize,
    fences: bool,
    last_fence: u32,
}

impl Fifo {
    /// Lays out an empty FIFO in the card's memory: its `registers` first
    /// words are registers, the commands start on the next page.
    pub fn new(mut memory: Memory, registers: u32, extended: bool) -> Result<Self, Error> {
        let first = (registers as usize * 4).next_multiple_of(PAGE_SIZE) / 4;
        let end = memory.words();
        // The card wants 10 KiB of commands at least.
        if first + 10 * 1024 / 4 > end {
            return Err(Error::FifoTooSmall);
        }
        let fences = extended && memory.read(FIFO_CAPABILITIES) & FIFO_CAP_FENCE != 0;
        memory.write(FIFO_MIN, first as u32 * 4);
        memory.write(FIFO_MAX, end as u32 * 4);
        memory.write(FIFO_NEXT_CMD, first as u32 * 4);
        memory.write(FIFO_STOP, first as u32 * 4);
        if fences {
            memory.write(FIFO_FENCE, 0);
        }
        Ok(Self { memory, first, end, next: first, fences, last_fence: 0 })
    }

    /// The FIFO's memory, once the card no longer uses it.
    pub fn release(self) -> Memory {
        self.memory
    }

    /// Does the card write the fences it passes?
    pub fn has_fences(&self) -> bool {
        self.fences
    }

    /// The words free in the ring; one always stays free, a full ring would
    /// look empty.
    fn free(&self) -> usize {
        let stop = self.memory.read(FIFO_STOP) as usize / 4;
        // A position the card never gives: no room rather than a wrong count.
        if !(self.first..self.end).contains(&stop) {
            return 0;
        }
        let used = if self.next >= stop { self.next - stop } else { self.end - self.first - (stop - self.next) };
        self.end - self.first - used - 1
    }

    /// Puts a command in the ring, whole.
    pub fn push(&mut self, words: &[u32]) -> Result<(), Error> {
        if words.len() > self.free() {
            return Err(Error::FifoFull);
        }
        for &word in words {
            self.memory.write(self.next, word);
            self.next = if self.next + 1 == self.end { self.first } else { self.next + 1 };
        }
        // Volatile writes, in order on x86: the commands before the position.
        self.memory.write(FIFO_NEXT_CMD, self.next as u32 * 4);
        Ok(())
    }

    /// Puts a new fence in the ring and returns its number.
    pub fn push_fence(&mut self) -> Result<u32, Error> {
        if !self.fences {
            return Err(Error::NoFence);
        }
        let fence = next_fence(self.last_fence);
        self.push(&[CMD_FENCE, fence])?;
        self.last_fence = fence;
        Ok(fence)
    }

    /// Has the card passed `fence`?
    pub fn passed(&self, fence: u32) -> bool {
        fence_passed(self.memory.read(FIFO_FENCE), fence)
    }

    /// Tells the card that the ring has commands.
    pub fn ring<P: Ports>(&self, registers: &mut Registers<P>) {
        registers.write(REG_SYNC, 1);
    }

    /// Waits until the card has passed `fence`, at most `timeout` (100 ns).
    pub fn wait_fence(&self, fence: u32, clock: Clock, timeout: u64) -> Result<(), Error> {
        wait_until(clock, timeout, || self.passed(fence)).then_some(()).ok_or(Error::Timeout("a fence"))
    }

    /// Waits until the card has done everything in the ring (its BUSY
    /// register), the only way without fences.
    pub fn drain<P: Ports>(&self, registers: &mut Registers<P>, clock: Clock, timeout: u64) -> Result<(), Error> {
        self.ring(registers);
        wait_until(clock, timeout, || registers.read(REG_BUSY) == 0).then_some(()).ok_or(Error::Timeout("the FIFO"))
    }
}

/// The number after `fence`; 0 is never one, the register starts there.
fn next_fence(fence: u32) -> u32 {
    fence.wrapping_add(1).max(1)
}

/// Is `fence` at or before `last`, the numbers going round?
fn fence_passed(last: u32, fence: u32) -> bool {
    last != 0 && last.wrapping_sub(fence) < 1 << 31
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::tests::block;
    use crate::registers::tests::FakeCard;

    fn fifo() -> Fifo {
        let mut memory = block(4);
        memory.write(FIFO_CAPABILITIES, FIFO_CAP_FENCE);
        Fifo::new(memory, 291, true).expect("16 KiB hold a FIFO")
    }

    #[test]
    fn the_commands_start_after_the_registers() {
        let fifo = fifo();
        let register = |index| fifo.memory.read(index);
        assert_eq!((register(FIFO_MIN), register(FIFO_MAX)), (4096, 16384));
        assert_eq!((register(FIFO_NEXT_CMD), register(FIFO_STOP)), (4096, 4096));
    }

    #[test]
    fn a_memory_without_room_is_refused() {
        assert_eq!(Fifo::new(block(3), 291, true).err(), Some(Error::FifoTooSmall));
    }

    #[test]
    fn a_command_goes_round_the_ring() {
        let mut fifo = fifo();
        // The card is done with all but the last 2 words of the ring.
        fifo.next = fifo.end - 2;
        fifo.memory.write(FIFO_STOP, (fifo.end as u32 - 2) * 4);
        fifo.push(&[1, 2, 3]).unwrap();
        assert_eq!([fifo.end - 2, fifo.end - 1, fifo.first].map(|index| fifo.memory.read(index)), [1, 2, 3]);
        assert_eq!(fifo.memory.read(FIFO_NEXT_CMD) as usize, (fifo.first + 1) * 4);
    }

    #[test]
    fn a_full_ring_refuses_a_command_whole() {
        let mut fifo = fifo();
        let room = fifo.end - fifo.first - 1;
        for _ in 0..room / 2 {
            fifo.push(&[CMD_FENCE, 1]).unwrap();
        }
        let next = fifo.next;
        assert_eq!(fifo.push(&[CMD_FENCE, 1]), Err(Error::FifoFull));
        assert_eq!(fifo.next, next);
        // The card takes one command: there is room again.
        fifo.memory.write(FIFO_STOP, (fifo.first as u32 + 2) * 4);
        assert_eq!(fifo.push(&[CMD_FENCE, 1]), Ok(()));
    }

    #[test]
    fn a_position_outside_the_ring_leaves_no_room() {
        let mut fifo = fifo();
        fifo.memory.write(FIFO_STOP, 0);
        assert_eq!(fifo.push(&[1]), Err(Error::FifoFull));
    }

    #[test]
    fn a_fence_is_waited_for() {
        let mut fifo = fifo();
        let fence = fifo.push_fence().unwrap();
        assert_eq!(fence, 1);
        assert!(!fifo.passed(fence));
        assert_eq!(fifo.wait_fence(fence, crate::tests::clock, 100), Err(Error::Timeout("a fence")));
        fifo.memory.write(FIFO_FENCE, fence);
        assert_eq!(fifo.wait_fence(fence, crate::tests::clock, 100), Ok(()));
    }

    #[test]
    fn the_fences_go_round() {
        assert_eq!(next_fence(u32::MAX), 1);
        assert!(fence_passed(1, u32::MAX));
        assert!(!fence_passed(u32::MAX, 1));
        assert!(!fence_passed(0, 1));
    }

    #[test]
    fn a_card_without_fences_is_drained() {
        let fifo = Fifo::new(block(4), 4, false).unwrap();
        assert!(!fifo.has_fences());
        let mut registers = Registers::new(FakeCard::two_dimensional());
        assert_eq!(fifo.drain(&mut registers, crate::tests::clock, 100), Ok(()));
        assert_eq!(registers.ports().written, [(REG_SYNC, 1)]);
    }
}
