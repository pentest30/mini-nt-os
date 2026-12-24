//! Les tampons de commandes : un en-tête de 64 octets et des commandes, dans
//! la mémoire du système, que la carte lit d'elle-même. Écrire l'adresse de
//! l'en-tête dans deux registres soumet le tampon ; la carte écrit son
//! statut dans l'en-tête quand elle l'a traité. Le contexte
//! [`CB_CONTEXT_DEVICE`] démarre les autres et se traite pendant la
//! soumission ; les commandes vont au contexte 0, traité à part.
//!
//! # IRQL
//! Tout niveau, un seul appelant à la fois ; [`CommandBuffer::wait`] tourne,
//! et ne se fait donc qu'à PASSIVE_LEVEL.

use crate::memory::Memory;
use crate::registers::{Ports, Registers};
use crate::vmware::*;
use crate::{wait_until, Clock, Error};

/// The words of a [`CommandBufferHeader`].
const HEADER_WORDS: usize = core::mem::size_of::<CommandBufferHeader>() / 4;
const STATUS: usize = core::mem::offset_of!(CommandBufferHeader, status) / 4;
const ERROR_OFFSET: usize = core::mem::offset_of!(CommandBufferHeader, error_offset) / 4;

/// A buffer of commands, submitted again and again, one submission at a time.
pub struct CommandBuffer {
    memory: Memory,
    submissions: u64,
}

impl CommandBuffer {
    /// The header takes the first 64 bytes of `memory`, the commands the rest.
    pub fn new(memory: Memory) -> Self {
        assert!(memory.words() > HEADER_WORDS, "a command buffer without commands");
        Self { memory, submissions: 0 }
    }

    /// Gives `commands` to the card, for `context`, with the DX context of the
    /// commands that take it from the header. The previous submission has
    /// ended ([`Self::wait`]).
    pub fn submit<P: Ports>(
        &mut self,
        registers: &mut Registers<P>,
        context: u32,
        dx_context: Option<u32>,
        commands: &[u32],
    ) -> Result<(), Error> {
        let length = commands.len() * 4;
        if length > CB_MAX_SIZE || commands.len() > self.memory.words() - HEADER_WORDS {
            return Err(Error::CommandsTooLong(length));
        }
        self.memory.write_all(HEADER_WORDS, commands);
        self.submissions += 1;
        let commands_at = self.memory.physical() + 4 * HEADER_WORDS as u64;
        let header = CommandBufferHeader {
            status: CB_STATUS_NONE,
            id: self.submissions,
            flags: CB_FLAG_NO_IRQ | if dx_context.is_some() { CB_FLAG_DX_CONTEXT } else { 0 },
            length: length as u32,
            address: commands_at,
            dx_context: dx_context.unwrap_or(0),
            ..CommandBufferHeader::default()
        };
        self.memory.write_all(0, &header_words(&header));
        registers.submit(self.memory.physical(), context);
        Ok(())
    }

    /// The status the card wrote, once it did.
    pub fn status(&self) -> Option<Result<(), Error>> {
        match self.memory.read(STATUS) {
            CB_STATUS_NONE => None,
            CB_STATUS_COMPLETED => Some(Ok(())),
            CB_STATUS_COMMAND_ERROR => {
                let offset = self.memory.read(ERROR_OFFSET);
                let command = HEADER_WORDS + offset as usize / 4;
                let id = if command < self.memory.words() { self.memory.read(command) } else { 0 };
                Some(Err(Error::Command { id, offset }))
            }
            status => Some(Err(Error::Submission(status))),
        }
    }

    /// Waits until the card is done with the submission, at most `timeout`
    /// (100 ns).
    pub fn wait(&self, clock: Clock, timeout: u64) -> Result<(), Error> {
        if !wait_until(clock, timeout, || self.status().is_some()) {
            return Err(Error::Timeout("a command buffer"));
        }
        self.status().unwrap_or(Err(Error::Timeout("a command buffer")))
    }
}

/// The words of a header, in memory order (little-endian).
fn header_words(header: &CommandBufferHeader) -> [u32; HEADER_WORDS] {
    let mut words = [0; HEADER_WORDS];
    words[STATUS] = header.status;
    words[ERROR_OFFSET] = header.error_offset;
    words[2] = header.id as u32;
    words[3] = (header.id >> 32) as u32;
    words[4] = header.flags;
    words[5] = header.length;
    words[6] = header.address as u32;
    words[7] = (header.address >> 32) as u32;
    words[8] = header.offset;
    words[9] = header.dx_context;
    words[10..].copy_from_slice(&header.must_be_zero);
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::tests::block;
    use crate::registers::tests::FakeCard;

    #[test]
    fn the_words_of_a_header_are_its_memory() {
        let header = CommandBufferHeader {
            status: 1,
            error_offset: 2,
            id: 0x4_0000_0003,
            flags: 5,
            length: 6,
            address: 0x8_0000_0007,
            offset: 9,
            dx_context: 10,
            must_be_zero: [11, 12, 13, 14, 15, 16],
        };
        // SAFETY: 64 bytes of integers without padding (the layout asserts).
        let memory: [u32; HEADER_WORDS] = unsafe { core::mem::transmute(header) };
        assert_eq!(header_words(&header), memory);
        assert_eq!(memory, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    }

    #[test]
    fn a_submission_names_the_header_and_its_context() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let mut buffer = CommandBuffer::new(block(1));
        buffer.submit(&mut registers, CB_CONTEXT_DEVICE, None, &[1, 1, 0]).unwrap();
        // The high half first: writing the low one submits.
        assert_eq!(registers.ports().written, [(REG_COMMAND_HIGH, 0), (REG_COMMAND_LOW, 0x10_003F)]);
        let word = |index| buffer.memory.read(index);
        assert_eq!((word(4), word(5), word(6), word(9)), (CB_FLAG_NO_IRQ, 12, 0x10_0040, 0));
        assert_eq!([16, 17, 18].map(word), [1, 1, 0]);
    }

    #[test]
    fn the_next_submission_takes_one_access() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let mut buffer = CommandBuffer::new(block(1));
        buffer.submit(&mut registers, CB_CONTEXT_0, None, &[1]).unwrap();
        let accesses = registers.ports().accesses;
        buffer.submit(&mut registers, CB_CONTEXT_0, None, &[1]).unwrap();
        assert_eq!(registers.ports().accesses, accesses + 1);
        let low = (REG_COMMAND_LOW, 0x10_0000);
        assert_eq!(registers.ports().written, [(REG_COMMAND_HIGH, 0), low, low]);
    }

    #[test]
    fn the_dx_context_goes_in_the_header() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let mut buffer = CommandBuffer::new(block(1));
        buffer.submit(&mut registers, CB_CONTEXT_0, Some(3), &[1119, 0]).unwrap();
        assert_eq!((buffer.memory.read(4), buffer.memory.read(9)), (CB_FLAG_NO_IRQ | CB_FLAG_DX_CONTEXT, 3));
    }

    #[test]
    fn the_status_says_which_command_failed() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let mut buffer = CommandBuffer::new(block(1));
        buffer.submit(&mut registers, CB_CONTEXT_0, None, &[1119, 0, 1152, 8, 3, 0]).unwrap();
        assert_eq!(buffer.status(), None);
        assert_eq!(buffer.wait(crate::tests::clock, 100), Err(Error::Timeout("a command buffer")));
        buffer.memory.write(STATUS, CB_STATUS_COMMAND_ERROR);
        buffer.memory.write(ERROR_OFFSET, 8);
        assert_eq!(buffer.wait(crate::tests::clock, 100), Err(Error::Command { id: 1152, offset: 8 }));
        buffer.memory.write(STATUS, CB_STATUS_QUEUE_FULL);
        assert_eq!(buffer.wait(crate::tests::clock, 100), Err(Error::Submission(CB_STATUS_QUEUE_FULL)));
        buffer.memory.write(STATUS, CB_STATUS_COMPLETED);
        assert_eq!(buffer.wait(crate::tests::clock, 100), Ok(()));
    }

    #[test]
    fn commands_longer_than_the_buffer_are_refused() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let mut buffer = CommandBuffer::new(block(1));
        let refused = buffer.submit(&mut registers, CB_CONTEXT_0, None, &[0; 1009]);
        assert_eq!(refused, Err(Error::CommandsTooLong(4036)));
        assert!(registers.ports().written.is_empty());
    }
}
