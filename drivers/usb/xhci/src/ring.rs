//! The rings (xHCI 4.9): arrays of transfer request blocks (TRB), 16 bytes
//! each. The cycle bit of a block says whose it is: its value changes each time
//! the producer goes around, so the consumer stops at the first block that has
//! the old one.

use core::sync::atomic::{fence, Ordering};

use hal::dma::Dma;

pub(crate) const TRB_BYTES: usize = 16;
/// The word of a block with its type and its cycle bit: written last, read
/// first.
const CONTROL: usize = 12;
const CYCLE: u32 = 1 << 0;
/// In a link: the cycle bit changes past it.
const TOGGLE: u32 = 1 << 1;

/// The types of blocks (xHCI table 6-91).
pub(crate) const NORMAL: u32 = 1;
pub(crate) const LINK: u32 = 6;
pub(crate) const NO_OP_COMMAND: u32 = 23;
pub(crate) const TRANSFER_EVENT: u32 = 32;
pub(crate) const COMMAND_COMPLETION: u32 = 33;
pub(crate) const PORT_STATUS_CHANGE: u32 = 34;

/// The completion codes (xHCI table 6-90).
pub(crate) const SUCCESS: u8 = 1;
pub(crate) const SHORT_PACKET: u8 = 13;

/// A block: a parameter of 64 bits, a status word, a control word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Trb(pub [u32; 4]);

impl Trb {
    pub fn new(kind: u32) -> Self {
        Self([0, 0, 0, kind << 10])
    }

    /// The block, about the memory at `physical`.
    pub fn with_address(mut self, physical: u64) -> Self {
        self.0[0] = physical as u32;
        self.0[1] = (physical >> 32) as u32;
        self
    }

    /// The command, about the device of `slot`.
    pub fn with_slot(mut self, slot: u8) -> Self {
        self.0[3] |= u32::from(slot) << 24;
        self
    }

    /// The command, about an endpoint.
    pub fn with_endpoint(mut self, endpoint: u8) -> Self {
        self.0[3] |= u32::from(endpoint) << 16;
        self
    }

    pub fn kind(self) -> u32 {
        self.0[3] >> 10 & 0x3F
    }

    /// Of an event: how it went.
    pub fn code(self) -> u8 {
        (self.0[2] >> 24) as u8
    }

    /// Of an event: the block it is about.
    pub fn about(self) -> u64 {
        u64::from(self.0[0]) | u64::from(self.0[1]) << 32
    }

    /// Of the end of a command or of a transfer: the device.
    pub fn slot(self) -> u8 {
        (self.0[3] >> 24) as u8
    }

    /// Of the end of a transfer: the endpoint.
    pub fn endpoint(self) -> u8 {
        (self.0[3] >> 16 & 0x1F) as u8
    }

    /// Of the end of a transfer: how many of its bytes did not come.
    pub fn missing(self) -> u32 {
        self.0[2] & 0xFF_FFFF
    }

    /// Of a port status change: the port.
    pub fn port(self) -> u8 {
        (self.0[0] >> 24) as u8
    }
}

/// A ring that the driver fills: the commands, or the transfers of an endpoint.
/// Its last block is a link back to the first.
///
/// Nothing checks that it is not full: its user has fewer blocks waiting than
/// it holds.
pub(crate) struct Ring {
    memory: Dma,
    next: usize,
    cycle: u32,
}

impl Ring {
    /// An empty ring in `memory`, zeroed, whose size is a multiple of a block's.
    pub fn new(memory: Dma) -> Self {
        let link = memory.bytes - TRB_BYTES;
        memory.write32(link, memory.physical as u32);
        memory.write32(link + 4, (memory.physical >> 32) as u32);
        memory.write32(link + CONTROL, LINK << 10 | TOGGLE);
        Self { memory, next: 0, cycle: CYCLE }
    }

    /// The next block, where the controller begins or resumes, and the cycle bit
    /// it expects there.
    pub fn position(&self) -> u64 {
        (self.memory.physical + (self.next * TRB_BYTES) as u64) | u64::from(self.cycle)
    }

    /// Gives `trb` to the controller; returns the block's address, which the
    /// event about it names. The caller rings the doorbell.
    pub fn push(&mut self, trb: Trb) -> u64 {
        let offset = self.next * TRB_BYTES;
        for (index, word) in trb.0.into_iter().take(3).enumerate() {
            self.memory.write32(offset + 4 * index, word);
        }
        self.give(offset, trb.0[3]);
        self.next += 1;
        let link = self.memory.bytes - TRB_BYTES;
        if self.next * TRB_BYTES == link {
            self.give(link, LINK << 10 | TOGGLE);
            self.next = 0;
            self.cycle ^= CYCLE;
        }
        self.memory.physical + offset as u64
    }

    /// The block at the physical address `about`, as it was pushed; `None` if it is
    /// not one of the ring.
    pub fn block(&self, about: u64) -> Option<Trb> {
        let offset = usize::try_from(about.checked_sub(self.memory.physical)?).ok()?;
        let inside = offset.is_multiple_of(TRB_BYTES) && offset < self.memory.bytes - TRB_BYTES;
        inside.then(|| Trb([0, 4, 8, 12].map(|word| self.memory.read32(offset + word))))
    }

    /// Writes the control word of the block at `offset`: it is the controller's
    /// from then on, so the rest of it must be there before.
    fn give(&self, offset: usize, control: u32) {
        fence(Ordering::Release);
        self.memory.write32(offset + CONTROL, control & !CYCLE | self.cycle);
    }
}

/// The ring that the controller fills with events. It has no link: the
/// controller goes back to the first block by itself.
pub(crate) struct Events {
    memory: Dma,
    next: usize,
    cycle: u32,
}

impl Events {
    /// An empty ring in `memory`, zeroed.
    pub fn new(memory: Dma) -> Self {
        Self { memory, next: 0, cycle: CYCLE }
    }

    pub fn physical(&self) -> u64 {
        self.memory.physical
    }

    pub fn blocks(&self) -> u32 {
        (self.memory.bytes / TRB_BYTES) as u32
    }

    /// The next event, if the controller wrote one.
    pub fn take(&mut self) -> Option<Trb> {
        let offset = self.next * TRB_BYTES;
        let control = self.memory.read32(offset + CONTROL);
        if control & CYCLE != self.cycle {
            return None;
        }
        // The rest of the block is read once its cycle bit says it is there.
        fence(Ordering::Acquire);
        let [parameter_low, parameter_high, status] = [0, 4, 8].map(|word| self.memory.read32(offset + word));
        self.next += 1;
        if self.next * TRB_BYTES == self.memory.bytes {
            self.next = 0;
            self.cycle ^= CYCLE;
        }
        Some(Trb([parameter_low, parameter_high, status, control]))
    }

    /// The address of the next block to read: the controller may write over
    /// those before it.
    pub fn dequeue(&self) -> u64 {
        self.memory.physical + (self.next * TRB_BYTES) as u64
    }
}
