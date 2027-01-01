//! The two endpoints by which a device gives and takes a lot of data, in bulk: the
//! frames of a network, one transfer each or several in one.
//!
//! What the device gives lands in [`RECEIVE_BUFFERS`] buffers that wait in its
//! ring, and goes to [`System::received`]. What it takes is asked of
//! [`System::supply`] each time the controller serves its events, as long as a
//! buffer is free: the thread only has to be woken for something new to leave.
//!
//! A transfer that fails stops its endpoint, which [`Controller::mend`] restarts;
//! what was on its way is lost, as a network may lose it.

use alloc::vec;
use alloc::vec::Vec;

use hal::dma::Dma;

use super::endpoints::{MOST_FAILURES, STOPPED};
use super::{memory, Controller};
use crate::descriptors::Bulk;
use crate::registers::Registers;
use crate::ring::{Ring, Trb, NORMAL, SHORT_PACKET, SUCCESS};
use crate::{Failure, System};

#[cfg(test)]
mod tests;

/// The longest transfer that a device may give: to tell it, if its protocol has a
/// way to.
pub const RECEIVE_BYTES: usize = 8192;
/// The longest that it is given.
pub const SEND_BYTES: usize = 2048;

const RECEIVE_BUFFERS: usize = 8;
const SEND_BUFFERS: usize = 14;
/// The memory of a device that gives: its buffers. None crosses 64 KiB, as a block
/// of a ring may not.
const RECEIVE_ORDER: usize = 4;
/// That of what it takes, and then the two rings.
const SEND_ORDER: usize = 3;
const RINGS: usize = SEND_BUFFERS * SEND_BYTES;
const RING_BYTES: usize = 512;

const _: () = assert!(RECEIVE_BUFFERS * RECEIVE_BYTES == 4096 << RECEIVE_ORDER && RECEIVE_ORDER <= 4);
const _: () = assert!(RINGS + 2 * RING_BYTES <= 4096 << SEND_ORDER);
// A ring never holds more blocks than there are buffers: the link is not one.
const _: () = assert!(RECEIVE_BUFFERS < RING_BYTES / 16 - 1 && SEND_BUFFERS < RING_BYTES / 16 - 1);

/// The kinds of endpoint contexts: takes, gives; three tries before an error.
const BULK_OUT: u32 = 2 << 3 | 3 << 1;
const BULK_IN: u32 = 6 << 3 | 3 << 1;
/// How long a transfer usually is: what xHCI 4.14.1.1 advises for bulk.
const USUAL_BYTES: u32 = 3072;

/// A transfer: its event is wanted, and also if the device gives less.
const EVENT_WANTED: u32 = 1 << 5;
const EVENT_IF_SHORT: u32 = 1 << 2;

/// The memory of the two endpoints, used again by the next device.
#[derive(Clone, Copy)]
pub(super) struct Memory {
    receive: Dma,
    send: Dma,
}

/// An endpoint: as the controller numbers it, and its ring.
pub(super) struct End {
    pub(super) index: u8,
    /// As the device numbers it, with the bit 7 of those that give.
    pub(super) address: u8,
    packet: u16,
    ring: Ring,
    failures: u8,
    /// It is halted: the next [`Controller::mend`] sees to it.
    stopped: bool,
}

/// The two endpoints of a device.
pub(super) struct Pipes {
    pub(super) memory: Memory,
    input: End,
    output: End,
    /// The data goes: [`Controller::open`].
    open: bool,
    /// The next buffer to send by, and how many are on their way. They end in
    /// order.
    next: usize,
    waiting: usize,
    /// A transfer, out of the memory that the controller reaches.
    transfer: Vec<u8>,
}

impl Pipes {
    fn new(memory: Memory, input: Bulk, output: Bulk) -> Self {
        let end = |place: usize, index, address, packet| End {
            index,
            address,
            packet,
            ring: Ring::new(memory.send.slice(RINGS + place * RING_BYTES, RING_BYTES)),
            failures: 0,
            stopped: false,
        };
        memory.send.zero(RINGS, 2 * RING_BYTES);
        Self {
            memory,
            input: end(0, input.number * 2 + 1, input.number | 0x80, input.packet),
            output: end(1, output.number * 2, output.number, output.packet),
            open: false,
            next: 0,
            waiting: 0,
            transfer: vec![0; RECEIVE_BYTES],
        }
    }

    /// The contexts of the two endpoints: the index, then the words 1 and 4, and
    /// where the ring begins.
    pub(super) fn contexts(&self) -> [(u8, [u32; 2], u64); 2] {
        [(&self.input, BULK_IN), (&self.output, BULK_OUT)]
            .map(|(end, kind)| (end.index, [u32::from(end.packet) << 16 | kind, USUAL_BYTES], end.ring.position()))
    }

    /// Gives the buffer at the physical address `buffer` to the device.
    fn await_transfer(&mut self, buffer: u64) {
        let mut block = Trb::new(NORMAL).with_address(buffer);
        block.0[2] = RECEIVE_BYTES as u32;
        block.0[3] |= EVENT_WANTED | EVENT_IF_SHORT;
        self.input.ring.push(block);
    }

    fn await_transfers(&mut self) {
        for buffer in 0..RECEIVE_BUFFERS {
            self.await_transfer(self.memory.receive.physical + (buffer * RECEIVE_BYTES) as u64);
        }
    }

    /// Whether a transfer may leave now.
    fn has_room(&self) -> bool {
        self.open && !self.output.stopped && self.waiting < SEND_BUFFERS
    }

    /// Sends the first `length` bytes of `transfer`; the caller rings the doorbell.
    fn send(&mut self, length: usize) {
        let buffer = self.memory.send.slice(self.next * SEND_BYTES, SEND_BYTES);
        buffer.copy_in(0, &self.transfer[..length]);
        let mut block = Trb::new(NORMAL).with_address(buffer.physical);
        block.0[2] = length as u32;
        block.0[3] |= EVENT_WANTED;
        self.output.ring.push(block);
        self.next = (self.next + 1) % SEND_BUFFERS;
        self.waiting += 1;
    }

    /// The endpoint that stopped, if one did.
    fn stopped(&mut self) -> Option<&mut End> {
        [&mut self.input, &mut self.output].into_iter().find(|end| end.stopped)
    }
}

impl<R: Registers, S: System> Controller<R, S> {
    /// The endpoints `input` and `output` of a device, with memory that no other
    /// has.
    pub(super) fn bulk_pipes(&mut self, input: Bulk, output: Bulk) -> Result<Pipes, Failure> {
        let memory = match self.spare_bulk.pop() {
            Some(memory) => memory,
            None => Memory {
                receive: memory(&mut self.system, RECEIVE_ORDER)?,
                send: memory(&mut self.system, SEND_ORDER)?,
            },
        };
        Ok(Pipes::new(memory, input, output))
    }

    /// Lets the data go, both ways, with the device of `slot`, configured with two
    /// endpoints in bulk ([`Controller::configure`]).
    ///
    /// # Errors
    /// The device has none.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn open(&mut self, slot: u8) -> Result<(), Failure> {
        let pipes = self.slot(slot)?.bulk.as_mut().ok_or("it gives no data in bulk")?;
        if !pipes.open {
            pipes.open = true;
            pipes.await_transfers();
            let index = pipes.input.index;
            self.ring_doorbell(slot, index);
        }
        Ok(())
    }

    /// The end of a transfer in bulk. Whether `event` is that.
    pub(super) fn transferred(&mut self, event: Trb) -> bool {
        let (slot, index) = (event.slot(), event.endpoint());
        let used = self.slots.get_mut(usize::from(slot)).and_then(Option::as_mut);
        let Some(pipes) = used.and_then(|used| used.bulk.as_mut()) else { return false };
        let arrived = matches!(event.code(), SUCCESS | SHORT_PACKET);
        let is_input = index == pipes.input.index;
        if !is_input && index != pipes.output.index {
            return false;
        }
        let end = if is_input { &mut pipes.input } else { &mut pipes.output };
        if STOPPED.contains(&event.code()) {
            return true;
        }
        if !arrived {
            end.stopped = true;
            return true;
        }
        end.failures = 0;
        if !is_input {
            pipes.waiting = pipes.waiting.saturating_sub(1);
            return true;
        }
        let Some(buffer) = end.ring.block(event.about()).map(Trb::about) else { return true };
        let Some(offset) = buffer.checked_sub(pipes.memory.receive.physical) else { return true };
        let came = RECEIVE_BYTES - (event.missing() as usize).min(RECEIVE_BYTES);
        pipes.memory.receive.copy_out(offset as usize, &mut pipes.transfer[..came]);
        pipes.await_transfer(buffer);
        self.system.received(slot, &pipes.transfer[..came]);
        self.ring_doorbell(slot, index);
        true
    }

    /// Sends what the system has for the devices, as much as their buffers hold.
    pub(super) fn supply(&mut self) {
        for slot in 1..self.slots.len() {
            let Some(pipes) = self.slots[slot].as_mut().and_then(|used| used.bulk.as_mut()) else { continue };
            let mut some = false;
            while pipes.has_room() {
                let Some(length) = self.system.supply(slot as u8, &mut pipes.transfer[..SEND_BYTES]) else { break };
                pipes.send(length.min(SEND_BYTES));
                some = true;
            }
            if some {
                let index = pipes.output.index;
                self.ring_doorbell(slot as u8, index);
            }
        }
    }

    pub(super) fn has_stopped_pipes(&self) -> bool {
        let pipes = self.slots.iter().flatten().filter_map(|used| used.bulk.as_ref());
        pipes.into_iter().any(|pipes| pipes.input.stopped || pipes.output.stopped)
    }

    /// Restarts what stopped of the two endpoints of `slot`. The address of one that
    /// fails again and again: no more data goes, either way.
    pub(super) fn mend_bulk(&mut self, slot: u8) -> Option<u8> {
        loop {
            let used = self.slots[usize::from(slot)].as_mut()?;
            if self.changed.contains(used.port) {
                return None;
            }
            let end = used.bulk.as_mut()?.stopped()?;
            end.stopped = false;
            end.failures += 1;
            let (index, address, failures) = (end.index, end.address, end.failures);
            let next = end.ring.position();
            if failures > MOST_FAILURES || self.wake_pipe(slot, index, address, next).is_err() {
                if let Some(pipes) = self.slot(slot).ok().and_then(|used| used.bulk.as_mut()) {
                    pipes.open = false;
                }
                return Some(address);
            }
        }
    }

    /// Restarts a halted endpoint, on both sides: what it was giving or taking is
    /// lost.
    fn wake_pipe(&mut self, slot: u8, index: u8, address: u8, next: u64) -> Result<(), Failure> {
        self.restart(slot, index, next)?;
        self.clear_halt(slot, address)?;
        let Some(pipes) = self.slot(slot)?.bulk.as_mut() else { return Ok(()) };
        if index == pipes.input.index {
            pipes.await_transfers();
        } else {
            pipes.waiting = 0;
        }
        self.ring_doorbell(slot, index);
        Ok(())
    }
}
