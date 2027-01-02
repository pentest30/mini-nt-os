//! The endpoints that give reports by interrupts: the controller asks the device
//! for one at each interval, and the driver gets it as an event. A few buffers
//! wait in the ring of each endpoint, so that a report is not lost while the
//! thread reads the one before.
//!
//! First the device is put in its configuration ([`Controller::configure`]); it
//! then answers the requests about its interfaces; then it is listened to
//! ([`Controller::listen`]).

use alloc::vec::Vec;

use hal::dma::Dma;

use super::{write64, Controller, Speed};
use crate::descriptors::{configuration_value, Bulk, InterruptIn};
use crate::registers::Registers;
use crate::ring::{Ring, Trb, NORMAL, SHORT_PACKET, SUCCESS};
use crate::{Failure, System};

const CONFIGURE_ENDPOINT: u32 = 12;
/// An endpoint context: gives data by interrupts, three tries before an error.
const INTERRUPT_IN: u32 = 7 << 3 | 3 << 1;
/// A transfer: its event is wanted, and also if the device gives less.
const EVENT_WANTED: u32 = 1 << 5;
const EVENT_IF_SHORT: u32 = 1 << 2;
/// The driver stopped the endpoint: three codes, by where it was.
pub(super) const STOPPED: core::ops::RangeInclusive<u8> = 26..=28;

/// How many endpoints of a device are listened to: a wireless receiver has a
/// keyboard, a mouse, and one of its own.
const MOST_ENDPOINTS: usize = 4;
/// Their rings, after that of endpoint 0, 16 blocks each; their reports, in the
/// last page of the device's memory.
const RINGS: usize = 3072;
const RING_BYTES: usize = 256;
const REPORTS: usize = 12288;
const BUFFERS: usize = 4;
/// The longest report.
const BUFFER_BYTES: usize = 256;

/// How many reports in a row may fail before the endpoint is left.
pub(super) const MOST_FAILURES: u8 = 5;
/// After an error, how long the port has to say that the device went.
const GONE_MS: u64 = 50;

const _: () = assert!(RINGS + MOST_ENDPOINTS * RING_BYTES <= 4096);
const _: () = assert!(REPORTS + MOST_ENDPOINTS * BUFFERS * BUFFER_BYTES <= 16384);
const _: () = assert!(BUFFERS < RING_BYTES / 16 - 1);

/// An endpoint listened to.
pub(super) struct Endpoint {
    /// Its number for the controller, and for the device.
    index: u8,
    number: u8,
    ring: Ring,
    buffers: Dma,
    packet: usize,
    /// What is asked each time: the longest report, in whole packets. A shorter
    /// one ends at a packet that is not full. 0: it is not listened to.
    bytes: usize,
    failures: u8,
    /// It is halted: the next [`Controller::mend`] sees to it.
    stopped: bool,
}

impl Endpoint {
    /// Gives the buffer at the physical address `buffer` to the controller.
    fn push(&mut self, buffer: u64) {
        let mut block = Trb::new(NORMAL).with_address(buffer);
        block.0[2] = self.bytes as u32;
        block.0[3] |= EVENT_WANTED | EVENT_IF_SHORT;
        self.ring.push(block);
    }

    fn push_all(&mut self) {
        for buffer in 0..BUFFERS {
            self.push(self.buffers.physical + (buffer * BUFFER_BYTES) as u64);
        }
    }
}

/// How the controller numbers the endpoint `number` of a device, the one that
/// gives.
const fn index_of(number: u8) -> u8 {
    number * 2 + 1
}

/// The interval of an endpoint, as the power of two of 125 µs that the
/// controller wants (xHCI table 6-12): at most the device's own, in
/// milliseconds for full and low speed, already a power for high speed.
fn interval(speed: Speed, interval: u8) -> u32 {
    match speed {
        Speed::Full | Speed::Low => (u32::from(interval.max(1)) * 8).ilog2().clamp(3, 10),
        Speed::High | Speed::Super | Speed::SuperPlus => u32::from(interval.clamp(1, 16) - 1),
    }
}

impl<R: Registers, S: System> Controller<R, S> {
    /// Puts the device of `slot` in its first configuration, with the endpoints
    /// `inputs`: those it can be listened by, [`MOST_ENDPOINTS`] at most; and with
    /// the two of `bulk`, by which it gives and takes its data
    /// ([`Controller::open`]).
    ///
    /// # Errors
    /// The device or the controller refuses.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn configure(&mut self, slot: u8, inputs: &[InterruptIn], bulk: Option<[Bulk; 2]>) -> Result<(), Failure> {
        let device = self.device(slot).ok_or("no device has this slot")?;
        let value = configuration_value(&device.configuration).ok_or("it has no configuration")?;
        let (speed, memory) = (device.speed, self.slot(slot)?.memory);
        let mut added = 0u32;
        let mut endpoints: Vec<Endpoint> = Vec::new();
        for input in inputs.iter().take(MOST_ENDPOINTS) {
            let (index, place) = (index_of(input.number), endpoints.len());
            if added & 1 << index != 0 {
                return Err("it has the same endpoint twice");
            }
            added |= 1 << index;
            endpoints.push(Endpoint {
                index,
                number: input.number,
                ring: Ring::new(memory.slice(RINGS + place * RING_BYTES, RING_BYTES)),
                buffers: memory.slice(REPORTS + place * BUFFERS * BUFFER_BYTES, BUFFERS * BUFFER_BYTES),
                packet: usize::from(input.packet),
                bytes: 0,
                failures: 0,
                stopped: false,
            });
        }
        if let Some([input, output]) = bulk {
            let pipes = self.bulk_pipes(input, output)?;
            let indices = pipes.contexts().iter().fold(0, |all, (index, ..)| all | 1u32 << index);
            // The slot's from then on: its memory goes back with it.
            self.slot(slot)?.bulk = Some(pipes);
            if added & indices != 0 {
                return Err("it has the same endpoint twice");
            }
            added |= indices;
        }
        if added != 0 {
            let contexts = self.input_with_slot(slot, added)?;
            for (endpoint, input) in endpoints.iter().zip(inputs) {
                let at = self.context(1 + usize::from(endpoint.index));
                let packet = u32::from(input.packet);
                contexts.write32(at, interval(speed, input.interval) << 16);
                contexts.write32(at + 4, packet << 16 | INTERRUPT_IN);
                write64(&contexts, at + 8, endpoint.ring.position());
                // The most it gives in an interval, and its usual transfer.
                contexts.write32(at + 16, packet << 16 | packet);
            }
            let pipes = self.slot(slot)?.bulk.as_ref().map(super::bulk::Pipes::contexts);
            for (index, [kind, usual], start) in pipes.into_iter().flatten() {
                let at = self.context(1 + usize::from(index));
                contexts.write32(at + 4, kind);
                write64(&contexts, at + 8, start);
                contexts.write32(at + 16, usual);
            }
            self.change_contexts(CONFIGURE_ENDPOINT, slot)?;
        }
        const SET_CONFIGURATION: u8 = 9;
        self.request(slot, [0, SET_CONFIGURATION, value, 0, 0, 0], 0)?;
        self.slot(slot)?.endpoints = endpoints;
        Ok(())
    }

    /// Listens to the endpoint `number` of the device of `slot`, whose reports
    /// have `longest` bytes at most: they come to [`System::report`].
    ///
    /// # Errors
    /// The device was not configured with this endpoint, or its reports are too
    /// long.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn listen(&mut self, slot: u8, number: u8, longest: usize) -> Result<(), Failure> {
        let index = index_of(number);
        let endpoint = self.slot(slot)?.endpoints.iter_mut().find(|endpoint| endpoint.index == index);
        let endpoint = endpoint.ok_or("it has too many endpoints")?;
        let bytes = longest.max(1).next_multiple_of(endpoint.packet);
        if bytes > BUFFER_BYTES {
            return Err("its reports are too long");
        }
        endpoint.bytes = bytes;
        endpoint.push_all();
        self.ring_doorbell(slot, index);
        Ok(())
    }

    /// The end of a transfer of an endpoint listened to: its report, whose buffer
    /// goes back to the ring.
    pub(super) fn receive(&mut self, event: Trb) {
        if self.transferred(event) {
            return;
        }
        let (slot, index) = (event.slot(), event.endpoint());
        let Some(used) = self.slots.get_mut(usize::from(slot)).and_then(Option::as_mut) else { return };
        let Some(endpoint) = used.endpoints.iter_mut().find(|endpoint| endpoint.index == index) else { return };
        if STOPPED.contains(&event.code()) {
            return;
        }
        if !matches!(event.code(), SUCCESS | SHORT_PACKET) {
            endpoint.stopped = true;
            return;
        }
        let Some(buffer) = endpoint.ring.block(event.about()).map(Trb::about) else { return };
        let Some(offset) = buffer.checked_sub(endpoint.buffers.physical) else { return };
        endpoint.failures = 0;
        let came = endpoint.bytes - (event.missing() as usize).min(endpoint.bytes);
        let mut report = [0; BUFFER_BYTES];
        endpoint.buffers.copy_out(offset as usize, &mut report[..came]);
        endpoint.push(buffer);
        let number = endpoint.number;
        self.ring_doorbell(slot, index);
        self.system.report(slot, number, &report[..came]);
    }

    pub(super) fn has_stopped_endpoints(&self) -> bool {
        let mut endpoints = self.slots.iter().flatten().flat_map(|slot| &slot.endpoints);
        endpoints.any(|endpoint| endpoint.stopped) || self.has_stopped_pipes()
    }

    /// Restarts the endpoints that stopped after an error; those that fail again
    /// and again are left. Returns the slot and the address of one that is: its
    /// number, with the bit 7 if it gives.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn mend(&mut self) -> Option<(u8, u8)> {
        if self.has_stopped_endpoints() {
            // A device pulled out gives errors before its port says it.
            self.pause(GONE_MS);
        }
        for slot in 1..self.slots.len() as u8 {
            while let Some(used) = self.slots[usize::from(slot)].as_mut() {
                if self.changed.contains(used.port) {
                    break;
                }
                let Some(place) = used.endpoints.iter().position(|endpoint| endpoint.stopped) else { break };
                let endpoint = &mut used.endpoints[place];
                endpoint.stopped = false;
                endpoint.failures += 1;
                let (index, number, failures) = (endpoint.index, endpoint.number, endpoint.failures);
                let next = endpoint.ring.position();
                if failures > MOST_FAILURES || self.wake_endpoint(slot, index, number, next).is_err() {
                    if let Ok(used) = self.slot(slot) {
                        used.endpoints.retain(|endpoint| endpoint.index != index);
                    }
                    return Some((slot, 0x80 | number));
                }
            }
            if let Some(address) = self.mend_bulk(slot) {
                return Some((slot, address));
            }
        }
        None
    }

    /// Restarts a halted endpoint, on both sides, with all its buffers.
    fn wake_endpoint(&mut self, slot: u8, index: u8, number: u8, next: u64) -> Result<(), Failure> {
        self.restart(slot, index, next)?;
        self.clear_halt(slot, 0x80 | number)?;
        if let Some(endpoint) = self.slot(slot)?.endpoints.iter_mut().find(|endpoint| endpoint.index == index) {
            endpoint.push_all();
        }
        self.ring_doorbell(slot, index);
        Ok(())
    }

    /// Tells the device of `slot` that its endpoint `address` is not halted any
    /// more: both sides count their packets from the beginning again.
    pub(super) fn clear_halt(&mut self, slot: u8, address: u8) -> Result<(), Failure> {
        const CLEAR_FEATURE: u8 = 1;
        // The feature 0 of an endpoint: it is halted.
        self.request(slot, [0x02, CLEAR_FEATURE, 0, 0, address, 0], 0).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interval_is_never_longer_than_the_device_asks() {
        // A mouse of 10 ms: 8 ms, 2^6 times 125 µs. A keyboard of 1 ms.
        assert_eq!([10, 1, 0, 8, 255].map(|ms| interval(Speed::Full, ms)), [6, 3, 3, 6, 10]);
        assert_eq!([7, 1, 0, 16, 200].map(|power| interval(Speed::High, power)), [6, 0, 0, 15, 15]);
    }
}
