//! The devices on the ports: found, given an address, asked what they are
//! ([`Controller::next_change`]), and forgotten when they are unplugged.
//!
//! The controller knows a device by its slot. A slot has two contexts in memory,
//! the controller's own (the output) and the one the driver fills to ask for a
//! change (the input), and a ring for each endpoint, endpoint 0 for the
//! requests.

use alloc::vec::Vec;

use hal::dma::Dma;

use super::bulk::Pipes;
use super::endpoints::Endpoint;
use super::{memory, write64, Controller, Speed};
use crate::descriptors::{self, CONFIGURATION, CONFIGURATION_BYTES, DEVICE, DEVICE_BYTES};
use crate::registers::Registers;
use crate::ring::{Ring, Trb, SHORT_PACKET, SUCCESS};
use crate::{Failure, System};

#[cfg(test)]
mod tests;

/// The commands about a slot (xHCI table 6-91).
const ENABLE_SLOT: u32 = 9;
const DISABLE_SLOT: u32 = 10;
const ADDRESS_DEVICE: u32 = 11;
const EVALUATE_CONTEXT: u32 = 13;
const RESET_ENDPOINT: u32 = 14;
const STOP_ENDPOINT: u32 = 15;
const SET_DEQUEUE: u32 = 16;

/// The three stages of a request, and their bits: the setup packet is in the
/// block itself, data comes in, the event is wanted.
const SETUP: u32 = 2;
const DATA: u32 = 3;
const STATUS: u32 = 4;
const IMMEDIATE: u32 = 1 << 6;
const DATA_FOLLOWS_OUT: u32 = 2 << 16;
const DATA_FOLLOWS_IN: u32 = 3 << 16;
const IN: u32 = 1 << 16;
const EVENT_WANTED: u32 = 1 << 5;
const EVENT_IF_SHORT: u32 = 1 << 2;

/// The endpoint 0 of a device, as the controller numbers its contexts.
pub(super) const CONTROL: u8 = 1;
/// An endpoint context: a control endpoint, three tries before an error.
const CONTROL_ENDPOINT: u32 = 4 << 3 | 3 << 1;

/// The memory of a device, four pages: the output context, the ring of endpoint 0
/// and those of the others; the input context; what its requests bring; the
/// reports ([`super::endpoints`]).
const DEVICE_ORDER: usize = 2;
const OUTPUT: usize = 0;
const CONTROL_RING: usize = 2048;
const CONTROL_RING_BYTES: usize = 1024;
const INPUT: usize = 4096;
const INPUT_BYTES: usize = 4096;
const BROUGHT: usize = 8192;
const BROUGHT_BYTES: usize = 4096;

/// A connection counts once it has not changed for 100 ms (USB 2.0, 7.1.7.3), ten
/// tries at most.
const STABLE_MS: u64 = 100;
const STABLE_TRIES: usize = 10;
/// The reset of a port, then the rest that the device has after it, and after
/// it was given its address (USB 2.0, 7.1.7.5 and 9.2.6.3).
const PORT_RESET_MS: u64 = 500;
/// How long the link of a port of USB 3 may take to train, once a device is there.
const TRAINING_MS: u64 = 300;
const RECOVERY_MS: u64 = 10;
/// How long a request may take.
const REQUEST_MS: u64 = 1000;
/// Why a request fails that the device answered by a refusal (a stall).
pub const REFUSED: Failure = "it refuses a request";
/// How many times a device is reset before it is left alone.
const TRIES: usize = 3;

/// A device that said what it is.
pub struct Device {
    pub port: u8,
    pub speed: Speed,
    pub descriptor: descriptors::Device,
    /// Its first configuration, all its descriptors, the first
    /// [`BROUGHT_BYTES`] bytes of them.
    pub configuration: Vec<u8>,
}

/// What the controller and the driver share for a slot in use.
pub(super) struct Slot {
    pub(super) memory: Dma,
    control: Ring,
    pub(super) port: u8,
    speed: Speed,
    /// Once it is known.
    pub(super) device: Option<Device>,
    pub(super) endpoints: Vec<Endpoint>,
    pub(super) bulk: Option<Pipes>,
}

/// The request being executed: its two last blocks, how much of the data did
/// not come, and how it ended.
pub(super) struct Request {
    slot: u8,
    data: Option<u64>,
    status: u64,
    missing: u32,
    end: Option<u8>,
}

impl Request {
    /// An event about endpoint 0 of its slot.
    pub(super) fn handle(&mut self, event: Trb) {
        if event.slot() != self.slot {
            return;
        }
        if Some(event.about()) == self.data && matches!(event.code(), SUCCESS | SHORT_PACKET) {
            self.missing = event.missing();
        } else if event.about() == self.status || event.code() != SUCCESS {
            // The end of the last stage, or an error of any.
            self.end = Some(event.code());
        }
    }
}

/// What happened on a port.
pub enum Change {
    /// A device came, and has this slot.
    Plugged(u8),
    /// The device of this slot went.
    Unplugged(u8),
    /// A device came and did not say what it is.
    Refused(Failure),
}

impl<R: Registers, S: System> Controller<R, S> {
    /// Acts on a port where a device came or went; `None` once every port is as
    /// the driver knows it.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn next_change(&mut self) -> Option<(u8, Change)> {
        loop {
            let port = self.changed.first()?;
            if let Some(slot) = self.slot_of(port) {
                // Gone, even if another came since: the port stays to look at.
                self.release(slot);
                return Some((port, Change::Unplugged(slot)));
            }
            if !self.is_stable(port) {
                continue;
            }
            let change = match self.plug(port) {
                Ok(slot) => Change::Plugged(slot),
                // Unplugged meanwhile: the port changed again.
                Err(_) if self.changed.contains(port) => continue,
                Err(reason) => Change::Refused(reason),
            };
            return Some((port, change));
        }
    }

    /// The device of `slot`.
    ///
    /// # IRQL
    /// Any.
    pub fn device(&self, slot: u8) -> Option<&Device> {
        self.slots.get(usize::from(slot))?.as_ref()?.device.as_ref()
    }

    /// Forgets `slot`: the device keeps its place on the port, and is asked
    /// nothing more.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn release(&mut self, slot: u8) {
        let Some(gone) = self.slots.get_mut(usize::from(slot)).and_then(Option::take) else { return };
        let disabled = self.command(Trb::new(DISABLE_SLOT).with_slot(slot));
        // The controller may still write in the memory of a slot it did not
        // disable: that memory is lost.
        if disabled.is_ok_and(|event| event.code() == SUCCESS) {
            write64(&self.contexts, usize::from(slot) * 8, 0);
            self.spare.push(gone.memory);
            self.spare_bulk.extend(gone.bulk.map(|pipes| pipes.memory));
        }
    }

    fn slot_of(&self, port: u8) -> Option<u8> {
        let slot = self.slots.iter().position(|slot| slot.as_ref().is_some_and(|slot| slot.port == port))?;
        Some(slot as u8)
    }

    /// Waits until the connection of `port` stops changing: whether a device is
    /// there.
    fn is_stable(&mut self, port: u8) -> bool {
        for _ in 0..STABLE_TRIES {
            self.changed.remove(port);
            if !self.port(port).connected() {
                return false;
            }
            if !self.wait_until(STABLE_MS, |c| c.changed.contains(port)) {
                return true;
            }
        }
        self.changed.remove(port);
        false
    }

    /// Resets the device of `port`, gives it a slot and an address, and asks it
    /// what it is.
    fn plug(&mut self, port: u8) -> Result<u8, Failure> {
        let mut failure = "it does not answer";
        for attempt in 0..TRIES {
            let speed = match self.capabilities.is_usb2(port) {
                true => self.reset_port(port)?,
                false => self.train_port(port, attempt != 0)?,
            };
            let slot = self.command(Trb::new(ENABLE_SLOT))?;
            let (code, slot) = (slot.code(), slot.slot());
            if code != SUCCESS || !(1..self.slots.len()).contains(&usize::from(slot)) {
                return Err("the controller has no slot left");
            }
            match self.identify(slot, port, speed) {
                Ok(()) => return Ok(slot),
                Err(reason) => failure = reason,
            }
            self.release(slot);
            if self.changed.contains(port) {
                break;
            }
        }
        Err(failure)
    }

    /// Resets the device of `port`, which then answers at address 0; its speed.
    fn reset_port(&mut self, port: u8) -> Result<Speed, Failure> {
        let register = self.port_register(port);
        self.registers.write(register, self.port(port).reset());
        if !self.wait_until(PORT_RESET_MS, |c| !c.port(port).resetting() && c.port(port).enabled()) {
            return Err("its port does not come back from a reset");
        }
        self.pause(RECOVERY_MS);
        self.port(port).speed().ok_or("its port does not know its speed")
    }

    /// The link of a port of USB 3 trains by itself when a device comes, which then
    /// answers at address 0 (xHCI 4.3); `again` makes it begin anew. Its speed.
    fn train_port(&mut self, port: u8, again: bool) -> Result<Speed, Failure> {
        let trained = |c: &Self| !c.port(port).resetting() && c.port(port).enabled();
        if again || !self.wait_until(TRAINING_MS, trained) {
            let register = self.port_register(port);
            self.registers.write(register, self.port(port).warm_reset());
            if !self.wait_until(PORT_RESET_MS, trained) {
                return Err("its link does not train");
            }
        }
        self.pause(RECOVERY_MS);
        self.port(port).speed().ok_or("its port does not know its speed")
    }

    /// Fills `slot` for the device of `port`, gives it an address, and reads its
    /// descriptors.
    fn identify(&mut self, slot: u8, port: u8, speed: Speed) -> Result<(), Failure> {
        let block = match self.spare.pop() {
            Some(block) => block,
            None => memory(&mut self.system, DEVICE_ORDER)?,
        };
        block.zero(0, block.bytes);
        write64(&self.contexts, usize::from(slot) * 8, block.physical + OUTPUT as u64);
        let control = Ring::new(block.slice(CONTROL_RING, CONTROL_RING_BYTES));
        let start = control.position();
        self.slots[usize::from(slot)] =
            Some(Slot { memory: block, control, port, speed, device: None, endpoints: Vec::new(), bulk: None });

        // The packets of endpoint 0, before the device tells: 8 bytes is what
        // all those of full speed accept for the first ones.
        let packet = match speed {
            Speed::Low | Speed::Full => 8,
            Speed::High => 64,
            Speed::Super | Speed::SuperPlus => 512,
        };
        let input = self.input_with_slot(slot, 1 << CONTROL)?;
        let endpoint = self.context(1 + usize::from(CONTROL));
        input.write32(endpoint + 4, u32::from(packet) << 16 | CONTROL_ENDPOINT);
        write64(&input, endpoint + 8, start);
        // The average length of its transfers: a setup packet.
        input.write32(endpoint + 16, 8);
        self.change_contexts(ADDRESS_DEVICE, slot).map_err(|_| "it does not take an address")?;
        self.pause(RECOVERY_MS);

        let first = self.read_descriptor(slot, DEVICE, 8)?;
        let real = descriptors::control_packet(&first, matches!(speed, Speed::Super | Speed::SuperPlus))?;
        if real != packet && speed == Speed::Full {
            let input = self.input(slot, 1 << CONTROL)?;
            input.write32(endpoint + 4, u32::from(real) << 16 | CONTROL_ENDPOINT);
            self.change_contexts(EVALUATE_CONTEXT, slot)?;
        }
        let descriptor = descriptors::Device::parse(&self.read_descriptor(slot, DEVICE, DEVICE_BYTES)?)?;
        let head = self.read_descriptor(slot, CONFIGURATION, CONFIGURATION_BYTES)?;
        let length = descriptors::configuration_length(&head)?.min(BROUGHT_BYTES);
        let configuration = self.read_descriptor(slot, CONFIGURATION, length)?;
        self.slot(slot)?.device = Some(Device { port, speed, descriptor, configuration });
        Ok(())
    }

    pub(super) fn slot(&mut self, slot: u8) -> Result<&mut Slot, Failure> {
        self.slots.get_mut(usize::from(slot)).and_then(Option::as_mut).ok_or("no device has this slot")
    }

    /// The input context of `slot`, zeroed, which asks to change the contexts of
    /// `added`, a bit each: the slot's is the first, then endpoint 0's.
    fn input(&mut self, slot: u8, added: u32) -> Result<Dma, Failure> {
        let input = self.slot(slot)?.memory.slice(INPUT, INPUT_BYTES);
        input.zero(0, INPUT_BYTES);
        input.write32(4, added);
        Ok(input)
    }

    /// The input context of `slot`, which asks to change its slot context and
    /// those of `endpoints`, and has the first one filled.
    pub(super) fn input_with_slot(&mut self, slot: u8, endpoints: u32) -> Result<Dma, Failure> {
        let input = self.input(slot, 1 << 0 | endpoints)?;
        let used = self.slot(slot)?;
        // The last context in use, the speed, the port.
        let last = 31 - endpoints.leading_zeros();
        let words = [last << 27 | u32::from(used.speed.identifier()) << 20, u32::from(used.port) << 16];
        let context = self.context(1);
        input.write32(context, words[0]);
        input.write32(context + 4, words[1]);
        Ok(input)
    }

    /// Where the context `index` is in an input context: the first says what
    /// changes.
    pub(super) fn context(&self, index: usize) -> usize {
        index * self.capabilities.context_bytes
    }

    /// Executes `command`, which reads the input context of `slot`.
    pub(super) fn change_contexts(&mut self, command: u32, slot: u8) -> Result<(), Failure> {
        let input = self.slot(slot)?.memory.physical + INPUT as u64;
        match self.command(Trb::new(command).with_address(input).with_slot(slot))?.code() {
            SUCCESS => Ok(()),
            _ => Err("the controller refuses its contexts"),
        }
    }

    /// Asks the device of `slot` for the first `length` bytes of a descriptor.
    /// It must give all of them.
    fn read_descriptor(&mut self, slot: u8, kind: u8, length: usize) -> Result<Vec<u8>, Failure> {
        const GET_DESCRIPTOR: u8 = 6;
        let bytes = self.request(slot, [0x80, GET_DESCRIPTOR, 0, kind, 0, 0], length)?;
        if bytes.len() < length {
            return Err("it gives less of a descriptor than it said");
        }
        Ok(bytes)
    }

    /// Sends the request `setup` (its first six bytes: the kind, the request, the
    /// value, the index) to the device of `slot`, which may bring `length` bytes
    /// back, a page at most; those that came.
    ///
    /// # Errors
    /// The device refuses, or does not answer.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn request(&mut self, slot: u8, setup: [u8; 6], length: usize) -> Result<Vec<u8>, Failure> {
        let came = self.exchange(slot, setup, length.min(BROUGHT_BYTES), true)?;
        let mut bytes = alloc::vec![0; came];
        self.slot(slot)?.memory.slice(BROUGHT, BROUGHT_BYTES).copy_out(0, &mut bytes);
        Ok(bytes)
    }

    /// Sends the request `setup` to the device of `slot`, as
    /// [`Controller::request`] does, with `data`, a page at most.
    ///
    /// # Errors
    /// The device refuses, or does not answer.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn send_request(&mut self, slot: u8, setup: [u8; 6], data: &[u8]) -> Result<(), Failure> {
        if data.len() > BROUGHT_BYTES {
            return Err("it is asked too much");
        }
        self.slot(slot)?.memory.slice(BROUGHT, BROUGHT_BYTES).copy_in(0, data);
        self.exchange(slot, setup, data.len(), false).map(drop)
    }

    /// The three stages of a request, whose `length` bytes of data come (`brings`)
    /// or go; how many did.
    fn exchange(&mut self, slot: u8, setup: [u8; 6], length: usize, brings: bool) -> Result<usize, Failure> {
        let used = self.slot(slot)?;
        let brought = used.memory.slice(BROUGHT, BROUGHT_BYTES);
        let [kind, request, value_low, value_high, index_low, index_high] = setup;
        let mut block = Trb::new(SETUP);
        block.0[0] = u32::from_le_bytes([kind, request, value_low, value_high]);
        block.0[1] = u32::from(u16::from_le_bytes([index_low, index_high])) | (length as u32) << 16;
        block.0[2] = 8;
        block.0[3] |= IMMEDIATE
            | match (length, brings) {
                (0, _) => 0,
                (_, true) => DATA_FOLLOWS_IN,
                (_, false) => DATA_FOLLOWS_OUT,
            };
        used.control.push(block);
        let data = (length != 0).then(|| {
            let mut block = Trb::new(DATA).with_address(brought.physical);
            block.0[2] = length as u32;
            block.0[3] |= if brings { IN | EVENT_WANTED | EVENT_IF_SHORT } else { 0 };
            used.control.push(block)
        });
        let mut block = Trb::new(STATUS);
        // The last stage goes the other way.
        block.0[3] |= EVENT_WANTED | if length == 0 || !brings { IN } else { 0 };
        let status = used.control.push(block);

        self.request = Some(Request { slot, data, status, missing: length as u32, end: None });
        self.ring_doorbell(slot, CONTROL);
        self.wait_until(REQUEST_MS, |c| c.request.as_ref().is_none_or(|request| request.end.is_some()));
        let request = self.request.take().ok_or("it does not answer")?;
        if request.end == Some(SUCCESS) {
            return Ok(length - (request.missing as usize).min(length));
        }
        let next = self.slot(slot)?.control.position();
        self.restart(slot, CONTROL, next)?;
        Err(if request.end.is_some() { REFUSED } else { "it does not answer" })
    }

    /// Makes an endpoint of `slot` go on at `next` in its ring, after a transfer
    /// that failed (the endpoint is halted) or did not end (it still runs).
    pub(super) fn restart(&mut self, slot: u8, endpoint: u8, next: u64) -> Result<(), Failure> {
        for command in [RESET_ENDPOINT, STOP_ENDPOINT] {
            // One of the two is refused: the endpoint is not in both states.
            self.command(Trb::new(command).with_slot(slot).with_endpoint(endpoint))?;
        }
        let command = Trb::new(SET_DEQUEUE).with_address(next).with_slot(slot).with_endpoint(endpoint);
        match self.command(command)?.code() {
            SUCCESS => Ok(()),
            _ => Err("its endpoint does not restart"),
        }
    }
}
