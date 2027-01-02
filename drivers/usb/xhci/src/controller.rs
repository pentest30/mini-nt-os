//! The controller in operation: taken from the firmware, reset, given its
//! memory and started ([`Controller::bring_up`]); then its commands and its
//! events.
//!
//! One command runs at a time: the driver pushes it, rings the doorbell and
//! waits for its event, serving the others that come meanwhile.

use alloc::vec::Vec;

use hal::dma::Dma;

use crate::capabilities::{Capabilities, INTERRUPTER, PORTS, PORT_BYTES};
use crate::registers::Registers;
use crate::ring::{Events, Ring, Trb, COMMAND_COMPLETION, NO_OP_COMMAND, PORT_STATUS_CHANGE, SUCCESS, TRANSFER_EVENT};
use crate::{Failure, System};

mod bulk;
mod devices;
mod endpoints;
#[cfg(test)]
mod fake;
mod interrupts;
mod port;
#[cfg(test)]
mod tests;

pub use bulk::{RECEIVE_BYTES, SEND_BYTES, TRANSFER_BYTES};
pub use devices::{Change, Device, REFUSED};
pub use interrupts::Interrupts;
pub(crate) use port::Ports;
pub use port::{Port, Speed};

/// The operational registers (xHCI 5.4).
const USBCMD: usize = 0x00;
const USBSTS: usize = 0x04;
const PAGESIZE: usize = 0x08;
const CRCR: usize = 0x18;
const DCBAAP: usize = 0x30;
const CONFIG: usize = 0x38;

/// USBCMD: run, reset, let the interrupters interrupt.
const RUN: u32 = 1 << 0;
const RESET: u32 = 1 << 1;
const INTERRUPTS: u32 = 1 << 2;
/// USBSTS: halted, dead (a bus error of its own), an event waits, not ready.
const HALTED: u32 = 1 << 0;
const HOST_SYSTEM_ERROR: u32 = 1 << 2;
const EVENT: u32 = 1 << 3;
const NOT_READY: u32 = 1 << 11;
const HOST_CONTROLLER_ERROR: u32 = 1 << 12;

/// The registers of an interrupter (xHCI 5.5.2).
const IMAN: usize = 0x00;
const IMOD: usize = 0x04;
const ERSTSZ: usize = 0x08;
const ERSTBA: usize = 0x10;
const ERDP: usize = 0x18;
/// IMAN: an interrupt is pending (cleared by writing 1), interrupts wanted.
const PENDING: u32 = 1 << 0;
const ENABLED: u32 = 1 << 1;
/// ERDP: the driver is reading the events (cleared by writing 1): the
/// controller does not interrupt again until then.
const HANDLER_BUSY: u64 = 1 << 3;
/// At least 250 µs between two interrupts (units of 250 ns): a mouse reports
/// every millisecond at most.
const MODERATION: u32 = 1000;

/// USBLEGSUP (xHCI 7.1): the firmware holds the controller, the system wants it.
const FIRMWARE_OWNS: u32 = 1 << 16;
const SYSTEM_OWNS: u32 = 1 << 24;
/// USBLEGCTLSTS, the register after: what makes the controller call the firmware
/// (SMI), and the causes seen, cleared by writing 1.
const SMI_ENABLES: u32 = 1 << 0 | 1 << 4 | 1 << 13 | 1 << 14 | 1 << 15;
const SMI_CAUSES: u32 = 0b111 << 29;

/// How long the firmware may take to let go, and the controller to halt, to
/// reset, to execute a command, in milliseconds.
const FIRMWARE_MS: u64 = 1000;
const HALT_MS: u64 = 100;
const RESET_MS: u64 = 1000;
const COMMAND_MS: u64 = 1000;

/// The most devices Mino drives on one controller.
const SLOTS: u8 = 32;
/// Where things are in the first page given to the controller: the addresses of
/// the devices' contexts, the description of the event ring, the commands (64
/// blocks). None crosses a page, each begins on 64 bytes.
const CONTEXTS: usize = 0;
const EVENT_SEGMENTS: usize = 2048;
const COMMANDS: usize = 3072;
const COMMANDS_BYTES: usize = 1024;

/// A controller that runs.
pub struct Controller<R: Registers, S: System> {
    registers: R,
    system: S,
    capabilities: Capabilities,
    commands: Ring,
    events: Events,
    /// The command being executed: its block's address; then its event.
    executing: Option<u64>,
    executed: Option<Trb>,
    /// The request a device is asked.
    request: Option<devices::Request>,
    /// The ports where a device came or went.
    changed: Ports,
    /// The devices, by slot; none in slot 0.
    slots: Vec<Option<devices::Slot>>,
    /// The addresses of the slots' contexts, for the controller.
    contexts: Dma,
    /// The memory of devices that went.
    spare: Vec<Dma>,
    spare_bulk: Vec<bulk::Memory>,
}

impl<R: Registers, S: System> Controller<R, S> {
    /// Takes the controller of `registers`, which said `capabilities` of itself,
    /// resets it, and starts it with its first interrupter open.
    ///
    /// # Errors
    /// It does not work as the specification says, or there is no memory. It is
    /// halted then, if it still answers.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn bring_up(registers: R, capabilities: Capabilities, mut system: S) -> Result<Self, Failure> {
        let on = Bare { registers: &registers, operational: capabilities.operational };
        if let Some(legacy) = capabilities.legacy {
            take_from_the_firmware(&registers, &mut system, legacy);
        }
        on.reset(&mut system)?;
        // The controller's pages are Mm's.
        if on.read(PAGESIZE) & 1 == 0 {
            return Err("its pages are not 4 KiB long");
        }
        let (page, events) = (memory(&mut system, 0)?, Events::new(memory(&mut system, 0)?));
        if capabilities.scratchpads != 0 {
            let pages = scratchpads(&mut system, capabilities.scratchpads)?;
            write64(&page, CONTEXTS, pages);
        }
        let commands = Ring::new(page.slice(COMMANDS, COMMANDS_BYTES));
        let slots = capabilities.slots.min(SLOTS);
        on.write(CONFIG, on.read(CONFIG) & !0xFF | u32::from(slots));
        registers.write64(capabilities.operational + DCBAAP, page.physical + CONTEXTS as u64);
        registers.write64(capabilities.operational + CRCR, commands.position());

        write64(&page, EVENT_SEGMENTS, events.physical());
        page.write32(EVENT_SEGMENTS + 8, events.blocks());
        let interrupter = capabilities.runtime + INTERRUPTER;
        registers.write(interrupter + ERSTSZ, 1);
        registers.write64(interrupter + ERDP, events.dequeue());
        registers.write64(interrupter + ERSTBA, page.physical + EVENT_SEGMENTS as u64);
        registers.write(interrupter + IMOD, MODERATION);
        registers.write(interrupter + IMAN, PENDING | ENABLED);
        on.write(USBCMD, RUN | INTERRUPTS);

        let mut controller = Self {
            registers,
            system,
            capabilities,
            commands,
            events,
            executing: None,
            executed: None,
            request: None,
            changed: Ports::default(),
            slots: (0..=slots).map(|_| None).collect(),
            contexts: page.slice(CONTEXTS, (usize::from(slots) + 1) * 8),
            spare: Vec::new(),
            spare_bulk: Vec::new(),
        };
        if !controller.wait_until(HALT_MS, |c| c.operational(USBSTS) & HALTED == 0) {
            return Err("it does not start");
        }
        if controller.capabilities.port_power {
            controller.power_the_ports();
        }
        // What was there before the controller ran may not say that it came.
        for port in 1..=controller.capabilities.ports {
            if controller.port(port).connected() {
                controller.changed.insert(port);
            }
            controller.acknowledge(port);
        }
        Ok(controller)
    }

    /// # IRQL
    /// Any.
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// What the kernel gave it.
    ///
    /// # IRQL
    /// Any.
    pub fn system(&mut self) -> &mut S {
        &mut self.system
    }

    /// The state of `port`, from 1.
    ///
    /// # IRQL
    /// Any.
    pub fn port(&self, port: u8) -> Port {
        Port(self.registers.read(self.port_register(port)))
    }

    /// A command that does nothing: it goes through the rings and comes back
    /// with an event, and its interrupt.
    ///
    /// # Errors
    /// The controller does not answer, or refuses.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn no_op(&mut self) -> Result<(), Failure> {
        match self.command(Trb::new(NO_OP_COMMAND))?.code() {
            SUCCESS => Ok(()),
            _ => Err("it refuses a command that does nothing"),
        }
    }

    /// Whether the controller still works: it stops for good after an error of
    /// its own, or when its card goes.
    ///
    /// # IRQL
    /// Any.
    pub fn works(&self) -> bool {
        // All ones without a card: both errors are there too.
        self.operational(USBSTS) & (HOST_SYSTEM_ERROR | HOST_CONTROLLER_ERROR) == 0
    }

    /// Reads the events that wait and acts on them, then sends what the system has
    /// for the devices ([`System::supply`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn serve(&mut self) {
        loop {
            let mut some = false;
            while let Some(event) = self.events.take() {
                some = true;
                self.handle(event);
            }
            // The place reached, and the end of the reading: the controller may
            // interrupt again. What it wrote before that did not interrupt.
            let interrupter = self.capabilities.runtime + INTERRUPTER;
            self.registers.write64(interrupter + ERDP, self.events.dequeue() | HANDLER_BUSY);
            if !some {
                return self.supply();
            }
        }
    }

    /// Serves the events until a device comes, goes or stops giving its reports,
    /// `milliseconds` at most.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn watch(&mut self, milliseconds: u64) {
        self.wait_until(milliseconds, |c| !c.works() || c.changed.first().is_some() || c.has_stopped_endpoints());
    }

    /// Serves the events for `milliseconds`, or until the controller stops.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn pause(&mut self, milliseconds: u64) {
        self.wait_until(milliseconds, |c| !c.works());
    }

    fn handle(&mut self, event: Trb) {
        match event.kind() {
            COMMAND_COMPLETION if self.executing == Some(event.about()) => {
                self.executing = None;
                self.executed = Some(event);
            }
            PORT_STATUS_CHANGE => self.acknowledge(event.port()),
            TRANSFER_EVENT if event.endpoint() == devices::CONTROL => {
                if let Some(request) = &mut self.request {
                    request.handle(event);
                }
            }
            TRANSFER_EVENT => self.receive(event),
            // The end of a command given up, an event of a kind not asked for.
            _ => {}
        }
    }

    /// Notes a device that came to `port` or went, and clears what changed there:
    /// the port says nothing new until then.
    fn acknowledge(&mut self, port: u8) {
        if (1..=self.capabilities.ports).contains(&port) {
            let register = self.port_register(port);
            let state = Port(self.registers.read(register));
            if state.connection_changed() {
                self.changed.insert(port);
            }
            self.registers.write(register, state.acknowledged());
        }
    }

    /// Executes `command` and returns its event.
    fn command(&mut self, command: Trb) -> Result<Trb, Failure> {
        self.executed = None;
        self.executing = Some(self.commands.push(command));
        // The doorbell 0 is the commands'.
        self.ring_doorbell(0, 0);
        self.wait_until(COMMAND_MS, |c| c.executed.is_some());
        self.executing = None;
        self.executed.take().ok_or("it does not execute a command")
    }

    /// Serves the events until `done`, `milliseconds` at most. Whether it is.
    fn wait_until(&mut self, milliseconds: u64, done: impl Fn(&Self) -> bool) -> bool {
        let end = self.system.now() + milliseconds;
        loop {
            self.serve();
            if done(self) {
                return true;
            }
            let now = self.system.now();
            if now >= end {
                return false;
            }
            self.system.wait(end - now);
        }
    }

    /// Says that the ring of `endpoint` of the device of `slot` has something new.
    fn ring_doorbell(&self, slot: u8, endpoint: u8) {
        self.registers.write(self.capabilities.doorbells + 4 * usize::from(slot), u32::from(endpoint));
    }

    fn power_the_ports(&mut self) {
        for port in 1..=self.capabilities.ports {
            let register = self.port_register(port);
            let state = Port(self.registers.read(register));
            self.registers.write(register, state.powered_on());
        }
    }

    fn operational(&self, register: usize) -> u32 {
        self.registers.read(self.capabilities.operational + register)
    }

    fn port_register(&self, port: u8) -> usize {
        assert!((1..=self.capabilities.ports).contains(&port), "no such port");
        self.capabilities.operational + PORTS + usize::from(port - 1) * PORT_BYTES
    }
}

/// A controller that is not running yet: its operational registers.
struct Bare<'a, R> {
    registers: &'a R,
    operational: usize,
}

impl<R: Registers> Bare<'_, R> {
    fn read(&self, register: usize) -> u32 {
        self.registers.read(self.operational + register)
    }

    fn write(&self, register: usize, value: u32) {
        self.registers.write(self.operational + register, value);
    }

    /// Halts it, then resets it: it forgets what the firmware told it, its
    /// memory included.
    fn reset(&self, system: &mut impl System) -> Result<(), Failure> {
        self.write(USBCMD, self.read(USBCMD) & !(RUN | INTERRUPTS));
        if !until(system, HALT_MS, || self.read(USBSTS) & HALTED != 0) {
            return Err("it does not halt");
        }
        self.write(USBCMD, RESET);
        // Some controllers may not be read in the first millisecond.
        system.wait(1);
        if !until(system, RESET_MS, || self.read(USBCMD) & RESET == 0 && self.read(USBSTS) & NOT_READY == 0) {
            return Err("it does not come back from its reset");
        }
        Ok(())
    }
}

/// Asks the firmware for the controller, which it may use for its own keyboard,
/// and stops the calls to the firmware. A firmware that does not let go in time
/// loses it anyway: the reset that follows takes everything back.
fn take_from_the_firmware(registers: &impl Registers, system: &mut impl System, legacy: usize) {
    let owner = registers.read(legacy);
    if owner & FIRMWARE_OWNS != 0 {
        registers.write(legacy, owner | SYSTEM_OWNS);
        if !until(system, FIRMWARE_MS, || registers.read(legacy) & FIRMWARE_OWNS == 0) {
            registers.write(legacy, registers.read(legacy) & !FIRMWARE_OWNS | SYSTEM_OWNS);
        }
    }
    let calls = registers.read(legacy + 4);
    registers.write(legacy + 4, calls & !SMI_ENABLES | SMI_CAUSES);
}

/// Waits until `done`, `milliseconds` at most. Whether it is.
fn until(system: &mut impl System, milliseconds: u64, done: impl Fn() -> bool) -> bool {
    let end = system.now() + milliseconds;
    while !done() {
        if system.now() >= end {
            return false;
        }
        system.wait(1);
    }
    true
}

fn memory(system: &mut impl System, order: usize) -> Result<Dma, Failure> {
    system.memory(order).ok_or("no memory for it")
}

/// The `count` pages the controller wants for itself; the address of their list.
fn scratchpads(system: &mut impl System, count: usize) -> Result<u64, Failure> {
    let list = memory(system, usize::from(count * 8 > 4096))?;
    for index in 0..count {
        let page = memory(system, 0)?;
        write64(&list, index * 8, page.physical);
    }
    Ok(list.physical)
}

fn write64(memory: &Dma, offset: usize, value: u64) {
    memory.write32(offset, value as u32);
    memory.write32(offset + 4, (value >> 32) as u32);
}
