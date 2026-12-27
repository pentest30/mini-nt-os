//! The driver against a controller in memory: it reads the commands and writes
//! the events by the addresses the driver gave it, as the real one by DMA.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec::Vec;

use super::*;
use crate::ring::{LINK, TRB_BYTES};

const BAR: usize = 0x4000;
const OPERATIONAL: usize = 0x40;
const RUNTIME: usize = 0x1000;
const DOORBELLS: usize = 0x2000;
const LEGACY: usize = 0x80;
const FIRST_PORT: usize = OPERATIONAL + PORTS;

/// The controller, shared by the driver, its interrupts and the test.
#[derive(Clone)]
struct Fake(Rc<State>);

struct State {
    registers: RefCell<BTreeMap<usize, u32>>,
    /// Where the controller is in the commands and in the events, with the cycle
    /// bit of each.
    command: Cell<(u64, u32)>,
    event: Cell<(usize, u32)>,
    /// The commands it executed.
    executed: RefCell<Vec<u32>>,
    interrupted: Cell<u32>,
    /// It leaves its doorbell unanswered.
    deaf: Cell<bool>,
    /// The firmware does not let go.
    stubborn: Cell<bool>,
    stuck_in_reset: Cell<bool>,
}

impl Fake {
    fn new() -> Self {
        let registers = BTreeMap::from([
            (0x00, 0x0100_0000 | OPERATIONAL as u32),
            // 4 ports, 64 slots, 3 scratchpads; 64-byte contexts, the port power.
            (0x04, 0x0400_0140),
            (0x08, 3 << 27),
            (0x10, (LEGACY as u32 / 4) << 16 | 1 << 3 | 1 << 2 | 1),
            (0x14, DOORBELLS as u32),
            (0x18, RUNTIME as u32),
            (LEGACY, FIRMWARE_OWNS | 1),
            (LEGACY + 4, SMI_ENABLES),
            // It runs, as the firmware left it.
            (OPERATIONAL + USBCMD, RUN | INTERRUPTS),
            (OPERATIONAL + PAGESIZE, 1),
            (FIRST_PORT, 1 << 17 | 1),
        ]);
        Self(Rc::new(State {
            registers: RefCell::new(registers),
            command: Cell::new((0, 1)),
            event: Cell::new((0, 1)),
            executed: RefCell::default(),
            interrupted: Cell::new(0),
            deaf: Cell::new(false),
            stubborn: Cell::new(false),
            stuck_in_reset: Cell::new(false),
        }))
    }

    fn get(&self, offset: usize) -> u32 {
        self.0.registers.borrow().get(&offset).copied().unwrap_or(0)
    }

    fn get64(&self, offset: usize) -> u64 {
        u64::from(self.get(offset)) | u64::from(self.get(offset + 4)) << 32
    }

    fn set(&self, offset: usize, value: u32) {
        self.0.registers.borrow_mut().insert(offset, value);
    }

    /// The memory at a physical address, which is the host's here.
    fn at(physical: u64, bytes: usize) -> Dma {
        Dma { physical, address: physical as *mut u8, bytes }
    }

    /// Reads the commands up to the first that is not its own yet.
    fn execute(&self) {
        loop {
            let (address, cycle) = self.0.command.get();
            let block = Self::at(address, TRB_BYTES);
            let control = block.read32(12);
            if control & 1 != cycle {
                return;
            }
            if control >> 10 & 0x3F == LINK {
                assert_eq!(control & 2, 2, "the link changes the cycle");
                let target = u64::from(block.read32(0)) | u64::from(block.read32(4)) << 32;
                self.0.command.set((target, cycle ^ 1));
                continue;
            }
            self.0.command.set((address + TRB_BYTES as u64, cycle));
            self.0.executed.borrow_mut().push(control >> 10 & 0x3F);
            self.event([address as u32, (address >> 32) as u32, 1 << 24, COMMAND_COMPLETION << 10]);
        }
    }

    /// Writes an event, and interrupts if nobody is reading.
    fn event(&self, words: [u32; 4]) {
        let segment = Self::at(self.get64(RUNTIME + INTERRUPTER + ERSTBA), 16);
        let blocks = segment.read32(8) as usize;
        let ring = Self::at(u64::from(segment.read32(0)) | u64::from(segment.read32(4)) << 32, blocks * TRB_BYTES);
        let (next, cycle) = self.0.event.get();
        (0..3).for_each(|word| ring.write32(next * TRB_BYTES + 4 * word, words[word]));
        ring.write32(next * TRB_BYTES + 12, words[3] | cycle);
        self.0.event.set(if next + 1 == blocks { (0, cycle ^ 1) } else { (next + 1, cycle) });
        let busy = self.get(RUNTIME + INTERRUPTER + ERDP);
        self.set(OPERATIONAL + USBSTS, self.get(OPERATIONAL + USBSTS) | EVENT);
        if busy & HANDLER_BUSY as u32 == 0 {
            self.set(RUNTIME + INTERRUPTER + ERDP, busy | HANDLER_BUSY as u32);
            self.0.interrupted.set(self.0.interrupted.get() + 1);
        }
    }
}

impl Registers for Fake {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset + 4 <= BAR);
        self.get(offset)
    }

    fn write(&self, offset: usize, value: u32) {
        match offset {
            o if o == OPERATIONAL + USBCMD => {
                if value & RESET != 0 && !self.0.stuck_in_reset.get() {
                    assert_eq!(self.get(OPERATIONAL + USBSTS) & HALTED, HALTED, "a reset of a running controller");
                    self.set(OPERATIONAL + USBCMD, 0);
                    return;
                }
                self.set(offset, value);
                let status = self.get(OPERATIONAL + USBSTS);
                self.set(OPERATIONAL + USBSTS, if value & RUN != 0 { status & !HALTED } else { status | HALTED });
            }
            o if o == OPERATIONAL + USBSTS => self.set(offset, self.get(offset) & !(value & EVENT)),
            o if o == OPERATIONAL + CRCR + 4 => {
                self.set(offset, value);
                let start = self.get64(OPERATIONAL + CRCR);
                self.0.command.set((start & !0x3F, start as u32 & 1));
            }
            o if o == RUNTIME + INTERRUPTER + ERDP => {
                let busy = self.get(offset) & HANDLER_BUSY as u32 & !value;
                self.set(offset, value & !(HANDLER_BUSY as u32) | busy);
            }
            LEGACY if !self.0.stubborn.get() => self.set(offset, value & !FIRMWARE_OWNS),
            DOORBELLS => {
                assert_eq!(value, 0);
                if !self.0.deaf.get() {
                    self.execute();
                }
            }
            o if (FIRST_PORT..FIRST_PORT + 4 * PORT_BYTES).contains(&o) => {
                let kept = 1 | 0xF << 10;
                let cleared = value & 0x7F << 17;
                self.set(o, self.get(o) & (kept | 0x7F << 17) & !cleared | value & 1 << 9);
            }
            _ => self.set(offset, value),
        }
    }
}

/// The kernel: memory of the host, a clock that only waiting advances.
#[derive(Default)]
struct Host {
    blocks: Vec<std::boxed::Box<[u128]>>,
    now: u64,
    /// How many blocks it still gives.
    left: Option<usize>,
}

impl System for Host {
    fn memory(&mut self, order: usize) -> Option<Dma> {
        if let Some(left) = &mut self.left {
            *left = left.checked_sub(1)?;
        }
        let bytes = 4096 << order;
        // Twice the size, for a part of it aligned on 4 KiB.
        self.blocks.push(std::vec![0; bytes / 8].into_boxed_slice());
        let start = self.blocks.last_mut()?.as_mut_ptr() as u64;
        Some(Fake::at(start.next_multiple_of(4096), bytes))
    }

    fn now(&self) -> u64 {
        self.now
    }

    fn wait(&mut self, milliseconds: u64) {
        self.now += milliseconds;
    }
}

fn start(fake: &Fake) -> Result<Controller<Fake, Host>, Failure> {
    start_in(fake, Host::default())
}

fn start_in(fake: &Fake, system: Host) -> Result<Controller<Fake, Host>, Failure> {
    Controller::bring_up(fake.clone(), Capabilities::read(fake, BAR)?, system)
}

#[test]
fn a_controller_starts_with_its_memory_and_its_ports_powered() {
    let fake = Fake::new();
    let controller = start(&fake).expect("a controller");
    assert_eq!(fake.get(LEGACY) & (FIRMWARE_OWNS | SYSTEM_OWNS), SYSTEM_OWNS);
    assert_eq!(fake.get(LEGACY + 4), SMI_CAUSES, "no more calls to the firmware");
    assert_eq!(fake.get(OPERATIONAL + USBCMD), RUN | INTERRUPTS);
    assert_eq!(fake.get(OPERATIONAL + CONFIG), u32::from(SLOTS));
    let contexts = Fake::at(fake.get64(OPERATIONAL + DCBAAP), 8);
    let list = Fake::at(u64::from(contexts.read32(0)) | u64::from(contexts.read32(4)) << 32, 24);
    let pages: Vec<u64> =
        (0..3).map(|i| u64::from(list.read32(i * 8)) | u64::from(list.read32(i * 8 + 4)) << 32).collect();
    assert!(pages.iter().all(|&page| page != 0 && page % 4096 == 0), "{pages:x?}");
    assert!((0..4).all(|port| fake.get(FIRST_PORT + port * PORT_BYTES) & 1 << 9 != 0));
    assert!(controller.port(1).connected() && !controller.port(2).connected());
    assert!(controller.works());
}

#[test]
fn a_firmware_that_does_not_let_go_loses_the_controller() {
    let fake = Fake::new();
    fake.0.stubborn.set(true);
    assert!(start(&fake).is_ok());
    assert_eq!(fake.get(LEGACY) & (FIRMWARE_OWNS | SYSTEM_OWNS), SYSTEM_OWNS);
}

#[test]
fn commands_go_around_both_rings_and_interrupt_once_each() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    let interrupts = Interrupts::new(fake.clone(), controller.capabilities());
    assert!(!interrupts.claim(), "nothing happened yet");
    // More than the 63 commands and the 256 events that the rings hold.
    for done in 1..=600 {
        controller.no_op().expect("a command");
        assert_eq!(fake.0.interrupted.get(), done);
        assert!(interrupts.claim() && !interrupts.claim());
    }
    assert_eq!(*fake.0.executed.borrow(), std::vec![NO_OP_COMMAND; 600]);
}

#[test]
fn a_change_of_a_port_is_acknowledged_without_disabling_it() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    assert_ne!(fake.get(FIRST_PORT) & 1 << 17, 0);
    fake.event([1 << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
    // A port that the controller does not have.
    fake.event([200 << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
    controller.serve();
    assert_eq!(fake.get(FIRST_PORT), 1 | 1 << 9);
}

#[test]
fn a_controller_that_fails_is_refused() {
    let fake = Fake::new();
    fake.0.stuck_in_reset.set(true);
    assert_eq!(start(&fake).err(), Some("it does not come back from its reset"));
    let fake = Fake::new();
    fake.set(OPERATIONAL + PAGESIZE, 2);
    assert_eq!(start(&fake).err(), Some("its pages are not 4 KiB long"));
    for left in 0..6 {
        let system = Host { left: Some(left), ..Host::default() };
        assert_eq!(start_in(&Fake::new(), system).err(), Some("no memory for it"), "{left} blocks");
    }
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    fake.0.deaf.set(true);
    assert_eq!(controller.no_op(), Err("it does not execute a command"));
    fake.set(OPERATIONAL + USBSTS, u32::MAX);
    assert!(!controller.works(), "the card is gone");
}

#[test]
fn the_end_of_a_command_given_up_is_not_taken_for_another() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    fake.0.deaf.set(true);
    assert!(controller.no_op().is_err());
    // It wakes up: the late event comes with the next command's.
    fake.0.deaf.set(false);
    assert_eq!(controller.no_op(), Ok(()));
    assert_eq!(fake.0.executed.borrow().len(), 2);
    assert!(controller.executed.is_none() && controller.executing.is_none());
}
