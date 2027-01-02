//! A controller in memory, for the tests: it reads the commands and writes the
//! events by the addresses the driver gave it, as the real one by DMA. Gadgets
//! are plugged into its ports ([`Fake::plug`]).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::vec::Vec;

use super::*;
use crate::ring::{LINK, NORMAL, SHORT_PACKET, TRB_BYTES};

pub const BAR: usize = 0x4000;
pub const OPERATIONAL: usize = 0x40;
pub const RUNTIME: usize = 0x1000;
const DOORBELLS: usize = 0x2000;
pub const LEGACY: usize = 0x80;
pub const FIRST_PORT: usize = OPERATIONAL + PORTS;

const CONTEXT_BYTES: usize = 64;

/// The codes of what fails: a transfer that did not arrive, a device that
/// refuses, a command in the wrong state, an endpoint that was stopped.
const TRANSACTION_ERROR: u32 = 4;
const STALL: u32 = 6;
const WRONG_STATE: u32 = 19;

/// The types of endpoints.
const BULK_OUT: u32 = 2;
const BULK_IN: u32 = 6;
const INTERRUPT_IN: u32 = 7;

/// The controller, shared by the driver, its interrupts and the test.
#[derive(Clone)]
pub struct Fake(pub Rc<State>);

/// A device that a test plugs in.
#[derive(Clone, Default)]
pub struct Gadget {
    /// As a port says it.
    pub speed: u32,
    pub device: Vec<u8>,
    pub configuration: Vec<u8>,
    /// The requests it refuses, by their second byte.
    pub refuses: Vec<u8>,
    /// How many requests it leaves without an answer.
    pub silent: usize,
    /// The setup packets it got.
    pub asked: Vec<[u8; 8]>,
    /// The data of those that bring it some.
    pub told: Vec<Vec<u8>>,
    /// What it gives by interrupts; `None` is an error on the wire.
    pub reports: VecDeque<Option<Vec<u8>>>,
    /// What it gives in bulk, the same.
    pub gives: VecDeque<Option<Vec<u8>>>,
    /// The transfers in bulk that it took: each ends with a packet that is not
    /// full. Then what it has of the next one.
    pub taken: Vec<Vec<u8>>,
    pub taking: Vec<u8>,
    /// How many transfers in bulk it refuses, and with which code.
    pub chokes: usize,
    pub choke: u32,
}

/// A slot in use: its port, the ring of each endpoint, those that are halted.
#[derive(Default)]
pub struct Used {
    pub port: u8,
    /// The words 0 and 1 of the endpoint contexts it was given.
    pub endpoints: BTreeMap<u8, [u32; 2]>,
    rings: BTreeMap<u8, (u64, u32)>,
    halted: BTreeSet<u8>,
}

pub struct State {
    registers: RefCell<BTreeMap<usize, u32>>,
    /// Where the controller is in the commands and in the events, with the cycle
    /// bit of each.
    command: Cell<(u64, u32)>,
    event: Cell<(usize, u32)>,
    /// The commands it executed.
    pub executed: RefCell<Vec<u32>>,
    pub gadgets: RefCell<BTreeMap<u8, Gadget>>,
    pub slots: RefCell<BTreeMap<u8, Used>>,
    pub interrupted: Cell<u32>,
    /// It leaves its doorbell unanswered.
    pub deaf: Cell<bool>,
    /// The firmware does not let go.
    pub stubborn: Cell<bool>,
    pub stuck_in_reset: Cell<bool>,
    /// The links of its ports of USB 3 do not train by themselves, or not at all;
    /// how many times one was made to.
    pub untrained: Cell<bool>,
    pub stubborn_link: Cell<bool>,
    pub trained: Cell<u32>,
}

impl Fake {
    pub fn new() -> Self {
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
            gadgets: RefCell::default(),
            slots: RefCell::default(),
            interrupted: Cell::new(0),
            deaf: Cell::new(false),
            stubborn: Cell::new(false),
            stuck_in_reset: Cell::new(false),
            untrained: Cell::new(false),
            stubborn_link: Cell::new(false),
            trained: Cell::new(0),
        }))
    }

    pub fn get(&self, offset: usize) -> u32 {
        self.0.registers.borrow().get(&offset).copied().unwrap_or(0)
    }

    pub fn get64(&self, offset: usize) -> u64 {
        u64::from(self.get(offset)) | u64::from(self.get(offset + 4)) << 32
    }

    pub fn set(&self, offset: usize, value: u32) {
        self.0.registers.borrow_mut().insert(offset, value);
    }

    /// The memory at a physical address, which is the host's here.
    pub fn at(physical: u64, bytes: usize) -> Dma {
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
            let parameter = u64::from(block.read32(0)) | u64::from(block.read32(4)) << 32;
            let (code, slot) = self.command(control >> 10 & 0x3F, parameter, (control >> 24) as u8, control >> 16);
            let words = [address as u32, (address >> 32) as u32, code << 24];
            self.event([words[0], words[1], words[2], COMMAND_COMPLETION << 10 | u32::from(slot) << 24]);
        }
    }

    /// Executes a command; its code, and the slot it is about.
    fn command(&self, kind: u32, parameter: u64, slot: u8, endpoint: u32) -> (u32, u8) {
        let endpoint = (endpoint & 0x1F) as u8;
        let mut slots = self.0.slots.borrow_mut();
        if kind == NO_OP_COMMAND {
            return (1, 0);
        }
        if kind == 9 {
            let free = (1..=self.get(OPERATIONAL + CONFIG) as u8).find(|slot| !slots.contains_key(slot));
            return free.map_or((9, 0), |slot| {
                slots.insert(slot, Used::default());
                (1, slot)
            });
        }
        let used = slots.get_mut(&slot).expect("a command about a slot that is not enabled");
        let output = Self::at(self.get64(OPERATIONAL + DCBAAP), 2048).read32(usize::from(slot) * 8);
        match kind {
            10 => {
                slots.remove(&slot);
            }
            11..=13 => {
                assert_ne!(output, 0, "a slot without its context");
                let input = Self::at(parameter, 33 * CONTEXT_BYTES);
                let (dropped, added) = (input.read32(0), input.read32(4));
                assert_eq!(dropped, 0);
                assert_eq!(added & 0b11, [0b11, 0b01, 0b10][kind as usize - 11], "the contexts of command {kind}");
                if added & 1 != 0 {
                    let [first, second] = [0, 4].map(|word| input.read32(CONTEXT_BYTES + word));
                    assert_eq!(first >> 27, 31 - added.leading_zeros(), "the last context");
                    used.port = (second >> 16) as u8;
                    let speed = self.0.gadgets.borrow().get(&used.port).map_or(0, |gadget| gadget.speed);
                    if speed != first >> 20 & 0xF {
                        return (TRANSACTION_ERROR, slot);
                    }
                }
                for index in (1..32).filter(|index| added & 1 << index != 0) {
                    let at = CONTEXT_BYTES * (1 + index as usize);
                    let words = [0, 4, 8, 12].map(|word| input.read32(at + word));
                    let usual = input.read32(at + 16);
                    if kind == 12 {
                        assert_eq!(words[1] >> 1 & 3, 3, "three tries");
                        assert_ne!(usual & 0xFFFF, 0, "the usual length of a transfer");
                        match words[1] >> 3 & 7 {
                            BULK_OUT => assert_eq!((index % 2, words[0], usual >> 16), (0, 0, 0)),
                            BULK_IN => assert_eq!((index % 2, words[0], usual >> 16), (1, 0, 0)),
                            INTERRUPT_IN => assert_eq!(index % 2, 1),
                            other => panic!("an endpoint of type {other}"),
                        }
                    }
                    used.endpoints.insert(index, [words[0], words[1]]);
                    if kind != 13 {
                        let start = u64::from(words[2] & !0xF) | u64::from(words[3]) << 32;
                        used.rings.insert(index, (start, words[2] & 1));
                    }
                }
            }
            14 if used.halted.remove(&endpoint) => {}
            15 if !used.halted.contains(&endpoint) => {}
            16 if !used.halted.contains(&endpoint) => {
                used.rings.insert(endpoint, (parameter & !0xF, parameter as u32 & 1));
            }
            14..=16 => return (WRONG_STATE, slot),
            _ => panic!("command {kind}"),
        }
        (1, slot)
    }

    /// The next block of a ring, if the driver gave it: its address and its words.
    fn block(&self, slot: u8, endpoint: u8) -> Option<(u64, [u32; 4])> {
        let mut slots = self.0.slots.borrow_mut();
        let used = slots.get_mut(&slot)?;
        if used.halted.contains(&endpoint) {
            return None;
        }
        let position = used.rings.get_mut(&endpoint)?;
        loop {
            let (address, cycle) = *position;
            let block = Self::at(address, TRB_BYTES);
            let words = [0, 4, 8, 12].map(|word| block.read32(word));
            if words[3] & 1 != cycle {
                return None;
            }
            if words[3] >> 10 & 0x3F != LINK {
                position.0 += TRB_BYTES as u64;
                return Some((address, words));
            }
            *position = (u64::from(words[0]) | u64::from(words[1]) << 32, cycle ^ 1);
        }
    }

    fn halt(&self, slot: u8, endpoint: u8) {
        self.0.slots.borrow_mut().get_mut(&slot).expect("a slot").halted.insert(endpoint);
    }

    /// The end of a transfer.
    fn transferred(&self, slot: u8, endpoint: u8, block: u64, code: u32, missing: usize) {
        let control = TRANSFER_EVENT << 10 | u32::from(endpoint) << 16 | u32::from(slot) << 24;
        self.event([block as u32, (block >> 32) as u32, code << 24 | missing as u32, control]);
    }

    /// The requests that wait in the ring of endpoint 0 of `slot`.
    fn answer(&self, slot: u8) {
        while let Some((setup, words)) = self.block(slot, 1) {
            assert_eq!((words[3] >> 10 & 0x3F, words[2]), (2, 8), "a request begins with its setup packet");
            let mut packet = [0; 8];
            packet[..4].copy_from_slice(&words[0].to_le_bytes());
            packet[4..].copy_from_slice(&words[1].to_le_bytes());
            let length = usize::from(u16::from_le_bytes([packet[6], packet[7]]));
            let port = self.0.slots.borrow()[&slot].port;
            let mut gadgets = self.0.gadgets.borrow_mut();
            let Some(gadget) = gadgets.get_mut(&port) else {
                drop(gadgets);
                self.halt(slot, 1);
                return self.transferred(slot, 1, setup, TRANSACTION_ERROR, 0);
            };
            if gadget.silent != 0 {
                gadget.silent -= 1;
                return;
            }
            gadget.asked.push(packet);
            let brings = packet[0] & 0x80 != 0;
            let follows = match (length, brings) {
                (0, _) => 0,
                (_, true) => 3,
                (_, false) => 2,
            };
            assert_eq!((words[3] >> 16 & 3, words[3] >> 6 & 1), (follows, 1), "what follows the setup packet");
            let refused = gadget.refuses.contains(&packet[1]);
            let answer = match (packet[1], packet[3]) {
                (6, 1) => gadget.device.clone(),
                (6, 2) => gadget.configuration.clone(),
                _ => Vec::new(),
            };
            drop(gadgets);
            if refused {
                self.halt(slot, 1);
                return self.transferred(slot, 1, setup, STALL, 0);
            }
            if length != 0 {
                let (data, words) = self.block(slot, 1).expect("the data stage");
                assert_eq!((words[3] >> 10 & 0x3F, words[2] as usize), (3, length));
                assert_eq!(words[3] >> 16 & 1 != 0, brings, "the way of the data");
                let memory = Self::at(u64::from(words[0]) | u64::from(words[1]) << 32, length);
                if brings {
                    let came = answer.len().min(length);
                    memory.copy_in(0, &answer[..came]);
                    let code = if came < length { u32::from(SHORT_PACKET) } else { 1 };
                    self.transferred(slot, 1, data, code, length - came);
                } else {
                    let mut told = std::vec![0; length];
                    memory.copy_out(0, &mut told);
                    self.0.gadgets.borrow_mut().get_mut(&port).expect("a gadget").told.push(told);
                }
            }
            let (status, words) = self.block(slot, 1).expect("the status stage");
            assert_eq!(words[3] >> 10 & 0x3F, 4);
            assert_eq!(words[3] >> 16 & 1 != 0, length == 0 || !brings, "the last stage goes the other way");
            self.transferred(slot, 1, status, 1, 0);
        }
    }

    /// Lets the gadget of `slot` give what waits, or take what it is given, while
    /// the driver has buffers.
    fn give(&self, slot: u8, endpoint: u8) {
        let (port, kind) = {
            let slots = self.0.slots.borrow();
            (slots[&slot].port, slots[&slot].endpoints[&endpoint][1] >> 3 & 7)
        };
        if kind == BULK_OUT {
            return self.take(slot, endpoint, port);
        }
        loop {
            let queue = |gadget: &mut Gadget| match kind {
                BULK_IN => gadget.gives.pop_front(),
                _ => gadget.reports.pop_front(),
            };
            let waiting = |gadget: &Gadget| if kind == BULK_IN { gadget.gives.len() } else { gadget.reports.len() };
            if self.0.gadgets.borrow().get(&port).is_none_or(|gadget| waiting(gadget) == 0) {
                return;
            }
            let Some((address, words)) = self.block(slot, endpoint) else { return };
            assert_eq!(words[3] >> 10 & 0x3F, NORMAL);
            let report = self.0.gadgets.borrow_mut().get_mut(&port).and_then(queue);
            let length = words[2] as usize;
            match report.expect("a report") {
                Some(report) => {
                    Self::at(u64::from(words[0]) | u64::from(words[1]) << 32, length).copy_in(0, &report);
                    let code = if report.len() < length { u32::from(SHORT_PACKET) } else { 1 };
                    self.transferred(slot, endpoint, address, code, length - report.len());
                }
                None => {
                    self.halt(slot, endpoint);
                    self.transferred(slot, endpoint, address, TRANSACTION_ERROR, length);
                }
            }
        }
    }

    /// The gadget of `port` takes what the driver sends it in bulk.
    fn take(&self, slot: u8, endpoint: u8, port: u8) {
        let packet = self.0.slots.borrow()[&slot].endpoints[&endpoint][1] >> 16;
        while let Some((address, words)) = self.block(slot, endpoint) {
            assert_eq!(words[3] >> 10 & 0x3F, NORMAL);
            assert_ne!(words[3] >> 5 & 1, 0, "its event is wanted");
            let mut bytes = std::vec![0; words[2] as usize & 0x1_FFFF];
            Self::at(u64::from(words[0]) | u64::from(words[1]) << 32, bytes.len()).copy_out(0, &mut bytes);
            let mut gadgets = self.0.gadgets.borrow_mut();
            let gadget = gadgets.get_mut(&port).filter(|gadget| gadget.chokes == 0);
            let Some(gadget) = gadget else {
                let code = gadgets.get_mut(&port).map_or(0, |gadget| {
                    gadget.chokes -= 1;
                    gadget.choke
                });
                drop(gadgets);
                self.halt(slot, endpoint);
                return self.transferred(slot, endpoint, address, if code == 0 { TRANSACTION_ERROR } else { code }, 0);
            };
            gadget.taking.extend(&bytes);
            if !bytes.len().is_multiple_of(packet as usize) || bytes.is_empty() {
                let whole = std::mem::take(&mut gadget.taking);
                gadget.taken.push(whole);
            }
            drop(gadgets);
            self.transferred(slot, endpoint, address, 1, 0);
        }
    }

    /// The gadget of `port` has something to say.
    pub fn say(&self, port: u8, report: Option<&[u8]>) {
        self.0.gadgets.borrow_mut().get_mut(&port).expect("a gadget").reports.push_back(report.map(<[u8]>::to_vec));
        self.look_at(port);
    }

    /// The gadget of `port` gives `transfer` in bulk.
    pub fn pour(&self, port: u8, transfer: Option<&[u8]>) {
        self.0.gadgets.borrow_mut().get_mut(&port).expect("a gadget").gives.push_back(transfer.map(<[u8]>::to_vec));
        self.look_at(port);
    }

    fn look_at(&self, port: u8) {
        let listened: Vec<(u8, u8)> = {
            let slots = self.0.slots.borrow();
            let of_port = slots.iter().filter(|(_, used)| used.port == port);
            of_port.flat_map(|(&slot, used)| used.rings.keys().map(move |&endpoint| (slot, endpoint))).collect()
        };
        listened.into_iter().filter(|&(_, endpoint)| endpoint != 1).for_each(|(slot, endpoint)| {
            self.give(slot, endpoint);
        });
    }

    /// Its ports of USB 2 are `count` ports from `first`: it says so in a
    /// capability, after that of the firmware.
    pub fn usb2_ports(&self, first: u32, count: u32) {
        self.set(LEGACY, self.get(LEGACY) | 4 << 8);
        self.set(LEGACY + 16, 0x0200_0002);
        self.set(LEGACY + 20, u32::from_le_bytes(*b"USB "));
        self.set(LEGACY + 24, count << 8 | first);
    }

    /// Plugs `gadget` into `port`, or pulls out what is there.
    pub fn plug(&self, port: u8, gadget: Option<Gadget>) {
        let register = FIRST_PORT + usize::from(port - 1) * PORT_BYTES;
        let connected = u32::from(gadget.is_some());
        // A link of USB 3 trains by itself: the port is enabled at once.
        let speed = gadget.as_ref().map_or(0, |gadget| gadget.speed);
        let trained = speed >= 4 && !self.0.untrained.get();
        let link = if trained { 1 << 1 | speed << 10 } else { 0 };
        match gadget {
            Some(gadget) => self.0.gadgets.borrow_mut().insert(port, gadget),
            None => self.0.gadgets.borrow_mut().remove(&port),
        };
        self.set(register, self.get(register) & (1 << 9 | 0x7F << 17) | 1 << 17 | connected | link);
        self.event([u32::from(port) << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
    }

    /// Writes an event, and interrupts if nobody is reading.
    pub fn event(&self, words: [u32; 4]) {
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
            o if (DOORBELLS..DOORBELLS + 256 * 4).contains(&o) => {
                if self.0.deaf.get() {
                    return;
                }
                match (((o - DOORBELLS) / 4) as u8, value as u8) {
                    (0, target) => {
                        assert_eq!(target, 0);
                        self.execute();
                    }
                    (slot, 1) => self.answer(slot),
                    (slot, endpoint) => self.give(slot, endpoint),
                }
            }
            o if (FIRST_PORT..FIRST_PORT + 4 * PORT_BYTES).contains(&o) => {
                // A 1 clears a change, and disables the port.
                let kept = 1 | 1 << 1 | 0xF << 10 | 0x7F << 17;
                let cleared = value & (1 << 1 | 0x7F << 17);
                self.set(o, self.get(o) & kept & !cleared | value & 1 << 9);
                let port = ((o - FIRST_PORT) / PORT_BYTES + 1) as u8;
                let speed = self.0.gadgets.borrow().get(&port).map(|gadget| gadget.speed);
                let warm = value & 1 << 31 != 0;
                if warm {
                    self.0.trained.set(self.0.trained.get() + 1);
                }
                let resets = if warm { !self.0.stubborn_link.get() } else { value & 1 << 4 != 0 };
                if let (true, Some(speed)) = (resets, speed) {
                    assert_eq!(warm, speed >= 4, "the reset of the other kind of port");
                    self.set(o, self.get(o) & !(0xF << 10) | 1 << 1 | speed << 10 | 1 << 21);
                    self.event([u32::from(port) << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
                }
            }
            _ => self.set(offset, value),
        }
    }
}

/// The kernel: memory of the host, a clock that only waiting advances.
#[derive(Default)]
pub struct Host {
    /// The memory it gave.
    pub blocks: Vec<std::boxed::Box<[u128]>>,
    pub now: u64,
    /// How many blocks it still gives.
    pub left: Option<usize>,
    /// The reports that came: the slot, the endpoint, the bytes.
    pub reports: Vec<(u8, u8, Vec<u8>)>,
    /// What came in bulk, and what is to go, each with its slot.
    pub received: Vec<(u8, Vec<u8>)>,
    pub outgoing: VecDeque<(u8, Vec<u8>)>,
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

    fn report(&mut self, slot: u8, endpoint: u8, report: &[u8]) {
        self.reports.push((slot, endpoint, report.to_vec()));
    }

    fn received(&mut self, slot: u8, transfer: &[u8]) {
        self.received.push((slot, transfer.to_vec()));
    }

    fn supply(&mut self, slot: u8, transfer: &mut [u8]) -> Option<usize> {
        let (_, bytes) = self.outgoing.pop_front_if(|(to, _)| *to == slot)?;
        transfer[..bytes.len()].copy_from_slice(&bytes);
        Some(bytes.len())
    }
}

pub fn start(fake: &Fake) -> Result<Controller<Fake, Host>, Failure> {
    start_in(fake, Host::default())
}

pub fn start_in(fake: &Fake, system: Host) -> Result<Controller<Fake, Host>, Failure> {
    Controller::bring_up(fake.clone(), Capabilities::read(fake, BAR)?, system)
}
