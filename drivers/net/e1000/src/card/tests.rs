//! The driver against a card in memory: it reads and writes the rings by the
//! addresses the driver gave it, as the real one does by DMA.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::vec::Vec;

use super::interrupts::{CAUSES, LINK_CHANGED, RECEIVED};
use super::*;

const MAC: MacAddress = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Memory for one card, whose physical addresses are the host's.
struct Block(Vec<u128>);

impl Block {
    fn new(bytes: usize) -> Self {
        Self(std::vec![0; bytes.div_ceil(16)])
    }

    fn dma(&mut self) -> Dma {
        let address = self.0.as_mut_ptr().cast::<u8>();
        Dma { physical: address as u64, address, bytes: self.0.len() * 16 }
    }
}

struct Host {
    rings: Block,
    receive: Block,
    send: Block,
}

impl Host {
    fn new() -> Self {
        Self { rings: Block::new(RINGS_BYTES), receive: Block::new(RECEIVE_BYTES), send: Block::new(SEND_BYTES) }
    }

    fn memory(&mut self) -> Memory {
        Memory { rings: self.rings.dma(), receive: self.receive.dma(), send: self.send.dma() }
    }
}

/// What the card does with the frames it is given to send.
#[derive(Clone, Copy, PartialEq)]
enum Sending {
    AtOnce,
    /// It leaves them in the ring until [`Fake::send_waiting`].
    Later,
}

struct Fake {
    registers: RefCell<BTreeMap<usize, u32>>,
    eeprom: Option<[u16; 3]>,
    sending: Cell<Sending>,
    sent: RefCell<Vec<Vec<u8>>>,
    stuck_in_reset: bool,
    /// Every descriptor given back gets a damaged frame at once.
    flood: Cell<bool>,
    /// The causes that IMS opened and IMC did not close.
    open: Cell<u32>,
}

impl Fake {
    fn new() -> Self {
        let [a, b, c, d, e, f] = MAC;
        let registers = BTreeMap::from([
            (RAL0, u32::from_le_bytes([a, b, c, d])),
            (RAH0, u32::from_le_bytes([e, f, 0, 0]) | RAH_VALID),
            (STATUS, STATUS_FULL_DUPLEX | STATUS_LINK_UP | 0b10 << STATUS_SPEED_SHIFT),
            (CTRL, CTRL_PHY_RST | CTRL_ILOS),
        ]);
        Self {
            registers: RefCell::new(registers),
            eeprom: None,
            sending: Cell::new(Sending::AtOnce),
            sent: RefCell::default(),
            stuck_in_reset: false,
            flood: Cell::new(false),
            // The firmware left some open.
            open: Cell::new(u32::MAX),
        }
    }

    fn get(&self, offset: usize) -> u32 {
        self.registers.borrow().get(&offset).copied().unwrap_or(0)
    }

    fn set(&self, offset: usize, value: u32) {
        self.registers.borrow_mut().insert(offset, value);
    }

    /// The card has something to say.
    fn cause(&self, causes: u32) {
        self.set(ICR, self.get(ICR) | causes);
    }

    /// Whether the card holds its line.
    fn interrupts(&self) -> bool {
        self.get(ICR) & self.open.get() != 0
    }

    fn ring(&self, low: usize, length: usize) -> Dma {
        let physical = u64::from(self.get(low)) | u64::from(self.get(low + 4)) << 32;
        Dma { physical, address: physical as *mut u8, bytes: self.get(length) as usize }
    }

    fn buffer(ring: &Dma, descriptor: usize) -> *mut u8 {
        let low = u64::from(ring.read32(descriptor));
        (low | u64::from(ring.read32(descriptor + 4)) << 32) as *mut u8
    }

    /// Sends from the head to the tail.
    fn send_waiting(&self) {
        let ring = self.ring(TDBAL, TDLEN);
        while self.get(TDH) != self.get(TDT) {
            let index = self.get(TDH) as usize;
            let descriptor = index * DESCRIPTOR_BYTES;
            let word = ring.read32(descriptor + LENGTH);
            assert_eq!(word & 0xFF00_0000, SEND_COMMAND, "a whole frame, its check sequence added, reported");
            let length = (word & 0xFFFF) as usize;
            // SAFETY: the driver's own buffer, alive with the test's `Host`.
            let frame = unsafe { std::slice::from_raw_parts(Self::buffer(&ring, descriptor), length) };
            self.sent.borrow_mut().push(frame.to_vec());
            ring.write32(descriptor + FLAGS, DONE);
            self.set(TDH, ((index + 1) % (ring.bytes / DESCRIPTOR_BYTES)) as u32);
        }
    }

    /// Receives `frame` with `flags`, or drops it if the ring is empty.
    fn receive(&self, frame: &[u8], flags: u32) -> bool {
        if self.get(RCTL) & 1 << 1 == 0 || self.get(RDH) == self.get(RDT) {
            return false;
        }
        let ring = self.ring(RDBAL, RDLEN);
        let index = self.get(RDH) as usize;
        let descriptor = index * DESCRIPTOR_BYTES;
        // SAFETY: as `send_waiting`; a frame fits its buffer in these tests.
        unsafe { std::ptr::copy_nonoverlapping(frame.as_ptr(), Self::buffer(&ring, descriptor), frame.len()) };
        ring.write32(descriptor + LENGTH, frame.len() as u32);
        ring.write32(descriptor + FLAGS, flags);
        self.set(RDH, ((index + 1) % (ring.bytes / DESCRIPTOR_BYTES)) as u32);
        self.cause(RECEIVED);
        true
    }
}

const WHOLE: u32 = DONE | RECEIVED_END;

impl Registers for &Fake {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset < REGISTER_BYTES);
        if offset == EERD {
            let word = (self.get(EERD) >> 8 & 0xFF) as usize;
            return self.eeprom.map_or(0, |words| u32::from(words[word]) << 16 | EERD_DONE);
        }
        let value = self.get(offset);
        if offset == ICR {
            self.set(ICR, 0);
        }
        value
    }

    fn write(&self, offset: usize, value: u32) {
        assert!(offset < REGISTER_BYTES);
        match offset {
            IMS => return self.open.set(self.open.get() | value),
            IMC => return self.open.set(self.open.get() & !value),
            ICS => return self.cause(value),
            _ => {}
        }
        let value = if offset == CTRL && !self.stuck_in_reset { value & !CTRL_RST } else { value };
        self.set(offset, value);
        if offset == TDT && self.sending.get() == Sending::AtOnce {
            self.send_waiting();
        }
        if offset == RDT && self.flood.get() {
            self.receive(&[0; 60], WHOLE | 1 << 8);
        }
    }
}

/// A frame of `length` bytes that `seed` makes unlike the others.
fn frame(length: usize, seed: usize) -> Vec<u8> {
    (0..length).map(|at| (at * 7 + seed * 31) as u8).collect()
}

#[test]
fn a_card_comes_up_with_its_address_and_its_rings() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let card = Card::bring_up(&fake, host.memory()).unwrap();
    assert_eq!(card.address(), MAC);
    assert_eq!(card.link(), Some(Link { megabits: 1000, full_duplex: true }));
    assert_eq!(fake.open.get(), 0, "every interrupt closed");
    assert_eq!(fake.get(CTRL), CTRL_ASDE | CTRL_SLU, "the link up, the PHY out of its reset");
    assert_eq!(fake.get(RCTL), 0x0400_8002);
    assert_eq!(fake.get(TCTL), 0x0004_010A);
    assert_eq!(fake.get(RDLEN) % 128, 0);
    assert_eq!(fake.get(TDLEN) % 128, 0);
    assert_eq!(fake.get(RDT) as usize, RECEIVE_DESCRIPTORS - 1);
}

#[test]
fn a_card_without_a_receive_address_reads_its_eeprom() {
    let (mut fake, mut host) = (Fake::new(), Host::new());
    fake.set(RAH0, 0);
    fake.eeprom = Some([0x5452, 0x1200, 0x5634]);
    let card = Card::bring_up(&fake, host.memory()).unwrap();
    assert_eq!(card.address(), MAC);
    assert_eq!(fake.get(RAL0), 0x1200_5452, "the card filters by it");
    assert_eq!(fake.get(RAH0), 0x8000_5634);
}

#[test]
fn a_card_with_no_usable_address_is_refused() {
    let (mut fake, mut host) = (Fake::new(), Host::new());
    fake.set(RAH0, 0);
    assert_eq!(Card::bring_up(&fake, host.memory()).err(), Some(CardError::NoAddress), "a silent EEPROM");
    fake.eeprom = Some([0, 0, 0]);
    assert_eq!(Card::bring_up(&fake, host.memory()).err(), Some(CardError::NoAddress), "an empty one");
    fake.eeprom = Some([0x0001, 0x1200, 0x5634]);
    assert_eq!(Card::bring_up(&fake, host.memory()).err(), Some(CardError::NoAddress), "a group's address");
}

#[test]
fn a_card_stuck_in_its_reset_is_refused() {
    let (mut fake, mut host) = (Fake::new(), Host::new());
    fake.stuck_in_reset = true;
    assert_eq!(Card::bring_up(&fake, host.memory()).err(), Some(CardError::Reset));
}

#[test]
fn the_link_down_is_none() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let card = Card::bring_up(&fake, host.memory()).unwrap();
    fake.set(STATUS, STATUS_FULL_DUPLEX);
    assert_eq!(card.link(), None);
    fake.set(STATUS, STATUS_LINK_UP | 0b01 << STATUS_SPEED_SHIFT);
    assert_eq!(card.link(), Some(Link { megabits: 100, full_duplex: false }));
}

#[test]
fn frames_go_out_in_order_around_the_ring() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let frames: Vec<_> = (0..3 * SEND_DESCRIPTORS).map(|n| frame(HEADER_BYTES + n * 7, n)).collect();
    for frame in &frames {
        card.send(frame).unwrap();
    }
    assert_eq!(*fake.sent.borrow(), frames);
}

#[test]
fn a_full_ring_refuses_a_frame_until_the_card_sends() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    fake.sending.set(Sending::Later);
    let mut accepted = Vec::new();
    while accepted.len() < 2 * SEND_DESCRIPTORS {
        let frame = frame(60, accepted.len());
        let room = card.can_send();
        let sent = card.send(&frame);
        assert_eq!(room, sent.is_ok(), "it says what it will do");
        match sent {
            Ok(()) => accepted.push(frame),
            Err(error) => {
                assert_eq!(error, SendError::Full);
                break;
            }
        }
    }
    assert_eq!(accepted.len(), SEND_DESCRIPTORS - 1, "a full ring never looks empty to the card");
    fake.send_waiting();
    assert_eq!(*fake.sent.borrow(), accepted, "the refused frame changed none");
    assert_eq!(card.send(&frame(60, 0)), Ok(()));
}

#[test]
fn a_frame_of_the_wrong_length_is_refused() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    assert_eq!(card.send(&frame(HEADER_BYTES - 1, 0)), Err(SendError::Length));
    assert_eq!(card.send(&frame(MAXIMUM_FRAME + 1, 0)), Err(SendError::Length));
    assert_eq!(card.send(&frame(MAXIMUM_FRAME, 0)), Ok(()));
    assert_eq!(fake.sent.borrow().len(), 1);
}

#[test]
fn frames_come_in_in_order_around_the_ring() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let mut buffer = [0; MAXIMUM_FRAME];
    assert_eq!(card.receive(&mut buffer), None);
    // Batches of 50 in a ring of 128: the batches span its end.
    for batch in 0..8 {
        let frames: Vec<_> = (0..50).map(|n| frame(60 + n, batch * 50 + n)).collect();
        for frame in &frames {
            assert!(fake.receive(frame, WHOLE));
        }
        for frame in &frames {
            let length = card.receive(&mut buffer).unwrap();
            assert_eq!(&buffer[..length], &frame[..]);
        }
        assert_eq!(card.receive(&mut buffer), None);
    }
    assert_eq!(card.damaged(), 0, "a descriptor given back says nothing of its last frame");
}

#[test]
fn a_ring_left_unread_drops_frames_then_works_again() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let mut buffer = [0; MAXIMUM_FRAME];
    let kept = (0..200).filter(|&n| fake.receive(&frame(60, n), WHOLE)).count();
    assert_eq!(kept, RECEIVE_DESCRIPTORS - 1);
    for n in 0..kept {
        assert_eq!(card.receive(&mut buffer), Some(60));
        assert_eq!(buffer[..60], frame(60, n)[..]);
    }
    assert_eq!(card.receive(&mut buffer), None);
    assert!(fake.receive(&frame(80, 7), WHOLE));
    assert_eq!(card.receive(&mut buffer), Some(80));
}

#[test]
fn a_damaged_frame_is_dropped_and_the_next_one_comes() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let mut buffer = [0; MAXIMUM_FRAME];
    fake.receive(&frame(60, 1), WHOLE | 1 << 8);
    fake.receive(&frame(60, 2), DONE);
    fake.receive(&frame(HEADER_BYTES - 1, 3), WHOLE);
    fake.receive(&frame(MAXIMUM_FRAME + 1, 4), WHOLE);
    fake.receive(&frame(61, 5), WHOLE);
    assert_eq!(card.receive(&mut buffer), Some(61));
    assert_eq!(buffer[..61], frame(61, 5)[..]);
    assert_eq!(card.damaged(), 4);
}

#[test]
fn a_card_that_gives_only_damaged_frames_does_not_hold_its_caller() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let mut buffer = [0; MAXIMUM_FRAME];
    fake.flood.set(true);
    while fake.receive(&[0; 60], WHOLE | 1 << 8) {}
    assert_eq!(card.receive(&mut buffer), None);
    assert_eq!(card.damaged(), RECEIVE_DESCRIPTORS as u64, "one turn of the ring");
}

#[test]
fn the_card_interrupts_once_until_it_is_open_again() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let mut card = Card::bring_up(&fake, host.memory()).unwrap();
    let interrupts = card.interrupts();
    let mut buffer = [0; MAXIMUM_FRAME];
    assert!(!interrupts.claim(), "another card of the line");
    assert!(interrupts.open(), "closed at the start");
    assert!(!interrupts.open());
    assert_eq!(fake.open.get(), CAUSES);
    assert!(!fake.interrupts());

    fake.receive(&frame(60, 1), WHOLE);
    assert!(fake.interrupts());
    assert!(interrupts.claim());
    assert!(!fake.interrupts(), "the line falls before the end of the interrupt");
    fake.receive(&frame(61, 2), WHOLE);
    assert!(!fake.interrupts(), "closed, whatever comes");

    assert_eq!(card.receive(&mut buffer), Some(60));
    assert_eq!(card.receive(&mut buffer), Some(61));
    assert!(interrupts.open(), "to look at the card once more");
    assert!(fake.interrupts(), "what came meanwhile counts");
    assert!(interrupts.claim());
    assert!(!interrupts.claim(), "once");
}

#[test]
fn a_change_of_the_link_is_told_once() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let card = Card::bring_up(&fake, host.memory()).unwrap();
    let interrupts = card.interrupts();
    interrupts.open();
    interrupts.raise();
    assert!(fake.interrupts() && interrupts.claim(), "raised by hand");
    assert!(!interrupts.link_changed(), "a frame says nothing of the link");
    fake.set(STATUS, 0);
    interrupts.open();
    fake.cause(LINK_CHANGED);
    assert!(fake.interrupts() && interrupts.claim(), "the link interrupts too");
    assert!(interrupts.link_changed());
    assert!(!interrupts.link_changed());
    assert_eq!(interrupts.link(), None);
}

#[test]
fn a_card_can_be_closed_for_good() {
    let (fake, mut host) = (Fake::new(), Host::new());
    let card = Card::bring_up(&fake, host.memory()).unwrap();
    let interrupts = card.interrupts();
    interrupts.open();
    interrupts.raise();
    interrupts.close();
    assert!(!fake.interrupts(), "its line is free for the others");
    assert!(interrupts.open(), "and it can be open again");
    assert!(fake.interrupts());
}
