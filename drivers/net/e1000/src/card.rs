//! The card in operation: its registers, its reset, its two descriptor rings.
//!
//! A card is driven at PASSIVE_LEVEL by one caller at a time (`&mut self`). Its
//! interrupts ([`Interrupts`]) are apart: they only say that it is worth a look.
//!
//! A descriptor belongs to the card from the write of the ring's tail (RDT,
//! TDT) that passes over it until the card sets its DD bit; the driver reads or
//! writes its buffer only outside that span. The processor does not reorder its
//! stores; a fence keeps the compiler from moving a copy across the store or
//! the load that changes the owner.

use core::hint::spin_loop;
use core::sync::atomic::{fence, Ordering};

use hal::dma::Dma;

mod interrupts;

pub use interrupts::Interrupts;

/// The registers of the card, by offset in its memory BAR.
///
/// # IRQL
/// Any, for both: one access to the card.
pub trait Registers {
    fn read(&self, offset: usize) -> u32;
    fn write(&self, offset: usize, value: u32);
}

/// The registers in memory at a kernel address (the direct map of BAR 0).
#[derive(Clone, Copy)]
pub struct Mmio {
    base: usize,
}

impl Mmio {
    /// # IRQL
    /// Any.
    ///
    /// # Safety
    /// `base` is the kernel address of the card's register block
    /// ([`REGISTER_BYTES`] bytes), mapped for the system's life, and only this
    /// driver touches it.
    pub unsafe fn new(base: usize) -> Self {
        Self { base }
    }
}

impl Registers for Mmio {
    fn read(&self, offset: usize) -> u32 {
        // SAFETY: `new`'s contract makes `base + offset` a register of the
        // block for every offset this module uses (below REGISTER_BYTES);
        // volatile, as the card changes them.
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u32) }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: as `read`.
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u32, value) }
    }
}

/// The size of the register block (BAR 0).
pub const REGISTER_BYTES: usize = 0x2_0000;

const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const EERD: usize = 0x0014;
const FCAL: usize = 0x0028;
const FCAH: usize = 0x002C;
const FCT: usize = 0x0030;
/// The interrupt causes (cleared by reading them), those to raise by hand, those
/// to open, those to close.
const ICR: usize = 0x00C0;
const ICS: usize = 0x00C8;
const IMS: usize = 0x00D0;
const IMC: usize = 0x00D8;
const RCTL: usize = 0x0100;
const FCTTV: usize = 0x0170;
const TCTL: usize = 0x0400;
const TIPG: usize = 0x0410;
const RDBAL: usize = 0x2800;
const RDBAH: usize = 0x2804;
const RDLEN: usize = 0x2808;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;
const TDBAL: usize = 0x3800;
const TDBAH: usize = 0x3804;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
/// The multicast table, 128 words.
const MTA: usize = 0x5200;
const MTA_WORDS: usize = 128;
/// The first receive address: its low four bytes, then the high two and the
/// valid bit.
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;

const CTRL_LRST: u32 = 1 << 3;
/// Auto-speed detection, and "set link up".
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_ILOS: u32 = 1 << 7;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const CTRL_PHY_RST: u32 = 1 << 31;

const STATUS_FULL_DUPLEX: u32 = 1 << 0;
const STATUS_LINK_UP: u32 = 1 << 1;
const STATUS_SPEED_SHIFT: u32 = 6;

const EERD_START: u32 = 1 << 0;
const EERD_DONE: u32 = 1 << 4;
const RAH_VALID: u32 = 1 << 31;

/// RCTL: enabled, broadcasts accepted, 2 048-byte buffers (BSIZE 0), the frame
/// check sequence stripped. No long frame: one never spans two buffers.
const RCTL_VALUE: u32 = 1 << 1 | 1 << 15 | 1 << 26;
/// TCTL: enabled, short frames padded, the collision threshold (16) and
/// distance (64, full duplex) the manual gives.
const TCTL_VALUE: u32 = 1 << 1 | 1 << 3 | 0x10 << 4 | 0x40 << 12;
/// TIPG: the manual's inter-packet gaps for copper (10, 8, 6).
const TIPG_VALUE: u32 = 10 | 8 << 10 | 6 << 20;

/// A legacy descriptor: the buffer's address (8 bytes); the length (2) and, to
/// send, the checksum offset and the command (1 each); the status (1)...
const DESCRIPTOR_BYTES: usize = 16;
/// Where the words of a descriptor are.
const LENGTH: usize = 8;
const FLAGS: usize = 12;
/// The status of either ring: the card is done with the descriptor.
const DONE: u32 = 1 << 0;
/// A received frame ends in this descriptor.
const RECEIVED_END: u32 = 1 << 1;
/// The error byte of a received frame, beside its status.
const RECEIVED_ERRORS: u32 = 0xFF << 8;
/// The command of a sent frame: it ends here, the card adds its check
/// sequence, and reports it done.
const SEND_COMMAND: u32 = (1 << 0 | 1 << 1 | 1 << 3) << 24;

/// Descriptors of each ring; a ring's length is a multiple of 128 bytes.
const RECEIVE_DESCRIPTORS: usize = 128;
const SEND_DESCRIPTORS: usize = 64;
/// Bytes of the buffer of a descriptor.
const BUFFER_BYTES: usize = 2048;

/// Bytes of the memory that holds both rings, 16-byte aligned.
pub const RINGS_BYTES: usize = (RECEIVE_DESCRIPTORS + SEND_DESCRIPTORS) * DESCRIPTOR_BYTES;
/// Bytes of the buffers of each ring.
pub const RECEIVE_BYTES: usize = RECEIVE_DESCRIPTORS * BUFFER_BYTES;
pub const SEND_BYTES: usize = SEND_DESCRIPTORS * BUFFER_BYTES;

/// The longest frame, without its check sequence: 14 bytes of header, 1 500 of
/// data.
pub const MAXIMUM_FRAME: usize = 1514;
/// The header of a frame, the least a caller may send; the card pads it.
pub const HEADER_BYTES: usize = 14;

/// How many register reads a wait may take before giving up: each read of an
/// emulated register leaves the guest, so this is well over the milliseconds
/// that a real card takes.
const SPINS: u32 = 100_000;

/// An Ethernet address.
pub type MacAddress = [u8; 6];

/// The card cannot be driven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardError {
    /// The card did not leave its reset.
    Reset,
    /// Neither its receive address nor its EEPROM gives a station address.
    NoAddress,
}

/// Why a frame was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// Every descriptor waits for the card.
    Full,
    /// Shorter than a header, or longer than [`MAXIMUM_FRAME`].
    Length,
}

/// The link as the card sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub megabits: u32,
    pub full_duplex: bool,
}

/// The memory a card works in, physically contiguous each, under 4 GiB or not.
pub struct Memory {
    /// [`RINGS_BYTES`], 16-byte aligned.
    pub rings: Dma,
    /// [`RECEIVE_BYTES`].
    pub receive: Dma,
    /// [`SEND_BYTES`].
    pub send: Dma,
}

/// A card out of its reset, its rings running.
pub struct Card<R: Registers> {
    registers: R,
    receive_ring: Dma,
    receive_buffers: Dma,
    send_ring: Dma,
    send_buffers: Dma,
    address: MacAddress,
    /// The next descriptor the card fills.
    next_receive: usize,
    /// The next descriptor to send with.
    next_send: usize,
    /// Frames the card received with an error, dropped here.
    damaged: u64,
}

impl<R: Registers> Card<R> {
    /// Resets the card and starts both rings in `memory`, which the card keeps.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Polls the card for milliseconds at most.
    ///
    /// # Panics
    /// If a part of `memory` is smaller than its size.
    pub fn bring_up(registers: R, memory: Memory) -> Result<Self, CardError> {
        let receive_ring = memory.rings.slice(0, RECEIVE_DESCRIPTORS * DESCRIPTOR_BYTES);
        let send_ring = memory.rings.slice(receive_ring.bytes, SEND_DESCRIPTORS * DESCRIPTOR_BYTES);
        let receive_buffers = memory.receive.slice(0, RECEIVE_BYTES);
        let send_buffers = memory.send.slice(0, SEND_BYTES);

        // The firmware may have used the card: its interrupts and its DMA stop
        // before the reset.
        registers.write(IMC, u32::MAX);
        registers.write(RCTL, 0);
        registers.write(TCTL, 0);
        registers.write(CTRL, registers.read(CTRL) | CTRL_RST);
        wait(|| registers.read(CTRL) & CTRL_RST == 0).ok_or(CardError::Reset)?;
        registers.write(IMC, u32::MAX);
        // Reading the causes clears them.
        registers.read(ICR);

        let address = station_address(&registers).ok_or(CardError::NoAddress)?;

        let control = registers.read(CTRL) & !(CTRL_LRST | CTRL_ILOS | CTRL_VME | CTRL_PHY_RST);
        registers.write(CTRL, control | CTRL_ASDE | CTRL_SLU);
        // No flow control.
        for register in [FCAL, FCAH, FCT, FCTTV] {
            registers.write(register, 0);
        }
        for word in 0..MTA_WORDS {
            registers.write(MTA + 4 * word, 0);
        }

        let mut card = Self {
            registers,
            receive_ring,
            receive_buffers,
            send_ring,
            send_buffers,
            address,
            next_receive: 0,
            next_send: 0,
            damaged: 0,
        };
        card.start_receiving();
        card.start_sending();
        Ok(card)
    }

    fn start_receiving(&mut self) {
        for index in 0..RECEIVE_DESCRIPTORS {
            self.offer(index);
        }
        fence(Ordering::Release);
        self.registers.write(RDBAL, self.receive_ring.physical as u32);
        self.registers.write(RDBAH, (self.receive_ring.physical >> 32) as u32);
        self.registers.write(RDLEN, self.receive_ring.bytes as u32);
        self.registers.write(RDH, 0);
        self.registers.write(RCTL, RCTL_VALUE);
        // One descriptor stays out: head equal to tail is an empty ring.
        self.registers.write(RDT, RECEIVE_DESCRIPTORS as u32 - 1);
    }

    /// Fills receive descriptor `index` for the card: its buffer, no status.
    fn offer(&self, index: usize) {
        let descriptor = index * DESCRIPTOR_BYTES;
        let buffer = self.receive_buffers.physical + (index * BUFFER_BYTES) as u64;
        self.receive_ring.write32(descriptor, buffer as u32);
        self.receive_ring.write32(descriptor + 4, (buffer >> 32) as u32);
        self.receive_ring.write32(descriptor + LENGTH, 0);
        self.receive_ring.write32(descriptor + FLAGS, 0);
    }

    fn start_sending(&mut self) {
        // Every descriptor done: free.
        for index in 0..SEND_DESCRIPTORS {
            self.send_ring.write32(index * DESCRIPTOR_BYTES + FLAGS, DONE);
        }
        fence(Ordering::Release);
        self.registers.write(TDBAL, self.send_ring.physical as u32);
        self.registers.write(TDBAH, (self.send_ring.physical >> 32) as u32);
        self.registers.write(TDLEN, self.send_ring.bytes as u32);
        self.registers.write(TDH, 0);
        self.registers.write(TDT, 0);
        self.registers.write(TIPG, TIPG_VALUE);
        self.registers.write(TCTL, TCTL_VALUE);
    }

    /// The card's station address.
    ///
    /// # IRQL
    /// Any.
    pub fn address(&self) -> MacAddress {
        self.address
    }

    /// The link, or `None` while it is down.
    ///
    /// # IRQL
    /// Any.
    pub fn link(&self) -> Option<Link> {
        link_of(&self.registers)
    }

    /// Frames received with an error since the start, all dropped.
    ///
    /// # IRQL
    /// Any.
    pub fn damaged(&self) -> u64 {
        self.damaged
    }

    /// Whether [`Card::send`] has room for a frame: the descriptor after the
    /// next one becomes the tail, and the card must have left it, or the tail
    /// would catch the head and the ring look empty. The next one was that one
    /// at the send before, so it is free.
    ///
    /// # IRQL
    /// Any.
    pub fn can_send(&self) -> bool {
        let after = (self.next_send + 1) % SEND_DESCRIPTORS;
        self.send_ring.read32(after * DESCRIPTOR_BYTES + FLAGS) & DONE != 0
    }

    /// Sends `frame`, header included, without its check sequence. It is copied:
    /// the card sends it after the return.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), SendError> {
        if !(HEADER_BYTES..=MAXIMUM_FRAME).contains(&frame.len()) {
            return Err(SendError::Length);
        }
        if !self.can_send() {
            return Err(SendError::Full);
        }
        fence(Ordering::Acquire);
        let descriptor = self.next_send * DESCRIPTOR_BYTES;
        let next = (self.next_send + 1) % SEND_DESCRIPTORS;
        let buffer = self.next_send * BUFFER_BYTES;
        self.send_buffers.copy_in(buffer, frame);
        let physical = self.send_buffers.physical + buffer as u64;
        self.send_ring.write32(descriptor, physical as u32);
        self.send_ring.write32(descriptor + 4, (physical >> 32) as u32);
        self.send_ring.write32(descriptor + LENGTH, frame.len() as u32 | SEND_COMMAND);
        self.send_ring.write32(descriptor + FLAGS, 0);
        fence(Ordering::Release);
        self.next_send = next;
        self.registers.write(TDT, next as u32);
        Ok(())
    }

    /// The next frame received, copied in `buffer` (at least [`MAXIMUM_FRAME`]
    /// bytes for a whole one), header included, without its check sequence: its
    /// length, or `None` when none waits.
    ///
    /// Damaged frames are skipped, one turn of the ring at most: a card that
    /// gives nothing else cannot hold its caller.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        for _ in 0..RECEIVE_DESCRIPTORS {
            let index = self.next_receive;
            let descriptor = index * DESCRIPTOR_BYTES;
            let flags = self.receive_ring.read32(descriptor + FLAGS);
            if flags & DONE == 0 {
                return None;
            }
            fence(Ordering::Acquire);
            let length = (self.receive_ring.read32(descriptor + LENGTH) & 0xFFFF) as usize;
            // The card says the length: it is checked before it is used.
            let whole = flags & (RECEIVED_END | RECEIVED_ERRORS) == RECEIVED_END;
            let good = whole && (HEADER_BYTES..=BUFFER_BYTES).contains(&length) && length <= buffer.len();
            if good {
                self.receive_buffers.copy_out(index * BUFFER_BYTES, &mut buffer[..length]);
            } else {
                self.damaged += 1;
            }
            self.offer(index);
            fence(Ordering::Release);
            self.next_receive = (index + 1) % RECEIVE_DESCRIPTORS;
            // The tail is the last descriptor given back.
            self.registers.write(RDT, index as u32);
            if good {
                return Some(length);
            }
        }
        None
    }
}

fn link_of(registers: &impl Registers) -> Option<Link> {
    let status = registers.read(STATUS);
    (status & STATUS_LINK_UP != 0).then_some(Link {
        megabits: match status >> STATUS_SPEED_SHIFT & 0b11 {
            0b00 => 10,
            0b01 => 100,
            _ => 1000,
        },
        full_duplex: status & STATUS_FULL_DUPLEX != 0,
    })
}

/// Polls `done`, [`SPINS`] times at most.
fn wait(mut done: impl FnMut() -> bool) -> Option<()> {
    for _ in 0..SPINS {
        if done() {
            return Some(());
        }
        spin_loop();
    }
    None
}

/// The station address: the first receive address, which the card loads from
/// its EEPROM at the reset, or the EEPROM's first three words.
fn station_address(registers: &impl Registers) -> Option<MacAddress> {
    let high = registers.read(RAH0);
    if high & RAH_VALID != 0 {
        let [a, b, c, d] = registers.read(RAL0).to_le_bytes();
        let [e, f, ..] = high.to_le_bytes();
        return usable([a, b, c, d, e, f]);
    }
    let mut address = [0; 6];
    for word in 0..3 {
        address[2 * word..2 * word + 2].copy_from_slice(&eeprom_word(registers, word as u32)?.to_le_bytes());
    }
    let address = usable(address)?;
    let [a, b, c, d, e, f] = address;
    registers.write(RAL0, u32::from_le_bytes([a, b, c, d]));
    registers.write(RAH0, u32::from_le_bytes([e, f, 0, 0]) | RAH_VALID);
    Some(address)
}

/// `address` if a station can have it: neither zero nor a group's.
fn usable(address: MacAddress) -> Option<MacAddress> {
    (address != [0; 6] && address[0] & 1 == 0).then_some(address)
}

fn eeprom_word(registers: &impl Registers, word: u32) -> Option<u16> {
    registers.write(EERD, word << 8 | EERD_START);
    let mut value = 0;
    wait(|| {
        value = registers.read(EERD);
        value & EERD_DONE != 0
    })?;
    Some((value >> 16) as u16)
}

#[cfg(test)]
mod tests;
