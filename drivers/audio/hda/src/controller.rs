//! The HD Audio controller (Intel High Definition Audio Specification 1.0a,
//! §3): its registers, its reset, the command rings that carry the verbs to
//! the codecs (CORB) and their responses back (RIRB), and one output stream
//! that reads a cyclic buffer by DMA (its buffer descriptor list).
//!
//! Everything is polled: no interrupt reaches the processor (INTCTL is 0).
//! The controller is driven
//! at PASSIVE_LEVEL, by the thread that starts the system (bring-up) and
//! the sound thread (`ntoskrnl::sound`), one at a time (its lock).

use core::hint::spin_loop;

use crate::codec::{CodecError, Verbs};

/// The registers of the controller, by offset in its memory BAR.
pub trait Registers: Send + Sync {
    fn read8(&self, offset: usize) -> u8;
    fn read16(&self, offset: usize) -> u16;
    fn read32(&self, offset: usize) -> u32;
    fn write8(&self, offset: usize, value: u8);
    fn write16(&self, offset: usize, value: u16);
    fn write32(&self, offset: usize, value: u32);
}

/// The registers in memory at a kernel address (the direct map of BAR 0).
pub struct Mmio {
    base: usize,
}

impl Mmio {
    /// # Safety
    /// `base` is the kernel address of the controller's register block (at
    /// least [`REGISTER_BYTES`] bytes), mapped for the system's life, and only
    /// this driver touches it.
    pub unsafe fn new(base: usize) -> Self {
        Self { base }
    }
}

// SAFETY (all six): `new`'s contract makes `base + offset` a register of the
// block for every offset this module uses (below REGISTER_BYTES); volatile,
// as the device reads and changes them.
impl Registers for Mmio {
    fn read8(&self, offset: usize) -> u8 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u8) }
    }
    fn read16(&self, offset: usize) -> u16 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u16) }
    }
    fn read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u32) }
    }
    fn write8(&self, offset: usize, value: u8) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u8, value) }
    }
    fn write16(&self, offset: usize, value: u16) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u16, value) }
    }
    fn write32(&self, offset: usize, value: u32) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u32, value) }
    }
}

/// The size of the register block that this driver reaches.
pub const REGISTER_BYTES: usize = 0x4000;

/// Global registers.
const GCAP: usize = 0x00;
const GCTL: usize = 0x08;
const STATESTS: usize = 0x0E;
const INTCTL: usize = 0x20;
const CORBLBASE: usize = 0x40;
const CORBUBASE: usize = 0x44;
const CORBWP: usize = 0x48;
const CORBRP: usize = 0x4A;
const CORBCTL: usize = 0x4C;
const CORBSIZE: usize = 0x4E;
const RIRBLBASE: usize = 0x50;
const RIRBUBASE: usize = 0x54;
const RIRBWP: usize = 0x58;
const RINTCNT: usize = 0x5A;
const RIRBCTL: usize = 0x5C;
const RIRBSTS: usize = 0x5D;
const RIRBSIZE: usize = 0x5E;
const DPLBASE: usize = 0x70;
const DPUBASE: usize = 0x74;
/// The first stream descriptor; each takes 0x20 bytes.
const STREAMS: usize = 0x80;
/// Stream descriptor registers (from the descriptor).
const SD_CTL: usize = 0x00;
const SD_STS: usize = 0x03;
const SD_LPIB: usize = 0x04;
const SD_CBL: usize = 0x08;
const SD_LVI: usize = 0x0C;
const SD_FMT: usize = 0x12;
const SD_BDPL: usize = 0x18;
const SD_BDPU: usize = 0x1C;

const GCTL_CRST: u32 = 1 << 0;
const CORBCTL_RUN: u8 = 1 << 1;
const CORBRP_RESET: u16 = 1 << 15;
const RIRBWP_RESET: u16 = 1 << 15;
/// RIRBCTL: the response interrupt (only its status bit: INTCTL is 0) and
/// the DMA. With RINTCNT at 1, the controller sends no further command
/// until that status is cleared, and sets it only if its interrupt is
/// enabled (QEMU's `intel-hda` waits so forever without it).
const RIRBCTL_IRQ: u8 = 1 << 0;
const RIRBCTL_DMA: u8 = 1 << 1;
const SD_CTL_SRST: u8 = 1 << 0;
const SD_CTL_RUN: u8 = 1 << 1;
/// RIRBSTS: response interrupt and overrun, cleared by writing 1.
const RIRBSTS_CLEAR: u8 = 0x05;
/// SDnSTS: completion, FIFO error and descriptor error, cleared by writing 1.
const SD_STS_CLEAR: u8 = 0x1C;

/// Command ring entries (CORB: 4 bytes each), response ring entries (RIRB:
/// 8 bytes each): 256, the size every controller offers.
const RING_ENTRIES: u16 = 256;
/// Bytes of the CORB and of the RIRB.
pub const CORB_BYTES: usize = RING_ENTRIES as usize * 4;
pub const RIRB_BYTES: usize = RING_ENTRIES as usize * 8;
/// DPLBASE: the controller writes the streams' positions in memory.
const DPLBASE_ENABLE: u32 = 1 << 0;

/// Bytes of the DMA position buffer: 8 for each stream descriptor (30 at
/// most), 128-byte aligned.
pub const POSITIONS_BYTES: usize = 256;

/// Bytes of one buffer descriptor list entry.
pub const BDL_ENTRY_BYTES: usize = 16;

/// How many register reads a wait may take before giving up: each read of
/// an emulated register leaves the guest, so this is well over a second.
const SPINS: u32 = 1_000_000;
/// The wait for CORBRP's reset bit, which some controllers (QEMU's among
/// them, in some versions) never show: short, its result ignored.
const SHORT_SPINS: u32 = 1_000;

/// The controller cannot be driven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerError {
    /// The controller did not leave (or enter) reset.
    Reset,
    /// No codec answered the reset (STATESTS is 0).
    NoCodec,
    /// The stream did not enter or leave its reset.
    StreamReset,
    /// A verb failed.
    Codec(CodecError),
}

impl From<CodecError> for ControllerError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

/// Memory that the controller reads or writes by DMA: its physical address
/// and the kernel address where the driver reaches it.
#[derive(Clone, Copy, Debug)]
pub struct Dma {
    pub physical: u64,
    pub address: *mut u8,
    pub bytes: usize,
}

// SAFETY: a block of memory owned by the driver for the system's life; the
// controller's lock orders the driver's accesses.
unsafe impl Send for Dma {}
// SAFETY: see `Send`.
unsafe impl Sync for Dma {}

impl Dma {
    /// The part of the block from `offset`, `bytes` long.
    pub fn slice(&self, offset: usize, bytes: usize) -> Dma {
        assert!(offset + bytes <= self.bytes, "a DMA slice outside its block");
        Dma { physical: self.physical + offset as u64, address: self.address.wrapping_add(offset), bytes }
    }

    fn write32(&self, offset: usize, value: u32) {
        assert!(offset + 4 <= self.bytes);
        // SAFETY: inside the block (asserted), which the driver owns.
        unsafe { core::ptr::write_volatile(self.address.add(offset).cast::<u32>(), value) }
    }

    fn read32(&self, offset: usize) -> u32 {
        assert!(offset + 4 <= self.bytes);
        // SAFETY: inside the block (asserted); the controller writes it.
        unsafe { core::ptr::read_volatile(self.address.add(offset).cast::<u32>()) }
    }

    /// Copies `bytes` into the block at `offset`.
    pub fn copy_in(&self, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= self.bytes, "a DMA copy outside its block");
        // SAFETY: inside the block (asserted), which the driver owns; the
        // controller only reads this part.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.address.add(offset), bytes.len()) }
    }

    /// Copies `out.len()` bytes of the block at `offset` into `out`.
    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset + out.len() <= self.bytes, "a DMA copy outside its block");
        // SAFETY: inside the block (asserted), which the driver owns; the
        // controller writes it (an input stream): the bytes read are those
        // of some moment, as any DMA buffer's.
        unsafe { core::ptr::copy_nonoverlapping(self.address.add(offset), out.as_mut_ptr(), out.len()) }
    }

    /// Fills `count` bytes at `offset` with zeros.
    pub fn zero(&self, offset: usize, count: usize) {
        self.fill(offset, count, 0);
    }

    /// Fills `count` bytes at `offset` with `value`.
    pub fn fill(&self, offset: usize, count: usize, value: u8) {
        assert!(offset + count <= self.bytes, "a DMA fill outside its block");
        // SAFETY: as `copy_in`.
        unsafe { core::ptr::write_bytes(self.address.add(offset), value, count) }
    }
}

/// Which stream descriptor: the first input stream, or the first output
/// stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Input,
    Output,
}

/// A controller out of reset, its command rings running.
pub struct Controller<R: Registers> {
    registers: R,
    corb: Dma,
    rirb: Dma,
    /// Where the controller writes the position of each stream.
    positions: Dma,
    /// The last response read from the RIRB.
    rirb_read: u16,
    /// Input streams before the first output stream.
    input_streams: u8,
    /// The codecs that answered the reset (STATESTS).
    codecs: u16,
}

impl<R: Registers> Controller<R> {
    /// Resets the controller and starts its command rings in `corb` and
    /// `rirb` ([`CORB_BYTES`], [`RIRB_BYTES`]), its position buffer in
    /// `positions` ([`POSITIONS_BYTES`]), all 128-byte aligned.
    pub fn start(registers: R, corb: Dma, rirb: Dma, positions: Dma) -> Result<Self, ControllerError> {
        assert!(positions.bytes >= POSITIONS_BYTES);
        // Into reset, then out of it: the link comes up and the codecs
        // announce themselves in STATESTS.
        registers.write32(INTCTL, 0);
        registers.write32(GCTL, registers.read32(GCTL) & !GCTL_CRST);
        wait(SPINS, || registers.read32(GCTL) & GCTL_CRST == 0).ok_or(ControllerError::Reset)?;
        registers.write32(GCTL, registers.read32(GCTL) | GCTL_CRST);
        wait(SPINS, || registers.read32(GCTL) & GCTL_CRST != 0).ok_or(ControllerError::Reset)?;
        let codecs =
            wait(SPINS, || Some(registers.read16(STATESTS)).filter(|&s| s != 0)).ok_or(ControllerError::NoCodec)?;
        let capabilities = registers.read16(GCAP);
        let input_streams = ((capabilities >> 8) & 0xF) as u8;

        // The command ring: stopped, 256 entries, its base, its read
        // pointer reset, its write pointer at 0, then running.
        registers.write8(CORBCTL, 0);
        wait(SPINS, || registers.read8(CORBCTL) & CORBCTL_RUN == 0).ok_or(ControllerError::Reset)?;
        registers.write8(CORBSIZE, 0x02);
        registers.write32(CORBLBASE, corb.physical as u32);
        registers.write32(CORBUBASE, (corb.physical >> 32) as u32);
        registers.write16(CORBRP, CORBRP_RESET);
        let _ = wait(SHORT_SPINS, || registers.read16(CORBRP) & CORBRP_RESET != 0);
        registers.write16(CORBRP, 0);
        let _ = wait(SHORT_SPINS, || registers.read16(CORBRP) & CORBRP_RESET == 0);
        registers.write16(CORBWP, 0);
        // The response ring: stopped, 256 entries, its base, its write
        // pointer reset, a response count of 1 (its status cleared after
        // each response, [`command`](Self::command)), then its DMA running.
        registers.write8(RIRBCTL, 0);
        registers.write8(RIRBSIZE, 0x02);
        registers.write32(RIRBLBASE, rirb.physical as u32);
        registers.write32(RIRBUBASE, (rirb.physical >> 32) as u32);
        registers.write16(RIRBWP, RIRBWP_RESET);
        registers.write16(RINTCNT, 1);
        registers.write8(RIRBSTS, RIRBSTS_CLEAR);
        registers.write8(RIRBCTL, RIRBCTL_DMA | RIRBCTL_IRQ);
        registers.write8(CORBCTL, CORBCTL_RUN);
        let rirb_read = registers.read16(RIRBWP) & 0xFF;
        registers.write32(DPUBASE, (positions.physical >> 32) as u32);
        registers.write32(DPLBASE, positions.physical as u32 | DPLBASE_ENABLE);
        Ok(Self { registers, corb, rirb, positions, rirb_read, input_streams, codecs })
    }

    /// The addresses (0 to 14) of the codecs that answered the reset.
    pub fn codecs(&self) -> impl Iterator<Item = u8> + '_ {
        (0..15u8).filter(|&address| self.codecs & (1 << address) != 0)
    }

    /// Sends `command` and waits for its response.
    pub fn command(&mut self, command: u32) -> Result<u32, CodecError> {
        // What the RIRB holds is not this command's: the late response of a
        // command that timed out (`NoResponse`), or an unsolicited one.
        self.rirb_read = self.registers.read16(RIRBWP) & 0xFF;
        let write = (self.registers.read16(CORBWP).wrapping_add(1)) % RING_ENTRIES;
        self.corb.write32(usize::from(write) * 4, command);
        self.registers.write16(CORBWP, write);
        // The response: the next solicited entry of the RIRB (bit 4 of its
        // second word marks an unsolicited one, skipped).
        loop {
            let written = wait(SPINS, || Some(self.registers.read16(RIRBWP) & 0xFF).filter(|&w| w != self.rirb_read))
                .ok_or(CodecError::NoResponse(command))?;
            // The RINTCNT count reached, the controller would stop writing
            // responses until the status is cleared.
            self.registers.write8(RIRBSTS, RIRBSTS_CLEAR);
            while self.rirb_read != written {
                self.rirb_read = (self.rirb_read + 1) % RING_ENTRIES;
                let entry = usize::from(self.rirb_read) * 8;
                let (response, extended) = (self.rirb.read32(entry), self.rirb.read32(entry + 4));
                if extended & (1 << 4) == 0 {
                    // Responses come in the order of their commands: one
                    // command at a time, this is its response.
                    self.rirb_read = written;
                    return Ok(response);
                }
            }
        }
    }

    /// The controller has an input stream (GCAP.ISS).
    pub fn has_input_stream(&self) -> bool {
        self.input_streams > 0
    }

    /// The register offset of the first stream of `direction`: the input
    /// streams come first.
    fn stream(&self, direction: Direction) -> usize {
        match direction {
            Direction::Input => {
                assert!(self.has_input_stream(), "no input stream");
                STREAMS
            }
            Direction::Output => STREAMS + 0x20 * usize::from(self.input_streams),
        }
    }

    /// Sets up the first stream of `direction` to read (output) or write
    /// (input) `ring` cyclically by the buffer descriptor list in `bdl`
    /// (`parts` entries, 128-byte aligned), with stream `tag` (1 to 15) and
    /// `format`; stopped, its position at 0.
    pub fn setup_stream(
        &mut self,
        direction: Direction,
        ring: &Dma,
        bdl: &Dma,
        parts: usize,
        tag: u8,
        format: u16,
    ) -> Result<(), ControllerError> {
        assert!(parts >= 2 && bdl.bytes >= parts * BDL_ENTRY_BYTES && ring.bytes.is_multiple_of(parts));
        let sd = self.stream(direction);
        let registers = &self.registers;
        registers.write8(sd + SD_CTL, registers.read8(sd + SD_CTL) & !SD_CTL_RUN);
        registers.write8(sd + SD_CTL, SD_CTL_SRST);
        wait(SPINS, || registers.read8(sd + SD_CTL) & SD_CTL_SRST != 0).ok_or(ControllerError::StreamReset)?;
        registers.write8(sd + SD_CTL, 0);
        wait(SPINS, || registers.read8(sd + SD_CTL) & SD_CTL_SRST == 0).ok_or(ControllerError::StreamReset)?;
        self.positions.write32(self.position_entry(direction), 0);
        let part = ring.bytes / parts;
        for index in 0..parts {
            let entry = index * BDL_ENTRY_BYTES;
            let address = ring.physical + (index * part) as u64;
            bdl.write32(entry, address as u32);
            bdl.write32(entry + 4, (address >> 32) as u32);
            bdl.write32(entry + 8, part as u32);
            bdl.write32(entry + 12, 0);
        }
        registers.write32(sd + SD_BDPL, bdl.physical as u32);
        registers.write32(sd + SD_BDPU, (bdl.physical >> 32) as u32);
        registers.write32(sd + SD_CBL, ring.bytes as u32);
        registers.write16(sd + SD_LVI, (parts - 1) as u16);
        registers.write16(sd + SD_FMT, format);
        registers.write8(sd + SD_STS, SD_STS_CLEAR);
        // The stream tag in bits 23:20 of SDnCTL (the high nibble of its
        // third byte).
        registers.write8(sd + SD_CTL + 2, (tag & 0xF) << 4);
        Ok(())
    }

    /// Runs or stops the first stream of `direction`.
    pub fn run_stream(&mut self, direction: Direction, run: bool) {
        let sd = self.stream(direction);
        let control = self.registers.read8(sd + SD_CTL);
        let control = if run { control | SD_CTL_RUN } else { control & !SD_CTL_RUN };
        self.registers.write8(sd + SD_CTL, control);
    }

    /// The entry of the first stream of `direction` in the position buffer.
    fn position_entry(&self, direction: Direction) -> usize {
        (self.stream(direction) - STREAMS) / 0x20 * 8
    }

    /// Where the first stream of `direction` reads or writes in its ring, in
    /// bytes: what the controller last wrote in the position buffer. Read
    /// from its register (LPIB) while that is 0: at the start of the ring,
    /// or if the controller has no position buffer. The register leaves the
    /// guest: under VirtualBox on Hyper-V, a read took up to 14 ms, and the
    /// sound a third of the processor.
    pub fn position(&self, direction: Direction) -> u32 {
        match self.positions.read32(self.position_entry(direction)) {
            0 => self.registers.read32(self.stream(direction) + SD_LPIB),
            position => position,
        }
    }
}

impl<R: Registers> Verbs for Controller<R> {
    fn send(&mut self, command: u32) -> Result<u32, CodecError> {
        self.command(command)
    }
}

/// Polls `condition` until it holds (`Some`, or `true`), `spins` times at
/// most.
fn wait<T>(spins: u32, mut condition: impl FnMut() -> T) -> Option<T::Output>
where
    T: Polled,
{
    for _ in 0..spins {
        if let Some(value) = condition().ready() {
            return Some(value);
        }
        spin_loop();
    }
    None
}

/// What a polled condition gives once it holds.
trait Polled {
    type Output;
    fn ready(self) -> Option<Self::Output>;
}

impl Polled for bool {
    type Output = ();
    fn ready(self) -> Option<()> {
        self.then_some(())
    }
}

impl<T> Polled for Option<T> {
    type Output = T;
    fn ready(self) -> Option<T> {
        self
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use hal::sync::KSpinLock;

    /// Host memory standing for physical memory: its physical address is
    /// its address.
    pub struct Memory {
        words: Vec<u64>,
    }

    impl Memory {
        pub fn new(bytes: usize) -> Self {
            Self { words: vec![0; bytes.div_ceil(8)] }
        }

        pub fn dma(&self, offset: usize, bytes: usize) -> Dma {
            assert!(offset + bytes <= self.words.len() * 8);
            let address = self.words.as_ptr().cast::<u8>().cast_mut().wrapping_add(offset);
            Dma { physical: address as u64, address, bytes }
        }

        pub fn read32(&self, offset: usize) -> u32 {
            self.dma(offset, 4).read32(0)
        }
    }

    /// The position buffer of the tests that have no stream.
    fn positions(memory: &Memory) -> Dma {
        memory.dma(CORB_BYTES + RIRB_BYTES, POSITIONS_BYTES)
    }

    /// The answers of QEMU's `hda-output` codec (`docs/compat/m8-son.md`):
    /// the root, its audio function (1), a DAC (2) with an output amplifier
    /// (0 dB at step 0x4A) and a line-out pin (3) that lists it. Other verbs
    /// get 0, as QEMU answers them.
    fn qemu_output_codec(command: u32) -> u32 {
        let node = (command >> 20) & 0xFF;
        match (node, (command >> 8) & 0xFFF, command & 0xFF) {
            (0, 0xF00, 0x04) => 0x0001_0001,
            (1, 0xF00, 0x05) => 0x0000_0001,
            (1, 0xF00, 0x04) => 0x0002_0002,
            (2, 0xF00, 0x09) => 0x0000_001D,
            (2, 0xF00, 0x12) => 0x8003_4A4A,
            (3, 0xF00, 0x09) => 0x0040_0101,
            (3, 0xF00, 0x0C) => 0x0000_0010,
            (3, 0xF00, 0x0E) => 0x0000_0001,
            (3, 0xF02, 0) => 0x0000_0002,
            _ => 0,
        }
    }

    /// The answers of a duplex codec of the shape of QEMU's `hda-duplex`:
    /// `hda-output`'s nodes (a DAC, 2, and its line-out pin, 3), then an
    /// ADC (4) with an input amplifier that lists a line-in pin (5).
    fn qemu_duplex_codec(command: u32) -> u32 {
        let node = (command >> 20) & 0xFF;
        match (node, (command >> 8) & 0xFFF, command & 0xFF) {
            (1, 0xF00, 0x04) => 0x0002_0004,
            (4, 0xF00, 0x09) => 0x0010_011B,
            (4, 0xF00, 0x0D) => 0x8003_4A4A,
            (4, 0xF00, 0x0E) => 0x0000_0001,
            (4, 0xF02, 0) => 0x0000_0005,
            (5, 0xF00, 0x09) => 0x0040_0001,
            (5, 0xF00, 0x0C) => 0x0000_0020,
            _ => qemu_output_codec(command),
        }
    }

    struct State {
        registers: [u8; 0x200],
        commands: Vec<u32>,
        /// The codec does not answer yet: the commands wait in the CORB.
        held: bool,
        /// The codec has an input (`set_duplex`).
        duplex: bool,
        /// Reads of an LPIB.
        position_reads: usize,
    }

    impl State {
        fn get(&self, offset: usize, size: usize) -> u32 {
            (0..size).fold(0, |value, k| value | u32::from(self.registers[offset + k]) << (8 * k))
        }

        fn set(&mut self, offset: usize, size: usize, value: u32) {
            for k in 0..size {
                self.registers[offset + k] = (value >> (8 * k)) as u8;
            }
        }

        /// A guest write: its effects, as QEMU's `intel-hda` has them.
        fn write(&mut self, offset: usize, size: usize, value: u32) {
            match offset {
                GCTL => {
                    self.set(GCTL, 4, value);
                    if value & GCTL_CRST != 0 {
                        self.set(STATESTS, 2, 1);
                    }
                }
                RIRBWP => {
                    if value & u32::from(RIRBWP_RESET) != 0 {
                        self.set(RIRBWP, 2, 0);
                    }
                }
                RIRBSTS => {
                    let status = self.get(RIRBSTS, 1) & !value;
                    self.set(RIRBSTS, 1, status);
                }
                CORBWP => {
                    self.set(CORBWP, 2, value);
                    self.run_commands();
                }
                _ => self.set(offset, size, value),
            }
        }

        /// The commands from CORBRP to CORBWP, their responses in the RIRB.
        fn run_commands(&mut self) {
            if self.held || self.get(CORBCTL, 1) & u32::from(CORBCTL_RUN) == 0 || self.get(RINTCNT, 2) == 0 {
                return;
            }
            let corb = u64::from(self.get(CORBLBASE, 4)) | u64::from(self.get(CORBUBASE, 4)) << 32;
            let rirb = u64::from(self.get(RIRBLBASE, 4)) | u64::from(self.get(RIRBUBASE, 4)) << 32;
            while self.get(CORBRP, 2) & 0xFF != self.get(CORBWP, 2) & 0xFF {
                let read = (self.get(CORBRP, 2) + 1) % u32::from(RING_ENTRIES);
                self.set(CORBRP, 2, read);
                // SAFETY: the test's `Memory` holds the rings at these
                // addresses for the whole test.
                let command = unsafe { core::ptr::read_volatile((corb + u64::from(read) * 4) as *const u32) };
                self.commands.push(command);
                let written = (self.get(RIRBWP, 2) + 1) % u32::from(RING_ENTRIES);
                let entry = (rirb + u64::from(written) * 8) as *mut u32;
                // SAFETY: as above.
                unsafe {
                    let response = if self.duplex { qemu_duplex_codec(command) } else { qemu_output_codec(command) };
                    core::ptr::write_volatile(entry, response);
                    core::ptr::write_volatile(entry.add(1), command >> 28);
                }
                self.set(RIRBWP, 2, written);
            }
        }
    }

    /// QEMU's controller (GCAP 0x4401: 4 input and 4 output streams) and
    /// its output codec, at address 0.
    #[derive(Clone)]
    pub struct FakeHda {
        state: Arc<KSpinLock<State>>,
    }

    impl FakeHda {
        pub fn new(_memory: &Memory) -> Self {
            let mut state =
                State { registers: [0; 0x200], commands: Vec::new(), held: false, duplex: false, position_reads: 0 };
            state.set(GCAP, 2, 0x4401);
            Self { state: Arc::new(KSpinLock::new(state)) }
        }

        /// The commands the codec received.
        pub fn commands(&self) -> Vec<u32> {
            self.state.lock().commands.clone()
        }

        pub fn clear_commands(&self) {
            self.state.lock().commands.clear();
        }

        /// The codec holds its answers (`true`), or gives those it held.
        pub fn hold(&self, held: bool) {
            let mut state = self.state.lock();
            state.held = held;
            state.run_commands();
        }

        /// The first output stream's descriptor (after 4 input streams).
        pub fn output_stream(&self) -> usize {
            STREAMS + 4 * 0x20
        }

        /// The first input stream's descriptor.
        pub fn input_stream(&self) -> usize {
            STREAMS
        }

        /// The codec of the fake: QEMU's `hda-output` (`false`), or a duplex
        /// codec with an input (`true`).
        pub fn set_duplex(&self, duplex: bool) {
            self.state.lock().duplex = duplex;
        }

        /// The DMA of a stream moves: its LPIB becomes `position`, written in
        /// the position buffer too if it is on.
        pub fn set_position(&self, stream: usize, position: u32) {
            let mut state = self.state.lock();
            state.set(stream + SD_LPIB, 4, position);
            let base = state.get(DPLBASE, 4);
            if base & DPLBASE_ENABLE != 0 {
                let buffer = u64::from(base & !DPLBASE_ENABLE) | u64::from(state.get(DPUBASE, 4)) << 32;
                let entry = buffer + ((stream - STREAMS) / 0x20 * 8) as u64;
                // SAFETY: the test's `Memory` holds the buffer at this
                // address for the whole test.
                unsafe { core::ptr::write_volatile(entry as *mut u32, position) };
            }
        }

        /// How often the guest read a stream's LPIB.
        pub fn position_reads(&self) -> usize {
            self.state.lock().position_reads
        }

        /// The controller has no position buffer.
        pub fn without_position_buffer(&self) {
            self.state.lock().set(DPLBASE, 4, 0);
        }
    }

    impl Registers for FakeHda {
        fn read8(&self, offset: usize) -> u8 {
            self.state.lock().get(offset, 1) as u8
        }
        fn read16(&self, offset: usize) -> u16 {
            self.state.lock().get(offset, 2) as u16
        }
        fn read32(&self, offset: usize) -> u32 {
            let mut state = self.state.lock();
            if offset >= STREAMS && (offset - STREAMS) % 0x20 == SD_LPIB {
                state.position_reads += 1;
            }
            state.get(offset, 4)
        }
        fn write8(&self, offset: usize, value: u8) {
            self.state.lock().write(offset, 1, u32::from(value));
        }
        fn write16(&self, offset: usize, value: u16) {
            self.state.lock().write(offset, 2, u32::from(value));
        }
        fn write32(&self, offset: usize, value: u32) {
            self.state.lock().write(offset, 4, value);
        }
    }

    #[test]
    fn commands_go_round_the_rings_and_their_responses_come_back() {
        let memory = Memory::new(CORB_BYTES + RIRB_BYTES + POSITIONS_BYTES);
        let hda = FakeHda::new(&memory);
        let mut controller = Controller::start(
            hda.clone(),
            memory.dma(0, CORB_BYTES),
            memory.dma(CORB_BYTES, RIRB_BYTES),
            positions(&memory),
        )
        .unwrap();
        assert_eq!(controller.codecs().collect::<Vec<_>>(), [0]);
        assert_eq!(hda.read8(RIRBCTL), RIRBCTL_DMA | RIRBCTL_IRQ, "QEMU stalls without the response interrupt");
        // More than a ring's worth: both rings wrap.
        for _ in 0..300 {
            assert_eq!(controller.command(0x000F_0004), Ok(0x0001_0001));
            assert_eq!(controller.command(0x002F_0012), Ok(0x8003_4A4A));
        }
        assert_eq!(hda.commands().len(), 600);
    }

    #[test]
    fn a_late_response_is_not_the_next_commands() {
        let memory = Memory::new(CORB_BYTES + RIRB_BYTES + POSITIONS_BYTES);
        let hda = FakeHda::new(&memory);
        let mut controller = Controller::start(
            hda.clone(),
            memory.dma(0, CORB_BYTES),
            memory.dma(CORB_BYTES, RIRB_BYTES),
            positions(&memory),
        )
        .unwrap();
        hda.hold(true);
        assert_eq!(controller.command(0x000F_0004), Err(CodecError::NoResponse(0x000F_0004)));
        // The codec answers after the wait: the next command gets its own.
        hda.hold(false);
        assert_eq!(controller.command(0x002F_0012), Ok(0x8003_4A4A));
        assert_eq!(controller.command(0x000F_0004), Ok(0x0001_0001));
    }

    #[test]
    fn a_controller_without_codec_is_refused() {
        /// GCTL keeps what is written; STATESTS stays 0.
        struct Silent(core::sync::atomic::AtomicU32);
        impl Registers for Silent {
            fn read8(&self, _: usize) -> u8 {
                0
            }
            fn read16(&self, _: usize) -> u16 {
                0
            }
            fn read32(&self, offset: usize) -> u32 {
                if offset == GCTL {
                    self.0.load(core::sync::atomic::Ordering::Relaxed)
                } else {
                    0
                }
            }
            fn write8(&self, _: usize, _: u8) {}
            fn write16(&self, _: usize, _: u16) {}
            fn write32(&self, offset: usize, value: u32) {
                if offset == GCTL {
                    self.0.store(value, core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let memory = Memory::new(CORB_BYTES + RIRB_BYTES + POSITIONS_BYTES);
        let silent = Silent(core::sync::atomic::AtomicU32::new(0));
        let started = Controller::start(
            silent,
            memory.dma(0, CORB_BYTES),
            memory.dma(CORB_BYTES, RIRB_BYTES),
            positions(&memory),
        );
        assert_eq!(started.err(), Some(ControllerError::NoCodec));
    }
}
