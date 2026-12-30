//! A port of the controller: its registers (AHCI 3.3), how it starts and stops
//! (10.1.2, 10.3), and one command at a time in its slot 0 (4.2, 5.5).

use core::sync::atomic::{fence, Ordering};

use hal::disk::{wait_for, Failure, Host};
use hal::dma::Dma;
use hal::mmio::Registers;
use hal::optical::PACKET_BYTES;

/// Where the ports begin, and the bytes of each.
pub const REGISTERS: usize = 0x100;
const PORT_BYTES: usize = 0x80;

/// The registers of a port.
pub const CLB: usize = 0x00;
pub const FB: usize = 0x08;
pub const IS: usize = 0x10;
pub const IE: usize = 0x14;
pub const CMD: usize = 0x18;
pub const TFD: usize = 0x20;
pub const SIG: usize = 0x24;
pub const SSTS: usize = 0x28;
pub const SCTL: usize = 0x2C;
pub const SERR: usize = 0x30;
pub const CI: usize = 0x38;

/// CMD: the commands run, and the answers of the device are received; asked,
/// then done. The device has power and spins; its link is awake.
pub const START: u32 = 1;
pub const SPIN_UP: u32 = 1 << 1;
pub const POWER: u32 = 1 << 2;
pub const RECEIVE: u32 = 1 << 4;
pub const RECEIVING: u32 = 1 << 14;
pub const RUNNING: u32 = 1 << 15;
const LINK_ACTIVE: u32 = 1 << 28;
const LINK_STATE: u32 = 0xF << 28;

/// TFD: the status of the device: an error, data to pass, a fault, busy.
pub const ERROR: u32 = 1;
pub const DATA: u32 = 1 << 3;
pub const FAULT: u32 = 1 << 5;
pub const BUSY: u32 = 1 << 7;

/// IS: more bytes than asked; the link failed; the memory of the command could
/// not be reached (two bits); the device refused.
pub const OVERFLOW: u32 = 1 << 24;
pub const LINK_FAILED: u32 = 1 << 27;
pub const REFUSED: u32 = 1 << 30;
const FATAL: u32 = OVERFLOW | LINK_FAILED | 3 << 28 | REFUSED;

/// The memory of a port, one page: the list of commands, the answers of the
/// device, and the table of the only command (its frame, its packet, then its
/// buffers).
pub const LIST: usize = 0;
pub const ANSWERS: usize = 1024;
pub const TABLE: usize = 2048;
pub const PACKET_AT: usize = TABLE + 0x40;
pub const BUFFERS: usize = TABLE + 0x80;
const TABLE_END: usize = BUFFERS + 16;

/// In the header of a command: a frame of 5 words, one buffer; a packet goes with
/// it; its bytes go to the device.
const FRAME_WORDS: u32 = 5;
pub const HAS_PACKET: u32 = 1 << 5;
pub const WRITES: u32 = 1 << 6;
const ONE_BUFFER: u32 = 1 << 16;
/// The frame that gives a command to a device (host to device), and the bit that
/// says that it holds one.
const HOST_TO_DEVICE: u32 = 0x27;
const IS_COMMAND: u32 = 1 << 15;
/// The sector number is an LBA (the device register).
const LBA_MODE: u32 = 1 << 30;

/// PACKET (ATA/ATAPI-6 8.23.4), and the most bytes that come at once by PIO, in the
/// place of an LBA: 8 KiB, which AHCI asks for (5.6.3). By DMA, it says nothing, but
/// 0 may have the command refused (8.16.46).
pub const PACKET: u32 = 0xA0;
pub const MOST_AT_ONCE: u32 = 8192;

/// How long the port may take to stop (AHCI 10.1.2), its link to come up, and a
/// device to be ready after that: a disk that spins up.
const STOP_MS: u64 = 500;
const LINK_MS: u64 = 1_000;
const READY_MS: u64 = 1_000;
const SPIN_UP_MS: u64 = 10_000;
/// How long the reset signal is held (10.4.2: 1 ms at least).
const RESET_MS: u64 = 2;

/// Where the registers of the port `number` end.
pub fn end(number: u8) -> usize {
    REGISTERS + (usize::from(number) + 1) * PORT_BYTES
}

/// A command for the device.
#[derive(Clone, Copy)]
pub struct Command {
    pub request: Request,
    /// What passes through the buffer, at most.
    pub bytes: usize,
    pub milliseconds: u64,
}

/// What is asked.
#[derive(Clone, Copy)]
pub enum Request {
    /// An ATA command, whose bytes all pass, to the device or from it.
    Ata { code: u8, lba: u64, sectors: u16, to_device: bool },
    /// PACKET, whose bytes only come from the device, by PIO or as `features` say; it
    /// may have fewer to give.
    Packet { packet: [u8; PACKET_BYTES], features: u8 },
}

impl Request {
    /// The frame that gives it to the device: its first words.
    fn frame(self) -> [u32; 4] {
        match self {
            Self::Ata { code, lba, sectors, .. } => [
                HOST_TO_DEVICE | IS_COMMAND | u32::from(code) << 16,
                lba as u32 & 0xFF_FFFF | LBA_MODE,
                (lba >> 24) as u32 & 0xFF_FFFF,
                u32::from(sectors),
            ],
            Self::Packet { features, .. } => {
                [HOST_TO_DEVICE | IS_COMMAND | PACKET << 16 | u32::from(features) << 24, MOST_AT_ONCE << 8, 0, 0]
            }
        }
    }
}

/// How a command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The device said no, and takes the next command.
    Refused(Failure),
    /// The link failed: the command may pass if given again.
    Link(Failure),
    /// The device or the port no longer answers.
    Lost(Failure),
}

impl Trouble {
    pub fn failure(self) -> Failure {
        match self {
            Self::Refused(failure) | Self::Link(failure) | Self::Lost(failure) => failure,
        }
    }
}

pub struct Port<R, H> {
    registers: R,
    base: usize,
    pub number: u8,
    pub host: H,
    /// Its device was reset, since the last time that this was set back to `false`.
    pub was_reset: bool,
}

impl<R: Registers, H: Host> Port<R, H> {
    pub fn new(registers: R, number: u8, host: H) -> Self {
        Self { registers, base: end(number) - PORT_BYTES, number, host, was_reset: false }
    }

    pub fn read(&self, register: usize) -> u32 {
        self.registers.read(self.base + register)
    }

    fn write(&self, register: usize, value: u32) {
        self.registers.write(self.base + register, value);
    }

    fn wait(&self, milliseconds: u64, done: impl FnMut() -> bool) -> bool {
        wait_for(&self.host, milliseconds, done)
    }

    /// A device is there, and the link with it is up.
    fn is_linked(&self) -> bool {
        self.read(SSTS) & 0xF == 3
    }

    /// What the device says it is, after a reset.
    pub fn signature(&self) -> u32 {
        self.read(SIG)
    }

    fn is_ready(&self) -> bool {
        self.is_linked() && self.read(TFD) & (BUSY | DATA) == 0
    }

    /// Whether something is in the port. One that waits to be told to spin its
    /// disk up is told, and given the time of a link.
    pub fn is_plugged(&self, staggered: bool) -> bool {
        // 1: something is there, without a link; 3: with one.
        let there = || matches!(self.read(SSTS) & 0xF, 1 | 3);
        if there() {
            return true;
        }
        if !staggered || self.read(CMD) & SPIN_UP != 0 {
            return false;
        }
        self.write(CMD, self.read(CMD) | POWER | SPIN_UP);
        self.wait(LINK_MS / 10, there)
    }

    /// Stops the port, whatever the firmware left it doing, and gives it `memory`,
    /// a page; whatever is plugged in is then ready, and has said what it is.
    pub fn prepare(&mut self, memory: &Dma) -> Result<(), Failure> {
        self.write(IE, 0);
        if !self.stop() {
            self.reset_link();
            if !self.stop() {
                return Err("its port does not stop".into());
            }
        }
        for (register, offset) in [(CLB, LIST), (FB, ANSWERS)] {
            self.registers.write64(self.base + register, memory.physical + offset as u64);
        }
        self.write(SERR, u32::MAX);
        self.write(IS, u32::MAX);
        self.write(CMD, self.read(CMD) & !LINK_STATE | LINK_ACTIVE | POWER | SPIN_UP | RECEIVE);
        // The signature is all ones until the device gives it, after a reset.
        if self.wait(READY_MS, || self.is_ready()) && self.read(SIG) != u32::MAX {
            return Ok(());
        }
        if self.reset() {
            Ok(())
        } else {
            Err(Failure { what: "it does not get ready", status: self.read(TFD) })
        }
    }

    /// Lets the commands run. The port is prepared.
    pub fn start(&self) {
        self.write(CMD, self.read(CMD) | START);
    }

    /// The commands no longer run, and the memory of the port is left alone.
    fn stop(&self) -> bool {
        self.stop_commands() && {
            self.write(CMD, self.read(CMD) & !RECEIVE);
            self.wait(STOP_MS, || self.read(CMD) & RECEIVING == 0)
        }
    }

    fn stop_commands(&self) -> bool {
        self.write(CMD, self.read(CMD) & !START);
        self.wait(STOP_MS, || self.read(CMD) & RUNNING == 0)
    }

    /// Resets the device by the link (AHCI 10.4.2); whether it is ready again.
    fn reset(&mut self) -> bool {
        self.reset_link();
        self.wait(SPIN_UP_MS, || self.is_ready())
    }

    fn reset_link(&mut self) {
        self.was_reset = true;
        let control = self.read(SCTL) & !0xF;
        self.write(SCTL, control | 1);
        self.wait(RESET_MS, || false);
        self.write(SCTL, control);
        self.wait(LINK_MS, || self.is_linked());
        self.write(SERR, u32::MAX);
    }

    /// Gives `command` to the device, whose bytes pass through `buffer`, and waits
    /// for its end; how many passed, all of them but for a packet. After a
    /// [`Trouble::Lost`], the port is told to stop, and takes no other command
    /// before [`Self::prepare`].
    pub fn run(&mut self, command: &Command, memory: &Dma, buffer: &Dma) -> Result<usize, Trouble> {
        assert!(command.bytes <= buffer.bytes && command.bytes.is_multiple_of(2));
        memory.zero(TABLE, TABLE_END - TABLE);
        let frame = command.request.frame();
        (0..).step_by(4).zip(frame).for_each(|(at, word)| memory.write32(TABLE + at, word));
        let mut header = FRAME_WORDS;
        match command.request {
            Request::Ata { to_device: true, .. } => header |= WRITES,
            Request::Ata { .. } => {}
            Request::Packet { packet, .. } => {
                memory.copy_in(PACKET_AT, &packet);
                header |= HAS_PACKET;
            }
        }
        if command.bytes != 0 {
            header |= ONE_BUFFER;
            memory.write32(BUFFERS, buffer.physical as u32);
            memory.write32(BUFFERS + 4, (buffer.physical >> 32) as u32);
            memory.write32(BUFFERS + 12, command.bytes as u32 - 1);
        }
        let table = memory.physical + TABLE as u64;
        let words = [header, 0, table as u32, (table >> 32) as u32];
        (0..).step_by(4).zip(words).for_each(|(at, word)| memory.write32(LIST + at, word));
        self.write(IS, u32::MAX);
        // The controller reads the command, and the data of a write, from here on.
        fence(Ordering::SeqCst);
        self.write(CI, 1);
        let is_over = || self.read(CI) & 1 == 0 || self.read(IS) & FATAL != 0 || !self.is_linked();
        let over = self.wait(command.milliseconds, is_over);
        fence(Ordering::SeqCst);

        let (events, status) = (self.read(IS), self.read(TFD) & 0xFFFF);
        let passed = memory.read32(LIST + 4);
        if !over || !self.is_linked() {
            self.stop();
            let what = if over { "it was unplugged" } else { "it stopped answering" };
            return Err(Trouble::Lost(Failure { what, status }));
        }
        let trouble = if events & REFUSED != 0 || status & (ERROR | FAULT) != 0 {
            Trouble::Refused(Failure { what: "it refused", status })
        } else if events & FATAL != 0 {
            Trouble::Link(Failure { what: "the transfer failed", status: events })
        } else if passed as usize != command.bytes && matches!(command.request, Request::Ata { .. }) {
            Trouble::Link(Failure { what: "not all the bytes passed", status: passed })
        } else {
            return Ok(passed as usize);
        };
        if self.recover() {
            return Err(trouble);
        }
        self.stop();
        Err(Trouble::Lost(Failure { what: "it did not recover from an error", status }))
    }

    /// Makes the port ready for a command after one that failed (AHCI 6.2.2.1).
    fn recover(&mut self) -> bool {
        if !self.stop_commands() {
            return false;
        }
        self.write(SERR, u32::MAX);
        self.write(IS, u32::MAX);
        if !self.is_ready() && !self.reset() {
            return false;
        }
        self.start();
        true
    }
}
