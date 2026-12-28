//! The two 8259 interrupt controllers of a PC: the sixteen legacy lines (IRQ0 to
//! IRQ15), which reach the boot processor as ExtINT through its APIC's LINT0
//! (`timer`). Mino opens IRQ2 (the slave's cascade) at boot, with IRQ1 (keyboard)
//! and IRQ12 (mouse) if the machine has an 8042, then the line of a PCI card when
//! its driver asks for it ([`connect`]).
//!
//! # A PCI line
//! It is level-triggered: the card holds it until its cause goes, and several
//! cards may share it. A [`Service`] therefore says whether its card was
//! interrupting, once it has made it stop. When it says no
//! [`UNCLAIMED_LIMIT`] times in a row, another card holds the line and would
//! interrupt without end: the line is closed for good, and the service told
//! ([`Service::lost`]), whose driver then polls its card.
//!
//! # Who touches the masks
//! They are read, changed and written back, so by one processor at a time with
//! its interrupts off: at boot ([`init`], [`connect`]), then in the interrupt of
//! a line that closes, all on the boot processor. A driver that wants its card
//! silent masks it in the card.
//!
//! # Provisional
//! The firmware says which line a card has (configuration register 0x3C), as it
//! does for a system without ACPI. The I/O APIC would give more lines and other
//! processors, but its routing is in ACPI's AML (`_PRT`), which Mino does not
//! run; message-signalled interrupts need neither, and the cards that have them
//! will use them. One service per line for now.

use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

/// The vector of IRQ0; IRQ n arrives at `VECTOR_BASE + n`. Their priority class,
/// 3, is DEVICE_LEVEL.
pub const VECTOR_BASE: u8 = 0x30;
const _: () = assert!(VECTOR_BASE >> 4 == crate::irql::Irql::Device.as_u8());

/// The command and data ports of the master, then of the slave.
const COMMAND: [u16; 2] = [0x20, 0xA0];
const DATA: [u16; 2] = [0x21, 0xA1];
/// The edge or level registers of the master's lines, then of the slave's.
const TRIGGER: [u16; 2] = [0x4D0, 0x4D1];
/// OCW2: the end of the interrupt in service (non-specific).
const END_OF_INTERRUPT: u8 = 0x20;

/// The lines a PCI card may have here: those that no device of a PC owns. IRQ7
/// and IRQ15, where a controller puts its spurious interrupts, stay closed.
pub const PCI_LINES: [u8; 4] = [5, 9, 10, 11];

/// How many interrupts in a row a line may bring that its service does not
/// claim: a few, for a line that falls late, before it is closed.
pub const UNCLAIMED_LIMIT: u8 = 16;

/// What a driver does of the interrupts of its card's line.
pub struct Service {
    /// Makes the card stop interrupting, and says whether it was. Runs in the
    /// interrupt, whatever it interrupted (the 8259 ignores the IRQL): it takes
    /// no lock and does not allocate; at most it queues a DPC.
    pub claim: fn() -> bool,
    /// The line is closed: no interrupt comes any more. Runs as `claim`.
    pub lost: fn(),
}

/// Why [`connect`] opened no line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not one of [`PCI_LINES`].
    NotForPci,
    /// Another card's service has it.
    Taken,
}

/// A line that a PCI card may have.
struct Line {
    /// Its [`Service`], or null.
    service: AtomicPtr<Service>,
    /// Interrupts since the last one claimed.
    unclaimed: AtomicU8,
}

static LINES: [Line; PCI_LINES.len()] = [const { Line::new() }; PCI_LINES.len()];

impl Line {
    const fn new() -> Self {
        Self { service: AtomicPtr::new(core::ptr::null_mut()), unclaimed: AtomicU8::new(0) }
    }

    fn connect(&self, service: &'static Service) -> Result<(), Refusal> {
        let service = core::ptr::from_ref(service).cast_mut();
        self.service
            .compare_exchange(core::ptr::null_mut(), service, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| Refusal::Taken)
    }

    /// One interrupt of the line; whether it stays open.
    fn serve(&self) -> bool {
        // SAFETY: null, or the `&'static Service` that `connect` stored.
        let Some(service) = (unsafe { self.service.load(Ordering::Acquire).as_ref() }) else { return false };
        if (service.claim)() {
            self.unclaimed.store(0, Ordering::Relaxed);
            return true;
        }
        // Only the boot processor takes the line, interrupts off.
        let unclaimed = self.unclaimed.load(Ordering::Relaxed) + 1;
        self.unclaimed.store(unclaimed, Ordering::Relaxed);
        if unclaimed < UNCLAIMED_LIMIT {
            return true;
        }
        (service.lost)();
        false
    }
}

/// Which controller has `line` (0: the master), and its bit there.
const fn place(line: u8) -> (usize, u8) {
    ((line >> 3) as usize, 1 << (line & 7))
}

/// Puts the sixteen lines at [`VECTOR_BASE`], clear of the CPU's exceptions, and
/// opens the cascade; also the keyboard's and the mouse's if the machine has an
/// 8042 (`ps2`): without one, nothing says what holds those lines.
///
/// # IRQL
/// At boot, interrupts disabled, on the boot processor.
pub(crate) fn init(ps2: bool) {
    // ICW1: begin, ICW4 follows. ICW2: the vectors. ICW3: the slave on IRQ2.
    // ICW4: 8086 mode.
    let words = [[0x11, 0x11], [VECTOR_BASE, VECTOR_BASE + 8], [1 << 2, 2], [0x01, 0x01]];
    for (step, [master, slave]) in words.into_iter().enumerate() {
        let ports = if step == 0 { COMMAND } else { DATA };
        write(ports[0], master);
        write(ports[1], slave);
    }
    // OCW1: the lines masked.
    let ps2 = u8::from(ps2);
    write(DATA[0], !(ps2 << 1 | 1 << 2));
    write(DATA[1], !(ps2 << (12 - 8)));
}

/// Opens `line` for the PCI card of `service`, level-triggered.
///
/// # IRQL
/// PASSIVE_LEVEL, at boot, on the boot processor, before the others start.
pub fn connect(line: u8, service: &'static Service) -> Result<(), Refusal> {
    let index = PCI_LINES.iter().position(|&pci| pci == line).ok_or(Refusal::NotForPci)?;
    LINES[index].connect(service)?;
    let (controller, bit) = place(line);
    without_interrupts(|| {
        let trigger = read(TRIGGER[controller]);
        write(TRIGGER[controller], trigger | bit);
        write(DATA[controller], read(DATA[controller]) & !bit);
        let before = if trigger & bit != 0 { "level" } else { "edge" };
        log::info!("HAL 8259: IRQ{line} opened, level-triggered ({before} before)");
    });
    Ok(())
}

/// The interrupt of `line`, one of [`PCI_LINES`]: to its service, then the end
/// of interrupt.
///
/// # IRQL
/// In its ISR, interrupts disabled.
pub(crate) fn interrupt(line: u8) {
    let open = PCI_LINES.iter().position(|&pci| pci == line).is_some_and(|index| LINES[index].serve());
    if !open {
        // Before the end of interrupt: a line still held would come again.
        let (controller, bit) = place(line);
        write(DATA[controller], read(DATA[controller]) | bit);
    }
    end_of_interrupt(line);
}

/// The end of the interrupt of `line`: to the slave, for one of its lines, then
/// to the master, which has the line or the cascade in service.
///
/// # IRQL
/// In its ISR, interrupts disabled.
pub(crate) fn end_of_interrupt(line: u8) {
    if line >= 8 {
        write(COMMAND[1], END_OF_INTERRUPT);
    }
    write(COMMAND[0], END_OF_INTERRUPT);
}

/// The end of a spurious interrupt of the slave (IRQ15: a line fell before the
/// processor asked for its vector). The slave has nothing in service; the master
/// has the cascade. IRQ15 stays masked: it is never a real one.
///
/// # IRQL
/// In its ISR, interrupts disabled.
pub(crate) fn end_of_spurious_slave() {
    write(COMMAND[0], END_OF_INTERRUPT);
}

/// A port of the controllers; 0xFF on the host.
fn read(port: u16) -> u8 {
    #[cfg(target_os = "none")]
    {
        // SAFETY: a port of the 8259s or of their trigger registers, at CPL 0;
        // reading a mask or a trigger register changes nothing.
        unsafe { x86_64::instructions::port::Port::<u8>::new(port).read() }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = port;
        u8::MAX
    }
}

/// Nothing on the host.
fn write(port: u16, value: u8) {
    #[cfg(target_os = "none")]
    {
        // SAFETY: as `read`; each caller writes what its register expects, one
        // at a time (see the module).
        unsafe { x86_64::instructions::port::Port::<u8>::new(port).write(value) };
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (port, value);
    }
}

/// Interrupts are only the kernel's to disable: host tests run `f` as is.
fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    if cfg!(target_os = "none") {
        x86_64::instructions::interrupts::without_interrupts(f)
    } else {
        f()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::Cell;

    std::thread_local! {
        /// What the service of the test's thread answers, and how many times it
        /// was told its line is lost.
        static CLAIMS: Cell<bool> = const { Cell::new(false) };
        static LOST: Cell<u32> = const { Cell::new(0) };
    }

    static SERVICE: Service = Service { claim: || CLAIMS.get(), lost: || LOST.set(LOST.get() + 1) };

    #[test]
    fn a_line_belongs_to_one_controller() {
        assert_eq!(place(5), (0, 1 << 5));
        assert_eq!(place(9), (1, 1 << 1));
        assert_eq!(place(11), (1, 1 << 3));
    }

    #[test]
    fn a_line_without_a_service_closes_at_its_first_interrupt() {
        assert!(!Line::new().serve());
    }

    #[test]
    fn a_line_that_nobody_claims_closes_and_its_service_knows() {
        let line = Line::new();
        assert_eq!(line.connect(&SERVICE), Ok(()));
        CLAIMS.set(true);
        assert!((0..1_000).all(|_| line.serve()), "claimed interrupts never close a line");
        CLAIMS.set(false);
        assert!((1..UNCLAIMED_LIMIT).all(|_| line.serve()), "a few late ones neither");
        CLAIMS.set(true);
        assert!(line.serve(), "one claimed, and the count starts again");
        CLAIMS.set(false);
        assert!((1..UNCLAIMED_LIMIT).all(|_| line.serve()));
        assert_eq!(LOST.get(), 0);
        assert!(!line.serve(), "another card holds the line");
        assert_eq!(LOST.get(), 1);
    }

    #[test]
    fn a_line_takes_one_service() {
        let line = Line::new();
        assert_eq!(line.connect(&SERVICE), Ok(()));
        assert_eq!(line.connect(&SERVICE), Err(Refusal::Taken));
        for line in [0, 1, 2, 7, 12, 15, 0xFF] {
            assert_eq!(connect(line, &SERVICE), Err(Refusal::NotForPci), "IRQ{line}");
        }
    }
}
