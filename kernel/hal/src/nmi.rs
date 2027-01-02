//! What each processor does when an NMI comes, on the serial port: for a
//! frozen system. The thread report (`ke::report`) says what every thread
//! waits on, but a thread writes it, which a timer wakes: a clock that
//! stopped, or a lock never released, silences it. This one comes from the
//! NMI itself.
//!
//! The NMI of a virtual machine's monitor (QEMU's `nmi`) reaches every
//! processor. Each prints lines that start with `[nmi]`, one processor after
//! the other: its IRQL, the code it was running, the software interrupts and
//! the interprocessor requests it has not run yet, the interrupts that its
//! local APIC holds, its thread (a routine of Ke describes it,
//! [`set_describer`]), its clock, then its kernel stack, symbolized.
//!
//! An NMI interrupts anything: nothing here takes a lock, allocates, or
//! reads GS, whose base may still be user mode's. The processor is found by
//! its local APIC's identifier.

use core::ffi::c_void;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use x86_64::structures::idt::InterruptStackFrame;

use crate::pcr::Kpcr;
use crate::{bugcheck, irql, pcr, serial, symbols, timer};

/// The return addresses of the kernel stack that a processor prints.
const MAX_FRAMES: usize = 32;
/// Readings of [`TURN`] before a processor prints without waiting for the one
/// that prints (seconds, in a virtual machine).
const TURN_LIMIT: u32 = 200_000_000;

/// A processor is printing.
static TURN: AtomicBool = AtomicBool::new(false);
/// The [`Describer`], or 0.
static DESCRIBER: AtomicUsize = AtomicUsize::new(0);

/// Describes the thread that a processor runs (the KPCR's, never null), and
/// whatever of the scheduler's state helps, without a lock nor GS.
///
/// # Safety
/// Called from an NMI, with the current thread of a processor.
pub type Describer = unsafe fn(thread: *mut c_void, out: &mut dyn Write);

/// Ke describes the threads of the processors with `describe`.
///
/// # IRQL
/// Any level.
pub fn set_describer(describe: Describer) {
    DESCRIBER.store(describe as usize, Ordering::Release);
}

/// What a processor was doing.
struct Snapshot {
    number: u32,
    irql: u8,
    /// Interrupted in user mode.
    user: bool,
    interrupts: bool,
    rip: u64,
    rsp: u64,
    /// The APC and DISPATCH interrupts requested, not run yet.
    apc: bool,
    dispatch: bool,
    /// The requests of the other processors, not taken yet (`ipi`).
    requests: u32,
    /// The highest interrupt that the local APIC holds, and the highest one
    /// in service (without its EOI).
    pending: Option<u8>,
    in_service: Option<u8>,
}

impl Snapshot {
    fn write_line(&self, out: &mut dyn Write) -> fmt::Result {
        write!(out, "processor {}: IRQL {}, ", self.number, self.irql)?;
        out.write_str(if self.user { "user" } else { "kernel" })?;
        write!(out, " mode at {:#x}, stack {:#x}", self.rip, self.rsp)?;
        if !self.interrupts {
            out.write_str(", interrupts off")?;
        }
        if self.apc {
            out.write_str(", APC requested")?;
        }
        if self.dispatch {
            out.write_str(", DISPATCH requested")?;
        }
        if self.requests != 0 {
            write!(out, ", IPI requests {:#x}", self.requests)?;
        }
        if let Some(vector) = self.pending {
            write!(out, ", vector {vector:#x} pending")?;
        }
        if let Some(vector) = self.in_service {
            write!(out, ", vector {vector:#x} in service")?;
        }
        Ok(())
    }
}

/// COM1, without its lock.
struct Port;

impl Write for Port {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        serial::write_str_unlocked(s);
        Ok(())
    }
}

/// The boot processor stops at its next NMI ([`stop_boot_processor`]).
static STOP: AtomicBool = AtomicBool::new(false);

/// Stops the boot processor where it is, on a STOP screen with the stack of what it was
/// running: its clock has stopped, and it takes no other interrupt.
///
/// # IRQL
/// Any level, on another processor.
pub fn stop_boot_processor() {
    STOP.store(true, Ordering::Release);
    crate::ipi::interrogate(0);
}

/// The STOP screen that [`stop_boot_processor`] asked for, if this is that processor.
fn stop_if_asked(frame: &InterruptStackFrame, rbp: u64) {
    if !STOP.load(Ordering::Acquire) || timer::local_apic_id() != pcr::processor(0).map_or(0, Kpcr::apic_id) {
        return;
    }
    let trap = bugcheck::StackStart::Trap { rip: frame.instruction_pointer.as_u64(), rbp };
    let reason = &"The boot processor has masked its interrupts for 10 seconds, in the code below";
    bugcheck::stop(bugcheck::BugCheckCode::CLOCK_WATCHDOG_TIMEOUT, [0; 4], Some(reason), &[], trap)
}

/// Prints what this processor was doing when the NMI of `frame` came;
/// `rbp` is the frame pointer of the interrupted code.
///
/// # IRQL
/// The NMI's handler: any level.
pub(crate) fn report(frame: &InterruptStackFrame, rbp: u64) {
    let apic_id = timer::local_apic_id();
    let Some(pcr) = pcr::by_apic_id(apic_id) else { return };
    // No NMI interrupts this handler: the processor that has the turn gives
    // it back. The limit is for one that stops there.
    let mut readings = 0;
    while TURN.swap(true, Ordering::Acquire) && readings < TURN_LIMIT {
        readings += 1;
        core::hint::spin_loop();
    }
    let _ = write_report(&mut Port, pcr, frame, rbp);
    TURN.store(false, Ordering::Release);
    stop_if_asked(frame, rbp);
}

fn write_report(out: &mut Port, pcr: &Kpcr, frame: &InterruptStackFrame, rbp: u64) -> fmt::Result {
    const INTERRUPT_FLAG: u64 = 1 << 9;
    let rip = frame.instruction_pointer.as_u64();
    let snapshot = Snapshot {
        number: pcr.number(),
        irql: irql::current().as_u8(),
        user: frame.code_segment.0 & 3 == 3,
        interrupts: frame.cpu_flags.bits() & INTERRUPT_FLAG != 0,
        rip,
        rsp: frame.stack_pointer.as_u64(),
        apc: pcr.apc_pending.load(Ordering::Relaxed),
        dispatch: pcr.dispatch_pending.load(Ordering::Relaxed),
        requests: pcr.ipi_requests.load(Ordering::Relaxed),
        pending: timer::highest_pending_vector(),
        in_service: timer::highest_vector_in_service(),
    };
    // The interrupted code may have been in the middle of a line.
    out.write_str("\n[nmi] ")?;
    snapshot.write_line(out)?;
    let (thread, describer) = (pcr.thread(), DESCRIBER.load(Ordering::Acquire));
    if !thread.is_null() && describer != 0 {
        out.write_str("\n[nmi]   ")?;
        // SAFETY: only `set_describer` writes there, a `Describer`; `thread`
        // is the current thread of this processor, which it runs.
        unsafe { core::mem::transmute::<usize, Describer>(describer)(thread, out) };
    }
    out.write_str("\n[nmi]   ")?;
    timer::write_clock(pcr, out)?;
    if !snapshot.user {
        write_function(out, rip)?;
        let mut result = Ok(());
        let mut frames = 0;
        bugcheck::kernel_backtrace(rbp, |address| {
            frames += 1;
            if result.is_ok() && frames <= MAX_FRAMES {
                // A return address: the call is the byte before it.
                result = write_function(out, address - 1);
            }
        });
        result?;
    }
    out.write_char('\n')
}

/// The function of the kernel that holds `address`, on its own line.
fn write_function(out: &mut Port, address: u64) -> fmt::Result {
    match symbols::lookup(address) {
        Some((function, offset)) => {
            out.write_str("\n[nmi]     ")?;
            symbols::write_demangled(function, out)?;
            write!(out, "+{offset:#x}")
        }
        None => write!(out, "\n[nmi]     {address:#x}"),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    fn line(snapshot: &Snapshot) -> String {
        let mut out = String::new();
        snapshot.write_line(&mut out).unwrap();
        out
    }

    #[test]
    fn a_line_says_what_the_processor_runs_and_what_it_has_not_run_yet() {
        let mut snapshot = Snapshot {
            number: 2,
            irql: 2,
            user: false,
            interrupts: false,
            rip: 0xFFFF_FFFF_8000_1234,
            rsp: 0xFFFF_9000_0000_0FF0,
            apc: true,
            dispatch: true,
            requests: 0b101,
            pending: Some(0xD0),
            in_service: Some(0xE1),
        };
        assert_eq!(
            line(&snapshot),
            "processor 2: IRQL 2, kernel mode at 0xffffffff80001234, stack 0xffff900000000ff0, interrupts off, \
             APC requested, DISPATCH requested, IPI requests 0x5, vector 0xd0 pending, vector 0xe1 in service"
        );
        snapshot = Snapshot {
            number: 0,
            irql: 0,
            user: true,
            interrupts: true,
            rip: 0x7C92_EB94,
            rsp: 0x0012_FF00,
            apc: false,
            dispatch: false,
            requests: 0,
            pending: None,
            in_service: None,
        };
        assert_eq!(line(&snapshot), "processor 0: IRQL 0, user mode at 0x7c92eb94, stack 0x12ff00");
    }
}
