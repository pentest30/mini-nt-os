//! Interprocessor interrupts (ADR-029).
//!
//! One vector, [`IPI_VECTOR`], in the IPI_LEVEL class: a processor asks
//! another for work by setting request bits in its KPCR, then sending it the
//! vector (`timer::send_ipi`). The handler takes the bits and does the work:
//!
//! - [`REQUEST_TLB`]: its part of the TLB shootdown in progress
//!   (`tlb::service`).
//! - [`request_dispatch_on`]: the DISPATCH interrupt, where Ke looks at its
//!   ready threads (a thread readied for it, a priority changed).
//! - [`request_apc_on`]: the APC interrupt, for the kernel APCs of the
//!   thread that runs there.
//! - [`request_clock`]: the boot processor's clock armed again, for a timer
//!   another processor inserted (`timer::timer_due`).
//! - [`freeze_others`]: stop, for good (a STOP screen).
//!
//! [`interrogate`] is another kind: an NMI, for a processor that takes no interrupt
//! any more.
//!
//! A processor that waits for another with interrupts masked (an `IrqLock`,
//! the DISPATCH interrupt waiting for the dispatcher lock, an
//! acknowledgement) calls [`poll`] in its loop: two processors that send each
//! other a request while both wait would wait forever.

use core::sync::atomic::Ordering;

use crate::irql::Irql;
use crate::pcr;

/// The vector of every interprocessor interrupt: its class is IPI_LEVEL,
/// above the clock, so a processor spinning at DISPATCH_LEVEL or in an ISR
/// still answers.
pub const IPI_VECTOR: u8 = 0xE1;
const _: () = assert!(IPI_VECTOR >> 4 == Irql::Ipi.as_u8());

/// Request: invalidate the TLB entries of the shootdown in progress.
pub(crate) const REQUEST_TLB: u32 = 1 << 0;
/// Request: the DISPATCH interrupt.
const REQUEST_DISPATCH: u32 = 1 << 1;
/// Request: the APC interrupt.
const REQUEST_APC: u32 = 1 << 2;
/// Request: stop.
const REQUEST_FREEZE: u32 = 1 << 3;
/// Request: arm the clock again, on the boot processor.
const REQUEST_CLOCK: u32 = 1 << 4;

/// The ICR command of a fixed interrupt: [`IPI_VECTOR`], delivery mode fixed,
/// level asserted, physical destination.
#[cfg(target_os = "none")]
const ICR_FIXED: u32 = IPI_VECTOR as u32 | 1 << 14;
/// The ICR command of an NMI, whose vector does not matter.
#[cfg(target_os = "none")]
const ICR_NMI: u32 = 0b100 << 8 | 1 << 14;

/// Sends `requests` to processor `number`, which must have started.
///
/// # IRQL
/// Any level.
pub(crate) fn request(number: u32, requests: u32) {
    let target = pcr::processor(number).expect("an interprocessor interrupt to a processor that has not started");
    target.ipi_requests.fetch_or(requests, Ordering::SeqCst);
    #[cfg(target_os = "none")]
    // SAFETY: a fixed interrupt to the APIC of a started processor, whose
    // IDT has the vector.
    unsafe {
        crate::timer::send_ipi(target.apic_id(), ICR_FIXED)
    };
}

/// The requests sent to this processor, done: from the handler of
/// [`IPI_VECTOR`], or from [`poll`].
///
/// # IRQL
/// Any level, interrupts masked.
pub(crate) fn service() {
    let requests = pcr::current().ipi_requests.swap(0, Ordering::AcqRel);
    if requests & REQUEST_FREEZE != 0 {
        freeze();
    }
    if requests & REQUEST_TLB != 0 {
        crate::tlb::service();
    }
    if requests & REQUEST_CLOCK != 0 {
        crate::timer::arm_clock();
    }
    // Interrupts masked: both stay pending until the IRQL allows them (the
    // epilogue of the ISR, or the IRQL dropping).
    if requests & REQUEST_DISPATCH != 0 {
        crate::irql::request_dispatch();
    }
    if requests & REQUEST_APC != 0 {
        crate::irql::request_apc();
    }
}

/// Requests the DISPATCH interrupt on processor `number`: here at once
/// (`irql::request_dispatch`), elsewhere by an interprocessor interrupt.
///
/// # IRQL
/// Any level.
pub fn request_dispatch_on(number: u32) {
    if number == pcr::current_number() {
        crate::irql::request_dispatch();
    } else {
        request(number, REQUEST_DISPATCH);
    }
}

/// Requests the APC interrupt on processor `number`, like
/// [`request_dispatch_on`].
///
/// # IRQL
/// Any level.
pub fn request_apc_on(number: u32) {
    if number == pcr::current_number() {
        crate::irql::request_apc();
    } else {
        request(number, REQUEST_APC);
    }
}

/// Has the boot processor arm its clock again: this processor, another one,
/// has inserted a timer due before the interrupt it is armed for.
///
/// # IRQL
/// Any level, not on the boot processor.
pub(crate) fn request_clock() {
    request(0, REQUEST_CLOCK);
}

/// Asks processor `number`, which must have started, what it is doing, even if it
/// masks its interrupts: it writes it at once (`nmi`).
///
/// # IRQL
/// Any level.
pub fn interrogate(number: u32) {
    let Some(target) = pcr::processor(number) else { return };
    #[cfg(target_os = "none")]
    // SAFETY: an NMI to the APIC of a started processor, whose handler takes no lock
    // and gives back what it interrupted.
    unsafe {
        crate::timer::send_ipi(target.apic_id(), ICR_NMI)
    };
    #[cfg(not(target_os = "none"))]
    let _ = target;
}

/// Stops the other processors for good, as far as they take interrupts: a
/// STOP screen, a power off. Returns at once.
///
/// # IRQL
/// Any level.
pub fn freeze_others() {
    // Before the KPCR, or alone: nobody to stop.
    if pcr::active_count() <= 1 {
        return;
    }
    let me = pcr::current_number();
    for number in (0..pcr::active_count()).filter(|&n| n != me) {
        request(number, REQUEST_FREEZE);
    }
}

/// This processor stops: interrupts masked, halted.
pub(crate) fn freeze() -> ! {
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}

/// From a loop that waits with interrupts masked: the requests sent to this
/// processor meanwhile, done.
///
/// # IRQL
/// Any level.
#[inline]
pub fn poll() {
    if pcr::current().ipi_requests.load(Ordering::Relaxed) != 0 {
        if cfg!(target_os = "none") {
            x86_64::instructions::interrupts::without_interrupts(service);
        } else {
            service();
        }
    }
}
