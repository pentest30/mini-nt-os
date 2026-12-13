//! Interprocessor interrupts (ADR-029).
//!
//! One vector, [`IPI_VECTOR`], in the IPI_LEVEL class: a processor asks
//! another for work by setting request bits in its KPCR, then sending it the
//! vector (`timer::send_ipi`). The handler takes the bits and does the work:
//!
//! - [`REQUEST_TLB`]: its part of the TLB shootdown in progress
//!   (`tlb::service`).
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

/// The ICR command of a fixed interrupt: [`IPI_VECTOR`], delivery mode fixed,
/// level asserted, physical destination.
#[cfg(target_os = "none")]
const ICR_FIXED: u32 = IPI_VECTOR as u32 | 1 << 14;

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
    if requests & REQUEST_TLB != 0 {
        crate::tlb::service();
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
