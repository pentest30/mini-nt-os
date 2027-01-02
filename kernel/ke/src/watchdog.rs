//! The watchdog: a system that no longer schedules its threads stops with a STOP
//! screen that shows what holds it, instead of staying mute (ADR-040).
//!
//! A thread of the executive above every thread of a program calls [`beat`] each second
//! (`ntoskrnl::watch`). Kernel threads run on the boot processor: if the thread does not
//! come back, neither do the keyboard, the mouse, USB nor the network.
//!
//! - The clock of the boot processor counts its ticks since the last call. After
//!   [`LIMIT`] of them, something holds that processor at DISPATCH_LEVEL or above, or a
//!   thread above the watch never waits: DPC_WATCHDOG_VIOLATION, from the clock's
//!   interrupt, whose stack goes on with what it interrupted.
//! - The clock of processor 1 looks at the boot processor's. If it has not moved for as
//!   long, that processor masks its interrupts: CLOCK_WATCHDOG_TIMEOUT, by an NMI, which
//!   stops it where it is (`hal::nmi::stop_boot_processor`).
//!
//! Both count ticks that a processor saw, not time: a virtual machine that its host
//! pauses sees none, and a late interrupt counts for one.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hal::bugcheck::BugCheckCode;

/// How many ticks of 10 ms may pass: ten seconds.
pub const LIMIT: u32 = 1000;

/// The executive's thread came once: before that, nobody waits for it.
static ARMED: AtomicBool = AtomicBool::new(false);
/// The ticks of the boot processor since [`beat`].
static MISSED: AtomicU32 = AtomicU32::new(0);
/// The clock of the boot processor as processor 1 last saw it move, and its own ticks
/// since.
static STILL: Still = Still { value: AtomicU64::new(0), ticks: AtomicU32::new(0) };

/// Threads are scheduled: the executive's watch calls it every second.
///
/// # IRQL
/// Any level.
pub fn beat() {
    MISSED.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Release);
}

/// A tick of the boot processor's clock.
///
/// # IRQL
/// CLOCK2_LEVEL, in its interrupt.
pub(crate) fn boot_processor_tick() {
    if ARMED.load(Ordering::Acquire) && MISSED.fetch_add(1, Ordering::Relaxed) + 1 == LIMIT {
        let irql = u64::from(hal::irql::current().as_u8());
        crate::bugcheck::ke_bug_check_with_reason(
            BugCheckCode::DPC_WATCHDOG_VIOLATION,
            [1, u64::from(LIMIT), irql, 0],
            &"The kernel's threads have not run for 10 seconds; the code under the clock's interrupt holds them",
        );
    }
}

/// A tick of another processor's clock.
///
/// # IRQL
/// CLOCK2_LEVEL, in its interrupt.
pub(crate) fn other_processor_tick() {
    if hal::pcr::current_number() != 1 || !ARMED.load(Ordering::Acquire) {
        return;
    }
    let Some(boot) = hal::pcr::processor(0) else { return };
    if STILL.for_ticks(boot.clock_interrupts()) == LIMIT {
        hal::nmi::stop_boot_processor();
    }
}

/// A counter that should move.
struct Still {
    value: AtomicU64,
    ticks: AtomicU32,
}

impl Still {
    /// How many calls in a row found the counter at `value`, after the first.
    fn for_ticks(&self, value: u64) -> u32 {
        if self.value.swap(value, Ordering::Relaxed) != value {
            self.ticks.store(0, Ordering::Relaxed);
            return 0;
        }
        self.ticks.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_counter_that_stays_is_counted() {
        let still = Still { value: AtomicU64::new(0), ticks: AtomicU32::new(0) };
        assert_eq!([5, 5, 5, 6, 6, 5].map(|value| still.for_ticks(value)), [0, 1, 2, 0, 1, 0]);
    }

    #[test]
    fn nobody_is_waited_for_before_the_first_beat() {
        // No STOP, which would end the test: the watch has not come.
        (0..3 * LIMIT).for_each(|_| boot_processor_tick());
        assert_eq!(MISSED.load(Ordering::Relaxed), 0);
    }
}
