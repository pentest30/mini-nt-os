//! When the clock interrupts next (ADR-028).
//!
//! The APIC timer runs in one-shot mode: at each clock interrupt, the boot
//! processor arms the next one ([`NextInterrupt`]) for the earlier of
//!
//! - the next scheduler tick, a multiple of 10 ms ([`next_tick`]);
//! - the first of Ke's timers due before it (`ke::timer`).
//!
//! A timer inserted with a deadline before the armed one arms again. At
//! rest, the clock interrupts 100 times per second instead of 1,000: a
//! hypervisor that could not deliver these ran the whole machine late
//! (docs/compat/m8-timers.md).
//!
//! Two targets are at least [`SPACING`] apart: whatever the threads that wait
//! and their phases, the clock is never asked for more than the 1,000
//! interrupts per second of a clock at 1 ms, and a timer expires at most 1 ms
//! after its deadline, never before. The spacing goes from target to target,
//! not from the interrupts: a periodic timer of 1 ms does not drift by the
//! time each interrupt takes to come.
//!
//! This module computes; `timer` programs the APIC.

use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::timer::{CLOCK_RESOLUTION_MS, TICK_INTERVAL_MS};

/// A scheduler tick, in 100 ns units.
const TICK: u64 = TICK_INTERVAL_MS * 10_000;

/// The least time between two targets, in 100 ns units: 1 ms.
pub const SPACING: u64 = CLOCK_RESOLUTION_MS * 10_000;

/// The shortest countdown programmed, in 100 ns units: 10 microseconds. A
/// target already passed interrupts after it, and a hypervisor whose APIC
/// timer runs faster than its time-stamp counter for a while (VirtualBox
/// catching up) comes back a few times at most before the target.
const SHORTEST_COUNTDOWN: u64 = 100;

/// The first scheduler tick after `now` (100 ns units of interrupt time).
///
/// # IRQL
/// Any level (pure computation).
pub const fn next_tick(now: u64) -> u64 {
    (now / TICK + 1) * TICK
}

/// The APIC timer's initial count for an interrupt `delay` from now (100 ns
/// units), at `ticks_per_ms`: rounded up, and 0.2 % more. The rates of the
/// APIC timer and of the time-stamp counter are calibrated apart, to a few
/// hundredths of a percent: without the margin, the interrupt could come
/// just before its target every time, and take a second one to reach it.
///
/// # IRQL
/// Any level (pure computation).
pub fn countdown(delay: u64, ticks_per_ms: u64) -> u32 {
    let delay = delay.max(SHORTEST_COUNTDOWN);
    let ticks = delay.saturating_add(delay / 512).saturating_mul(ticks_per_ms).div_ceil(10_000);
    u32::try_from(ticks).unwrap_or(u32::MAX).max(1)
}

/// The boot processor's next clock interrupt.
///
/// Written by the boot processor alone, interrupts masked ([`taken`],
/// [`choose`]); read by any processor that inserts a timer ([`is_late_for`]).
///
/// [`taken`]: Self::taken
/// [`choose`]: Self::choose
/// [`is_late_for`]: Self::is_late_for
pub struct NextInterrupt {
    /// The interrupt time the clock is armed for; `u64::MAX` before the first.
    target: AtomicU64,
    /// The earliest target allowed: [`SPACING`] after the last one reached.
    not_before: AtomicU64,
}

impl Default for NextInterrupt {
    fn default() -> Self {
        Self::new()
    }
}

impl NextInterrupt {
    /// A clock not armed yet: any deadline is before its target.
    ///
    /// # IRQL
    /// Any level.
    pub const fn new() -> Self {
        Self { target: AtomicU64::new(u64::MAX), not_before: AtomicU64::new(0) }
    }

    /// The interrupt time the clock is armed for.
    ///
    /// # IRQL
    /// Any level.
    pub fn target(&self) -> u64 {
        self.target.load(Ordering::SeqCst)
    }

    /// A clock interrupt came at `now`. One that came before its target (a
    /// timer that runs fast) changes nothing: [`choose`](Self::choose) arms
    /// the same target again.
    ///
    /// # IRQL
    /// CLOCK_LEVEL, on the boot processor.
    pub fn taken(&self, now: u64) {
        let target = self.target();
        if now >= target {
            self.not_before.store(target + SPACING, Ordering::SeqCst);
        }
    }

    /// Chooses the next target, stores it and returns it. `last` is the
    /// interrupt time, that of the last clock interrupt: a tick or a timer
    /// passed since then has not been seen by an interrupt yet.
    /// `next_due(after, before)` is the first deadline of Ke's timers between
    /// the two, both excluded.
    ///
    /// The timers are read again once the target is stored: a processor that
    /// inserts one marks it, then reads the target
    /// ([`is_late_for`](Self::is_late_for)). Either it sees this target, or
    /// its timer is seen here.
    ///
    /// # IRQL
    /// Interrupts masked, on the boot processor.
    pub fn choose(&self, last: u64, next_due: impl Fn(u64, u64) -> Option<u64>) -> u64 {
        let tick = next_tick(last);
        let pick = || next_due(last, tick).unwrap_or(tick).max(self.not_before.load(Ordering::SeqCst));
        let mut target = pick();
        loop {
            self.target.store(target, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            let again = pick();
            if again >= target {
                return target;
            }
            target = again;
        }
    }

    /// Whether the clock must be armed again for a timer due at `deadline`:
    /// its target is later than the first one allowed for that timer.
    ///
    /// # IRQL
    /// Any level.
    pub fn is_late_for(&self, deadline: u64) -> bool {
        // The caller has just marked its timer: see `choose`.
        fence(Ordering::SeqCst);
        deadline.max(self.not_before.load(Ordering::SeqCst)) < self.target()
    }
}

/// How long another processor's clock stays without an interrupt, as a
/// processor that computes sees it (`docs/compat/vbox.md`: VirtualBox stops
/// its virtual clock while the last processor computes).
///
/// The processor that watches calls [`observe`](Self::observe) in a loop,
/// without leaving it. If the host takes that processor away for a while, the
/// time it lost counts for one `longest_step` at most: it saw nothing of it.
pub struct ClockSilence {
    /// The clock's interrupts at the last observation.
    interrupts: u64,
    /// The time of the last observation.
    last: u64,
    /// The time seen since the clock's last interrupt.
    silence: u64,
    longest_step: u64,
}

impl ClockSilence {
    /// Starts to watch, at `now`, a clock that has interrupted `interrupts`
    /// times. Times are in the unit of the caller's counter.
    ///
    /// # IRQL
    /// Any level.
    pub const fn new(now: u64, interrupts: u64, longest_step: u64) -> Self {
        Self { interrupts, last: now, silence: 0, longest_step }
    }

    /// The clock has interrupted `interrupts` times at `now`: returns the time
    /// seen since its last interrupt.
    ///
    /// # IRQL
    /// Any level.
    pub fn observe(&mut self, now: u64, interrupts: u64) -> u64 {
        let step = now.saturating_sub(self.last).min(self.longest_step);
        self.last = now;
        if interrupts == self.interrupts {
            self.silence += step;
        } else {
            self.interrupts = interrupts;
            self.silence = 0;
        }
        self.silence
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    const MS: u64 = 10_000;
    /// 1 s, a multiple of the tick.
    const T0: u64 = 1_000 * MS;

    /// Ke's timers: the first of `deadlines` in the open interval.
    fn among(deadlines: &[u64]) -> impl Fn(u64, u64) -> Option<u64> + '_ {
        |after, before| deadlines.iter().copied().filter(|&d| after < d && d < before).min()
    }

    #[test]
    fn the_next_tick_is_the_next_multiple_of_ten_milliseconds() {
        assert_eq!(next_tick(0), 10 * MS);
        assert_eq!(next_tick(10 * MS - 1), 10 * MS);
        assert_eq!(next_tick(10 * MS), 20 * MS, "the tick just reached is over");
        assert_eq!(next_tick(T0 + 37), T0 + 10 * MS);
    }

    #[test]
    fn without_a_timer_the_clock_waits_for_the_tick() {
        let next = NextInterrupt::new();
        assert_eq!(next.choose(T0, among(&[])), T0 + 10 * MS);
        assert_eq!(next.target(), T0 + 10 * MS);
        assert_eq!(next.choose(T0, among(&[T0 + 12 * MS])), T0 + 10 * MS, "a timer due after the tick");
    }

    #[test]
    fn the_first_timer_due_before_the_tick_is_the_target() {
        let next = NextInterrupt::new();
        assert_eq!(next.choose(T0, among(&[T0 + 7 * MS, T0 + 3 * MS + 5, T0 + 9 * MS])), T0 + 3 * MS + 5);
        // Its exact deadline, not the end of its millisecond: a loop of
        // Sleep(1) would last 2 ms per turn.
        assert_eq!(next.choose(T0 + 50, among(&[T0 + MS + 50])), T0 + MS + 50);
    }

    /// A timer passed since the last interrupt has not been seen by one yet:
    /// it stays the target, however late.
    #[test]
    fn a_timer_that_no_interrupt_has_seen_stays_the_target() {
        let next = NextInterrupt::new();
        let last = T0;
        // The boot processor chooses at T0 + 2 ms: its last interrupt is T0.
        assert_eq!(next.choose(last, among(&[T0 + MS])), T0 + MS);
    }

    #[test]
    fn two_targets_are_a_millisecond_apart() {
        let next = NextInterrupt::new();
        next.choose(T0, among(&[T0 + 2 * MS]));
        // The interrupt comes 30 microseconds after its target.
        next.taken(T0 + 2 * MS + 300);
        assert_eq!(next.choose(T0 + 2 * MS + 300, among(&[T0 + 2 * MS + 400])), T0 + 3 * MS, "from target to target");
        // A tick waits too: it is counted by the time, not by interrupts.
        next.choose(T0 + 2 * MS + 300, among(&[T0 + 9 * MS + 500]));
        next.taken(T0 + 9 * MS + 600);
        assert_eq!(next.choose(T0 + 9 * MS + 600, among(&[])), T0 + 10 * MS + 500);
    }

    #[test]
    fn an_interrupt_before_its_target_arms_it_again() {
        let next = NextInterrupt::new();
        let timers = [T0 + 2 * MS];
        next.choose(T0, among(&timers));
        next.taken(T0 + 2 * MS - 3);
        assert_eq!(next.choose(T0 + 2 * MS - 3, among(&timers)), T0 + 2 * MS, "not a millisecond later");
    }

    #[test]
    fn only_a_timer_due_before_the_target_arms_again() {
        let next = NextInterrupt::new();
        assert!(next.is_late_for(T0), "nothing armed yet");
        next.choose(T0, among(&[T0 + 5 * MS]));
        assert!(next.is_late_for(T0 + 3 * MS));
        assert!(!next.is_late_for(T0 + 5 * MS), "the same deadline");
        assert!(!next.is_late_for(T0 + 600 * MS));
        // Too close to the last interrupt: the target is the first allowed.
        next.taken(T0 + 5 * MS);
        next.choose(T0 + 5 * MS, among(&[T0 + 6 * MS]));
        assert!(!next.is_late_for(T0 + 5 * MS + 200), "nothing earlier is allowed");
    }

    /// Another processor marks its timer, then reads the target: here,
    /// between the choice and its store. It sees the target of the interrupt
    /// in progress, and asks for nothing: the timers are read again.
    #[test]
    fn a_timer_inserted_during_the_choice_is_seen() {
        let next = NextInterrupt::new();
        next.choose(T0 - 10 * MS, among(&[]));
        next.taken(T0);
        let reads = Cell::new(0);
        let timers = |after, before| {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                assert!(!next.is_late_for(T0 + 2 * MS), "the old target is over: no request");
                None
            } else {
                among(&[T0 + 2 * MS])(after, before)
            }
        };
        assert_eq!(next.choose(T0, timers), T0 + 2 * MS);
        assert_eq!(next.target(), T0 + 2 * MS);
    }

    #[test]
    fn a_silence_lasts_from_one_interrupt_to_the_next() {
        let mut silence = ClockSilence::new(100, 7, 50);
        assert_eq!(silence.observe(110, 7), 10);
        assert_eq!(silence.observe(135, 7), 35);
        assert_eq!(silence.observe(140, 8), 0, "an interrupt ends it");
        assert_eq!(silence.observe(150, 8), 10, "the next one starts there");
    }

    /// The host runs something else on the watching processor for 10,000: the
    /// clock may have interrupted meanwhile or not, it did not look.
    #[test]
    fn a_stop_of_the_watching_processor_counts_for_one_step() {
        let mut silence = ClockSilence::new(0, 1, 50);
        assert_eq!(silence.observe(10_000, 1), 50);
        assert_eq!(silence.observe(10_010, 1), 60);
        assert_eq!(silence.observe(10_005, 1), 60, "a counter read a little back");
    }

    /// QEMU's APIC timer: 62 500 ticks per millisecond.
    #[test]
    fn a_countdown_never_ends_before_its_delay() {
        const RATE: u64 = 62_500;
        assert_eq!(countdown(MS, RATE), 62_500 + 119, "1 ms and 0.2 %");
        assert_eq!(countdown(10 * MS, RATE), 626_219);
        assert_eq!(countdown(0, RATE), 625, "a target already passed: 10 microseconds");
        assert_eq!(countdown(1, 1), 1, "never 0, which stops the timer");
        assert_eq!(countdown(u64::MAX / 100_000, 100_000), u32::MAX, "no overflow");
        assert_eq!(countdown(u64::MAX, RATE), u32::MAX);
        for delay in [MS / 3, MS, 7 * MS + 1, 10 * MS] {
            assert!(u64::from(countdown(delay, RATE)) * 10_000 >= delay * RATE, "{delay}");
        }
    }
}
