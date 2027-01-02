//! The watch over the system, for a machine that stops answering (ADR-040): what the
//! journal (`hal::journal`) will say of it afterwards.
//!
//! Once a second, a thread above every thread of a program:
//!
//! - tells the watchdog that threads are scheduled (`ke::watchdog`), which otherwise
//!   stops the system;
//! - looks for a thread that keeps the lock of USER (`win32k::user_lock`): no window
//!   answers meanwhile, the Start menu and « Shut Down » included;
//! - looks for a processor whose clock has stopped, and asks it what it runs, by an NMI
//!   (`hal::ipi::interrogate`);
//! - writes what every thread does (`ke::report`) when it finds one of these, or when
//!   the user asks for it with Ctrl+Alt+J ([`key`]), for a screen that no longer changes
//!   while nothing of the above is wrong;
//! - each minute, names the threads that used the most processor time, and the memory
//!   left.
//!
//! It takes no lock that a program can hold.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use abi::kbd::KeyboardInputData;
use ke::dispatcher::ProcessorMode;
use ke::sched::{KePlatform, LOW_REALTIME_PRIORITY};

/// Above the balance set manager, under the threads of USB and of raw input.
const PRIORITY: u8 = LOW_REALTIME_PRIORITY + 1;
/// A second, in 100 ns.
const SECOND: u64 = 10_000_000;
/// How long a thread may keep the lock of USER, and a clock stay still, in seconds.
const PATIENCE: u64 = 3;
/// How many seconds pass between two accounts of the threads' time.
const MINUTE: u32 = 60;
/// The most processors.
const PROCESSORS: usize = 32;
/// Between two reports that nobody asked for, in seconds: a report is long.
const BETWEEN_REPORTS: u64 = 30;

/// The user asked for a report.
static ASKED: AtomicBool = AtomicBool::new(false);
/// Which of Ctrl and Alt are down.
static HELD: AtomicU8 = AtomicU8::new(0);

/// A key of any keyboard, before win32k has it: Ctrl+Alt+J asks for a report.
///
/// # IRQL
/// Any level.
pub fn key(data: &KeyboardInputData) {
    if Chord(&HELD).completes(data.make_code, data.flags) {
        ASKED.store(true, Ordering::Release);
    }
}

/// Ctrl+Alt+J, as its keys come.
struct Chord<'a>(&'a AtomicU8);

impl Chord<'_> {
    fn completes(&self, make_code: u16, flags: u16) -> bool {
        const BREAK: u16 = 1;
        // Either side: only a prefix tells them apart.
        let bit = match make_code {
            0x1D => 1,
            0x38 => 2,
            0x24 => return flags & BREAK == 0 && self.0.load(Ordering::Relaxed) == 3,
            _ => return false,
        };
        match flags & BREAK {
            0 => self.0.fetch_or(bit, Ordering::Relaxed),
            _ => self.0.fetch_and(!bit, Ordering::Relaxed),
        };
        false
    }
}

/// Starts the watch.
///
/// # IRQL
/// PASSIVE_LEVEL, at boot, once threads are scheduled and the processors started.
pub fn start() {
    crate::spawn_kernel_thread(PRIORITY, watch, core::ptr::null_mut());
}

fn watch(_context: *mut c_void) {
    let mut state = State::default();
    let mut seconds = 0u32;
    loop {
        ke::watchdog::beat();
        // SAFETY: a kernel thread, at PASSIVE_LEVEL.
        let _ = unsafe {
            ke::dispatcher::ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -(SECOND as i64))
        };
        seconds += 1;
        let now = hal::timer::interrupt_time();
        if ASKED.swap(false, Ordering::AcqRel) {
            ke::report::report_threads("Ctrl+Alt+J");
        }
        if let Some((tid, held)) = state.user_lock_kept(win32k::user_lock::holder(), now) {
            log::warn!("[watch] {} keeps the lock of USER for {held} s: no window answers", name(tid));
            state.report(now);
        }
        for number in state.stopped_clocks(|number| hal::pcr::processor(number).map(hal::pcr::Kpcr::clock_interrupts)) {
            log::warn!("[watch] the clock of processor {number} has stopped: what it runs is below");
            hal::ipi::interrogate(number);
        }
        if seconds.is_multiple_of(MINUTE) {
            state.account();
        }
    }
}

/// What the watch saw before.
struct State {
    /// The time the lock of USER was taken, when it was last found kept.
    kept_since: u64,
    last_report: Option<u64>,
    /// Of each processor, its clock and for how many seconds it has not moved.
    clocks: [(u64, u64); PROCESSORS],
    /// The time of each thread, by its TID.
    charged: Vec<u64>,
}

impl Default for State {
    fn default() -> Self {
        Self { kept_since: u64::MAX, last_report: None, clocks: [(0, 0); PROCESSORS], charged: Vec::new() }
    }
}

impl State {
    /// The thread that has kept the lock of USER for too long, and for how many
    /// seconds: once each time it is taken.
    fn user_lock_kept(&mut self, holder: Option<(usize, u64)>, now: u64) -> Option<(usize, u64)> {
        let (tid, since) = holder?;
        let held = now.saturating_sub(since) / SECOND;
        if held < PATIENCE || self.kept_since == since {
            return None;
        }
        self.kept_since = since;
        Some((tid, held))
    }

    /// The processors whose clock, given by `clock`, has just been still for too long.
    fn stopped_clocks(&mut self, clock: impl Fn(u32) -> Option<u64>) -> Vec<u32> {
        let mut stopped = Vec::new();
        for ((seen, still), number) in self.clocks.iter_mut().zip(0..) {
            let Some(now) = clock(number) else { continue };
            *still = if *seen == now { *still + 1 } else { 0 };
            *seen = now;
            if *still == PATIENCE {
                stopped.push(number);
            }
        }
        stopped
    }

    /// Writes what every thread does, unless it was done a moment ago.
    fn report(&mut self, now: u64) {
        if self.last_report.is_none_or(|last| now.saturating_sub(last) >= BETWEEN_REPORTS * SECOND) {
            self.last_report = Some(now);
            ke::report::report_threads("the watch");
        }
    }

    /// Writes which threads used the processors the most since the last time.
    fn account(&mut self) {
        let bound = ke::sched::tid_bound();
        let now: Vec<u64> = (0..bound).map(|tid| ke::sched::charged(tid).unwrap_or(0)).collect();
        let mut line = String::new();
        for (tid, percent) in busiest(&self.charged, &now) {
            let _ = write!(line, "{} {percent} %, ", name(tid));
        }
        self.charged = now;
        let free = mm::pfn::stats().free;
        log::info!("[watch] a minute of processor: {line}{} MiB free", free / 256);
    }
}

/// The threads that used the most of a processor between `before` and `now`, their
/// ticks of 10 ms in a minute: three at most, each with its share of one processor.
fn busiest(before: &[u64], now: &[u64]) -> Vec<(usize, u64)> {
    let of = |tid: usize| {
        let before = before.get(tid).copied().unwrap_or(0);
        // A TID given to another thread meanwhile begins again.
        now[tid].checked_sub(before).unwrap_or(now[tid]) * 100 / (u64::from(MINUTE) * 100)
    };
    let mut used: Vec<_> = (0..now.len()).map(|tid| (tid, of(tid))).filter(|&(_, percent)| percent != 0).collect();
    used.sort_by_key(|&(_, percent)| core::cmp::Reverse(percent));
    used.truncate(3);
    used
}

/// The thread `tid` of Ke, with the program it belongs to.
fn name(tid: usize) -> String {
    match ke::sched::record(tid) {
        Some(record) if !record.owner().is_empty() => alloc::format!("ke {tid} ({})", record.owner()),
        _ => alloc::format!("ke {tid}"),
    }
}

/// Holds the boot processor for good, for a scenario: at DISPATCH_LEVEL, or with its
/// interrupts masked.
///
/// # IRQL
/// PASSIVE_LEVEL, once the watch has started and the processors are there.
pub fn hold_boot_processor(masked: bool) {
    log::info!("[watch] holding the boot processor on purpose, interrupts masked: {masked}");
    crate::spawn_kernel_thread(
        PRIORITY + 1,
        if masked { spin_masked } else { spin_at_dispatch },
        core::ptr::null_mut(),
    );
}

#[inline(never)]
fn spin_at_dispatch(_context: *mut c_void) {
    let _raised = hal::irql::IrqlGuard::raise(hal::irql::Irql::Dispatch);
    loop {
        core::hint::spin_loop();
    }
}

#[inline(never)]
fn spin_masked(_context: *mut c_void) {
    x86_64::instructions::interrupts::disable();
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_alt_j_asks_for_a_report() {
        let held = AtomicU8::new(0);
        let completes = |make_code, flags| Chord(&held).completes(make_code, flags);
        assert!(!completes(0x24, 0), "J alone");
        assert!(!completes(0x1D, 0) && !completes(0x24, 0), "Ctrl+J");
        // The Alt at the right of the space bar, which has a prefix.
        assert!(!completes(0x38, 2) && completes(0x24, 0), "Ctrl+Alt+J");
        assert!(!completes(0x24, 1), "J released");
        assert!(!completes(0x38, 3) && !completes(0x24, 0), "Alt released");
    }

    #[test]
    fn a_lock_kept_is_said_once() {
        let mut state = State::default();
        let at = |seconds: u64| seconds * SECOND;
        assert_eq!(state.user_lock_kept(None, at(100)), None);
        assert_eq!(state.user_lock_kept(Some((7, at(98))), at(100)), None);
        assert_eq!(state.user_lock_kept(Some((7, at(98))), at(101)), Some((7, 3)));
        assert_eq!(state.user_lock_kept(Some((7, at(98))), at(102)), None);
        // Taken since, and kept again.
        assert_eq!(state.user_lock_kept(Some((8, at(103))), at(110)), Some((8, 7)));
    }

    #[test]
    fn a_clock_that_stops_is_said_once() {
        let mut state = State::default();
        let mut seen = Vec::new();
        for second in 1..20u64 {
            // Processor 1 stops at the fifth second, until the fifteenth; two
            // processors only.
            let clock = |number| match number {
                0 => Some(second * 100),
                1 => Some(if (5..15).contains(&second) { 500 } else { second * 100 }),
                _ => None,
            };
            seen.extend(state.stopped_clocks(clock).into_iter().map(|number| (second, number)));
        }
        assert_eq!(seen, [(8, 1)]);
    }

    #[test]
    fn the_busiest_threads_come_first() {
        let before = [10, 1000, 0, 500];
        let now = [10, 7000, 3000, 560, 600, 5999];
        assert_eq!(busiest(&before, &now), [(1, 100), (5, 99), (2, 50)]);
        // The TID 1 is another thread's now.
        assert_eq!(busiest(&[0, 9000], &[0, 600]), [(1, 10)]);
    }
}
