//! The TLBs of every processor (ADR-029).
//!
//! A processor caches the translations it used. Once a present entry of the
//! page tables changes (unmapped, another page, fewer rights), its old
//! translation must leave every TLB that may hold it before the page goes
//! back to the PFN database or the change is relied on: [`invalidate`] does
//! it here, then sends [`REQUEST_TLB`](crate::ipi) to the other processors
//! that may hold it and waits for their answers (a TLB shootdown). An entry
//! that becomes present needs nothing: a processor caches no entry that is
//! not present.
//!
//! Each KPCR keeps the page directory its processor runs in
//! ([`load_directory`]). An entry of the user half is invalidated on the
//! processors in its directory; one of the kernel half, which every
//! directory shares, on all of them. The recording comes before CR3 is
//! loaded, and the change before the recordings are read, each with a full
//! fence: a processor the shootdown leaves out loads the directory after the
//! change, and walks the new tables.
//!
//! A run of pages whose entries changed together is invalidated together
//! ([`Scope::Range`], `mm::paging::TlbBatch`): one shootdown for the run, as
//! the flush lists of NT, instead of one per page. Each answer costs an
//! interrupt on every target, and under a hypervisor the wakeup of an idle
//! processor: about 250 µs under WHPX, where the 469 pages of a 1.9 MB buffer
//! freed one by one took 120 ms.
//!
//! One shootdown at a time ([`BUSY`]), at DISPATCH_LEVEL or above: its sender
//! is never switched out. While a processor waits for the shootdown lock or
//! for the answers, it does what the others ask of it
//! ([`ipi::poll`](crate::ipi::poll)). The startup of a processor holds the
//! lock ([`exclusive`]): from its first instruction in the system's
//! directory to its announcement, no shootdown leaves it out.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::irql::{self, Irql};
use crate::pcr;

/// What a shootdown invalidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The translation of the page at this address.
    Page(u64),
    /// The translations of `pages` pages from `start`: one by one up to
    /// [`RANGE_PAGES`], every translation beyond.
    Range { start: u64, pages: u64 },
    /// Every translation but global ones (Mino has none).
    All,
}

/// The most pages of a [`Scope::Range`] invalidated one by one (`invlpg`);
/// beyond, the whole TLB is (CR3 reloaded), which costs less than as many
/// `invlpg` and the refills of the pages left. NT's flush list holds 33.
pub const RANGE_PAGES: u64 = 32;

/// [`PAGES`] of [`Scope::All`].
const ALL: u64 = u64::MAX;

/// A shootdown is in progress.
static BUSY: AtomicBool = AtomicBool::new(false);
/// The first page of the shootdown in progress.
static START: AtomicU64 = AtomicU64::new(0);
/// Its pages from [`START`], or [`ALL`].
static PAGES: AtomicU64 = AtomicU64::new(0);
/// The shootdowns sent so far (with at least one target).
static SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
/// The processors that have not answered the shootdown in progress, one bit
/// each.
static PENDING: AtomicU32 = AtomicU32::new(0);

/// How long a shootdown waits for an answer before it stops the system: a
/// processor that runs with interrupts masked for that long is stuck.
const ANSWER_TIMEOUT_MS: u64 = 2_000;

/// Records the boot processor's directory, the one it runs in.
///
/// # IRQL
/// Once, at HAL initialisation.
pub(crate) fn init() {
    #[cfg(target_os = "none")]
    pcr::current().set_directory(x86_64::registers::control::Cr3::read_raw().0.start_address().as_u64());
}

/// Loads the page directory at `directory` (CR3) on this processor, if it is
/// not already there, and records it first in its KPCR.
///
/// # Safety
/// `directory` is a live PML4 whose kernel half is the system's.
///
/// # IRQL
/// <= DISPATCH_LEVEL, or interrupts masked.
pub unsafe fn load_directory(directory: u64) {
    // SeqCst: the full fence of the protocol above.
    pcr::current().set_directory(directory);
    #[cfg(target_os = "none")]
    {
        use x86_64::registers::control::Cr3;
        let (frame, flags) = Cr3::read_raw();
        if frame.start_address().as_u64() != directory {
            let frame = x86_64::structures::paging::PhysFrame::containing_address(x86_64::PhysAddr::new(directory));
            // SAFETY: contract of the function; the kernel's code, data and
            // stacks stay mapped.
            unsafe { Cr3::write_raw(frame, flags) };
        }
    }
}

/// A started processor that runs in `directory`, if there is one.
///
/// # IRQL
/// Any level.
pub fn processor_in(directory: u64) -> Option<u32> {
    (0..pcr::active_count()).find(|&n| pcr::processor(n).is_some_and(|p| p.directory() == directory))
}

/// Invalidates `scope` on this processor, then on the others that run in
/// `directory` (all of them for `None`: an entry of the kernel half), and
/// returns once they have. The page tables have changed already.
///
/// # IRQL
/// Any level. With other processors started, it runs at DISPATCH_LEVEL at
/// least, where the caller stays on this processor from the local
/// invalidation to the answers; alone, it touches neither the IRQL nor the
/// KPCR (phase 0 calls it).
pub fn invalidate(directory: Option<u64>, scope: Scope) {
    if pcr::active_count() <= 1 {
        flush_local(scope);
        return;
    }
    let old = raise_to_dispatch();
    flush_local(scope);
    shoot_down(directory, scope);
    lower(old);
}

/// The other processors' part of [`invalidate`], at DISPATCH_LEVEL at least.
fn shoot_down(directory: Option<u64>, scope: Scope) {
    // The change is visible before the recordings are read.
    fence(Ordering::SeqCst);
    // The processors are counted under the lock: one that starts
    // meanwhile ([`exclusive`]) is announced before the lock is free.
    acquire();
    let count = pcr::active_count();
    let me = pcr::current().number();
    let targets = (0..count)
        .filter(|&n| n != me)
        .filter_map(|n| pcr::processor(n).map(|p| (n, p)))
        .filter(|(_, p)| directory.is_none_or(|d| p.directory() == d))
        .fold(0u32, |mask, (n, _)| mask | 1 << n);
    if targets == 0 {
        BUSY.store(false, Ordering::Release);
        return;
    }
    let (start, pages) = match scope {
        Scope::Page(page) => (page, 1),
        Scope::Range { start, pages } => (start, pages),
        Scope::All => (0, ALL),
    };
    START.store(start, Ordering::Relaxed);
    PAGES.store(pages, Ordering::Relaxed);
    SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
    PENDING.store(targets, Ordering::SeqCst);
    for n in 0..count {
        if targets & 1 << n != 0 {
            crate::ipi::request(n, crate::ipi::REQUEST_TLB);
        }
    }
    let deadline = crate::timer::deadline_ms(ANSWER_TIMEOUT_MS);
    loop {
        let pending = PENDING.load(Ordering::Acquire);
        if pending == 0 {
            break;
        }
        assert!(
            !deadline.is_some_and(crate::timer::passed),
            "TLB shootdown: processors {pending:#x} did not answer in {ANSWER_TIMEOUT_MS} ms"
        );
        crate::ipi::poll();
        core::hint::spin_loop();
    }
    BUSY.store(false, Ordering::Release);
}

/// Runs `f` with the shootdown lock held, at DISPATCH_LEVEL at least: no
/// shootdown starts meanwhile (a processor that starts, or retires).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
#[cfg_attr(not(target_os = "none"), expect(dead_code, reason = "processors start on the target only"))]
pub(crate) fn exclusive<R>(f: impl FnOnce() -> R) -> R {
    let old = raise_to_dispatch();
    acquire();
    let result = f();
    BUSY.store(false, Ordering::Release);
    lower(old);
    result
}

/// Takes the shootdown lock, doing what the others ask meanwhile.
fn acquire() {
    while BUSY.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        crate::ipi::poll();
        core::hint::spin_loop();
    }
}

/// This processor's part of the shootdown in progress: [`REQUEST_TLB`]
/// (`ipi::service`).
pub(crate) fn service() {
    let pages = PAGES.load(Ordering::Relaxed);
    flush_local(if pages == ALL { Scope::All } else { Scope::Range { start: START.load(Ordering::Relaxed), pages } });
    PENDING.fetch_and(!(1 << pcr::current().number()), Ordering::Release);
}

/// The shootdowns sent so far, by every processor: those that had at least
/// one processor to wait for.
///
/// # IRQL
/// Any level.
pub fn shootdowns() -> u64 {
    SHOOTDOWNS.load(Ordering::Relaxed)
}

/// Invalidates the entry of `page` in this processor's TLB alone: a page
/// fault on a translation that the page tables already allow (one this TLB
/// kept from before a change that needed no shootdown).
///
/// # IRQL
/// Any level.
pub fn flush_local_page(page: u64) {
    flush_local(Scope::Page(page));
}

/// What invalidating a [`Scope`] does in one TLB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalFlush {
    /// `invlpg` of `pages` pages from `start`.
    Pages { start: u64, pages: u64 },
    /// The whole TLB.
    All,
}

fn local_flush(scope: Scope) -> LocalFlush {
    match scope {
        Scope::Page(page) => LocalFlush::Pages { start: page, pages: 1 },
        Scope::Range { start, pages } if pages <= RANGE_PAGES => LocalFlush::Pages { start, pages },
        Scope::Range { .. } | Scope::All => LocalFlush::All,
    }
}

/// Invalidates `scope` in this processor's TLB.
fn flush_local(scope: Scope) {
    match local_flush(scope) {
        #[cfg(target_os = "none")]
        LocalFlush::Pages { start, pages } => {
            for page in 0..pages {
                x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(start + page * 4096));
            }
        }
        #[cfg(target_os = "none")]
        LocalFlush::All => x86_64::instructions::tlb::flush_all(),
        #[cfg(not(target_os = "none"))]
        _ => {}
    }
}

/// The IRQL raised to DISPATCH_LEVEL if it is below; the previous one.
fn raise_to_dispatch() -> Irql {
    let old = irql::current();
    if old < Irql::Dispatch && cfg!(target_os = "none") {
        let _ = irql::raise(Irql::Dispatch);
    }
    old
}

fn lower(old: Irql) {
    if old < Irql::Dispatch && cfg!(target_os = "none") {
        irql::lower(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_run_is_invalidated_page_by_page_and_a_long_one_whole() {
        assert_eq!(local_flush(Scope::Page(0x5000)), LocalFlush::Pages { start: 0x5000, pages: 1 });
        assert_eq!(
            local_flush(Scope::Range { start: 0x5000, pages: RANGE_PAGES }),
            LocalFlush::Pages { start: 0x5000, pages: RANGE_PAGES }
        );
        assert_eq!(local_flush(Scope::Range { start: 0x5000, pages: RANGE_PAGES + 1 }), LocalFlush::All);
        assert_eq!(local_flush(Scope::All), LocalFlush::All);
    }
}
