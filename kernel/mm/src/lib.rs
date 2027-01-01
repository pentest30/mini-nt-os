//! Mm — Memory Manager executive.
//!
//! Mirrors NT's Mm subsystem:
//!   - Physical page database (PFN database, `pfn`) over the buddy allocator
//!   - Virtual Address Descriptor tree (VAD) per process — Phase 2
//!   - NtAllocateVirtualMemory / NtFreeVirtualMemory — Phase 2
//!   - Sections: shared memory, data files, PE images, with copy-on-write (`section`)
//!   - What the system has committed, and each process's memory (`commit`)
//!   - Page faults: demand-zero pages, guard pages (`fault`)
//!   - KUSER_SHARED_DATA, shared read-only with every process (`shared_data`)
//!   - System views: sections mapped in the kernel half (`system_view`)
//!
//! Address space layout (XP-compatible 2GB/2GB split):
//!   User mode:   0x0000_0000_0000_1000 – 0x0000_0000_7FFF_FFFF
//!   Kernel mode: 0xFFFF_8000_0000_0000 – 0xFFFF_FFFF_FFFF_FFFF
//!
//! WI7e Ch.5 "Memory Management"

#![no_std]
extern crate alloc;

pub mod address_space;
pub mod buddy;
pub mod commit;
pub mod fault;
pub mod io_space;
pub mod kstack;
pub mod paging;
pub mod pfn;
pub mod pool;
pub mod section;
pub mod shared_data;
pub mod system_view;
pub mod vad;
pub mod virtual_alloc;

pub use buddy::{BuddyAllocator, Pfn};
pub use paging::{MmPageTables, TlbBatch};
pub use virtual_alloc::PageMapper;

use core::sync::atomic::{AtomicU64, Ordering};

use abi::BootInfo;

/// Bootloader HHDM offset, recorded by [`init`] for code that edits page tables later.
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// How many pages the other processors' startup takes below 1 MiB (ADR-029):
/// the trampoline, then the PML4, PDPT and PD it runs on.
pub const TRAMPOLINE_PAGES: u64 = hal::smp::TRAMPOLINE_PAGES;

/// Physical address of the first trampoline page, taken by [`init`]; 0
/// without one.
static TRAMPOLINE: AtomicU64 = AtomicU64::new(0);

/// The pages of the other processors' startup: the physical address of the
/// first of [`TRAMPOLINE_PAGES`] contiguous pages below 1 MiB, the reach of a
/// startup IPI, that [`init`] took for good (`PageUsage::Trampoline`); `None`
/// when the memory map has no such run.
///
/// # IRQL
/// Any level.
pub fn trampoline_pages() -> Option<u64> {
    Some(TRAMPOLINE.load(Ordering::Acquire)).filter(|&address| address != 0)
}

/// Initialise the physical memory manager from the bootloader memory map:
/// the PFN database (`pfn`) covers every page below the HHDM limit, its own
/// table is carved from the first usable run that holds it, and every usable
/// page outside the kernel image and that table goes to the free lists.
///
/// `kernel_phys_end` must be the physical address of the byte AFTER the last
/// kernel static (`__bss_end`), so that BSS frames never reach the free lists.
///
/// # IRQL: PASSIVE_LEVEL — called once during kernel init, interrupts off.
pub fn init(boot_info: &BootInfo, kernel_phys_end: u64) {
    HHDM_OFFSET.store(boot_info.hhdm_offset, Ordering::Release);
    let page = buddy::PAGE_SIZE as u64;
    // Pages the HHDM reaches: the only ones Mm can zero or edit.
    let limit = hal::HHDM_SIZE / page;
    let kernel = (boot_info.kernel_phys_base / page, kernel_phys_end.div_ceil(page));
    let usable = || boot_info.regions().iter().filter(|r| r.kind.is_usable());
    let clipped = |r: &abi::MemoryRegion| (r.start_pfn.min(limit), (r.start_pfn + r.page_count).min(limit));

    let count = usable().map(|r| clipped(r).1).max().unwrap_or(0);
    // The PFN database, then the free-list links of the buddy, one of each
    // per page.
    let database_bytes = count * core::mem::size_of::<pfn::MmPfn>() as u64;
    let links_offset = database_bytes.next_multiple_of(core::mem::align_of::<buddy::FreeLink>() as u64);
    let table_bytes = links_offset + count * core::mem::size_of::<buddy::FreeLink>() as u64;
    let table_pages = table_bytes.div_ceil(page);
    // The first usable run that holds the table, outside the kernel image, and
    // above 1 MiB if possible: the memory below stays for what needs it (the
    // startup trampoline of the other processors).
    let first_fit = |excluded: &[(u64, u64)]| {
        let mut table = None;
        for r in usable() {
            let (start, end) = clipped(r);
            pfn::for_each_outside(start, end, excluded, |a, b| {
                if table.is_none() && b - a >= table_pages {
                    table = Some(a);
                }
            });
        }
        table
    };
    const LOW_MEMORY_PAGES: u64 = 0x10_0000 / 4096;
    let mut low_and_kernel = [(0, LOW_MEMORY_PAGES), kernel];
    low_and_kernel.sort_unstable();
    let table = first_fit(&low_and_kernel)
        .or_else(|| first_fit(&[kernel]))
        .expect("no room for the PFN database in the memory map");

    let mut frames = pfn::PAGE_FRAMES.lock();
    // SAFETY: [table, table + table_pages) is usable RAM below the HHDM limit,
    // outside the kernel image, and kept out of the free lists below: it
    // belongs to the database and the links for good, `count` entries of each
    // (`table_bytes`), the links aligned.
    unsafe {
        let base = boot_info.hhdm_offset + table * page;
        frames.init(base as *mut pfn::MmPfn, (base + links_offset) as *mut buddy::FreeLink, count)
    };
    frames.mark_active(Pfn(table), table_pages, pfn::PageUsage::PfnDatabase);
    let ram = boot_info.regions().iter().filter(|r| r.kind.is_ram()).map(clipped);
    frames.set_physical(ram.map(|(start, end)| end - start).sum());
    let mut excluded = [kernel, (table, table + table_pages)];
    excluded.sort_unstable();
    // The other processors' startup (ADR-029): contiguous usable pages below
    // 1 MiB, out of the free lists for good; never page 0.
    let mut trampoline = None;
    for r in usable() {
        let (start, end) = clipped(r);
        pfn::for_each_outside(start.max(1), end.min(LOW_MEMORY_PAGES), &excluded, |a, b| {
            if trampoline.is_none() && b - a >= TRAMPOLINE_PAGES {
                trampoline = Some(a);
            }
        });
    }
    if let Some(first) = trampoline {
        frames.mark_active(Pfn(first), TRAMPOLINE_PAGES, pfn::PageUsage::Trampoline);
        TRAMPOLINE.store(first * page, Ordering::Release);
    }
    let trampoline = trampoline.map_or((0, 0), |first| (first, first + TRAMPOLINE_PAGES));
    let mut excluded = [excluded[0], excluded[1], trampoline];
    excluded.sort_unstable();
    for r in usable() {
        let (start, end) = clipped(r);
        pfn::for_each_outside(start, end, &excluded, |a, b| frames.add_free(Pfn(a), b - a));
    }
    let stats = frames.stats();
    drop(frames);
    // SAFETY: once, at the end of mm::init, on the boot PML4, before any
    // process PML4.
    unsafe { address_space::init() };

    log::info!(
        "Mm: PFN database: {} pages tracked, table and free-list links at {:#x} ({} KiB), {} MiB free",
        stats.tracked,
        table * page,
        table_pages * page / 1024,
        stats.free * page / (1024 * 1024),
    );
    let ignored: u64 = usable().map(|r| r.page_count - (clipped(r).1 - clipped(r).0)).sum();
    if ignored > 0 {
        log::warn!("Mm: {} MiB of RAM above the 4 GiB HHDM left unused", ignored * page / (1024 * 1024));
    }
}
