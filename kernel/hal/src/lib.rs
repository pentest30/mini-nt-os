//! Hardware Abstraction Layer (HAL)
//!
//! Mirrors the Windows NT HAL concept: abstracts x86_64 hardware details
//! (interrupts, timers, SMP) from the kernel executive above.
//!
//! All items here must compile in a `no_std` bare-metal environment.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![feature(abi_x86_interrupt)]
// The host tests' stand-in for CR8, one per thread (`irql`).
#![cfg_attr(not(target_os = "none"), feature(thread_local))]

pub mod acpi;
pub mod ata;
pub mod bochs;
pub mod bugcheck;
pub mod callout;
pub mod clock;
pub mod cpuid;
pub mod disk;
pub mod dma;
pub mod fb;
pub mod fpu;
pub mod gdt;
pub mod idt;
pub mod ipi;
pub mod irql;
pub mod mmio;
pub mod msi;
pub mod msr;
pub mod nmi;
pub mod optical;
pub mod pat;
pub mod pci;
pub mod pcr;
pub mod pic;
pub mod power;
pub mod ps2;
pub mod ring3;
pub mod rtc;
pub mod serial;
pub mod smp;
pub mod splash;
pub mod svga;
pub mod symbols;
pub mod sync;
pub mod sysenter;
pub mod timer;
pub mod tlb;
pub mod trap;
pub mod usermem;
pub mod vmmdev;

use core::sync::atomic::{AtomicU64, Ordering};

/// HHDM offset stored by the kernel after boot. Physical memory and MMIO are
/// reached at `HHDM_OFFSET + phys` (the identity map is gone after phase 0).
/// Zero until `set_hhdm_offset`, so early HAL accesses use the identity map.
pub static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Physical memory covered by the HHDM: the bootloader maps [0, 4 GiB).
pub const HHDM_SIZE: u64 = 1 << 32;

/// Store the HHDM offset for page-table walks and MMIO. Call it before the
/// identity map is removed.
pub fn set_hhdm_offset(v: u64) {
    HHDM_OFFSET.store(v, Ordering::Release);
}

/// Initialise the HAL. Called once by the kernel immediately after boot.
///
/// # Safety
/// Must be called exactly once, before any other HAL function, with
/// interrupts disabled.
pub unsafe fn init() {
    // SAFETY: caller guarantees single-call, interrupts disabled.
    unsafe {
        serial::init(); // first — UART must be open before logger_init
        serial::logger_init(); // register SerialLogger as the global log backend
        pcr::init_bsp(); // GS reaches the KPCR, which holds the IRQL: before any IRQL use
        fpu::init(); // x87/SSE on, the boot thread's initial FPU state (ADR-009)
        pat::init_processor(); // write-combining pages, for the screen
        gdt::init(); // TSS with RSP0 + IST[0] double-fault stack
        sysenter::init();
        idt::init(); // exception + timer + syscall handlers (needs GDT/TSS)
        irql::init(); // IRQL = PASSIVE: CR8, the APIC task priority, at 0
        if rtc::init().is_none() {
            log::warn!("HAL: the real-time clock gives no valid date: the system time starts in 1601");
        }
        timer::init(); // APIC timer calibration + first clock interrupt armed (needs IDT)
        pcr::set_current_apic_id(timer::local_apic_id());
        tlb::init(); // the directory the boot processor runs in, in its KPCR
        ps2::init(); // flush PS/2 output buffer left by UEFI firmware
    }
    log::info!("HAL initialised");
}
