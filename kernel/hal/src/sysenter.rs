//! SYSENTER (02 §6.1, ADR-004): the MSRs that send it to its entry, which
//! pushes the trap frame (`trap`, `hal_sysenter_entry`), on the thread's
//! kernel stack (SYSENTER_ESP follows the running thread).

#[cfg(target_os = "none")]
use crate::gdt;
#[cfg(target_os = "none")]
use crate::msr::{self, IA32_SYSENTER_CS, IA32_SYSENTER_EIP, IA32_SYSENTER_ESP};

#[cfg(target_os = "none")]
unsafe extern "C" {
    fn hal_sysenter_entry();
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
static mut HAL_SYSENTER_USER_CS: u64 = 0;
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
static mut HAL_SYSENTER_USER_SS: u64 = 0;

/// Programs the SYSENTER MSRs: kernel CS, entry stack, and `hal_sysenter_entry`.
///
/// # Safety
/// The GDT (kernel and 32-bit user selectors) and the kernel stack must be set
/// up, and the CPU must support SYSENTER; called once, from `hal::init`.
///
/// # IRQL
/// Any level; interrupts disabled during HAL initialisation.
#[cfg(target_os = "none")]
pub unsafe fn init() {
    unsafe {
        HAL_SYSENTER_USER_CS = (gdt::user_code32_selector() | 3) as u64;
        HAL_SYSENTER_USER_SS = (gdt::user_data32_selector() | 3) as u64;
    }
    // SAFETY: the caller's contract, on the boot processor.
    unsafe { init_processor(gdt::kernel_stack_top()) };
}

/// Programs the SYSENTER MSRs of the processor that runs, which are its own:
/// kernel CS, the entry stack `stack_top`, and `hal_sysenter_entry`.
///
/// # Safety
/// The GDT of this processor is loaded ([`gdt::init_processor`]) and
/// [`init`] has run on the boot processor; `stack_top` is the 16-byte
/// aligned top of a mapped kernel stack that stays valid while installed.
///
/// # IRQL
/// Any level; interrupts disabled during the processor's startup.
#[cfg(target_os = "none")]
pub unsafe fn init_processor(stack_top: u64) {
    let cs = gdt::kernel_code_selector() as u64;
    let ep = hal_sysenter_entry as *const () as usize as u64;
    // SAFETY: the SYSENTER MSRs exist on every x86-64 processor; they only
    // say where the next SYSENTER lands (caller's contract).
    unsafe {
        msr::wrmsr(IA32_SYSENTER_CS, cs);
        msr::wrmsr(IA32_SYSENTER_ESP, stack_top);
        msr::wrmsr(IA32_SYSENTER_EIP, ep);
    }
}

/// Host build (tests, `cargo check`): no SYSENTER to set up.
///
/// # Safety
/// None: does nothing.
#[cfg(not(target_os = "none"))]
pub unsafe fn init() {}

/// Host build (tests, `cargo check`): no SYSENTER to set up.
///
/// # Safety
/// None: does nothing.
#[cfg(not(target_os = "none"))]
pub unsafe fn init_processor(_stack_top: u64) {}

/// Point SYSENTER_ESP at `top`: the kernel stack SYSENTER switches to.
///
/// # Safety
/// `top` must be the 16-byte aligned top of a mapped, writable kernel stack
/// that stays valid for as long as it is installed.
///
/// # IRQL
/// Any level.
#[cfg(target_os = "none")]
pub unsafe fn set_entry_stack(top: u64) {
    // SAFETY: writing IA32_SYSENTER_ESP only changes where the next SYSENTER
    // lands; the caller guarantees `top` is a valid stack.
    unsafe { msr::wrmsr(IA32_SYSENTER_ESP, top) };
}

/// Host build (tests, `cargo check`): no SYSENTER to set up.
///
/// # Safety
/// None: does nothing.
#[cfg(not(target_os = "none"))]
pub unsafe fn set_entry_stack(_top: u64) {}
