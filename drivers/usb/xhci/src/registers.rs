//! The registers of the controller, in the memory of its BAR 0.

use core::arch::asm;

/// The registers, by offset in BAR 0, 32 bits at a time: a 64-bit register is
/// written as two halves, the low one first (xHCI 5.1).
///
/// # IRQL
/// Any, for every method: accesses to the controller.
pub trait Registers {
    fn read(&self, offset: usize) -> u32;
    fn write(&self, offset: usize, value: u32);

    fn write64(&self, offset: usize, value: u64) {
        self.write(offset, value as u32);
        self.write(offset + 4, (value >> 32) as u32);
    }
}

/// The registers mapped at a kernel address.
///
/// Each access is one `mov`. From a volatile read, the compiler may make a
/// `test` of the register in memory: a virtual machine that emulates the
/// controller has to emulate that instruction, and QEMU under WHPX, which cannot,
/// ends.
#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    base: usize,
    bytes: usize,
}

impl Mmio {
    /// # Safety
    /// `base` is the kernel address of the `bytes` bytes of the controller's BAR
    /// 0, mapped uncached for the system's life, and only this driver touches
    /// them.
    ///
    /// # IRQL
    /// Any.
    pub unsafe fn new(base: usize, bytes: usize) -> Self {
        Self { base, bytes }
    }
}

impl Registers for Mmio {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.bytes, "a register outside the BAR");
        let value: u32;
        // SAFETY: a register of the BAR (asserted), which `new`'s contract keeps
        // mapped; an `asm!` that may read memory, so never removed nor merged.
        unsafe {
            asm!("mov {:e}, dword ptr [{}]", out(reg) value, in(reg) self.base + offset, options(nostack, preserves_flags));
        }
        value
    }

    fn write(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.bytes, "a register outside the BAR");
        // SAFETY: as `read`.
        unsafe {
            asm!("mov dword ptr [{}], {:e}", in(reg) self.base + offset, in(reg) value, options(nostack, preserves_flags));
        }
    }
}
