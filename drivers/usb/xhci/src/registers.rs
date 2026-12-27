//! The registers of the controller, in the memory of its BAR 0.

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
        // SAFETY: a register of the BAR (asserted), which `new`'s contract keeps
        // mapped; volatile, as the controller changes it.
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u32) }
    }

    fn write(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.bytes, "a register outside the BAR");
        // SAFETY: as `read`.
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u32, value) }
    }
}
