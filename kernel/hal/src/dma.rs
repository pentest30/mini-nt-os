//! Memory that a driver shares with its device (DMA): the kernel allocates it
//! (`ntoskrnl::dma`), and the driver reaches it by offsets checked against the
//! block's bounds.
//!
//! No method takes a lock: the driver orders its accesses, and those of the
//! device, by its own rules (a descriptor's owner, a fence).

/// Memory that a device reads or writes by DMA: its physical address and the
/// kernel address where the driver reaches it.
#[derive(Clone, Copy, Debug)]
pub struct Dma {
    pub physical: u64,
    pub address: *mut u8,
    pub bytes: usize,
}

// SAFETY: a block of memory owned by the driver for the system's life; the
// driver's own lock orders its accesses.
unsafe impl Send for Dma {}
// SAFETY: see `Send`.
unsafe impl Sync for Dma {}

impl Dma {
    /// The part of the block from `offset`, `bytes` long.
    ///
    /// # IRQL
    /// Any.
    pub fn slice(&self, offset: usize, bytes: usize) -> Dma {
        assert!(offset + bytes <= self.bytes, "a DMA slice outside its block");
        Dma { physical: self.physical + offset as u64, address: self.address.wrapping_add(offset), bytes }
    }

    /// Writes a word of a descriptor, which the device reads.
    ///
    /// # IRQL
    /// Any.
    pub fn write32(&self, offset: usize, value: u32) {
        assert!(offset + 4 <= self.bytes);
        // SAFETY: inside the block (asserted), which the driver owns.
        unsafe { core::ptr::write_volatile(self.address.add(offset).cast::<u32>(), value) }
    }

    /// Reads a word of a descriptor, which the device writes.
    ///
    /// # IRQL
    /// Any.
    pub fn read32(&self, offset: usize) -> u32 {
        assert!(offset + 4 <= self.bytes);
        // SAFETY: inside the block (asserted); the device writes it.
        unsafe { core::ptr::read_volatile(self.address.add(offset).cast::<u32>()) }
    }

    /// Copies `bytes` into the block at `offset`.
    ///
    /// # IRQL
    /// Any.
    pub fn copy_in(&self, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= self.bytes, "a DMA copy outside its block");
        // SAFETY: inside the block (asserted), which the driver owns; the
        // device only reads this part.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.address.add(offset), bytes.len()) }
    }

    /// Copies `out.len()` bytes of the block at `offset` into `out`.
    ///
    /// # IRQL
    /// Any.
    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset + out.len() <= self.bytes, "a DMA copy outside its block");
        // SAFETY: inside the block (asserted), which the driver owns; the
        // device writes it: the bytes read are those
        // of some moment, as any DMA buffer's.
        unsafe { core::ptr::copy_nonoverlapping(self.address.add(offset), out.as_mut_ptr(), out.len()) }
    }

    /// Fills `count` bytes at `offset` with zeros.
    ///
    /// # IRQL
    /// Any.
    pub fn zero(&self, offset: usize, count: usize) {
        self.fill(offset, count, 0);
    }

    /// Fills `count` bytes at `offset` with `value`.
    ///
    /// # IRQL
    /// Any.
    pub fn fill(&self, offset: usize, count: usize, value: u8) {
        assert!(offset + count <= self.bytes, "a DMA fill outside its block");
        // SAFETY: as `copy_in`.
        unsafe { core::ptr::write_bytes(self.address.add(offset), value, count) }
    }
}
