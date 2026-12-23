//! The port accesses of the ATA driver, and its clock: the hardware's, or
//! in the host tests those of a modelled IDE channel (`super::model`), where
//! a port instruction would stop the process.
//!
//! None of the instructions is `nomem`: one of them starts a DMA transfer,
//! which reads memory, and another one says that it has ended, after writing
//! memory. The compiler must move no memory access across them. The
//! processor does not: IN and OUT wait for the stores before them.

#[cfg(not(test))]
pub(super) use hardware::*;

#[cfg(test)]
pub(super) use super::model::{clock, inb, insw, outb, outl, outsw};

#[cfg(not(test))]
mod hardware {
    use core::arch::asm;

    /// Reads a byte from `port`.
    ///
    /// # Safety
    /// A register of an IDE channel or of its bus master, under the
    /// channel's lock.
    pub unsafe fn inb(port: u16) -> u8 {
        let value: u8;
        // SAFETY: the caller's register; the instruction touches no memory
        // of the program.
        unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nostack, preserves_flags)) };
        value
    }

    /// Writes a byte to `port`.
    ///
    /// # Safety
    /// As [`inb`]; the memory of a DMA transfer that it starts is described
    /// to the controller, and nothing else uses it until its end.
    pub unsafe fn outb(port: u16, value: u8) {
        // SAFETY: the caller's register, and its DMA memory.
        unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nostack, preserves_flags)) };
    }

    /// Writes 32 bits to `port`.
    ///
    /// # Safety
    /// As [`outb`].
    pub unsafe fn outl(port: u16, value: u32) {
        // SAFETY: the caller's register.
        unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nostack, preserves_flags)) };
    }

    /// Fills `block` with the words of the data register `port`, in one
    /// string instruction.
    ///
    /// # Safety
    /// The drive offers that many words (DRQ), under the channel's lock.
    pub unsafe fn insw(port: u16, block: &mut [u8]) {
        // SAFETY: `rep insw` stores `block.len() / 2` words at RDI, inside
        // `block`, which is writable and that long. DF is clear (the ABI).
        unsafe {
            asm!(
                "rep insw",
                in("dx") port,
                inout("rdi") block.as_mut_ptr() => _,
                inout("rcx") block.len() / 2 => _,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Writes the words of `block` to the data register `port`, in one
    /// string instruction.
    ///
    /// # Safety
    /// The drive takes that many words (DRQ), under the channel's lock.
    pub unsafe fn outsw(port: u16, block: &[u8]) {
        // SAFETY: `rep outsw` loads `block.len() / 2` words from RSI, inside
        // `block`, which is readable and that long. DF is clear (the ABI).
        unsafe {
            asm!(
                "rep outsw",
                in("dx") port,
                inout("rsi") block.as_ptr() => _,
                inout("rcx") block.len() / 2 => _,
                options(nostack, preserves_flags, readonly),
            );
        }
    }

    /// The performance counter and its frequency.
    pub fn clock() -> (u64, u64) {
        crate::timer::performance_counter()
    }
}
