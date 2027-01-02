//! Write-combining memory: the memory type of the screen.
//!
//! A page table entry names its memory type by its bits PWT, PCD and PAT, which
//! choose one of the eight entries of a register of each processor, `IA32_PAT`
//! (Intel SDM, volume 3A, 11.12). None of the entries it holds after a reset
//! combines writes: the entry 1 (PWT alone), which Mino does not use, becomes that
//! one ([`init_processor`]).
//!
//! The firmware declares the memory of the cards uncached (the MTRRs). A pixel
//! written there through an ordinary page goes alone over the bus, and the
//! processor waits for it; through a write-combining page, the pixels of a cache
//! line go together. The PAT wins over the MTRRs for this type (table 11-7).

use crate::msr::{rdmsr, wrmsr};

const IA32_PAT: u32 = 0x277;
/// The entry that PWT alone names.
const ENTRY: u32 = 1;
const WRITE_COMBINING: u64 = 1;

/// `pat` with its entry [`ENTRY`] that combines writes.
const fn with_write_combining(pat: u64) -> u64 {
    pat & !(0xFF << (8 * ENTRY)) | WRITE_COMBINING << (8 * ENTRY)
}

/// Makes the pages that have PWT without PCD write-combining, on this processor.
///
/// # Safety
/// No page has these bits yet: a page whose type changes while a cache holds it
/// has no defined content.
///
/// # IRQL
/// Any level, at the start of each processor.
pub unsafe fn init_processor() {
    // SAFETY: every x86-64 processor has the PAT; the value keeps the other
    // entries, and 1 is a memory type. No page uses the entry (the contract).
    unsafe { wrmsr(IA32_PAT, with_write_combining(rdmsr(IA32_PAT))) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_entry_of_pwt_changes() {
        // The value after a reset: WB, WT, UC-, UC, twice.
        assert_eq!(with_write_combining(0x0007_0406_0007_0406), 0x0007_0406_0007_0106);
        assert_eq!(with_write_combining(0x0007_0406_0007_0106), 0x0007_0406_0007_0106);
    }
}
