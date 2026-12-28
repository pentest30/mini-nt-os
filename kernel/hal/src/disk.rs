//! Between the drivers of the disks (`drivers/storage`) and Io: what a driver
//! offers ([`Drive`]), and what it asks of the kernel ([`Host`]).
//!
//! A driver waits for its device by looking at it ([`wait_for`]), as `hal::ata`
//! does: Io reads its boot volumes before the interrupts are enabled, and a FAT
//! volume holds a spin lock while it reads.

use core::fmt;

use crate::ata::{Deadline, FROZEN_CLOCK_READS};
use crate::dma::Dma;

/// The bytes of a sector: the only size that Mino reads.
pub const SECTOR_BYTES: usize = 512;
/// The most sectors that Io asks for at once: 128 KiB.
pub const MOST_SECTORS: usize = 256;
/// The order of the block of memory that holds them.
pub const BUFFER_ORDER: usize = 5;
const _: () = assert!(4096 << BUFFER_ORDER == MOST_SECTORS * SECTOR_BYTES);

/// Why a disk is left alone, or a request failed; `status` is what the device
/// said, 0 if it said nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub what: &'static str,
    pub status: u32,
}

impl From<&'static str> for Failure {
    fn from(what: &'static str) -> Self {
        Self { what, status: 0 }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)?;
        if self.status != 0 {
            write!(f, " ({:#x})", self.status)?;
        }
        Ok(())
    }
}

/// A disk of sectors of [`SECTOR_BYTES`]; it displays as its place in the machine.
///
/// The driver writes where it is told to: who may write, and where, is Io's to
/// say (`io_manager::hard_disk`), which alone holds the drives.
///
/// # IRQL
/// <= DISPATCH_LEVEL, for every method: waits by looking at the device.
pub trait Drive: Send + Sync + fmt::Display {
    fn sectors(&self) -> u64;

    /// Reads the whole sectors of `out`, from 1 to [`MOST_SECTORS`], from `lba`.
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), Failure>;

    /// Writes the whole sectors of `data`, from 1 to [`MOST_SECTORS`], from `lba`.
    /// After an error, each of them may hold its new bytes or its old ones.
    fn write(&self, lba: u64, data: &[u8]) -> Result<(), Failure>;

    /// Makes what was written reach the medium.
    fn flush(&self) -> Result<(), Failure>;

    /// The power goes, or the machine resets, and all is flushed: the last call,
    /// after which the disk may take no other. A disk that has nothing to be told
    /// does nothing.
    fn shut_down(&self) -> Result<(), Failure> {
        Ok(())
    }
}

/// What a driver asks of the kernel.
///
/// # IRQL
/// <= DISPATCH_LEVEL, for every method.
pub trait Host: Copy + Send + Sync {
    /// A zeroed block of 2^`order` pages, contiguous, aligned on its size, under
    /// 4 GiB, given for good. `None` without memory.
    fn memory(&self, order: usize) -> Option<Dma>;

    /// A clock, in milliseconds. It may stand still: without the time-stamp
    /// counter's rate, it is the interrupt time, and Io reads its boot volumes with
    /// the interrupts masked.
    fn now(&self) -> u64;
}

/// Looks at `done` until it says yes, `milliseconds` at most; whether it did. It is
/// looked at once more after the time: a virtual processor may have been stopped
/// that long since the last look. The wait also ends after [`FROZEN_CLOCK_READS`]
/// looks at a clock that stands still ([`Host::now`]).
///
/// # IRQL
/// Any level that `done` allows. Waits.
pub fn wait_for(host: &impl Host, milliseconds: u64, mut done: impl FnMut() -> bool) -> bool {
    let mut deadline = Deadline::new(host.now(), milliseconds, FROZEN_CLOCK_READS);
    loop {
        if done() {
            return true;
        }
        if deadline.passed(host.now()) {
            return done();
        }
        core::hint::spin_loop();
    }
}

/// Whether `bytes` from `lba` are whole sectors that one request takes, inside a
/// disk of `sectors`.
///
/// # IRQL
/// Any.
pub fn takes(lba: u64, bytes: usize, sectors: u64) -> bool {
    let count = bytes / SECTOR_BYTES;
    bytes.is_multiple_of(SECTOR_BYTES)
        && (1..=MOST_SECTORS).contains(&count)
        && lba.checked_add(count as u64).is_some_and(|end| end <= sectors)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::sync::atomic::{AtomicU64, Ordering};
    use std::string::ToString;

    use super::*;

    static CLOCK: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone, Copy)]
    struct Ticking;

    impl Host for Ticking {
        fn memory(&self, _order: usize) -> Option<Dma> {
            None
        }

        fn now(&self) -> u64 {
            CLOCK.fetch_add(400, Ordering::Relaxed)
        }
    }

    /// The interrupt time without the counter's rate, while the interrupts are
    /// masked: the boot volumes are read so.
    #[derive(Clone, Copy)]
    struct Frozen;

    impl Host for Frozen {
        fn memory(&self, _order: usize) -> Option<Dma> {
            None
        }

        fn now(&self) -> u64 {
            7
        }
    }

    #[test]
    fn a_wait_ends_though_the_clock_stands_still() {
        assert!(!wait_for(&Frozen, 2, || false));
        let mut looks = 0;
        assert!(wait_for(&Frozen, 2, || {
            looks += 1;
            looks == 1000
        }));
    }

    #[test]
    fn a_wait_ends_with_a_last_look() {
        let mut looks = 0;
        assert!(!wait_for(&Ticking, 1000, || {
            looks += 1;
            false
        }));
        assert_eq!(looks, 4, "at 0, 400 and 800 ms, then after the time");
        // Ready only at the last look, as after a long stop of the processor.
        let mut looks = 0;
        assert!(wait_for(&Ticking, 1000, || {
            looks += 1;
            looks == 4
        }));
    }

    #[test]
    fn a_request_is_made_of_whole_sectors_inside_the_disk() {
        assert!(takes(0, 512, 1));
        assert!(takes(744, MOST_SECTORS * 512, 1000));
        for (lba, bytes) in [(0, 0), (0, 511), (0, 700), (1000, 512), (999, 1024), (u64::MAX, 512)] {
            assert!(!takes(lba, bytes, 1000), "{bytes} bytes at {lba}");
        }
        assert!(!takes(0, (MOST_SECTORS + 1) * 512, 1000), "more than one request takes");
    }

    #[test]
    fn a_failure_says_the_status_of_the_device_when_it_has_one() {
        assert_eq!(Failure::from("no memory").to_string(), "no memory");
        assert_eq!(Failure { what: "refused", status: 0x51 }.to_string(), "refused (0x51)");
    }
}
