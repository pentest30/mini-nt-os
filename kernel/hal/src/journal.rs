//! The journal: the last lines of the kernel's log, in memory, for a machine that
//! has no serial port to read them from (ADR-040).
//!
//! What goes to COM1 (`serial`) goes here too: every line of the log with its time,
//! and what an NMI, a STOP screen or the end of the machine writes without a lock. A
//! thread of the kernel puts it on a USB stick (`ntoskrnl::usb`).
//!
//! It is a ring that nobody locks: a writer takes its room in one instruction, then
//! copies, from any level and from an NMI. A reader that comes in the middle of a copy
//! reads old bytes there: it lets a moment pass between [`end`] and [`read`].

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// What the ring holds: some ten minutes of a busy session.
pub const BYTES: usize = 1 << 19;

/// The bytes of a line's time: `[ 1234.567] `.
const STAMP_BYTES: usize = 24;

struct Ring<const N: usize> {
    bytes: [AtomicU8; N],
    /// How many bytes were ever written.
    end: AtomicU64,
}

static RING: Ring<BYTES> = Ring::new();

impl<const N: usize> Ring<N> {
    const fn new() -> Self {
        Self { bytes: [const { AtomicU8::new(0) }; N], end: AtomicU64::new(0) }
    }

    /// Writes the pieces of a line one after the other, with nothing between them.
    fn append(&self, pieces: [&[u8]; 2]) {
        // Not switched out in the middle: a copy takes a microsecond.
        #[cfg(target_os = "none")]
        return x86_64::instructions::interrupts::without_interrupts(|| self.copy(pieces));
        #[cfg(not(target_os = "none"))]
        self.copy(pieces);
    }

    fn copy(&self, pieces: [&[u8]; 2]) {
        let bytes: usize = pieces.iter().map(|piece| piece.len()).sum();
        let start = self.end.fetch_add(bytes as u64, Ordering::AcqRel);
        for (at, &byte) in (start..).zip(pieces.iter().copied().flatten()) {
            self.bytes[(at % N as u64) as usize].store(byte, Ordering::Relaxed);
        }
    }

    fn read(&self, from: u64, out: &mut [u8]) -> (u64, usize) {
        let end = self.end.load(Ordering::Acquire);
        let start = from.max(end.saturating_sub(N as u64));
        let count = end.saturating_sub(start).min(out.len() as u64) as usize;
        for (at, byte) in (start..).zip(&mut out[..count]) {
            *byte = self.bytes[(at % N as u64) as usize].load(Ordering::Relaxed);
        }
        // Written over meanwhile, its first bytes are newer ones.
        let kept = self.end.load(Ordering::Acquire).saturating_sub(N as u64).max(start);
        let lost = ((kept - start) as usize).min(count);
        out.copy_within(lost..count, 0);
        (start + lost as u64, count - lost)
    }
}

/// Writes `text` as it is, without a time: from an NMI or a STOP screen.
///
/// # IRQL
/// Any level.
pub(crate) fn append(text: &[u8]) {
    RING.append([text, &[]]);
}

/// Writes `line` after the time it is now.
///
/// # IRQL
/// Any level.
pub(crate) fn append_line(line: &[u8]) {
    let milliseconds = crate::timer::precise_time() / 10_000;
    let mut stamp = [0; STAMP_BYTES];
    let mut text = crate::symbols::FixedBuf::new(&mut stamp);
    let _ = write!(text, "[{:>5}.{:03}] ", milliseconds / 1000, milliseconds % 1000);
    RING.append([text.as_str().as_bytes(), line]);
}

/// How many bytes the journal ever had: where the next one goes.
///
/// # IRQL
/// Any level.
pub fn end() -> u64 {
    RING.end.load(Ordering::Acquire)
}

/// Copies to `out` what was written from the byte `from`, as much as it holds: where
/// what came really begins, later than `from` if the ring has gone round since, and
/// how many bytes came.
///
/// # IRQL
/// Any level.
pub fn read(from: u64, out: &mut [u8]) -> (u64, usize) {
    RING.read(from, out)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn read_all<const N: usize>(ring: &Ring<N>, from: u64) -> (u64, Vec<u8>) {
        let mut out = std::vec![0; N];
        let (start, count) = ring.read(from, &mut out);
        out.truncate(count);
        (start, out)
    }

    #[test]
    fn the_last_lines_are_kept() {
        let ring = Ring::<16>::new();
        assert_eq!(read_all(&ring, 0), (0, Vec::new()));
        ring.append([b"one ", b"two\n"]);
        assert_eq!(read_all(&ring, 0), (0, b"one two\n".to_vec()));
        assert_eq!(read_all(&ring, 4), (4, b"two\n".to_vec()));
        ring.append([b"three ", b"four\n"]);
        // 19 bytes went through 16: the first three are lost.
        assert_eq!(read_all(&ring, 0), (3, b" two\nthree four\n".to_vec()));
        let mut some = [0; 4];
        assert_eq!((ring.read(8, &mut some), some), ((8, 4), *b"thre"));
        assert_eq!(read_all(&ring, 19), (19, Vec::new()));
    }

    #[test]
    fn writers_do_not_mix_their_lines() {
        static SHARED: Ring<{ 1 << 20 }> = Ring::new();
        let writers: Vec<_> = (0..8u8)
            .map(|writer| {
                std::thread::spawn(move || {
                    let line = [b'a' + writer; 30];
                    (0..1000).for_each(|_| SHARED.append([&line, b"\n"]));
                })
            })
            .collect();
        writers.into_iter().for_each(|writer| writer.join().unwrap());
        let (start, text) = read_all(&SHARED, 0);
        assert_eq!((start, text.len()), (0, 8 * 1000 * 31));
        assert!(text.chunks(31).all(|line| line[..30].iter().all(|&byte| byte == line[0]) && line[30] == b'\n'));
    }

    #[test]
    fn a_line_has_its_time() {
        let from = end();
        append_line(b"[INFO] a line of this test\n");
        let mut out = std::vec![0; BYTES];
        let (_, count) = read(from, &mut out);
        let text = std::str::from_utf8(&out[..count]).unwrap();
        let line = text.lines().find(|line| line.ends_with("a line of this test")).expect("the line");
        assert!(line.starts_with("[    ") && line.contains("] [INFO] "), "{line}");
    }
}
