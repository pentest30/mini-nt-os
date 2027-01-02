//! The journal of the kernel (`hal::journal`) on a USB stick of Mino, so that it can be
//! read on another system after a machine that stopped answering (ADR-040).
//!
//! A kernel in trouble must not change a file system. The files are therefore made
//! with the stick, at their full size (`cargo xtask`): `JOURNAL\BOOT1.TXT` and the
//! others, on the partition named for Mino. [`Journal::open`] only reads, to find where
//! the bytes of these files are; the journal then writes there, and nowhere else: not
//! a table, not a directory, not another file. A stick without these files is never
//! written.
//!
//! Each start of Mino takes the file of the oldest start, and numbers it: the first
//! line of a file says which start it tells. The first quarter of a file keeps the
//! beginning; the rest is used again and again when the journal is long, so that it
//! also has the end.

use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write;
use core::ops::Range;

use hal::disk::SECTOR_BYTES;

use crate::fat::{BlockDevice, DirEntryInfo, FatError, FatVolume, ATTR_DIRECTORY};
use crate::hard_disk::{is_fat32, is_named_for_mino};
use crate::partition::{has_gpt, PartitionDevice, Reader};

/// Why there is no journal, or not any more.
pub type Failure = &'static str;

/// The directory of the files, and the beginning of their names.
const DIRECTORY: &str = "JOURNAL";
const FILE: &str = "BOOT";
/// The shortest file that is used.
const LEAST_SECTORS: u64 = 256;
/// The most sectors of a transfer: 16 KiB.
pub const MOST_SECTORS: usize = 32;
/// How the first line of a file begins, before the number of the start.
const TITLE: &str = "Mino, journal of start ";
/// Where the newest lines end and the oldest begin, once a file has gone round.
const SEAM: &[u8] = b"\n===== the newest lines are above, the oldest below =====\n";

/// A USB stick, as its driver gives it: whole sectors, [`MOST_SECTORS`] at most.
pub trait Stick {
    fn sectors(&self) -> u64;
    fn read(&mut self, lba: u64, data: &mut [u8]) -> Result<(), Failure>;
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Failure>;
    /// Makes what was written reach the medium.
    fn flush(&mut self) -> Result<(), Failure>;
}

/// A file of the journal, being written.
pub struct Journal {
    /// Its sectors on the stick: the only ones that are written.
    file: Range<u64>,
    /// How many sectors at its beginning are written once.
    kept: u64,
    /// The number of this start.
    pub start: u32,
    /// How many bytes were given to it.
    length: u64,
    /// The sector that they end in, filled with spaces.
    last: [u8; SECTOR_BYTES],
}

/// A stick that is only read, to find the files.
struct Looked<'a, S>(RefCell<&'a mut S>);

impl<S: Stick> BlockDevice for Looked<'_, S> {
    fn sector_size(&self) -> u32 {
        SECTOR_BYTES as u32
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        self.read_sectors(lba, out)
    }

    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let mut stick = self.0.borrow_mut();
        for (at, run) in (lba..).step_by(MOST_SECTORS).zip(out.chunks_mut(MOST_SECTORS * SECTOR_BYTES)) {
            stick.read(at, run).map_err(|_| FatError::Io)?;
        }
        Ok(())
    }
}

impl Journal {
    /// The journal of this start on `stick`; `title` follows its number on the first
    /// line. `Ok(None)`: this stick has no room made for it.
    ///
    /// # Errors
    /// The stick fails.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits for the stick, and allocates.
    pub fn open(stick: &mut impl Stick, title: &str) -> Result<Option<Self>, Failure> {
        let files = find(stick).map_err(|_| "it cannot be read")?;
        let mut starts = Vec::new();
        for file in files {
            let mut first = [0; SECTOR_BYTES];
            stick.read(file.start, &mut first)?;
            starts.push((start_of(&first), file));
        }
        let Some(start) = starts.iter().map(|&(start, _)| start.wrapping_add(1).max(1)).max() else { return Ok(None) };
        let (_, file) = starts.into_iter().min_by_key(|&(start, _)| start).ok_or("it has no file")?;
        let kept = (file.end - file.start) / 4;
        let mut journal = Self { file, kept, start, length: 0, last: [b' '; SECTOR_BYTES] };
        journal.blank(stick)?;
        let mut line = alloc::string::String::new();
        let _ = writeln!(line, "{TITLE}{start}, {title}");
        journal.append(stick, line.as_bytes())?;
        Ok(Some(journal))
    }

    /// Writes `text` at the end of the journal. The stick has it after a [`Stick::flush`].
    ///
    /// # Errors
    /// The stick fails: the journal ends there.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits for the stick.
    pub fn append(&mut self, stick: &mut impl Stick, text: &[u8]) -> Result<(), Failure> {
        if text.is_empty() {
            return Ok(());
        }
        let first = self.length / SECTOR_BYTES as u64;
        let begun = (self.length % SECTOR_BYTES as u64) as usize;
        let mut bytes = Vec::with_capacity(begun + text.len() + 2 * SECTOR_BYTES);
        bytes.extend_from_slice(&self.last[..begun]);
        bytes.extend_from_slice(text);
        let whole = bytes.len() / SECTOR_BYTES;
        bytes.resize((whole + 1) * SECTOR_BYTES, b' ');
        self.last.copy_from_slice(&bytes[whole * SECTOR_BYTES..]);
        self.length += text.len() as u64;
        let sectors = self.file.end - self.file.start;
        if first + whole as u64 + 1 >= sectors {
            bytes.extend_from_slice(SEAM);
            bytes.resize((whole + 2) * SECTOR_BYTES, b' ');
        }
        // In runs that neither the end of the file nor a transfer cuts.
        let mut at = first;
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let place = self.place(at);
            let run = ((sectors - place) as usize).min(MOST_SECTORS).min(rest.len() / SECTOR_BYTES);
            let (now, later) = rest.split_at(run * SECTOR_BYTES);
            self.write(stick, place, now)?;
            (at, rest) = (at + run as u64, later);
        }
        Ok(())
    }

    /// The sector of the file where the `at`th of the journal goes.
    fn place(&self, at: u64) -> u64 {
        match at.checked_sub(self.kept) {
            None => at,
            Some(after) => self.kept + after % (self.file.end - self.file.start - self.kept),
        }
    }

    /// Empties the file: lines of spaces.
    fn blank(&self, stick: &mut impl Stick) -> Result<(), Failure> {
        let mut run = alloc::vec![b' '; MOST_SECTORS * SECTOR_BYTES];
        run.iter_mut().skip(127).step_by(128).for_each(|byte| *byte = b'\n');
        let sectors = self.file.end - self.file.start;
        for place in (0..sectors).step_by(MOST_SECTORS) {
            let count = (sectors - place).min(MOST_SECTORS as u64) as usize;
            self.write(stick, place, &run[..count * SECTOR_BYTES])?;
        }
        Ok(())
    }

    /// The only place where a write can go through: the sectors of the file, and no
    /// other.
    fn write(&self, stick: &mut impl Stick, place: u64, data: &[u8]) -> Result<(), Failure> {
        let first = self.file.start + place;
        let end = first + (data.len() / SECTOR_BYTES) as u64;
        if !data.len().is_multiple_of(SECTOR_BYTES) || end > self.file.end {
            return Err("this is not in the file of the journal");
        }
        stick.write(first, data)
    }
}

/// The number of the start that the file beginning with `first` tells; 0 for a new
/// file.
fn start_of(first: &[u8; SECTOR_BYTES]) -> u32 {
    let Some(rest) = first.strip_prefix(TITLE.as_bytes()) else { return 0 };
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    core::str::from_utf8(&rest[..digits]).ok().and_then(|number| number.parse().ok()).unwrap_or(0)
}

/// The files made for the journal on `stick`, each as its sectors: those of Mino's
/// partition whose bytes are all in one piece.
fn find(stick: &mut impl Stick) -> Result<Vec<Range<u64>>, FatError> {
    let capacity = stick.sectors();
    let disk = Looked(RefCell::new(stick));
    if capacity < 2 || !has_gpt(&disk)? {
        return Ok(Vec::new());
    }
    let (layout, source) = gpt::read(&Reader(&disk), capacity).map_err(|error| match error {
        gpt::Error::Io(error) => error,
        gpt::Error::Invalid(_) => FatError::Corrupt,
    })?;
    let of_mino = |partition: &&gpt::Partition| partition.kind == gpt::BASIC_DATA && is_named_for_mino(&partition.name);
    let Some(partition) = layout.partitions().iter().find(of_mino) else { return Ok(Vec::new()) };
    let mut boot = [0; SECTOR_BYTES];
    disk.read_sector(partition.first_lba, &mut boot)?;
    if source == gpt::Source::Backup || !is_fat32(&boot) {
        return Ok(Vec::new());
    }
    let sectors = partition.last_lba - partition.first_lba + 1;
    let volume = FatVolume::mount(PartitionDevice::new(disk, capacity, partition.first_lba, sectors)?)?;
    let Ok(directory) = volume.find_in_dir(volume.root_cluster(), DIRECTORY) else { return Ok(Vec::new()) };
    if directory.attr & ATTR_DIRECTORY == 0 {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in volume.dir_entries(directory.first_cluster)? {
        if let Some(file) = in_one_piece(&volume, &entry)? {
            files.push(partition.first_lba + file.start..partition.first_lba + file.end);
        }
    }
    Ok(files)
}

/// The sectors of the file `entry` in its volume, if it is one of the journal's: a
/// file in one piece, long enough.
fn in_one_piece<D: BlockDevice>(volume: &FatVolume<D>, entry: &DirEntryInfo) -> Result<Option<Range<u64>>, FatError> {
    let sectors = u64::from(entry.file_size) / SECTOR_BYTES as u64;
    let named = entry.name.get(..FILE.len()).is_some_and(|name| name.eq_ignore_ascii_case(FILE));
    if !named || entry.attr & ATTR_DIRECTORY != 0 || sectors < LEAST_SECTORS {
        return Ok(None);
    }
    let chain = volume.chain(entry.first_cluster)?;
    let whole = chain.len() as u64 * u64::from(volume.cluster_bytes()) >= u64::from(entry.file_size);
    if !whole || !chain.iter().zip(entry.first_cluster..).all(|(&cluster, next)| cluster == next) {
        return Ok(None);
    }
    let first = volume.data_lba(entry.first_cluster)?;
    Ok(Some(first..first + sectors))
}

#[cfg(test)]
mod tests;
