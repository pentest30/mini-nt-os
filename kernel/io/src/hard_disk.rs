//! The disks of a real machine (AHCI, NVMe): whom each belongs to, and where
//! Mino may write (ADR-036).
//!
//! Such a disk may hold someone's files. A [`HardDisk`] is therefore read-only
//! until [`find`] opens one range of it for writing: that of a GPT partition named
//! for Mino, which holds FAT32. The partition table, the other partitions and a
//! disk without GPT are never written, whatever asks for it.

use core::ops::Range;

use hal::disk::{Drive, Failure, MOST_SECTORS, SECTOR_BYTES};

use crate::disk::report;
use crate::fat::{BlockDevice, FatError};
use crate::partition::{PartitionDevice, Reader};

/// The names of a partition that is Mino's: from the installer
/// (`crate::install`), and from `cargo xtask image`.
const MINO_NAMES: [&str; 2] = ["MINO", "Mino System"];

/// A disk, which refuses every write outside the range opened for it.
#[derive(Clone)]
pub struct HardDisk {
    drive: &'static dyn Drive,
    writable: Range<u64>,
}

/// A volume that [`find`] found on a disk.
pub struct Found {
    /// The partition that holds it.
    pub partition: PartitionDevice<HardDisk>,
    /// It is Mino's, and may be written.
    pub mino: bool,
}

impl HardDisk {
    /// `drive`, read-only.
    ///
    /// # IRQL
    /// Any.
    pub fn new(drive: &'static dyn Drive) -> Self {
        Self { drive, writable: 0..0 }
    }

    /// The same disk, whose sectors of `range` may be written.
    fn opened(&self, range: Range<u64>) -> Self {
        Self { drive: self.drive, writable: range }
    }

    fn failed(&self, what: &str, lba: u64, sectors: usize, failure: Failure) -> FatError {
        report(format_args!("{}: {what} at LBA {lba}, {sectors} sectors: {failure}", self.drive));
        FatError::Io
    }
}

impl BlockDevice for HardDisk {
    fn sector_size(&self) -> u32 {
        SECTOR_BYTES as u32
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        self.read_sectors(lba, out)
    }

    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let sectors = whole_sectors(lba, out.len(), &(0..self.drive.sectors()))?;
        for (start, run) in (lba..lba + sectors).step_by(MOST_SECTORS).zip(out.chunks_mut(MOST_SECTORS * SECTOR_BYTES))
        {
            let count = run.len() / SECTOR_BYTES;
            self.drive.read(start, run).map_err(|failure| self.failed("read", start, count, failure))?;
        }
        Ok(())
    }

    fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        self.write_sectors(lba, data)
    }

    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        let sectors = whole_sectors(lba, data.len(), &(0..self.drive.sectors()))?;
        // The rule of ADR-036: the only place where a write can go through.
        if lba < self.writable.start || lba + sectors > self.writable.end {
            report(format_args!("{}: write at LBA {lba}, {sectors} sectors: refused, not Mino's", self.drive));
            return Err(FatError::ReadOnly);
        }
        for (start, run) in (lba..lba + sectors).step_by(MOST_SECTORS).zip(data.chunks(MOST_SECTORS * SECTOR_BYTES)) {
            let count = run.len() / SECTOR_BYTES;
            self.drive.write(start, run).map_err(|failure| self.failed("write", start, count, failure))?;
        }
        Ok(())
    }

    /// Nothing for a disk that was not opened: nothing was written to it.
    fn flush(&self) -> Result<(), FatError> {
        if self.writable.is_empty() {
            return Ok(());
        }
        self.drive.flush().map_err(|failure| self.failed("flush", 0, 0, failure))
    }
}

/// How many sectors `bytes` are, if they are whole sectors of `disk` from `lba`.
fn whole_sectors(lba: u64, bytes: usize, disk: &Range<u64>) -> Result<u64, FatError> {
    let sectors = (bytes / SECTOR_BYTES) as u64;
    let inside = lba.checked_add(sectors).is_some_and(|end| end <= disk.end);
    if sectors == 0 || !bytes.is_multiple_of(SECTOR_BYTES) || !inside {
        return Err(FatError::Io);
    }
    Ok(sectors)
}

/// The volume of `drive` that Mino uses: its own partition, open for writing, or
/// else the first that holds NTFS, read-only. `Ok(None)`: a disk that is not
/// Mino's, and that it cannot read.
///
/// # Errors
/// A disk that does not answer, or whose GPT is damaged.
///
/// # IRQL
/// <= DISPATCH_LEVEL (waits for the disk; allocates from the nonpaged pool).
pub fn find(drive: &'static dyn Drive) -> Result<Option<Found>, FatError> {
    let disk = HardDisk::new(drive);
    let capacity = drive.sectors();
    if capacity < 2 || !crate::partition::has_gpt(&disk)? {
        return Ok(None);
    }
    let (layout, source) = gpt::read(&Reader(&disk), capacity).map_err(|error| match error {
        gpt::Error::Io(error) => error,
        gpt::Error::Invalid(_) => FatError::Corrupt,
    })?;
    let mut ntfs = None;
    for partition in layout.partitions().iter().filter(|partition| partition.kind == gpt::BASIC_DATA) {
        let sectors = partition.last_lba - partition.first_lba + 1;
        let mut boot = [0; SECTOR_BYTES];
        if disk.read_sector(partition.first_lba, &mut boot).is_err() {
            continue;
        }
        let view = |disk| PartitionDevice::new(disk, capacity, partition.first_lba, sectors);
        // With its first table damaged, a disk is for reading only.
        if is_named_for_mino(&partition.name) && is_fat32(&boot) && source != gpt::Source::Backup {
            let opened = disk.opened(partition.first_lba..partition.last_lba + 1);
            return Ok(Some(Found { partition: view(opened)?, mino: true }));
        }
        if ntfs.is_none() && &boot[3..11] == b"NTFS    " {
            ntfs = Some(Found { partition: view(disk.clone())?, mino: false });
        }
    }
    Ok(ntfs)
}

pub(crate) fn is_named_for_mino(name: &[u16; 36]) -> bool {
    let end = name.iter().position(|&unit| unit == 0).unwrap_or(name.len());
    MINO_NAMES.iter().any(|mino| mino.encode_utf16().eq(name[..end].iter().copied()))
}

/// The boot sector of a FAT32 volume (`BS_FilSysType`, and its signature).
pub(crate) fn is_fat32(boot: &[u8; SECTOR_BYTES]) -> bool {
    &boot[82..90] == b"FAT32   " && boot[510..] == [0x55, 0xAA]
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec;
    use std::vec::Vec;

    use super::*;

    const SECTORS: u64 = 8192;

    /// A disk in memory, which counts what is written to it.
    struct Memory {
        bytes: Mutex<Vec<u8>>,
        written: Mutex<Vec<(u64, usize)>>,
        flushed: Mutex<u32>,
        broken: bool,
    }

    impl core::fmt::Display for Memory {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a disk in memory")
        }
    }

    impl Drive for Memory {
        fn sectors(&self) -> u64 {
            self.bytes.lock().unwrap().len() as u64 / 512
        }

        fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), Failure> {
            assert!(hal::disk::takes(lba, out.len(), self.sectors()), "a request no driver takes");
            if self.broken {
                return Err(Failure { what: "refused", status: 1 });
            }
            let at = lba as usize * 512;
            out.copy_from_slice(&self.bytes.lock().unwrap()[at..at + out.len()]);
            Ok(())
        }

        fn write(&self, lba: u64, data: &[u8]) -> Result<(), Failure> {
            assert!(hal::disk::takes(lba, data.len(), self.sectors()), "a request no driver takes");
            let at = lba as usize * 512;
            self.bytes.lock().unwrap()[at..at + data.len()].copy_from_slice(data);
            self.written.lock().unwrap().push((lba, data.len() / 512));
            Ok(())
        }

        fn flush(&self) -> Result<(), Failure> {
            *self.flushed.lock().unwrap() += 1;
            Ok(())
        }
    }

    fn leak(bytes: Vec<u8>) -> &'static Memory {
        Box::leak(Box::new(Memory {
            bytes: Mutex::new(bytes),
            written: Mutex::default(),
            flushed: Mutex::default(),
            broken: false,
        }))
    }

    struct Image(Vec<u8>);

    impl gpt::ReadSectors for Image {
        type Error = ();
        fn read_sector(&self, lba: u64, sector: &mut [u8; 512]) -> Result<(), ()> {
            sector.copy_from_slice(&self.0[lba as usize * 512..][..512]);
            Ok(())
        }
    }

    impl gpt::WriteSectors for Image {
        fn write_sector(&mut self, lba: u64, sector: &[u8; 512]) -> Result<(), ()> {
            self.0[lba as usize * 512..][..512].copy_from_slice(sector);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }

    /// What a boot sector says of its volume, and where.
    type Mark = (usize, &'static [u8]);
    const FAT32: Mark = (82, b"FAT32   ");
    const NTFS: Mark = (3, b"NTFS    ");
    const BITLOCKER: Mark = (3, b"-FVE-FS-");

    /// A GPT disk with partitions of 1000 sectors from the LBA 1000, 2000…: the
    /// type, the name and the mark of each.
    fn image(partitions: &[(gpt::Guid, &str, Mark)]) -> Vec<u8> {
        let mut image = Image(vec![0; SECTORS as usize * 512]);
        let layout = partitions.iter().zip(1..).map(|(&(kind, label, _), index)| {
            let mut name = [0; 36];
            name.iter_mut().zip(label.encode_utf16()).for_each(|(to, unit)| *to = unit);
            let first_lba = u64::from(index) * 1000;
            gpt::Partition {
                index,
                kind,
                id: [index as u8; 16],
                first_lba,
                last_lba: first_lba + 999,
                attributes: 0,
                name,
            }
        });
        gpt::write(&mut image, &gpt::Layout::new(SECTORS, [9; 16], layout.collect()).unwrap()).unwrap();
        for (&(_, _, (at, text)), index) in partitions.iter().zip(1..) {
            let boot = index * 1000 * 512;
            image.0[boot + at..][..text.len()].copy_from_slice(text);
            image.0[boot + 510..][..2].copy_from_slice(&[0x55, 0xAA]);
        }
        image.0
    }

    fn found(bytes: Vec<u8>) -> (Option<Found>, &'static Memory) {
        let drive = leak(bytes);
        (find(drive).unwrap(), drive)
    }

    #[test]
    fn only_the_partition_of_mino_is_written() {
        let (found, drive) = found(image(&[
            (gpt::EFI_SYSTEM, "Mino Boot", FAT32),
            (gpt::BASIC_DATA, "Photos", FAT32),
            (gpt::BASIC_DATA, "Mino System", FAT32),
        ]));
        let found = found.expect("Mino's partition");
        assert!(found.mino);
        let volume = &found.partition;
        volume.write_sectors(0, &[1; 1024]).unwrap();
        volume.write_sectors(999, &[2; 512]).unwrap();
        assert_eq!(volume.write_sectors(999, &[2; 1024]), Err(FatError::Io), "past its end");
        volume.flush().unwrap();
        assert_eq!(*drive.written.lock().unwrap(), [(3000, 2), (3999, 1)]);
        assert_eq!(*drive.flushed.lock().unwrap(), 1);
    }

    /// The disk of a PC: the files of its owner. Nothing that Mino does may write
    /// to it, not even through the view that it reads.
    #[test]
    fn the_disk_of_someone_is_never_written() {
        let before = image(&[
            (gpt::EFI_SYSTEM, "EFI system partition", FAT32),
            (gpt::BASIC_DATA, "Basic data partition", BITLOCKER),
            (gpt::BASIC_DATA, "Basic data partition", FAT32),
            (gpt::BASIC_DATA, "Basic data partition", NTFS),
        ]);
        let (found, drive) = found(before.clone());
        let found = found.expect("the NTFS partition");
        assert!(!found.mino);
        assert_eq!(found.partition.sectors(), 1000);
        let mut boot = [0; 512];
        found.partition.read_sector(0, &mut boot).unwrap();
        assert_eq!(&boot[3..11], b"NTFS    ");
        assert_eq!(found.partition.write_sector(0, &[0; 512]), Err(FatError::ReadOnly));
        assert_eq!(found.partition.write_sectors(0, &[0; 4096]), Err(FatError::ReadOnly));
        found.partition.flush().unwrap();
        let disk = HardDisk::new(drive);
        for lba in [0, 1, 2, 1000, 2000, 3000, 4000, SECTORS - 1] {
            assert_eq!(disk.write_sector(lba, &[0; 512]), Err(FatError::ReadOnly), "LBA {lba}");
        }
        assert!(drive.written.lock().unwrap().is_empty());
        assert_eq!(*drive.flushed.lock().unwrap(), 0);
        assert!(*drive.bytes.lock().unwrap() == before);
    }

    #[test]
    fn a_name_alone_does_not_make_a_partition_minos() {
        for (kind, name, boot) in [
            (gpt::BASIC_DATA, "MINO", BITLOCKER),
            (gpt::BASIC_DATA, "MINO2", FAT32),
            (gpt::BASIC_DATA, "Mino", FAT32),
            (gpt::BASIC_DATA, "", FAT32),
            (gpt::EFI_SYSTEM, "MINO", FAT32),
        ] {
            assert!(found(image(&[(kind, name, boot)])).0.is_none(), "{name:?}");
        }
        assert!(!found(image(&[(gpt::BASIC_DATA, "MINO", NTFS)])).0.unwrap().mino);
        assert!(found(image(&[(gpt::BASIC_DATA, "MINO", FAT32)])).0.unwrap().mino);
    }

    #[test]
    fn a_disk_without_a_sound_gpt_is_left_alone() {
        // A FAT32 volume without partitions, as a stick has: someone's.
        let mut raw = vec![0; SECTORS as usize * 512];
        raw[82..90].copy_from_slice(b"FAT32   ");
        raw[510..512].copy_from_slice(&[0x55, 0xAA]);
        assert!(found(raw).0.is_none());
        assert!(found(vec![0; 512]).0.is_none(), "a disk of one sector");
        // Its first table damaged, the second one is good for reading only.
        let mut damaged = image(&[(gpt::BASIC_DATA, "MINO", FAT32)]);
        damaged[512 + 40] ^= 1;
        assert!(found(damaged.clone()).0.is_none());
        let end = damaged.len() - 512;
        damaged[end + 40] ^= 1;
        assert_eq!(find(leak(damaged)).err(), Some(FatError::Corrupt));
    }

    #[test]
    fn a_long_request_goes_in_several_and_a_bad_one_nowhere() {
        let mut bytes = vec![0; SECTORS as usize * 512];
        bytes.iter_mut().enumerate().for_each(|(i, byte)| *byte = (i / 512) as u8);
        let drive = leak(bytes);
        let disk = HardDisk::new(drive).opened(100..2000);
        let mut out = vec![0; 600 * 512];
        disk.read_sectors(1000, &mut out).unwrap();
        assert!(out.chunks(512).zip(1000..).all(|(sector, lba)| sector.iter().all(|&byte| byte == lba as u8)));
        disk.write_sectors(1000, &out).unwrap();
        assert_eq!(*drive.written.lock().unwrap(), [(1000, 256), (1256, 256), (1512, 88)]);
        assert_eq!(disk.write_sectors(1999, &[0; 1024]), Err(FatError::ReadOnly), "half outside");
        assert_eq!(disk.write_sectors(99, &[0; 1024]), Err(FatError::ReadOnly), "half before");
        for (lba, bytes) in [(0, 0), (0, 700), (SECTORS, 512), (SECTORS - 1, 1024), (u64::MAX, 512)] {
            assert_eq!(disk.read_sectors(lba, &mut vec![0; bytes]), Err(FatError::Io), "{bytes} bytes at {lba}");
            assert_eq!(disk.write_sectors(lba, &vec![0; bytes]), Err(FatError::Io), "{bytes} bytes at {lba}");
        }
    }

    #[test]
    fn a_disk_that_fails_says_so() {
        let drive = Box::leak(Box::new(Memory {
            bytes: Mutex::new(vec![0; SECTORS as usize * 512]),
            written: Mutex::default(),
            flushed: Mutex::default(),
            broken: true,
        }));
        assert_eq!(find(drive).err(), Some(FatError::Io));
    }
}
