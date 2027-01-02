//! The USB stick of a boot scenario (`stick`, M9): a GPT disk with one FAT32 partition,
//! in the file behind QEMU's `usb-storage`, and what must be on it once QEMU has ended.
//!
//! - `journal`: a stick of Mino, with the files made for the journal of the kernel
//!   (ADR-040, `io_manager::journal`). Only the bytes of these files may have changed;
//!   each must be the journal of its start, with what the scenario looks for (`journal =
//!   START: MARKER => MARKER`).
//! - `foreign`: someone's stick, whose partition has another name and holds the same
//!   files: no byte of it may have changed.

use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::partition::Disk;
use crate::Result;

const IMAGE: &str = "stick.img";
const FIRST_LBA: u64 = 2048;
/// The files of a stick for a scenario; a real one has larger files.
const TEST_FILES: usize = 2;
const TEST_BYTES: usize = 1 << 20;

/// The files for the journal on a stick for a PC ([`journal_volume`]): how many starts
/// it keeps, and the bytes of each.
const FILES: usize = 4;
const FILE_BYTES: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Journal,
    Foreign,
}

impl Kind {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "journal" => Ok(Self::Journal),
            "foreign" => Ok(Self::Foreign),
            _ => Err(format!("stick `{value}`: neither `journal` nor `foreign`")),
        }
    }
}

/// What the journal of a start must say: `START: MARKER => MARKER`, in this order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub start: u32,
    markers: Vec<String>,
}

impl Told {
    pub fn parse(value: &str) -> Result<Self> {
        let wrong = || format!("journal `{value}`: START: MARKER => MARKER");
        let (start, markers) = value.split_once(':').ok_or_else(wrong)?;
        let start = start.trim().parse().ok().filter(|&start| start != 0).ok_or_else(wrong)?;
        let markers: Vec<_> = markers.split(" => ").map(|marker| marker.trim().to_string()).collect();
        if markers.iter().any(String::is_empty) {
            return Err(wrong());
        }
        Ok(Self { start, markers })
    }

    /// The first marker that `text` lacks after the ones before it.
    fn missing(&self, text: &str) -> Option<&str> {
        let mut rest = text;
        for marker in &self.markers {
            let Some(at) = rest.find(marker.as_str()) else { return Some(marker) };
            rest = &rest[at + marker.len()..];
        }
        None
    }
}

/// `count` files of `bytes` bytes for the journal, as the FAT image builder takes them.
fn journal_files(count: usize, bytes: usize) -> Result<Vec<(Vec<String>, Vec<u8>)>> {
    (1..=count)
        .map(|n| {
            let mut text = vec![b' '; bytes];
            text.iter_mut().skip(127).step_by(128).for_each(|byte| *byte = b'\n');
            let title = format!("The file {n} of the journal of Mino, not written yet.");
            text[..title.len()].copy_from_slice(title.as_bytes());
            Ok((fatfs::path(&format!("JOURNAL/BOOT{n}.TXT"))?, text))
        })
        .collect()
}

/// The system partition of a stick for a PC (`cargo xtask image --stick`), in the
/// directory `dir`: the files for the journal, and nothing else.
pub fn journal_volume(dir: &Path) -> Result<PathBuf> {
    let volume = dir.join("journal.img");
    fs::write(&volume, fatfs::build(&journal_files(FILES, FILE_BYTES)?)?)
        .map_err(|e| format!("{}: {e}", volume.display()))?;
    Ok(volume)
}

/// The stick `kind` in the run directory `dir`.
pub fn create(kind: Kind, dir: &Path) -> Result<PathBuf> {
    let mut files = vec![(fatfs::path("NOTES.TXT")?, b"What the owner of this stick keeps.\n".repeat(100))];
    files.extend(journal_files(TEST_FILES, TEST_BYTES)?);
    let volume = fatfs::build(&files)?;
    let name = match kind {
        Kind::Journal => "Mino System",
        Kind::Foreign => "Basic data partition",
    };
    let image = dir.join(IMAGE);
    let sectors = volume.len() as u64 / 512;
    let total = FIRST_LBA + sectors + 33;
    let mut label = [0; 36];
    label.iter_mut().zip(name.encode_utf16()).for_each(|(to, unit)| *to = unit);
    let partition = gpt::Partition {
        index: 1,
        kind: gpt::BASIC_DATA,
        id: [0x62; 16],
        first_lba: FIRST_LBA,
        last_lba: FIRST_LBA + sectors - 1,
        attributes: 0,
        name: label,
    };
    let layout = gpt::Layout::new(total, [0x61; 16], vec![partition]).map_err(|e| format!("the stick: {e:?}"))?;
    let failed = |e: std::io::Error| format!("{}: {e}", image.display());
    let mut whole = vec![0; total as usize * 512];
    whole[FIRST_LBA as usize * 512..][..volume.len()].copy_from_slice(&volume);
    fs::write(&image, whole).map_err(failed)?;
    let mut disk = Disk(fs::OpenOptions::new().read(true).write(true).open(&image).map_err(failed)?);
    gpt::write(&mut disk, &layout).map_err(|e| format!("the stick: {e:?}"))?;
    Ok(image)
}

/// Checks the stick `image`, whose bytes were `before`, once QEMU has ended.
pub fn check(kind: Kind, before: &[u8], image: &Path, told: &[Told]) -> Result<()> {
    let after = fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    check_bytes(kind, before, &after, told)
}

fn check_bytes(kind: Kind, before: &[u8], after: &[u8], told: &[Told]) -> Result<()> {
    if before.len() != after.len() {
        return Err("the stick has another size".into());
    }
    let files = files(before)?;
    let changed = |range: Range<usize>| before[range.clone()] != after[range];
    let mut from = 0;
    for file in &files {
        if changed(from..file.start) {
            return Err(format!("the stick changed between its bytes {from} and {}, out of the journal", file.start));
        }
        from = file.end;
    }
    if changed(from..before.len()) {
        return Err(format!("the stick changed after its byte {from}, out of the journal"));
    }
    if kind == Kind::Foreign {
        return match files.into_iter().any(changed) {
            true => Err("a stick that is not Mino's changed".into()),
            false => Ok(()),
        };
    }
    for told in told {
        let title = format!("Mino, journal of start {},", told.start);
        let file = files.iter().map(|file| &after[file.clone()]).find(|file| file.starts_with(title.as_bytes()));
        let file = file.ok_or_else(|| format!("no file of the stick is the journal of the start {}", told.start))?;
        if let Some(marker) = told.missing(&String::from_utf8_lossy(file)) {
            return Err(format!("the journal of the start {} lacks `{marker}`", told.start));
        }
    }
    Ok(())
}

/// Where the files for the journal are in a new stick: the builder writes each in one
/// piece.
fn files(stick: &[u8]) -> Result<Vec<Range<usize>>> {
    let mut files = Vec::new();
    for (_, bytes) in journal_files(TEST_FILES, TEST_BYTES)? {
        let mut places = (0..stick.len() / 512).map(|sector| sector * 512);
        let place = places.find(|&at| stick[at..].starts_with(&bytes));
        let place = place.ok_or("the stick has not the files of the journal")?;
        files.push(place..place + bytes.len());
    }
    files.sort_by_key(|file| file.start);
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stick(kind: Kind, test: &str) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("mino-stick-{test}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bytes = fs::read(create(kind, &dir).unwrap()).unwrap();
        fs::remove_file(dir.join(IMAGE)).unwrap();
        fs::remove_dir(&dir).unwrap();
        bytes
    }

    #[test]
    fn only_the_files_of_the_journal_may_change() {
        let before = stick(Kind::Journal, "files");
        let places = files(&before).unwrap();
        assert!(places.len() == TEST_FILES && places.iter().all(|file| file.len() == TEST_BYTES));
        let mut after = before.clone();
        let text = b"Mino, journal of start 1, today\n[INFO] one\n[INFO] two\n";
        after[places[0].start..][..text.len()].copy_from_slice(text);
        let told = |value| [Told::parse(value).unwrap()];
        assert_eq!(check_bytes(Kind::Journal, &before, &after, &told("1: one => two")), Ok(()));
        assert!(check_bytes(Kind::Journal, &before, &after, &told("1: two => one")).is_err());
        assert!(check_bytes(Kind::Journal, &before, &after, &told("2: one")).is_err());
        for at in [0, 600, FIRST_LBA as usize * 512, places[0].start - 1, places[1].end, after.len() - 1] {
            let mut wrong = after.clone();
            wrong[at] ^= 1;
            assert!(check_bytes(Kind::Journal, &before, &wrong, &[]).is_err(), "the byte {at}");
        }
    }

    #[test]
    fn a_foreign_stick_may_not_change_at_all() {
        let before = stick(Kind::Foreign, "foreign");
        assert_eq!(check_bytes(Kind::Foreign, &before, &before, &[]), Ok(()));
        let mut after = before.clone();
        after[files(&before).unwrap()[1].start + 5000] ^= 1;
        assert!(check_bytes(Kind::Foreign, &before, &after, &[]).is_err());
    }

    #[test]
    fn what_a_journal_tells_is_read() {
        let told = Told::parse("2: [watch] a => b").unwrap();
        assert_eq!((told.start, told.markers.len()), (2, 2));
        for wrong in ["", "one", "0: a", "x: a", "1:", "1: a => "] {
            assert!(Told::parse(wrong).is_err(), "{wrong}");
        }
        assert!(Kind::parse("other").is_err());
    }
}
