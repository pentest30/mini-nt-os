//! Sticks in memory, made as `cargo xtask` makes them.

extern crate std;

use std::collections::BTreeSet;
use std::string::String;
use std::vec;

use super::*;

struct Memory {
    bytes: Vec<u8>,
    /// The sectors that were written.
    written: BTreeSet<u64>,
    /// How many writes it still takes.
    left: usize,
}

impl Stick for Memory {
    fn sectors(&self) -> u64 {
        (self.bytes.len() / 512) as u64
    }

    fn read(&mut self, lba: u64, data: &mut [u8]) -> Result<(), Failure> {
        assert!(!data.is_empty() && data.len() <= MOST_SECTORS * 512 && data.len().is_multiple_of(512));
        let at = lba as usize * 512;
        data.copy_from_slice(self.bytes.get(at..at + data.len()).ok_or("past its end")?);
        Ok(())
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Failure> {
        assert!(!data.is_empty() && data.len() <= MOST_SECTORS * 512 && data.len().is_multiple_of(512));
        self.left = self.left.checked_sub(1).ok_or("it is broken")?;
        let at = lba as usize * 512;
        self.bytes[at..at + data.len()].copy_from_slice(data);
        self.written.extend(lba..lba + (data.len() / 512) as u64);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failure> {
        Ok(())
    }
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

const FIRST: u64 = 2048;
const LONG: usize = 200 * 1024;

fn volume(files: &[(&str, usize)]) -> Vec<u8> {
    let files: Vec<_> = files.iter().map(|&(path, bytes)| (fatfs::path(path).unwrap(), vec![b'.'; bytes])).collect();
    fatfs::build(&files).unwrap()
}

/// A GPT disk with `volume` in a partition called `name`.
fn stick(name: &str, volume: &[u8]) -> Memory {
    let sectors = FIRST + volume.len() as u64 / 512 + 33;
    let mut image = Image(vec![0; sectors as usize * 512]);
    let mut label = [0; 36];
    label.iter_mut().zip(name.encode_utf16()).for_each(|(to, unit)| *to = unit);
    let partition = gpt::Partition {
        index: 1,
        kind: gpt::BASIC_DATA,
        id: [1; 16],
        first_lba: FIRST,
        last_lba: FIRST + volume.len() as u64 / 512 - 1,
        attributes: 0,
        name: label,
    };
    gpt::write(&mut image, &gpt::Layout::new(sectors, [9; 16], vec![partition]).unwrap()).unwrap();
    image.0[FIRST as usize * 512..][..volume.len()].copy_from_slice(volume);
    Memory { bytes: image.0, written: BTreeSet::new(), left: usize::MAX }
}

fn mino() -> Memory {
    stick(
        "Mino System",
        &volume(&[
            ("KERNEL.BIN", 3000),
            ("JOURNAL/BOOT1.TXT", LONG),
            ("JOURNAL/BOOT2.TXT", LONG),
            ("JOURNAL/READ.ME", LONG),
            ("JOURNAL/BOOT3.TXT", LONG),
        ]),
    )
}

/// A file as another system reads it: by the tables of the volume.
fn file(stick: &Memory, path: &str) -> String {
    let volume = stick.bytes[FIRST as usize * 512..].to_vec();
    struct Plain(Vec<u8>);
    impl BlockDevice for Plain {
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            out.copy_from_slice(&self.0[lba as usize * 512..][..512]);
            Ok(())
        }
    }
    let volume = FatVolume::mount(Plain(volume)).unwrap();
    let mut file = volume.open(path).unwrap();
    let mut bytes = vec![0; LONG];
    assert_eq!(volume.read(&mut file, &mut bytes).unwrap(), LONG);
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_start_is_told_in_the_file_of_the_oldest() {
    let mut stick = mino();
    for start in 1..8u32 {
        let mut journal = Journal::open(&mut stick, "2027-01-02 12:15").unwrap().expect("a journal");
        assert_eq!(journal.start, start);
        for line in 0..100 {
            journal.append(&mut stick, std::format!("start {start}, line {line}\n").as_bytes()).unwrap();
        }
        let path = std::format!("JOURNAL/BOOT{}.TXT", (start - 1) % 3 + 1);
        let text = file(&stick, &path);
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(&*std::format!("Mino, journal of start {start}, 2027-01-02 12:15")));
        for line in 0..100 {
            assert_eq!(lines.next(), Some(&*std::format!("start {start}, line {line}")));
        }
        assert!(lines.all(|line| line.trim().is_empty()), "nothing is left of the start before");
    }
}

#[test]
fn only_the_bytes_of_the_files_change() {
    let mut stick = mino();
    let before = stick.bytes.clone();
    let mut journal = Journal::open(&mut stick, "").unwrap().expect("a journal");
    (0..40).for_each(|n| journal.append(&mut stick, &vec![b'a' + n % 26; 7777]).unwrap());
    let changed: BTreeSet<_> =
        (0..before.len()).filter(|&at| before[at] != stick.bytes[at]).map(|at| at / 512).collect();
    assert!(changed.len() > 300 && changed.iter().all(|&lba| stick.written.contains(&(lba as u64))));
    assert_eq!(stick.written.len(), LONG / 512, "the sectors of one file");
    assert_eq!(file(&stick, "JOURNAL/BOOT2.TXT"), ".".repeat(LONG));
    assert_eq!(file(&stick, "JOURNAL/READ.ME"), ".".repeat(LONG));
}

#[test]
fn a_long_journal_keeps_its_beginning_and_its_end() {
    let mut stick = mino();
    let mut journal = Journal::open(&mut stick, "").unwrap().expect("a journal");
    let mut expected = std::format!("{TITLE}1, \n");
    let mut sizes = [1, 511, 512, 513, 40_000, 3].iter().cycle();
    let mut n = 0;
    let at = stick.bytes.windows(TITLE.len()).position(|window| window == TITLE.as_bytes()).expect("its title");
    while expected.len() < 3 * LONG {
        let mut text = String::new();
        while text.len() < *sizes.next().unwrap() {
            text += &std::format!("line {n}\n");
            n += 1;
        }
        journal.append(&mut stick, text.as_bytes()).unwrap();
        expected += &text;
        let now = std::str::from_utf8(&stick.bytes[at..at + LONG]).unwrap();
        if expected.len() / 512 + 1 < LONG / 512 {
            assert!(now.starts_with(&expected) && !now.contains("====="));
            continue;
        }
        if expected.len() < LONG {
            continue;
        }
        // The first quarter, then what is above the seam, whose end is the newest line.
        assert_eq!(now[..LONG / 4], expected[..LONG / 4]);
        let seam = now.find(std::str::from_utf8(SEAM).unwrap()).expect("the seam");
        let end = now[..seam].trim_end_matches(' ').len();
        let newest = &now[LONG / 4..end];
        assert!(expected.ends_with(newest), "{n}");
        // Below it, the oldest lines: together, all that the file can hold.
        let below = &now[(seam + SEAM.len()).next_multiple_of(512)..];
        let whole = [below, newest].concat();
        let held = whole.trim_end();
        assert!(expected.trim_end().ends_with(held) || expected.len() < LONG + 1024, "{n}");
        assert!(held.len() + 2048 > 3 * LONG / 4 || expected.len() < LONG + 1024, "{n}: {}", held.len());
    }
}

#[test]
fn a_stick_that_is_not_made_for_it_is_never_written() {
    let long = ("JOURNAL/BOOT1.TXT", LONG);
    let mut nothing = Memory { bytes: vec![0; 1 << 20], written: BTreeSet::new(), left: 0 };
    assert!(matches!(Journal::open(&mut nothing, ""), Ok(None)));
    let mut ntfs = volume(&[long]);
    ntfs[82..90].copy_from_slice(b"NTFS    ");
    for (name, volume) in [
        // Someone's partition, whatever it holds.
        ("Photos", volume(&[long])),
        ("Basic data partition", volume(&[long])),
        // Mino's, without the files, or with what is not one of them.
        ("Mino System", volume(&[("KERNEL.BIN", 3000)])),
        ("Mino System", volume(&[("JOURNAL", LONG)])),
        ("Mino System", volume(&[("JOURNAL/BOOT1.TXT", 1000), ("JOURNAL/OTHER.TXT", LONG), ("BOOT1.TXT", LONG)])),
        ("Mino System", ntfs),
    ] {
        let mut stick = stick(name, &volume);
        stick.left = 0;
        assert!(matches!(Journal::open(&mut stick, ""), Ok(None)), "{name}");
        assert!(stick.written.is_empty());
    }
}

#[test]
fn a_file_in_two_pieces_is_left() {
    let mut stick = mino();
    // The chain of BOOT1.TXT jumps over a cluster, in both tables.
    let mut image = stick.bytes.split_off(FIRST as usize * 512);
    let word = |image: &[u8], at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
    let (reserved, table) = (usize::from(u16::from_le_bytes([image[14], image[15]])), word(&image, 36));
    let cluster = 120;
    for fat in [reserved, reserved + table] {
        let at = fat * 512 + cluster * 4;
        assert_eq!(word(&image, at), cluster + 1);
        image[at..at + 4].copy_from_slice(&(cluster as u32 + 2).to_le_bytes());
    }
    stick.bytes.extend(image);
    let journal = Journal::open(&mut stick, "").unwrap().expect("another file");
    assert_eq!(journal.start, 1);
    assert!(!file_begins(&stick, "JOURNAL/BOOT1.TXT") && file_begins(&stick, "JOURNAL/BOOT2.TXT"));
}

fn file_begins(stick: &Memory, path: &str) -> bool {
    let at = stick.bytes.windows(TITLE.len()).position(|window| window == TITLE.as_bytes()).expect("a title");
    let boot2 = path.ends_with('2') || path.contains("BOOT2");
    // BOOT1 begins under the cluster 120, BOOT2 above it.
    let first = (at / 512) as u64 - FIRST;
    (first > 120 + LONG as u64 / 512) == boot2
}

#[test]
fn a_stick_that_breaks_ends_the_journal() {
    let mut stick = mino();
    let mut journal = Journal::open(&mut stick, "").unwrap().expect("a journal");
    stick.left = 1;
    journal.append(&mut stick, b"one\n").unwrap();
    assert_eq!(journal.append(&mut stick, b"two\n"), Err("it is broken"));
    stick.left = 2;
    assert!(matches!(Journal::open(&mut stick, ""), Err("it is broken")));
}
