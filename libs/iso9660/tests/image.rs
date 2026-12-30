//! Une image de disque bâtie octet par octet d'après la norme, et des images
//! abîmées exprès.

use std::cell::Cell;

use iso9660::{Disc, Entry, Error, ReadSectors, SECTOR};

/// Un disque en mémoire, qui compte les lectures.
struct Image {
    bytes: Vec<u8>,
    reads: Cell<u32>,
}

impl Image {
    fn new(sectors: usize) -> Self {
        Self { bytes: vec![0; sectors * SECTOR], reads: Cell::new(0) }
    }

    fn sectors(&self) -> u32 {
        (self.bytes.len() / SECTOR) as u32
    }

    fn put(&mut self, sector: usize, at: usize, bytes: &[u8]) {
        let at = sector * SECTOR + at;
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Un répertoire neuf depuis `sector`, sans rien de l'ancien.
    fn put_directory(&mut self, sector: usize, bytes: &[u8]) {
        self.bytes[sector * SECTOR..(sector + 1) * SECTOR].fill(0);
        self.put(sector, 0, bytes);
    }

    fn open(&self) -> Result<Disc, Error<&'static str>> {
        Disc::open(self, self.sectors())
    }
}

impl ReadSectors for Image {
    type Error = &'static str;

    fn read_sectors(&self, sector: u32, out: &mut [u8]) -> Result<(), &'static str> {
        assert!(!out.is_empty() && out.len().is_multiple_of(SECTOR), "whole sectors");
        self.reads.set(self.reads.get() + 1);
        let at = sector as usize * SECTOR;
        out.copy_from_slice(self.bytes.get(at..at + out.len()).ok_or("beyond the disc")?);
        Ok(())
    }
}

fn both32(value: u32) -> [u8; 8] {
    let (le, be) = (value.to_le_bytes(), value.to_be_bytes());
    [le[0], le[1], le[2], le[3], be[0], be[1], be[2], be[3]]
}

const DIRECTORY: u8 = 2;
const MORE: u8 = 0x80;

/// Un enregistrement de répertoire (9.1).
fn record(id: &[u8], block: u32, length: u32, flags: u8) -> Vec<u8> {
    let mut r = vec![0u8; 33];
    r[2..10].copy_from_slice(&both32(block));
    r[10..18].copy_from_slice(&both32(length));
    r[18..25].copy_from_slice(&[104, 8, 4, 12, 0, 0, 0]);
    r[25] = flags;
    r[28..32].copy_from_slice(&[1, 0, 0, 1]);
    r[32] = id.len() as u8;
    r.extend_from_slice(id);
    if id.len().is_multiple_of(2) {
        r.push(0);
    }
    r[0] = r.len() as u8;
    r
}

fn wide(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// Un répertoire : lui-même, son parent, puis `records`, chacun entier dans
/// un secteur.
fn directory(own: (u32, u32), parent: (u32, u32), records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut all = vec![record(&[0], own.0, own.1, DIRECTORY), record(&[1], parent.0, parent.1, DIRECTORY)];
    all.extend_from_slice(records);
    for r in all {
        if bytes.len() % SECTOR + r.len() > SECTOR {
            bytes.resize(bytes.len().next_multiple_of(SECTOR), 0);
        }
        bytes.extend_from_slice(&r);
    }
    bytes
}

/// Un descripteur de volume (8.4, 8.5).
fn descriptor(kind: u8, label: &[u8], escape: &[u8], root: (u32, u32)) -> Vec<u8> {
    let mut d = vec![0u8; SECTOR];
    d[0] = kind;
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    let blank: &[u8] = if escape.is_empty() { b" " } else { &[0, b' '] };
    d[40..72].iter_mut().zip(blank.iter().cycle()).for_each(|(byte, blank)| *byte = *blank);
    d[40..40 + label.len()].copy_from_slice(label);
    d[88..88 + escape.len()].copy_from_slice(escape);
    d[128..132].copy_from_slice(&[0x00, 0x08, 0x08, 0x00]);
    d[156..190].copy_from_slice(&record(&[0], root.0, root.1, DIRECTORY));
    d
}

const S: u32 = SECTOR as u32;

/// Le disque d'essai. Primaire : `README.;1`, `SETUP.EXE;1`, `SUB\DATA.BIN;1`.
/// Joliet : les mêmes données, `Lisez-moi d'abord.txt`, `Un dossier\données.bin`,
/// et `Gros fichier.bin` en deux sections séparées.
fn disc() -> Image {
    let mut image = Image::new(64);
    image.put(16, 0, &descriptor(1, b"MINO_CD", &[], (20, S)));
    image.put(17, 0, &descriptor(2, &wide("Disque de Mino"), b"%/E", (22, S)));
    image.put(18, 0, &descriptor(255, b"", &[], (0, 0)));
    let text = record(b"README.;1", 30, 11, 0);
    let program = record(b"SETUP.EXE;1", 31, 3000, 0);
    image.put_directory(20, &directory((20, S), (20, S), &[text, program, record(b"SUB", 21, S, DIRECTORY)]));
    image.put_directory(21, &directory((21, S), (20, S), &[record(b"DATA.BIN;1", 33, 5000, 0)]));
    let records = [
        record(&wide("Gros fichier.bin;1"), 40, S, MORE),
        record(&wide("Gros fichier.bin;1"), 45, 100, 0),
        record(&wide("Lisez-moi d'abord.txt;1"), 30, 11, 0),
        record(&wide("Un dossier"), 23, S, DIRECTORY),
    ];
    image.put_directory(22, &directory((22, S), (22, S), &records));
    image.put_directory(23, &directory((23, S), (22, S), &[record(&wide("données.bin"), 33, 5000, 1)]));
    image.put(30, 0, b"Hello, disc");
    for (sector, seed) in [(33usize, 7u32), (40, 1), (45, 2)] {
        let bytes: Vec<u8> = (0..3 * S).map(|i| (i * 31 + seed + i / 256) as u8).collect();
        image.put(sector, 0, &bytes);
    }
    image
}

fn names(entries: &[Entry]) -> Vec<String> {
    entries.iter().map(|entry| String::from_utf16(&entry.name).unwrap()).collect()
}

fn find(disc: &Disc, image: &Image, directory: &Entry, name: &str) -> Entry {
    let wanted: Vec<u16> = name.encode_utf16().collect();
    let entries = disc.read_directory(image, directory).unwrap();
    entries.into_iter().find(|entry| entry.name == wanted).unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn a_joliet_disc_shows_its_long_names() {
    let image = disc();
    let disc = image.open().unwrap();
    assert!(disc.is_joliet());
    assert_eq!(String::from_utf16(disc.label()).unwrap(), "Disque de Mino");
    let root = disc.read_directory(&image, disc.root()).unwrap();
    assert_eq!(names(&root), ["Gros fichier.bin", "Lisez-moi d'abord.txt", "Un dossier"]);
    assert_eq!((root[1].size, root[1].directory, root[1].hidden), (11, false, false));
    assert_eq!((root[2].size, root[2].directory), (0, true));
    // 2004-08-04 12:00 UTC.
    assert_eq!(root[1].modified, (11_644_473_600 + 1_091_620_800) * 10_000_000);
    let below = disc.read_directory(&image, &root[2]).unwrap();
    assert_eq!(names(&below), ["données.bin"]);
    assert!(below[0].hidden);
}

#[test]
fn without_joliet_the_primary_names_lose_their_version() {
    let mut image = disc();
    // Another character set than Joliet's: the descriptor is not for us.
    image.put(17, 88, b"%/F");
    let disc = image.open().unwrap();
    assert!(!disc.is_joliet());
    assert_eq!(String::from_utf16(disc.label()).unwrap(), "MINO_CD");
    let root = disc.read_directory(&image, disc.root()).unwrap();
    assert_eq!(names(&root), ["README", "SETUP.EXE", "SUB"]);
}

#[test]
fn a_file_reads_from_any_offset() {
    let image = disc();
    let disc = image.open().unwrap();
    let folder = find(&disc, &image, disc.root(), "Un dossier");
    let file = find(&disc, &image, &folder, "données.bin");
    let whole = &image.bytes[33 * SECTOR..33 * SECTOR + 5000];
    for (offset, length) in [(0, 5000), (0, 1), (2047, 2), (2048, 2048), (100, 4500), (4999, 10), (4096, 904)] {
        let mut out = vec![0xEE; length];
        let read = disc.read_file(&image, &file, offset as u64, &mut out).unwrap();
        assert_eq!(read, length.min(5000 - offset), "{offset}, {length}");
        assert_eq!(out[..read], whole[offset..offset + read], "{offset}, {length}");
        assert!(out[read..].iter().all(|&byte| byte == 0xEE), "nothing past the end");
    }
    let mut out = [0; 4];
    assert_eq!(disc.read_file(&image, &file, 5000, &mut out), Ok(0));
    assert_eq!(disc.read_file(&image, &file, u64::MAX - 8, &mut out), Ok(0));
}

#[test]
fn a_file_of_two_sections_is_one_file() {
    let image = disc();
    let disc = image.open().unwrap();
    let file = find(&disc, &image, disc.root(), "Gros fichier.bin");
    assert_eq!((file.size, file.sections().len()), (2148, 2));
    let mut out = vec![0; 3000];
    assert_eq!(disc.read_file(&image, &file, 0, &mut out), Ok(2148));
    assert_eq!(out[..SECTOR], image.bytes[40 * SECTOR..41 * SECTOR]);
    assert_eq!(out[SECTOR..2148], image.bytes[45 * SECTOR..45 * SECTOR + 100]);
    // Across the two.
    let mut out = [0; 6];
    assert_eq!(disc.read_file(&image, &file, 2045, &mut out), Ok(6));
    assert_eq!(out[..3], image.bytes[41 * SECTOR - 3..41 * SECTOR]);
    assert_eq!(out[3..], image.bytes[45 * SECTOR..45 * SECTOR + 3]);
}

#[test]
fn an_entry_is_found_again_by_its_record() {
    let image = disc();
    let disc = image.open().unwrap();
    assert_eq!(disc.entry_at(&image, disc.root().record).as_ref(), Ok(disc.root()));
    for entry in disc.read_directory(&image, disc.root()).unwrap() {
        assert_eq!(disc.entry_at(&image, entry.record), Ok(entry));
    }
    let past_the_end = u64::from(image.sectors()) * u64::from(S);
    for record in [0, 19 * u64::from(S), past_the_end, u64::MAX - u64::from(S), u64::MAX - 1, u64::MAX] {
        assert!(disc.entry_at(&image, record).is_err(), "{record}");
    }
}

/// Une longue liste de noms passe de secteur en secteur, un enregistrement ne
/// coupant jamais une limite.
#[test]
fn a_directory_over_several_sectors_is_read_whole() {
    let mut image = disc();
    let wanted: Vec<String> = (0..100).map(|i| format!("Un nom de fichier assez long, le {i:03}.txt")).collect();
    let records: Vec<Vec<u8>> = wanted.iter().map(|name| record(&wide(name), 30, 11, 0)).collect();
    let bytes = directory((50, 0), (50, 0), &records);
    let length = bytes.len().next_multiple_of(SECTOR) as u32;
    assert!(length > 4 * S);
    image.put_directory(50, &bytes);
    image.put(17, 156, &record(&[0], 50, length, DIRECTORY));
    let disc = image.open().unwrap();
    let entries = disc.read_directory(&image, disc.root()).unwrap();
    assert_eq!(names(&entries), wanted);
    for entry in &entries {
        assert_eq!(disc.entry_at(&image, entry.record).as_ref(), Ok(entry));
    }
}

#[test]
fn an_extended_attribute_record_comes_before_the_data() {
    let mut image = disc();
    let mut attributes = record(&wide("données.bin"), 32, 5000, 0);
    attributes[1] = 1; // one block of them, then the file
    image.put_directory(23, &directory((23, S), (22, S), &[attributes]));
    let disc = image.open().unwrap();
    let folder = find(&disc, &image, disc.root(), "Un dossier");
    let file = find(&disc, &image, &folder, "données.bin");
    let mut out = [0; 16];
    assert_eq!(disc.read_file(&image, &file, 0, &mut out), Ok(16));
    assert_eq!(out, image.bytes[33 * SECTOR..33 * SECTOR + 16]);
}

#[test]
fn an_associated_file_and_an_unsafe_name_are_skipped() {
    let mut image = disc();
    let records = [
        record(&wide("..\\..\\WINDOWS\\x.dll"), 30, 11, 0),
        record(&wide("a.txt"), 30, 11, 4),
        record(&wide("a.txt"), 30, 11, 0),
    ];
    image.put_directory(22, &directory((22, S), (22, S), &records));
    let disc = image.open().unwrap();
    let entries = disc.read_directory(&image, disc.root()).unwrap();
    assert_eq!(names(&entries), ["a.txt"]);
}

#[test]
fn an_interleaved_file_is_listed_and_not_read() {
    let mut image = disc();
    let mut interleaved = record(&wide("film.dat"), 30, 11, 0);
    interleaved[26] = 1;
    interleaved[27] = 1;
    image.put_directory(22, &directory((22, S), (22, S), &[interleaved]));
    let disc = image.open().unwrap();
    let file = find(&disc, &image, disc.root(), "film.dat");
    assert!(matches!(disc.read_file(&image, &file, 0, &mut [0; 4]), Err(Error::Unsupported(_))));
}

#[test]
fn a_disc_that_is_no_iso_is_refused() {
    assert_eq!(Image::new(64).open(), Err(Error::NotIso));
    // An audio disc, or a tiny one, has no sector 16.
    assert_eq!(Image::new(10).open(), Err(Error::NotIso));
    let mut boot_only = Image::new(64);
    boot_only.put(16, 0, &descriptor(0, b"", &[], (0, 0)));
    boot_only.put(17, 0, &descriptor(255, b"", &[], (0, 0)));
    assert_eq!(boot_only.open(), Err(Error::NotIso));
}

#[test]
fn a_descriptor_set_without_an_end_is_not_read_forever() {
    let mut image = Image::new(4000);
    for sector in 16..4000 {
        image.put(sector, 0, &descriptor(3, b"", &[], (0, 0)));
    }
    assert_eq!(image.open(), Err(Error::NotIso));
    assert_eq!(image.reads.get(), 64);
}

#[test]
fn a_damaged_joliet_tree_leaves_the_primary_one() {
    let mut image = disc();
    image.put(17, 156, &record(&[0], 5000, S, DIRECTORY)); // beyond the disc
    let disc = image.open().unwrap();
    assert!(!disc.is_joliet());
}

#[test]
fn what_lies_beyond_the_disc_is_refused() {
    // A root, a file, a directory over the limit, a length that would wrap.
    let mut image = disc();
    image.put(17, 0, &[3]);
    image.put(16, 156, &record(&[0], 63, 2 * S, DIRECTORY));
    assert!(matches!(image.open(), Err(Error::Corrupt(_))));
    for (block, length) in [(63, S + 1), (u32::MAX, u32::MAX), (64, 1)] {
        let mut image = disc();
        image.put_directory(22, &directory((22, S), (22, S), &[record(&wide("x"), block, length, 0)]));
        let disc = image.open().unwrap();
        assert!(matches!(disc.read_directory(&image, disc.root()), Err(Error::Corrupt(_))), "{block}, {length}");
    }
    // An empty file has no place to check.
    let mut image = disc();
    image.put_directory(22, &directory((22, S), (22, S), &[record(&wide("x"), u32::MAX, 0, 0)]));
    let disc = image.open().unwrap();
    let file = find(&disc, &image, disc.root(), "x");
    assert_eq!(disc.read_file(&image, &file, 0, &mut [0; 4]), Ok(0));
}

#[test]
fn a_damaged_record_ends_the_read_of_its_directory() {
    let mut short = record(&wide("a.txt"), 30, 11, 0);
    short[0] = 20; // shorter than its fixed part
    let mut id = record(&wide("a.txt"), 30, 11, 0);
    id[32] = 200; // an identifier that leaves its record
    for damaged in [short, id] {
        let mut image = disc();
        image.put_directory(22, &directory((22, S), (22, S), &[damaged]));
        let disc = image.open().unwrap();
        assert!(matches!(disc.read_directory(&image, disc.root()), Err(Error::Corrupt(_))));
    }
    // A record that leaves its sector.
    let mut image = disc();
    let last = record(&wide("a.txt"), 30, 11, 0);
    image.put_directory(22, &directory((22, S), (22, S), &[]));
    let filler = record(&wide("0123456789012345678901234567890123456789"), 30, 11, 0);
    let mut at = 68;
    while at + filler.len() <= SECTOR - 10 {
        image.put(22, at, &filler);
        at += filler.len();
    }
    image.put(22, at, &last[..(SECTOR - at).min(last.len())]);
    if SECTOR - at < last.len() {
        let disc = image.open().unwrap();
        assert!(matches!(disc.read_directory(&image, disc.root()), Err(Error::Corrupt(_))));
    }
}

#[test]
fn sections_that_do_not_follow_are_refused() {
    let first = record(&wide("gros.bin"), 40, S, MORE);
    let other = record(&wide("autre.bin"), 45, 100, 0);
    for records in [vec![first.clone(), other], vec![first.clone()], vec![first; 300]] {
        let mut image = disc();
        let bytes = directory((50, 0), (50, 0), &records);
        let length = bytes.len().next_multiple_of(SECTOR) as u32;
        image.bytes.resize(100 * SECTOR, 0);
        image.put_directory(50, &bytes);
        image.put(17, 156, &record(&[0], 50, length, DIRECTORY));
        let disc = image.open().unwrap();
        assert!(disc.read_directory(&image, disc.root()).is_err());
    }
}

#[test]
fn a_directory_over_the_limit_is_refused_before_it_is_read() {
    let mut image = Image::new(4096);
    image.put(16, 0, &descriptor(1, b"X", &[], (20, (4 << 20) + S)));
    let disc = image.open().unwrap();
    let reads = image.reads.get();
    assert!(matches!(disc.read_directory(&image, disc.root()), Err(Error::Unsupported(_))));
    assert_eq!(image.reads.get(), reads);
}

/// Aucune image, aussi abîmée soit-elle, n'arrête le lecteur ni ne le fait
/// tourner sans fin.
#[test]
fn no_damaged_byte_stops_the_reader() {
    let good = disc();
    for sector in [16usize, 17, 18, 20, 22, 23] {
        for at in 0..256 {
            for value in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
                let mut image = Image { bytes: good.bytes.clone(), reads: Cell::new(0) };
                image.put(sector, at, &[value]);
                let Ok(disc) = image.open() else { continue };
                let Ok(entries) = disc.read_directory(&image, disc.root()) else { continue };
                for entry in entries {
                    let _ = disc.entry_at(&image, entry.record);
                    if entry.directory {
                        let _ = disc.read_directory(&image, &entry);
                    } else {
                        let _ = disc.read_file(&image, &entry, 1, &mut [0; 5000]);
                    }
                }
                assert!(image.reads.get() < 400, "sector {sector}, byte {at}, {value:#X}");
            }
        }
    }
}

#[test]
fn the_serial_number_sums_the_descriptor_by_columns() {
    let mut image = Image::new(64);
    let mut d = descriptor(1, b"X", &[], (20, S));
    d[1000..1004].copy_from_slice(&[1, 2, 3, 4]);
    image.put(16, 0, &d);
    let column = |k: usize| d.iter().skip(k).step_by(4).fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    let expected = u32::from_be_bytes([column(0), column(1), column(2), column(3)]);
    assert_eq!(image.open().unwrap().serial(), expected);
}

#[test]
fn a_read_error_comes_back_as_it_is() {
    let image = disc();
    let disc = Disc::open(&image, image.sectors()).unwrap();
    struct Broken;
    impl ReadSectors for Broken {
        type Error = u32;
        fn read_sectors(&self, _: u32, _: &mut [u8]) -> Result<(), u32> {
            Err(42)
        }
    }
    assert_eq!(Disc::open(&Broken, 64), Err(Error::Read(42)));
    assert_eq!(disc.read_directory(&Broken, disc.root()), Err(Error::Read(42)));
}
