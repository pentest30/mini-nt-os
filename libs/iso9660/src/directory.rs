//! Les répertoires (6.8.1, 9.1) : des enregistrements, un par section de
//! fichier ou par sous-répertoire.

use alloc::vec::Vec;

use crate::{both32, date, name, Disc, Error, ReadSectors, SECTOR};

/// Le plus d'octets d'un répertoire : de quoi tenir 25 000 noms Joliet de 64
/// caractères. Au-delà, le disque est refusé : un répertoire se lit en entier.
pub const MAX_DIRECTORY: u32 = 4 << 20;

/// Le plus de sections d'un fichier, de 4 Gio au plus chacune.
pub const MAX_SECTIONS: usize = 256;

/// La partie fixe d'un enregistrement, avant son identifiant (9.1).
const FIXED: usize = 33;

// The file flags (9.1.6).
const HIDDEN: u8 = 0x01;
const DIRECTORY: u8 = 0x02;
const ASSOCIATED: u8 = 0x04;
const MULTI_EXTENT: u8 = 0x80;

/// Une section d'un fichier : des octets qui se suivent sur le disque.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// La place de son premier octet sur le disque.
    pub start: u64,
    /// Ses octets.
    pub length: u32,
}

/// Un fichier ou un répertoire du disque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Son nom, en UTF-16 ; vide pour la racine.
    pub name: Vec<u16>,
    /// La place de son premier enregistrement sur le disque, en octets : ce
    /// qui le désigne ([`Disc::entry_at`]).
    pub record: u64,
    pub directory: bool,
    /// Le disque demande de ne pas le montrer d'office (« Existence »).
    pub hidden: bool,
    /// Ses octets, toutes ses sections ensemble ; 0 pour un répertoire.
    pub size: u64,
    /// Sa date, en unités de 100 ns depuis 1601, en temps universel ; 0 si le
    /// disque ne la dit pas.
    pub modified: u64,
    /// Une de ses sections est entrelacée (6.4.3) : ses données ne se lisent
    /// pas.
    pub interleaved: bool,
    pub(crate) sections: Vec<Section>,
}

impl Entry {
    /// Ses sections, dans l'ordre de ses octets.
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }
}

/// Un enregistrement, tel qu'il est lu.
struct Record<'a> {
    flags: u8,
    section: Section,
    modified: u64,
    interleaved: bool,
    id: &'a [u8],
}

/// L'enregistrement en tête de `bytes`, long de `bytes[0]` octets, sur un
/// disque dont les blocs logiques ont `block` octets.
fn parse(bytes: &[u8], block: u32) -> Option<Record<'_>> {
    let length = usize::from(*bytes.first()?);
    let record = bytes.get(..length)?;
    let id = record.get(FIXED..FIXED + usize::from(*record.get(32)?))?;
    // The data begins after the extended attribute record (9.1.2, 6.4.4).
    let first = u64::from(both32(&record[2..])) + u64::from(record[1]);
    Some(Record {
        flags: record[25],
        section: Section { start: first * u64::from(block), length: both32(&record[10..]) },
        modified: date::nt_time(record[18..25].try_into().expect("seven bytes")),
        interleaved: record[26] != 0 || record[27] != 0,
        id,
    })
}

/// L'enregistrement de la racine, qu'un descripteur tient à l'octet `record`
/// du disque (8.4.18).
pub(crate) fn root(bytes: &[u8], record: u64, block: u32) -> Option<Entry> {
    let parsed = parse(bytes, block)?;
    (parsed.flags & DIRECTORY != 0).then(|| Entry {
        name: Vec::new(),
        record,
        directory: true,
        hidden: false,
        size: 0,
        modified: parsed.modified,
        interleaved: false,
        sections: alloc::vec![parsed.section],
    })
}

impl Disc {
    /// Ce que tient `directory`, sans lui-même ni son parent. Un nom qu'on ne
    /// rend pas (vide, ou qui tient un séparateur) est sauté, comme un
    /// fichier associé (6.5.4), qui n'en est pas un pour qui lit le disque.
    pub fn read_directory<R: ReadSectors>(&self, reader: &R, directory: &Entry) -> Result<Vec<Entry>, Error<R::Error>> {
        let &[section] = directory.sections.as_slice() else {
            return Err(Error::Corrupt("a directory of several sections"));
        };
        if !directory.directory || !section.start.is_multiple_of(SECTOR as u64) {
            return Err(Error::Corrupt("a directory out of its sector"));
        }
        if section.length > MAX_DIRECTORY {
            return Err(Error::Unsupported("a directory over 4 MiB"));
        }
        let mut entries = Vec::new();
        let mut walk = Walk::new(section.start, section.start + u64::from(section.length));
        while let Some(entry) = walk.next(self, reader)? {
            entries.extend(entry);
        }
        Ok(entries)
    }

    /// Le fichier ou le répertoire dont le premier enregistrement est à
    /// l'octet `record` du disque ([`Entry::record`]).
    pub fn entry_at<R: ReadSectors>(&self, reader: &R, record: u64) -> Result<Entry, Error<R::Error>> {
        if record == self.root().record {
            return Ok(self.root().clone());
        }
        // Its directory lies on whole sectors; the sections of the file, one
        // record each, need no more than this.
        let end = record.saturating_add((MAX_SECTIONS as u64 + 1) * 256);
        let end = end.checked_next_multiple_of(SECTOR as u64).unwrap_or(u64::MAX);
        let entry = Walk::new(record, end).next(self, reader)?;
        entry.flatten().ok_or(Error::Corrupt("no directory record there"))
    }
}

/// Le parcours des enregistrements d'un répertoire, de `position` à `end`,
/// un secteur en mémoire à la fois.
struct Walk {
    position: u64,
    end: u64,
    sector: Vec<u8>,
    /// Le secteur que tient `sector`.
    held: Option<u64>,
}

impl Walk {
    fn new(position: u64, end: u64) -> Self {
        Self { position, end, sector: alloc::vec![0; SECTOR], held: None }
    }

    /// Le fichier ou le répertoire suivant ; `Some(None)` pour un qui ne se
    /// rend pas, `None` à la fin du répertoire.
    fn next<R: ReadSectors>(&mut self, disc: &Disc, reader: &R) -> Result<Option<Option<Entry>>, Error<R::Error>> {
        let mut file: Option<(Vec<u8>, Entry)> = None;
        loop {
            let Some(at) = self.seek(disc, reader)? else {
                return if file.is_some() { Err(Error::Corrupt("a file without its last section")) } else { Ok(None) };
            };
            let place = self.position;
            let bytes = &self.sector[at..];
            let record = parse(bytes, disc.block_size()).ok_or(Error::Corrupt("a directory record"))?;
            self.position += u64::from(bytes[0]);
            if !disc.holds(record.section) {
                return Err(Error::Corrupt("a file beyond the end of the disc"));
            }
            let more = record.flags & MULTI_EXTENT != 0;
            let (id, entry) = file.get_or_insert_with(|| {
                let directory = record.flags & DIRECTORY != 0;
                let entry = Entry {
                    name: Vec::new(),
                    record: place,
                    directory,
                    hidden: record.flags & HIDDEN != 0,
                    size: 0,
                    modified: record.modified,
                    interleaved: false,
                    sections: Vec::new(),
                };
                (record.id.to_vec(), entry)
            });
            if id.as_slice() != record.id || (entry.directory && more) {
                return Err(Error::Corrupt("the sections of a file"));
            }
            if entry.sections.len() == MAX_SECTIONS {
                return Err(Error::Unsupported("a file of over 256 sections"));
            }
            entry.sections.push(record.section);
            entry.interleaved |= record.interleaved;
            if !entry.directory {
                entry.size += u64::from(record.section.length);
            }
            if more {
                continue;
            }
            let associated = record.flags & ASSOCIATED != 0;
            let (id, mut entry) = file.take().expect("the file being read");
            let name = name::decode(&id, disc.is_joliet(), entry.directory).filter(|_| !associated);
            return Ok(Some(name.map(|name| {
                entry.name = name;
                entry
            })));
        }
    }

    /// Met en mémoire le secteur de l'enregistrement suivant ; rend sa place
    /// dans ce secteur, `None` à la fin du répertoire.
    fn seek<R: ReadSectors>(&mut self, disc: &Disc, reader: &R) -> Result<Option<usize>, Error<R::Error>> {
        while self.position < self.end {
            let number = self.position / SECTOR as u64;
            let at = (self.position % SECTOR as u64) as usize;
            if self.held != Some(number) {
                disc.read_at(reader, number * SECTOR as u64, &mut self.sector)?;
                self.held = Some(number);
            }
            // A record ends in the sector where it begins: zeros up to the
            // next one (6.8.1.1).
            if self.sector[at] != 0 {
                return Ok(Some(at));
            }
            self.position = (number + 1) * SECTOR as u64;
        }
        Ok(None)
    }
}
