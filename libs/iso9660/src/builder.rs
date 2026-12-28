//! Un disque de données fait d'une arborescence en mémoire, pour les essais
//! (`xtask`, `kernel/io`) : un descripteur primaire et un descripteur Joliet,
//! leurs tables des chemins, leurs répertoires, et les fichiers que les deux
//! désignent. Toujours la même image pour les mêmes fichiers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::SECTOR;

/// Un fichier ou un répertoire du disque.
pub struct Item {
    pub name: String,
    pub content: Content,
}

pub enum Content {
    File(Vec<u8>),
    Directory(Vec<Item>),
}

impl Item {
    pub fn file(name: &str, bytes: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), content: Content::File(bytes.into()) }
    }

    pub fn directory(name: &str, items: Vec<Item>) -> Self {
        Self { name: name.into(), content: Content::Directory(items) }
    }
}

/// La date de tout le disque : le 4 août 2004, 12:00 UTC (9.1.5).
const DATE: [u8; 7] = [104, 8, 4, 12, 0, 0, 0];
/// La même, en chiffres (8.4.26.1).
const LONG_DATE: &[u8; 17] = b"2004080412000000\0";
const DIRECTORY: u8 = 2;

/// Un répertoire d'une des deux arborescences.
struct Directory<'a> {
    /// Le rang de son parent ; la racine est le sien.
    parent: usize,
    id: Vec<u8>,
    entries: Vec<Named<'a>>,
}

struct Named<'a> {
    id: Vec<u8>,
    item: &'a Item,
}

fn both32(value: u32) -> [u8; 8] {
    let mut both = [0; 8];
    both[..4].copy_from_slice(&value.to_le_bytes());
    both[4..].copy_from_slice(&value.to_be_bytes());
    both
}

fn wide(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// Un nom 8.3 de l'arborescence primaire (7.4, 7.5), pris de `name`, que
/// `taken` n'a pas.
fn short(name: &str, directory: bool, taken: &[Vec<u8>]) -> Vec<u8> {
    let clean = |part: &str, most: usize| -> String {
        let allowed = |c: &char| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_';
        part.chars().map(|c| c.to_ascii_uppercase()).filter(allowed).take(most).collect()
    };
    let (base, extension) = if directory { (name, "") } else { name.rsplit_once('.').unwrap_or((name, "")) };
    let (base, extension) = (clean(base, 8), clean(extension, 3));
    let whole = |base: &str| match directory {
        true => base.into(),
        false => format!("{base}.{extension};1").into_bytes(),
    };
    let numbered = |n: usize| {
        let number = format!("_{n}");
        format!("{}{number}", &base[..base.len().min(8 - number.len())])
    };
    core::iter::once(base.clone())
        .chain((1..1000).map(numbered))
        .map(|base| whole(&base))
        .find(|id| !id.is_empty() && !id.starts_with(b".") && !taken.contains(id))
        .expect("a free name")
}

/// Les répertoires sous `root`, dans l'ordre des tables des chemins (6.9.1) :
/// par niveau, puis par parent, puis par nom.
fn hierarchy(root: &[Item], joliet: bool) -> Vec<Directory<'_>> {
    let list = |items: &'_ [Item]| -> Vec<(Vec<u8>, usize)> {
        let mut ids: Vec<Vec<u8>> = Vec::new();
        for item in items {
            let directory = matches!(item.content, Content::Directory(_));
            let id = match (joliet, directory) {
                (true, true) => wide(&item.name),
                (true, false) => wide(&format!("{};1", item.name)),
                (false, _) => short(&item.name, directory, &ids),
            };
            ids.push(id);
        }
        let mut order: Vec<(Vec<u8>, usize)> = ids.into_iter().zip(0..).collect();
        order.sort();
        order
    };
    let entries = |items: &'_ [Item]| list(items);
    let mut found = vec![Directory { parent: 0, id: vec![0], entries: Vec::new() }];
    let mut contents = vec![root];
    let mut at = 0;
    while at < found.len() {
        let items = contents[at];
        for (id, index) in entries(items) {
            let item = &items[index];
            if let Content::Directory(below) = &item.content {
                found.push(Directory { parent: at, id: id.clone(), entries: Vec::new() });
                contents.push(below);
            }
            found[at].entries.push(Named { id, item });
        }
        at += 1;
    }
    found
}

/// Un enregistrement de répertoire (9.1).
fn record(id: &[u8], sector: u32, length: u32, flags: u8) -> Vec<u8> {
    let mut bytes = vec![0; 33];
    bytes[2..10].copy_from_slice(&both32(sector));
    bytes[10..18].copy_from_slice(&both32(length));
    bytes[18..25].copy_from_slice(&DATE);
    bytes[25] = flags;
    bytes[28..32].copy_from_slice(&[1, 0, 0, 1]);
    bytes[32] = id.len() as u8;
    bytes.extend_from_slice(id);
    bytes.resize(bytes.len().next_multiple_of(2), 0);
    bytes[0] = u8::try_from(bytes.len()).expect("a name that fits in a directory record");
    bytes
}

/// Les octets du répertoire `at` ; `place` donne la place et la taille de
/// chaque répertoire, `file` celles d'un fichier.
fn directory(
    all: &[Directory<'_>],
    at: usize,
    place: &dyn Fn(usize) -> (u32, u32),
    file: &dyn Fn(&Item) -> (u32, u32),
) -> Vec<u8> {
    let own = &all[at];
    let dots = [(0u8, at), (1, own.parent)].map(|(id, of)| record(&[id], place(of).0, place(of).1, DIRECTORY));
    let mut children = (0..all.len()).filter(|&child| child != 0 && all[child].parent == at);
    let mut bytes = Vec::new();
    let mut push = |record: Vec<u8>| {
        if bytes.len() % SECTOR + record.len() > SECTOR {
            bytes.resize(bytes.len().next_multiple_of(SECTOR), 0);
        }
        bytes.extend_from_slice(&record);
    };
    dots.into_iter().for_each(&mut push);
    for entry in &own.entries {
        let ((sector, length), flags) = match entry.item.content {
            Content::File(_) => (file(entry.item), 0),
            // In the same order as `hierarchy` met them.
            Content::Directory(_) => (place(children.next().expect("its directory")), DIRECTORY),
        };
        push(record(&entry.id, sector, length, flags));
    }
    bytes.resize(bytes.len().next_multiple_of(SECTOR), 0);
    bytes
}

/// Une table des chemins (9.4), en petit-boutiste ou en gros-boutiste.
fn path_table(all: &[Directory<'_>], place: &dyn Fn(usize) -> (u32, u32), big: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (at, own) in all.iter().enumerate() {
        let (sector, parent) = (place(at).0, own.parent as u16 + 1);
        bytes.extend_from_slice(&[own.id.len() as u8, 0]);
        if big {
            bytes.extend_from_slice(&sector.to_be_bytes());
            bytes.extend_from_slice(&parent.to_be_bytes());
        } else {
            bytes.extend_from_slice(&sector.to_le_bytes());
            bytes.extend_from_slice(&parent.to_le_bytes());
        }
        bytes.extend_from_slice(&own.id);
        bytes.resize(bytes.len().next_multiple_of(2), 0);
    }
    bytes
}

/// Un descripteur de volume (8.4, 8.5).
fn descriptor(joliet: bool, label: &str, sectors: u32, tables: (u32, [u32; 2]), root: (u32, u32)) -> Vec<u8> {
    let mut bytes = vec![0; SECTOR];
    bytes[0] = if joliet { 2 } else { 1 };
    bytes[1..6].copy_from_slice(b"CD001");
    bytes[6] = 1;
    let mut text = |from: usize, to: usize, value: &str| {
        let (value, blank) = if joliet { (wide(value), vec![0, b' ']) } else { (value.into(), vec![b' ']) };
        let field = value.into_iter().chain(blank.into_iter().cycle());
        bytes[from..to].iter_mut().zip(field).for_each(|(byte, value)| *byte = value);
    };
    text(8, 40, "");
    text(40, 72, label);
    for (from, to) in [(190, 318), (318, 446), (446, 574), (574, 702), (702, 739), (739, 776), (776, 813)] {
        text(from, to, "");
    }
    bytes[80..88].copy_from_slice(&both32(sectors));
    if joliet {
        bytes[88..91].copy_from_slice(b"%/E");
    }
    bytes[120..124].copy_from_slice(&[1, 0, 0, 1]);
    bytes[124..128].copy_from_slice(&[1, 0, 0, 1]);
    bytes[128..132].copy_from_slice(&[0x00, 0x08, 0x08, 0x00]);
    bytes[132..140].copy_from_slice(&both32(tables.0));
    bytes[140..144].copy_from_slice(&tables.1[0].to_le_bytes());
    bytes[148..152].copy_from_slice(&tables.1[1].to_be_bytes());
    bytes[156..190].copy_from_slice(&record(&[0], root.0, root.1, DIRECTORY));
    bytes[813..830].copy_from_slice(LONG_DATE);
    bytes[830..847].copy_from_slice(LONG_DATE);
    bytes[847..864].copy_from_slice(b"0000000000000000\0");
    bytes[864..881].copy_from_slice(LONG_DATE);
    bytes[881] = 1;
    bytes
}

/// Les fichiers sous `items`.
fn files<'a>(items: &'a [Item], found: &mut Vec<(&'a Item, &'a [u8])>) {
    for item in items {
        match &item.content {
            Content::File(bytes) => found.push((item, bytes)),
            Content::Directory(below) => files(below, found),
        }
    }
}

/// L'image d'un disque nommé `label` (16 caractères au plus), qui porte
/// `items` dans sa racine.
pub fn image(label: &str, items: &[Item]) -> Vec<u8> {
    let sectors_of = |bytes: usize| bytes.div_ceil(SECTOR) as u32;
    let trees = [false, true].map(|joliet| hierarchy(items, joliet));
    let nowhere = |_: usize| (0, 0);
    // The sizes first, which do not depend on the places.
    let mut next = 19;
    let mut take = |sectors: u32| {
        let at = next;
        next += sectors;
        at
    };
    let tables: Vec<(u32, [u32; 2])> = trees
        .iter()
        .map(|tree| {
            let bytes = path_table(tree, &nowhere, false).len();
            (bytes as u32, [take(sectors_of(bytes)), take(sectors_of(bytes))])
        })
        .collect();
    let places: Vec<Vec<(u32, u32)>> = trees
        .iter()
        .map(|tree| {
            let size = |at| directory(tree, at, &nowhere, &|_| (0, 0)).len();
            (0..tree.len()).map(size).map(|bytes| (take(sectors_of(bytes)), bytes as u32)).collect()
        })
        .collect();
    let mut found = Vec::new();
    files(items, &mut found);
    let contents: Vec<(*const Item, u32, &[u8])> = found
        .into_iter()
        .map(|(item, bytes)| (core::ptr::from_ref(item), take(sectors_of(bytes.len())), bytes))
        .collect();
    let file = |item: &Item| {
        let &(_, sector, bytes) =
            contents.iter().find(|(of, ..)| core::ptr::eq(*of, item)).expect("a file of the disc");
        (sector, bytes.len() as u32)
    };
    let mut disc = vec![0; next as usize * SECTOR];
    let mut put = |sector: u32, bytes: &[u8]| {
        disc[sector as usize * SECTOR..][..bytes.len()].copy_from_slice(bytes);
    };
    for (i, tree) in trees.iter().enumerate() {
        let place = |at: usize| places[i][at];
        put(16 + i as u32, &descriptor(i == 1, label, next, tables[i], place(0)));
        put(tables[i].1[0], &path_table(tree, &place, false));
        put(tables[i].1[1], &path_table(tree, &place, true));
        for at in 0..tree.len() {
            put(place(at).0, &directory(tree, at, &place, &file));
        }
    }
    put(18, &[255, b'C', b'D', b'0', b'0', b'1', 1]);
    contents.iter().for_each(|&(_, sector, bytes)| put(sector, bytes));
    disc
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::{Disc, Entry, ReadSectors};

    struct Image(Vec<u8>);

    impl ReadSectors for Image {
        type Error = ();

        fn read_sectors(&self, sector: u32, out: &mut [u8]) -> Result<(), ()> {
            out.copy_from_slice(self.0.get(sector as usize * SECTOR..).and_then(|at| at.get(..out.len())).ok_or(())?);
            Ok(())
        }
    }

    fn walk(disc: &Disc, image: &Image, directory: &Entry, path: &str, found: &mut Vec<(String, Vec<u8>)>) {
        for entry in disc.read_directory(image, directory).unwrap() {
            let path = format!("{path}\\{}", String::from_utf16(&entry.name).unwrap());
            if entry.directory {
                walk(disc, image, &entry, &path, found);
            } else {
                let mut bytes = vec![0; entry.size as usize];
                assert_eq!(disc.read_file(image, &entry, 0, &mut bytes).unwrap(), bytes.len());
                found.push((path, bytes));
            }
        }
    }

    #[test]
    fn a_disc_reads_back_by_its_long_names_and_its_short_ones() {
        let many =
            (0..60).map(|n| Item::file(&format!("A long name number {n}.dat"), vec![n as u8; n * 100])).collect();
        let items = vec![
            Item::file("Readme.txt", "Hello"),
            Item::directory("Empty", vec![]),
            Item::directory("Many files", many),
            Item::directory("Deep", vec![Item::directory("Er", vec![Item::file("x.bin", vec![7; 5000])])]),
        ];
        let mut image = Image(image("MINO", &items));
        let sectors = (image.0.len() / SECTOR) as u32;
        let disc = Disc::open(&image, sectors).unwrap();
        assert!(disc.is_joliet());
        let mut long = Vec::new();
        walk(&disc, &image, disc.root(), "", &mut long);
        assert_eq!(long.len(), 62);
        let of = |name: &str| long.iter().find(|(path, _)| path == name).unwrap_or_else(|| panic!("{name}")).1.clone();
        assert_eq!(of("\\Readme.txt"), b"Hello");
        assert_eq!(of("\\Deep\\Er\\x.bin"), vec![7; 5000]);
        assert_eq!(of("\\Many files\\A long name number 59.dat"), vec![59; 5900]);
        // Without the Joliet descriptor.
        image.0[17 * SECTOR + 88] = 0;
        let disc = Disc::open(&image, sectors).unwrap();
        assert!(!disc.is_joliet());
        let mut short = Vec::new();
        walk(&disc, &image, disc.root(), "", &mut short);
        assert!(short.contains(&("\\MANYFILE\\ALONGNAM.DAT".to_string(), vec![])));
        assert!(short.contains(&("\\MANYFILE\\ALONG_59.DAT".to_string(), vec![59; 5900])));
        assert!(short.contains(&("\\DEEP\\ER\\X.BIN".to_string(), vec![7; 5000])));
    }
}
