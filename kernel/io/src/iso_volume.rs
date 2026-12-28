//! Un CD monté (`libs/iso9660`), en lecture seule : ce que `Volume` en
//! demande, comme NTFS (`ntfs_volume`). Un fichier se désigne par la place de
//! son enregistrement sur le disque.
//!
//! Ce que la norme ne dit pas suit ce que Windows 11 montre d'un vrai disque,
//! relevé le 2026-12-28 (`docs/compat/m9-cd.md`) : le nom « CDFS », ses
//! drapeaux, des fichiers en lecture seule, une seule date (créé, écrit), pas de
//! dernier accès, `.` et `..` dans un sous-répertoire et non dans la racine.
//!
//! Pas encore : les noms courts (8.3) d'un disque Joliet, que Windows 11 invente.

use abi::file::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY};
use abi::ntstatus::{
    NtStatus, STATUS_FILE_CORRUPT_ERROR, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_UNRECOGNIZED_VOLUME,
};
use alloc::vec::Vec;
use iso9660::{Disc, Entry, Error, SECTOR};

use crate::directory::upcase;
use crate::fat_volume::is_invalid_character;
use crate::optical::DiscReader;
use crate::volume::{Listed, Node, Space, VolumeLabel};

/// Le plus de composants d'un chemin, et d'unités UTF-16 d'un composant et du
/// chemin, comme sur NTFS (`ntfs_volume`).
const MOST_COMPONENTS: usize = 64;
const MOST_NAME: usize = 255;
const MOST_PATH: usize = 4096;

/// Un disque et de quoi le lire.
pub struct IsoMount {
    disc: Disc,
    reader: DiscReader,
}

fn status(error: Error<NtStatus>) -> NtStatus {
    match error {
        Error::Read(status) => status,
        Error::NotIso => STATUS_UNRECOGNIZED_VOLUME,
        Error::Corrupt(_) => STATUS_FILE_CORRUPT_ERROR,
        Error::Unsupported(_) => STATUS_INVALID_DEVICE_REQUEST,
    }
}

/// Ce que Io garde de `entry`.
fn node(entry: &Entry) -> Node {
    let kind = if entry.directory { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_READONLY };
    Node {
        directory: entry.directory,
        attributes: kind | if entry.hidden { FILE_ATTRIBUTE_HIDDEN } else { 0 },
        size: entry.size,
        creation_time: entry.modified,
        last_access_time: 0,
        last_write_time: entry.modified,
        record: Some(entry.record),
        ..Node::default()
    }
}

impl IsoMount {
    pub(crate) fn new(disc: Disc, reader: DiscReader) -> Self {
        Self { disc, reader }
    }

    /// Le fichier que désigne `node`.
    fn entry(&self, node: &Node) -> Result<Entry, NtStatus> {
        self.disc.entry_at(&self.reader, node.record.ok_or(STATUS_INVALID_PARAMETER)?).map_err(status)
    }

    pub(crate) fn root(&self) -> Node {
        node(self.disc.root())
    }

    pub(crate) fn current(&self, of: &Node) -> Result<Node, NtStatus> {
        self.entry(of).map(|entry| node(&entry))
    }

    /// Ses noms viennent d'un descripteur Joliet, en Unicode.
    pub(crate) fn is_joliet(&self) -> bool {
        self.disc.is_joliet()
    }

    /// Le plus d'unités UTF-16 d'un nom : ce qui tient dans un enregistrement de
    /// 254 octets, 221, ou 110 caractères de deux octets.
    pub(crate) fn longest_name(&self) -> u32 {
        if self.disc.is_joliet() {
            110
        } else {
            221
        }
    }

    pub(crate) fn lookup(&self, from: &Node, path: &str) -> Result<Node, NtStatus> {
        if path.encode_utf16().count() > MOST_PATH {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let trailing = path.ends_with('\\');
        let path = path.strip_suffix('\\').unwrap_or(path);
        let mut found = self.entry(from)?;
        let mut components = path.split('\\').enumerate().peekable();
        while let Some((depth, name)) = components.next() {
            let units: Vec<u16> = name.encode_utf16().collect();
            if depth >= MOST_COMPONENTS
                || matches!(name, "" | "." | "..")
                || units.len() > MOST_NAME
                || name.chars().any(is_invalid_character)
            {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            if !found.directory {
                return Err(STATUS_OBJECT_PATH_NOT_FOUND);
            }
            let wanted = upcase(&units);
            let entries = self.disc.read_directory(&self.reader, &found).map_err(status)?;
            let missing =
                if components.peek().is_some() { STATUS_OBJECT_PATH_NOT_FOUND } else { STATUS_OBJECT_NAME_NOT_FOUND };
            found = entries.into_iter().find(|entry| upcase(&entry.name) == wanted).ok_or(missing)?;
        }
        if trailing && !found.directory {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        Ok(node(&found))
    }

    pub(crate) fn read(&self, of: &Node, offset: u64, out: &mut [u8]) -> Result<usize, NtStatus> {
        let entry = self.entry(of)?;
        if entry.directory {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        self.disc.read_file(&self.reader, &entry, offset, out).map_err(status)
    }

    pub(crate) fn entries(&self, of: &Node) -> Result<Vec<Listed>, NtStatus> {
        let directory = self.entry(of)?;
        if !directory.directory {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        let mut entries = self.disc.read_directory(&self.reader, &directory).map_err(status)?;
        if directory.record != self.disc.root().record {
            for dots in ["..", "."] {
                let mut entry = directory.clone();
                entry.name = dots.encode_utf16().collect();
                entries.insert(0, entry);
            }
        }
        let list = |(offset, entry): (usize, Entry)| {
            let node = node(&entry);
            Listed {
                name: entry.name,
                short_name: None,
                offset: offset as u32,
                directory: node.directory,
                attributes: node.attributes,
                size: node.size,
                creation_time: node.creation_time,
                last_access_time: node.last_access_time,
                last_write_time: node.last_write_time,
            }
        };
        Ok(entries.into_iter().enumerate().map(list).collect())
    }

    pub(crate) fn label(&self) -> VolumeLabel {
        VolumeLabel { label: self.disc.label().to_vec(), serial: self.disc.serial() }
    }

    /// Un disque plein : ses secteurs, aucun libre.
    pub(crate) fn space(&self) -> Space {
        Space {
            total_clusters: u64::from(self.disc.sectors()),
            free_clusters: 0,
            sectors_per_cluster: 1,
            bytes_per_sector: SECTOR as u32,
        }
    }
}
