//! Le format des CD de données : ISO 9660 (ECMA-119, 4e édition, juin 2019)
//! et ses noms longs Joliet (la même norme, annexe C), en lecture seule.
//!
//! Un disque est une suite de secteurs de 2 048 octets ([`SECTOR`]). Depuis
//! le secteur 16, des descripteurs de volume : le primaire (noms courts, en
//! majuscules), et sur un disque Joliet un supplémentaire, qui mène à une
//! autre arborescence des mêmes fichiers, aux noms UCS-2. [`Disc::open`]
//! prend l'arborescence Joliet s'il y en a une, sinon la primaire.
//!
//! Un répertoire est un fichier d'enregistrements ([`Entry`]). Un fichier de
//! plus de 4 Gio, ou écrit en plusieurs fois, a plusieurs sections : un
//! enregistrement chacune, à la suite (6.5.1, le drapeau « Multi-Extent »).
//! Un fichier se désigne par la place de son premier enregistrement sur le
//! disque ([`Entry::record`]) : plusieurs enregistrements peuvent mener aux
//! mêmes données.
//!
//! Le contenu d'un disque n'est pas de confiance : toute place lue est
//! comparée à la taille du disque, un répertoire a [`MAX_DIRECTORY`] octets
//! au plus, un fichier [`MAX_SECTIONS`] sections, et un nom qui tiendrait un
//! séparateur de chemin n'est pas rendu (qui recopie un répertoire écrirait
//! sinon hors de sa destination).
//!
//! Pas encore : Rock Ridge (qu'XP ignore), UDF, la dernière session d'un
//! disque écrit en plusieurs fois, les fichiers entrelacés
//! ([`Error::Unsupported`] à la lecture), les attributs étendus (sautés).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(any(test, feature = "builder"))]
pub mod builder;
mod date;
mod directory;
mod name;
mod volume;

pub use directory::{Entry, Section, MAX_DIRECTORY, MAX_SECTIONS};
pub use volume::Disc;

/// La taille d'un secteur logique (6.1.2 : 2 048 octets sur un CD).
pub const SECTOR: usize = 2048;

/// Ce qui lit les secteurs d'un disque.
pub trait ReadSectors {
    /// Pourquoi une lecture échoue ; rendu tel quel ([`Error::Read`]).
    type Error;

    /// Lit `out.len() / SECTOR` secteurs entiers depuis `sector`.
    fn read_sectors(&self, sector: u32, out: &mut [u8]) -> Result<(), Self::Error>;
}

/// Pourquoi une opération échoue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// Le lecteur n'a pas rendu un secteur.
    Read(E),
    /// Le disque n'a pas de descripteur de volume ISO 9660.
    NotIso,
    /// Le disque se contredit ; ce qui est faux.
    Corrupt(&'static str),
    /// Ce que cette bibliothèque ne lit pas.
    Unsupported(&'static str),
}

/// Un nombre de 32 bits écrit dans les deux ordres (7.3.3) : le premier, le
/// moins significatif d'abord.
fn both32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Un nombre de 16 bits écrit dans les deux ordres (7.2.3).
fn both16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}
