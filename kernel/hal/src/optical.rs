//! Un lecteur de CD, entre son pilote et Io : ce qu'on lui demande
//! ([`Command`]) et ce qu'il répond ([`OpticalDrive`]).
//!
//! Un lecteur de CD reçoit des commandes SCSI par paquets de 12 octets, sur un
//! canal IDE (`hal::ata`, [`crate::ata::PacketDrive`]). Leur liste est fermée
//! par le type : tester le lecteur, demander la taille du disque, lire. Mino n'a
//! aucune commande qui écrit, grave, efface ou règle un lecteur.
//!
//! D'après MMC-6 (T10/1836-D, révision 2g : READ (10) 6.14, READ CAPACITY
//! 6.18, TEST UNIT READY 6.44, les paquets ATAPI de l'annexe A) et SCSI-2
//! (REQUEST SENSE 8.2.14, tableaux 64 et 65).

use core::fmt;

use crate::disk::Failure;

/// Les octets d'un secteur d'un disque de données, CD ou DVD (MMC-6 6.18.3).
pub const SECTOR_BYTES: usize = 2048;
/// Le plus de secteurs d'une lecture : 64 Kio.
pub const MOST_SECTORS: usize = 32;
/// Les octets d'un paquet ATAPI (MMC-6 A.2.4).
pub const PACKET_BYTES: usize = 12;
/// Les octets qu'on lit de REQUEST SENSE : ceux que tout lecteur sait rendre
/// (SCSI-2 8.2.14).
pub const SENSE_BYTES: usize = 18;

/// Ce que Mino demande à un lecteur, et rien d'autre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// TEST UNIT READY : un disque est là, et il est prêt.
    TestUnitReady,
    /// READ CAPACITY : le dernier secteur du disque, et la taille d'un secteur.
    ReadCapacity,
    /// READ (10) : `count` secteurs depuis `sector`.
    Read { sector: u32, count: u16 },
}

impl Command {
    /// Son paquet.
    pub fn packet(self) -> [u8; PACKET_BYTES] {
        let mut packet = [0; PACKET_BYTES];
        match self {
            Command::TestUnitReady => {}
            Command::ReadCapacity => packet[0] = 0x25,
            Command::Read { sector, count } => {
                packet[0] = 0x28;
                packet[2..6].copy_from_slice(&sector.to_be_bytes());
                packet[7..9].copy_from_slice(&count.to_be_bytes());
            }
        }
        packet
    }

    /// Les octets de sa réponse.
    pub fn answer(self) -> usize {
        match self {
            Command::TestUnitReady => 0,
            Command::ReadCapacity => 8,
            Command::Read { count, .. } => usize::from(count) * SECTOR_BYTES,
        }
    }
}

/// Le paquet de REQUEST SENSE, que le pilote envoie de lui-même aussitôt
/// qu'une commande est refusée : le lecteur oublie sinon pourquoi à la
/// commande suivante (SCSI-2 8.2.14).
pub const REQUEST_SENSE: [u8; PACKET_BYTES] = [0x03, 0, 0, 0, SENSE_BYTES as u8, 0, 0, 0, 0, 0, 0, 0];

/// Pourquoi un lecteur a refusé une commande : la clé, le code et son
/// complément (SK, ASC, ASCQ).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    pub code: u8,
    pub qualifier: u8,
}

/// Ce que [`Sense`] veut dire pour qui veut lire le disque.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meaning {
    /// Pas de disque dans le lecteur.
    NoDisc,
    /// Le disque vient d'être mis : le lecteur le prépare.
    BecomingReady,
    /// Le disque a pu changer, ou le lecteur vient d'être réinitialisé : ce
    /// qu'on savait du disque est à vérifier.
    MayHaveChanged,
    /// Il n'y a pas de données là : une piste audio, un disque vierge, ou d'un
    /// format que le lecteur ne lit pas.
    NoData,
    /// Autre chose : la commande a échoué.
    Other,
}

impl Sense {
    /// Ce qu'un lecteur dit après une réinitialisation, ou son pilote à sa place
    /// ([`Sense::meaning`] : le disque est à vérifier). Un lecteur ne dit qu'une
    /// fois que son disque a changé, et une réinitialisation peut le lui faire
    /// oublier.
    pub const RESET: Self = Self { key: 6, code: 0x29, qualifier: 0 };

    /// Celui que dit la réponse `data` à REQUEST SENSE, si elle est au format
    /// fixe (codes 70h et 71h).
    pub fn parse(data: &[u8; SENSE_BYTES]) -> Option<Self> {
        matches!(data[0] & 0x7F, 0x70 | 0x71).then_some(Self {
            key: data[2] & 0x0F,
            code: data[12],
            qualifier: data[13],
        })
    }

    /// Ce qu'il veut dire (MMC-6, tableaux F.1 et F.3).
    pub fn meaning(self) -> Meaning {
        const NOT_READY: u8 = 2;
        const ILLEGAL_REQUEST: u8 = 5;
        const UNIT_ATTENTION: u8 = 6;
        const BLANK_CHECK: u8 = 8;
        match (self.key, self.code) {
            (NOT_READY, 0x3A) => Meaning::NoDisc,
            (NOT_READY, 0x04) => Meaning::BecomingReady,
            (UNIT_ATTENTION, _) => Meaning::MayHaveChanged,
            (NOT_READY | ILLEGAL_REQUEST, 0x30) | (ILLEGAL_REQUEST, 0x64) | (BLANK_CHECK, _) => Meaning::NoData,
            _ => Meaning::Other,
        }
    }
}

/// Pour le journal : « sense 2/3A/01 ».
impl fmt::Display for Sense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sense {:X}/{:02X}/{:02X}", self.key, self.code, self.qualifier)
    }
}

/// Pourquoi une commande n'a pas abouti.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Le lecteur répond, et refuse.
    Sense(Sense),
    /// L'échange avec le lecteur a échoué : ce qu'on savait du disque est à
    /// vérifier.
    Failed(Failure),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Sense(sense) => write!(f, "{sense}"),
            Refusal::Failed(failure) => write!(f, "{failure}"),
        }
    }
}

/// Un lecteur de CD ; il s'affiche comme sa place dans la machine.
///
/// # IRQL
/// <= DISPATCH_LEVEL, pour chaque méthode : attend en regardant le lecteur.
pub trait OpticalDrive: Send + Sync + fmt::Display {
    /// Envoie `command` ; `out`, long de [`Command::answer`] octets, reçoit la
    /// réponse entière.
    fn run(&self, command: Command, out: &mut [u8]) -> Result<(), Refusal>;

    /// Un disque est là, et il est prêt.
    fn ready(&self) -> Result<(), Refusal> {
        self.run(Command::TestUnitReady, &mut [])
    }

    /// Les secteurs du disque.
    fn sectors(&self) -> Result<u32, Refusal> {
        let mut out = [0; 8];
        self.run(Command::ReadCapacity, &mut out)?;
        let [last, bytes] = [0, 4].map(|at| u32::from_be_bytes(out[at..at + 4].try_into().expect("four bytes")));
        if bytes as usize != SECTOR_BYTES {
            return Err(Refusal::Failed(Failure { what: "sectors that are not of 2,048 bytes", status: bytes }));
        }
        Ok(last.saturating_add(1))
    }

    /// Lit les secteurs entiers de `out`, de 1 à [`MOST_SECTORS`], depuis
    /// `sector`.
    fn read(&self, sector: u32, out: &mut [u8]) -> Result<(), Refusal> {
        let count = out.len() / SECTOR_BYTES;
        if !out.len().is_multiple_of(SECTOR_BYTES) || !(1..=MOST_SECTORS).contains(&count) {
            return Err(Refusal::Failed("a read of the wrong size".into()));
        }
        self.run(Command::Read { sector, count: count as u16 }, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_command_has_the_packet_of_the_standard() {
        assert_eq!(Command::TestUnitReady.packet(), [0; 12]);
        assert_eq!(Command::ReadCapacity.packet()[..], [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let read = Command::Read { sector: 0x0102_0304, count: 0x0020 };
        assert_eq!(read.packet()[..], [0x28, 0, 1, 2, 3, 4, 0, 0, 0x20, 0, 0, 0]);
        assert_eq!((Command::ReadCapacity.answer(), read.answer()), (8, 65_536));
    }

    #[test]
    fn a_refusal_says_what_became_of_the_disc() {
        let mut data = [0; SENSE_BYTES];
        assert_eq!(Sense::parse(&data), None);
        (data[0], data[2], data[12], data[13]) = (0xF0, 0x26, 0x28, 0x00);
        let changed = Sense::parse(&data).unwrap();
        assert_eq!(changed, Sense { key: 6, code: 0x28, qualifier: 0 });
        assert_eq!(changed.meaning(), Meaning::MayHaveChanged);
        let meaning = |key, code| Sense { key, code, qualifier: 0 }.meaning();
        assert_eq!(meaning(6, 0x29), Meaning::MayHaveChanged);
        assert_eq!(meaning(2, 0x3A), Meaning::NoDisc);
        assert_eq!(meaning(2, 0x04), Meaning::BecomingReady);
        assert_eq!(meaning(5, 0x64), Meaning::NoData);
        assert_eq!([meaning(2, 0x30), meaning(5, 0x30), meaning(8, 0)], [Meaning::NoData; 3]);
        assert_eq!(meaning(5, 0x21), Meaning::Other);
        assert_eq!(meaning(3, 0x3A), Meaning::Other);
    }
}
