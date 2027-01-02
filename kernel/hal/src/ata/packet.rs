//! Un lecteur de CD sur un canal IDE : la commande PACKET, en PIO, sans
//! interruption, comme les disques (`super`).
//!
//! D'après ATA/ATAPI-6 (T13/1410D, révision 3a) : IDENTIFY PACKET DEVICE
//! (8.16), PACKET (8.23) et son protocole (9.8, figure 31), DEVICE RESET (8.9).
//! Le pilote écrit la commande ; le lecteur demande le paquet (DRQ, C/D) ; puis
//! il offre la réponse par morceaux (DRQ, I/O), en disant la taille de chacun,
//! ou finit (ni BSY ni DRQ), CHK disant s'il refuse.
//!
//! Le verrou du canal tient toute la commande, celle du disque voisin attend :
//! deux lecteurs d'un canal ne travaillent pas à la fois. Un lecteur qui ne
//! répond plus reçoit DEVICE RESET, qui ne touche que lui ; si cela ne suffit
//! pas, le canal est réinitialisé comme après un DMA (`AtaDrive::recover`). Après
//! une réinitialisation du canal, pour lui ou pour le disque voisin, le pilote dit
//! une fois à la place du lecteur que son disque a pu changer ([`Sense::RESET`]).
//!
//! Pas encore : le DMA d'un lecteur (l'IDE de QEMU et de VirtualBox passe un
//! secteur par chaîne de mots, sans qu'il manque ici).

use core::{fmt, mem};

use super::{port, AtaDrive, AtaError, State, READY_TIMEOUT_MS, SECTOR, STATUS_BSY, STATUS_DF, STATUS_DRQ, STATUS_ERR};
use crate::disk::Failure;
use crate::optical::{Command, OpticalDrive, Refusal, Sense, PACKET_BYTES, REQUEST_SENSE, SECTOR_BYTES, SENSE_BYTES};

const COMMAND_DEVICE_RESET: u8 = 0x08;
const COMMAND_PACKET: u8 = 0xA0;
const COMMAND_IDENTIFY_PACKET: u8 = 0xA1;

/// La raison du morceau (8.23.5), aux bits 0 (C/D) et 1 (I/O) du compte de
/// secteurs : le paquet va au lecteur, la réponse en vient.
const REASON: u8 = 0x03;
const REASON_PACKET: u8 = 0x01;
const REASON_ANSWER: u8 = 0x02;

/// Le plus d'octets par morceau que le pilote accepte : 31 secteurs entiers, un
/// nombre pair sous FFFEh (8.23.4).
const MOST_BYTES: u16 = 31 * SECTOR_BYTES as u16;

/// Le plus d'octets qu'un lecteur peut offrir de trop, lus et perdus, avant
/// qu'on le dise perdu.
const MOST_SURPLUS: usize = 0x1_0000;

/// Un lecteur de CD à une place d'un canal IDE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketDrive {
    drive: AtaDrive,
}

impl fmt::Display for PacketDrive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ATAPI, {}", self.drive)
    }
}

/// Comment un échange finit mal.
enum Stop {
    /// Le lecteur refuse (CHK) : REQUEST SENSE dit pourquoi.
    Check,
    Failed(Failure),
}

impl From<&'static str> for Stop {
    fn from(what: &'static str) -> Self {
        Stop::Failed(what.into())
    }
}

/// `what`, avec l'état du lecteur.
fn failed(what: &'static str, status: u8) -> Stop {
    Stop::Failed(Failure { what, status: u32::from(status) })
}

impl PacketDrive {
    /// Le lecteur de CD à la place de `drive`, s'il y en a un (IDENTIFY PACKET
    /// DEVICE, que refuse un disque dur) ; un disque s'y trouve ou non.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active).
    pub fn probe(drive: AtaDrive) -> Option<Self> {
        let _channel = drive.channel.state().lock();
        let words = drive.identify_packet().ok()?;
        // Word 0 (8.16.9): an ATAPI device, a CD-ROM one, packets of 12 bytes.
        let word = words[0];
        (word >> 14 == 0b10 && word >> 8 & 0x1F == 0x05 && word & 0b11 == 0).then_some(Self { drive })
    }

    /// Envoie `packet`, et met la réponse dans `out` ; rend ses octets. Sous le
    /// verrou du canal.
    fn exchange(&self, packet: &[u8; PACKET_BYTES], out: &mut [u8]) -> Result<usize, Stop> {
        let drive = &self.drive;
        let wait = || drive.wait_not_busy(READY_TIMEOUT_MS).map_err(|_| Stop::from("the drive stays busy"));
        let reason = || drive.inb(2) & REASON;
        drive.control(0);
        drive.select(0);
        if wait()? & STATUS_DRQ != 0 {
            return Err("a transfer was left unfinished".into());
        }
        drive.outb(1, 0); // PIO, not overlapped
        drive.outb(4, MOST_BYTES as u8);
        drive.outb(5, (MOST_BYTES >> 8) as u8);
        drive.issue(COMMAND_PACKET);
        let status = wait()?;
        if status & STATUS_DRQ == 0 || reason() != REASON_PACKET {
            return Err(failed("the drive does not take the packet", status));
        }
        drive.write_words(packet);
        drive.settle();
        let (mut done, mut surplus) = (0, 0);
        loop {
            let status = wait()?;
            if status & STATUS_DRQ == 0 {
                return match status {
                    status if status & STATUS_DF != 0 => Err(failed("a fault of the drive", status)),
                    status if status & STATUS_ERR != 0 => Err(Stop::Check),
                    _ => Ok(done),
                };
            }
            if reason() != REASON_ANSWER {
                return Err(failed("the drive asks for data", status));
            }
            let offered = usize::from(drive.inb(4)) | usize::from(drive.inb(5)) << 8;
            if offered == 0 {
                return Err(failed("an empty piece of answer", status));
            }
            // By whole words, the last one padded (8.23.5.2): what `out` has
            // no room for is read and dropped.
            let mut left = offered.next_multiple_of(2);
            let room = (out.len() - done).min(offered) & !1;
            if room > 0 {
                drive.read_words(&mut out[done..done + room]);
                done += room;
                left -= room;
            }
            surplus += left;
            if surplus > MOST_SURPLUS {
                return Err(failed("an endless answer", status));
            }
            while left > 0 {
                let mut dropped = [0; 64];
                let take = left.min(dropped.len());
                drive.read_words(&mut dropped[..take]);
                left -= take;
            }
            drive.settle();
        }
    }

    /// Rend le lecteur capable d'une commande après un échange qui a échoué :
    /// DEVICE RESET, qu'il prend même occupé (8.9.7), sinon le canal entier.
    fn recover(&self, channel: &mut State) {
        let drive = &self.drive;
        if drive.alternate_status() & (STATUS_BSY | STATUS_DRQ) != 0 {
            drive.issue(COMMAND_DEVICE_RESET);
            let _ = drive.wait_not_busy(READY_TIMEOUT_MS);
            drive.recover(channel);
        }
    }
}

impl OpticalDrive for PacketDrive {
    fn run(&self, command: Command, out: &mut [u8]) -> Result<(), Refusal> {
        if out.len() != command.answer() {
            return Err(Refusal::Failed("a buffer of the wrong size".into()));
        }
        let mut channel = self.drive.channel.state().lock();
        if mem::take(&mut channel.reset[usize::from(self.drive.slave)]) {
            return Err(Refusal::Sense(Sense::RESET));
        }
        let failure = match self.exchange(&command.packet(), out) {
            Ok(done) if done == out.len() => return Ok(()),
            Ok(_) => Failure::from("a short answer"),
            Err(Stop::Check) => {
                let mut sense = [0; SENSE_BYTES];
                match self.exchange(&REQUEST_SENSE, &mut sense) {
                    Ok(_) => match Sense::parse(&sense) {
                        Some(sense) => return Err(Refusal::Sense(sense)),
                        None => "a refusal without a reason".into(),
                    },
                    Err(Stop::Check) => "the reason of a refusal, refused".into(),
                    Err(Stop::Failed(failure)) => failure,
                }
            }
            Err(Stop::Failed(failure)) => failure,
        };
        self.recover(&mut channel);
        Err(Refusal::Failed(failure))
    }
}

impl AtaDrive {
    /// Ce que dit de lui-même le lecteur par paquets à cette place ; `NoDevice`
    /// sans lui.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active).
    pub fn packet_identity(&self) -> Result<[u16; 256], AtaError> {
        let _channel = self.channel.state().lock();
        self.identify_packet()
    }

    /// L'identité du lecteur par paquets à cette place ; `NoDevice` sans lui
    /// (un disque dur refuse la commande). Sous le verrou du canal.
    fn identify_packet(&self) -> Result<[u16; 256], AtaError> {
        self.control(0);
        self.select(0);
        if self.alternate_status() == 0xFF {
            return Err(AtaError::NoDevice); // floating bus
        }
        self.issue(COMMAND_IDENTIFY_PACKET);
        if self.inb(7) == 0 {
            return Err(AtaError::NoDevice);
        }
        let status = self.wait_ready()?;
        if status & STATUS_DRQ == 0 {
            return Err(AtaError::NoDevice);
        }
        let mut identity = [0u8; SECTOR];
        self.read_data(&mut identity);
        self.wait_ready()?;
        Ok(core::array::from_fn(|i| u16::from_le_bytes([identity[2 * i], identity[2 * i + 1]])))
    }

    /// Lit des mots entiers du registre de données, moins d'un secteur ou plus.
    fn read_words(&self, words: &mut [u8]) {
        debug_assert!(words.len().is_multiple_of(2));
        // SAFETY: the drive offers these words (DRQ and its byte count, checked
        // by the caller), under the channel's lock.
        unsafe { port::insw(self.channel.base, words) }
    }

    /// Écrit des mots entiers dans le registre de données.
    fn write_words(&self, words: &[u8]) {
        debug_assert!(words.len().is_multiple_of(2));
        // SAFETY: the drive takes these words (DRQ, checked by the caller),
        // under the channel's lock.
        unsafe { port::outsw(self.channel.base, words) }
    }
}
