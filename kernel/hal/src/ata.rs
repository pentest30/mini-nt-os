//! ATA (02 §8, M4) : un disque IDE, lu et écrit par DMA, ou en PIO s'il ne le
//! peut pas, sans interruption (nIEN) : chaque commande attend son disque en
//! lisant son état, un temps borné au compteur de performance (10 s, 30 s pour
//! la fin de FLUSH CACHE).
//!
//! [`AtaDrive`] désigne un disque : le canal primaire (0x1F0) ou secondaire
//! (0x170), maître ou esclave. [`AtaDrive::identify`] dit s'il y a un disque
//! ATA (et non ATAPI) et sa taille ; [`AtaDrive::read_sectors`] et
//! [`AtaDrive::write_sectors`] transfèrent jusqu'à 256 secteurs de 512 octets
//! par commande, en LBA 28 bits (128 Gio) ; [`AtaDrive::flush`] vide le cache
//! du disque (FLUSH CACHE).
//!
//! Chaque accès à un port arrête un processeur virtuel (0,2 ms sous VirtualBox
//! à travers Hyper-V) : l'installation de *Ghost Recon* y passait les trois
//! quarts de son temps. En DMA (READ DMA, WRITE DMA), le bus master du
//! contrôleur IDE ([`BusMaster`], [`Channel::attach`]) écrit ou lit la mémoire
//! lui-même : 15 accès pour un secteur, 17 pour 256 si le premier coup d'œil
//! trouve chaque morceau fini. [`AtaDrive::identify`] choisit ce mode
//! ([`Mode`]) pour un disque dont l'identité l'offre, sur un canal qui a un bus
//! master, et pour toutes les tailles : un secteur seul prend 11 accès en PIO,
//! mais une chaîne `rep insw` peut en coûter plusieurs à un hyperviseur.
//!
//! En PIO, le disque et le pilote se passent les secteurs par blocs de
//! [`MAX_BLOCK_SECTORS`] au plus (READ MULTIPLE, WRITE MULTIPLE ; SET MULTIPLE
//! MODE à l'identification), un par un pour un disque qui ne sait pas le
//! faire : une lecture de l'état et une chaîne de mots par bloc. Un DMA qui
//! échoue est refait ainsi, et le disque y reste ([`AtaDrive::mode`]).
//!
//! Le DMA attend sa fin comme le PIO, en lisant l'état du contrôleur puis du
//! disque. Une interruption n'y gagnerait rien ici : l'appelant est à
//! DISPATCH_LEVEL sous le verrou du canal, il ne peut pas attendre un
//! événement ; il faudrait d'abord des demandes en file (les IRP d'Io).
//!
//! Chaque canal possède un KSpinLock partagé par tous ses disques et copies
//! d'AtaDrive. Il couvre la sélection, la commande, les données et l'attente
//! de fin, sans allocation ni rappel vers le système de fichiers. Le titulaire
//! reste à DISPATCH_LEVEL : il ne peut être préempté au milieu d'une commande.
//! Ordre des verrous : volume éventuel, puis canal ; jamais l'inverse.
//! Sous QEMU, le canal primaire tient l'ESP ; le disque système `C:` est le
//! maître du canal secondaire.
//!
//! Une commande de données qui échoue en PIO rend [`AtaError::Transfer`] :
//! le secteur que le pilote attendait, les registres du disque relus après
//! l'échec (son compte, son LBA, son état pendant 1 ms) et la commande de
//! données précédente du canal. [`TransferError::reading`] en tire ce qui
//! s'est passé, d'après le disque IDE de QEMU (docs/compat/m8-smp.md, la
//! lecture qui échoue sous WHPX). Rien de cela sur le chemin du succès, sinon
//! l'inscription de chaque commande comme la précédente du canal.
//!
//! [`probe`] et [`read_sector`] (le maître du canal secondaire) servent
//! l'ancien chargeur (`io_manager::open_game_file`) : ne pas les étendre.
//!
//! Pas encore : LBA 48 bits, interruptions, plus d'un disque à la fois sur un
//! canal, le DMA d'un contrôleur dont le firmware n'a choisi aucun mode (SET
//! FEATURES).

use core::fmt;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::sync::KSpinLock;

mod bus_master;
#[cfg(test)]
mod channel_tests;
#[cfg(test)]
mod dma_tests;
#[cfg(test)]
mod model;
mod packet;
#[cfg(test)]
mod packet_tests;
mod port;

use bus_master::DmaFault;
pub use bus_master::{BusMaster, Controller, DmaBlock, MAX_SECTORS};
pub use packet::PacketDrive;

/// Un canal IDE : ses registres de commande, puis son registre de contrôle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    base: u16,
    control: u16,
}

pub const PRIMARY: Channel = Channel { base: 0x1F0, control: 0x3F6 };
pub const SECONDARY: Channel = Channel { base: 0x170, control: 0x376 };

// Lock the hardware channel, not an AtaDrive/AtaDisk instance: master and
// slave share registers, and copies/independent probes must share ownership.
static PRIMARY_COMMAND: KSpinLock<State> = KSpinLock::new(State::new());
static SECONDARY_COMMAND: KSpinLock<State> = KSpinLock::new(State::new());

/// What a channel's lock protects, with its registers.
struct State {
    /// Its bus master, with its table and its buffer ([`Channel::attach`]).
    master: Option<BusMaster>,
    /// How its master and its slave transfer their sectors.
    modes: [Mode; 2],
    /// Its master and its slave were reset with it ([`AtaDrive::recover`]), which
    /// a CD drive has still to say ([`PacketDrive`]).
    reset: [bool; 2],
}

impl State {
    const fn new() -> Self {
        Self { master: None, modes: [Mode::Pio(PioReason::NotIdentified); 2], reset: [false; 2] }
    }
}

// The last data command issued on each channel ([`Issued::pack`]), written
// under the channel's lock: what a failure says came before it.
static PRIMARY_PREVIOUS: AtomicU64 = AtomicU64::new(0);
static SECONDARY_PREVIOUS: AtomicU64 = AtomicU64::new(0);

// The sectors of a block of READ and WRITE MULTIPLE for each channel's master
// and slave, as SET MULTIPLE MODE left them ([`AtaDrive::identify`]); 0: not
// set, the drive takes sectors one by one.
static PRIMARY_BLOCKS: [AtomicU8; 2] = [AtomicU8::new(0), AtomicU8::new(0)];
static SECONDARY_BLOCKS: [AtomicU8; 2] = [AtomicU8::new(0), AtomicU8::new(0)];

impl Channel {
    fn state(self) -> &'static KSpinLock<State> {
        match self {
            PRIMARY => &PRIMARY_COMMAND,
            SECONDARY => &SECONDARY_COMMAND,
            _ => unreachable!("only the two legacy IDE channels can be constructed"),
        }
    }

    /// Donne au canal son bus master : les disques qu'il identifie ensuite
    /// peuvent transférer par DMA.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn attach(self, mut master: BusMaster) {
        let mut state = self.state().lock();
        master.take_over();
        state.master = Some(master);
    }

    fn previous(self) -> &'static AtomicU64 {
        match self {
            PRIMARY => &PRIMARY_PREVIOUS,
            SECONDARY => &SECONDARY_PREVIOUS,
            _ => unreachable!("only the two legacy IDE channels can be constructed"),
        }
    }

    fn blocks(self) -> &'static [AtomicU8; 2] {
        match self {
            PRIMARY => &PRIMARY_BLOCKS,
            SECONDARY => &SECONDARY_BLOCKS,
            _ => unreachable!("only the two legacy IDE channels can be constructed"),
        }
    }
}

/// Comment les secteurs d'un disque passent ([`AtaDrive::identify`] le
/// choisit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Le contrôleur les lit et les écrit en mémoire (READ DMA, WRITE DMA).
    Dma,
    /// Le processeur les passe par le registre de données, et pourquoi.
    Pio(PioReason),
}

/// Pourquoi un disque reste en PIO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PioReason {
    /// Pas encore identifié.
    NotIdentified,
    /// Son canal n'a pas de bus master ([`Channel::attach`]).
    NoBusMaster,
    /// Son identité n'offre pas de DMA, ou aucun mode n'en est choisi.
    NotOffered,
    /// Un transfert en DMA a échoué là où le PIO a réussi.
    Failed,
}

impl Mode {
    /// Le mode d'un disque d'identité `identity`, sur un canal avec ou sans
    /// `bus_master`. Le DMA demande que le disque le sache (mot 49, bit 8) et
    /// qu'un mode en soit choisi, par lui ou par le firmware : Ultra DMA (mot
    /// 88, bits 8 à 14, si le bit 2 du mot 53 le dit valable) ou multiword (mot
    /// 63, bits 8 à 10).
    fn choose(bus_master: bool, identity: &[u16; 256]) -> Self {
        let ultra = if identity[53] & 1 << 2 != 0 { identity[88] & 0x7F00 } else { 0 };
        let multiword = identity[63] & 0x0700;
        if !bus_master {
            Self::Pio(PioReason::NoBusMaster)
        } else if identity[49] & 1 << 8 == 0 || ultra | multiword == 0 {
            Self::Pio(PioReason::NotOffered)
        } else {
            Self::Dma
        }
    }
}

/// Pour le journal du démarrage : « DMA », « PIO (no bus master IDE) ».
impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Dma => "DMA",
            Mode::Pio(PioReason::NotIdentified) => "PIO (drive not identified)",
            Mode::Pio(PioReason::NoBusMaster) => "PIO (no bus master IDE)",
            Mode::Pio(PioReason::NotOffered) => "PIO (no DMA mode in the drive's identity)",
            Mode::Pio(PioReason::Failed) => "PIO (a DMA transfer failed)",
        })
    }
}

/// Une commande READ DMA ou WRITE DMA qui a échoué, et pourquoi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DmaFailure {
    issued: Issued,
    fault: DmaFault,
}

impl fmt::Display for DmaFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.issued, self.fault)
    }
}

/// Les données d'une commande : un tampon à remplir, ou des secteurs à écrire.
enum Data<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

impl Data<'_> {
    fn len(&self) -> usize {
        match self {
            Data::Read(out) => out.len(),
            Data::Write(data) => data.len(),
        }
    }
}

/// Un disque d'un canal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtaDrive {
    channel: Channel,
    slave: bool,
}

/// Sa place, pour le journal : « secondary master ».
impl core::fmt::Display for AtaDrive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let channel = if self.channel == PRIMARY { "primary" } else { "secondary" };
        write!(f, "{channel} {}", if self.slave { "slave" } else { "master" })
    }
}

/// Pourquoi une commande échoue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaError {
    /// Pas de disque ATA à cette place.
    NoDevice,
    /// Le disque ne répond pas ; son état.
    Timeout(u8),
    /// Le disque signale une erreur : son état et son registre d'erreur.
    Device(u8, u8),
    /// Au-delà de 28 bits de LBA, ou plus de 256 secteurs, ou un tampon qui
    /// n'est pas fait de secteurs.
    OutOfRange,
    /// Une commande READ SECTORS ou WRITE SECTORS arrêtée en route, avec ce
    /// que le disque en dit.
    Transfer(TransferError),
}

/// Ce qui arrête une commande de données.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Le disque est resté occupé (BSY) tout le délai : son dernier état.
    Busy(u8),
    /// Le disque signale une erreur (ERR ou DF) : son état et son registre
    /// d'erreur.
    Error(u8, u8),
    /// Le disque est prêt, sans erreur, mais n'offre pas de données (pas de
    /// DRQ) : son état et son registre d'erreur.
    NoData(u8, u8),
}

impl Cause {
    /// L'état du disque qui a arrêté la commande.
    pub fn status(self) -> u8 {
        match self {
            Cause::Busy(status) | Cause::Error(status, _) | Cause::NoData(status, _) => status,
        }
    }
}

/// Comme les autres erreurs dans le journal d'Io : « timeout (status 0xD0) »,
/// « device error (status 0x50, error 0x00) ».
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Cause::Busy(status) => write!(f, "timeout (status {status:#04X})"),
            Cause::Error(status, error) | Cause::NoData(status, error) => {
                write!(f, "device error (status {status:#04X}, error {error:#04X})")
            }
        }
    }
}

/// Une commande READ SECTORS ou WRITE SECTORS lancée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issued {
    /// L'octet de commande.
    pub command: u8,
    /// Son premier LBA (28 bits).
    pub lba: u32,
    /// Son nombre de secteurs, de 1 à 256.
    pub sectors: u16,
}

const PACKED_VALID: u64 = 1 << 63;

impl Issued {
    /// Le LBA qui suit son dernier secteur, sur 28 bits comme le disque le
    /// tient.
    fn end(self) -> u32 {
        (self.lba + u32::from(self.sectors)) & LBA28_MASK
    }

    /// En un mot : LBA aux bits 0 à 27, secteurs aux bits 28 à 36, commande
    /// aux bits 40 à 47, le bit 63 pour dire qu'il y en a une.
    fn pack(self) -> u64 {
        PACKED_VALID | u64::from(self.command) << 40 | u64::from(self.sectors) << 28 | u64::from(self.lba & LBA28_MASK)
    }

    fn unpack(word: u64) -> Option<Self> {
        (word & PACKED_VALID != 0).then_some(Self {
            command: (word >> 40) as u8,
            lba: word as u32 & LBA28_MASK,
            sectors: (word >> 28) as u16 & 0x1FF,
        })
    }
}

/// « READ SECTORS at LBA 196151, 128 sectors ».
impl fmt::Display for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.command {
            COMMAND_READ_SECTORS => f.write_str("READ SECTORS")?,
            COMMAND_WRITE_SECTORS => f.write_str("WRITE SECTORS")?,
            COMMAND_READ_MULTIPLE => f.write_str("READ MULTIPLE")?,
            COMMAND_WRITE_MULTIPLE => f.write_str("WRITE MULTIPLE")?,
            COMMAND_READ_DMA => f.write_str("READ DMA")?,
            COMMAND_WRITE_DMA => f.write_str("WRITE DMA")?,
            command => write!(f, "command {command:#04X}")?,
        }
        let plural = if self.sectors == 1 { "" } else { "s" };
        write!(f, " at LBA {}, {} sector{plural}", self.lba, self.sectors)
    }
}

/// Une commande de données arrêtée avant sa fin, et ce que le disque en dit :
/// le chemin d'erreur seul la remplit ([`AtaDrive::read_sectors`],
/// [`AtaDrive::write_sectors`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferError {
    /// La commande.
    pub issued: Issued,
    /// Les secteurs que le pilote a transférés, par blocs entiers :
    /// l'attente qui a échoué précédait le suivant (`issued.sectors` :
    /// l'attente de la fin).
    pub done: u16,
    /// Ce qui l'a arrêtée.
    pub cause: Cause,
    /// Le registre de compte du disque, lu après l'échec.
    pub count: u8,
    /// Le LBA de 28 bits du disque, lu après l'échec.
    pub drive_lba: u32,
    /// L'état du disque relu ensuite, toutes les 125 µs pendant 1 ms.
    pub later: [u8; 8],
    /// La commande de données lancée avant elle sur ce canal, s'il y en a eu.
    pub previous: Option<Issued>,
}

/// Ce que les registres d'un disque disent d'une commande arrêtée
/// ([`TransferError::reading`]), lus comme le disque IDE de QEMU 11.1 les
/// tient (`hw/ide/core.c`) : il avance son LBA et décompte ses secteurs à
/// chaque bloc (un secteur sans MULTIPLE) ; une commande finie laisse le compte à 0, le LBA après son
/// dernier secteur et l'état 0x50 (DRDY, DSC) ; une commande écrite pendant
/// que DRQ est levé est ignorée, ses registres aussi. Un vrai disque peut les
/// tenir autrement (ATA ne les définit qu'après une erreur) : le journal
/// donne aussi leurs valeurs.
///
/// Un mot de données perdu entre le disque et le pilote (moins d'un secteur)
/// ne fait pas échouer la commande : les mots qui manquent au pilote à la fin
/// se lisent 0. Seul un secteur entier se voit, [`Reading::DriveAhead`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Le disque est resté occupé.
    StillBusy,
    /// Le disque signale une erreur ; son LBA dit où (ATA).
    DriveError,
    /// DRQ est venu après la lecture de l'état : le disque n'était pas encore
    /// prêt quand le pilote a lu son état.
    LateData,
    /// Le disque a fini la commande, ce nombre de secteurs avant le pilote :
    /// des données sont passées que le pilote n'a pas comptées (une chaîne
    /// `rep insw` rejouée, par exemple, en ferait un).
    DriveAhead(u16),
    /// Le disque a fini au secteur où en est le pilote : il comptait moins de
    /// secteurs.
    ShortCount,
    /// Les registres du disque sont ceux de la fin de la commande précédente :
    /// celle-ci a été ignorée (le disque avait DRQ levé), et le pilote a lu la
    /// fin de la précédente à sa place.
    PreviousCommand,
    /// Les registres du disque ne disent rien de cette commande.
    Unexplained,
}

impl fmt::Display for Reading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Reading::StillBusy => f.write_str("the drive still busy"),
            Reading::DriveError => f.write_str("the drive reports an error"),
            Reading::LateData => f.write_str("DRQ came after the status read: the drive was not ready yet"),
            Reading::DriveAhead(sectors) => {
                let plural = if sectors == 1 { "" } else { "s" };
                write!(
                    f,
                    "the drive finished {sectors} sector{plural} ahead of the driver: data passed that the driver did not count"
                )
            }
            Reading::ShortCount => f.write_str("the drive finished where the driver is: it counted fewer sectors"),
            Reading::PreviousCommand => f.write_str(
                "the drive's registers end the previous command: this one was ignored (DRQ still set), and the driver \
                 read the end of the previous one instead",
            ),
            Reading::Unexplained => f.write_str("the drive's registers do not match this command"),
        }
    }
}

impl TransferError {
    /// Ce que disent les registres du disque ([`Reading`]).
    pub fn reading(&self) -> Reading {
        match self.cause {
            Cause::Busy(_) => return Reading::StillBusy,
            Cause::Error(..) => return Reading::DriveError,
            Cause::NoData(..) => {}
        }
        if self.later.iter().any(|&status| status & (STATUS_BSY | STATUS_DRQ) == STATUS_DRQ) {
            return Reading::LateData;
        }
        if self.count != 0 {
            return Reading::Unexplained;
        }
        let at = |sectors: u16| (self.issued.lba + u32::from(sectors)) & LBA28_MASK;
        if self.drive_lba == self.issued.end() && self.done < self.issued.sectors {
            Reading::DriveAhead(self.issued.sectors - self.done)
        } else if self.drive_lba == at(self.done) {
            Reading::ShortCount
        } else if self.previous.is_some_and(|previous| self.drive_lba == previous.end()) {
            Reading::PreviousCommand
        } else {
            Reading::Unexplained
        }
    }
}

/// « device error (status 0x50, error 0x00) waiting for sector 127; the
/// drive: count 0, LBA 196407 (start + 128), status then 50 50 50 50 50 50 50
/// 50; previous: READ SECTORS at LBA 196151, 128 sectors: » et sa lecture.
impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cause)?;
        if self.done < self.issued.sectors {
            write!(f, " waiting for sector {}", self.done)?;
        } else {
            f.write_str(" waiting for the end")?;
        }
        let offset = i64::from(self.drive_lba) - i64::from(self.issued.lba);
        write!(f, "; the drive: count {}, LBA {} (start {offset:+}), status then", self.count, self.drive_lba)?;
        for status in self.later {
            write!(f, " {status:02X}")?;
        }
        match self.previous {
            Some(previous) => write!(f, "; previous: {previous}")?,
            None => f.write_str("; no previous command")?,
        }
        write!(f, ": {}", self.reading())
    }
}

const SECTOR: usize = 512;
/// Le dernier secteur qu'atteint le LBA 28 bits, plus un.
const LBA28_LIMIT: u64 = 1 << 28;
const LBA28_MASK: u32 = (1 << 28) - 1;

/// Les lectures du compteur de performance sans qu'il avance qui finissent une
/// pause : un compteur figé (sans TSC, interruptions masquées) ne retient pas
/// le pilote.
const PAUSE_READS: u32 = 100_000;

/// Le temps, en nanosecondes, qu'un disque peut mettre à répondre à son choix
/// ou à lever BSY pour une commande (ATA) : son état ne se lit pas avant.
const SETTLE_NS: u64 = 400;

/// La fréquence du compteur de performance sans TSC : il est alors le temps
/// d'interruption, qui avance par millisecondes.
const COARSE_CLOCK: u64 = 10_000_000;

const STATUS_ERR: u8 = 0x01;
const STATUS_DRQ: u8 = 0x08;
const STATUS_DF: u8 = 0x20;
const STATUS_BSY: u8 = 0x80;

const COMMAND_READ_SECTORS: u8 = 0x20;
const COMMAND_WRITE_SECTORS: u8 = 0x30;
const COMMAND_READ_MULTIPLE: u8 = 0xC4;
const COMMAND_WRITE_MULTIPLE: u8 = 0xC5;
const COMMAND_SET_MULTIPLE_MODE: u8 = 0xC6;
const COMMAND_READ_DMA: u8 = 0xC8;
const COMMAND_WRITE_DMA: u8 = 0xCA;
const COMMAND_FLUSH_CACHE: u8 = 0xE7;
const COMMAND_IDENTIFY: u8 = 0xEC;

/// Le registre de contrôle : nIEN, pas d'interruption.
const CONTROL_NIEN: u8 = 0x02;
/// Le registre de contrôle : SRST, les deux disques du canal se
/// réinitialisent.
const CONTROL_SRST: u8 = 0x04;

/// Le plus de secteurs d'un bloc de READ et WRITE MULTIPLE : 8 Kio d'une
/// traite. C'est ce que QEMU offre ; VirtualBox va à 128.
pub const MAX_BLOCK_SECTORS: usize = 16;

/// Les secteurs d'un bloc de READ et WRITE MULTIPLE pour un disque dont
/// l'identité donne `most`, le plus qu'il sait faire (l'octet bas du mot 47) :
/// une puissance de deux, comme ATA le veut, [`MAX_BLOCK_SECTORS`] au plus ;
/// 0 si un bloc n'aurait qu'un secteur.
fn block_for(most: u8) -> u8 {
    match most {
        0 | 1 => 0,
        most => (1 << most.ilog2()).min(MAX_BLOCK_SECTORS as u8),
    }
}

/// La commande qui transfère `sectors` secteurs avec un disque à blocs de
/// `block` secteurs (0 : sans), et les secteurs entre deux attentes de DRQ :
/// `multiple`, un bloc ; `single`, un secteur, pour un disque sans blocs, ou un
/// secteur seul.
fn data_command(sectors: usize, block: u8, single: u8, multiple: u8) -> (u8, usize) {
    if block > 1 && sectors > 1 {
        (multiple, usize::from(block))
    } else {
        (single, 1)
    }
}

/// Le temps qu'on attend au plus un disque occupé (BSY), en millisecondes :
/// avant une commande, pour chaque secteur, et à la fin d'une commande. Une
/// borne de temps, lue au compteur de performance (le TSC) : l'ancienne borne
/// de dix millions de lectures de l'état visait 10 s sur une machine réelle,
/// où une lecture d'un port prend une microseconde, mais sous TCG une lecture
/// en prend 0,12 : la borne tombait à 1,2 s (docs/compat/m8-timers.md).
const READY_TIMEOUT_MS: u64 = 10_000;

/// Le temps qu'on attend au plus la fin de FLUSH CACHE, en millisecondes.
/// Le disque écrit alors tout son cache : la commande « peut prendre plus de
/// 30 secondes », dit l'`atapi` de ReactOS 0.4.16 (AtaReqScsiSynchronizeCache,
/// `drivers/storage/ide/atapi/satl.c`), et le vidage d'une image par QEMU, un
/// `fsync` de l'hôte, a dépassé 1,2 s en CI sur un hôte chargé.
const FLUSH_TIMEOUT_MS: u64 = 30_000;

/// Les lectures de l'état sans que le compteur de performance avance après
/// lesquelles une attente cesse : sans le TSC, le compteur est le temps
/// d'interruption, figé si les interruptions sont masquées.
pub(crate) const FROZEN_CLOCK_READS: u32 = 10_000_000;

/// La fin d'une attente : `limit` tops d'une horloge depuis son début, ou
/// `frozen_reads` lectures de suite où elle n'avance pas. Aussi celle des
/// pilotes de `drivers/storage` ([`crate::disk::wait_for`]).
pub(crate) struct Deadline {
    start: u64,
    limit: u64,
    last: u64,
    frozen: u32,
    frozen_reads: u32,
}

impl Deadline {
    pub(crate) fn new(start: u64, limit: u64, frozen_reads: u32) -> Self {
        Self { start, limit, last: start, frozen: 0, frozen_reads }
    }

    /// L'attente doit finir : l'horloge dit `now`.
    pub(crate) fn passed(&mut self, now: u64) -> bool {
        self.frozen = if now == self.last { self.frozen + 1 } else { 0 };
        self.last = now;
        now.wrapping_sub(self.start) >= self.limit || self.frozen >= self.frozen_reads
    }
}

/// Lit l'état par `status` jusqu'à ce que BSY tombe : `Ok(état)`, ou
/// `Err(dernier état)` une fois `limit` tops de `clock` passés depuis le début,
/// ou après [`FROZEN_CLOCK_READS`] lectures sans que `clock` change.
fn poll_not_busy(mut status: impl FnMut() -> u8, mut clock: impl FnMut() -> u64, limit: u64) -> Result<u8, u8> {
    let mut deadline = Deadline::new(clock(), limit, FROZEN_CLOCK_READS);
    loop {
        let state = status();
        if state & STATUS_BSY == 0 {
            return Ok(state);
        }
        if deadline.passed(clock()) {
            return Err(state);
        }
        core::hint::spin_loop();
    }
}

/// Attend `nanoseconds` au compteur de performance, sans accès aux ports.
fn pause(nanoseconds: u64) {
    let (start, frequency) = port::clock();
    let ticks = (frequency * nanoseconds).div_ceil(1_000_000_000);
    let mut deadline = Deadline::new(start, ticks, PAUSE_READS);
    while !deadline.passed(port::clock().0) {
        core::hint::spin_loop();
    }
}

impl AtaDrive {
    /// Le disque maître (ou esclave) du canal `channel`.
    pub const fn new(channel: Channel, slave: bool) -> Self {
        Self { channel, slave }
    }

    fn outb(&self, offset: u16, value: u8) {
        // SAFETY: a register of this IDE channel, which only this driver
        // programs; every command entry point holds the shared channel lock.
        unsafe { port::outb(self.channel.base + offset, value) }
    }

    fn inb(&self, offset: u16) -> u8 {
        // SAFETY: as in `outb`; reading a register has no other effect than
        // the ones ATA gives it (the status read acknowledges an interrupt,
        // and interrupts are off).
        unsafe { port::inb(self.channel.base + offset) }
    }

    /// Lit un bloc (des secteurs entiers) du registre de données : tous ses
    /// mots en un seul `rep insw`. Un hyperviseur traite la chaîne en une
    /// sortie de VM, ou quelques-unes, là où un `in` par mot en fait 256 par
    /// secteur (VirtualBox lisait `C:` à quelques Kio/s).
    fn read_data(&self, block: &mut [u8]) {
        debug_assert!(block.len().is_multiple_of(SECTOR));
        // SAFETY: the drive offers the block's words (DRQ, checked by the
        // caller), under the channel's lock.
        unsafe { port::insw(self.channel.base, block) }
    }

    /// Écrit un bloc (des secteurs entiers) dans le registre de données : tous
    /// ses mots en un seul `rep outsw` (voir [`read_data`](Self::read_data)).
    fn write_data(&self, block: &[u8]) {
        debug_assert!(block.len().is_multiple_of(SECTOR));
        // SAFETY: the drive takes the block's words (DRQ, checked by the
        // caller), under the channel's lock.
        unsafe { port::outsw(self.channel.base, block) }
    }

    /// L'état, sans effet de bord (registre d'état alternatif).
    fn alternate_status(&self) -> u8 {
        // SAFETY: as in `inb`.
        unsafe { port::inb(self.channel.control) }
    }

    /// The control register: no interrupt from the drives (nIEN), and `more`.
    fn control(&self, more: u8) {
        // SAFETY: as in `outb`: the control register of this channel.
        unsafe { port::outb(self.channel.control, CONTROL_NIEN | more) }
    }

    /// Choisit ce disque, avec les bits 24 à 27 du LBA, et attend 400 ns.
    fn select(&self, lba_high: u8) {
        self.outb(6, 0xE0 | (u8::from(self.slave) << 4) | (lba_high & 0x0F));
        self.settle();
    }

    /// Écrit la commande `command` et attend 400 ns : l'état lu ensuite est
    /// celui de cette commande.
    fn issue(&self, command: u8) {
        self.outb(7, command);
        self.settle();
    }

    /// Attend [`SETTLE_NS`] au compteur de performance : un accès à un port
    /// arrête un processeur virtuel, et l'attente d'usage en fait quatre. Ce
    /// sont eux qui la font sans TSC (100 ns au moins par lecture).
    fn settle(&self) {
        if port::clock().1 > COARSE_CLOCK {
            pause(SETTLE_NS);
        } else {
            for _ in 0..4 {
                self.alternate_status();
            }
        }
    }

    /// Attend que le disque ne soit plus occupé, [`READY_TIMEOUT_MS`] au plus ;
    /// rend son état.
    fn wait_ready(&self) -> Result<u8, AtaError> {
        self.wait_ready_within(READY_TIMEOUT_MS)
    }

    /// Attend que le disque ne soit plus occupé, `timeout_ms` au plus ; rend
    /// son état, une erreur s'il dit que sa commande a échoué.
    fn wait_ready_within(&self, timeout_ms: u64) -> Result<u8, AtaError> {
        match self.wait_not_busy(timeout_ms)? {
            status if status & (STATUS_ERR | STATUS_DF) != 0 => Err(AtaError::Device(status, self.inb(1))),
            status => Ok(status),
        }
    }

    /// Attend que le disque ne soit plus occupé, `timeout_ms` au plus ; rend
    /// son état, quel qu'il soit. C'est l'attente d'avant une commande : ERR et
    /// DF disent alors comment la précédente a fini (le disque les garde
    /// jusqu'à la suivante), pas qu'il refuse celle-ci.
    fn wait_not_busy(&self, timeout_ms: u64) -> Result<u8, AtaError> {
        let (_, frequency) = port::clock();
        let limit = frequency.saturating_mul(timeout_ms) / 1000;
        poll_not_busy(|| self.alternate_status(), || port::clock().0, limit).map_err(AtaError::Timeout)
    }

    /// Attend que le disque demande des données (DRQ).
    fn wait_data(&self) -> Result<(), AtaError> {
        let status = self.wait_ready()?;
        if status & STATUS_DRQ == 0 {
            return Err(AtaError::Device(status, self.inb(1)));
        }
        Ok(())
    }

    /// Lance la commande `command` sur `count` secteurs depuis `lba` ; rend
    /// la commande lancée et la commande de données qui la précédait sur le
    /// canal. Les secteurs sont de ceux que le LBA 28 bits atteint, 256 au plus
    /// ([`transfer`](Self::transfer)).
    fn command(&self, command: u8, lba: u64, count: usize) -> Result<(Issued, Option<Issued>), AtaError> {
        let issued = Issued { command, lba: lba as u32, sectors: count as u16 };
        self.control(0);
        self.select((lba >> 24) as u8);
        self.wait_not_busy(READY_TIMEOUT_MS)?;
        self.outb(2, count as u8); // 256 is written as 0
        self.outb(3, lba as u8);
        self.outb(4, (lba >> 8) as u8);
        self.outb(5, (lba >> 16) as u8);
        self.issue(command);
        let previous = self.channel.previous().swap(issued.pack(), Ordering::Relaxed);
        Ok((issued, Issued::unpack(previous)))
    }

    /// `error`, rendue en attendant le secteur `done` de `issued` (ou sa fin),
    /// avec ce que le disque dit alors : son compte, son LBA, son état relu
    /// 8 fois en 1 ms. Le chemin d'erreur seul ; les erreurs d'avant la
    /// commande passent telles quelles.
    fn stopped(&self, issued: Issued, previous: Option<Issued>, done: usize, error: AtaError) -> AtaError {
        let cause = match error {
            AtaError::Timeout(status) => Cause::Busy(status),
            AtaError::Device(status, error) if status & (STATUS_ERR | STATUS_DF) != 0 => Cause::Error(status, error),
            AtaError::Device(status, error) => Cause::NoData(status, error),
            other => return other,
        };
        let count = self.inb(2);
        let drive_lba = u32::from(self.inb(3))
            | u32::from(self.inb(4)) << 8
            | u32::from(self.inb(5)) << 16
            | (u32::from(self.inb(6)) & 0x0F) << 24;
        let mut later = [0u8; 8];
        for state in &mut later {
            pause(125_000);
            *state = self.alternate_status();
        }
        AtaError::Transfer(TransferError { issued, done: done as u16, cause, count, drive_lba, later, previous })
    }

    /// Les secteurs que le disque et le pilote se passent d'une traite :
    /// ceux d'un bloc de READ et WRITE MULTIPLE, 1 sans eux (ou avant
    /// [`identify`](Self::identify)).
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn block_sectors(&self) -> u8 {
        self.block().load(Ordering::Relaxed).max(1)
    }

    /// Comment ses secteurs passent, selon [`identify`](Self::identify) et les
    /// transferts faits depuis.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn mode(&self) -> Mode {
        self.channel.state().lock().modes[usize::from(self.slave)]
    }

    fn block(&self) -> &'static AtomicU8 {
        &self.channel.blocks()[usize::from(self.slave)]
    }

    /// SET MULTIPLE MODE : des blocs de `block` secteurs. Un disque qui le
    /// refuse garde les commandes d'un secteur à la fois. Sous le verrou du
    /// canal, le disque choisi et prêt.
    fn set_block(&self, block: u8) {
        self.block().store(0, Ordering::Relaxed);
        if block > 1 {
            self.outb(2, block);
            self.issue(COMMAND_SET_MULTIPLE_MODE);
            if self.wait_ready().is_ok() {
                self.block().store(block, Ordering::Relaxed);
            }
        }
    }

    /// IDENTIFY DEVICE : le nombre de secteurs du disque ; les erreurs et les effets
    /// de [`identity`](Self::identity).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active).
    pub fn identify(&self) -> Result<u64, AtaError> {
        self.identity().map(|words| identified_sectors(&words))
    }

    /// IDENTIFY DEVICE : ce que le disque dit de lui-même ; `NoDevice` sans
    /// disque ATA à cette place (bus flottant, ou disque ATAPI). Règle aussi
    /// les blocs de READ et WRITE MULTIPLE
    /// ([`block_sectors`](Self::block_sectors)) et choisit entre DMA et PIO
    /// ([`mode`](Self::mode)) ; un disque dont le DMA a échoué reste en PIO.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active).
    pub fn identity(&self) -> Result<[u16; 256], AtaError> {
        let mut state = self.channel.state().lock();
        self.control(0);
        self.select(0);
        if self.alternate_status() == 0xFF {
            return Err(AtaError::NoDevice); // floating bus
        }
        for register in 2..=5 {
            self.outb(register, 0);
        }
        self.issue(COMMAND_IDENTIFY);
        if self.inb(7) == 0 {
            return Err(AtaError::NoDevice);
        }
        let status = match self.wait_ready() {
            Ok(status) => status,
            // ATAPI aborts IDENTIFY DEVICE, and says so in LBA mid and high.
            Err(AtaError::Device(..)) => return Err(AtaError::NoDevice),
            Err(error) => return Err(error),
        };
        if self.inb(4) != 0 || self.inb(5) != 0 || status & STATUS_DRQ == 0 {
            return Err(AtaError::NoDevice);
        }
        let mut identity = [0u8; SECTOR];
        self.read_data(&mut identity);
        let words: [u16; 256] = core::array::from_fn(|i| u16::from_le_bytes([identity[2 * i], identity[2 * i + 1]]));
        self.wait_ready()?;
        self.set_block(block_for(words[47] as u8));
        let slot = usize::from(self.slave);
        if state.modes[slot] != Mode::Pio(PioReason::Failed) {
            state.modes[slot] = Mode::choose(state.master.is_some(), &words);
        }
        Ok(words)
    }

    /// Lit `out.len() / 512` secteurs (256 au plus) depuis `lba`.
    /// Le tampon doit résider en mémoire pendant toute la commande. Arrêtée en
    /// route, la commande rend [`AtaError::Transfer`].
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active ; plus longue sur une erreur : 1 ms,
    /// et la même lecture en PIO après un DMA qui échoue).
    pub fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), AtaError> {
        self.transfer(lba, Data::Read(out))
    }

    /// Écrit les `data.len() / 512` secteurs de `data` (256 au plus) depuis
    /// `lba`. Ils peuvent rester dans le cache du disque jusqu'à [`flush`].
    /// Le tampon doit résider en mémoire pendant toute la commande. Arrêtée en
    /// route, la commande rend [`AtaError::Transfer`].
    ///
    /// [`flush`]: Self::flush
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active ; plus longue sur une erreur : 1 ms,
    /// et la même écriture en PIO après un DMA qui échoue).
    pub fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), AtaError> {
        self.transfer(lba, Data::Write(data))
    }

    /// Transfère `data` depuis `lba`, en DMA si le disque y est, sinon en PIO.
    ///
    /// Un DMA qui échoue est refait en PIO sous le même verrou : aucune autre
    /// commande ne passe entre les deux, l'ordre des écritures est celui des
    /// appels. Si le PIO se heurte aussi à une erreur du disque, c'est le
    /// support (un secteur illisible) : l'erreur est celle du PIO, qui dit quel
    /// secteur, et le disque garde le DMA. Sinon il passe en PIO pour de bon,
    /// et le journal dit pourquoi.
    fn transfer(&self, lba: u64, mut data: Data<'_>) -> Result<(), AtaError> {
        let sectors = data.len() / SECTOR;
        if !data.len().is_multiple_of(SECTOR)
            || !(1..=MAX_SECTORS).contains(&sectors)
            || lba.checked_add(sectors as u64).is_none_or(|end| end > LBA28_LIMIT)
        {
            return Err(AtaError::OutOfRange);
        }
        let mut state = self.channel.state().lock();
        let slot = usize::from(self.slave);
        let dma = state.modes[slot] == Mode::Dma;
        let Some(master) = state.master.as_mut().filter(|_| dma) else { return self.pio(lba, &mut data) };
        let Some(failure) = self.dma(master, lba, &mut data)? else { return Ok(()) };
        self.recover(&mut state);
        let result = self.pio(lba, &mut data);
        let by_pio = matches!(result, Err(AtaError::Transfer(TransferError { cause: Cause::Error(..), .. })));
        if by_pio && matches!(failure.fault, DmaFault::Drive(..)) {
            return result;
        }
        state.modes[slot] = Mode::Pio(PioReason::Failed);
        drop(state);
        log::warn!("[ata] {self}: {failure}: these sectors by PIO, and the next ones");
        result
    }

    /// Transfère `data` depuis `lba` par le bus master du canal : READ DMA ou
    /// WRITE DMA. `Some` : le transfert a commencé et échoué. Une erreur
    /// d'avant la commande (le disque toujours occupé) passe telle quelle.
    /// Sous le verrou du canal.
    fn dma(&self, master: &mut BusMaster, lba: u64, data: &mut Data<'_>) -> Result<Option<DmaFailure>, AtaError> {
        let (command, to_memory) = match data {
            Data::Read(_) => (COMMAND_READ_DMA, true),
            Data::Write(data) => {
                master.fill(data);
                (COMMAND_WRITE_DMA, false)
            }
        };
        master.prepare(to_memory, data.len());
        let (issued, _) = self.command(command, lba, data.len() / SECTOR)?;
        master.start(to_memory);
        let end = self.wait_dma(master);
        master.stop();
        if let Err(fault) = end {
            return Ok(Some(DmaFailure { issued, fault }));
        }
        if let Data::Read(out) = data {
            master.take(out);
        }
        Ok(None)
    }

    /// Attend la fin du transfert de `master`, [`READY_TIMEOUT_MS`] au plus.
    fn wait_dma(&self, master: &BusMaster) -> Result<(), DmaFault> {
        let (start, frequency) = port::clock();
        let mut deadline = Deadline::new(start, frequency.saturating_mul(READY_TIMEOUT_MS) / 1000, FROZEN_CLOCK_READS);
        loop {
            if let Some(end) = master.look(|| self.alternate_status(), || self.inb(1)) {
                return end;
            }
            if deadline.passed(port::clock().0) {
                return Err(master.timeout(self.alternate_status()));
            }
            core::hint::spin_loop();
        }
    }

    /// Rend le disque capable d'une commande après un DMA qui a échoué. S'il
    /// attend encore son transfert (BSY ou DRQ), il ignore toute commande : le
    /// canal se réinitialise (SRST, tenu 5 us, puis 2 ms avant de lire l'état :
    /// ATA). Ses deux disques y perdent leurs blocs ; celui-ci retrouve les
    /// siens, l'autre passe ses secteurs un par un en PIO jusqu'à sa prochaine
    /// identification. Un lecteur de CD y perd ce qu'il avait à dire de son
    /// disque : `state`, celui du canal, le retient.
    fn recover(&self, state: &mut State) {
        if self.alternate_status() & (STATUS_BSY | STATUS_DRQ) == 0 {
            return;
        }
        state.reset = [true; 2];
        self.control(CONTROL_SRST);
        pause(5_000);
        self.control(0);
        pause(2_000_000);
        let block = self.block().load(Ordering::Relaxed);
        for block in self.channel.blocks() {
            block.store(0, Ordering::Relaxed);
        }
        self.select(0);
        if self.wait_not_busy(READY_TIMEOUT_MS).is_ok() {
            self.set_block(block);
        }
    }

    /// Transfère `data` depuis `lba` par le registre de données, par blocs si
    /// le disque en a. Sous le verrou du canal.
    fn pio(&self, lba: u64, data: &mut Data<'_>) -> Result<(), AtaError> {
        let sectors = data.len() / SECTOR;
        let (single, multiple) = match data {
            Data::Read(_) => (COMMAND_READ_SECTORS, COMMAND_READ_MULTIPLE),
            Data::Write(_) => (COMMAND_WRITE_SECTORS, COMMAND_WRITE_MULTIPLE),
        };
        let (command, step) = data_command(sectors, self.block().load(Ordering::Relaxed), single, multiple);
        let (issued, previous) = self.command(command, lba, sectors)?;
        for done in (0..sectors).step_by(step) {
            self.wait_data().map_err(|error| self.stopped(issued, previous, done, error))?;
            let block = done * SECTOR..(done + step).min(sectors) * SECTOR;
            match data {
                Data::Read(out) => self.read_data(&mut out[block]),
                Data::Write(data) => self.write_data(&data[block]),
            }
        }
        self.wait_ready().map(drop).map_err(|error| self.stopped(issued, previous, sectors, error))
    }

    /// FLUSH CACHE : ce qui est écrit atteint le support. Le disque a
    /// [`FLUSH_TIMEOUT_MS`] pour finir.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active, sous le verrou du canal : jusqu'à
    /// 30 s si le disque tarde).
    pub fn flush(&self) -> Result<(), AtaError> {
        let _command = self.channel.state().lock();
        self.control(0);
        self.select(0);
        self.wait_not_busy(READY_TIMEOUT_MS)?;
        self.issue(COMMAND_FLUSH_CACHE);
        self.wait_ready_within(FLUSH_TIMEOUT_MS).map(drop)
    }
}

/// Le nombre de secteurs que dit l'identité `words` : les mots 100 à 103
/// pour un disque LBA 48 bits (mot 83, bit 10), sinon les mots 60 et 61.
pub fn identified_sectors(words: &[u16; 256]) -> u64 {
    if words[83] & (1 << 10) != 0 {
        (0..4).map(|i| u64::from(words[100 + i]) << (16 * i)).sum()
    } else {
        u64::from(words[60]) | u64::from(words[61]) << 16
    }
}

/// Le modèle que dit l'identité `words` d'un disque ou d'un lecteur par paquets
/// (mots 27 à 46, le premier caractère de chacun dans son octet haut), complété
/// par des espaces ; un octet qui n'est pas visible est un espace.
pub fn identified_model(words: &[u16; 256]) -> [u8; 40] {
    core::array::from_fn(|i| {
        let byte = words[27 + i / 2].to_be_bytes()[i % 2];
        if byte.is_ascii_graphic() {
            byte
        } else {
            b' '
        }
    })
}

/// Le maître du canal secondaire, pour l'ancien chargeur.
const LEGACY: AtaDrive = AtaDrive::new(SECONDARY, false);

/// Un disque est au maître du canal secondaire (l'ancien chargeur).
pub fn probe() -> bool {
    LEGACY.identify().is_ok()
}

/// Lit un secteur du maître du canal secondaire (l'ancien chargeur) ;
/// `Err(état)` en cas d'erreur.
///
/// # IRQL
/// <= DISPATCH_LEVEL (attente active).
pub fn read_sector(lba: u32, buf: &mut [u8]) -> Result<(), u8> {
    if buf.len() != SECTOR {
        return Err(0xFF);
    }
    LEGACY.read_sectors(u64::from(lba), buf).map_err(|error| match error {
        AtaError::Timeout(status) | AtaError::Device(status, _) => status,
        AtaError::Transfer(transfer) => transfer.cause.status(),
        AtaError::NoDevice | AtaError::OutOfRange => 0xFF,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::{sync::Barrier, thread};

    #[test]
    fn copied_drives_and_both_devices_share_one_channel_transaction() {
        let _turn = model::turn();
        let master = AtaDrive::new(SECONDARY, false);
        let copy = master;
        let slave = AtaDrive::new(SECONDARY, true);
        // Model the shared task-file register. Switching host threads between
        // programming and consuming it must never change its command owner.
        let register = AtomicUsize::new(0);
        let start = Barrier::new(3);
        thread::scope(|scope| {
            for (id, drive) in [master, copy, slave].into_iter().enumerate() {
                let (register, start) = (&register, &start);
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..256 {
                        let _command = drive.channel.state().lock();
                        register.store(id + 1, Ordering::Relaxed);
                        thread::yield_now();
                        assert_eq!(register.load(Ordering::Relaxed), id + 1);
                    }
                });
            }
        });
        // Independent channels do not exclude one another. Error returns
        // release ownership too, so a following command can make progress.
        let fail = || -> Result<(), AtaError> {
            let _command = master.channel.state().lock();
            assert!(PRIMARY.state().try_lock().is_some());
            assert!(slave.channel.state().try_lock().is_none());
            Err(AtaError::Timeout(STATUS_BSY))
        };
        assert_eq!(fail(), Err(AtaError::Timeout(STATUS_BSY)));
        assert!(copy.channel.state().try_lock().is_some());
    }

    /// A drive busy for `busy_reads` status reads, then ready (DRDY, DSC);
    /// and a clock that advances `step` ticks at each reading. Gives how the
    /// wait ends and the status reads it made.
    fn wait_for(busy_reads: u64, step: u64, limit: u64) -> (Result<u8, u8>, u64) {
        let mut reads = 0u64;
        let mut time = 0u64;
        let status = || {
            reads += 1;
            if reads > busy_reads {
                0x50
            } else {
                STATUS_BSY | 0x40
            }
        };
        let clock = || {
            time += step;
            time
        };
        let end = poll_not_busy(status, clock, limit);
        (end, reads)
    }

    /// The flush that failed in CI (PR 264, job 151073884131: « FLUSH CACHE:
    /// timeout (status 0xC0) »): the drive stays busy longer than ten million
    /// status reads, the old bound, which TCG makes in 1.2 s. Counted by time,
    /// at 0.12 µs a read, it is 1.8 s, well within the flush's 30 s.
    #[test]
    fn a_flush_busy_for_more_than_ten_million_reads_ends_once_the_drive_is_ready() {
        // A counter at 100 MHz: a read is 12 ticks (0.12 us).
        let limit = 100_000_000 * FLUSH_TIMEOUT_MS / 1000;
        let (end, reads) = wait_for(15_000_000, 12, limit);
        assert_eq!(end, Ok(0x50), "the drive became ready");
        assert_eq!(reads, 15_000_001);
    }

    /// A drive that never becomes ready is given up once the time has passed,
    /// whatever the number of reads: 10 s at 1 ms a read is 10 000 reads.
    #[test]
    fn a_drive_busy_past_the_limit_times_out_by_time() {
        // A counter at 1 kHz: a read is a millisecond.
        let limit = 1000 * READY_TIMEOUT_MS / 1000;
        let (end, reads) = wait_for(u64::MAX, 1, limit);
        assert_eq!(end, Err(STATUS_BSY | 0x40), "the last status, busy");
        assert_eq!(reads, 10_000);
    }

    /// Without the TSC, the counter is the interrupt time, which does not
    /// advance with interrupts masked: the wait ends anyway.
    #[test]
    fn a_frozen_clock_does_not_make_the_wait_endless() {
        let (end, reads) = wait_for(u64::MAX, 0, 1000);
        assert_eq!(end, Err(STATUS_BSY | 0x40));
        assert_eq!(reads, u64::from(FROZEN_CLOCK_READS));
        // A clock that moves, even slowly, keeps the wait going.
        let (end, _) = wait_for(2 * u64::from(FROZEN_CLOCK_READS), 1, u64::MAX);
        assert_eq!(end, Ok(0x50));
    }

    /// The read that failed under WHPX on 2026-12-22 (`p1q-sse-b-r2`, docs/
    /// compat/m8-smp.md): READ SECTORS at LBA 196279, 128 sectors, stopped
    /// waiting for its last sector by status 0x50, error 0, after a READ of
    /// the 128 sectors before it. Its registers were not read then; here, the
    /// ones each explanation would leave.
    fn failed_read(drive_lba: u32, done: u16) -> TransferError {
        TransferError {
            issued: Issued { command: COMMAND_READ_SECTORS, lba: 196_279, sectors: 128 },
            done,
            cause: Cause::NoData(0x50, 0x00),
            count: 0,
            drive_lba,
            later: [0x50; 8],
            previous: Some(Issued { command: COMMAND_READ_SECTORS, lba: 196_151, sectors: 128 }),
        }
    }

    /// A whole sector that passed without the driver counting it (a replayed
    /// `rep insw`): the drive ended the command, its LBA after the last
    /// sector, while the driver waited for the last one.
    #[test]
    fn a_drive_that_ended_ahead_of_the_driver_is_told_apart() {
        let ahead = failed_read(196_279 + 128, 127);
        assert_eq!(ahead.reading(), Reading::DriveAhead(1));
        assert_eq!(
            std::format!("{}", ahead),
            "device error (status 0x50, error 0x00) waiting for sector 127; the drive: count 0, LBA 196407 (start \
             +128), status then 50 50 50 50 50 50 50 50; previous: READ SECTORS at LBA 196151, 128 sectors: the \
             drive finished 1 sector ahead of the driver: data passed that the driver did not count"
        );
        assert_eq!(failed_read(196_279 + 128, 100).reading(), Reading::DriveAhead(28));
    }

    /// A drive told fewer sectors ends where the driver is: its LBA after the
    /// sectors the driver has, not after the command.
    #[test]
    fn a_drive_given_a_shorter_count_ends_where_the_driver_is() {
        assert_eq!(failed_read(196_279 + 127, 127).reading(), Reading::ShortCount);
        assert_eq!(failed_read(196_279 + 40, 40).reading(), Reading::ShortCount);
    }

    /// A command written while DRQ is still set is ignored with its
    /// registers: the driver reads the end of the previous command, and the
    /// drive's LBA ends that one.
    #[test]
    fn an_ignored_command_shows_the_end_of_the_previous_one() {
        let ignored = TransferError {
            previous: Some(Issued { command: COMMAND_READ_SECTORS, lba: 5_000, sectors: 64 }),
            ..failed_read(5_064, 37)
        };
        assert_eq!(ignored.reading(), Reading::PreviousCommand);
        // Without a previous command, the same registers say nothing.
        assert_eq!(TransferError { previous: None, ..ignored }.reading(), Reading::Unexplained);
    }

    /// DRQ seen once the driver has given up: the status was read too early.
    #[test]
    fn data_offered_after_the_status_read_is_seen_in_the_later_states() {
        let late = TransferError { later: [0x50, 0x50, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58], ..failed_read(196_279, 0) };
        assert_eq!(late.reading(), Reading::LateData);
        // Busy then ready with data: the same.
        let busy = TransferError { later: [0xD0, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58], ..late };
        assert_eq!(busy.reading(), Reading::LateData);
    }

    /// A timeout and a reported error keep their reading, whatever the
    /// registers; their line starts as Io's other errors do.
    #[test]
    fn a_busy_drive_and_a_drive_error_are_read_as_such() {
        let busy = TransferError { cause: Cause::Busy(0xD0), ..failed_read(196_279 + 128, 127) };
        assert_eq!(busy.reading(), Reading::StillBusy);
        assert!(std::format!("{}", busy).starts_with("timeout (status 0xD0) waiting for sector 127;"));
        let error = TransferError { cause: Cause::Error(0x51, 0x40), done: 128, ..failed_read(196_300, 0) };
        assert_eq!(error.reading(), Reading::DriveError);
        assert!(std::format!("{}", error).starts_with(
            "device error (status 0x51, error 0x40) waiting for the end; the drive: count 0, LBA 196300 (start +21)"
        ));
    }

    /// Registers that fit no explanation: a count left, or an LBA elsewhere.
    #[test]
    fn registers_that_match_nothing_are_unexplained() {
        assert_eq!(TransferError { count: 3, ..failed_read(196_279 + 128, 127) }.reading(), Reading::Unexplained);
        assert_eq!(failed_read(12, 127).reading(), Reading::Unexplained);
    }

    #[test]
    fn an_issued_command_is_kept_whole_in_a_word() {
        for issued in [
            Issued { command: COMMAND_READ_SECTORS, lba: 0, sectors: 1 },
            Issued { command: COMMAND_WRITE_SECTORS, lba: (1 << 28) - 1, sectors: 256 },
            Issued { command: COMMAND_READ_SECTORS, lba: 196_279, sectors: 128 },
        ] {
            assert_eq!(Issued::unpack(issued.pack()), Some(issued));
        }
        assert_eq!(Issued::unpack(0), None, "no command yet");
        // The end wraps at 28 bits, as the drive's LBA does.
        assert_eq!(Issued { command: COMMAND_READ_SECTORS, lba: (1 << 28) - 2, sectors: 4 }.end(), 2);
    }

    #[test]
    fn a_drive_is_named_by_its_place() {
        assert_eq!(std::format!("{}", AtaDrive::new(PRIMARY, false)), "primary master");
        assert_eq!(std::format!("{}", AtaDrive::new(SECONDARY, true)), "secondary slave");
    }

    #[test]
    fn the_blocks_are_a_power_of_two_the_drive_takes() {
        // QEMU says 16, VirtualBox 128; a drive without the feature, 0.
        for (most, block) in [(0, 0), (1, 0), (2, 2), (6, 4), (8, 8), (16, 16), (31, 16), (128, 16), (255, 16)] {
            assert_eq!(block_for(most), block, "a drive that takes {most} sectors at most");
        }
    }

    #[test]
    fn a_command_moves_blocks_when_the_drive_has_them() {
        let read = |sectors, block| data_command(sectors, block, COMMAND_READ_SECTORS, COMMAND_READ_MULTIPLE);
        assert_eq!(read(128, 16), (COMMAND_READ_MULTIPLE, 16));
        assert_eq!(read(2, 16), (COMMAND_READ_MULTIPLE, 16), "a block that is not full");
        assert_eq!(read(1, 16), (COMMAND_READ_SECTORS, 1), "a sector alone");
        assert_eq!(read(128, 0), (COMMAND_READ_SECTORS, 1), "a drive without blocks");
    }

    #[test]
    fn a_command_by_blocks_is_named() {
        let issued = Issued { command: COMMAND_WRITE_MULTIPLE, lba: 7, sectors: 128 };
        assert_eq!(std::format!("{issued}"), "WRITE MULTIPLE at LBA 7, 128 sectors");
        assert_eq!(Issued::unpack(issued.pack()), Some(issued));
    }

    #[test]
    fn the_identity_gives_the_size() {
        let mut words = [0u16; 256];
        words[60] = 0x1000;
        words[61] = 0x0002;
        assert_eq!(identified_sectors(&words), 0x0002_1000, "LBA 28");
        words[83] = 1 << 10;
        words[100] = 0x5678;
        words[101] = 0x1234;
        words[102] = 0x0001;
        assert_eq!(identified_sectors(&words), 0x0001_1234_5678, "LBA 48");
    }

    /// Chaque mot porte deux caractères, le premier dans son octet haut ; le reste du
    /// champ est rempli d'espaces.
    #[test]
    fn the_model_is_read_two_characters_a_word() {
        let mut words = [0u16; 256];
        words[27..32].copy_from_slice(&[0x5145, 0x4D55, 0x2048, 0x4400, 0x2020]);
        let model = identified_model(&words);
        assert_eq!(&model[..8], b"QEMU HD ");
        assert!(model[8..].iter().all(|&byte| byte == b' '), "a nul is a space");
    }
}
