//! Les lecteurs de CD : `\Device\CdRom0`, `\Device\CdRom1`…, chacun sous la
//! première lettre libre depuis `D:`.
//!
//! Un lecteur est là même vide, et son disque se change pendant que le système
//! tourne. Rien ne prévient Mino : chaque ouverture d'un nom du lecteur demande
//! s'il est prêt ([`CdRom::volume`]), et son volume se monte alors. Un lecteur
//! dit une fois, à la première commande qui suit, que son disque a pu changer :
//! cette réponse, à qui que ce soit, rend le disque suspect ([`State::suspect`])
//! et il est vérifié avant toute autre lecture. Un échange qui échoue le rend
//! suspect aussi : la réponse perdue le disait peut-être. Le même disque remis (mêmes
//! descripteurs, même taille) continue de servir les fichiers ouverts ; un autre
//! a son propre [`Volume`], et les fichiers de l'ancien rendent
//! `STATUS_WRONG_VOLUME`, un programme lancé depuis lui compris. C'est
//! [`DiscReader`], par où passe toute lecture d'un volume, qui le tient : il ne
//! lit que le disque dont il a le numéro ([`State::disc`]).
//!
//! Un seul verrou, qui peut attendre, couvre le lecteur, ce qu'on sait de son
//! disque et ses secteurs gardés : une commande et la vérification qu'elle
//! demande ne se séparent pas.
//!
//! Rien n'écrit : la liste des commandes est fermée ([`hal::optical::Command`]),
//! et un lecteur ne passe jamais par `hard_disk` (ADR-036).
//!
//! Pas encore : ouvrir le lecteur lui-même (`\\.\D:`) et ses contrôles
//! (éjecter, la table des pistes), les CD audio, l'annonce d'un disque inséré
//! (WM_DEVICECHANGE), l'exécution automatique.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{
    NtStatus, STATUS_DEVICE_NOT_READY, STATUS_IO_DEVICE_ERROR, STATUS_NO_MEDIA_IN_DEVICE, STATUS_UNRECOGNIZED_VOLUME,
    STATUS_WRONG_VOLUME,
};
use hal::optical::{Meaning, OpticalDrive, Refusal, MOST_SECTORS, SECTOR_BYTES};
use iso9660::{Disc, ReadSectors};
use ke::KGuardedMutex;

use crate::iso_volume::IsoMount;
use crate::volume::Volume;
use crate::Device;

/// Les secteurs lus d'une traite, et gardés ensemble.
const RUN: u32 = MOST_SECTORS as u32;
/// Les suites gardées : 1 Mio par lecteur, pris à mesure.
const RUNS: usize = 16;

/// L'attente entre deux questions à un lecteur qui prépare son disque.
const PAUSE_MS: u32 = 100;
/// Le plus de questions : dix secondes.
const MOST_PAUSES: u32 = 100;
/// Les questions à un lecteur qui se dit vide avant de le croire : QEMU le dit une
/// fois juste après avoir changé de disque, puis dit que le disque a changé.
const MOST_ABSENCES: u32 = 4;
/// Le plus de fois de suite qu'un lecteur peut dire que son disque a changé.
const MOST_CHANGES: u32 = 8;

/// Un lecteur de CD et son disque.
pub struct CdRom {
    drive: Box<dyn OpticalDrive>,
    state: KGuardedMutex<State>,
}

/// Ce qu'on sait du disque.
#[derive(Default)]
struct State {
    /// Le disque monté, dans le lecteur ou qui en est sorti.
    mounted: Option<Mounted>,
    /// Le numéro du disque monté : il change avec le disque.
    disc: u64,
    /// Le disque a pu changer depuis qu'il a été vérifié.
    suspect: bool,
    runs: Vec<Run>,
    /// Le compte des accès à `runs`.
    clock: u64,
}

struct Mounted {
    disc: Disc,
    volume: Arc<Volume>,
}

/// Une suite de [`RUN`] secteurs, ou moins à la fin du disque.
struct Run {
    /// Son premier secteur, divisé par [`RUN`].
    index: u32,
    used: u64,
    data: Vec<u8>,
}

/// Attend `milliseconds`, en laissant le processeur aux autres threads.
fn pause(milliseconds: u32) {
    // Without a thread of Ke (the host tests), nothing to wait for.
    if ke::sched::try_current_tid().is_some() {
        // SAFETY: called at PASSIVE_LEVEL, or APC_LEVEL in the guarded region of
        // the drive's lock, by a thread that can wait.
        let _ = unsafe {
            ke::dispatcher::ke_delay_execution_thread::<ke::sched::KePlatform>(
                ke::dispatcher::ProcessorMode::Kernel,
                false,
                -i64::from(milliseconds) * 10_000,
            )
        };
    }
}

impl CdRom {
    /// Le lecteur `drive`, dont on ne sait encore rien.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn new(drive: Box<dyn OpticalDrive>) -> Arc<Self> {
        Arc::new(Self { drive, state: KGuardedMutex::new(State::default()) })
    }

    /// Le volume du disque qui est dans le lecteur : celui d'avant si c'est
    /// toujours lui. `STATUS_NO_MEDIA_IN_DEVICE` sans disque,
    /// `STATUS_DEVICE_NOT_READY` si le lecteur le prépare encore après dix
    /// secondes, `STATUS_UNRECOGNIZED_VOLUME` pour un disque qui n'est pas en
    /// ISO 9660.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Peut bloquer.
    pub fn volume(self: &Arc<Self>) -> Result<Arc<Volume>, NtStatus> {
        let mut state = self.state.lock();
        self.await_disc(&mut state)?;
        self.verify(&mut state)?;
        state.mounted.as_ref().map(|mounted| mounted.volume.clone()).ok_or(STATUS_UNRECOGNIZED_VOLUME)
    }

    /// Attend que le lecteur ait un disque prêt.
    fn await_disc(&self, state: &mut State) -> Result<(), NtStatus> {
        let (mut absences, mut pauses, mut changes) = (1, 0, 0);
        loop {
            match self.drive.ready() {
                Ok(()) => return Ok(()),
                Err(refusal) => match state.learn(&refusal) {
                    Meaning::NoDisc if absences < MOST_ABSENCES => absences += 1,
                    Meaning::NoDisc => return Err(STATUS_NO_MEDIA_IN_DEVICE),
                    Meaning::BecomingReady if pauses < MOST_PAUSES => {
                        pauses += 1;
                        pause(PAUSE_MS);
                    }
                    Meaning::MayHaveChanged if changes < MOST_CHANGES => changes += 1,
                    Meaning::BecomingReady | Meaning::MayHaveChanged => return Err(STATUS_DEVICE_NOT_READY),
                    Meaning::NoData => return Err(state.not_ours()),
                    Meaning::Other => return Err(self.failed("is it ready", &refusal)),
                },
            }
        }
    }

    /// Relit les descripteurs du disque, s'il a pu changer ou s'il n'est pas
    /// monté : le même garde son volume, un autre en reçoit un neuf.
    fn verify(self: &Arc<Self>, state: &mut State) -> Result<(), NtStatus> {
        for _ in 0..MOST_CHANGES {
            if !state.suspect && state.mounted.is_some() {
                return Ok(());
            }
            state.suspect = false;
            state.runs.clear();
            let direct = Direct(&*self.drive);
            let opened = match self.drive.sectors() {
                Ok(sectors) => Disc::open(&direct, sectors),
                Err(refusal) => Err(iso9660::Error::Read(refusal)),
            };
            match opened {
                Ok(disc) if state.mounted.as_ref().is_some_and(|mounted| mounted.disc == disc) => return Ok(()),
                Ok(disc) => {
                    state.disc += 1;
                    let reader = DiscReader { cdrom: self.clone(), disc: state.disc };
                    let volume = Arc::new(Volume::mount_disc(IsoMount::new(disc.clone(), reader)));
                    state.mounted = Some(Mounted { disc, volume });
                    return Ok(());
                }
                Err(iso9660::Error::Read(refusal)) => {
                    // What is in the drive is unknown: to verify again.
                    let meaning = state.learn(&refusal);
                    state.suspect = true;
                    match meaning {
                        Meaning::NoData => return Err(state.not_ours()),
                        Meaning::Other => return Err(self.failed("its volume descriptors", &refusal)),
                        Meaning::NoDisc | Meaning::BecomingReady | Meaning::MayHaveChanged => self.await_disc(state)?,
                    }
                }
                Err(_) => return Err(state.not_ours()),
            }
        }
        Err(STATUS_DEVICE_NOT_READY)
    }

    /// Lit des secteurs du disque de numéro `disc`.
    fn read(self: &Arc<Self>, disc: u64, sector: u32, out: &mut [u8]) -> Result<(), NtStatus> {
        let mut state = self.state.lock();
        for _ in 0..MOST_CHANGES {
            if state.disc == disc && state.suspect {
                self.await_disc(&mut state)?;
                self.verify(&mut state)?;
            }
            if state.disc != disc {
                return Err(STATUS_WRONG_VOLUME);
            }
            let Err(refusal) = state.read(&*self.drive, sector, out) else { return Ok(()) };
            if matches!(state.learn(&refusal), Meaning::Other | Meaning::NoData) {
                return Err(self.failed(format_args!("sector {sector}"), &refusal));
            }
        }
        Err(STATUS_DEVICE_NOT_READY)
    }

    /// Met `refusal` au journal, comme les erreurs des disques.
    fn failed(&self, what: impl core::fmt::Display, refusal: &Refusal) -> NtStatus {
        crate::disk::report(format_args!("CD drive ({}): {what}: {refusal}", self.drive));
        STATUS_IO_DEVICE_ERROR
    }
}

impl State {
    /// Retient ce que `refusal` apprend du disque ; rend ce qu'il veut dire.
    fn learn(&mut self, refusal: &Refusal) -> Meaning {
        let Refusal::Sense(sense) = refusal else {
            self.suspect = true;
            return Meaning::Other;
        };
        let meaning = sense.meaning();
        self.suspect |= !matches!(meaning, Meaning::Other | Meaning::NoData);
        meaning
    }

    /// Le disque présent n'est pas de ceux que Mino lit : les fichiers de celui
    /// d'avant sont partis avec lui.
    fn not_ours(&mut self) -> NtStatus {
        self.disc += 1;
        self.mounted = None;
        STATUS_UNRECOGNIZED_VOLUME
    }

    /// Lit des secteurs entiers par les suites gardées.
    fn read(&mut self, drive: &dyn OpticalDrive, mut sector: u32, out: &mut [u8]) -> Result<(), Refusal> {
        let sectors = self.mounted.as_ref().map_or(0, |mounted| mounted.disc.sectors());
        let mut rest = out;
        while !rest.is_empty() {
            let within = sector % RUN;
            let count = (RUN - within).min((rest.len() / SECTOR_BYTES) as u32);
            let (piece, after) = rest.split_at_mut(count as usize * SECTOR_BYTES);
            let from = within as usize * SECTOR_BYTES;
            match self.run(drive, sector / RUN, sectors)?.and_then(|run| run.get(from..from + piece.len())) {
                Some(kept) => piece.copy_from_slice(kept),
                None => drive.read(sector, piece)?,
            }
            sector += count;
            rest = after;
        }
        Ok(())
    }

    /// La suite `index` du disque de `sectors` secteurs, lue s'il le faut ;
    /// `None` si elle ne se garde pas : pas de mémoire, ou un de ses secteurs
    /// est illisible (les derniers d'un disque gravé), qui n'est peut-être pas
    /// un de ceux qu'on veut.
    fn run(&mut self, drive: &dyn OpticalDrive, index: u32, sectors: u32) -> Result<Option<&[u8]>, Refusal> {
        self.clock += 1;
        if let Some(at) = self.runs.iter().position(|run| run.index == index) {
            self.runs[at].used = self.clock;
            return Ok(Some(&self.runs[at].data));
        }
        let count = sectors.saturating_sub(index * RUN).min(RUN) as usize;
        let mut data = if self.runs.len() < RUNS {
            Vec::new()
        } else {
            let oldest = (0..self.runs.len()).min_by_key(|&at| self.runs[at].used).expect("some runs");
            self.runs.swap_remove(oldest).data
        };
        data.clear();
        if count == 0 || data.try_reserve_exact(count * SECTOR_BYTES).is_err() {
            return Ok(None);
        }
        data.resize(count * SECTOR_BYTES, 0);
        match drive.read(index * RUN, &mut data) {
            Ok(()) => {}
            Err(Refusal::Sense(sense)) if sense.meaning() == Meaning::Other => return Ok(None),
            Err(refusal) => return Err(refusal),
        }
        self.runs.push(Run { index, used: self.clock, data });
        Ok(self.runs.last().map(|run| run.data.as_slice()))
    }
}

/// Le lecteur lu sans rien garder, pendant la vérification de son disque.
struct Direct<'a>(&'a dyn OpticalDrive);

impl ReadSectors for Direct<'_> {
    type Error = Refusal;

    fn read_sectors(&self, sector: u32, out: &mut [u8]) -> Result<(), Refusal> {
        for (i, piece) in out.chunks_mut(MOST_SECTORS * SECTOR_BYTES).enumerate() {
            self.0.read(sector + i as u32 * RUN, piece)?;
        }
        Ok(())
    }
}

/// Ce que lit un volume : son disque, et aucun autre qui prendrait sa place
/// dans le lecteur.
pub struct DiscReader {
    cdrom: Arc<CdRom>,
    disc: u64,
}

impl ReadSectors for DiscReader {
    type Error = NtStatus;

    /// # IRQL
    /// PASSIVE_LEVEL. Peut bloquer.
    fn read_sectors(&self, sector: u32, out: &mut [u8]) -> Result<(), NtStatus> {
        self.cdrom.read(self.disc, sector, out)
    }
}

/// Un lecteur, tel que l'espace de noms le montre.
pub struct Named {
    /// `\Device\CdRom0`.
    pub device: String,
    /// Sa lettre ; sans elle, toutes celles depuis `D:` sont prises.
    pub letter: Option<char>,
}

/// Donne à chacun de `drives` son périphérique et sa lettre, permanents.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `mount_boot_volumes` (qui prend `C:`, et `D:`
/// pour un volume NTFS).
pub fn name_drives(drives: impl IntoIterator<Item = Box<dyn OpticalDrive>>) -> Result<Vec<Named>, NtStatus> {
    let namespace = ob::namespace();
    let permanent = abi::object::OBJ_PERMANENT;
    let mut named = Vec::new();
    for (number, drive) in drives.into_iter().enumerate() {
        let name = alloc::format!("\\Device\\CdRom{number}");
        let device: ob::ObjectRef = Device::with_cdrom(CdRom::new(drive));
        namespace.insert(&device, &name, None, permanent)?;
        let link: ob::ObjectRef = ob::SymbolicLink::create(&name);
        let free =
            |letter: &char| namespace.insert(&link, &alloc::format!("\\GLOBAL??\\{letter}:"), None, permanent).is_ok();
        let letter = ('D'..='Z').find(free);
        named.push(Named { device: name, letter });
    }
    Ok(named)
}

#[cfg(test)]
#[path = "optical_tests.rs"]
mod tests;
