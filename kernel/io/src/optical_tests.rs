//! Un lecteur de CD simulé, dont on change le disque pendant que des fichiers
//! sont ouverts : il dit ce qu'en dit un vrai (MMC-6), une fois par changement.

extern crate std;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use std::sync::Mutex;

use abi::file::*;
use abi::ntstatus::*;
use abi::object::AccessMask;
use abi::process::dosdevice_drive;
use hal::optical::{Command, OpticalDrive, Refusal, Sense, SECTOR_BYTES};
use iso9660::builder::{image, Item};
use ob::{downcast, Object, ObjectRef, Parsed};

use super::CdRom;
use crate::device::dos_drive_type;
use crate::{check_open, Device, File, DEVICE_TYPE};

const NO_DISC: Sense = Sense { key: 2, code: 0x3A, qualifier: 0 };
const BECOMING_READY: Sense = Sense { key: 2, code: 0x04, qualifier: 1 };
const CHANGED: Sense = Sense { key: 6, code: 0x28, qualifier: 0 };
const UNREADABLE: Sense = Sense { key: 3, code: 0x11, qualifier: 0 };
const AUDIO_TRACK: Sense = Sense { key: 5, code: 0x64, qualifier: 0 };
const UNKNOWN_FORMAT: Sense = Sense { key: 2, code: 0x30, qualifier: 1 };

#[derive(Default)]
struct Tray {
    disc: Option<Vec<u8>>,
    /// Les fois où il dira que son disque a pu changer, aux prochaines
    /// commandes, après s'être dit vide `absences` fois (comme QEMU).
    attentions: u32,
    absences: u32,
    /// Les commandes qu'il refuse encore, le temps de préparer le disque.
    preparing: u32,
    unreadable: Option<u32>,
    /// Ce qu'il répond pour un disque sans données : à toute commande si le
    /// lecteur n'en connaît pas le format, sinon aux lectures.
    no_data: Option<Sense>,
    /// Le disque change juste avant cette commande, comptée d'ici.
    swap: Option<(u32, Vec<u8>)>,
    /// L'échange de cette commande, comptée d'ici, échoue ; le disque change
    /// pendant ce temps, et le lecteur n'en dira rien.
    fails: Option<(u32, Vec<u8>)>,
    commands: Vec<Command>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Tray>>);

impl fmt::Display for Fake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a fake")
    }
}

impl Fake {
    fn insert(&self, disc: Vec<u8>) {
        let mut tray = self.0.lock().unwrap();
        (tray.disc, tray.attentions, tray.absences) = (Some(disc), 1, 1);
    }

    fn eject(&self) {
        self.0.lock().unwrap().disc = None;
    }

    /// Les lectures depuis la dernière fois.
    fn reads(&self) -> usize {
        let commands = core::mem::take(&mut self.0.lock().unwrap().commands);
        commands.iter().filter(|command| matches!(command, Command::Read { .. })).count()
    }
}

impl OpticalDrive for Fake {
    fn run(&self, command: Command, out: &mut [u8]) -> Result<(), Refusal> {
        let mut tray = self.0.lock().unwrap();
        tray.commands.push(command);
        match tray.swap.take() {
            Some((0, disc)) => (tray.disc, tray.attentions, tray.absences) = (Some(disc), 1, 1),
            Some((left, disc)) => tray.swap = Some((left - 1, disc)),
            None => {}
        }
        match tray.fails.take() {
            Some((0, disc)) => {
                tray.disc = Some(disc);
                return Err(Refusal::Failed("no answer".into()));
            }
            Some((left, disc)) => tray.fails = Some((left - 1, disc)),
            None => {}
        }
        let refuse = |sense| Err(Refusal::Sense(sense));
        if tray.disc.is_none() || tray.absences > 0 {
            tray.absences = tray.absences.saturating_sub(1);
            return refuse(NO_DISC);
        }
        if tray.attentions > 0 {
            tray.attentions -= 1;
            return refuse(CHANGED);
        }
        if tray.preparing > 0 {
            tray.preparing -= 1;
            return refuse(BECOMING_READY);
        }
        match tray.no_data {
            Some(sense) if sense == UNKNOWN_FORMAT || matches!(command, Command::Read { .. }) => return refuse(sense),
            _ => {}
        }
        let disc = tray.disc.as_ref().unwrap();
        assert_eq!(out.len(), command.answer());
        match command {
            Command::TestUnitReady => {}
            Command::ReadCapacity => {
                out[..4].copy_from_slice(&((disc.len() / SECTOR_BYTES) as u32 - 1).to_be_bytes());
                out[4..].copy_from_slice(&(SECTOR_BYTES as u32).to_be_bytes());
            }
            Command::Read { sector, count } => {
                if tray.unreadable.is_some_and(|bad| (sector..sector + u32::from(count)).contains(&bad)) {
                    return refuse(UNREADABLE);
                }
                out.copy_from_slice(&disc[sector as usize * SECTOR_BYTES..][..out.len()]);
            }
        }
        Ok(())
    }
}

fn big() -> Vec<u8> {
    (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect()
}

fn first_disc() -> Vec<u8> {
    let below = vec![Item::file("Un nom assez long.bin", big())];
    image("PREMIER", &[Item::file("Lisez-moi.txt", "un"), Item::directory("Dossier", below)])
}

fn second_disc() -> Vec<u8> {
    image("SECOND", &[Item::file("Lisez-moi.txt", "deux")])
}

/// Un lecteur, son disque dedans, et son périphérique.
fn drive(disc: Option<Vec<u8>>) -> (Fake, ObjectRef) {
    let fake = Fake::default();
    if let Some(disc) = disc {
        fake.insert(disc);
    }
    let device: ObjectRef = Device::with_cdrom(CdRom::new(Box::new(fake.clone())));
    (fake, device)
}

/// Ouvre `path` comme le fait un nom du lecteur.
fn open(device: &ObjectRef, path: &str) -> Result<Arc<Object<File>>, NtStatus> {
    match (DEVICE_TYPE.parse.expect("a parse procedure"))(device, path)? {
        Parsed::Object(object) => Ok(downcast::<File>(&object).expect("a file")),
        _ => panic!("not an object"),
    }
}

fn read(file: &File, offset: u64, length: usize) -> Result<Vec<u8>, NtStatus> {
    let mut out = vec![0; length];
    let read = file.read(offset, &mut out)?;
    out.truncate(read);
    Ok(out)
}

#[test]
fn a_disc_gives_its_files_and_describes_itself() {
    let (fake, device) = drive(Some(first_disc()));
    assert_eq!(read(&open(&device, "\\lisez-moi.TXT").unwrap(), 0, 10).unwrap(), b"un");
    let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
    assert_eq!(read(&file, 0, 400_000).unwrap(), big());
    assert_eq!(read(&file, 299_990, 100).unwrap(), big()[299_990..]);
    assert_eq!(file.node().unwrap().attributes, FILE_ATTRIBUTE_READONLY);
    let root = open(&device, "\\").unwrap();
    assert_eq!(root.volume_label().unwrap().label, "PREMIER".encode_utf16().collect::<Vec<_>>());
    let flags = FILE_CASE_SENSITIVE_SEARCH | FILE_UNICODE_ON_DISK | FILE_READ_ONLY_VOLUME;
    assert_eq!((root.filesystem_information(), root.longest_name()), (("CDFS", flags), 110));
    let space = root.space().unwrap();
    assert_eq!((space.free_clusters, space.bytes_per_sector), (0, 2048));
    assert_eq!(root.device_information().device_type, FILE_DEVICE_CD_ROM);
    assert_eq!(open(&device, "\\Dossier").unwrap().list().unwrap(), ["Un nom assez long.bin"]);
    // The dots are in a directory, not in the root.
    let volume = CdRom::new(Box::new(fake.clone())).volume().unwrap();
    let names = |node| -> Vec<_> {
        let listed = volume.entries(&node).unwrap();
        listed.iter().map(|entry| alloc::string::String::from_utf16(&entry.name).unwrap()).collect()
    };
    assert_eq!(names(volume.root()), ["Dossier", "Lisez-moi.txt"]);
    assert_eq!(names(volume.lookup(&volume.root(), "Dossier").unwrap()), [".", "..", "Un nom assez long.bin"]);
    for (path, status) in [
        ("\\absent", STATUS_OBJECT_NAME_NOT_FOUND),
        ("\\absent\\x", STATUS_OBJECT_PATH_NOT_FOUND),
        ("\\Lisez-moi.txt\\x", STATUS_OBJECT_PATH_NOT_FOUND),
        ("\\Dossier\\..\\Lisez-moi.txt", STATUS_OBJECT_NAME_INVALID),
        ("\\Lisez-moi.txt\\", STATUS_OBJECT_NAME_INVALID),
    ] {
        assert_eq!(open(&device, path).err(), Some(status), "{path}");
    }
    // What was read is kept.
    fake.reads();
    assert_eq!(read(&file, 0, 1000).unwrap(), big()[..1000]);
    assert_eq!(fake.reads(), 0);
}

#[test]
fn whatever_could_write_is_refused() {
    let (_, device) = drive(Some(first_disc()));
    let file = open(&device, "\\Lisez-moi.txt").unwrap();
    for access in [FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES, AccessMask::DELETE.0] {
        assert_eq!(file.granted_access(AccessMask(access)), Err(STATUS_ACCESS_DENIED), "{access:#x}");
    }
    for disposition in [FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE] {
        let opened = check_open(&file, disposition, 0, AccessMask(FILE_READ_DATA));
        assert_eq!(opened, Err(STATUS_ACCESS_DENIED), "{disposition}");
    }
    assert_eq!(check_open(&file, FILE_OPEN, 0, AccessMask(FILE_READ_DATA)), Ok(FILE_OPENED));
    assert_eq!(file.write(0, b"x"), Err(STATUS_ACCESS_DENIED));
    let root = open(&device, "\\").unwrap();
    assert!(matches!(root.create_child("neuf", false, 0), Err(STATUS_ACCESS_DENIED)));
}

#[test]
fn an_empty_drive_is_still_a_cd_drive() {
    let (fake, device) = drive(None);
    assert_eq!(open(&device, "\\").err(), Some(STATUS_NO_MEDIA_IN_DEVICE));
    assert_eq!(dos_drive_type(&device), dosdevice_drive::CDROM);
    fake.insert(first_disc());
    assert!(open(&device, "\\").is_ok());
    assert_eq!(dos_drive_type(&device), dosdevice_drive::CDROM);
    fake.insert(vec![0; 40 * SECTOR_BYTES]);
    assert_eq!(open(&device, "\\").err(), Some(STATUS_UNRECOGNIZED_VOLUME));
    assert!(downcast::<Device>(&device).unwrap().volume().is_none());
}

#[test]
fn the_same_disc_put_back_serves_its_open_files() {
    let (fake, device) = drive(Some(first_disc()));
    let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
    assert_eq!(read(&file, 0, 10).unwrap(), big()[..10]);
    fake.eject();
    assert_eq!(read(&file, 200_000, 10), Err(STATUS_NO_MEDIA_IN_DEVICE));
    assert_eq!(open(&device, "\\").err(), Some(STATUS_NO_MEDIA_IN_DEVICE));
    // Nothing kept is given for a disc that is not known to be there.
    assert_eq!(read(&file, 0, 10), Err(STATUS_NO_MEDIA_IN_DEVICE));
    fake.insert(first_disc());
    fake.0.lock().unwrap().preparing = 3;
    assert_eq!(read(&file, 200_000, 10).unwrap(), big()[200_000..200_010]);
}

#[test]
fn another_disc_takes_the_place_of_the_first() {
    let (fake, device) = drive(Some(first_disc()));
    let old = open(&device, "\\Lisez-moi.txt").unwrap();
    assert_eq!(read(&old, 0, 10).unwrap(), b"un");
    fake.insert(second_disc());
    let new = open(&device, "\\Lisez-moi.txt").unwrap();
    assert_eq!(read(&new, 0, 10).unwrap(), b"deux");
    assert_eq!(read(&old, 0, 10), Err(STATUS_WRONG_VOLUME));
    assert_eq!(read(&new, 0, 10).unwrap(), b"deux");
    assert_eq!(open(&device, "\\Dossier").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    // A disc that Mino does not read is another one too.
    fake.insert(vec![0; 40 * SECTOR_BYTES]);
    assert_eq!(open(&device, "\\").err(), Some(STATUS_UNRECOGNIZED_VOLUME));
    assert_eq!(read(&new, 0, 10), Err(STATUS_WRONG_VOLUME));
}

/// Quelle que soit la commande qui l'apprend, une lecture ne rend jamais les
/// octets d'un autre disque.
#[test]
fn a_disc_changed_at_any_moment_is_never_taken_for_the_first() {
    for moment in 0..40 {
        let (fake, device) = drive(Some(first_disc()));
        let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
        fake.0.lock().unwrap().swap = Some((moment, second_disc()));
        let mut out = vec![0; 300_000];
        match file.read(0, &mut out) {
            Ok(read) => assert!(read == 300_000 && out == big(), "{moment}"),
            Err(status) => assert_eq!(status, STATUS_WRONG_VOLUME, "{moment}"),
        }
        let (fake, device) = drive(Some(first_disc()));
        fake.0.lock().unwrap().swap = Some((moment, second_disc()));
        match open(&device, "\\Lisez-moi.txt").and_then(|file| read(&file, 0, 10)) {
            Ok(bytes) => assert!(bytes == b"un" || bytes == b"deux", "{moment}"),
            Err(status) => assert_eq!(status, STATUS_WRONG_VOLUME, "{moment}"),
        }
    }
}

/// Un lecteur muet qu'on a réinitialisé peut avoir oublié que son disque a changé.
#[test]
fn a_disc_changed_while_an_exchange_failed_is_never_taken_for_the_first() {
    let mut failures = 0;
    for moment in 0..40 {
        let (fake, device) = drive(Some(first_disc()));
        let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
        fake.0.lock().unwrap().fails = Some((moment, second_disc()));
        let first = read(&file, 0, 300_000);
        if fake.0.lock().unwrap().fails.is_some() {
            assert_eq!(first.unwrap(), big(), "{moment}: nothing failed yet");
            continue;
        }
        failures += 1;
        assert_eq!(first, Err(STATUS_IO_DEVICE_ERROR), "{moment}");
        assert_eq!(read(&file, 0, 10), Err(STATUS_WRONG_VOLUME), "{moment}");
        assert_eq!(read(&open(&device, "\\Lisez-moi.txt").unwrap(), 0, 10).unwrap(), b"deux", "{moment}");
    }
    assert!(failures > 3, "{failures}");
}

/// Après une réinitialisation, le pilote dit que le disque a pu changer, puis le
/// lecteur le dit aussi.
#[test]
fn a_change_told_several_times_is_one_change() {
    for told in 2..=3 {
        let (fake, device) = drive(Some(first_disc()));
        let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
        fake.0.lock().unwrap().attentions = told;
        assert_eq!(read(&file, 0, 300_000).unwrap(), big(), "{told}: the same disc");
        fake.insert(second_disc());
        fake.0.lock().unwrap().attentions = told;
        assert_eq!(read(&open(&device, "\\Lisez-moi.txt").unwrap(), 0, 10).unwrap(), b"deux", "{told}: another one");
        assert_eq!(read(&file, 0, 300_000), Err(STATUS_WRONG_VOLUME), "{told}");
    }
}

#[test]
fn a_drive_that_never_gets_ready_gives_up() {
    let (fake, device) = drive(Some(first_disc()));
    fake.0.lock().unwrap().preparing = 1_000_000;
    assert_eq!(open(&device, "\\").err(), Some(STATUS_DEVICE_NOT_READY));
}

#[test]
fn a_disc_without_data_is_not_a_failure_of_the_drive() {
    for sense in [AUDIO_TRACK, UNKNOWN_FORMAT] {
        let (fake, device) = drive(Some(first_disc()));
        let file = open(&device, "\\Lisez-moi.txt").unwrap();
        fake.insert(second_disc());
        fake.0.lock().unwrap().no_data = Some(sense);
        assert_eq!(open(&device, "\\").err(), Some(STATUS_UNRECOGNIZED_VOLUME));
        assert_eq!(read(&file, 0, 1), Err(STATUS_WRONG_VOLUME));
        fake.insert(first_disc());
        fake.0.lock().unwrap().no_data = None;
        assert!(open(&device, "\\Lisez-moi.txt").is_ok());
    }
}

#[test]
fn an_unreadable_sector_only_fails_the_file_that_has_it() {
    let (fake, device) = drive(Some(first_disc()));
    let file = open(&device, "\\Dossier\\Un nom assez long.bin").unwrap();
    let (disc, content) = (first_disc(), big());
    let start = disc.windows(16).position(|bytes| bytes == &content[..16]).unwrap() / SECTOR_BYTES;
    fake.0.lock().unwrap().unreadable = Some(start as u32 + 70);
    let at = 70 * 2048;
    assert_eq!(read(&file, at - 2048, 2048).unwrap(), big()[at as usize - 2048..at as usize]);
    assert_eq!(read(&file, at, 1), Err(STATUS_IO_DEVICE_ERROR));
    assert_eq!(read(&file, at + 2048, 5).unwrap(), big()[at as usize + 2048..at as usize + 2053]);
}
