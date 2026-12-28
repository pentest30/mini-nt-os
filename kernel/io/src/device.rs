//! Les périphériques (DEVICE_OBJECT, 02 §5.6) et le type `Device`.
//!
//! Un périphérique nommé dans `\Device` résout la suite d'un nom par sa
//! procédure *parse* (IopParseDevice, puis le pilote du système de
//! fichiers) : celui qui porte un volume monté ouvre le fichier ou le
//! répertoire de ce chemin (`\Device\Ramdisk0\WINDOWS\system32` ouvre
//! `\WINDOWS\system32` du volume, comme objet `File`) ; celui des tubes
//! nommés (`\Device\NamedPipe`, [`crate::npfs`]) donne un objet fichier de
//! NPFS pour sa racine ou pour un tube, que le service qui ouvre (ou qui
//! crée une instance) lie ensuite ; celui d'un pilote
//! ([`crate::device_file`]) lui demande le fichier de la suite du nom (la
//! chaîne de référence d'une interface) ; celui d'un lecteur de CD
//! ([`crate::optical`]) ouvre le fichier du disque qui s'y trouve. Le nom du périphérique seul
//! désigne le périphérique lui-même.
//!
//! Pas encore : les objets pilote, les piles de périphériques et les IRP.

use alloc::sync::Arc;

use abi::ntstatus::{NtStatus, STATUS_OBJECT_TYPE_MISMATCH};
use ob::{create_object, downcast, Object, ObjectRef, ObjectType, Parsed};

use crate::device_file::{DeviceFile, Driver};
use crate::file::{File, FILE_ALL_ACCESS_MASK, FILE_GENERIC_MAPPING};
use crate::npfs::Npfs;
use crate::optical::CdRom;
use crate::volume::Volume;

/// Le type `Device`.
pub static DEVICE_TYPE: ObjectType =
    ObjectType::new("Device", FILE_ALL_ACCESS_MASK, FILE_GENERIC_MAPPING).with_parse(parse_device);

/// Le corps d'un objet `Device`.
pub struct Device {
    kind: DeviceKind,
}

/// Ce que porte un périphérique.
enum DeviceKind {
    Volume(Arc<Volume>),
    CdRom(Arc<CdRom>),
    NamedPipe(Arc<Npfs>),
    Driver(Arc<dyn Driver>),
}

impl Device {
    /// Un périphérique qui porte `volume`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn with_volume(volume: Volume) -> Arc<Object<Device>> {
        create_object(&DEVICE_TYPE, Device { kind: DeviceKind::Volume(Arc::new(volume)) })
    }

    /// Le périphérique du lecteur de CD `cdrom`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn with_cdrom(cdrom: Arc<CdRom>) -> Arc<Object<Device>> {
        create_object(&DEVICE_TYPE, Device { kind: DeviceKind::CdRom(cdrom) })
    }

    /// Le périphérique des tubes nommés de `npfs`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn with_named_pipes(npfs: Arc<Npfs>) -> Arc<Object<Device>> {
        create_object(&DEVICE_TYPE, Device { kind: DeviceKind::NamedPipe(npfs) })
    }

    /// Le périphérique du pilote `driver`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn with_driver(driver: Arc<dyn Driver>) -> Arc<Object<Device>> {
        create_object(&DEVICE_TYPE, Device { kind: DeviceKind::Driver(driver) })
    }

    /// Le fichier du périphérique lui-même, qu'ouvre son nom sans suite
    /// (IRP_MJ_CREATE avec un nom vide) ; `STATUS_OBJECT_TYPE_MISMATCH` pour
    /// celui d'un volume, d'un lecteur de CD ou des tubes : pas encore.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn open_itself(&self) -> Result<Arc<Object<DeviceFile>>, NtStatus> {
        match &self.kind {
            DeviceKind::Driver(driver) => Ok(DeviceFile::create(driver.create("")?)),
            DeviceKind::Volume(_) | DeviceKind::CdRom(_) | DeviceKind::NamedPipe(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
        }
    }

    /// Le volume qu'il porte, s'il en porte un ; un lecteur de CD n'a que celui de
    /// son disque ([`CdRom::volume`]).
    pub fn volume(&self) -> Option<&Arc<Volume>> {
        match &self.kind {
            DeviceKind::Volume(volume) => Some(volume),
            _ => None,
        }
    }

    /// Le système de fichiers des tubes nommés qu'il porte, s'il le porte.
    pub fn named_pipes(&self) -> Option<&Arc<Npfs>> {
        match &self.kind {
            DeviceKind::NamedPipe(npfs) => Some(npfs),
            _ => None,
        }
    }
}

/// Le type de lecteur (DOSDEVICE_DRIVE_*) d'un lien « X: » qui mène à
/// `object`, comme ObpProcessDosDeviceSymbolicLink le calcule : d'après le
/// type et les caractéristiques d'un périphérique (disque virtuel, CD-ROM,
/// disque amovible ou fixe, réseau ; inconnu pour un autre), CALCULATE pour
/// ce qui n'est pas un périphérique.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn dos_drive_type(object: &ObjectRef) -> u8 {
    use abi::file::{
        FILE_DEVICE_CD_ROM, FILE_DEVICE_CD_ROM_FILE_SYSTEM, FILE_DEVICE_DISK, FILE_DEVICE_DISK_FILE_SYSTEM,
        FILE_DEVICE_FILE_SYSTEM, FILE_DEVICE_NETWORK, FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_DEVICE_VIRTUAL_DISK,
        FILE_REMOVABLE_MEDIA,
    };
    use abi::process::dosdevice_drive;
    let Some(device) = downcast::<Device>(object) else { return dosdevice_drive::CALCULATE };
    if let DeviceKind::CdRom(_) = device.kind {
        return dosdevice_drive::CDROM; // with a disc or without
    }
    // The named pipe file system and a driver are no drive.
    let Some(volume) = device.volume() else { return dosdevice_drive::UNKNOWN };
    let information = volume.device_information();
    match information.device_type {
        FILE_DEVICE_VIRTUAL_DISK => dosdevice_drive::RAMDISK,
        FILE_DEVICE_CD_ROM | FILE_DEVICE_CD_ROM_FILE_SYSTEM => dosdevice_drive::CDROM,
        FILE_DEVICE_DISK | FILE_DEVICE_DISK_FILE_SYSTEM | FILE_DEVICE_FILE_SYSTEM => {
            if information.characteristics & FILE_REMOVABLE_MEDIA != 0 {
                dosdevice_drive::REMOVABLE
            } else {
                dosdevice_drive::FIXED
            }
        }
        FILE_DEVICE_NETWORK | FILE_DEVICE_NETWORK_FILE_SYSTEM => dosdevice_drive::REMOTE,
        _ => dosdevice_drive::UNKNOWN,
    }
}

/// La procédure *parse* des périphériques : le fichier que désigne la suite
/// du nom sur le volume, l'objet fichier de NPFS, le fichier que le pilote
/// ouvre, ou le périphérique sans suite : une recherche ne l'ouvre pas, c'est
/// NtCreateFile qui le demande ([`Device::open_itself`]).
fn parse_device(object: &ObjectRef, remaining: &str) -> Result<Parsed, NtStatus> {
    let device = downcast::<Device>(object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    if remaining.is_empty() {
        return Ok(Parsed::Object(object.clone()));
    }
    match &device.kind {
        DeviceKind::Volume(volume) => Ok(Parsed::Object(File::open(volume, remaining)?)),
        DeviceKind::CdRom(cdrom) => Ok(Parsed::Object(File::open(&cdrom.volume()?, remaining)?)),
        DeviceKind::NamedPipe(npfs) => npfs.parse(remaining),
        DeviceKind::Driver(driver) => Ok(Parsed::Object(DeviceFile::create(driver.create(remaining)?))),
    }
}
