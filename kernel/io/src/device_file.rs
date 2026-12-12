//! Les fichiers d'un pilote de périphérique : ce qu'ouvre un nom sous un
//! périphérique de pilote (IRP_MJ_CREATE), et ses contrôles
//! (IRP_MJ_DEVICE_CONTROL, NtDeviceIoControlFile).
//!
//! Un pilote s'inscrit comme périphérique ([`crate::Device::with_driver`]) ;
//! l'ouverture d'un nom sous lui (le nom du périphérique, suivi ou non d'une
//! suite : la chaîne de référence d'une interface, `\Wave`) lui demande un
//! fichier ([`Driver::create`]), que porte un objet de type `File`
//! ([`DeviceFile`]). Ses contrôles vont au pilote avec les tampons de
//! l'appelant copiés ([`DeviceControl::control`]) : celui d'entrée, et celui
//! de sortie, que METHOD_NEITHER donne aussi à lire (la valeur d'une
//! propriété KS à écrire). Ce que rend le pilote retourne au tampon de
//! sortie.
//!
//! Pas encore : les IRP, les piles de périphériques, les contrôles qui
//! attendent (`STATUS_PENDING`), les lectures et les écritures.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::file::{FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT};
use abi::ntstatus::NtStatus;
use ob::{create_object, Object};

use crate::file::FILE_TYPE;
use crate::request::{Completed, IoEvent};

/// Un pilote, vu par Io : il ouvre ses fichiers.
pub trait Driver: Send + Sync {
    /// IRP_MJ_CREATE : le fichier que désigne `remaining` (`\` puis la suite
    /// du nom) sous le périphérique du pilote.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus>;
}

/// Un contrôle de périphérique : le code, les tampons de l'appelant copiés.
pub struct Control<'a> {
    /// IoControlCode.
    pub code: u32,
    /// Le tampon d'entrée.
    pub input: &'a [u8],
    /// Le tampon de sortie tel que l'appelant l'a donné (`output_length`
    /// octets).
    pub output: &'a [u8],
}

/// Un fichier ouvert d'un pilote.
pub trait DeviceControl: Send + Sync {
    /// IRP_MJ_DEVICE_CONTROL : un statut d'erreur (rien n'est écrit chez
    /// l'appelant), ou la fin du contrôle, dont les données vont au tampon
    /// de sortie.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn control(&self, control: &Control) -> Result<Completed, NtStatus>;

    /// IRP_MJ_CLEANUP : le dernier handle du fichier est fermé.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn cleanup(&self) {}
}

/// Le corps d'un objet `File` ouvert sur un périphérique de pilote.
pub struct DeviceFile {
    id: u64,
    control: Arc<dyn DeviceControl>,
    /// FO_SYNCHRONOUS_IO.
    synchronous: AtomicBool,
    /// FILE_OBJECT.Event : remis à zéro au début de chaque contrôle, signalé
    /// à sa fin.
    event: IoEvent,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl DeviceFile {
    /// L'objet fichier de `control`, que le pilote vient d'ouvrir.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn create(control: Arc<dyn DeviceControl>) -> Arc<Object<DeviceFile>> {
        let file = DeviceFile {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            control,
            synchronous: AtomicBool::new(false),
            event: IoEvent::new(false),
        };
        create_object(&FILE_TYPE, file)
    }

    /// Son identifiant, unique.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Ce que le pilote a ouvert.
    pub fn control(&self) -> &dyn DeviceControl {
        &*self.control
    }

    /// Ses E/S sont synchrones (FO_SYNCHRONOUS_IO).
    pub fn is_synchronous(&self) -> bool {
        self.synchronous.load(Ordering::Relaxed)
    }

    /// Note le mode que donnent les options d'ouverture `options`.
    pub fn set_mode(&self, options: u32) {
        let synchronous = options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0;
        self.synchronous.store(synchronous, Ordering::Relaxed);
    }

    /// Son événement (FILE_OBJECT.Event).
    pub fn event(&self) -> &IoEvent {
        &self.event
    }

    /// IRP_MJ_CLEANUP.
    pub(crate) fn cleanup(&self) {
        self.control.cleanup();
    }
}

/// Les octets d'une fin à copier dans un tampon de sortie de
/// `output_length` octets : ce que le pilote rend, coupé au tampon.
pub fn output_bytes(completed: &Completed, output_length: usize) -> &[u8] {
    &completed.data[..completed.data.len().min(output_length)]
}
