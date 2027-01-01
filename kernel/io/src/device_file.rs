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
//! propriété KS à écrire, l'en-tête d'un flux KS) ; les adresses que portent
//! ces tampons (les données d'un flux) se lisent dans le processus de
//! l'appelant pendant le contrôle ([`UserMemory`]). Ce que rend le pilote
//! retourne au tampon de sortie, tout de suite ou à la fin de la demande,
//! que le pilote garde et termine plus tard ([`Io::Pending`],
//! [`Request::finish`]).
//!
//! Un nom ouvert relativement à un fichier de pilote (un pin KS sous son
//! filtre : KsCreatePin) va au fichier, ses octets tels quels
//! ([`DeviceControl::create`]) : la suite d'un tel nom est binaire.
//!
//! Un pilote peut aussi servir les lectures et les écritures de ses fichiers
//! ([`DeviceControl::read`], [`DeviceControl::write`]), leurs verrous et leurs
//! informations ; sans cela, `STATUS_INVALID_DEVICE_REQUEST`, comme un pilote
//! de NT sans la routine ([`crate::null`] les a toutes).
//!
//! Pas encore : les IRP, les piles de périphériques, les lectures et les
//! écritures qui attendent.

use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::file::{
    FileFsDeviceInformation, FILE_MODE_OPTIONS, FILE_OPENED, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use abi::ntstatus::{NtStatus, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE};
use ob::{create_object, Object};

use crate::completion::CompletionContext;
use crate::file::FILE_TYPE;
use crate::request::{Completed, Io, IoEvent, Request};

/// Un pilote, vu par Io : il ouvre ses fichiers.
pub trait Driver: Send + Sync {
    /// IRP_MJ_CREATE : le fichier que désigne `remaining` (`\` puis la suite
    /// du nom) sous le périphérique du pilote.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus>;
}

/// Un événement du processus qui fait un contrôle, que le pilote garde pour le
/// signaler (WSAEventSelect d'AFD).
pub trait UserEvent: Send + Sync {
    /// KeSetEvent ; le thread réveillé est relevé d'`increment`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn set(&self, increment: u8);

    /// KeClearEvent.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn reset(&self);
}

/// Le processus qui fait un contrôle, pendant ce contrôle : sa mémoire (les
/// adresses d'un tampon METHOD_NEITHER), et ce que désignent ses handles.
pub trait UserMemory {
    /// Les `length` octets en `address`, sondés : une adresse hors du mode
    /// utilisateur ou une faute rendent leur statut.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn read(&self, address: u32, length: usize) -> Result<alloc::vec::Vec<u8>, NtStatus>;

    /// Que les `length` octets en `address` sont là, pour une fin qui y écrira
    /// (`Completed::writes`) : ce que ProbeForWrite dit avant de prendre des
    /// données qu'une faute perdrait. Un octet de chaque page est lu ; une page en
    /// lecture seule passe.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn probe(&self, address: u32, length: usize) -> Result<(), NtStatus> {
        const PAGE: u64 = 4096;
        let end = u64::from(address) + length as u64;
        let mut at = u64::from(address);
        while at < end {
            let byte = u32::try_from(at).map_err(|_| abi::ntstatus::STATUS_ACCESS_VIOLATION)?;
            self.read(byte, 1)?;
            at = (at / PAGE + 1) * PAGE;
        }
        Ok(())
    }

    /// Le fichier de pilote que désigne `handle` (AFD_SELECT nomme ses
    /// sockets) ; `STATUS_INVALID_HANDLE` pour autre chose. Le pilote y
    /// reconnaît le sien par `Any`. La référence peut être la dernière si le
    /// handle se ferme : la lâcher hors des verrous que prend
    /// [`DeviceControl::cleanup`].
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn device_file(&self, handle: u32) -> Result<Arc<Object<DeviceFile>>, NtStatus> {
        let _ = handle;
        Err(STATUS_INVALID_HANDLE)
    }

    /// L'événement que désigne `handle`, avec le droit de le changer.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn event(&self, handle: u32) -> Result<Arc<dyn UserEvent>, NtStatus> {
        let _ = handle;
        Err(STATUS_INVALID_HANDLE)
    }
}

/// Une mémoire où rien ne se lit (`STATUS_ACCESS_VIOLATION`) : les tests, un
/// contrôle venu du noyau.
pub struct NoUserMemory;

impl UserMemory for NoUserMemory {
    fn read(&self, _address: u32, _length: usize) -> Result<alloc::vec::Vec<u8>, NtStatus> {
        Err(abi::ntstatus::STATUS_ACCESS_VIOLATION)
    }
}

/// Un contrôle de périphérique : le code, les tampons de l'appelant copiés.
pub struct Control<'a> {
    /// IoControlCode.
    pub code: u32,
    /// Le tampon d'entrée.
    pub input: &'a [u8],
    /// Son adresse chez l'appelant : un contrôle METHOD_NEITHER peut y rendre sa
    /// réponse (AFD_ENUM_NETWORK_EVENTS).
    pub input_address: u32,
    /// Le tampon de sortie tel que l'appelant l'a donné (`output_length`
    /// octets).
    pub output: &'a [u8],
    /// L'appelant.
    pub user: &'a dyn UserMemory,
}

/// Un fichier ouvert d'un pilote.
pub trait DeviceControl: Any + Send + Sync {
    /// IRP_MJ_DEVICE_CONTROL : un statut d'erreur (rien n'est écrit chez
    /// l'appelant) ; la fin du contrôle, dont les données vont au tampon de
    /// sortie ; ou [`Io::Pending`] : le pilote garde `request` et la
    /// termine plus tard, hors de ses verrous.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn control(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus>;

    /// Les attributs étendus de son ouverture (AssociatedIrp.SystemBuffer
    /// d'IRP_MJ_CREATE : AFD y lit quel socket ouvrir) : `list`, une liste non
    /// vide de FILE_FULL_EA_INFORMATION déjà vérifiée. Donnée une fois, avant
    /// que l'appelant ait son handle ; une erreur fait échouer l'ouverture, et le
    /// fichier est lâché sans [`cleanup`](Self::cleanup), comme quand son
    /// handle ne peut pas être donné : ce que le pilote a pris pour l'ouvrir
    /// part aussi avec le fichier (`Drop`). Par défaut, un pilote n'en prend
    /// pas : `STATUS_EAS_NOT_SUPPORTED`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn set_extended_attributes(&self, list: &[u8]) -> Result<(), NtStatus> {
        let _ = list;
        Err(abi::ntstatus::STATUS_EAS_NOT_SUPPORTED)
    }

    /// IRP_MJ_CREATE d'un nom relatif à ce fichier : `name`, ses octets
    /// (UTF-16 en petit-boutiste, puis ce qui suit, binaire). Par défaut,
    /// rien ne s'ouvre sous un fichier : `STATUS_OBJECT_NAME_INVALID`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn create(&self, name: &[u8]) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        let _ = name;
        Err(abi::ntstatus::STATUS_OBJECT_NAME_INVALID)
    }

    /// IoStatus.Information d'IRP_MJ_CREATE, que NtCreateFile rend.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn opened_information(&self) -> u32 {
        FILE_OPENED
    }

    /// IRP_MJ_READ : au plus `length` octets, qui vont au tampon de l'appelant.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn read(&self, length: usize) -> Result<alloc::vec::Vec<u8>, NtStatus> {
        let _ = length;
        Err(STATUS_INVALID_DEVICE_REQUEST)
    }

    /// IRP_MJ_WRITE de `length` octets en `address` chez l'appelant (une plage
    /// du mode utilisateur, pas encore lue) : le pilote en lit ce qu'il garde,
    /// par `user`. Rend le nombre d'octets écrits.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn write(&self, user: &dyn UserMemory, address: u32, length: usize) -> Result<usize, NtStatus> {
        let _ = (user, address, length);
        Err(STATUS_INVALID_DEVICE_REQUEST)
    }

    /// IRP_MJ_LOCK_CONTROL : prendre ou rendre un verrou de plage.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn lock_control(&self) -> Result<(), NtStatus> {
        Err(STATUS_INVALID_DEVICE_REQUEST)
    }

    /// IRP_MJ_QUERY_INFORMATION : la structure de la classe `class`
    /// (`FILE_*_INFORMATION`), sauf celles que le gestionnaire d'E/S rend
    /// lui-même (les droits, la position, le mode, l'alignement).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn query_information(&self, class: u32) -> Result<alloc::vec::Vec<u8>, NtStatus> {
        let _ = class;
        Err(STATUS_INVALID_DEVICE_REQUEST)
    }

    /// Le type et les caractéristiques de son périphérique
    /// (FileFsDeviceInformation, d'où GetFileType tire sa réponse) ; `None` si
    /// le pilote ne les dit pas encore.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn device_information(&self) -> Option<FileFsDeviceInformation> {
        None
    }

    /// NtCancelIoFile : les demandes en attente du thread `thread` finissent
    /// (`STATUS_CANCELLED`).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn cancel(&self, thread: u32) {
        let _ = thread;
    }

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
    /// Les options d'ouverture que garde le fichier ([`FILE_MODE_OPTIONS`]).
    mode: AtomicU32,
    /// FILE_OBJECT.CurrentByteOffset.
    position: AtomicU64,
    /// FILE_OBJECT.Event : remis à zéro au début de chaque contrôle, signalé
    /// à sa fin.
    event: IoEvent,
    /// FILE_OBJECT.CompletionContext.
    completion: CompletionContext,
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
            mode: AtomicU32::new(0),
            position: AtomicU64::new(0),
            event: IoEvent::new(false),
            completion: CompletionContext::new(),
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
        self.mode() & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0
    }

    /// Note le mode que donnent les options d'ouverture `options`.
    pub fn set_mode(&self, options: u32) {
        self.mode.store(options & FILE_MODE_OPTIONS, Ordering::Relaxed);
    }

    /// Son mode (FileModeInformation).
    pub fn mode(&self) -> u32 {
        self.mode.load(Ordering::Relaxed)
    }

    /// Sa position (FilePositionInformation) : celle qu'on lui a donnée ; les
    /// lectures et les écritures ne la changent pas.
    pub fn position(&self) -> u64 {
        self.position.load(Ordering::Relaxed)
    }

    /// Lui donne la position `position`.
    pub fn set_position(&self, position: u64) {
        self.position.store(position, Ordering::Relaxed);
    }

    /// Son événement (FILE_OBJECT.Event).
    pub fn event(&self) -> &IoEvent {
        &self.event
    }

    /// Le port où vont les fins de ses contrôles, s'il en a un.
    pub fn completion(&self) -> &CompletionContext {
        &self.completion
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
