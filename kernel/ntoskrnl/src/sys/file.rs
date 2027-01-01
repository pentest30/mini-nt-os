//! Les services d'Io sur les fichiers : ouvrir ou créer un fichier ou un
//! répertoire par son nom (NtCreateFile, NtOpenFile), lire ses attributs sans
//! l'ouvrir (NtQueryAttributesFile, NtQueryFullAttributesFile), le lire et
//! l'écrire (NtReadFile, NtWriteFile ; NtFlushBuffersFile vide le cache du
//! disque), le décrire et le
//! changer (NtQueryInformationFile, NtSetInformationFile), décrire son volume
//! (NtQueryVolumeInformationFile), énumérer un répertoire
//! (NtQueryDirectoryFile), et demander l'aperçu en lecture seule du plan
//! d'installation (NtDeviceIoControlFile).
//!
//! Ob trouve le fichier (la procédure *parse* du volume, `io_manager`), puis
//! `io_manager::check_open` fait ce que ferait le pilote du système de
//! fichiers (disposition, options) ; un nom absent se crée dans son
//! répertoire, qu'Ob trouve de la même façon. Les E/S sont synchrones : les
//! données passent par des tampons du noyau, 64 Kio à la fois, et la
//! position d'un fichier synchrone (`FILE_SYNCHRONOUS_IO_*`) avance avec
//! elles.
//!
//! Un nom sous `\Device\NamedPipe` ouvre un tube, et les services d'un
//! fichier de tube passent par [`super::pipe`] (NPFS).
//!
//! Les verrous de plages d'octets : NtLockFile et NtUnlockFile (ceux du FCB,
//! `io_manager::file_lock`), que NtReadFile et NtWriteFile respectent
//! (`STATUS_FILE_LOCK_CONFLICT`). Un verrou refusé sans FailImmediately
//! attendrait sa plage (STATUS_PENDING de FsRtl) : pas encore, il rend le
//! conflit, journalisé une fois.
//!
//! L'effacement : FileDispositionInformation (NtSetInformationFile) ou
//! FILE_DELETE_ON_CLOSE (NtCreateFile) le mettent en attente, et le fichier
//! part avec le dernier handle de ses ouvertures (`io_manager::File`).
//!
//! Un fichier de pilote (`\Device\Null`, un socket) passe par
//! [`super::device`].
//!
//! Les attributs étendus d'une ouverture vont au fichier d'un pilote (AFD) ;
//! les volumes et les tubes n'en gardent pas (`STATUS_EAS_NOT_SUPPORTED`).
//!
//! Pas encore : le partage, les E/S asynchrones des volumes (un événement ou
//! une APC de fin : `STATUS_NOT_IMPLEMENTED`, journalisé une fois ; celles des
//! tubes sont faites), le renommage.

use abi::file::{
    directory_entry_layout, FileAttributeTagInformation, FileInternalInformation, FILE_ACCESS_INFORMATION,
    FILE_ALIGNMENT_INFORMATION, FILE_ALLOCATION_INFORMATION, FILE_APPEND_DATA, FILE_ATTRIBUTE_TAG_INFORMATION,
    FILE_CREATED, FILE_DELETE_ON_CLOSE, FILE_DISPOSITION_INFORMATION, FILE_END_OF_FILE_INFORMATION,
    FILE_ID_BOTH_DIRECTORY_INFORMATION, FILE_ID_FULL_DIRECTORY_INFORMATION, FILE_INTERNAL_INFORMATION,
    FILE_LIST_DIRECTORY, FILE_MODE_INFORMATION, FILE_READ_DATA, FILE_USE_FILE_POINTER_POSITION, FILE_WRITE_DATA,
    FILE_WRITE_TO_END_OF_FILE,
};
use abi::file::{ExtendedAttribute, FileRename, FileRenameInformation32, FILE_RENAME_INFORMATION, RENAME_NAME_OFFSET};
use abi::file::{
    FileBasicInformation, FileEaInformation, FileFsAttributeInformation, FileFsDeviceInformation,
    FileFsFullSizeInformation, FileFsSizeInformation, FileFsVolumeInformation, FileNameInformation,
    FileNetworkOpenInformation, FilePositionInformation, FileStandardInformation, IoStatusBlock32,
    FILE_BASIC_INFORMATION, FILE_DIRECTORY_FILE, FILE_EA_INFORMATION, FILE_FS_ATTRIBUTE_INFORMATION,
    FILE_FS_DEVICE_INFORMATION, FILE_FS_FULL_SIZE_INFORMATION, FILE_FS_LABEL_INFORMATION, FILE_FS_MAXIMUM_INFORMATION,
    FILE_FS_SIZE_INFORMATION, FILE_FS_VOLUME_INFORMATION, FILE_MAXIMUM_DISPOSITION, FILE_NAME_INFORMATION,
    FILE_NETWORK_OPEN_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_POSITION_INFORMATION, FILE_READ_ATTRIBUTES,
    FILE_SHARE_VALID_FLAGS, FILE_STANDARD_INFORMATION, FILE_VALID_OPTION_FLAGS, FILE_WRITE_ATTRIBUTES,
};
use abi::file::{FileCompletionInformation32, FILE_COMPLETION_INFORMATION};
use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_DEVICE_BUSY, STATUS_DEVICE_NOT_READY,
    STATUS_DISK_FULL, STATUS_EAS_NOT_SUPPORTED, STATUS_EA_LIST_INCONSISTENT, STATUS_EA_TOO_LARGE, STATUS_END_OF_FILE,
    STATUS_FILE_LOCK_CONFLICT, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SAME_DEVICE,
    STATUS_NO_MORE_FILES, STATUS_NO_SUCH_DEVICE, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_SYNTAX_BAD, STATUS_OBJECT_TYPE_MISMATCH, STATUS_REVISION_MISMATCH,
    STATUS_SUCCESS,
};
use abi::object::{OBJ_CASE_INSENSITIVE, OBJ_INHERIT};
use abi::pipe::{FilePipeInformation, FilePipeLocalInformation, FILE_PIPE_INFORMATION, FILE_PIPE_LOCAL_INFORMATION};
use abi::setup::{
    SetupPrepare, IOCTL_MINO_SETUP_COPY, IOCTL_MINO_SETUP_FORMAT, IOCTL_MINO_SETUP_PREPARE, IOCTL_MINO_SETUP_QUERY,
    SETUP_PREPARE_SIZE, SETUP_PREVIEW_SIZE,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};
use ex::event::{Event, EVENT_MODIFY_STATE, EVENT_TYPE};
use io_manager::{File, FILE_TYPE};
use ke::usermem::UserPtr;
use ob::{AccessMask, Handle, HandleAttributes, Object, ObjectRef};

use super::object::{capture_attributes, capture_raw_attributes, capture_unicode_string, give_handle};

/// Les classes demandées sans être implémentées.
static FILE_CLASSES: super::ClassReport = super::ClassReport::new("NtQueryInformationFile");
static VOLUME_CLASSES: super::ClassReport = super::ClassReport::new("NtQueryVolumeInformationFile");

/// FileMaximumInformation d'XP : les classes vont de 1 à 40.
const FILE_MAXIMUM_INFORMATION: u32 = 41;

fn status(result: Result<(), NtStatus>) -> NtStatus {
    result.map_or_else(|status| status, |()| STATUS_SUCCESS)
}

/// Le fichier que désignent les attributs en `attributes`, pour lire ses
/// attributs ; un pilote dit pourquoi son fichier n'en a pas
/// (`STATUS_INVALID_INFO_CLASS` pour `\??\NUL`).
fn open_by_attributes(attributes: u32) -> Result<(Arc<Object<File>>, u32), NtStatus> {
    let captured = capture_attributes(attributes)?;
    let name = captured.name.unwrap_or_default();
    let object = open_name(&name, captured.root.as_ref(), captured.attributes)?;
    if let Some(device_file) = ob::downcast::<io_manager::DeviceFile>(&object) {
        device_file.control().query_information(FILE_BASIC_INFORMATION)?;
    }
    let file = ob::downcast::<File>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    Ok((file, captured.attributes))
}

/// Ce que demande une ouverture (NtCreateFile, NtOpenFile).
struct Open {
    desired: u32,
    /// `FILE_ATTRIBUTE_*` d'un fichier créé.
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
    /// EaBuffer et EaLength.
    extended_attributes: (u32, u32),
}

/// La plus longue liste d'attributs étendus, bornée comme le tampon d'un
/// contrôle (`sys::device`) : un appel ne prend pas plus de pool.
const EXTENDED_ATTRIBUTES: usize = 64 * 1024;

/// La liste d'attributs étendus de l'appelant, copiée et vérifiée comme par
/// IoCreateFile (IoCheckEaBufferValidity) ; vide sans tampon ou sans longueur.
fn capture_extended_attributes((address, length): (u32, u32)) -> Result<Vec<u8>, NtStatus> {
    let length = length as usize;
    if address == 0 || length == 0 {
        return Ok(Vec::new());
    }
    if length > EXTENDED_ATTRIBUTES {
        return Err(STATUS_EA_TOO_LARGE);
    }
    ke::usermem::probe_for_read(u64::from(address), length, 4)?;
    let mut list = alloc::vec![0; length];
    ke::usermem::copy_from_user(&mut list, u64::from(address))?;
    ExtendedAttribute::is_list(&list).then_some(list).ok_or(STATUS_EA_LIST_INCONSISTENT)
}

/// Le fichier que désigne `name` : le nom d'un périphérique de pilote, sans
/// suite, ouvre le périphérique lui-même (`\Device\Svga0`).
fn open_name(name: &str, root: Option<&ObjectRef>, attributes: u32) -> Result<ObjectRef, NtStatus> {
    let object = ob::namespace().open(name, root, None, attributes)?;
    if let Some(device) = ob::downcast::<io_manager::Device>(&object) {
        return device.open_itself().map(|file| -> ObjectRef { file });
    }
    object.is_type(&FILE_TYPE).then_some(object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)
}

/// IoCreateFile : ouvre le fichier que désignent les attributs en
/// `attributes` selon `open`, met son handle en `out` (0 d'abord) et le bloc
/// d'état en `iosb`. Dans une région critique : un thread tué entre
/// l'ouverture et son handle laisserait un fichier que rien ne fermerait.
fn create_file(out: u32, attributes: u32, iosb: u32, open: Open) -> Result<(), NtStatus> {
    let both = FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE;
    // FILE_DELETE_ON_CLOSE needs DELETE in the desired access, else
    // STATUS_INVALID_PARAMETER, as IopCreateFile (ZwCreateFile documents it):
    // CreateFileW of kernel32 adds DELETE for FILE_FLAG_DELETE_ON_CLOSE.
    if open.options & !FILE_VALID_OPTION_FLAGS != 0
        || open.share & !FILE_SHARE_VALID_FLAGS != 0
        || open.disposition > FILE_MAXIMUM_DISPOSITION
        || open.options & both == both
        || (open.options & FILE_DELETE_ON_CLOSE != 0 && open.desired & AccessMask::DELETE.0 == 0)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let extended_attributes = capture_extended_attributes(open.extended_attributes)?;
    let out = UserPtr::<u32>::new(out);
    out.write(&0)?;
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    let captured = capture_raw_attributes(attributes)?;
    let attributes = captured.attributes;
    let opening = super::device::Opening {
        desired: open.desired,
        options: open.options,
        attributes,
        extended_attributes: &extended_attributes,
    };
    // A name relative to a driver's file goes to it as it is (a KS pin
    // under its filter: binary after its first `\`).
    if let Some(parent) = captured.root.as_ref().and_then(ob::downcast::<io_manager::DeviceFile>) {
        let units = captured.name.unwrap_or_default();
        return super::device::open_relative(&parent, &units, &out, iosb, &opening);
    }
    let name = match captured.name {
        None => alloc::string::String::new(),
        Some(units) => alloc::string::String::from_utf16(&units).map_err(|_| STATUS_OBJECT_NAME_INVALID)?,
    };
    let root = captured.root.as_ref();
    let namespace = ob::namespace();
    let (file, information, granted) = match open_name(&name, root, attributes) {
        Ok(object) => {
            if let Some(device_file) = ob::downcast::<io_manager::DeviceFile>(&object) {
                return super::device::open(device_file, &out, iosb, &opening);
            }
            // Nothing is open yet: looking a name up leaves a volume and a pipe
            // as they were.
            if !extended_attributes.is_empty() {
                return Err(STATUS_EAS_NOT_SUPPORTED);
            }
            if let Some(pipe) = ob::downcast::<io_manager::PipeFile>(&object) {
                return super::pipe::open(pipe, &out, iosb, open.desired, open.options, attributes);
            }
            let file = ob::downcast::<File>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
            // A trailing `\` names a directory only (vfatfs's VfatCreateFile).
            if name.ends_with('\\') && !file.is_directory() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            let granted = file.granted_access(AccessMask(open.desired))?;
            // Counted before the disposition is applied: a last close that
            // deletes the file waits for it, or it finds the file gone.
            file.begin_open(open.options)?;
            let information = io_manager::check_open(&file, open.disposition, open.options, granted)
                .inspect_err(|_| file.abandon_open())?;
            (file, information, granted)
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND) if io_manager::creates(open.disposition) => {
            if !extended_attributes.is_empty() {
                return Err(STATUS_EAS_NOT_SUPPORTED);
            }
            io_manager::check_disposition(open.disposition, open.options)?;
            let (directory, last) = io_manager::split_to_create(&name, open.options)?;
            // The directory exists: without it, the name's own lookup would
            // have found its path missing (STATUS_OBJECT_PATH_NOT_FOUND).
            let directory = namespace.open(directory, root, Some(&FILE_TYPE), attributes)?;
            let directory = ob::downcast::<File>(&directory).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
            let as_directory = open.options & FILE_DIRECTORY_FILE != 0;
            let file = directory.create_child(last, as_directory, open.file_attributes)?;
            let granted = file.granted_access(AccessMask(open.desired))?;
            file.begin_open(open.options)?;
            (file, FILE_CREATED, granted)
        }
        Err(status) => return Err(status),
    };
    file.set_mode(open.options);
    let process = super::current_process();
    let handle_attributes = HandleAttributes { inherit: attributes & OBJ_INHERIT != 0, protect_from_close: false };
    let handle =
        process.handle_table.insert(file.clone(), granted, handle_attributes).inspect_err(|_| file.abandon_open())?;
    give_handle(&out, handle)?;
    let block = IoStatusBlock32 { status: STATUS_SUCCESS.0, information };
    if let Err(fault) = ke::usermem::copy_to_user(u64::from(iosb), &block.to_bytes()) {
        let _ = process.handle_table.close(handle);
        return Err(fault);
    }
    Ok(())
}

/// NtCreateFile(*FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
/// AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
/// CreateOptions, EaBuffer, EaLength) : un handle sur le fichier ou le
/// répertoire que désignent les attributs, ouvert, écrasé ou créé selon la
/// disposition (`FILE_CREATED` pour un nom absent, dans un répertoire qui
/// existe : `STATUS_OBJECT_PATH_NOT_FOUND` sinon).
pub(super) fn nt_create_file(arguments: &[u32]) -> NtStatus {
    let [out, desired, attributes, iosb, _allocation, file_attributes, share, disposition, options, ea, ea_length] =
        arguments[..11]
    else {
        unreachable!("11 arguments")
    };
    let extended_attributes = (ea, ea_length);
    let open = Open { desired, file_attributes, share, disposition, options, extended_attributes };
    status(create_file(out, attributes, iosb, open))
}

/// NtOpenFile(*FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
/// ShareAccess, OpenOptions) : NtCreateFile avec `FILE_OPEN`.
pub(super) fn nt_open_file(arguments: &[u32]) -> NtStatus {
    let [out, desired, attributes, iosb, share, options] = arguments[..6] else { unreachable!("6 arguments") };
    let disposition = FILE_OPEN;
    let open = Open { desired, file_attributes: 0, share, disposition, options, extended_attributes: (0, 0) };
    status(create_file(out, attributes, iosb, open))
}

/// Écrit `bytes` en `buffer`, d'au moins leur taille.
fn write_information(bytes: &[u8], buffer: u32) -> Result<(), NtStatus> {
    ke::usermem::probe_for_write(u64::from(buffer), bytes.len(), 4)?;
    ke::usermem::copy_to_user(u64::from(buffer), bytes)
}

/// NtQueryAttributesFile(ObjectAttributes, *FileInformation) : la
/// FILE_BASIC_INFORMATION du fichier que désignent les attributs, sans
/// handle.
pub(super) fn nt_query_attributes_file(arguments: &[u32]) -> NtStatus {
    status(
        open_by_attributes(arguments[0])
            .and_then(|(file, _)| write_information(&file.basic_information()?.to_bytes(), arguments[1])),
    )
}

/// NtQueryFullAttributesFile(ObjectAttributes, *FileInformation) : sa
/// FILE_NETWORK_OPEN_INFORMATION.
pub(super) fn nt_query_full_attributes_file(arguments: &[u32]) -> NtStatus {
    status(
        open_by_attributes(arguments[0])
            .and_then(|(file, _)| write_information(&file.network_open_information()?.to_bytes(), arguments[1])),
    )
}

/// NtQueryInformationFile(FileHandle, IoStatusBlock, FileInformation,
/// Length, FileInformationClass) : FileBasic (`FILE_READ_ATTRIBUTES`),
/// FileStandard, FileInternal (le numéro du fichier sur son volume, que
/// GetFileInformationByHandle demande : `io_manager::File::internal_information`),
/// FileEa (0 : ni la FAT ni NPFS n'ont d'attributs étendus),
/// FileName (le chemin depuis la racine du volume),
/// FilePosition, FileNetworkOpenInformation ou FileAttributeTagInformation
/// (`FILE_READ_ATTRIBUTES` ; l'étiquette 0, sans point d'analyse) ;
/// sur un tube, FileName (`\nom`), FileInternal (0, comme NPFS de ReactOS),
/// FilePipe et FilePipeLocalInformation (`FILE_READ_ATTRIBUTES`,
/// [`super::pipe::query_information`]).
/// `STATUS_INFO_LENGTH_MISMATCH` sous la taille de la classe ; un nom
/// coupé : `STATUS_BUFFER_OVERFLOW`, sa longueur entière dans
/// `FileNameLength`. Un fichier de pilote : [`super::device::information`],
/// aussi pour les droits du handle, le mode et l'alignement.
pub(super) fn nt_query_information_file(arguments: &[u32]) -> NtStatus {
    query_information_file(arguments).unwrap_or_else(|status| status)
}

/// Le plus grand tampon que remplit une classe de longueur variable : un
/// chemin (`MAX_PATH`), un nom de volume.
const VARIABLE_INFORMATION: usize = 4096;

/// Écrit `information` en `buffer` et le bloc d'état en `iosb` : `status`
/// (un succès ou `STATUS_BUFFER_OVERFLOW`) et la taille écrite.
fn give_information(information: &[u8], status: NtStatus, iosb: u32, buffer: u32) -> Result<NtStatus, NtStatus> {
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    write_information(information, buffer)?;
    write_iosb(iosb, status, information.len() as u32)?;
    Ok(status)
}

/// Les octets de `encoded` (une structure suivie d'un nom, dans `out`), et
/// `STATUS_BUFFER_OVERFLOW` si le nom est coupé.
fn variable(out: &[u8], encoded: Option<(usize, bool)>) -> (Vec<u8>, NtStatus) {
    let (written, cut) = encoded.unwrap_or((0, false));
    (out[..written].to_vec(), if cut { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS })
}

fn query_information_file(arguments: &[u32]) -> Result<NtStatus, NtStatus> {
    let [handle, iosb, buffer, length, class] = arguments[..5] else { unreachable!("5 arguments") };
    if class == 0 || class >= FILE_MAXIMUM_INFORMATION {
        return Err(STATUS_INVALID_INFO_CLASS);
    }
    let device = super::device::opened(handle);
    // The size and the right of each class, checked in this order, as on XP.
    let (size, access) = match class {
        FILE_BASIC_INFORMATION => (size_of::<FileBasicInformation>(), FILE_READ_ATTRIBUTES),
        FILE_STANDARD_INFORMATION => (size_of::<FileStandardInformation>(), 0),
        FILE_INTERNAL_INFORMATION => (size_of::<FileInternalInformation>(), 0),
        FILE_EA_INFORMATION => (size_of::<FileEaInformation>(), 0),
        FILE_NAME_INFORMATION => (size_of::<FileNameInformation>(), 0),
        FILE_POSITION_INFORMATION => (size_of::<FilePositionInformation>(), 0),
        FILE_NETWORK_OPEN_INFORMATION => (size_of::<FileNetworkOpenInformation>(), FILE_READ_ATTRIBUTES),
        FILE_ATTRIBUTE_TAG_INFORMATION => (size_of::<FileAttributeTagInformation>(), FILE_READ_ATTRIBUTES),
        FILE_PIPE_INFORMATION => (size_of::<FilePipeInformation>(), FILE_READ_ATTRIBUTES),
        FILE_PIPE_LOCAL_INFORMATION => (size_of::<FilePipeLocalInformation>(), FILE_READ_ATTRIBUTES),
        FILE_ACCESS_INFORMATION | FILE_MODE_INFORMATION | FILE_ALIGNMENT_INFORMATION if device.is_some() => (4, 0),
        _ if device.is_some() => return Err(STATUS_INVALID_INFO_CLASS),
        // NT rend INVALID_INFO_CLASS pour une classe qu'il ne connaît pas
        // (l'apitest NtQueryInformationFile le vérifie).
        _ => return Err(FILE_CLASSES.report_invalid_class(class)),
    };
    if (length as usize) < size {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if let Some((file, granted)) = device {
        if !granted.contains(AccessMask(access)) {
            return Err(STATUS_ACCESS_DENIED);
        }
        let information = super::device::information(&file, granted, class)?;
        return give_information(&information, STATUS_SUCCESS, iosb, buffer);
    }
    if class == FILE_EA_INFORMATION {
        // Neither FAT (as Io writes it) nor NPFS keeps extended attributes:
        // the handle is checked, the size is 0 (CopyFileW asks before
        // copying them, userenv's CopyDirectory through it).
        super::current_process().handle_table.reference(Handle(handle), None, AccessMask::NONE)?;
        return give_information(&FileEaInformation { ea_size: 0 }.to_bytes(), STATUS_SUCCESS, iosb, buffer);
    }
    if let Some(pipe) = super::pipe::pipe_file(handle, AccessMask(access))? {
        let (information, status) = match class {
            FILE_NAME_INFORMATION => {
                let name: Vec<u16> = pipe.pipe_name().encode_utf16().collect();
                let mut out = alloc::vec![0u8; (length as usize).min(VARIABLE_INFORMATION)];
                let encoded = FileNameInformation::encode(&name, &mut out);
                variable(&out, encoded)
            }
            // NPFS names no pipe by a number: 0 (NpQueryInternalInfo).
            FILE_INTERNAL_INFORMATION => {
                (FileInternalInformation { index_number: 0 }.to_bytes().into(), STATUS_SUCCESS)
            }
            _ => (super::pipe::query_information(&pipe, class)?, STATUS_SUCCESS),
        };
        return give_information(&information, status, iosb, buffer);
    }
    if matches!(class, FILE_PIPE_INFORMATION | FILE_PIPE_LOCAL_INFORMATION) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let file =
        super::current_process().handle_table.reference_as::<File>(Handle(handle), &FILE_TYPE, AccessMask(access))?;
    let (information, status): (Vec<u8>, NtStatus) = match class {
        FILE_BASIC_INFORMATION => (file.basic_information()?.to_bytes().into(), STATUS_SUCCESS),
        FILE_STANDARD_INFORMATION => (file.standard_information()?.to_bytes().into(), STATUS_SUCCESS),
        FILE_INTERNAL_INFORMATION => (file.internal_information()?.to_bytes().into(), STATUS_SUCCESS),
        FILE_NAME_INFORMATION => {
            let name: Vec<u16> = file.path().encode_utf16().collect();
            let mut out = alloc::vec![0u8; (length as usize).min(VARIABLE_INFORMATION)];
            let encoded = FileNameInformation::encode(&name, &mut out);
            variable(&out, encoded)
        }
        FILE_POSITION_INFORMATION => {
            (FilePositionInformation { current_byte_offset: file.position() }.to_bytes().into(), STATUS_SUCCESS)
        }
        FILE_ATTRIBUTE_TAG_INFORMATION => (file.attribute_tag_information()?.to_bytes().into(), STATUS_SUCCESS),
        _ => (file.network_open_information()?.to_bytes().into(), STATUS_SUCCESS),
    };
    give_information(&information, status, iosb, buffer)
}

/// NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation,
/// Length, FsInformationClass), sans droit particulier :
/// FileFsVolumeInformation (le numéro de série et le nom du volume),
/// FileFsSizeInformation et FileFsFullSizeInformation (ses clusters, dont
/// les libres), FileFsDeviceInformation (que le gestionnaire d'E/S rend
/// lui-même), FileFsAttributeInformation (FAT32 : noms gardés avec leur
/// casse, en Unicode, de 255 caractères au plus) ; d'un tube, seulement
/// FileFsDeviceInformation (FILE_DEVICE_NAMED_PIPE) ; d'un fichier de pilote,
/// aussi (`io_manager::device_file::DeviceControl::device_information`).
/// `STATUS_INFO_LENGTH_MISMATCH` sous la taille de la classe ; un nom coupé :
/// `STATUS_BUFFER_OVERFLOW`, sa longueur entière dans la structure.
pub(super) fn nt_query_volume_information_file(arguments: &[u32]) -> NtStatus {
    query_volume_information_file(arguments).unwrap_or_else(|status| status)
}

fn query_volume_information_file(arguments: &[u32]) -> Result<NtStatus, NtStatus> {
    let [handle, iosb, buffer, length, class] = arguments[..5] else { unreachable!("5 arguments") };
    if class == 0 || class >= FILE_FS_MAXIMUM_INFORMATION {
        return Err(STATUS_INVALID_INFO_CLASS);
    }
    let device = super::device::opened(handle);
    let size = match class {
        FILE_FS_VOLUME_INFORMATION => size_of::<FileFsVolumeInformation>(),
        FILE_FS_SIZE_INFORMATION => size_of::<FileFsSizeInformation>(),
        FILE_FS_DEVICE_INFORMATION => size_of::<FileFsDeviceInformation>(),
        FILE_FS_ATTRIBUTE_INFORMATION => size_of::<FileFsAttributeInformation>(),
        FILE_FS_FULL_SIZE_INFORMATION => size_of::<FileFsFullSizeInformation>(),
        // FileFsLabelInformation is only set.
        FILE_FS_LABEL_INFORMATION if device.is_some() => return Err(STATUS_INVALID_INFO_CLASS),
        _ if device.is_some() => return Err(STATUS_INVALID_DEVICE_REQUEST),
        _ => return Err(VOLUME_CLASSES.report(class)),
    };
    if (length as usize) < size {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if let Some((file, _)) = device {
        let information = file.control().device_information().filter(|_| class == FILE_FS_DEVICE_INFORMATION);
        let information = information.ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        return give_information(&information.to_bytes(), STATUS_SUCCESS, iosb, buffer);
    }
    if super::pipe::pipe_file(handle, AccessMask::NONE)?.is_some() {
        if class != FILE_FS_DEVICE_INFORMATION {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        return give_information(&super::pipe::device_information().to_bytes(), STATUS_SUCCESS, iosb, buffer);
    }
    let file =
        super::current_process().handle_table.reference_as::<File>(Handle(handle), &FILE_TYPE, AccessMask::NONE)?;
    let mut out = alloc::vec![0u8; (length as usize).min(VARIABLE_INFORMATION)];
    let (information, status): (Vec<u8>, NtStatus) = match class {
        FILE_FS_VOLUME_INFORMATION => {
            let volume = file.volume_label()?;
            let fixed = FileFsVolumeInformation { volume_serial_number: volume.serial, ..Default::default() };
            let encoded = fixed.encode(&volume.label, &mut out);
            variable(&out, encoded)
        }
        FILE_FS_ATTRIBUTE_INFORMATION => {
            let (filesystem, attributes) = file.filesystem_information();
            let name: Vec<u16> = filesystem.encode_utf16().collect();
            let fixed = FileFsAttributeInformation {
                file_system_attributes: attributes,
                maximum_component_name_length: file.longest_name(),
                ..Default::default()
            };
            let encoded = fixed.encode(&name, &mut out);
            variable(&out, encoded)
        }
        FILE_FS_SIZE_INFORMATION => {
            let space = file.space()?;
            let information = FileFsSizeInformation {
                total_allocation_units: space.total_clusters,
                available_allocation_units: space.free_clusters,
                sectors_per_allocation_unit: space.sectors_per_cluster,
                bytes_per_sector: space.bytes_per_sector,
            };
            (information.to_bytes().into(), STATUS_SUCCESS)
        }
        FILE_FS_FULL_SIZE_INFORMATION => {
            let space = file.space()?;
            let information = FileFsFullSizeInformation {
                total_allocation_units: space.total_clusters,
                caller_available_allocation_units: space.free_clusters,
                actual_available_allocation_units: space.free_clusters,
                sectors_per_allocation_unit: space.sectors_per_cluster,
                bytes_per_sector: space.bytes_per_sector,
            };
            (information.to_bytes().into(), STATUS_SUCCESS)
        }
        _ => (file.device_information().to_bytes().into(), STATUS_SUCCESS),
    };
    give_information(&information, status, iosb, buffer)
}

/// Les données d'un appel passent par des tampons de cette taille.
const CHUNK: usize = 64 << 10;

/// Une E/S asynchrone a déjà été demandée.
static ASYNC_REPORTED: AtomicBool = AtomicBool::new(false);

/// Le bloc d'état `block` en `iosb`.
fn write_iosb(iosb: u32, status: NtStatus, information: u32) -> Result<(), NtStatus> {
    let block = IoStatusBlock32 { status: status.0, information };
    ke::usermem::copy_to_user(u64::from(iosb), &block.to_bytes())
}

/// NtReadFile et NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext,
/// IoStatusBlock, Buffer, Length, ByteOffset, Key) : `Key` est un `PULONG`
/// optionnel (la clé des verrous, 0 sans lui), à la différence de celui,
/// par valeur, de NtLockFile ; la position vient de
/// `ByteOffset`, ou de celle du fichier s'il est synchrone (sans
/// `ByteOffset`, ou `FILE_USE_FILE_POINTER_POSITION`) ;
/// `FILE_WRITE_TO_END_OF_FILE` écrit à la fin.
fn transfer(arguments: &[u32], write: bool) -> Result<(), NtStatus> {
    let [handle, event, apc_routine, _apc_context, iosb, buffer, length, byte_offset, key] = arguments[..9] else {
        unreachable!("9 arguments")
    };
    if event != 0 || apc_routine != 0 {
        if !ASYNC_REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("sys: NtReadFile/NtWriteFile with an event or an APC is not implemented");
        }
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    let table = &super::current_process().handle_table;
    let file = table.reference_as::<File>(Handle(handle), &FILE_TYPE, AccessMask::NONE)?;
    let (granted, _) = table.query(Handle(handle))?;
    if file.is_directory() {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    let requested = match byte_offset {
        0 => None,
        at => Some(UserPtr::<u64>::new(at).read()? as i64),
    };
    let synchronous = file.is_synchronous();
    let offset = match requested {
        None | Some(FILE_USE_FILE_POINTER_POSITION) if synchronous => file.position(),
        Some(FILE_WRITE_TO_END_OF_FILE) if write => file.node()?.size,
        Some(offset) if offset >= 0 => offset as u64,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let needed = match (write, requested) {
        (true, Some(FILE_WRITE_TO_END_OF_FILE)) => FILE_WRITE_DATA | FILE_APPEND_DATA,
        (true, _) => FILE_WRITE_DATA,
        (false, _) => FILE_READ_DATA,
    };
    if !granted.intersects(AccessMask(needed)) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let key = match key {
        0 => 0,
        at => UserPtr::<u32>::new(at).read()?,
    };
    let owner = file.lock_owner(super::current_process().pid(), key);
    if write {
        file.check_write(offset, u64::from(length), owner)?;
    } else {
        file.check_read(offset, u64::from(length), owner)?;
    }
    let length = length as usize;
    if write {
        ke::usermem::probe_for_read(u64::from(buffer), length, 1)?;
    } else {
        ke::usermem::probe_for_write(u64::from(buffer), length, 1)?;
        if length > 0 && offset >= file.node()?.size {
            write_iosb(iosb, STATUS_END_OF_FILE, 0)?;
            return Err(STATUS_END_OF_FILE);
        }
    }
    let mut done = 0usize;
    let mut chunk = alloc::vec![0u8; length.min(CHUNK)];
    while done < length {
        let take = (length - done).min(CHUNK);
        let at = u64::from(buffer) + done as u64;
        if write {
            ke::usermem::copy_from_user(&mut chunk[..take], at)?;
            file.write(offset + done as u64, &chunk[..take])?;
            done += take;
        } else {
            let read = file.read(offset + done as u64, &mut chunk[..take])?;
            ke::usermem::copy_to_user(at, &chunk[..read])?;
            done += read;
            if read < take {
                break;
            }
        }
    }
    if synchronous {
        file.set_position(offset + done as u64);
    }
    write_iosb(iosb, STATUS_SUCCESS, done as u32)
}

/// NtReadFile : lit au plus `Length` octets (`FILE_READ_DATA`) ;
/// `STATUS_END_OF_FILE` à la fin, le bloc d'état écrit. Un tube :
/// [`super::pipe::read_write`] ; un fichier de pilote :
/// [`super::device::read_write`].
pub(super) fn nt_read_file(arguments: &[u32]) -> NtStatus {
    if let Some(status) = super::device::read_write(arguments, false) {
        return status;
    }
    match super::pipe::pipe_file(arguments[0], AccessMask::NONE) {
        Ok(Some(pipe)) => super::pipe::read_write(pipe, arguments, false),
        _ => status(transfer(arguments, false)),
    }
}

/// NtWriteFile : écrit `Length` octets (`FILE_WRITE_DATA`, ou
/// `FILE_APPEND_DATA` à la fin), le fichier grandit pour les tenir. Un
/// tube : [`super::pipe::read_write`] ; un fichier de pilote :
/// [`super::device::read_write`].
pub(super) fn nt_write_file(arguments: &[u32]) -> NtStatus {
    if let Some(status) = super::device::read_write(arguments, true) {
        return status;
    }
    match super::pipe::pipe_file(arguments[0], AccessMask::NONE) {
        Ok(Some(pipe)) => super::pipe::read_write(pipe, arguments, true),
        _ => status(transfer(arguments, true)),
    }
}

/// NtFlushBuffersFile(FileHandle, IoStatusBlock) : chaque écriture va droit
/// au périphérique, qui vide son cache (FLUSH CACHE d'un disque ATA) ; le
/// bloc d'état est écrit. Un fichier de pilote n'a rien à vider
/// (`STATUS_INVALID_DEVICE_REQUEST`).
pub(super) fn nt_flush_buffers_file(arguments: &[u32]) -> NtStatus {
    status((|| {
        if super::device::opened(arguments[0]).is_some() {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        let file = super::current_process().handle_table.reference_as::<File>(
            Handle(arguments[0]),
            &FILE_TYPE,
            AccessMask::NONE,
        )?;
        ke::usermem::probe_for_write(u64::from(arguments[1]), size_of::<IoStatusBlock32>(), 4)?;
        file.flush()?;
        write_iosb(arguments[1], STATUS_SUCCESS, 0)
    })())
}

/// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
/// IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
/// OutputBuffer, OutputBufferLength). Les contrôles privés de Mino :
/// l'aperçu (`IOCTL_MINO_SETUP_QUERY`) rend l'inventaire sûr et le plan
/// GPT/FAT de l'installateur ; la préparation (`IOCTL_MINO_SETUP_PREPARE`)
/// écrit les tables GPT du plan sur le disque que son jeton décrit, puis
/// les relit pour les vérifier — elle ne formate pas et ne copie rien. Le
/// handle d'un fichier du volume courant sert d'ancrage : l'aperçu exige
/// `FILE_READ_ATTRIBUTES`, la préparation `FILE_WRITE_ATTRIBUTES`, en plus
/// du jeton.
pub(super) fn nt_device_io_control_file(arguments: &[u32]) -> NtStatus {
    // A driver's file (the sound card's KS filter, ADR-030): `sys::device`.
    if let Some(status) = super::device::device_io_control(arguments) {
        return status;
    }
    status(device_io_control_file(arguments))
}

fn device_io_control_file(arguments: &[u32]) -> Result<(), NtStatus> {
    let [handle, event, apc_routine, _apc_context, iosb, code, input, input_length, output, output_length] =
        arguments[..10]
    else {
        unreachable!("10 arguments")
    };
    if event != 0 || apc_routine != 0 {
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    match code {
        IOCTL_MINO_SETUP_QUERY => {
            if input != 0 || input_length != 0 {
                return Err(STATUS_INVALID_DEVICE_REQUEST);
            }
            if (output_length as usize) < SETUP_PREVIEW_SIZE {
                return Err(abi::ntstatus::STATUS_BUFFER_TOO_SMALL);
            }
            ke::usermem::probe_for_write(u64::from(output), SETUP_PREVIEW_SIZE, 4)?;
            let _file = super::current_process().handle_table.reference_as::<File>(
                Handle(handle),
                &FILE_TYPE,
                AccessMask(FILE_READ_ATTRIBUTES),
            )?;
            let bytes = io_manager::install::preview().to_bytes();
            ke::usermem::copy_to_user(u64::from(output), &bytes)?;
            write_iosb(iosb, STATUS_SUCCESS, bytes.len() as u32)
        }
        IOCTL_MINO_SETUP_PREPARE => {
            if (input_length as usize) != SETUP_PREPARE_SIZE || output_length != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            ke::usermem::probe_for_read(u64::from(input), SETUP_PREPARE_SIZE, 4)?;
            let mut request_bytes = [0u8; SETUP_PREPARE_SIZE];
            ke::usermem::copy_from_user(&mut request_bytes, u64::from(input))?;
            // Une autre version du contrat ne se discute pas.
            let request = SetupPrepare::from_bytes(request_bytes).ok_or(STATUS_REVISION_MISMATCH)?;
            let _file = super::current_process().handle_table.reference_as::<File>(
                Handle(handle),
                &FILE_TYPE,
                AccessMask(FILE_WRITE_ATTRIBUTES),
            )?;
            match io_manager::install::prepare(request.disk_number, request.plan_token) {
                Ok(layout) => {
                    let [esp, system] = [layout.partitions().first(), layout.partitions().get(1)];
                    log::info!(
                        "[m4] install: prepare: GPT of disk {} written and re-read (ESP {:?}, system {:?})",
                        request.disk_number,
                        esp.map(|partition| partition.first_lba..=partition.last_lba),
                        system.map(|partition| partition.first_lba..=partition.last_lba)
                    );
                    write_iosb(iosb, STATUS_SUCCESS, 0)
                }
                Err(error) => {
                    log::warn!("[m4] install: prepare refused: {error:?}");
                    Err(prepare_status(error))
                }
            }
        }
        IOCTL_MINO_SETUP_FORMAT => {
            if (input_length as usize) != SETUP_PREPARE_SIZE || output_length != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            ke::usermem::probe_for_read(u64::from(input), SETUP_PREPARE_SIZE, 4)?;
            let mut request_bytes = [0u8; SETUP_PREPARE_SIZE];
            ke::usermem::copy_from_user(&mut request_bytes, u64::from(input))?;
            let request = SetupPrepare::from_bytes(request_bytes).ok_or(STATUS_REVISION_MISMATCH)?;
            let _file = super::current_process().handle_table.reference_as::<File>(
                Handle(handle),
                &FILE_TYPE,
                AccessMask(FILE_WRITE_ATTRIBUTES),
            )?;
            match io_manager::install::format(request.disk_number, request.plan_token) {
                Ok((esp, system)) => {
                    log::info!(
                        "[m4] install: format: ESP {} sectors, system {} sectors, FAT32 mounted by the kernel",
                        esp.total_sectors,
                        system.total_sectors
                    );
                    write_iosb(iosb, STATUS_SUCCESS, 0)
                }
                Err(error) => {
                    log::warn!("[m4] install: format refused: {error:?}");
                    Err(prepare_status(error))
                }
            }
        }
        IOCTL_MINO_SETUP_COPY => {
            if (input_length as usize) != SETUP_PREPARE_SIZE || output_length != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            ke::usermem::probe_for_read(u64::from(input), SETUP_PREPARE_SIZE, 4)?;
            let mut request_bytes = [0u8; SETUP_PREPARE_SIZE];
            ke::usermem::copy_from_user(&mut request_bytes, u64::from(input))?;
            let request = SetupPrepare::from_bytes(request_bytes).ok_or(STATUS_REVISION_MISMATCH)?;
            let _file = super::current_process().handle_table.reference_as::<File>(
                Handle(handle),
                &FILE_TYPE,
                AccessMask(FILE_WRITE_ATTRIBUTES),
            )?;
            match io_manager::install::copy_files(request.disk_number, request.plan_token) {
                Ok(report) => {
                    log::info!(
                        "[m4] install: copy: {} files, {} directories, {} bytes to disk {}",
                        report.files,
                        report.directories,
                        report.bytes,
                        request.disk_number
                    );
                    write_iosb(iosb, STATUS_SUCCESS, 0)
                }
                Err(error) => {
                    log::warn!("[m4] install: copy refused: {error:?}");
                    Err(prepare_status(error))
                }
            }
        }
        _ => Err(STATUS_INVALID_DEVICE_REQUEST),
    }
}

/// Le statut NT de chaque refus de la préparation.
fn prepare_status(error: io_manager::install::PrepareError) -> NtStatus {
    use io_manager::install::PrepareError as Error;
    match error {
        Error::Protected => STATUS_ACCESS_DENIED,
        Error::NoTarget => STATUS_NO_SUCH_DEVICE,
        Error::TokenMismatch => STATUS_REVISION_MISMATCH,
        Error::NotBlank => STATUS_OBJECT_NAME_COLLISION,
        Error::CapacityMismatch => STATUS_INVALID_PARAMETER,
        Error::Busy => STATUS_DEVICE_BUSY,
        Error::NotPrepared => STATUS_DEVICE_NOT_READY,
        Error::Io => STATUS_IO_DEVICE_ERROR,
        Error::DiskFull => STATUS_DISK_FULL,
    }
}

/// Les classes de NtSetInformationFile demandées sans être implémentées.
pub(super) static SET_CLASSES: super::ClassReport = super::ClassReport::new("NtSetInformationFile");

/// NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
/// FileInformationClass) : FileBasicInformation (les dates et les attributs,
/// `FILE_WRITE_ATTRIBUTES` ; 0 laisse un champ comme il est),
/// FilePositionInformation (la position), FileEndOfFileInformation (la
/// taille, `FILE_WRITE_DATA`), FileAllocationInformation (la place
/// réservée, `FILE_WRITE_DATA` : `io_manager::File::set_allocation_size`) et
/// FileDispositionInformation (l'effacement en attente ou annulé, `DELETE` :
/// `io_manager::File::set_delete_pending`), FileRenameInformation (un
/// nouveau nom sur le même volume, `DELETE` : [`rename_file`]) ;
/// FilePipeInformation d'un tube (ses modes, `FILE_WRITE_ATTRIBUTES`) ;
/// FileCompletionInformation d'un tube ou du fichier d'un pilote (son port de
/// complétion : [`super::completion::associate_file`]).
pub(super) fn nt_set_information_file(arguments: &[u32]) -> NtStatus {
    status(set_information_file(arguments))
}

fn set_information_file(arguments: &[u32]) -> Result<(), NtStatus> {
    let [handle, iosb, buffer, length, class] = arguments[..5] else { unreachable!("5 arguments") };
    if class == 0 || class >= FILE_MAXIMUM_INFORMATION {
        return Err(STATUS_INVALID_INFO_CLASS);
    }
    let (size, access) = match class {
        FILE_BASIC_INFORMATION => (size_of::<FileBasicInformation>(), FILE_WRITE_ATTRIBUTES),
        FILE_POSITION_INFORMATION => (size_of::<FilePositionInformation>(), 0),
        FILE_END_OF_FILE_INFORMATION | FILE_ALLOCATION_INFORMATION => (8, FILE_WRITE_DATA),
        // FILE_DISPOSITION_INFORMATION: a BOOLEAN.
        FILE_DISPOSITION_INFORMATION => (1, AccessMask::DELETE.0),
        FILE_RENAME_INFORMATION => (size_of::<FileRenameInformation32>(), AccessMask::DELETE.0),
        FILE_PIPE_INFORMATION => (size_of::<FilePipeInformation>(), FILE_WRITE_ATTRIBUTES),
        FILE_COMPLETION_INFORMATION => (size_of::<FileCompletionInformation32>(), 0),
        _ => return Err(SET_CLASSES.report(class)),
    };
    if (length as usize) < size {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if class == FILE_COMPLETION_INFORMATION {
        return super::completion::associate_file(handle, iosb, buffer);
    }
    if let Some(pipe) = super::pipe::pipe_file(handle, AccessMask(access))? {
        if class != FILE_PIPE_INFORMATION {
            return Err(STATUS_INVALID_PARAMETER);
        }
        ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
        let mut bytes = [0u8; size_of::<FilePipeInformation>()];
        ke::usermem::probe_for_read(u64::from(buffer), bytes.len(), 4)?;
        ke::usermem::copy_from_user(&mut bytes, u64::from(buffer))?;
        super::pipe::set_pipe_information(&pipe, &bytes)?;
        return write_iosb(iosb, STATUS_SUCCESS, 0);
    }
    if let Some((file, granted)) = super::device::opened(handle) {
        if !granted.contains(AccessMask(access)) {
            return Err(STATUS_ACCESS_DENIED);
        }
        if class != FILE_POSITION_INFORMATION {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
        super::device::set_position(&file, buffer)?;
        return write_iosb(iosb, STATUS_SUCCESS, 0);
    }
    if class == FILE_PIPE_INFORMATION {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let file =
        super::current_process().handle_table.reference_as::<File>(Handle(handle), &FILE_TYPE, AccessMask(access))?;
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    match class {
        FILE_BASIC_INFORMATION => {
            let mut bytes = [0u8; size_of::<FileBasicInformation>()];
            // Aligné sur 4 (sizeof(ULONG)), comme la sonde de ReactOS : sur
            // i386, la variable locale de CopyFileW n'est alignée que sur 4
            // quand la pile de l'appelant l'est.
            ke::usermem::probe_for_read(u64::from(buffer), bytes.len(), 4)?;
            ke::usermem::copy_from_user(&mut bytes, u64::from(buffer))?;
            file.set_basic_information(&FileBasicInformation::from_bytes(&bytes))?;
        }
        FILE_POSITION_INFORMATION => file.set_position(UserPtr::<u64>::new(buffer).read()?),
        FILE_ALLOCATION_INFORMATION => file.set_allocation_size(UserPtr::<u64>::new(buffer).read()?)?,
        FILE_DISPOSITION_INFORMATION => {
            let mut delete = [0u8; 1];
            ke::usermem::probe_for_read(u64::from(buffer), 1, 1)?;
            ke::usermem::copy_from_user(&mut delete, u64::from(buffer))?;
            file.set_delete_pending(delete[0] != 0)?;
        }
        FILE_RENAME_INFORMATION => {
            // The name may be as long as a UNICODE_STRING holds.
            let mut bytes = alloc::vec![0u8; (length as usize).min(RENAME_NAME_OFFSET + usize::from(u16::MAX))];
            ke::usermem::probe_for_read(u64::from(buffer), bytes.len(), 4)?;
            ke::usermem::copy_from_user(&mut bytes, u64::from(buffer))?;
            let rename = FileRename::parse(&bytes).ok_or(STATUS_INVALID_PARAMETER)?;
            let units: Vec<u16> = rename.name_units(&bytes).collect();
            let name = alloc::string::String::from_utf16(&units).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
            rename_file(&file, &rename, &name)?;
        }
        _ => {
            let value = UserPtr::<u64>::new(buffer).read()?;
            if file.is_directory() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            file.set_size(u32::try_from(value).map_err(|_| STATUS_DISK_FULL)?)?;
        }
    }
    write_iosb(iosb, STATUS_SUCCESS, 0)
}

/// FileRenameInformation de `file` vers `name`, comme IopSetInformationFile
/// le donne au système de fichiers : un nom sans `\` et sans répertoire
/// (`RootDirectory`) reste dans le répertoire du fichier ; un nom complet
/// (`\??\C:\GR\a.dll`, ce que passe MoveFileWithProgressW de `kernel32`) va
/// dans le répertoire qu'il désigne, ouvert comme le ferait
/// IopOpenLinkOrRenameTarget ; avec `RootDirectory`, le nom est relatif à
/// ce répertoire ouvert (`STATUS_OBJECT_NAME_INVALID` s'il commence par
/// `\`, comme vfatfs). Un répertoire d'un autre volume, ou ce qui n'est pas
/// un répertoire de volume (un tube), rend `STATUS_NOT_SAME_DEVICE` :
/// MoveFileEx copie alors le fichier si on le lui permet.
fn rename_file(file: &File, rename: &FileRename, name: &str) -> Result<(), NtStatus> {
    let replace = rename.replace_if_exists;
    let root = match rename.root_directory {
        0 if !name.contains('\\') => return file.rename(None, name, replace),
        // A relative path without a directory to start from.
        0 if !name.starts_with('\\') => return Err(STATUS_OBJECT_PATH_SYNTAX_BAD),
        0 => None,
        _ if name.starts_with('\\') => return Err(STATUS_OBJECT_NAME_INVALID),
        handle => {
            Some(super::current_process().handle_table.reference(Handle(handle), Some(&FILE_TYPE), AccessMask::NONE)?)
        }
    };
    let (directory, last) = io_manager::split_last(name);
    let directory = match (directory, &root) {
        ("", Some(root)) => root.clone(),
        (directory, root) => ob::namespace().open(directory, root.as_ref(), Some(&FILE_TYPE), OBJ_CASE_INSENSITIVE)?,
    };
    let directory = ob::downcast::<File>(&directory).ok_or(STATUS_NOT_SAME_DEVICE)?;
    file.rename(Some(&directory), last, replace)
}

/// Les classes de NtQueryDirectoryFile demandées sans être implémentées.
static DIRECTORY_CLASSES: super::ClassReport = super::ClassReport::new("NtQueryDirectoryFile");

/// NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
/// IoStatusBlock, FileInformation, Length, FileInformationClass,
/// ReturnSingleEntry, FileName, RestartScan) : les entrées suivantes du
/// répertoire ouvert (`FILE_LIST_DIRECTORY`) qui répondent à l'expression de
/// sa première requête (`io_manager::File::query_directory`), en
/// FileDirectory, FileFullDirectory, FileBothDirectory ou FileNamesInformation.
///
/// Comme le gestionnaire d'E/S d'XP : le bloc d'état et le tampon sondés et
/// le nom capturé d'abord, puis `STATUS_INFO_LENGTH_MISMATCH` sous la taille
/// de la classe, puis le handle. Le bloc d'état est écrit pour un succès et
/// pour les avertissements (`STATUS_BUFFER_OVERFLOW`, la première entrée
/// coupée ; `STATUS_NO_MORE_FILES`) ; `STATUS_NO_SUCH_FILE` quand la première
/// requête ne trouve rien, `STATUS_INVALID_PARAMETER` pour un fichier.
/// FileIdBothDirectory et FileIdFullDirectoryInformation (sans identifiants
/// de fichiers sur FAT) : `STATUS_NOT_IMPLEMENTED`, journalisé une fois ;
/// une autre classe : `STATUS_INVALID_INFO_CLASS`. Un événement ou une APC
/// de fin : `STATUS_NOT_IMPLEMENTED`, comme NtReadFile.
pub(super) fn nt_query_directory_file(arguments: &[u32]) -> NtStatus {
    query_directory_file(arguments).unwrap_or_else(|status| status)
}

fn query_directory_file(arguments: &[u32]) -> Result<NtStatus, NtStatus> {
    let [handle, event, apc_routine, _apc_context, iosb, buffer, length, class, single, name, restart] =
        arguments[..11]
    else {
        unreachable!("11 arguments")
    };
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    ke::usermem::probe_for_write(u64::from(buffer), length as usize, 4)?;
    let expression = match name {
        0 => None,
        address => Some(capture_unicode_string(address)?),
    };
    if directory_entry_layout(class).is_some_and(|(_, size)| (length as usize) < size) {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if super::device::opened(handle).is_some() {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let file = super::current_process().handle_table.reference_as::<File>(
        Handle(handle),
        &FILE_TYPE,
        AccessMask(FILE_LIST_DIRECTORY),
    )?;
    if event != 0 || apc_routine != 0 {
        if !ASYNC_REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("sys: NtQueryDirectoryFile with an event or an APC is not implemented");
        }
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    if directory_entry_layout(class).is_none() {
        return Err(match class {
            FILE_ID_BOTH_DIRECTORY_INFORMATION | FILE_ID_FULL_DIRECTORY_INFORMATION => DIRECTORY_CLASSES.report(class),
            _ => STATUS_INVALID_INFO_CLASS,
        });
    }
    // BOOLEANs: their low byte.
    let (single, restart) = (single & 0xFF != 0, restart & 0xFF != 0);
    match file.query_directory(class, length as usize, single, expression.as_deref(), restart) {
        Ok((bytes, status)) => {
            ke::usermem::copy_to_user(u64::from(buffer), &bytes)?;
            write_iosb(iosb, status, bytes.len() as u32)?;
            Ok(status)
        }
        Err(STATUS_NO_MORE_FILES) => {
            write_iosb(iosb, STATUS_NO_MORE_FILES, 0)?;
            Err(STATUS_NO_MORE_FILES)
        }
        Err(status) => Err(status),
    }
}

/// Un verrou refusé sans FailImmediately a déjà été demandé.
static LOCK_WAIT_REPORTED: AtomicBool = AtomicBool::new(false);

/// Le fichier d'un volume que désigne `handle` pour NtLockFile et
/// NtUnlockFile, et les droits de son handle : un tube n'a pas de verrous
/// (`STATUS_INVALID_DEVICE_REQUEST`), un handle sans FILE_READ_DATA ni
/// FILE_WRITE_DATA n'en prend pas (`STATUS_ACCESS_DENIED`, comme ReactOS).
fn lock_target(handle: u32) -> Result<Arc<Object<File>>, NtStatus> {
    if let Some(_pipe) = super::pipe::pipe_file(handle, AccessMask::NONE)? {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let table = &super::current_process().handle_table;
    let file = table.reference_as::<File>(Handle(handle), &FILE_TYPE, AccessMask::NONE)?;
    let (granted, _) = table.query(Handle(handle))?;
    if !granted.intersects(AccessMask(FILE_READ_DATA | FILE_WRITE_DATA)) {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(file)
}

/// NtLockFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
/// ByteOffset, Length, Key, FailImmediately, ExclusiveLock) : verrouille
/// `[*ByteOffset, *ByteOffset + *Length)` pour l'objet fichier, le processus
/// et la clé (`io_manager::file_lock`). Le verrou est pris ou refusé tout de
/// suite, comme le chemin rapide de ReactOS : le bloc d'état reçoit le
/// résultat, et l'événement (EVENT_MODIFY_STATE), remis à zéro au début, est
/// signalé. Une APC de fin n'est pas encore faite (`STATUS_NOT_IMPLEMENTED`,
/// journalisé une fois ; `kernel32` n'en passe pas). D'un fichier de pilote,
/// c'est son pilote qui répond ([`super::device::lock_control`]).
pub(super) fn nt_lock_file(arguments: &[u32]) -> NtStatus {
    match lock_file(arguments) {
        Ok(status) | Err(status) => status,
    }
}

fn lock_file(arguments: &[u32]) -> Result<NtStatus, NtStatus> {
    let [handle, event, apc_routine, _apc_context, iosb, byte_offset, length, key, fail_immediately, exclusive] =
        arguments[..10]
    else {
        unreachable!("10 arguments")
    };
    let driver = super::device::lock_control(handle).transpose()?;
    let file = if driver.is_some() { None } else { Some(lock_target(handle)?) };
    if apc_routine != 0 {
        if !ASYNC_REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("sys: NtLockFile with an APC is not implemented");
        }
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    let offset = UserPtr::<u64>::new(byte_offset).read()?;
    let length = UserPtr::<u64>::new(length).read()?;
    let event = match event {
        0 => None,
        handle => Some(super::current_process().handle_table.reference_as::<Event>(
            Handle(handle),
            &EVENT_TYPE,
            EVENT_MODIFY_STATE,
        )?),
    };
    if let Some(event) = &event {
        event.reset();
    }
    // BOOLEAN : l'octet de poids faible de l'emplacement de la pile.
    let locked = file.map_or(Ok(()), |file| {
        let owner = file.lock_owner(super::current_process().pid(), key);
        file.lock(offset, length, exclusive & 0xFF != 0, owner)
    });
    let status = match locked {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => {
            if status == STATUS_FILE_LOCK_CONFLICT
                && fail_immediately & 0xFF == 0
                && !LOCK_WAIT_REPORTED.swap(true, Ordering::Relaxed)
            {
                log::warn!("sys: NtLockFile without FailImmediately does not wait for the range yet");
            }
            status
        }
    };
    let written = write_iosb(iosb, status, 0);
    if let Some(event) = &event {
        event.set();
    }
    written?;
    Ok(status)
}

/// NtUnlockFile(FileHandle, IoStatusBlock, ByteOffset, Length, Key) : retire
/// le verrou du processus et de la clé qui couvre exactement la plage
/// (`STATUS_RANGE_NOT_LOCKED` sinon) ; le bloc d'état reçoit le résultat.
pub(super) fn nt_unlock_file(arguments: &[u32]) -> NtStatus {
    match unlock_file(arguments) {
        Ok(status) | Err(status) => status,
    }
}

fn unlock_file(arguments: &[u32]) -> Result<NtStatus, NtStatus> {
    let [handle, iosb, byte_offset, length, key] = arguments[..5] else { unreachable!("5 arguments") };
    if let Some(answer) = super::device::lock_control(handle) {
        answer?;
        write_iosb(iosb, STATUS_SUCCESS, 0)?;
        return Ok(STATUS_SUCCESS);
    }
    let file = lock_target(handle)?;
    ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
    let offset = UserPtr::<u64>::new(byte_offset).read()?;
    let length = UserPtr::<u64>::new(length).read()?;
    let owner = file.lock_owner(super::current_process().pid(), key);
    let status = match file.unlock(offset, length, owner) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    };
    write_iosb(iosb, status, 0)?;
    Ok(status)
}
