//! Les fichiers d'un pilote de périphérique (`io_manager::DeviceFile`) :
//! leur ouverture par NtCreateFile et NtOpenFile, leurs contrôles par
//! NtDeviceIoControlFile (le filtre KS du son : ADR-030).
//!
//! Un contrôle copie les tampons de l'appelant, remet à zéro son événement
//! et celui du fichier (comme IopDeviceFsIoControl, avant l'IRP), les donne
//! au pilote, puis écrit chez l'appelant ce que le pilote rend, comme
//! IopCompleteRequest : une erreur rendue tout de suite n'écrit rien (ni bloc
//! d'état, ni APC) et laisse les deux événements à zéro ; un succès ou un
//! avertissement (`STATUS_BUFFER_OVERFLOW` : une taille demandée) écrit les
//! données, le bloc d'état, signale les deux événements et met l'APC de fin
//! en file. Un contrôle que le pilote garde (l'écriture d'un flux KS, finie
//! quand le son est joué) finit plus tard de la même façon
//! (`super::io_call`). Pendant le contrôle, le pilote lit la mémoire de
//! l'appelant aux adresses que portent ses tampons (METHOD_NEITHER : les
//! données d'un flux).
//!
//! Un nom ouvert relativement à un fichier de pilote (un pin sous son
//! filtre, KsCreatePin) va au fichier, ses octets tels quels
//! ([`open_relative`]).
//!
//! Pas encore : les lectures et les écritures.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use abi::file::{IoStatusBlock32, FILE_OPENED, FILE_READ_DATA, FILE_WRITE_DATA};
use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_DENIED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_SUCCESS,
};
use abi::object::OBJ_INHERIT;
use ex::event::{Event, EVENT_MODIFY_STATE, EVENT_TYPE};
use io_manager::device_file::{Control, UserEvent, UserMemory};
use io_manager::DeviceFile;
use ke::usermem::UserPtr;
use ob::{AccessMask, Handle, HandleAttributes, Object};

use super::io_call::Call;
use super::object::give_handle;

/// La plus grande copie d'un tampon de contrôle : les requêtes et valeurs
/// des propriétés KS tiennent en quelques centaines d'octets.
const LARGEST_BUFFER: usize = 64 * 1024;

/// Les droits qu'un code de contrôle demande au handle (CTL_CODE : bits 14
/// et 15, FILE_READ_ACCESS et FILE_WRITE_ACCESS).
fn required_access(code: u32) -> AccessMask {
    let mut access = 0;
    if code & (1 << 14) != 0 {
        access |= FILE_READ_DATA;
    }
    if code & (1 << 15) != 0 {
        access |= FILE_WRITE_DATA;
    }
    AccessMask(access)
}

/// Le fichier de pilote que désigne `handle`, s'il en désigne un : `None`
/// pour un autre objet ou un handle sans entrée (le service suit alors son
/// chemin d'avant), `STATUS_ACCESS_DENIED` sans les droits `access`.
fn device_file(handle: u32, access: AccessMask) -> Option<Result<Arc<Object<DeviceFile>>, NtStatus>> {
    let (object, granted, _) = super::current_process().handle_table.query_entry(Handle(handle)).ok()?;
    let file = ob::downcast::<DeviceFile>(&object)?;
    Some(if granted.contains(access) { Ok(file) } else { Err(STATUS_ACCESS_DENIED) })
}

/// Ce que l'appelant demande d'un fichier de pilote.
pub(super) struct Opening<'a> {
    pub(super) desired: u32,
    /// `FILE_SYNCHRONOUS_IO_*`.
    pub(super) options: u32,
    /// `OBJ_*`.
    pub(super) attributes: u32,
    /// Ses attributs étendus, vérifiés ; vide sans eux.
    pub(super) extended_attributes: &'a [u8],
}

/// NtCreateFile et NtOpenFile d'un nom sous un périphérique de pilote : le
/// handle du fichier que le pilote a ouvert, qui reçoit d'abord les attributs
/// étendus de l'appelant, et `FILE_OPENED`.
pub(super) fn open(
    file: Arc<Object<DeviceFile>>,
    out: &UserPtr<u32>,
    iosb: u32,
    opening: &Opening,
) -> Result<(), NtStatus> {
    let &Opening { desired, options, attributes, extended_attributes } = opening;
    if !extended_attributes.is_empty() {
        file.control().set_extended_attributes(extended_attributes)?;
    }
    file.set_mode(options);
    let process = super::current_process();
    let handle_attributes = HandleAttributes { inherit: attributes & OBJ_INHERIT != 0, protect_from_close: false };
    let handle = process.handle_table.insert(file, AccessMask(desired), handle_attributes)?;
    give_handle(out, handle)?;
    let block = IoStatusBlock32 { status: STATUS_SUCCESS.0, information: FILE_OPENED };
    if let Err(fault) = ke::usermem::copy_to_user(u64::from(iosb), &block.to_bytes()) {
        let _ = process.handle_table.close(handle);
        return Err(fault);
    }
    Ok(())
}

/// NtCreateFile et NtOpenFile d'un nom relatif au fichier de pilote
/// `parent` (`units`, l'ObjectName tel quel : un pin KS sous son filtre) :
/// le fichier que le pilote ouvre sous lui, puis comme [`open`].
pub(super) fn open_relative(
    parent: &DeviceFile,
    units: &[u16],
    out: &UserPtr<u32>,
    iosb: u32,
    opening: &Opening,
) -> Result<(), NtStatus> {
    let name: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let control = parent.control().create(&name)?;
    open(DeviceFile::create(control), out, iosb, opening)
}

/// Le processus courant, pour un contrôle.
struct Caller;

/// Un événement de l'appelant, que garde un pilote.
struct CallerEvent(Arc<Object<Event>>);

impl UserEvent for CallerEvent {
    fn set(&self, increment: u8) {
        self.0.set_with(increment);
    }

    fn reset(&self) {
        self.0.reset();
    }
}

impl UserMemory for Caller {
    fn read(&self, address: u32, length: usize) -> Result<Vec<u8>, NtStatus> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        bytes.resize(length, 0);
        if length != 0 {
            ke::usermem::probe_for_read(u64::from(address), length, 1)?;
            ke::usermem::copy_from_user(&mut bytes, u64::from(address))?;
        }
        Ok(bytes)
    }

    fn device_file(&self, handle: u32) -> Result<Arc<Object<DeviceFile>>, NtStatus> {
        device_file(handle, AccessMask(0)).ok_or(STATUS_INVALID_HANDLE)?
    }

    fn event(&self, handle: u32) -> Result<Arc<dyn UserEvent>, NtStatus> {
        let table = &super::current_process().handle_table;
        let event = table.reference_as::<Event>(Handle(handle), &EVENT_TYPE, EVENT_MODIFY_STATE)?;
        Ok(Arc::new(CallerEvent(event)))
    }
}

/// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
/// IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
/// OutputBuffer, OutputBufferLength) sur un fichier de pilote ; `None` pour
/// un autre handle.
pub(super) fn device_io_control(arguments: &[u32]) -> Option<NtStatus> {
    let [handle, event, apc_routine, apc_context, iosb, code, input, input_length, output, output_length] =
        arguments[..10]
    else {
        unreachable!("10 arguments")
    };
    let file = match device_file(handle, required_access(code))? {
        Ok(file) => file,
        Err(status) => return Some(status),
    };
    Some(
        control(file, event, (apc_routine, apc_context), iosb, code, (input, input_length), (output, output_length))
            .unwrap_or_else(|status| status),
    )
}

/// NtCancelIoFile sur un fichier de pilote : ses demandes du thread courant
/// finissent ; `false` pour un autre objet.
pub(super) fn cancel(object: &ob::ObjectRef) -> bool {
    let Some(file) = ob::downcast::<DeviceFile>(object) else { return false };
    file.control().cancel(super::io_call::current_thread().tid());
    true
}

/// Copie `length` octets de l'appelant en `address`.
fn capture(address: u32, length: u32) -> Result<alloc::vec::Vec<u8>, NtStatus> {
    let length = length as usize;
    if length > LARGEST_BUFFER {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut bytes = vec![0; length];
    if length != 0 {
        ke::usermem::probe_for_read(u64::from(address), length, 1)?;
        ke::usermem::copy_from_user(&mut bytes, u64::from(address))?;
    }
    Ok(bytes)
}

fn control(
    file: Arc<Object<DeviceFile>>,
    event: u32,
    apc: (u32, u32),
    iosb: u32,
    code: u32,
    (input_address, input_length): (u32, u32),
    (output, output_length): (u32, u32),
) -> Result<NtStatus, NtStatus> {
    let input = capture(input_address, input_length)?;
    let output_bytes_given = capture(output, output_length)?;
    if output_length != 0 {
        ke::usermem::probe_for_write(u64::from(output), output_length as usize, 1)?;
    }
    let call = Call::start(file, event, apc, iosb, (output, output_length as usize))?;
    let request = call.request();
    let control = Control { code, input: &input, input_address, output: &output_bytes_given, user: &Caller };
    let result = call.file.control().control(&control, &request);
    Ok(call.finish(result, &request))
}
