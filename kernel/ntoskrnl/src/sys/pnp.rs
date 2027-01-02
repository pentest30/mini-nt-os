//! NtPlugPlayControl : ce que `umpnpmgr`, le service Plug and Play, demande des
//! périphériques (`ntoskrnl/io/pnpmgr/plugplay.c` de ReactOS, comme
//! spécification).
//!
//! Faite : PlugPlayControlDeviceStatus, l'état d'un périphérique, derrière
//! CM_Get_DevNode_Status. Le Gestionnaire de périphériques en tire la marque d'un
//! périphérique sans pilote et le texte de sa page. La liste elle-même vient du
//! registre (`crate::pnp`).
//!
//! Pas encore : l'arbre (PlugPlayControlGetRelatedDevice, la vue « par
//! connexion »), les propriétés, la mise en route et l'arrêt d'un périphérique.

use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU32, Ordering};

use alloc::string::String;

use abi::ntstatus::{
    NtStatus, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NO_SUCH_DEVICE, STATUS_PRIVILEGE_NOT_HELD,
    STATUS_SUCCESS,
};
use abi::pnp::{PlugPlayStatusData32, PLUG_PLAY_CONTROL_DEVICE_STATUS, PNP_GET_DEVICE_STATUS};
use abi::security::SE_TCB_PRIVILEGE;
use ke::usermem::UserPtr;

/// NtPlugPlayControl(PlugPlayControlClass, Buffer, BufferLength), sous
/// `SeTcbPrivilege` (`STATUS_PRIVILEGE_NOT_HELD`). Un tampon absent ou trop court
/// est `STATUS_INVALID_PARAMETER` ; une classe qui n'est pas faite,
/// `STATUS_NOT_IMPLEMENTED`, dite une fois au journal.
pub(super) fn nt_plug_play_control(arguments: &[u32]) -> NtStatus {
    let (class, buffer, length) = (arguments[0], arguments[1], arguments[2]);
    let control = || {
        if !super::security::privilege_enabled(SE_TCB_PRIVILEGE) {
            return Err(STATUS_PRIVILEGE_NOT_HELD);
        }
        ke::usermem::probe_for_write(u64::from(buffer), length as usize, 4)?;
        match class {
            PLUG_PLAY_CONTROL_DEVICE_STATUS => {
                if buffer == 0 || (length as usize) < size_of::<PlugPlayStatusData32>() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                device_status(buffer)
            }
            _ => {
                static TOLD: AtomicU32 = AtomicU32::new(0);
                let bit = 1 << class.min(31);
                if TOLD.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
                    log::warn!("[pnp] NtPlugPlayControl: class {class:#x} is not implemented");
                }
                Err(STATUS_NOT_IMPLEMENTED)
            }
        }
    };
    control().err().unwrap_or(STATUS_SUCCESS)
}

/// IopDeviceStatus : l'état et le problème du périphérique nommé dans la structure
/// en `buffer`, écrits à leur place. Poser ou effacer un état ne fait rien, comme
/// dans ReactOS.
fn device_status(buffer: u32) -> Result<(), NtStatus> {
    let field = |offset: usize| UserPtr::<u32>::new(buffer + offset as u32);
    let id = String::from_utf16_lossy(&super::object::capture_unicode_string(buffer)?);
    let operation = field(offset_of!(PlugPlayStatusData32, operation)).read()?;
    let (status, problem) = crate::pnp::status(&id).ok_or(STATUS_NO_SUCH_DEVICE)?;
    if operation != PNP_GET_DEVICE_STATUS {
        return Ok(());
    }
    field(offset_of!(PlugPlayStatusData32, device_status)).write(&status)?;
    field(offset_of!(PlugPlayStatusData32, device_problem)).write(&problem)
}
