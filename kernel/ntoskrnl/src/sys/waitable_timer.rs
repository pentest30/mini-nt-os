//! Les services des minuteurs qu'on attend (`ex::timer`, CreateWaitableTimer)
//! : NtCreateTimer, NtOpenTimer, NtSetTimer, NtCancelTimer, NtQueryTimer.
//!
//! Pas encore : la routine que NtSetTimer appellerait dans son thread, par un
//! APC, à l'échéance. En demander une échoue ([`nt_set_timer`]).

use abi::ntstatus::{
    NtStatus, STATUS_INVALID_PARAMETER_4, STATUS_INVALID_PARAMETER_6, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
    STATUS_TIMER_RESUME_IGNORED,
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use ex::timer::{Timer, TimerType, TIMER_MODIFY_STATE, TIMER_QUERY_STATE, TIMER_TYPE};
use ob::{AccessMask, Handle, Object};

/// Les classes de NtQueryTimer demandées sans exister.
static UNSUPPORTED_CLASSES: super::ClassReport = super::ClassReport::new("NtQueryTimer");
/// Une routine a été demandée à NtSetTimer, et le journal le dit.
static ROUTINE_REPORTED: AtomicBool = AtomicBool::new(false);

/// TimerBasicInformation.
const TIMER_BASIC_INFORMATION: u32 = 0;

fn status(result: Result<NtStatus, NtStatus>) -> NtStatus {
    result.unwrap_or_else(|status| status)
}

/// Le minuteur que désigne `handle` dans le processus courant, avec les droits
/// `access`.
fn reference(handle: u32, access: AccessMask) -> Result<Arc<Object<Timer>>, NtStatus> {
    super::current_process().handle_table.reference_as::<Timer>(Handle(handle), &TIMER_TYPE, access)
}

/// Vérifie l'adresse où rendre l'état d'avant, un BOOLEAN, si elle n'est pas
/// nulle.
fn probe_state(at: u32) -> Result<(), NtStatus> {
    match at {
        0 => Ok(()),
        _ => ke::usermem::probe_for_write(u64::from(at), 1, 1),
    }
}

/// Écrit l'état d'avant en `at`, s'il n'est pas nul. Le minuteur a déjà
/// changé : une écriture qui faute ne change plus le résultat, comme dans
/// ReactOS.
fn give_state(at: u32, signaled: bool) {
    if at != 0 {
        let _ = ke::usermem::copy_to_user(u64::from(at), &[u8::from(signaled)]);
    }
}

/// NtCreateTimer(*TimerHandle, DesiredAccess, ObjectAttributes, TimerType) :
/// un minuteur neuf, de notification ou de synchronisation, ni armé ni
/// signalé, nommé (ou non) d'après les attributs, qui peuvent manquer.
/// `STATUS_INVALID_PARAMETER_4` pour une autre sorte de minuteur.
pub(super) fn nt_create_timer(arguments: &[u32]) -> NtStatus {
    let Some(kind) = TimerType::from_u32(arguments[3]) else { return STATUS_INVALID_PARAMETER_4 };
    status(super::object::create_named(arguments[0], arguments[1], arguments[2], Timer::create(kind)))
}

/// NtOpenTimer(*TimerHandle, DesiredAccess, ObjectAttributes) : un handle sur
/// le minuteur que désignent les attributs.
pub(super) fn nt_open_timer(arguments: &[u32]) -> NtStatus {
    status(super::object::open_by_name(arguments[0], arguments[1], arguments[2], &TIMER_TYPE).map(|()| STATUS_SUCCESS))
}

/// NtSetTimer(TimerHandle, *DueTime, TimerApcRoutine, TimerContext,
/// WakeTimer, Period, *PreviousState) : règle le minuteur
/// (`TIMER_MODIFY_STATE`) pour `DueTime` (format NT : négatif relatif, positif
/// une heure système), puis toutes les `Period` millisecondes si ce n'est pas
/// 0 ; rend s'il était signalé, qu'il n'est plus. `STATUS_INVALID_PARAMETER_6`
/// pour une période négative, avant tout le reste.
/// `STATUS_TIMER_RESUME_IGNORED`, une réussite, si `WakeTimer` demande de
/// réveiller la machine : elle ne se met jamais en veille.
///
/// Une routine (`TimerApcRoutine`) est refusée, `STATUS_NOT_IMPLEMENTED`, le
/// minuteur inchangé : réglé quand même, il laisserait croire qu'elle viendra.
pub(super) fn nt_set_timer(arguments: &[u32]) -> NtStatus {
    let (due_time, routine, period, previous) = (arguments[1], arguments[2], arguments[5] as i32, arguments[6]);
    // A BOOLEAN, in the low byte of its argument.
    let wake = arguments[4] as u8 != 0;
    let set = || {
        if period < 0 {
            return Err(STATUS_INVALID_PARAMETER_6);
        }
        let due_time = super::wait::read_due_time(due_time)?;
        probe_state(previous)?;
        let timer = reference(arguments[0], TIMER_MODIFY_STATE)?;
        if routine != 0 {
            if !ROUTINE_REPORTED.swap(true, Ordering::Relaxed) {
                log::warn!("sys: NtSetTimer with an APC routine ({routine:#x}) is not implemented");
            }
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        give_state(previous, timer.set(due_time, period));
        Ok(if wake { STATUS_TIMER_RESUME_IGNORED } else { STATUS_SUCCESS })
    };
    status(set())
}

/// NtCancelTimer(TimerHandle, *CurrentState) : arrête le minuteur
/// (`TIMER_MODIFY_STATE`), sans changer son état, qu'il rend si on le demande.
pub(super) fn nt_cancel_timer(arguments: &[u32]) -> NtStatus {
    let cancel = || {
        probe_state(arguments[1])?;
        let timer = reference(arguments[0], TIMER_MODIFY_STATE)?;
        give_state(arguments[1], timer.cancel());
        Ok(STATUS_SUCCESS)
    };
    status(cancel())
}

/// NtQueryTimer(TimerHandle, TimerInformationClass, TimerInformation,
/// TimerInformationLength, ReturnLength) : `TimerBasicInformation`
/// (`TIMER_QUERY_STATE`), le temps qui reste, en 100 ns, négatif après
/// l'échéance, et s'il est signalé. Il n'y a pas d'autre classe :
/// `STATUS_INVALID_INFO_CLASS`.
pub(super) fn nt_query_timer(arguments: &[u32]) -> NtStatus {
    if arguments[1] != TIMER_BASIC_INFORMATION {
        return UNSUPPORTED_CLASSES.report(arguments[1]);
    }
    match reference(arguments[0], TIMER_QUERY_STATE) {
        Ok(timer) => {
            // TIMER_BASIC_INFORMATION: a LARGE_INTEGER, a BOOLEAN, padding.
            let mut information = [0u8; 16];
            let remaining = timer.remaining(hal::timer::precise_time());
            information[..8].copy_from_slice(&remaining.to_le_bytes());
            information[8] = u8::from(timer.is_signaled());
            super::return_information(&information, arguments[2], arguments[3], arguments[4])
        }
        Err(status) => status,
    }
}
