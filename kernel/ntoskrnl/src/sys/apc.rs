//! Les APC utilisateur (02 §6.5, `ke::apc`) : NtQueueApcThread les met en
//! file, une attente alertable ou NtTestAlert les rend livrables, et le
//! retour en mode utilisateur par la trame de trap ([`install`]) les livre à
//! `ntdll!KiUserApcDispatcher`, après `int 2Eh` comme après SYSENTER.

use abi::ntstatus::{NtStatus, STATUS_SUCCESS};
use hal::trap::{set_user_exit_hook, set_user_return_hook, KTrapFrame};
use ke::dispatcher::IO_NO_INCREMENT;
use ke::sched::KePlatform;
use ps::ethread::THREAD_SET_CONTEXT;

/// Branche la livraison des APC utilisateur au retour en mode utilisateur,
/// et la fin d'un thread, qui passe après elle.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage.
pub fn install() {
    set_user_return_hook(Some(user_return));
    set_user_exit_hook(Some(user_exit));
}

/// La dernière chose que fait un thread avant le mode utilisateur, d'où
/// qu'il y parte, interruptions masquées : se terminer, si sa fin est
/// demandée. Demandée juste après depuis un autre processeur, elle envoie
/// une interruption, prise en mode utilisateur, dont le retour revient ici.
fn user_exit() {
    if ke::sched::current_thread_end_requested() {
        x86_64::instructions::interrupts::enable();
        ps::end_current_thread();
    }
}

/// Le retour en mode utilisateur d'un thread de Ps, interruptions masquées :
/// le premier APC utilisateur qu'il doit recevoir. Une pile qui ne reçoit pas
/// le contexte lève l'exception de la copie. Un thread dont la fin est
/// demandée n'en reçoit plus.
fn user_return(frame: &mut KTrapFrame) {
    if ke::sched::current_thread_owner().is_null() || ke::sched::current_thread_end_requested() {
        return;
    }
    x86_64::instructions::interrupts::enable();
    if let Err(status) = ke::apc::ki_deliver_user_apc(frame) {
        super::exceptions::raise(frame, status, &[]);
    }
    x86_64::instructions::interrupts::disable();
}

/// NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2,
/// ApcArgument3) : `ApcRoutine(ApcArgument1, ApcArgument2, ApcArgument3)`
/// dans le mode utilisateur du thread, après sa prochaine attente alertable ;
/// le handle demande `THREAD_SET_CONTEXT`.
pub(super) fn nt_queue_apc_thread(arguments: &[u32]) -> NtStatus {
    let thread = match super::reference_thread(arguments[0], THREAD_SET_CONTEXT) {
        Ok(thread) => thread,
        Err(status) => return status,
    };
    match thread.queue_user_apc(arguments[1], arguments[2], arguments[3], arguments[4], IO_NO_INCREMENT) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// NtTestAlert() : les APC utilisateur en file seront livrés au retour en
/// mode utilisateur. (Pas encore d'alertes : jamais STATUS_ALERTED.)
pub(super) fn nt_test_alert(_arguments: &[u32]) -> NtStatus {
    ke::apc::ke_test_alert_thread::<KePlatform>();
    STATUS_SUCCESS
}
