//! Les erreurs graves (`ex::hard_error`) : NtRaiseHardError, par lequel un
//! programme demande au système de montrer une erreur et attend le bouton
//! choisi, et NtSetDefaultHardErrorPort, par lequel `csrss` se charge de les
//! montrer.
//!
//! L'erreur part par le port d'exception du processus (`csrss` se met à cette
//! place pour chaque programme qu'il connaît), sinon par le port par défaut.
//! Le thread attend la réponse en mode utilisateur : sa fin interrompt
//! l'attente (ADR-034), et une réponse tardive est refusée à `csrss`, qui
//! l'admet. La boîte reste alors à l'écran jusqu'à ce qu'on y réponde.
//!
//! Une erreur d'un thread de `csrss` même ne part pas : `csrss` attendrait
//! `csrss`. Celle d'un thread qu'il ne connaît pas non plus : voir
//! [`server_of`].

use alloc::string::String;
use alloc::sync::Arc;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::hard_error::{RESPONSE_NOT_HANDLED, RESPONSE_RETURN_TO_CALLER};
use abi::lpc::LPC_ERROR_EVENT;
use abi::ntstatus::{NtStatus, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use abi::security::{SE_SHUTDOWN_PRIVILEGE, SE_TCB_PRIVILEGE};
use abi::teb32::{ClientId32, Teb32};
use ex::hard_error::{self, Decision, HardError, Raiser, Server};
use ke::bugcheck::{ke_bug_check_with_reason, BugCheckCode};
use ke::dispatcher::ProcessorMode;
use ke::usermem::UserPtr;
use lpc::Port;
use ob::{AccessMask, Object, ObjectRef};
use ps::EThread;

/// Le port par lequel le noyau envoie les erreurs graves à `csrss`
/// (ExpDefaultErrorPort), et le PID de son processus ; fixé une fois.
static DEFAULT_PORT: hal::sync::Once<(Arc<Object<Port>>, u32)> = hal::sync::Once::new();

/// Combien d'erreurs que personne n'a pu montrer sont journalisées : un
/// programme peut en lever sans fin.
const REPORTED: u32 = 16;

/// NtSetDefaultHardErrorPort(PortHandle) : le port devient celui des erreurs
/// graves, le processus courant celui qui les traite, une fois au démarrage
/// (`STATUS_UNSUCCESSFUL` ensuite) ; sous `SeTcbPrivilege`
/// (`STATUS_PRIVILEGE_NOT_HELD`).
pub(super) fn nt_set_default_hard_error_port(arguments: &[u32]) -> NtStatus {
    let set = || {
        if !super::security::privilege_enabled(SE_TCB_PRIVILEGE) {
            return Err(STATUS_PRIVILEGE_NOT_HELD);
        }
        if DEFAULT_PORT.get().is_some() {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let port = super::port::reference_port(arguments[0], AccessMask::NONE)?;
        let process = super::current_process().pid();
        DEFAULT_PORT.call_once(|| (port, process));
        Ok(STATUS_SUCCESS)
    };
    set().unwrap_or_else(|status| status)
}

/// NtRaiseHardError(ErrorStatus, NumberOfParameters,
/// UnicodeStringParameterMask, *Parameters, ValidResponseOptions, *Response) :
/// montre l'erreur par `csrss`, attend la réponse et l'écrit en `Response`.
/// Les règles sont celles d'`ex::hard_error` : les paramètres capturés d'abord
/// ([`HardError::capture`]), puis ce que le noyau en fait
/// ([`HardError::decide`]). `Response` est essayée avant qu'on dérange
/// quelqu'un.
///
/// `OptionShutdownSystem`, sous `SeTcbPrivilege` et `SeShutdownPrivilege`
/// (`STATUS_PRIVILEGE_NOT_HELD`, comme ReactOS ; XP ne demande que le second),
/// arrête le système : FATAL_UNHANDLED_HARD_ERROR. C'est ainsi que finissent
/// `smss` et `csrss` quand ils ne peuvent pas continuer.
pub(super) fn nt_raise_hard_error(arguments: &[u32]) -> NtStatus {
    let captured = HardError::capture(
        NtStatus(arguments[0]),
        arguments[1],
        arguments[2],
        arguments[3],
        arguments[4],
        |address, out| ke::usermem::copy_from_user(out, u64::from(address)),
    );
    let response = UserPtr::<u32>::new(arguments[5]);
    let ready = captured.and_then(|error| {
        let value = response.read()?;
        response.write(&value)?;
        Ok(error)
    });
    let (status, answer) = match ready {
        Ok(error) => raise(&error),
        Err(status) => return status,
    };
    match response.write(&answer) {
        Ok(()) => status,
        Err(fault) => fault,
    }
}

/// ExpRaiseHardError : l'erreur `error` du thread courant, et ce qu'il en
/// reçoit : le statut, la réponse.
fn raise(error: &HardError) -> (NtStatus, u32) {
    let thread = super::io_call::current_thread();
    let process = thread.process();
    let port = process
        .exception_port()
        .and_then(|port| ob::downcast::<Port>(&port))
        .or_else(|| DEFAULT_PORT.get().map(|(port, _)| port.clone()));
    // A TEB that cannot be read says nothing.
    let thread_mode = UserPtr::<u32>::new(thread.teb() + offset_of!(Teb32, hard_errors_are_disabled) as u32);
    let raiser = Raiser {
        process_mode: process.hard_error_mode(),
        thread_mode: thread_mode.read().unwrap_or(0),
        may_shut_down: super::security::privilege_enabled(SE_TCB_PRIVILEGE)
            && super::security::privilege_enabled(SE_SHUTDOWN_PRIVILEGE),
        server: server_of(port.as_ref(), &thread),
    };
    match (error.decide(&raiser), port) {
        (Decision::Send, Some(port)) => return send(error, &port, &thread),
        (Decision::Refuse, _) => return (STATUS_PRIVILEGE_NOT_HELD, RESPONSE_NOT_HANDLED),
        (Decision::StopSystem, _) => stop_system(error, &thread),
        (Decision::Unanswered, _) => report_unanswered(error, &thread, raiser.server),
        (Decision::Unwanted | Decision::Send, _) => {}
    }
    (STATUS_SUCCESS, RESPONSE_RETURN_TO_CALLER)
}

/// Qui montrerait, par `port`, une erreur du thread courant `thread`.
///
/// `csrss` appelle `winsrv` sans CSR_THREAD pour un thread qu'il ne connaît
/// pas (un thread fait par RtlCreateUserThread, un processus sans
/// `kernel32`) ; le `winsrv` de ReactOS 0.4.16 lit pourtant ce pointeur
/// (`ASSERT(ThreadData->Process != NULL)`, `win32ss/user/winsrv/usersrv/
/// harderror.c`) : `csrss` finirait, et le système avec lui. `csrss` garde un
/// handle sur chaque thread qu'il connaît, de son inscription à sa fin
/// (`CSR_THREAD.ThreadHandle`) : sans handle, l'erreur ne part pas.
fn server_of(port: Option<&Arc<Object<Port>>>, thread: &Arc<Object<EThread>>) -> Server {
    let Some(port) = port else { return Server::Missing };
    let server = port.server_pid();
    if server == thread.pid() {
        return Server::Itself;
    }
    if DEFAULT_PORT.get().is_none_or(|&(_, csrss)| csrss != server) {
        return Server::Ready;
    }
    let object: ObjectRef = thread.clone();
    match ps::lookup_process(server) {
        Ok(csrss) if csrss.handle_table.find_object(&object).is_some() => Server::Ready,
        Ok(_) => Server::UnknownThread,
        Err(_) => Server::Missing,
    }
}

/// Envoie `error`, du thread courant `thread`, par `port`, et attend la
/// réponse.
fn send(error: &HardError, port: &Arc<Object<Port>>, thread: &Arc<Object<EThread>>) -> (NtStatus, u32) {
    let client = ClientId32 { unique_process: thread.pid(), unique_thread: thread.tid() };
    log::warn!(
        "ex: hard error {} of {} (PID {}, TID {}): shown by PID {}",
        error.status,
        thread.process().image_file_name(),
        client.unique_process,
        client.unique_thread,
        port.server_pid(),
    );
    let data = error.message(hal::rtc::system_time()).as_bytes().to_vec();
    match lpc::request_port_wait_reply(port, client, LPC_ERROR_EVENT, data, ProcessorMode::User) {
        Ok(reply) => (STATUS_SUCCESS, hard_error::response(&reply.data)),
        Err(status) => (status, RESPONSE_RETURN_TO_CALLER),
    }
}

/// Journalise une erreur que personne n'a pu montrer.
fn report_unanswered(error: &HardError, thread: &EThread, server: Server) {
    static SEEN: AtomicU32 = AtomicU32::new(0);
    if SEEN.load(Ordering::Relaxed) >= REPORTED || SEEN.fetch_add(1, Ordering::Relaxed) >= REPORTED {
        return;
    }
    let why = match server {
        Server::Itself => "it would answer itself",
        Server::UnknownThread => "csrss does not know the thread",
        Server::Missing | Server::Ready => "no csrss to show it",
    };
    log::warn!(
        "ex: hard error {} of {} (PID {}, TID {}) {:08x?}: not shown, {why}",
        error.status,
        thread.process().image_file_name(),
        thread.pid(),
        thread.tid(),
        error.parameters(),
    );
}

/// ExpSystemErrorHandler : `error`, d'un thread privilégié, arrête le système
/// (FATAL_UNHANDLED_HARD_ERROR), sauf quand la sonde du noyau laisse passer
/// la fin des objets critiques (`ps::set_critical_breaks_ignored`) : l'erreur
/// est journalisée, et rend la main.
fn stop_system(error: &HardError, thread: &EThread) {
    /// Les caractères que l'on montre d'une chaîne, au plus.
    const SHOWN: usize = 80;
    let what: String = error
        .first_string()
        .and_then(|string| super::object::capture_unicode_string(string).ok())
        .map(|text| String::from_utf16_lossy(&text).chars().filter(|c| !c.is_control()).take(SHOWN).collect())
        .unwrap_or_default();
    let process = thread.process();
    let (image, pid) = (process.image_file_name(), process.pid());
    if ps::critical_breaks_ignored() {
        log::warn!(
            "ex: {image} (PID {pid}) stops the system: {} \"{what}\": ignored, as a debugger would",
            error.status
        );
        return;
    }
    let parameter = |index: usize| error.parameters().get(index).map_or(0, |&value| u64::from(value));
    ke_bug_check_with_reason(
        BugCheckCode::FATAL_UNHANDLED_HARD_ERROR,
        [u64::from(error.status.0), parameter(0), parameter(1), parameter(2)],
        &format_args!("{image} (PID {pid}) cannot go on: {} \"{what}\"", error.status),
    )
}
