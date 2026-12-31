//! Les services des files de messages (`win32k::queue`) :
//! NtUserPostThreadMessage, NtUserPostMessage, NtUserPeekMessage,
//! NtUserGetMessage, NtUserWaitMessage, NtUserCallOneParam
//! (PostQuitMessage, GetQueueStatus), et NtUserMessageCall (DefWindowProc
//! du noyau, `win32k::defwnd` ; SendMessage, SendMessageTimeout et
//! SendNotifyMessage, `win32k::sent`).
//!
//! Ils rendent une valeur (un BOOL, un état) : un échec rend 0, avec
//! l'erreur Win32 comme dernière erreur.

use abi::ntstatus::NtStatus;
use abi::user::{
    Msg32, FNID_CALLWNDPROC, FNID_CALLWNDPROCRET, FNID_DEFWINDOWPROC, FNID_FIRST, FNID_SENDMESSAGE,
    FNID_SENDMESSAGEWTOOPTION, FNID_SENDNOTIFYMESSAGE, ONEPARAM_ROUTINE_GETQUEUESTATUS,
    ONEPARAM_ROUTINE_POSTQUITMESSAGE, PM_REMOVE, PM_VALID_FLAGS, QS_ALLINPUT, QS_ALLPOSTMESSAGE, QS_SMRESULT,
    WM_MAXIMUM, WM_QUIT,
};
use abi::winerror::{
    dos_error, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_FLAGS, ERROR_INVALID_PARAMETER, ERROR_INVALID_WINDOW_HANDLE,
    ERROR_MESSAGE_SYNC_ONLY, ERROR_TIMEOUT,
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use ke::usermem::copy_to_user;
use win32k::gui::ThreadInfo;
use win32k::queue::{self, Filter};

/// HWND_BROADCAST : un message pour toutes les fenêtres de premier niveau.
const HWND_BROADCAST: u32 = 0xFFFF;

/// Les routines de NtUserCallOneParam demandées sans être implémentées.
static UNSUPPORTED_ONE_PARAM_ROUTINES: super::ClassReport = super::ClassReport::new("NtUserCallOneParam");
/// Les types de NtUserMessageCall demandés sans être implémentés : un bit
/// par FNID depuis `FNID_FIRST` (le dernier vaut pour tous les autres).
static UNSUPPORTED_MESSAGE_CALLS: AtomicU32 = AtomicU32::new(0);
/// Un message posté à une fenêtre a déjà été demandé.
static WINDOW_POST_REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// 0 avec `error` comme dernière erreur.
fn fail(error: u32) -> NtStatus {
    let _ = win32k::set_last_error(error);
    NtStatus(0)
}

/// Le `THREADINFO` du thread courant (déjà un thread GUI : `super::dispatch`).
fn current() -> Arc<ThreadInfo> {
    win32k::convert_current_thread().expect("a GUI thread at a win32k service")
}

/// Le message `message` (`wparam`, `lparam`) pour `hwnd`, daté de maintenant.
fn message(hwnd: u32, message: u32, wparam: u32, lparam: u32) -> Msg32 {
    let time = hal::timer::get_tick_count() as u32;
    Msg32 { hwnd, message, w_param: wparam, l_param: lparam, time, ..Msg32::default() }
}

/// NtUserPostThreadMessage(idThread, Msg, wParam, lParam) : le message, posté
/// à la file du thread `idThread` (un thread GUI) ; FALSE pour un message qui
/// porte un pointeur (`ERROR_MESSAGE_SYNC_ONLY`), un thread inconnu
/// (`ERROR_INVALID_PARAMETER`) ou qui n'est pas un thread GUI.
pub(super) fn nt_user_post_thread_message(arguments: &[u32]) -> NtStatus {
    let [tid, msg, wparam, lparam] = arguments[..4] else { unreachable!("4 arguments") };
    let thread = match ps::ethread::lookup_thread(tid) {
        Ok(thread) => thread,
        Err(status) => return fail(dos_error(status)),
    };
    let Some(info) = thread.win32_thread() else { return NtStatus(0) };
    if queue::is_pointer_message(msg, wparam) {
        return fail(ERROR_MESSAGE_SYNC_ONLY);
    }
    queue::post(&win32k::gui::thread_info(info), message(0, msg, wparam, lparam));
    NtStatus(1)
}

/// NtUserPostMessage(hWnd, Msg, wParam, lParam) (UserPostMessage) : sans
/// fenêtre, le message est posté au thread courant ; à une fenêtre, à la
/// file du thread qui l'a créée ; à toutes les fenêtres (`HWND_BROADCAST`),
/// à aucune encore. FALSE pour un message qui porte un pointeur
/// (`ERROR_MESSAGE_SYNC_ONLY`) ou une fenêtre inconnue
/// (`ERROR_INVALID_WINDOW_HANDLE`). La fenêtre du bureau n'a pas de thread
/// (pas encore de thread du bureau) : le message est perdu, journalisé une
/// fois.
pub(super) fn nt_user_post_message(arguments: &[u32]) -> NtStatus {
    let [hwnd, msg, wparam, lparam] = arguments[..4] else { unreachable!("4 arguments") };
    if queue::is_pointer_message(msg, wparam) {
        return fail(ERROR_MESSAGE_SYNC_ONLY);
    }
    match hwnd {
        0 => {
            queue::post(&current(), message(0, msg, wparam, lparam));
            NtStatus(1)
        }
        HWND_BROADCAST => NtStatus(1),
        _ => {
            let Some(window) = win32k::window::get(hwnd) else { return fail(ERROR_INVALID_WINDOW_HANDLE) };
            match win32k::gui::thread_info_of(window.pti) {
                Some(thread) => queue::post(&thread, message(window.handle, msg, wparam, lparam)),
                None => {
                    if !WINDOW_POST_REPORTED.swap(true, core::sync::atomic::Ordering::Relaxed) {
                        log::warn!("sys: NtUserPostMessage to a window without a thread ({hwnd:#x}): dropped");
                    }
                }
            }
            NtStatus(1)
        }
    }
}

/// Écrit `message` en `address`.
fn give(address: u32, message: &Msg32) -> Result<(), NtStatus> {
    ke::usermem::copy_to_user(u64::from(address), message.as_bytes())
}

/// NtUserPeekMessage(pMsg, hWnd, MsgFilterMin, MsgFilterMax, RemoveMsg) :
/// le premier message de la file du thread que demandent la fenêtre et
/// l'intervalle, sorti avec `PM_REMOVE` ; FALSE sans message, ou pour un
/// drapeau inconnu (`ERROR_INVALID_FLAGS`).
pub(super) fn nt_user_peek_message(arguments: &[u32]) -> NtStatus {
    let [msg, hwnd, min, max, remove] = arguments[..5] else { unreachable!("5 arguments") };
    if remove & !PM_VALID_FLAGS != 0 {
        return fail(ERROR_INVALID_FLAGS);
    }
    let filter = Filter { hwnd, min, max };
    match queue::peek(&current(), &filter, remove & PM_REMOVE != 0) {
        None => NtStatus(0),
        Some(found) => match give(msg, &found) {
            Ok(()) => NtStatus(1),
            Err(status) => fail(dos_error(status)),
        },
    }
}

/// NtUserGetMessage(pMsg, hWnd, MsgFilterMin, MsgFilterMax) : le premier
/// message demandé de la file du thread, sorti ; attend qu'il en arrive un.
/// TRUE, ou FALSE pour WM_QUIT ; FALSE pour un intervalle au-delà de
/// `WM_MAXIMUM` (`ERROR_INVALID_PARAMETER`).
pub(super) fn nt_user_get_message(arguments: &[u32]) -> NtStatus {
    let [msg, hwnd, min, max] = arguments[..4] else { unreachable!("4 arguments") };
    if (min | max) & !WM_MAXIMUM != 0 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let found = match queue::get(&current(), &Filter { hwnd, min, max }) {
        Ok(found) => found,
        Err(status) => return fail(dos_error(status)),
    };
    match give(msg, &found) {
        Ok(()) => NtStatus(u32::from(found.message != WM_QUIT)),
        Err(status) => fail(dos_error(status)),
    }
}

/// NtUserDispatchMessage(pMsg) : le message à la procédure de sa fenêtre
/// (IntDispatchMessage) ; rend ce qu'elle rend, 0 sans fenêtre ou pour un
/// `pMsg` illisible (l'erreur de Win32 de la faute).
pub(super) fn nt_user_dispatch_message(arguments: &[u32]) -> NtStatus {
    let message = match read_message(arguments[0]) {
        Ok(message) => message,
        Err(status) => return fail(dos_error(status)),
    };
    match win32k::window::dispatch_message(&message) {
        Ok(result) => NtStatus(result),
        Err(status) => fail(dos_error(status)),
    }
}

/// Le MSG en `address`, chez le processus courant (sans `time` ni `pt`).
pub(super) fn read_message(address: u32) -> Result<Msg32, NtStatus> {
    let mut bytes = [0u8; core::mem::size_of::<Msg32>()];
    ke::usermem::copy_from_user(&mut bytes, u64::from(address))?;
    let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Ok(Msg32 { hwnd: word(0), message: word(4), w_param: word(8), l_param: word(12), ..Msg32::default() })
}

/// NtUserWaitMessage() : attend qu'un message arrive dans la file du thread,
/// s'il n'y en a pas ; TRUE.
pub(super) fn nt_user_wait_message(_arguments: &[u32]) -> NtStatus {
    match queue::wait_message(&current()) {
        Ok(()) => NtStatus(1),
        Err(status) => fail(dos_error(status)),
    }
}

/// NtUserCallOneParam(Param, Routine) : la routine, qui rend une valeur.
/// `ONEPARAM_ROUTINE_POSTQUITMESSAGE` : WM_QUIT de code `Param` pour le
/// thread (TRUE) ; `ONEPARAM_ROUTINE_GETQUEUESTATUS` : l'état de sa file
/// pour les bits `Param` (dans `QS_ALLINPUT | QS_ALLPOSTMESSAGE |
/// QS_SMRESULT`) ; `ONEPARAM_ROUTINE_RELEASEDC` : le DC `Param` retourne au
/// cache (UserReleaseDC : 1, ou 0 pour un DC qui n'en est pas un pris par
/// le processus) ; `ONEPARAM_ROUTINE_GETCURSORPOS` : la place du curseur
/// dans le POINT `Param` (`super::mouse::get_cursor_pos`) ;
/// `ONEPARAM_ROUTINE_CREATEEMPTYCUROBJECT` : un curseur vide
/// (`super::cursor::create_empty_cur_object`) ;
/// `ONEPARAM_ROUTINE_SETCARETBLINKTIME` : SetCaretBlinkTime (TRUE) ;
/// `ONEPARAM_ROUTINE_GETINPUTEVENT` : le handle de l'événement de la file,
/// pour MsgWaitForMultipleObjects, `Param` étant MAKELONG(masque de réveil,
/// MWMO_*) (`queue::input_event`) ; `ONEPARAM_ROUTINE_BEGINDEFERWNDPOS` :
/// BeginDeferWindowPos, un lot pour `Param` fenêtres
/// (`win32k::deferpos::begin` ; 0 et l'erreur pour un nombre négatif) ;
/// `ONEPARAM_ROUTINE_WINDOWFROMDC` : la fenêtre d'un DC du cache (0 sinon,
/// `win32k::dce::window_from_dc`) ;
/// `ONEPARAM_ROUTINE_ENUMCLIPBOARDFORMATS` : EnumClipboardFormats, le
/// format qui suit `Param` (`super::clipboard::enum_clipboard_formats`) ;
/// `ONEPARAM_ROUTINE_GETKEYBOARDLAYOUT` : GetKeyboardLayout, le HKL du
/// thread `Param` (`win32k::keyboard::thread_layout`). Une autre rend 0 et
/// `ERROR_CALL_NOT_IMPLEMENTED`, journalisée une fois.
pub(super) fn nt_user_call_one_param(arguments: &[u32]) -> NtStatus {
    let (param, routine) = (arguments[0], arguments[1]);
    match routine {
        abi::user::ONEPARAM_ROUTINE_RELEASEDC => NtStatus(u32::from(win32k::dce::release_dc(param))),
        abi::user::ONEPARAM_ROUTINE_GETCURSORPOS => super::mouse::get_cursor_pos(param),
        abi::user::ONEPARAM_ROUTINE_CREATEEMPTYCUROBJECT => super::cursor::create_empty_cur_object(param),
        abi::user::ONEPARAM_ROUTINE_SETCARETBLINKTIME => {
            win32k::caret::set_blink_time(param);
            NtStatus(1)
        }
        ONEPARAM_ROUTINE_POSTQUITMESSAGE => {
            queue::post_quit(&current(), param);
            NtStatus(1)
        }
        ONEPARAM_ROUTINE_GETQUEUESTATUS => {
            let flags = param as u16 & (QS_ALLINPUT | QS_ALLPOSTMESSAGE | QS_SMRESULT);
            NtStatus(queue::status(&current(), flags))
        }
        abi::user::ONEPARAM_ROUTINE_GETINPUTEVENT => NtStatus(queue::input_event(&current(), param)),
        abi::user::ONEPARAM_ROUTINE_GETKEYBOARDLAYOUT => NtStatus(win32k::keyboard::thread_layout(&current(), param)),
        abi::user::ONEPARAM_ROUTINE_ENUMCLIPBOARDFORMATS => super::clipboard::enum_clipboard_formats(param),
        abi::user::ONEPARAM_ROUTINE_WINDOWFROMDC => NtStatus(win32k::dce::window_from_dc(param)),
        abi::user::ONEPARAM_ROUTINE_BEGINDEFERWNDPOS => match win32k::deferpos::begin(param as i32) {
            Ok(handle) => NtStatus(handle),
            Err(error) => fail(error),
        },
        _ => {
            UNSUPPORTED_ONE_PARAM_ROUTINES.report(routine);
            fail(ERROR_CALL_NOT_IMPLEMENTED)
        }
    }
}

/// NtUserMessageCall(hWnd, Msg, wParam, lParam, ResultInfo, dwType, Ansi).
/// `FNID_DEFWINDOWPROC` : le traitement par défaut du message
/// (`win32k::defwnd::def_window_proc`), dont le résultat va en `ResultInfo`
/// s'il n'est pas nul ; TRUE. FALSE pour une fenêtre qui n'existe pas
/// (`ERROR_INVALID_WINDOW_HANDLE`, sans fenêtre : `hWnd` nul est permis),
/// une structure du message illisible ou un `ResultInfo` où l'on ne peut
/// pas écrire (ReactOS n'a pas de garde autour du traitement : une faute y
/// arrêterait le système). SendMessage, SendMessageTimeout et
/// SendNotifyMessage : `send_message_call`. `FNID_CALLWNDPROC` et
/// `FNID_CALLWNDPROCRET` (CallNextHookEx d'un crochet WH_CALLWNDPROC ou
/// WH_CALLWNDPROCRET) : le crochet suivant (`win32k::hook::call_next_wnd_proc`),
/// dont le résultat va en `ResultInfo` ; TRUE, FALSE si l'on ne peut pas l'y
/// écrire. Les autres types (la barre de défilement, le bureau, les menus…)
/// rendent FALSE et `ERROR_CALL_NOT_IMPLEMENTED`, journalisés une fois
/// chacun. `Ansi` ne sert pas encore : aucun des messages traités n'a de
/// texte.
pub(super) fn nt_user_message_call(arguments: &[u32]) -> NtStatus {
    let (handle, message, wparam, lparam, result_info, kind) =
        (arguments[0], arguments[1], arguments[2], arguments[3], arguments[4], arguments[5]);
    if matches!(kind, FNID_SENDMESSAGE | FNID_SENDMESSAGEWTOOPTION | FNID_SENDNOTIFYMESSAGE) {
        return send_message_call(handle, message, wparam, lparam, result_info, kind);
    }
    if matches!(kind, FNID_CALLWNDPROC | FNID_CALLWNDPROCRET) {
        let ret = kind == FNID_CALLWNDPROCRET;
        let result = win32k::hook::call_next_wnd_proc(&current(), handle, message, wparam, lparam, ret);
        if result_info != 0 && copy_to_user(u64::from(result_info), &result.to_le_bytes()).is_err() {
            return NtStatus(0);
        }
        return NtStatus(1);
    }
    if kind != FNID_DEFWINDOWPROC {
        let bit = 1 << kind.wrapping_sub(FNID_FIRST).min(31);
        if UNSUPPORTED_MESSAGE_CALLS.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
            log::warn!("sys: NtUserMessageCall type {kind:#x} is not implemented");
        }
        return fail(ERROR_CALL_NOT_IMPLEMENTED);
    }
    let window = match handle {
        0 => None,
        _ => match win32k::window::get(handle) {
            Some(window) => Some(window),
            None => return fail(ERROR_INVALID_WINDOW_HANDLE),
        },
    };
    let Ok(result) = win32k::defwnd::def_window_proc(window.as_ref(), message, wparam, lparam) else {
        return NtStatus(0);
    };
    if result_info != 0 && copy_to_user(u64::from(result_info), &result.to_le_bytes()).is_err() {
        return NtStatus(0);
    }
    NtStatus(1)
}

/// Un message diffusé (HWND_BROADCAST) a déjà été envoyé.
static BROADCAST_SEND_REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// L'erreur Win32 d'un envoi sans réponse.
fn send_error(error: win32k::sent::SendError) -> u32 {
    match error {
        win32k::sent::SendError::Timeout => ERROR_TIMEOUT,
        win32k::sent::SendError::Gone => ERROR_INVALID_WINDOW_HANDLE,
        win32k::sent::SendError::Unmarshalled => ERROR_CALL_NOT_IMPLEMENTED,
        win32k::sent::SendError::SyncOnly => ERROR_MESSAGE_SYNC_ONLY,
        win32k::sent::SendError::Copy(status) | win32k::sent::SendError::Wait(status) => dos_error(status),
    }
}

/// NtUserMessageCall des envois (`win32k::sent::send_to_window`), BOOL :
/// - FNID_SENDMESSAGE (SendMessage) : TRUE, comme ReactOS, avec en
///   `ResultInfo` la valeur de la procédure, ou 0 si l'envoi échoue (son
///   erreur comme dernière erreur) ; FALSE seulement si l'on ne peut pas y
///   écrire ;
/// - FNID_SENDMESSAGEWTOOPTION (SendMessageTimeout) : `ResultInfo` est un
///   DOSENDMESSAGE (`uFlags`, `uTimeout`, `Result`), le délai en ms,
///   `ERROR_TIMEOUT` passé ce délai ;
/// - FNID_SENDNOTIFYMESSAGE (SendNotifyMessage) : sans attendre la
///   procédure d'un autre thread.
///
/// Les deux derniers rendent FALSE pour une fenêtre inconnue
/// (`ERROR_INVALID_WINDOW_HANDLE`), un thread fini sans répondre, ou un
/// pointeur vers un autre processus (pas encore, sauf WM_COPYDATA). Un
/// WM_COPYDATA dont les données ne peuvent pas être copiées n'est pas envoyé :
/// `ERROR_NOACCESS`, ou `ERROR_NOT_ENOUGH_MEMORY` au-delà de
/// `win32k::copydata::MAX_COPY_DATA` ou sans mémoire. La diffusion
/// (HWND_BROADCAST) n'atteint encore aucune fenêtre : TRUE et 0, journalisé
/// une fois.
fn send_message_call(handle: u32, message: u32, wparam: u32, lparam: u32, result_info: u32, kind: u32) -> NtStatus {
    if kind == FNID_SENDMESSAGE {
        return send_message_result(result_info, send_message(handle, message, wparam, lparam));
    }
    if handle == HWND_BROADCAST {
        report_broadcast(message);
        return NtStatus(1);
    }
    let Some(window) = win32k::window::get(handle) else { return fail(ERROR_INVALID_WINDOW_HANDLE) };
    let current = current();
    if kind == FNID_SENDNOTIFYMESSAGE {
        return match win32k::sent::notify_window(&current, &window, message, wparam, lparam) {
            Ok(()) => NtStatus(1),
            Err(error) => fail(send_error(error)),
        };
    }
    let mut options = [0u8; 12];
    if ke::usermem::copy_from_user(&mut options, u64::from(result_info)).is_err() {
        return NtStatus(0);
    }
    let timeout = u32::from_le_bytes([options[4], options[5], options[6], options[7]]);
    match win32k::sent::send_to_window(&current, &window, message, wparam, lparam, Some(timeout)) {
        Ok(result) => {
            if copy_to_user(u64::from(result_info.wrapping_add(8)), &result.to_le_bytes()).is_err() {
                return NtStatus(0);
            }
            NtStatus(1)
        }
        Err(error) => fail(send_error(error)),
    }
}

/// Journalise une fois un envoi à HWND_BROADCAST.
fn report_broadcast(message: u32) {
    if !BROADCAST_SEND_REPORTED.swap(true, Ordering::Relaxed) {
        log::warn!("sys: message {message:#x} sent to HWND_BROADCAST: no window yet");
    }
}

/// CB_GETCOMBOBOXINFO : une boîte combinée remplit le COMBOBOXINFO en
/// `lParam`.
const CB_GETCOMBOBOXINFO: u32 = 0x0164;
/// sizeof(COMBOBOXINFO) : cbSize, rcItem, rcButton, stateButton,
/// hwndCombo, hwndItem, hwndList.
const COMBOBOXINFO_SIZE: u32 = 52;

/// NtUserGetComboBoxInfo(hWnd, pcbi) : BOOL, le COMBOBOXINFO en `pcbi`
/// (GetComboBoxInfo) rempli par la boîte combinée elle-même : le message
/// CB_GETCOMBOBOXINFO lui est envoyé avec le pointeur de l'appelant, comme
/// ReactOS le fait pour une boîte qui n'est pas celle du système. Écart
/// voulu : pour la ComboBox du système, ReactOS lit lui-même le HEADCOMBO de
/// `user32` (textRect, buttonRect, wState, hWndEdit, hWndLBox) ; Mino lui
/// envoie le même message, auquel sa procédure, celle de `user32`, répond
/// avec les mêmes champs (COMBO_GetComboBoxInfo). Pas encore : la boîte
/// d'un autre processus, où ce pointeur ne désigne rien. FALSE et
/// `ERROR_INVALID_WINDOW_HANDLE` pour une fenêtre inconnue, l'erreur de la
/// faute pour un COMBOBOXINFO où l'on ne peut écrire, `ERROR_INVALID_PARAMETER`
/// pour un `cbSize` trop petit.
pub(super) fn nt_user_get_combo_box_info(arguments: &[u32]) -> NtStatus {
    let [handle, info] = arguments[..2] else { unreachable!("2 arguments") };
    if win32k::window::get(handle).is_none() {
        return fail(ERROR_INVALID_WINDOW_HANDLE);
    }
    if let Err(status) = ke::usermem::probe_for_write(u64::from(info), COMBOBOXINFO_SIZE as usize, 1) {
        return fail(dos_error(status));
    }
    let size = match ke::usermem::UserPtr::<u32>::new(info).read() {
        Ok(size) => size,
        Err(status) => return fail(dos_error(status)),
    };
    if size < COMBOBOXINFO_SIZE {
        return fail(abi::winerror::ERROR_INVALID_PARAMETER);
    }
    match send_message(handle, CB_GETCOMBOBOXINFO, 0, info) {
        Ok(filled) => NtStatus(u32::from(filled != 0)),
        Err(error) => fail(error),
    }
}

/// SendMessage : la valeur de la procédure de la fenêtre, ou l'erreur
/// Win32 de l'envoi.
fn send_message(handle: u32, message: u32, wparam: u32, lparam: u32) -> Result<u32, u32> {
    if handle == HWND_BROADCAST {
        report_broadcast(message);
        return Ok(0);
    }
    let window = win32k::window::get(handle).ok_or(ERROR_INVALID_WINDOW_HANDLE)?;
    win32k::sent::send_to_window(&current(), &window, message, wparam, lparam, None).map_err(send_error)
}

/// Le BOOL de NtUserMessageCall(FNID_SENDMESSAGE), comme ReactOS
/// (co_IntDoSendMessage) : TRUE, la valeur (0 si l'envoi échoue, son
/// erreur comme dernière erreur) en `ResultInfo` s'il n'est pas nul, FALSE
/// seulement si l'on ne peut pas l'y écrire. `user32` (SendMessageW,
/// SendMessageA) rend la variable qu'il passe en `ResultInfo` sans
/// l'initialiser : la laisser telle quelle lui faisait rendre ce qui
/// traînait sur sa pile (le compte des colonnes d'un en-tête nul pour
/// CDefView de `shell32`).
fn send_message_result(result_info: u32, outcome: Result<u32, u32>) -> NtStatus {
    let value = outcome.unwrap_or_else(|error| {
        let _ = win32k::set_last_error(error);
        0
    });
    if result_info != 0 && copy_to_user(u64::from(result_info), &value.to_le_bytes()).is_err() {
        return NtStatus(0);
    }
    NtStatus(1)
}
