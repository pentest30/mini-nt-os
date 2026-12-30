//! Les services de la souris et de l'état du thread (`win32k::mouse`,
//! `win32k::queue`) : NtUserSetCapture, NtUserCallNoParam
//! (ReleaseCapture), NtUserGetThreadState (GetFocus, GetActiveWindow,
//! GetCapture) ; GetCursorPos est une routine de NtUserCallOneParam
//! (`super::message`).
//!
//! Ils rendent une valeur : un échec rend 0, avec l'erreur Win32 comme
//! dernière erreur.

use abi::ntstatus::NtStatus;
use abi::user::{
    NOPARAM_ROUTINE_RELEASECAPTURE, THREADSTATE_ACTIVEWINDOW, THREADSTATE_CAPTUREWINDOW, THREADSTATE_FOCUSWINDOW,
    THREADSTATE_GETCURSOR,
};
use abi::winerror::{dos_error, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_WINDOW_HANDLE};
use alloc::sync::Arc;
use win32k::gui::ThreadInfo;

/// Les routines de NtUserCallNoParam demandées sans être implémentées.
static UNSUPPORTED_NO_PARAM_ROUTINES: super::ClassReport = super::ClassReport::new("NtUserCallNoParam");
/// Les routines de NtUserGetThreadState demandées sans être implémentées.
static UNSUPPORTED_THREAD_STATES: super::ClassReport = super::ClassReport::new("NtUserGetThreadState");

/// 0 avec `error` comme dernière erreur.
fn fail(error: u32) -> NtStatus {
    let _ = win32k::set_last_error(error);
    NtStatus(0)
}

/// Le `THREADINFO` du thread courant (déjà un thread GUI : `super::dispatch`).
fn current() -> Arc<ThreadInfo> {
    win32k::convert_current_thread().expect("a GUI thread at a win32k service")
}

/// NtUserSetCapture(hWnd) : HWND, la fenêtre qui avait la capture pour le
/// thread (`win32k::mouse::set_capture`) ; 0 sans rien changer pour une
/// fenêtre d'un autre thread ; 0 et `ERROR_INVALID_WINDOW_HANDLE` pour une
/// fenêtre inconnue.
pub(super) fn nt_user_set_capture(arguments: &[u32]) -> NtStatus {
    let window = match arguments[0] {
        0 => None,
        hwnd => match win32k::window::get(hwnd) {
            Some(window) => Some(window),
            None => return fail(ERROR_INVALID_WINDOW_HANDLE),
        },
    };
    NtStatus(win32k::mouse::set_capture(&current(), window.as_ref()))
}

/// NtUserTrackMouseEvent(lpEventTrack) : TrackMouseEvent
/// (`win32k::trackmouse`) ; `TME_QUERY` remplit la structure de l'appelant.
/// FALSE et `ERROR_INVALID_PARAMETER` pour une autre taille,
/// `ERROR_INVALID_FLAGS` pour un drapeau inconnu, l'erreur de la faute pour une
/// structure illisible.
pub(super) fn nt_user_track_mouse_event(arguments: &[u32]) -> NtStatus {
    use abi::user::{tme, TrackMouseEvent32};
    let [address] = arguments[..1] else { unreachable!("1 argument") };
    let mut words = [0u8; size_of::<TrackMouseEvent32>()];
    if let Err(status) = ke::usermem::copy_from_user(&mut words, u64::from(address)) {
        return fail(dos_error(status));
    }
    let word = |i: usize| u32::from_le_bytes([words[4 * i], words[4 * i + 1], words[4 * i + 2], words[4 * i + 3]]);
    let request = TrackMouseEvent32 { size: word(0), flags: word(1), hwnd: word(2), hover_time: word(3) };
    if request.size as usize != size_of::<TrackMouseEvent32>() {
        return fail(abi::winerror::ERROR_INVALID_PARAMETER);
    }
    if request.flags & !(tme::CANCEL | tme::QUERY | tme::NONCLIENT | tme::LEAVE | tme::HOVER) != 0 {
        return fail(abi::winerror::ERROR_INVALID_FLAGS);
    }
    if request.flags & tme::QUERY != 0 {
        let answer = win32k::trackmouse::query(&current());
        return match ke::usermem::copy_to_user(u64::from(address), answer.as_bytes()) {
            Ok(()) => NtStatus(1),
            Err(status) => fail(dos_error(status)),
        };
    }
    match win32k::trackmouse::track(&request) {
        Ok(()) => NtStatus(1),
        Err(error) => fail(error),
    }
}

/// NtUserCallNoParam(Routine) : `NOPARAM_ROUTINE_RELEASECAPTURE`, la
/// capture rendue (TRUE) ; `NOPARAM_ROUTINE_DESTROY_CARET`, DestroyCaret
/// (`win32k::caret::destroy_current`, TRUE) ;
/// `NOPARAM_ROUTINE_GETMESSAGEPOS`, GetMessagePos : la place du dernier message
/// sorti de la file, MAKELONG(x, y) (`QueueState::last_point`) ;
/// `NOPARAM_ROUTINE_LOADUSERAPIHOOK`, LoadUserApiHook : la DLL du crochet d'API
/// chargée dans le processus (`win32k::apihook`) ;
/// `NOPARAM_ROUTINE_CREATEMENU` et
/// `NOPARAM_ROUTINE_CREATEMENUPOPUP` (`0` et `1`, les premières de l'enum
/// de XP SP2), un menu neuf — son handle (`win32k::menu`) ;
/// `NOPARAM_ROUTINE_MSQCLEARWAKEMASK` (IntMsqClearWakeMask, après
/// MsgWaitForMultipleObjects) : TRUE, rien à défaire, la file n'ayant pas
/// de masque de réveil (son événement est signalé à chaque message). ReactOS
/// y met aussi `fsWakeBits` à zéro (« very hacky ») ; Mino ne le fait pas :
/// ses bits de réveil suivent ce que tient la file, et GetQueueStatus,
/// WaitMessage et MWMO_INPUTAVAILABLE les lisent. Une autre rend 0 et
/// `ERROR_CALL_NOT_IMPLEMENTED`, journalisée une fois.
pub(super) fn nt_user_call_no_param(arguments: &[u32]) -> NtStatus {
    match arguments[0] {
        NOPARAM_ROUTINE_RELEASECAPTURE => {
            win32k::mouse::set_capture(&current(), None);
            NtStatus(1)
        }
        abi::user::NOPARAM_ROUTINE_DESTROY_CARET => NtStatus(u32::from(win32k::caret::destroy_current())),
        abi::user::NOPARAM_ROUTINE_MSQCLEARWAKEMASK => NtStatus(1),
        abi::user::NOPARAM_ROUTINE_GETMESSAGEPOS => {
            let (x, y) = current().queue.with(|queue| queue.last_point).0;
            NtStatus(win32k::mouse::make_lparam(x, y))
        }
        abi::user::NOPARAM_ROUTINE_LOADUSERAPIHOOK => NtStatus(u32::from(win32k::apihook::load_in_current_process())),
        0 | 1 => match win32k::menu::create(arguments[0] == 1) {
            Ok(handle) => NtStatus(handle),
            Err(error) => fail(error),
        },
        routine => {
            UNSUPPORTED_NO_PARAM_ROUTINES.report(routine);
            fail(ERROR_CALL_NOT_IMPLEMENTED)
        }
    }
}

/// NtUserGetThreadState(Routine) : la fenêtre qui a le clavier
/// (`THREADSTATE_FOCUSWINDOW`), la fenêtre active
/// (`THREADSTATE_ACTIVEWINDOW`) ou celle qui a la capture
/// (`THREADSTATE_CAPTUREWINDOW`) dans la file du thread ; son curseur
/// (`THREADSTATE_GETCURSOR` : GetCursor, `win32k::cursor`) ; la date de son
/// dernier message (`THREADSTATE_GETMESSAGETIME` : GetMessageTime) ; les fenêtres
/// que SetTaskmanWindow et SetProgmanWindow ont données au `DESKTOPINFO` de
/// son bureau (`THREADSTATE_TASKMANWINDOW`, `THREADSTATE_PROGMANWINDOW`). Une
/// autre rend 0, journalisée une fois.
pub(super) fn nt_user_get_thread_state(arguments: &[u32]) -> NtStatus {
    let routine = arguments[0];
    if routine == THREADSTATE_GETCURSOR {
        return NtStatus(current().cursor.load(core::sync::atomic::Ordering::Acquire));
    }
    if routine == abi::user::THREADSTATE_TASKMANWINDOW || routine == abi::user::THREADSTATE_PROGMANWINDOW {
        let task_man = routine == abi::user::THREADSTATE_TASKMANWINDOW;
        return NtStatus(current().desktop().map_or(0, |desktop| desktop.desktop.shell_helper_window(task_man)));
    }
    let field = match routine {
        THREADSTATE_FOCUSWINDOW => |queue: &mut win32k::queue::QueueState| queue.focus,
        THREADSTATE_ACTIVEWINDOW => |queue: &mut win32k::queue::QueueState| queue.active,
        THREADSTATE_CAPTUREWINDOW => |queue: &mut win32k::queue::QueueState| queue.capture,
        abi::user::THREADSTATE_GETMESSAGETIME => |queue: &mut win32k::queue::QueueState| queue.last_time,
        _ => {
            UNSUPPORTED_THREAD_STATES.report(routine);
            return NtStatus(0);
        }
    };
    NtStatus(current().queue.with(field).0)
}

/// ONEPARAM_ROUTINE_GETCURSORPOS : la place du curseur dans le POINT en
/// `point` (TRUE) ; 0 et l'erreur de la faute si l'écriture faute.
pub(super) fn get_cursor_pos(point: u32) -> NtStatus {
    let (x, y) = win32k::mouse::cursor_or_center();
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&x.to_le_bytes());
    bytes[4..].copy_from_slice(&y.to_le_bytes());
    match ke::usermem::copy_to_user(u64::from(point), &bytes) {
        Ok(()) => NtStatus(1),
        Err(status) => fail(dos_error(status)),
    }
}
