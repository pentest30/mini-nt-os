//! Les services de win32k (la seconde table) : NtUserProcessConnect,
//! NtUserInitializeClientPfnArrays, NtUserInitialize, NtGdiInit,
//! NtUserCallTwoParam (RegisterLogonProcess), NtUserSetInformationThread
//! (le port d'API de `csrss`, la fin d'une session), NtUserLoadKeyboardLayoutEx,
//! NtUserGetKeyboardLayoutList, NtUserSystemParametersInfo.
//!
//! Le thread qui les appelle est déjà un thread GUI (`super::dispatch`).

use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
};
use abi::security::{SE_SHUTDOWN_PRIVILEGE, SYSTEM_LUID};
use abi::user::{
    TWOPARAM_ROUTINE_REGISTERLOGONPROCESS, USER_THREAD_CSR_API_PORT, USER_THREAD_END_SHUTDOWN,
    USER_THREAD_INITIATE_SHUTDOWN, USER_THREAD_RESTORE_DESKTOP, USER_THREAD_USE_ACTIVE_DESKTOP,
};
use abi::winerror::ERROR_CALL_NOT_IMPLEMENTED;
use ex::{Event, EVENT_ALL_ACCESS, EVENT_TYPE};
use ke::usermem::UserPtr;
use lpc::port::PORT_TYPE;
use ob::{AccessMask, Handle};
use ps::eprocess::PROCESS_VM_OPERATION;
use ps::ethread::{EThread, THREAD_SET_INFORMATION};
use se::Luid;
use win32k::shutdown::{Requester, StationRights};

/// Les routines de NtUserCallTwoParam demandées sans être implémentées.
static UNSUPPORTED_TWO_PARAM_ROUTINES: super::ClassReport = super::ClassReport::new("NtUserCallTwoParam");
/// Les classes de NtUserSetInformationThread demandées sans être
/// implémentées.
static UNSUPPORTED_USER_THREAD_CLASSES: super::ClassReport = super::ClassReport::new("NtUserSetInformationThread");

/// NtUserProcessConnect(ProcessHandle, UserConnect, Size) : le processus
/// (`PROCESS_VM_OPERATION`) devient un processus GUI, et le `USERCONNECT` de
/// l'appelant reçoit ce qu'il partage avec USER (`win32k::process_connect`) :
/// le `SERVERINFO`, la table des handles, l'écart vers sa vue de la section
/// partagée. `STATUS_UNSUCCESSFUL` pour un tampon nul ou d'une autre taille
/// que 0x124 octets, avant le handle.
pub(super) fn nt_user_process_connect(arguments: &[u32]) -> NtStatus {
    let (handle, buffer, size) = (arguments[0], arguments[1], arguments[2]);
    let connect = || {
        win32k::check_connect_buffer(buffer, size)?;
        let process = super::reference_process(handle, PROCESS_VM_OPERATION)?;
        win32k::process_connect(&process, buffer)
    };
    connect().map_or_else(|status| status, |()| STATUS_SUCCESS)
}

/// NtUserInitializeClientPfnArrays(pfnClientA, pfnClientW, pfnClientWorker,
/// hmodUser) : au premier appel, les procédures de fenêtre de `user32` vont
/// dans le `SERVERINFO` partagé (`win32k::client`).
pub(super) fn nt_user_initialize_client_pfn_arrays(arguments: &[u32]) -> NtStatus {
    win32k::client::initialize_client_pfn_arrays(arguments[0], arguments[1], arguments[2], arguments[3])
        .map_or_else(|status| status, |()| STATUS_SUCCESS)
}

/// NtUserInitialize(dwWinVersion, hPowerRequestEvent, hMediaRequestEvent),
/// dans `csrss` : USER démarre (`win32k::csrss::initialize`) avec
/// l'événement des demandes d'alimentation (`EVENT_ALL_ACCESS`) ; celui des
/// changements de média n'est pas gardé (ReactOS non plus).
pub(super) fn nt_user_initialize(arguments: &[u32]) -> NtStatus {
    let (version, power_event) = (arguments[0], arguments[1]);
    let reference = || {
        super::current_process().handle_table.reference_as::<Event>(Handle(power_event), &EVENT_TYPE, EVENT_ALL_ACCESS)
    };
    win32k::csrss::initialize(version, reference).map_or_else(|status| status, |()| STATUS_SUCCESS)
}

/// SPIF_SENDCHANGE : SystemParametersInfo annonce le changement
/// (WM_SETTINGCHANGE aux fenêtres de premier niveau).
const SPIF_SENDCHANGE: u32 = 0x0002;

/// WM_SETTINGCHANGE : un paramètre du système a changé (`wParam` : l'action
/// de SystemParametersInfo).
const WM_SETTINGCHANGE: u32 = 0x001A;

/// Ce que WM_SETTINGCHANGE attend de chaque fenêtre (co_IntSendMessageTimeout
/// de ReactOS : SMTO_NORMAL, 100 ms).
const SETTING_CHANGE_TIMEOUT_MS: u32 = 100;

/// Les actions de NtUserSystemParametersInfo demandées sans être
/// implémentées.
static UNSUPPORTED_SPI_ACTIONS: super::ClassReport = super::ClassReport::new("NtUserSystemParametersInfo");

/// Écrit en `pv` les `bytes` d'une structure que l'appelant dit faire `size`
/// octets (`uiParam`, 0 : pas dit) et dont il a rempli le `cbSize`
/// (`with_cb_size`) ; FALSE et `ERROR_INVALID_PARAMETER` sinon.
fn give_parameter(pv: u32, size: u32, bytes: &[u8], with_cb_size: bool) -> NtStatus {
    let fail = || {
        let _ = win32k::set_last_error(abi::winerror::ERROR_INVALID_PARAMETER);
        NtStatus(0)
    };
    let length = bytes.len() as u32;
    if size != 0 && size != length {
        return fail();
    }
    if with_cb_size {
        let mut cb_size = [0u8; 4];
        if ke::usermem::copy_from_user(&mut cb_size, u64::from(pv)).is_err() || u32::from_le_bytes(cb_size) != length {
            return fail();
        }
    }
    NtStatus(u32::from(ke::usermem::copy_to_user(u64::from(pv), bytes).is_ok()))
}

/// La taille d'un NONCLIENTMETRICSW de Vista : celui d'XP suivi
/// d'iPaddedBorderWidth.
const NON_CLIENT_METRICS_VISTA: u32 = 504;

/// SPI_GETNONCLIENTMETRICS : écrit en `pv` les métriques `bytes` (le
/// NONCLIENTMETRICSW d'XP, 500 octets) dans la structure de l'appelant, dont
/// le `cbSize` dit celui d'XP ou celui de Vista ; pour Vista,
/// iPaddedBorderWidth vaut 0. `uiParam` (`size`), s'il n'est pas nul, doit
/// dire la même taille. Écart voulu avec XP, qui refuse la taille de Vista :
/// le `comctl32` de ReactOS est compilé avec elle (le ReBar en tire sa
/// police, `lfMenuFont`), et ReactOS copie sa structure sans lire `cbSize`.
/// Une autre taille : FALSE et `ERROR_INVALID_PARAMETER`.
fn give_non_client_metrics(pv: u32, size: u32, bytes: &[u8]) -> NtStatus {
    let fail = || {
        let _ = win32k::set_last_error(abi::winerror::ERROR_INVALID_PARAMETER);
        NtStatus(0)
    };
    let mut cb_size = [0u8; 4];
    if ke::usermem::copy_from_user(&mut cb_size, u64::from(pv)).is_err() {
        return fail();
    }
    let cb_size = u32::from_le_bytes(cb_size);
    if (cb_size != bytes.len() as u32 && cb_size != NON_CLIENT_METRICS_VISTA) || (size != 0 && size != cb_size) {
        return fail();
    }
    let mut given = bytes.to_vec();
    given[..4].copy_from_slice(&cb_size.to_le_bytes());
    given.resize(cb_size as usize, 0);
    NtStatus(u32::from(ke::usermem::copy_to_user(u64::from(pv), &given).is_ok()))
}

/// NtUserSystemParametersInfo(uiAction, uiParam, pvParam, fWinIni) : BOOL
/// (UserSystemParametersInfo).
/// - SPI_GETNONCLIENTMETRICS : les tailles du cadre et les polices du système
///   (`win32k::metrics::non_client_metrics`), pour un NONCLIENTMETRICSW d'XP
///   ou de Vista ([`give_non_client_metrics`]) ;
/// - SPI_GETMINIMIZEDMETRICS, SPI_SETMINIMIZEDMETRICS : la largeur, les
///   écarts et la disposition des fenêtres réduites (MINIMIZEDMETRICS, 20
///   octets ; `win32k::metrics::set_minimized_metrics`) ; `explorer` y
///   demande `ARW_HIDE` : réduites, ses fenêtres sortent de l'écran, sa
///   barre des tâches les montre ;
/// - SPI_GETICONTITLELOGFONT : la police des titres d'icônes, Tahoma de 8
///   points, la police par défaut d'une ListView ;
/// - SPI_GETFOCUSBORDERWIDTH, SPI_GETFOCUSBORDERHEIGHT : l'épaisseur d'un
///   rectangle de focus (un UINT en `pvParam`, `uiParam` ignoré), que
///   DrawFocusRect lit avant ses quatre PatBlt ;
/// - SPI_GETWORKAREA : la zone de travail du moniteur principal (`rcWork`,
///   un RECT en `pvParam`, `uiParam` ignoré), comme ReactOS (SpiGet) ;
///   FALSE sans moniteur. Les programmes y placent et centrent leurs
///   fenêtres : sans elle, VCL (OpenOffice) prenait un RECT non initialisé
///   et ouvrait ses fenêtres hors de l'écran ;
/// - SPI_SETWORKAREA : le RECT en `pvParam` devient la zone de travail du
///   moniteur (`win32k::monitor::set_work_area`) ; FALSE pour un RECT
///   illisible, vide, ou qui sort du moniteur. La barre des tâches
///   d'`explorer` y garde sa place. Avec SPIF_SENDCHANGE, WM_SETTINGCHANGE
///   (`wParam` SPI_SETWORKAREA) va aux fenêtres de premier niveau, 100 ms
///   au plus chacune (`win32k::sent::broadcast`), comme ReactOS : le bureau
///   du shell s'y redimensionne. Son `lParam` est nul (MSDN le permet) ;
///   ReactOS passe « Control Panel\Desktop ».
///
/// FALSE et `ERROR_INVALID_PARAMETER` pour une taille fausse. Une autre
/// action est journalisée une fois et rend FALSE
/// (`ERROR_CALL_NOT_IMPLEMENTED`).
pub(super) fn nt_user_system_parameters_info(arguments: &[u32]) -> NtStatus {
    let [action, param, pv, win_ini] = arguments[..4] else { unreachable!("4 arguments") };
    match action {
        abi::user::SPI_GETNONCLIENTMETRICS => {
            let metrics = win32k::metrics::non_client_metrics(&win32k::metrics::Parameters::DEFAULT);
            give_non_client_metrics(pv, param, metrics.as_bytes())
        }
        abi::user::SPI_GETMINIMIZEDMETRICS => {
            let parameters = win32k::metrics::parameters();
            let fields = [
                20,
                parameters.minimized_width,
                parameters.minimized_horizontal_gap,
                parameters.minimized_vertical_gap,
                parameters.minimized_arrange,
            ];
            let mut metrics = [0u8; 20];
            for (bytes, field) in metrics.chunks_exact_mut(4).zip(fields) {
                bytes.copy_from_slice(&field.to_le_bytes());
            }
            give_parameter(pv, 0, &metrics, false)
        }
        abi::user::SPI_SETMINIMIZEDMETRICS => {
            let mut metrics = [0u8; 20];
            if ke::usermem::copy_from_user(&mut metrics, u64::from(pv)).is_err() {
                return NtStatus(0);
            }
            let field = |i: usize| {
                i32::from_le_bytes([metrics[4 * i], metrics[4 * i + 1], metrics[4 * i + 2], metrics[4 * i + 3]])
            };
            // ReactOS fixes the caller's cbSize first.
            let _ = ke::usermem::copy_to_user(u64::from(pv), &20u32.to_le_bytes());
            NtStatus(u32::from(win32k::metrics::set_minimized_metrics(field(1), field(2), field(3), field(4)).is_ok()))
        }
        abi::user::SPI_GETICONTITLELOGFONT => {
            give_parameter(pv, param, win32k::metrics::system_font(400).as_bytes(), false)
        }
        abi::user::SPI_GETFOCUSBORDERWIDTH | abi::user::SPI_GETFOCUSBORDERHEIGHT => {
            let parameters = &win32k::metrics::Parameters::DEFAULT;
            let value = if action == abi::user::SPI_GETFOCUSBORDERWIDTH {
                parameters.focus_border_width
            } else {
                parameters.focus_border_height
            };
            give_parameter(pv, 0, &value.to_le_bytes(), false)
        }
        abi::user::SPI_GETWORKAREA => {
            let Some(monitor) = win32k::monitor::primary() else {
                return NtStatus(0);
            };
            let work = monitor.work;
            let mut rect = [0u8; 16];
            for (bytes, side) in rect.chunks_exact_mut(4).zip([work.left, work.top, work.right, work.bottom]) {
                bytes.copy_from_slice(&side.to_le_bytes());
            }
            give_parameter(pv, 0, &rect, false)
        }
        abi::user::SPI_SETWORKAREA => {
            let mut rect = [0u8; 16];
            if ke::usermem::copy_from_user(&mut rect, u64::from(pv)).is_err() {
                return NtStatus(0);
            }
            let side = |index: usize| {
                i32::from_le_bytes([rect[index * 4], rect[index * 4 + 1], rect[index * 4 + 2], rect[index * 4 + 3]])
            };
            let work = win32k::gdi::dib::Rect::new(side(0), side(1), side(2), side(3));
            if !win32k::monitor::set_work_area(work) {
                return NtStatus(0);
            }
            if win_ini & SPIF_SENDCHANGE != 0 {
                if let Ok(thread) = win32k::convert_current_thread() {
                    win32k::sent::broadcast(&thread, WM_SETTINGCHANGE, action, 0, SETTING_CHANGE_TIMEOUT_MS);
                }
            }
            NtStatus(1)
        }
        _ => {
            UNSUPPORTED_SPI_ACTIONS.report(action);
            let _ = win32k::set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
            NtStatus(0)
        }
    }
}

/// NtUserCallTwoParam(Param1, Param2, Routine) : la routine `Routine`,
/// qui rend une valeur. `TWOPARAM_ROUTINE_REGISTERLOGONPROCESS` : inscrit
/// le processus `Param1` comme processus de logon (`Param2` TRUE), ou le
/// désinscrit (`win32k::logon`). `TWOPARAM_ROUTINE_SETCARETPOS` : le caret
/// du thread va en (`Param1`, `Param2`) (`win32k::caret::set_pos` ; FALSE
/// sans caret). Une autre routine rend 0, avec `ERROR_CALL_NOT_IMPLEMENTED`
/// comme dernière erreur, journalisée une fois.
pub(super) fn nt_user_call_two_param(arguments: &[u32]) -> NtStatus {
    let (first, second, routine) = (arguments[0], arguments[1], arguments[2]);
    if routine == TWOPARAM_ROUTINE_REGISTERLOGONPROCESS {
        return NtStatus(u32::from(win32k::logon::register_logon_process(first, second != 0)));
    }
    if routine == abi::user::TWOPARAM_ROUTINE_SWITCHTOTHISWINDOW {
        // SwitchToThisWindow(hWnd, fAltTab): no value.
        if let Some(window) = win32k::window::get(first) {
            win32k::input::switch_to_this_window(&window, second != 0);
        }
        return NtStatus(0);
    }
    if routine == abi::user::TWOPARAM_ROUTINE_SETCARETPOS {
        return NtStatus(u32::from(win32k::caret::set_pos(first as i32, second as i32)));
    }
    if routine == abi::user::TWOPARAM_ROUTINE_ENABLEWINDOW {
        // EnableWindow(hWnd, bEnable): TRUE if it was disabled.
        let Some(window) = win32k::window::get(first) else {
            let _ = win32k::set_last_error(abi::winerror::ERROR_INVALID_WINDOW_HANDLE);
            return NtStatus(0);
        };
        let thread = win32k::convert_current_thread().expect("a GUI thread at a win32k service");
        return NtStatus(u32::from(win32k::window::enable_window(&thread, &window, second != 0)));
    }
    UNSUPPORTED_TWO_PARAM_ROUTINES.report(routine);
    let _ = win32k::set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    NtStatus(0)
}

/// NtUserSetInformationThread(ThreadHandle, ThreadInformationClass,
/// ThreadInformation, ThreadInformationLength), pour `csrss` seul
/// (`STATUS_ACCESS_DENIED` sinon), sur un thread ouvert avec
/// `THREAD_SET_INFORMATION` :
///
/// | Classe | Ce qu'elle fait |
/// |---|---|
/// | `UserThreadCsrApiPort` (10) | le handle d'un port LPC (4 octets) devient le port d'API de `csrss` (`win32k::csrss::set_api_port`) |
/// | `UserThreadInitiateShutdown` (5) | les drapeaux EWX_* (4 octets, réécrits) d'une fin de session demandée par ce thread client (`win32k::shutdown::initiate`) |
/// | `UserThreadEndShutdown` (6) | le statut (4 octets) de la fin des processus de la session (`win32k::shutdown::end`) |
/// | `UserThreadUseActiveDesktop` (7) | le thread courant va sur le bureau d'entrée (`win32k::shutdown::use_active_desktop`) |
/// | `UserThreadRestoreDesktop` (9) | il le quitte |
///
/// Les deux dernières ne valent que pour le thread courant
/// (`STATUS_NOT_IMPLEMENTED` sinon, comme ReactOS). Les autres classes
/// rendent `STATUS_NOT_IMPLEMENTED`, journalisées une fois.
pub(super) fn nt_user_set_information_thread(arguments: &[u32]) -> NtStatus {
    let [handle, class, information, length] = arguments[..4] else { unreachable!("4 arguments") };
    let set = || {
        let process = super::current_process();
        if process.pid() != win32k::csrss::csrss() {
            return Err(STATUS_ACCESS_DENIED);
        }
        let thread = super::reference_thread(handle, THREAD_SET_INFORMATION)?;
        let current = ps::ethread::current_thread().is_some_and(|current| current.tid() == thread.tid());
        match class {
            USER_THREAD_CSR_API_PORT => {
                if length != 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let port = UserPtr::<u32>::new(information).read()?;
                let port = process.handle_table.reference(Handle(port), Some(&PORT_TYPE), AccessMask(0))?;
                win32k::csrss::set_api_port(port);
                Ok(STATUS_SUCCESS)
            }
            USER_THREAD_INITIATE_SHUTDOWN => {
                if length != 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let pointer = UserPtr::<u32>::new(information);
                let (status, flags) = win32k::shutdown::initiate(pointer.read()?, &requester(&thread));
                pointer.write(&flags)?;
                Ok(status)
            }
            USER_THREAD_END_SHUTDOWN => {
                if length != 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                win32k::shutdown::end(NtStatus(UserPtr::<u32>::new(information).read()?));
                Ok(STATUS_SUCCESS)
            }
            USER_THREAD_USE_ACTIVE_DESKTOP if current => {
                win32k::shutdown::use_active_desktop(&process).map(|()| STATUS_SUCCESS)
            }
            USER_THREAD_RESTORE_DESKTOP if current => win32k::shutdown::restore_desktop().map(|()| STATUS_SUCCESS),
            USER_THREAD_USE_ACTIVE_DESKTOP | USER_THREAD_RESTORE_DESKTOP => Err(STATUS_NOT_IMPLEMENTED),
            _ => Err(UNSUPPORTED_USER_THREAD_CLASSES.report(class)),
        }
    };
    set().unwrap_or_else(|status| status)
}

/// Qui demande la fin d'une session : le thread client `thread` de `csrss`
/// (son processus, sa session d'ouverture : celle du jeton qu'il emprunte,
/// sinon de son processus, GetProcessLuid), et `csrss` lui-même, qui
/// emprunte son identité (le privilège d'arrêt du sujet courant,
/// HasPrivilege).
fn requester(thread: &EThread) -> Requester {
    let process = thread.process();
    let token = thread.impersonation().map_or_else(|| process.primary_token(), |impersonation| impersonation.token);
    let system = token.authentication_id() == Luid::from_abi(SYSTEM_LUID);
    let process_info = win32k::gui::existing_process_info(process);
    let station = process_info.as_ref().and_then(|info| info.window_station()).map(|station| StationRights {
        exit_windows: station.access.0 & win32k::winsta::WINSTA_EXITWINDOWS != 0,
        no_io: station.station.no_io(),
    });
    let subject = ps::ethread::current_thread()
        .and_then(|current| current.impersonation())
        .map_or_else(|| super::current_process().primary_token(), |impersonation| impersonation.token);
    Requester {
        gui: process_info.is_some(),
        logon: process.pid() == win32k::logon::logon_process(),
        system,
        station,
        shutdown_privilege: subject.is_privilege_enabled(Luid(u64::from(SE_SHUTDOWN_PRIVILEGE))),
        powers_off: hal::acpi::soft_off().is_some(),
    }
}

/// Les drapeaux qu'accepte NtUserLoadKeyboardLayoutEx.
const KLF_VALID: u32 = abi::user::KLF_ACTIVATE
    | abi::user::KLF_NOTELLSHELL
    | abi::user::KLF_REORDER
    | abi::user::KLF_REPLACELANG
    | abi::user::KLF_SUBSTITUTE_OK
    | abi::user::KLF_SETFORPROCESS
    | abi::user::KLF_UNLOADPREVIOUS
    | abi::user::KLF_RESET
    | abi::user::KLF_SHIFTLOCK;

/// La clé du registre des dispositions de clavier.
const KEYBOARD_LAYOUTS: &str = "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Keyboard Layouts";

/// Le fichier de la disposition `klid` (UserLoadKbdFile) : sa valeur
/// `Layout File` sous `Keyboard Layouts\<KLID>`, un nom de fichier de
/// `\SystemRoot\System32` (`STATUS_OBJECT_NAME_INVALID` s'il désigne
/// autre chose), lu en entier.
fn read_layout_file(klid: &str) -> Result<alloc::vec::Vec<u8>, NtStatus> {
    use abi::object::OBJ_CASE_INSENSITIVE;
    let path = alloc::format!("{KEYBOARD_LAYOUTS}\\{klid}");
    let key = ob::namespace().open(&path, None, Some(&cm::KEY_TYPE), OBJ_CASE_INSENSITIVE)?;
    let key = ob::downcast::<cm::Key>(&key).ok_or(abi::ntstatus::STATUS_OBJECT_TYPE_MISMATCH)?;
    let name: alloc::vec::Vec<u16> = "Layout File".encode_utf16().collect();
    let value = key.value(&name)?.ok_or(abi::ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)?;
    let file = win32k::keyboard::layout_file_name(value.data_type, &value.data)?;
    let path = alloc::format!("\\SystemRoot\\System32\\{file}");
    let object = ob::namespace().open(&path, None, Some(&io_manager::FILE_TYPE), OBJ_CASE_INSENSITIVE)?;
    ob::downcast::<io_manager::File>(&object).ok_or(abi::ntstatus::STATUS_OBJECT_TYPE_MISMATCH)?.read_all()
}

/// NtUserLoadKeyboardLayoutEx(hFile, offTable, pTables, hOldKL, puszKLID,
/// dwNewKL, Flags) : la disposition `dwNewKL` du KLID (8 caractères au
/// plus), chargée si besoin depuis son fichier (`read_layout_file`), puis
/// activée selon les drapeaux (`win32k::keyboard::load`) ; rend son HKL.
/// NULL pour un HKL nul, sans station ou hors de la station interactive ;
/// `ERROR_INVALID_FLAGS` pour un drapeau inconnu. Le fichier donné
/// (`hFile`, que ReactOS vérifie puis ignore) et la disposition à décharger
/// (`hOldKL`) sont ignorés.
pub(super) fn nt_user_load_keyboard_layout_ex(arguments: &[u32]) -> NtStatus {
    let (klid, hkl, flags) = (arguments[4], arguments[5], arguments[6]);
    if flags & !KLF_VALID != 0 {
        let _ = win32k::set_last_error(abi::winerror::ERROR_INVALID_FLAGS);
        return NtStatus(0);
    }
    let load = || {
        let units = super::object::capture_unicode_string(klid)?;
        let units = &units[..units.len().min(abi::user::KL_NAMELENGTH - 1)];
        let klid = alloc::string::String::from_utf16(units).map_err(|_| abi::ntstatus::STATUS_OBJECT_NAME_INVALID)?;
        let no_io = {
            let process = super::current_process();
            let info = win32k::process_info(&process)?;
            info.window_station().is_none_or(|station| station.station.no_io())
        };
        // GetCharsetInfo calls back into user mode: nothing held but the
        // name.
        let charset = win32k::callback::get_charset_info;
        let loaded = win32k::keyboard::load(no_io, &klid, hkl, flags, charset, read_layout_file)?;
        Ok(loaded.unwrap_or(0))
    };
    load().map_or_else(
        |status| {
            let _ = win32k::set_last_error(abi::winerror::dos_error(status));
            NtStatus(0)
        },
        NtStatus,
    )
}

/// NtUserGetKeyboardLayoutList(nBuff, pHklBuff) : le nombre des
/// dispositions chargées pour un tampon vide (ou nul) ; sinon leurs HKL,
/// `nBuff` au plus, et leur nombre. 0 et l'erreur Win32 si l'écriture faute.
pub(super) fn nt_user_get_keyboard_layout_list(arguments: &[u32]) -> NtStatus {
    let (count, buffer) = (arguments[0], arguments[1]);
    let layouts = win32k::keyboard::layouts();
    if count == 0 || buffer == 0 {
        return NtStatus(layouts.len() as u32);
    }
    let copied: alloc::vec::Vec<u8> = layouts.iter().take(count as usize).flat_map(|hkl| hkl.to_le_bytes()).collect();
    match ke::usermem::copy_to_user(u64::from(buffer), &copied) {
        Ok(()) => NtStatus((copied.len() / 4) as u32),
        Err(status) => {
            let _ = win32k::set_last_error(abi::winerror::dos_error(status));
            NtStatus(0)
        }
    }
}

/// GR_GDIOBJECTS, GR_USEROBJECTS : ce que compte GetGuiResources (les
/// valeurs du SDK ; les pics, 2 et 4, viennent après XP).
const GR_GDIOBJECTS: u32 = 0;
const GR_USEROBJECTS: u32 = 1;

/// NtUserGetGuiResources(hProcess, uiFlags) : le nombre d'objets GDI
/// (GR_GDIOBJECTS) ou USER (GR_USEROBJECTS, ses fenêtres comprises :
/// `ppi->UserHandleCount`) du processus, même fini. 0 pour un autre drapeau
/// (`ERROR_INVALID_PARAMETER`) ou sans processus.
pub(super) fn nt_user_get_gui_resources(arguments: &[u32]) -> NtStatus {
    let (handle, flags) = (arguments[0], arguments[1]);
    let count = || -> Result<u32, NtStatus> {
        let process = super::reference_process(handle, ps::eprocess::PROCESS_QUERY_INFORMATION)?;
        match flags {
            GR_GDIOBJECTS => Ok(win32k::gdi::handles::count_of(process.pid())),
            GR_USEROBJECTS => Ok(win32k::handles::count_for_process(process.pid())),
            _ => Err(abi::ntstatus::STATUS_INVALID_PARAMETER),
        }
    };
    count().map_or_else(
        |status| {
            let _ = win32k::set_last_error(abi::winerror::dos_error(status));
            NtStatus(0)
        },
        NtStatus,
    )
}

/// NtUserSetWindowFNID(hWnd, fnID) : l'identifiant interne de la fenêtre,
/// celui de sa classe de contrôle ; TRUE, FALSE sans fenêtre.
pub(super) fn nt_user_set_window_fnid(arguments: &[u32]) -> NtStatus {
    let (handle, fnid) = (arguments[0], arguments[1]);
    let Some(window) = win32k::window::get(handle) else {
        let _ = win32k::set_last_error(abi::winerror::ERROR_INVALID_WINDOW_HANDLE);
        return NtStatus(0);
    };
    win32k::window::set_fnid(&window, fnid);
    NtStatus(1)
}

/// NtUserSetProp(hWnd, AtomOrString, hData) : la propriété de la fenêtre —
/// un atome et sa donnée, remplacée si l'atome y est déjà ; FALSE sans
/// fenêtre ou sans mémoire pour le nom.
pub(super) fn nt_user_set_prop(arguments: &[u32]) -> NtStatus {
    let (handle, name, data) = (arguments[0], arguments[1], arguments[2]);
    let set = || -> Result<(), NtStatus> {
        let atom = if name <= 0xFFFF {
            name as u16
        } else {
            let units = super::object::capture_unicode_string(name)?;
            win32k::atom::add(win32k::atom::AtomName::String(&units))?
        };
        let window = win32k::window::get(handle).ok_or(abi::ntstatus::STATUS_INVALID_HANDLE)?;
        win32k::window::set_property(&window, atom, data, false);
        Ok(())
    };
    NtStatus(u32::from(set().is_ok()))
}

/// NtUserRemoveProp(hWnd, Atom) : la propriété `Atom` de la fenêtre (pas
/// une du système) part (UserRemoveProp) ; rend sa donnée, 0 si elle ne
/// l'avait pas, 0 et `ERROR_INVALID_WINDOW_HANDLE` sans fenêtre.
pub(super) fn nt_user_remove_prop(arguments: &[u32]) -> NtStatus {
    let (handle, atom) = (arguments[0], arguments[1] as u16);
    let Some(window) = win32k::window::get(handle) else {
        return fail(abi::winerror::ERROR_INVALID_WINDOW_HANDLE);
    };
    NtStatus(win32k::window::remove_property(&window, atom, false).unwrap_or(0))
}

/// NtUserRegisterWindowMessage(MessageName) : l'atome du nom dans la table
/// des atomes de USER (IntAddAtom), créé s'il le faut : RegisterWindowMessage
/// rend un message de `0xC000` à `0xFFFF`, le même pour le même nom (sans
/// tenir compte de la casse). 0 : un nom nul (`ERROR_INVALID_PARAMETER`),
/// illisible ou refusé par la table (l'erreur), ou un thread sans bureau
/// (sans erreur, comme ReactOS).
pub(super) fn nt_user_register_window_message(arguments: &[u32]) -> NtStatus {
    let address = arguments[0];
    if address == 0 {
        return fail(abi::winerror::ERROR_INVALID_PARAMETER);
    }
    let units = match super::object::capture_unicode_string(address) {
        Ok(units) => units,
        Err(status) => return fail(abi::winerror::dos_error(status)),
    };
    if win32k::convert_current_thread().map_or(true, |thread| thread.desktop().is_none()) {
        return fail(abi::winerror::ERROR_SUCCESS);
    }
    match win32k::atom::add(win32k::atom::AtomName::String(&units)) {
        Ok(atom) => NtStatus(u32::from(atom)),
        Err(status) => fail(abi::winerror::dos_error(status)),
    }
}

/// Met l'erreur Win32 `error` et rend 0.
fn fail(error: u32) -> NtStatus {
    let _ = win32k::set_last_error(error);
    NtStatus(0)
}

/// NtGdiInit() : TRUE, GDI n'a rien à préparer pour le client (ReactOS non
/// plus).
pub(super) fn nt_gdi_init(_arguments: &[u32]) -> NtStatus {
    NtStatus(1)
}
