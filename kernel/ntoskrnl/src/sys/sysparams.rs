//! NtUserSystemParametersInfo (`sysparams.c` de ReactOS, comme
//! spécification) : les paramètres du système que `user32` et le panneau
//! Affichage lisent et changent, et leur annonce aux fenêtres
//! (WM_SETTINGCHANGE).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::ntstatus::{NtStatus, STATUS_FILE_CORRUPT_ERROR, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_TYPE_MISMATCH};
use abi::winerror::ERROR_CALL_NOT_IMPLEMENTED;

use super::locale::{user_key, DESKTOP_KEY, REG_SZ};

/// SPIF_UPDATEINIFILE : le changement va aussi dans le profil de
/// l'utilisateur.
pub(super) const SPIF_UPDATEINIFILE: u32 = 0x0001;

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
pub(super) fn give_parameter(pv: u32, size: u32, bytes: &[u8], with_cb_size: bool) -> NtStatus {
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

/// Annonce le changement de l'action `action` à chaque fenêtre de premier
/// niveau (WM_SETTINGCHANGE), si l'appelant le demande (`win_ini`).
pub(super) fn announce(action: u32, win_ini: u32) {
    if win_ini & SPIF_SENDCHANGE != 0 {
        if let Ok(thread) = win32k::convert_current_thread() {
            win32k::sent::broadcast(&thread, WM_SETTINGCHANGE, action, 0, SETTING_CHANGE_TIMEOUT_MS);
        }
    }
}

/// La chaîne de la valeur `name` de `HKCU\Control Panel\Desktop`, jusqu'à
/// son premier NUL ; `None` sans elle.
fn desktop_value(name: &str) -> Option<String> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let value = user_key(DESKTOP_KEY).ok()?.value(&units).ok().flatten()?;
    let text = value.data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    Some(String::from_utf16_lossy(&text.take_while(|&unit| unit != 0).collect::<Vec<u16>>()))
}

/// SPI_GETDESKWALLPAPER : écrit en `pv` le nom du fichier du papier peint,
/// avec son NUL, `size` caractères au plus (MSDN ; ReactOS en copie autant
/// d'octets) ; vide sans papier peint.
fn give_desk_wallpaper(size: u32, pv: u32) -> NtStatus {
    let mut name = win32k::wallpaper::name();
    name.truncate((size as usize).saturating_sub(1));
    if size != 0 {
        name.push(0);
    }
    let bytes: Vec<u8> = name.into_iter().flat_map(u16::to_le_bytes).collect();
    NtStatus(u32::from(ke::usermem::copy_to_user(u64::from(pv), &bytes).is_ok()))
}

/// SPI_SETDESKWALLPAPER (SpiSetWallpaper) : le bureau prend l'image du
/// fichier BMP que nomme le UNICODE_STRING en `pv` (un chemin DOS complet),
/// posée comme le dit le profil de l'utilisateur, ou plus d'image pour un
/// nom vide, et se repeint. Avec `SPIF_UPDATEINIFILE`, le nom va dans la
/// valeur `Wallpaper` du profil. Rien pour `pv` nul, comme ReactOS.
///
/// Une image qui ne se charge pas laisse tout comme avant, la valeur du
/// profil aussi : ReactOS retire l'image d'avant et garde le nouveau nom.
fn set_desk_wallpaper(pv: u32, win_ini: u32) -> Result<(), NtStatus> {
    if pv == 0 {
        return Ok(());
    }
    let mut name = super::object::capture_unicode_string(pv)?;
    name.truncate(name.iter().position(|&unit| unit == 0).unwrap_or(name.len()));
    let wallpaper = if name.is_empty() {
        log::info!("win32k: no wallpaper");
        None
    } else {
        let path = String::from_utf16(&name).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
        let picture = load_picture(&path).inspect_err(|status| {
            log::warn!("win32k: the wallpaper {path} cannot be loaded: {status:?}");
        })?;
        let mode = win32k::wallpaper::Mode::from_registry(
            desktop_value("TileWallpaper").as_deref(),
            desktop_value("WallpaperStyle").as_deref(),
        );
        let (width, height) = picture.size();
        log::info!("win32k: the wallpaper {path}, {width}x{height}, {mode:?}");
        Some((name.clone(), picture, mode))
    };
    if win_ini & SPIF_UPDATEINIFILE != 0 {
        let units: Vec<u16> = "Wallpaper".encode_utf16().collect();
        let text = name.iter().copied().chain([0]).flat_map(u16::to_le_bytes).collect();
        // As ReactOS, whose write is not checked: the picture is there.
        let _ = user_key(DESKTOP_KEY).and_then(|key| key.set_value(&units, REG_SZ, text));
    }
    win32k::wallpaper::set(wallpaper);
    win32k::wallpaper::redraw();
    Ok(())
}

/// L'image du fichier BMP de chemin DOS `path`, par le répertoire des
/// lecteurs (`\??`).
fn load_picture(path: &str) -> Result<win32k::wallpaper::Picture, NtStatus> {
    let object = ob::namespace().open(
        &format!("\\??\\{path}"),
        None,
        Some(&io_manager::FILE_TYPE),
        abi::object::OBJ_CASE_INSENSITIVE,
    )?;
    let file = ob::downcast::<io_manager::File>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    let size = file.network_open_information()?.end_of_file;
    win32k::wallpaper::load(size, &mut |offset, out| match file.read(offset, out)? {
        read if read == out.len() => Ok(()),
        _ => Err(STATUS_FILE_CORRUPT_ERROR),
    })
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
///   ReactOS passe « Control Panel\Desktop » ;
/// - SPI_GETDESKWALLPAPER, SPI_SETDESKWALLPAPER : le papier peint
///   ([`give_desk_wallpaper`], [`set_desk_wallpaper`]) ;
/// - les tailles, les polices et les effets
///   ([`super::appearance::parameters_action`]), l'écran de veille
///   ([`super::screensaver::parameters_action`]).
///
/// FALSE et `ERROR_INVALID_PARAMETER` pour une taille fausse. Une autre
/// action est journalisée une fois et rend FALSE
/// (`ERROR_CALL_NOT_IMPLEMENTED`).
pub(super) fn nt_user_system_parameters_info(arguments: &[u32]) -> NtStatus {
    let [action, param, pv, win_ini] = arguments[..4] else { unreachable!("4 arguments") };
    match action {
        abi::user::SPI_GETNONCLIENTMETRICS => {
            let metrics = win32k::metrics::non_client_metrics(&win32k::metrics::parameters());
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
        abi::user::SPI_GETFOCUSBORDERWIDTH | abi::user::SPI_GETFOCUSBORDERHEIGHT => {
            let parameters = win32k::metrics::parameters();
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
            announce(action, win_ini);
            NtStatus(1)
        }
        abi::user::SPI_GETDESKWALLPAPER => give_desk_wallpaper(param, pv),
        abi::user::SPI_SETDESKWALLPAPER => match set_desk_wallpaper(pv, win_ini) {
            Ok(()) => {
                announce(action, win_ini);
                NtStatus(1)
            }
            Err(status) => {
                let _ = win32k::set_last_error(abi::winerror::dos_error(status));
                NtStatus(0)
            }
        },
        _ => super::appearance::parameters_action(action, param, pv, win_ini)
            .or_else(|| super::screensaver::parameters_action(action, param, pv, win_ini))
            .unwrap_or_else(|| {
                UNSUPPORTED_SPI_ACTIONS.report(action);
                let _ = win32k::set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
                NtStatus(0)
            }),
    }
}
