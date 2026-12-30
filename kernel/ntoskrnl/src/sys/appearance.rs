//! L'apparence du système (`sysparams.c` et `painting.c` de ReactOS, comme
//! spécification) : les couleurs (NtUserSetSysColors), les tailles, les
//! polices et les effets que lit et change SystemParametersInfo, et le profil
//! de l'utilisateur où ils sont gardés (`HKCU\Control Panel\Desktop` et
//! `WindowMetrics`), relu au logon (NtUserUpdatePerUserSystemParameters). Les
//! couleurs du profil (`Control Panel\Colors`), c'est `userinit` qui les relit.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::gdi::LogFontW32;
use abi::ntstatus::NtStatus;
use abi::user::{self, IconMetricsW32, NonClientMetricsW32, NUM_SYSCOLORS};
use win32k::metrics::{self, Parameters};

use super::locale::{user_key, DESKTOP_KEY, REG_SZ};
use super::sysparams::{announce, give_parameter, SPIF_UPDATEINIFILE};

/// Les tailles et les polices des fenêtres, dans le profil.
const METRICS_KEY: &str = "Control Panel\\Desktop\\WindowMetrics";

/// Les types de valeurs du registre.
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

/// Les tailles du profil : le nom de la valeur, et le champ.
type Size = (&'static str, fn(&mut Parameters) -> &mut i32);
const WINDOW_SIZES: [Size; 9] = [
    ("BorderWidth", |p| &mut p.border_width),
    ("ScrollWidth", |p| &mut p.scroll_width),
    ("ScrollHeight", |p| &mut p.scroll_height),
    ("CaptionWidth", |p| &mut p.caption_width),
    ("CaptionHeight", |p| &mut p.caption_height),
    ("SmCaptionWidth", |p| &mut p.sm_caption_width),
    ("SmCaptionHeight", |p| &mut p.sm_caption_height),
    ("MenuWidth", |p| &mut p.menu_width),
    ("MenuHeight", |p| &mut p.menu_height),
];
const ICON_SIZES: [Size; 3] = [
    ("IconSpacing", |p| &mut p.icon_horizontal_spacing),
    ("IconVerticalspacing", |p| &mut p.icon_vertical_spacing),
    ("IconTitleWrap", |p| &mut p.icon_title_wrap),
];

/// Les polices du profil, de même.
type Font = (&'static str, fn(&mut Parameters) -> &mut LogFontW32);
const WINDOW_FONTS: [Font; 5] = [
    ("CaptionFont", |p| &mut p.caption_font),
    ("SmCaptionFont", |p| &mut p.sm_caption_font),
    ("MenuFont", |p| &mut p.menu_font),
    ("StatusFont", |p| &mut p.status_font),
    ("MessageFont", |p| &mut p.message_font),
];
const ICON_FONT: Font = ("IconFont", |p| &mut p.icon_font);

/// La valeur `name` de la clé `key` du profil : son type et ses données.
fn read(key: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let value = user_key(key).ok()?.value(&units).ok().flatten()?;
    Some((value.data_type, value.data))
}

/// Écrit la valeur `name` de la clé `key` du profil ; un échec est journalisé
/// (ReactOS ne le regarde pas : le changement vaut pour la session).
fn store(key: &str, name: &str, data_type: u32, data: Vec<u8>) {
    let units: Vec<u16> = name.encode_utf16().collect();
    if let Err(status) = user_key(key).and_then(|key| key.set_value(&units, data_type, data)) {
        log::warn!("win32k: {key}\\{name} not written: {status:?}");
    }
}

/// Une chaîne du profil, jusqu'à son premier NUL ; `None` sans la valeur.
pub(super) fn read_text(key: &str, name: &str) -> Option<String> {
    let (_, data) = read(key, name).filter(|(data_type, _)| *data_type == REG_SZ)?;
    let units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&unit| unit != 0);
    Some(String::from_utf16_lossy(&units.collect::<Vec<u16>>()))
}

/// SpiLoadInt : un entier décimal, dans une chaîne (`_wtoi` : 0 sans
/// chiffre) ; `None` sans la valeur.
pub(super) fn read_int(key: &str, name: &str) -> Option<i32> {
    read_text(key, name).map(|text| win32k::metrics::leading_integer(&text))
}

/// SpiStoreSzInt : l'entier `value` dans une chaîne.
pub(super) fn store_int(key: &str, name: &str, value: i32) {
    store(key, name, REG_SZ, format!("{value}\0").encode_utf16().flat_map(u16::to_le_bytes).collect());
}

/// SpiLoadDWord, SpiLoadUserPrefMask : quatre octets de type `data_type`.
fn read_word(name: &str, data_type: u32) -> Option<u32> {
    let (_, data) = read(DESKTOP_KEY, name).filter(|(found, _)| *found == data_type)?;
    Some(u32::from_le_bytes(data.get(..4)?.try_into().ok()?))
}

/// SpiLoadFont : la police `name` du profil.
fn read_font(name: &str) -> Option<LogFontW32> {
    let (_, data) = read(METRICS_KEY, name).filter(|(data_type, _)| *data_type == REG_BINARY)?;
    LogFontW32::from_bytes(&data)
}

/// NtUserUpdatePerUserSystemParameters(dwReserved, bEnable) : BOOL.
/// `winlogon` l'appelle au logon, sous le jeton de l'utilisateur : les
/// paramètres du système sont relus de son profil, et les métriques suivent
/// (SpiUpdatePerUserSystemParameters), et les réglages de l'écran de veille
/// ([`super::screensaver::load`]). Une valeur absente laisse celle par défaut.
///
/// Écart avec ReactOS : les réglages de la souris et du clavier ne sont pas
/// relus. `bEnable` (le texte de version sur le bureau) est sans effet.
pub(super) fn nt_user_update_per_user_parameters(arguments: &[u32]) -> NtStatus {
    let [_, _] = arguments[..2] else { unreachable!("2 arguments") };
    super::screensaver::load();
    let default = Parameters::DEFAULT;
    let sizes: Vec<_> =
        WINDOW_SIZES.iter().chain(&ICON_SIZES).map(|&(name, field)| (field, read_int(METRICS_KEY, name))).collect();
    let fonts: Vec<_> =
        WINDOW_FONTS.iter().chain([&ICON_FONT]).map(|&(name, field)| (field, read_font(name))).collect();
    let preferences = read_word("UserPreferencesMask", REG_BINARY).unwrap_or(default.preferences);
    let drag_full_windows = read_int(DESKTOP_KEY, "DragFullWindows").unwrap_or(0);
    let font_smoothing = read_int(DESKTOP_KEY, "FontSmoothing") == Some(2);
    let font_smoothing_type = read_word("FontSmoothingType", REG_DWORD).unwrap_or(default.font_smoothing_type);
    let updated = metrics::set_parameters(|p| {
        for (field, size) in sizes {
            let mut default = default;
            *field(p) = size.map_or(*field(&mut default), metrics::from_registry);
        }
        for (field, font) in fonts {
            let mut default = default;
            *field(p) = font.unwrap_or(*field(&mut default));
        }
        p.preferences = preferences;
        p.drag_full_windows = drag_full_windows;
        p.font_smoothing = font_smoothing;
        p.font_smoothing_type = font_smoothing_type;
    });
    if let Err(status) = updated {
        log::warn!("win32k: the system parameters of the user not taken: {status:?}");
    }
    NtStatus(u32::from(updated.is_ok()))
}

/// FALSE et `ERROR_NOACCESS` : ce que l'appelant donne ne se lit pas.
fn unreadable() -> NtStatus {
    let _ = win32k::set_last_error(abi::winerror::ERROR_NOACCESS);
    NtStatus(0)
}

/// NtUserSetSysColors(cElements, *lpaElements, *lpaRgbValues, Flags) : BOOL
/// (`win32k::gdi::syscolor::set`). TRUE sans couleur ; FALSE et
/// `ERROR_NOACCESS` pour des tableaux illisibles ou trop longs, sans rien
/// changer. Le dernier donné d'un même numéro l'emporte ; un numéro hors de
/// la table ne compte pas.
pub(super) fn nt_user_set_sys_colors(arguments: &[u32]) -> NtStatus {
    let [count, elements, values, _flags] = arguments[..4] else { unreachable!("4 arguments") };
    if count == 0 {
        return NtStatus(1);
    }
    let Some(bytes) = count.checked_mul(4) else { return unreadable() };
    let mut colors = [None; NUM_SYSCOLORS];
    for at in (0..bytes).step_by(4) {
        let word = |base: u32| -> Option<u32> {
            let mut word = [0u8; 4];
            ke::usermem::copy_from_user(&mut word, u64::from(base) + u64::from(at)).ok()?;
            Some(u32::from_le_bytes(word))
        };
        let (Some(element), Some(value)) = (word(elements), word(values)) else { return unreadable() };
        if let Some(color) = colors.get_mut(element as usize) {
            *color = Some(value & 0x00FF_FFFF);
        }
    }
    let changes: Vec<(u32, u32)> =
        colors.iter().enumerate().filter_map(|(index, color)| Some((index as u32, (*color)?))).collect();
    match win32k::gdi::syscolor::set(&changes) {
        Ok(()) => NtStatus(1),
        Err(status) => {
            let _ = win32k::set_last_error(abi::winerror::dos_error(status));
            NtStatus(0)
        }
    }
}

/// Les `N` octets de la structure en `pv` ; `None` si on ne peut les lire.
fn capture<const N: usize>(pv: u32) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    ke::usermem::copy_from_user(&mut bytes, u64::from(pv)).ok()?;
    Some(bytes)
}

/// Écrit dans le profil les tailles `sizes` et les polices `fonts` en
/// vigueur (SpiStoreMetric, en vingtièmes de point ; SpiStoreFont).
fn store_metrics(sizes: &[Size], fonts: &[Font]) {
    let mut parameters = metrics::parameters();
    for &(name, field) in sizes {
        store_int(METRICS_KEY, name, metrics::to_registry(*field(&mut parameters)));
    }
    for &(name, field) in fonts {
        store(METRICS_KEY, name, REG_BINARY, field(&mut parameters).as_bytes().to_vec());
    }
}

/// Les actions de NtUserSystemParametersInfo sur l'apparence ; `None` pour
/// une autre action. Une action qui change un paramètre l'écrit dans le
/// profil avec `SPIF_UPDATEINIFILE`, et l'annonce avec `SPIF_SENDCHANGE`.
/// - SPI_SETNONCLIENTMETRICS : les tailles et les polices des cadres et des
///   menus ; chaque fenêtre de premier niveau recalcule son cadre
///   (`win32k::winpos::frames_changed`). Le `cbSize` de l'appelant n'est pas
///   regardé, comme dans ReactOS : celui d'XP et celui de Vista ont les mêmes
///   500 premiers octets ;
/// - SPI_GETICONMETRICS, SPI_SETICONMETRICS, SPI_GETICONTITLELOGFONT,
///   SPI_SETICONTITLELOGFONT : la grille des icônes et leur police ;
/// - SPI_GETDRAGFULLWINDOWS, SPI_GETFONTSMOOTHING, SPI_GETFONTSMOOTHINGTYPE, et
///   leurs SPI_SET : gardés, sans effet sur le dessin (`Parameters`) ;
/// - les préférences d'un bit (`abi::user::preference_of` : SPI_GETFLATMENU,
///   SPI_SETMENUANIMATION…), de même ; le panneau Affichage les lit toutes
///   avant de montrer ses schémas de couleurs.
pub(super) fn parameters_action(action: u32, param: u32, pv: u32, win_ini: u32) -> Option<NtStatus> {
    let give = |value: u32| Some(give_parameter(pv, 0, &value.to_le_bytes(), false));
    let parameters = metrics::parameters();
    match action {
        user::SPI_GETICONMETRICS => {
            return Some(give_parameter(pv, param, metrics::icon_metrics(&parameters).as_bytes(), false));
        }
        user::SPI_GETICONTITLELOGFONT => {
            return Some(give_parameter(pv, param, parameters.icon_font.as_bytes(), false));
        }
        user::SPI_GETDRAGFULLWINDOWS => return give(parameters.drag_full_windows as u32),
        user::SPI_GETFONTSMOOTHING => return give(u32::from(parameters.font_smoothing)),
        user::SPI_GETFONTSMOOTHINGTYPE => return give(parameters.font_smoothing_type),
        _ => {}
    }
    let update = win_ini & SPIF_UPDATEINIFILE != 0;
    let changed = match action {
        user::SPI_SETNONCLIENTMETRICS => {
            let bytes = capture::<{ size_of::<NonClientMetricsW32>() }>(pv);
            let Some(wanted) = bytes.and_then(|bytes| NonClientMetricsW32::from_bytes(&bytes)) else {
                return Some(unreadable());
            };
            let changed = metrics::set_non_client_metrics(&wanted);
            if update {
                store_metrics(&WINDOW_SIZES, &WINDOW_FONTS);
            }
            win32k::winpos::frames_changed();
            changed
        }
        user::SPI_SETICONMETRICS => {
            let bytes = capture::<{ size_of::<IconMetricsW32>() }>(pv);
            let Some(wanted) = bytes.and_then(|bytes| IconMetricsW32::from_bytes(&bytes)) else {
                return Some(unreadable());
            };
            let changed = metrics::set_icon_metrics(&wanted);
            if update {
                store_metrics(&ICON_SIZES, &[ICON_FONT]);
            }
            changed
        }
        user::SPI_SETICONTITLELOGFONT => {
            let bytes = capture::<{ size_of::<LogFontW32>() }>(pv);
            let Some(wanted) = bytes.and_then(|bytes| LogFontW32::from_bytes(&bytes)) else {
                return Some(unreadable());
            };
            let changed = metrics::set_parameters(|p| p.icon_font = wanted);
            if update {
                store_metrics(&[], &[ICON_FONT]);
            }
            changed
        }
        user::SPI_SETDRAGFULLWINDOWS => {
            if update {
                store_int(DESKTOP_KEY, "DragFullWindows", param as i32);
            }
            metrics::set_parameters(|p| p.drag_full_windows = param as i32)
        }
        user::SPI_SETFONTSMOOTHING => {
            if update {
                store_int(DESKTOP_KEY, "FontSmoothing", if param != 0 { 2 } else { 0 });
            }
            metrics::set_parameters(|p| p.font_smoothing = param != 0)
        }
        user::SPI_SETFONTSMOOTHINGTYPE => {
            if update {
                store(DESKTOP_KEY, "FontSmoothingType", REG_DWORD, pv.to_le_bytes().to_vec());
            }
            metrics::set_parameters(|p| p.font_smoothing_type = pv)
        }
        _ => {
            let (preference, set) = user::preference_of(action)?;
            if !set {
                return give(u32::from(parameters.preferences & preference != 0));
            }
            let with = |mask: u32| if pv != 0 { mask | preference } else { mask & !preference };
            if update {
                let mask = with(read_word("UserPreferencesMask", REG_BINARY).unwrap_or(0));
                store(DESKTOP_KEY, "UserPreferencesMask", REG_BINARY, mask.to_le_bytes().to_vec());
            }
            metrics::set_parameters(|p| p.preferences = with(p.preferences))
        }
    };
    if let Err(status) = changed {
        let _ = win32k::set_last_error(abi::winerror::dos_error(status));
        return Some(NtStatus(0));
    }
    announce(action, win_ini);
    Some(NtStatus(1))
}
