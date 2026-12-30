//! Les métriques du système (`SERVERINFO.aiSysMet`, GetSystemMetrics) et
//! les couleurs système (`argbSystem`, GetSysColor), que `user32` lit dans
//! la section partagée de USER.
//!
//! Comme InitMetrics de ReactOS (`metric.c`, comme spécification), d'après
//! la taille de l'écran (640 × 480 sans pilote d'affichage, comme ReactOS
//! sans MDEV) et les paramètres du système (`sysparams.c`,
//! [`parameters`]) : ceux par défaut ([`Parameters::DEFAULT`]), puis ceux du
//! profil de l'utilisateur au logon ([`set_parameters`], que lit
//! `ntoskrnl::sys::sysparams`), puis ce que le panneau Affichage y change
//! ([`set_non_client_metrics`], [`set_icon_metrics`]). Écrites à
//! NtUserInitialize ([`write()`]), comme InitVideo et CreateSysColorObjects.
//!
//! Les couleurs en vigueur sont dans `crate::gdi::syscolor` ;
//! [`SYSTEM_COLORS`] sont celles du démarrage.
//!
//! Pas encore : les tailles tirées des polices (`tmSysFont`, les coches d'un
//! menu : celles de Tahoma 8 points, comme ReactOS), le reste de
//! `PERUSERSERVERINFO`.

use core::mem::{offset_of, size_of};

use abi::gdi::LogFontW32;
use abi::ntstatus::{NtStatus, STATUS_UNSUCCESSFUL};
use abi::user::{
    sm, IconMetricsW32, NonClientMetricsW32, ServerInfo32, NUM_SYSCOLORS, SM_CMETRICS, UPM_GRADIENTCAPTIONS,
    UPM_UIEFFECTS,
};

/// Les paramètres du système (SPIVALUES) : ceux dont les métriques découlent
/// (NONCLIENTMETRICS, MINIMIZEDMETRICS, ICONMETRICS, souris), les polices, et
/// les effets que le panneau Affichage lit et change. Ces derniers sont
/// gardés sans rien changer au dessin : les polices sont toujours lissées
/// (ADR-013), une fenêtre se déplace avec son contenu, les menus sont en
/// relief et sans animation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub border_width: i32,
    pub scroll_width: i32,
    pub scroll_height: i32,
    pub caption_width: i32,
    pub caption_height: i32,
    pub sm_caption_width: i32,
    pub sm_caption_height: i32,
    pub menu_width: i32,
    pub menu_height: i32,
    pub minimized_width: i32,
    pub minimized_horizontal_gap: i32,
    pub minimized_vertical_gap: i32,
    pub minimized_arrange: i32,
    pub icon_horizontal_spacing: i32,
    pub icon_vertical_spacing: i32,
    pub double_click_width: i32,
    pub double_click_height: i32,
    pub caption_font_average_width: i32,
    pub menu_font_height: i32,
    pub menu_font_external_leading: i32,
    /// SPI_GETFOCUSBORDERWIDTH, SPI_GETFOCUSBORDERHEIGHT : l'épaisseur des
    /// côtés et du haut et du bas d'un rectangle de focus.
    pub focus_border_width: u32,
    pub focus_border_height: u32,
    /// Les polices du titre d'une fenêtre, de celui d'une petite, des menus,
    /// d'une barre d'état, des messages (NONCLIENTMETRICS), des titres
    /// d'icônes (ICONMETRICS).
    pub caption_font: LogFontW32,
    pub sm_caption_font: LogFontW32,
    pub menu_font: LogFontW32,
    pub status_font: LogFontW32,
    pub message_font: LogFontW32,
    pub icon_font: LogFontW32,
    /// Le titre d'une icône va à la ligne.
    pub icon_title_wrap: i32,
    /// `UserPreferencesMask` (`UPM_*`, `abi::user::preference_of`).
    pub preferences: u32,
    pub drag_full_windows: i32,
    pub font_smoothing: bool,
    pub font_smoothing_type: u32,
}

impl Parameters {
    /// Les valeurs par défaut de ReactOS (SpiUpdatePerUserSystemParameters,
    /// SpiFixupValues).
    pub const DEFAULT: Parameters = Parameters {
        border_width: 1,
        scroll_width: 16,
        scroll_height: 16,
        caption_width: 19,
        caption_height: 19,
        sm_caption_width: 12,
        sm_caption_height: 15,
        menu_width: 18,
        menu_height: 18,
        minimized_width: 160,
        minimized_horizontal_gap: 160,
        minimized_vertical_gap: 24,
        // ARW_BOTTOMLEFT | ARW_RIGHT: minimized windows at the bottom left,
        // as on a system without a shell. ReactOS has ARW_HIDE; its
        // explorer, which shows them in its taskbar, asks for it
        // (SPI_SETMINIMIZEDMETRICS, `set_minimized_metrics`).
        minimized_arrange: 0,
        icon_horizontal_spacing: 64,
        icon_vertical_spacing: 64,
        double_click_width: 4,
        double_click_height: 4,
        caption_font_average_width: 6,
        menu_font_height: 11,
        menu_font_external_leading: 2,
        focus_border_width: 1,
        focus_border_height: 1,
        caption_font: system_font(700),
        sm_caption_font: system_font(400),
        menu_font: system_font(400),
        status_font: system_font(400),
        message_font: system_font(400),
        icon_font: system_font(400),
        icon_title_wrap: 1,
        preferences: UPM_UIEFFECTS | UPM_GRADIENTCAPTIONS,
        drag_full_windows: 1,
        font_smoothing: true,
        font_smoothing_type: 1,
    };

    /// SpiFixupValues : ce qu'un profil ou un programme ne peut pas donner
    /// plus petit.
    fn fixed_up(mut self) -> Self {
        self.caption_width = self.caption_width.max(8);
        self.border_width = self.border_width.max(1);
        self.scroll_width = self.scroll_width.max(8);
        self.scroll_height = self.scroll_height.max(8);
        self
    }
}

/// Une police du système : Tahoma de 8 points (-11 à 96 PPP), de graisse
/// `weight`.
pub const fn system_font(weight: i32) -> LogFontW32 {
    let mut face_name = [0; abi::gdi::LF_FACESIZE];
    let name = b"Tahoma";
    let mut at = 0;
    while at < name.len() {
        face_name[at] = name[at] as u16;
        at += 1;
    }
    LogFontW32 {
        height: -11,
        width: 0,
        escapement: 0,
        orientation: 0,
        weight,
        italic: 0,
        underline: 0,
        strike_out: 0,
        char_set: 0,
        out_precision: 0,
        clip_precision: 0,
        quality: 0,
        pitch_and_family: 0,
        face_name,
    }
}

/// REG2METRIC : une taille du registre (`WindowMetrics`), en pixels si elle
/// est positive, en vingtièmes de point si elle est négative (à 96 PPP).
pub fn from_registry(value: i32) -> i32 {
    if value > 0 {
        value
    } else {
        ((i64::from(value).abs() * 96 + 720) / 1440) as i32
    }
}

/// `_wtoi` : l'entier par lequel `text` commence, après des blancs ; 0 sans
/// chiffre ; borné à un INT.
pub fn leading_integer(text: &str) -> i32 {
    let text = text.trim_start();
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let value = digits
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0i64, |value, digit| (value * 10 + i64::from(digit - b'0')).min(1 << 32));
    (if negative { -value } else { value }).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// METRIC2REG : une taille en pixels, comme le registre la garde.
pub fn to_registry(pixels: i32) -> i32 {
    pixels.saturating_mul(-15)
}

/// SPI_GETICONMETRICS : la grille des icônes et la police de leurs titres.
pub fn icon_metrics(p: &Parameters) -> IconMetricsW32 {
    IconMetricsW32 {
        cb_size: size_of::<IconMetricsW32>() as u32,
        horizontal_spacing: p.icon_horizontal_spacing,
        vertical_spacing: p.icon_vertical_spacing,
        title_wrap: p.icon_title_wrap,
        font: p.icon_font,
    }
}

/// SPI_GETNONCLIENTMETRICS : les tailles et les polices de `p`.
pub fn non_client_metrics(p: &Parameters) -> NonClientMetricsW32 {
    NonClientMetricsW32 {
        cb_size: size_of::<NonClientMetricsW32>() as u32,
        border_width: p.border_width,
        scroll_width: p.scroll_width,
        scroll_height: p.scroll_height,
        caption_width: p.caption_width,
        caption_height: p.caption_height,
        caption_font: p.caption_font,
        sm_caption_width: p.sm_caption_width,
        sm_caption_height: p.sm_caption_height,
        sm_caption_font: p.sm_caption_font,
        menu_width: p.menu_width,
        menu_height: p.menu_height,
        menu_font: p.menu_font,
        status_font: p.status_font,
        message_font: p.message_font,
    }
}

/// InitMetrics : les métriques d'un écran de `width` × `height` pixels.
pub fn system_metrics(width: i32, height: i32, p: &Parameters) -> [i32; SM_CMETRICS] {
    let mut m = [0i32; SM_CMETRICS];
    m[sm::CXSCREEN] = width;
    m[sm::CYSCREEN] = height;
    m[sm::CXVIRTUALSCREEN] = width;
    m[sm::CYVIRTUALSCREEN] = height;
    // The non-client area.
    m[sm::CYCAPTION] = p.caption_height + 1;
    m[sm::CYSMCAPTION] = p.sm_caption_height + 1;
    m[sm::CXSIZE] = p.caption_height;
    m[sm::CYSIZE] = p.caption_height;
    m[sm::CXSMSIZE] = p.sm_caption_width;
    m[sm::CYSMSIZE] = p.sm_caption_height;
    m[sm::CXBORDER] = 1;
    m[sm::CYBORDER] = 1;
    m[sm::CXFOCUSBORDER] = 1;
    m[sm::CYFOCUSBORDER] = 1;
    m[sm::CXDLGFRAME] = 3;
    m[sm::CYDLGFRAME] = 3;
    m[sm::CXEDGE] = 2;
    m[sm::CYEDGE] = 2;
    m[sm::CXFRAME] = m[sm::CXDLGFRAME] + p.border_width;
    m[sm::CYFRAME] = m[sm::CYDLGFRAME] + p.border_width;
    // Windows.
    m[sm::CXMIN] =
        3 * p.caption_width.max(8) + m[sm::CYSIZE] + 4 + 4 * p.caption_font_average_width + 2 * m[sm::CXFRAME];
    m[sm::CYMIN] = m[sm::CYCAPTION] + 2 * m[sm::CYFRAME];
    m[sm::CXMAXIMIZED] = m[sm::CXSCREEN] + 2 * m[sm::CXFRAME];
    m[sm::CYMAXIMIZED] = m[sm::CYSCREEN] - 20;
    m[sm::CXFULLSCREEN] = m[sm::CXSCREEN];
    m[sm::CYFULLSCREEN] = m[sm::CYMAXIMIZED] - m[sm::CYMIN];
    m[sm::CXMINIMIZED] = p.minimized_width + 6;
    m[sm::CYMINIMIZED] = m[sm::CYCAPTION] + 5;
    m[sm::CXMINSPACING] = m[sm::CXMINIMIZED] + p.minimized_horizontal_gap;
    m[sm::CYMINSPACING] = m[sm::CYMINIMIZED] + p.minimized_vertical_gap;
    m[sm::CXMAXTRACK] = m[sm::CXVIRTUALSCREEN] + 4 + 2 * m[sm::CXFRAME];
    m[sm::CYMAXTRACK] = m[sm::CYVIRTUALSCREEN] + 4 + 2 * m[sm::CYFRAME];
    // Scroll bars, icons, cursors.
    m[sm::CXVSCROLL] = p.scroll_width;
    m[sm::CYVTHUMB] = p.scroll_height;
    m[sm::CYHSCROLL] = p.scroll_width;
    m[sm::CXHTHUMB] = p.scroll_height;
    m[sm::CYVSCROLL] = p.scroll_height;
    m[sm::CXHSCROLL] = p.scroll_height;
    m[sm::CXICON] = 32;
    m[sm::CYICON] = 32;
    m[sm::CXSMICON] = 16;
    m[sm::CYSMICON] = 16;
    m[sm::CXICONSPACING] = p.icon_horizontal_spacing;
    m[sm::CYICONSPACING] = p.icon_vertical_spacing;
    m[sm::CXCURSOR] = 32;
    m[sm::CYCURSOR] = 32;
    m[sm::CXMINTRACK] = m[sm::CXMIN];
    m[sm::CYMINTRACK] = m[sm::CYMIN];
    m[sm::CXDRAG] = 4;
    m[sm::CYDRAG] = 4;
    m[sm::ARRANGE] = p.minimized_arrange;
    // Menus.
    m[sm::CYMENU] = p.menu_height + 1;
    m[sm::CXMENUCHECK] = ((1 + p.menu_font_height + p.menu_font_external_leading) & !1) - 1;
    m[sm::CYMENUCHECK] = m[sm::CXMENUCHECK];
    m[sm::CXMENUSIZE] = p.menu_width;
    m[sm::CYMENUSIZE] = p.menu_height;
    // The mouse.
    m[sm::MOUSEPRESENT] = 1;
    m[sm::MOUSEWHEELPRESENT] = 1;
    m[sm::CMOUSEBUTTONS] = 2;
    m[sm::CXDOUBLECLK] = p.double_click_width;
    m[sm::CYDOUBLECLK] = p.double_click_height;
    // The rest: a network, one monitor (no DBCS code page, no IME).
    m[sm::NETWORK] = 3;
    m[sm::CMONITORS] = 1;
    m[sm::SAMEDISPLAYFORMAT] = 1;
    m
}

/// Les couleurs système au démarrage, celles par défaut de ReactOS
/// (`SysColors`, `win32ss/gdi/ntgdi/stockobj.c`) sauf le fond du bureau, le
/// bleu clair de l'écran d'accueil de Mino : `COLOR_SCROLLBAR` à
/// `COLOR_MENUBAR`, en COLORREF (0x00BBGGRR). Celles en vigueur :
/// `crate::gdi::syscolor`.
pub const SYSTEM_COLORS: [u32; NUM_SYSCOLORS] = [
    rgb(212, 208, 200), // COLOR_SCROLLBAR
    rgb(90, 126, 220),  // COLOR_BACKGROUND
    rgb(10, 36, 106),   // COLOR_ACTIVECAPTION
    rgb(128, 128, 128), // COLOR_INACTIVECAPTION
    rgb(212, 208, 200), // COLOR_MENU
    rgb(255, 255, 255), // COLOR_WINDOW
    rgb(0, 0, 0),       // COLOR_WINDOWFRAME
    rgb(0, 0, 0),       // COLOR_MENUTEXT
    rgb(0, 0, 0),       // COLOR_WINDOWTEXT
    rgb(255, 255, 255), // COLOR_CAPTIONTEXT
    rgb(212, 208, 200), // COLOR_ACTIVEBORDER
    rgb(212, 208, 200), // COLOR_INACTIVEBORDER
    rgb(128, 128, 128), // COLOR_APPWORKSPACE
    rgb(10, 36, 106),   // COLOR_HIGHLIGHT
    rgb(255, 255, 255), // COLOR_HIGHLIGHTTEXT
    rgb(212, 208, 200), // COLOR_BTNFACE
    rgb(128, 128, 128), // COLOR_BTNSHADOW
    rgb(128, 128, 128), // COLOR_GRAYTEXT
    rgb(0, 0, 0),       // COLOR_BTNTEXT
    rgb(212, 208, 200), // COLOR_INACTIVECAPTIONTEXT
    rgb(255, 255, 255), // COLOR_BTNHIGHLIGHT
    rgb(64, 64, 64),    // COLOR_3DDKSHADOW
    rgb(212, 208, 200), // COLOR_3DLIGHT
    rgb(0, 0, 0),       // COLOR_INFOTEXT
    rgb(255, 255, 225), // COLOR_INFOBK
    rgb(181, 181, 181), // COLOR_UNKNOWN
    rgb(0, 0, 128),     // COLOR_HOTLIGHT
    rgb(166, 202, 240), // COLOR_GRADIENTACTIVECAPTION
    rgb(192, 192, 192), // COLOR_GRADIENTINACTIVECAPTION
    rgb(49, 106, 197),  // COLOR_MENUHILIGHT
    rgb(236, 233, 216), // COLOR_MENUBAR
];

/// RGB(r, g, b) : un COLORREF.
const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

/// Les paramètres en vigueur (`gspv`) : ceux par défaut, puis ceux du profil,
/// puis ce que SystemParametersInfo y change.
static PARAMETERS: hal::sync::KSpinLock<Parameters> = hal::sync::KSpinLock::new(Parameters::DEFAULT);

/// Les paramètres en vigueur.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn parameters() -> Parameters {
    *PARAMETERS.lock()
}

/// Les paramètres en vigueur passent par `change`, puis SpiFixupValues ; les
/// métriques qui en découlent sont réécrites, si elles l'ont déjà été, et la
/// police des menus prend celle des paramètres.
///
/// # Errors
/// Celles de l'écriture du `SERVERINFO`.
///
/// # IRQL
/// PASSIVE_LEVEL, sous le verrou de USER.
pub fn set_parameters(change: impl FnOnce(&mut Parameters)) -> Result<(), NtStatus> {
    let mut parameters = parameters();
    change(&mut parameters);
    let parameters = parameters.fixed_up();
    *PARAMETERS.lock() = parameters;
    crate::gdi::fontobj::set_menu_font(parameters.menu_font);
    if METRICS.lock().is_none() {
        return Ok(());
    }
    write_screen(get(sm::CXSCREEN), get(sm::CYSCREEN))
}

/// SpiSetUserPref : le masque `UserPreferencesMask` où `preference` devient
/// `on`. `mask` est celui de la session, ou du profil ; `None`, une valeur que
/// le profil n'a pas : le masque par défaut, celui qu'y lit une ouverture de
/// session. (ReactOS part de 0 : un seul réglage y éteint tous les autres à la
/// session suivante.)
pub fn with_preference(mask: Option<u32>, preference: u32, on: bool) -> u32 {
    let mask = mask.unwrap_or(Parameters::DEFAULT.preferences);
    if on {
        mask | preference
    } else {
        mask & !preference
    }
}

/// SPI_SETNONCLIENTMETRICS : les tailles et les polices des cadres, des
/// titres, des menus et des barres de défilement. Les fenêtres gardent leur
/// cadre jusqu'à `crate::winpos::frames_changed`.
///
/// # Errors
/// Celles de [`set_parameters`].
///
/// # IRQL
/// PASSIVE_LEVEL, sous le verrou de USER.
pub fn set_non_client_metrics(metrics: &NonClientMetricsW32) -> Result<(), NtStatus> {
    set_parameters(|p| {
        p.border_width = metrics.border_width;
        p.scroll_width = metrics.scroll_width;
        p.scroll_height = metrics.scroll_height;
        p.caption_width = metrics.caption_width;
        p.caption_height = metrics.caption_height;
        p.caption_font = metrics.caption_font;
        p.sm_caption_width = metrics.sm_caption_width;
        p.sm_caption_height = metrics.sm_caption_height;
        p.sm_caption_font = metrics.sm_caption_font;
        p.menu_width = metrics.menu_width;
        p.menu_height = metrics.menu_height;
        p.menu_font = metrics.menu_font;
        p.status_font = metrics.status_font;
        p.message_font = metrics.message_font;
    })
}

/// SPI_SETICONMETRICS : la grille des icônes et la police de leurs titres.
///
/// # Errors
/// Celles de [`set_parameters`].
///
/// # IRQL
/// PASSIVE_LEVEL, sous le verrou de USER.
pub fn set_icon_metrics(metrics: &IconMetricsW32) -> Result<(), NtStatus> {
    set_parameters(|p| {
        p.icon_horizontal_spacing = metrics.horizontal_spacing;
        p.icon_vertical_spacing = metrics.vertical_spacing;
        p.icon_title_wrap = metrics.title_wrap;
        p.icon_font = metrics.font;
    })
}

/// SPI_SETMINIMIZEDMETRICS : la largeur d'une fenêtre réduite, les écarts
/// entre elles et leur disposition (`iArrange`, `ARW_*`), corrigés comme
/// ReactOS (rien sous 0, `iArrange` sur 4 bits) ; les métriques qui en
/// découlent (SM_CXMINIMIZED, SM_CXMINSPACING, SM_CYMINSPACING, SM_ARRANGE)
/// sont réécrites, si elles l'ont déjà été.
///
/// # Errors
/// Celles de l'écriture du `SERVERINFO`.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn set_minimized_metrics(width: i32, horizontal_gap: i32, vertical_gap: i32, arrange: i32) -> Result<(), NtStatus> {
    set_parameters(|p| {
        p.minimized_width = width.max(0);
        p.minimized_horizontal_gap = horizontal_gap.max(0);
        p.minimized_vertical_gap = vertical_gap.max(0);
        p.minimized_arrange = arrange & 0xF;
    })
}

/// Les métriques en vigueur, une fois écrites (pour les calculs de
/// win32k : bordures, zone cliente).
static METRICS: hal::sync::KSpinLock<Option<[i32; SM_CMETRICS]>> = hal::sync::KSpinLock::new(None);

/// UserGetSystemMetrics : la métrique `index` ; 0 avant [`write()`] ou hors
/// de la table.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn get(index: usize) -> i32 {
    METRICS.lock().as_ref().and_then(|metrics| metrics.get(index).copied()).unwrap_or(0)
}

/// InitMetrics et les couleurs système : les écrit dans le `SERVERINFO`,
/// d'après le mode de l'écran ; avec un affichage, attache son moniteur
/// ([`crate::monitor::attach`]).
///
/// # Errors
/// `STATUS_UNSUCCESSFUL` avant la section partagée ; celles de son écriture
/// et de la table des handles.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn write() -> Result<(), NtStatus> {
    let mode = crate::display::mode();
    let (width, height) = mode.map_or((640, 480), |mode| (mode.width as i32, mode.height as i32));
    write_screen(width, height)?;
    crate::gdi::syscolor::publish()?;
    const _: () = assert!(size_of::<ServerInfo32>() <= 4096, "SERVERINFO fits in its page");
    // co_IntInitializeDesktopGraphics attaches the monitor of the display.
    if mode.is_some() {
        crate::monitor::attach(width, height)?;
    }
    Ok(())
}

/// InitMetrics d'un écran de `width` × `height` : les métriques du système
/// écrites dans le `SERVERINFO`, où `user32` les lit (GetSystemMetrics), et
/// gardées pour win32k ([`get`]). Au démarrage ([`write()`]), puis à chaque
/// changement de mode (`crate::display_settings`).
///
/// # Errors
/// `STATUS_UNSUCCESSFUL` avant la section partagée ; celles de son écriture.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn write_screen(width: i32, height: i32) -> Result<(), NtStatus> {
    let metrics = system_metrics(width, height, &parameters());
    let section = crate::shared::section().ok_or(STATUS_UNSUCCESSFUL)?;
    let at = u64::from(crate::shared::SERVER_INFO) + offset_of!(ServerInfo32, sys_met) as u64;
    let bytes: alloc::vec::Vec<u8> = metrics.iter().flat_map(|value| value.to_le_bytes()).collect();
    section.write_kernel(at, &bytes)?;
    *METRICS.lock() = Some(metrics);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn a_first_saved_preference_keeps_the_other_defaults() {
        let default = Parameters::DEFAULT.preferences;
        const NEW: u32 = 1;
        assert_eq!(default & NEW, 0);
        assert_eq!(with_preference(None, NEW, true), default | NEW);
        assert_eq!(with_preference(None, UPM_GRADIENTCAPTIONS, false), default & !UPM_GRADIENTCAPTIONS);
        assert_eq!(with_preference(Some(0), NEW, true), NEW, "a mask that is there, even empty");
        assert_eq!(with_preference(Some(default | NEW), NEW, false), default);
    }

    #[test]
    fn the_metrics_of_a_1280_by_800_screen() {
        let m = system_metrics(1280, 800, &Parameters::DEFAULT);
        assert_eq!((m[sm::CXSCREEN], m[sm::CYSCREEN]), (1280, 800));
        assert_eq!((m[sm::CXVIRTUALSCREEN], m[sm::CYVIRTUALSCREEN]), (1280, 800));
        assert_eq!((m[sm::CYCAPTION], m[sm::CXSIZE], m[sm::CYSMCAPTION]), (20, 19, 16));
        assert_eq!((m[sm::CXBORDER], m[sm::CXDLGFRAME], m[sm::CXEDGE], m[sm::CXFRAME]), (1, 3, 2, 4));
        assert_eq!((m[sm::CXMIN], m[sm::CYMIN]), (112, 28), "3 * 19 + 19 + 4 + 4 * 6 + 2 * 4; 20 + 2 * 4");
        assert_eq!((m[sm::CXMINTRACK], m[sm::CYMINTRACK]), (112, 28));
        assert_eq!((m[sm::CXMAXIMIZED], m[sm::CYMAXIMIZED]), (1288, 780));
        assert_eq!((m[sm::CXFULLSCREEN], m[sm::CYFULLSCREEN]), (1280, 752));
        assert_eq!((m[sm::CXMAXTRACK], m[sm::CYMAXTRACK]), (1292, 812));
        assert_eq!((m[sm::CXMINIMIZED], m[sm::CYMINIMIZED]), (166, 25));
        assert_eq!((m[sm::CXMINSPACING], m[sm::CYMINSPACING]), (326, 49));
        assert_eq!((m[sm::CXVSCROLL], m[sm::CYHSCROLL], m[sm::CXICON], m[sm::CXSMICON]), (16, 16, 32, 16));
        assert_eq!((m[sm::CYMENU], m[sm::CXMENUCHECK], m[sm::CXMENUSIZE]), (19, 13, 18));
        assert_eq!((m[sm::MOUSEPRESENT], m[sm::CMOUSEBUTTONS], m[sm::CXDOUBLECLK]), (1, 2, 4));
        assert_eq!((m[sm::NETWORK], m[sm::CMONITORS], m[sm::ARRANGE]), (3, 1, 0));
        assert_eq!(m[sm::CXPADDEDBORDER], 0);
    }

    #[test]
    fn the_desktop_background_is_its_system_colour() {
        assert_eq!(SYSTEM_COLORS[abi::user::color::BACKGROUND], 0x00DC_7E5A, "RGB(90, 126, 220)");
    }

    #[test]
    fn the_sizes_of_the_registry_are_pixels_or_twips() {
        assert_eq!([18, 1, 75].map(from_registry), [18, 1, 75], "the published hive: pixels");
        assert_eq!([-270, -285, -15, 0].map(from_registry), [18, 19, 1, 0], "twips");
        assert_eq!([18, 19, 75].map(to_registry), [-270, -285, -1125]);
        assert!((0..500).all(|pixels| from_registry(to_registry(pixels)) == pixels));
        assert_eq!(from_registry(i32::MIN), 143_165_577, "no overflow");
    }

    #[test]
    fn the_integers_of_the_registry_are_read_like_wtoi() {
        assert_eq!(["18", "-270", " +7px", "", "x1", "2.5"].map(leading_integer), [18, -270, 7, 0, 0, 2]);
        assert_eq!(["99999999999999999999", "-3000000000"].map(leading_integer), [i32::MAX, i32::MIN]);
    }

    #[test]
    fn the_sizes_a_program_gives_have_a_floor() {
        let p = Parameters { caption_width: 0, border_width: -3, scroll_width: 7, ..Parameters::DEFAULT }.fixed_up();
        assert_eq!((p.caption_width, p.border_width, p.scroll_width, p.scroll_height), (8, 1, 8, 16));
    }

    #[test]
    fn the_metrics_of_the_windows_are_the_parameters() {
        let p = Parameters { caption_height: 25, menu_font: system_font(900), ..Parameters::DEFAULT };
        let metrics = non_client_metrics(&p);
        assert_eq!((metrics.cb_size, metrics.caption_height, metrics.menu_font.weight), (500, 25, 900));
        assert_eq!(system_metrics(1280, 800, &p)[sm::CYCAPTION], 26);
        assert_eq!(icon_metrics(&p).cb_size, 108);
        assert_eq!(String::from_utf16_lossy(p.caption_font.face()), "Tahoma");
    }
}
