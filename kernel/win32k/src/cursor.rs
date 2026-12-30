//! Les curseurs et les icônes (`cursoricon.c`, `defwnd.c` de ReactOS, comme
//! spécification) : des objets de la table des handles USER (`TYPE_CURSOR`)
//! que `user32` fait lui-même. LoadImage (LoadCursor, LoadIcon) demande
//! d'abord si le processus a déjà chargé la ressource (LR_SHARED :
//! [`find_existing`]), puis lit la ressource, en fait des bitmaps
//! (StretchDIBits : `crate::gdi::dibits`), crée un objet vide
//! (NtUserxCreateEmptyCurObject : [`create_empty`]) et lui donne ses données
//! (NtUserSetCursorIconData : [`set_data`]) : le point chaud, la taille, le
//! masque AND (et, pour un curseur monochrome, le masque XOR sous lui), les
//! couleurs, l'alpha. Les bitmaps deviennent publics : ils sont au curseur.
//!
//! Le noyau en tire la forme qu'il dessine ([`Shape`]) : chaque pixel est
//! transparent, opaque, inversé (XOR) ou mélangé (alpha), comme DrawIconEx
//! en DI_NORMAL.
//!
//! Les curseurs du système (SetSystemCursor, [`set_system_cursor`]) : la
//! première fois que win32k prend l'écran, il demande à `user32` de les
//! charger (le rappel LOADDEFAULTCURSORS, User32SetupDefaultCursors) ; un
//! curseur du système n'est plus à aucun processus (CURSORF_GLOBAL), et
//! LoadCursor(NULL, IDC_ARROW) d'une application le retrouve
//! ([`find_existing`] cherche les curseurs du processus, puis ceux du
//! système).
//!
//! Le curseur de l'écran : chaque thread a le sien (SetCursor :
//! [`set_cursor`]) ; l'écran montre celui du thread de la fenêtre sous le
//! pointeur (ou qui a la capture : [`pointer_over`]). WM_SETCURSOR va à
//! cette fenêtre à chaque message de la souris (`crate::mouse`), et
//! DefWindowProc ([`def_set_cursor`]) y met le curseur de sa classe dans la
//! zone cliente, une flèche double sur un bord, la flèche ailleurs.
//!
//! Les icônes sont les mêmes objets. Les icônes du système viennent du
//! rappel SETWNDICONS ([`load_system_icons`], co_IntSetWndIcons), après les
//! curseurs. L'icône du titre d'une fenêtre ([`caption_icon`],
//! NC_IconForWindow) : sa petite icône (WM_SETICON, ICON_SMALL), sinon la
//! grande, sinon la petite de sa classe, sinon la grande, sinon la petite
//! icône IDI_WINLOGO du système (pas pour WS_EX_DLGMODALFRAME). WM_SETICON et
//! WM_GETICON (DefWndSetIcon, DefWndGetIcon : [`set_window_icon`],
//! [`window_icon`]) les rangent dans ses propriétés `SysICS` et `SysIC`.
//! DrawIconEx ([`draw_icon_ex`]) et le cadre ([`draw_shape`]) dessinent une
//! forme à la taille demandée, au plus proche.
//!
//! GetIconInfo (NtUserGetIconInfo : [`icon_info`], [`module_reply`],
//! [`resource_reply`]) rend ce qu'est le curseur, des copies de ses bitmaps
//! au processus appelant, et le module et la ressource dont il vient :
//! CopyImage de `user32` s'en sert pour le recharger à une autre taille
//! (LR_COPYFROMRESOURCE), ou pour en faire un autre ; les listes d'images de
//! `comctl32` (ImageList_ReplaceIcon), pour le cache d'icônes de `shell32`.
//!
//! Une classe de fenêtres montre ses icônes et son curseur à `user32` par
//! des pointeurs de son `CLS` ([`ClassCursor`]) : GetClassLong(GCLP_HICON),
//! d'où la barre des tâches tire l'icône d'un bouton.
//!
//! Pas encore : les curseurs animés (CURSORF_ACON : refusés), ShowCursor,
//! ClipCursor, CreateIconIndirect, le remplacement
//! d'un curseur du système déjà posé (FALSE, comme ReactOS),
//! le pinceau de DrawIconEx qui efface le fond (`hbrFlickerFreeDraw` :
//! journalisé, sans effet), ICON_SMALL2, `hIconSmWindows` et `hIconWindows`
//! du `SERVERINFO` (gardés par win32k seul).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::ntstatus::NtStatus;
use abi::user::{
    cursorf, di, CursorData32, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT,
    HTTOPRIGHT, ICON_BIG, ICON_SMALL, ICON_SMALL2, OCR_CURSORS, OCR_NORMAL, OCR_SIZENESW, OCR_SIZENS, OCR_SIZENWSE,
    OCR_SIZEWE, OIC_ICONS, RT_ICON, TYPE_CURSOR, WM_SETCURSOR, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_MAXIMIZE,
};
use hal::sync::KSpinLock;

use crate::gdi::dib::{Bitmap, ColorRef, PixelLayout, Rect};
use crate::gui::ThreadInfo;
use crate::window::{LParam, Window};

/// Un curseur ou une icône a au plus 256 pixels de côté.
pub const MAX_SIDE: u32 = 256;

/// HTERROR (-2), le mot bas de `lParam` de WM_SETCURSOR : un clic hors
/// d'une fenêtre que bloque une fenêtre modale.
const HTERROR: u32 = 0xFFFE;

/// Le nom d'une ressource : un identifiant (MAKEINTRESOURCE) ou un nom,
/// gardé en majuscules (la comparaison ignore la casse).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resource {
    Id(u16),
    Name(Vec<u16>),
}

/// Un pixel d'une forme, sur ce que l'écran a dessous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pixel {
    /// L'écran reste (AND 1, XOR 0).
    Transparent,
    /// La couleur remplace l'écran (AND 0).
    Opaque(ColorRef),
    /// L'écran XOR la couleur (AND 1, XOR non nul) : le blanc l'inverse.
    Xor(ColorRef),
    /// La couleur, prémultipliée par son alpha (le bitmap d'alpha que fait
    /// `user32`, create_alpha_bitmap), ajoutée à l'écran multiplié par
    /// 255 − l'alpha, comme AlphaBlend avec AC_SRC_ALPHA.
    Blend(ColorRef, u8),
}

impl Pixel {
    /// Ce que devient le pixel `screen` de l'écran sous lui.
    pub fn over(self, screen: ColorRef) -> ColorRef {
        match self {
            Pixel::Transparent => screen,
            Pixel::Opaque(color) => color,
            Pixel::Xor(color) => ColorRef((screen.0 ^ color.0) & 0x00FF_FFFF),
            Pixel::Blend(color, alpha) => crate::gdi::bitblt::blend((color, alpha), (screen, 0), 255, true).0,
        }
    }
}

/// La forme d'un curseur, telle que l'écran la dessine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub width: u32,
    pub height: u32,
    /// Le point chaud, depuis son coin en haut à gauche : il tombe sur la
    /// place du pointeur.
    pub hotspot: (i32, i32),
    /// Ses pixels, la ligne du haut d'abord.
    pub pixels: Vec<Pixel>,
}

impl Shape {
    /// Le pixel de la forme qui tombe en (`x`, `y`) d'une forme dessinée à
    /// `width` × `height` : le plus proche.
    pub fn scaled_pixel(&self, x: u32, y: u32, width: u32, height: u32) -> Pixel {
        let sx = (u64::from(x) * u64::from(self.width) / u64::from(width.max(1))) as usize;
        let sy = (u64::from(y) * u64::from(self.height) / u64::from(height.max(1))) as usize;
        self.pixels.get(sy * self.width as usize + sx).copied().unwrap_or(Pixel::Transparent)
    }

    /// La forme de `width` × `height` des masques d'un curseur (les pixels
    /// de 32 bits de ses bitmaps, la ligne du haut d'abord) : `mask`, le
    /// masque AND (blanc : 1), et sans `color` le masque XOR sous lui
    /// (`mask` a alors deux fois la hauteur) ; `alpha`, ses pixels avec leur
    /// alpha dans l'octet haut, l'emporte sur les masques. `None` si un
    /// bitmap est trop petit.
    pub fn from_bitmaps(
        (width, height): (u32, u32),
        hotspot: (i32, i32),
        mask: &[u32],
        color: Option<&[u32]>,
        alpha: Option<&[u32]>,
    ) -> Option<Self> {
        let count = width as usize * height as usize;
        let needed = if color.is_some() { count } else { 2 * count };
        if mask.len() < needed || color.is_some_and(|c| c.len() < count) || alpha.is_some_and(|a| a.len() < count) {
            return None;
        }
        let layout = PixelLayout::Bgrx;
        let is_one = |raw: u32| layout.color(raw).0 & 0x00FF_FFFF != 0;
        let pixels = (0..count)
            .map(|at| {
                if let Some(alpha) = alpha {
                    let raw = alpha[at];
                    return Pixel::Blend(layout.color(raw), (raw >> 24) as u8);
                }
                let and = is_one(mask[at]);
                let xor = match color {
                    Some(color) => layout.color(color[at]),
                    None if is_one(mask[count + at]) => ColorRef::rgb(255, 255, 255),
                    None => ColorRef::rgb(0, 0, 0),
                };
                match (and, xor.0 & 0x00FF_FFFF != 0) {
                    (false, _) => Pixel::Opaque(xor),
                    (true, false) => Pixel::Transparent,
                    (true, true) => Pixel::Xor(xor),
                }
            })
            .collect();
        Some(Self { width, height, hotspot, pixels })
    }

    /// La flèche dessinée avant que `user32` ait chargé les curseurs du
    /// système : `X` noir, `.` blanc, le reste transparent ; le point chaud
    /// en haut à gauche.
    pub fn arrow() -> Self {
        const ARROW: [&[u8; 12]; 19] = [
            b"X           ",
            b"XX          ",
            b"X.X         ",
            b"X..X        ",
            b"X...X       ",
            b"X....X      ",
            b"X.....X     ",
            b"X......X    ",
            b"X.......X   ",
            b"X........X  ",
            b"X.........X ",
            b"X......XXXXX",
            b"X...X..X    ",
            b"X..XX..X    ",
            b"X.X  X..X   ",
            b"XX   X..X   ",
            b"X     X..X  ",
            b"      X..X  ",
            b"       XX   ",
        ];
        let pixels = ARROW
            .iter()
            .flat_map(|row| row.iter())
            .map(|&cell| match cell {
                b'X' => Pixel::Opaque(ColorRef::rgb(0, 0, 0)),
                b'.' => Pixel::Opaque(ColorRef::rgb(255, 255, 255)),
                _ => Pixel::Transparent,
            })
            .collect();
        Self { width: 12, height: 19, hotspot: (0, 0), pixels }
    }
}

/// Ce que `user32` a donné à un curseur.
struct Data {
    /// `cursorf::*`.
    flags: u32,
    icon: bool,
    size: (u32, u32),
    /// La profondeur de ses couleurs (CURSORDATA.bpp : 1 pour un curseur
    /// monochrome, celle de l'écran sinon).
    bpp: u32,
    /// Ses bitmaps : le masque, les couleurs, l'alpha (0 : aucun).
    bitmaps: [u32; 3],
    shape: Arc<Shape>,
    /// Le chemin du module de sa ressource, en majuscules.
    module: Option<Vec<u16>>,
    resource: Option<Resource>,
}

/// Un curseur ou une icône (CURICON_OBJECT).
pub struct CurIcon {
    /// Le PID de son processus ; 0 pour un curseur du système.
    pid: AtomicU32,
    /// Le curseur d'un thread (CURSORF_CURRENT : posé par SetCursor, retiré
    /// quand un autre le remplace, comme ReactOS).
    current: AtomicBool,
    data: KSpinLock<Option<Data>>,
    /// La place de sa tête dans le tas de la section partagée, écrite la
    /// première fois qu'une classe le désigne ([`ClassCursor`]).
    head: KSpinLock<Option<u32>>,
}

/// La tête d'un objet de USER (HEAD : son handle, puis un compte de verrous),
/// le seul morceau d'un curseur que `user32` lit.
const HEAD_BYTES: u32 = 8;

impl Drop for CurIcon {
    fn drop(&mut self) {
        if let Some(at) = self.head.lock().take() {
            crate::shared::free(at, HEAD_BYTES);
        }
    }
}

/// Le curseur ou une icône d'une classe de fenêtres (`spcur`, `spicn`,
/// `spicnSm`) : la classe garde l'objet (UserReferenceObject), dont la tête
/// reste lisible par `user32` même une fois l'icône détruite, comme chez
/// ReactOS.
pub struct ClassCursor {
    _cursor: Arc<CurIcon>,
    /// L'adresse du serveur de sa tête (SharedPtrToUser).
    pub head: u32,
}

impl ClassCursor {
    /// Le curseur `handle` pour une classe ; `None` s'il n'existe pas, ou
    /// sans place dans le tas partagé.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn new(handle: u32) -> Option<Self> {
        let cursor = get(handle)?;
        let at = {
            let mut head = cursor.head.lock();
            match *head {
                Some(at) => at,
                None => {
                    let section = crate::shared::section()?;
                    let at = crate::shared::alloc(HEAD_BYTES)?;
                    if section.write_kernel(u64::from(at), &handle.to_le_bytes()).is_err() {
                        crate::shared::free(at, HEAD_BYTES);
                        return None;
                    }
                    *head = Some(at);
                    at
                }
            }
        };
        Some(Self { _cursor: cursor, head: crate::shared::server_address(at) })
    }
}

impl CurIcon {
    /// Sa forme, s'il a ses données.
    pub fn shape(&self) -> Option<Arc<Shape>> {
        self.data.lock().as_ref().map(|data| data.shape.clone())
    }

    /// Sa taille, s'il a ses données (NtUserGetIconSize).
    pub fn size(&self) -> Option<(u32, u32)> {
        self.data.lock().as_ref().map(|data| data.size)
    }

    fn flags(&self) -> u32 {
        self.data.lock().as_ref().map_or(0, |data| data.flags)
    }

    /// Ce que GetIconInfo dit de lui, ses propres bitmaps (sans copie) en
    /// `hbm_mask` et `hbm_color` ; tout à zéro sans données (comme ReactOS :
    /// ni masque ni couleurs, un curseur).
    pub fn facts(&self) -> IconInfo {
        let data = self.data.lock();
        let Some(data) = data.as_ref() else { return IconInfo::default() };
        let (x, y) = data.shape.hotspot;
        IconInfo {
            record: abi::user::IconInfo32 {
                icon: i32::from(data.icon),
                x_hotspot: x as u32,
                y_hotspot: y as u32,
                hbm_mask: data.bitmaps[0],
                hbm_color: data.bitmaps[1],
            },
            bpp: data.bpp,
        }
    }

    /// Le chemin du module de sa ressource, en majuscules, s'il en vient
    /// (un curseur chargé avec LR_SHARED).
    pub fn module(&self) -> Option<Vec<u16>> {
        self.data.lock().as_ref().and_then(|data| data.module.clone())
    }

    /// Le nom de sa ressource, s'il en vient.
    pub fn resource(&self) -> Option<Resource> {
        self.data.lock().as_ref().and_then(|data| data.resource.clone())
    }
}

/// Ce que NtUserGetIconInfo rend d'un curseur : son ICONINFO et la
/// profondeur de ses couleurs (`pbpp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IconInfo {
    pub record: abi::user::IconInfo32,
    pub bpp: u32,
}

/// NtUserGetIconInfo, son ICONINFO : ce qu'est le curseur `cursor` (icône
/// ou curseur, point chaud, profondeur), avec des copies de son masque et de
/// ses couleurs (BITMAP_CopyBitmap), données au processus courant, qui les
/// supprime : les bitmaps du curseur restent à lui. Une copie qui échoue
/// donne 0, comme dans ReactOS.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn icon_info(cursor: &CurIcon) -> IconInfo {
    let mut info = cursor.facts();
    let copy = |bitmap: u32| if bitmap == 0 { 0 } else { crate::gdi::surface::copy_bitmap(bitmap).unwrap_or(0) };
    info.record.hbm_mask = copy(info.record.hbm_mask);
    info.record.hbm_color = copy(info.record.hbm_color);
    info
}

/// Ce que le UNICODE_STRING d'un appelant de NtUserGetIconInfo reçoit d'un
/// nom : ses champs, et les octets à écrire dans son tampon (aucun quand il
/// est trop petit : `MaximumLength` dit alors la place qu'il faut).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameReply {
    pub string: abi::peb32::UnicodeString32,
    pub bytes: Vec<u8>,
}

/// Les octets d'un nom en UTF-16, sans terminateur.
fn utf16_bytes(name: &[u16]) -> Vec<u8> {
    name.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

/// Une longueur en octets d'un UNICODE_STRING (au plus 0xFFFF).
fn string_length(bytes: usize) -> u16 {
    u16::try_from(bytes).unwrap_or(u16::MAX)
}

/// NtUserGetIconInfo, `lpModule` (RtlQueryAtomInAtomTable) : le chemin
/// `module` dans le UNICODE_STRING `asked` de l'appelant. Si son tampon
/// (`MaximumLength`) ne tient pas le nom et un NUL, `Length` 0 et la place
/// qu'il faut en `MaximumLength` ; sinon le nom et son NUL dans le tampon,
/// sa longueur (sans le NUL) en `Length`.
pub fn module_reply(asked: abi::peb32::UnicodeString32, module: &[u16]) -> NameReply {
    let needed = string_length(2 * module.len() + 2);
    if needed > asked.maximum_length {
        let string = abi::peb32::UnicodeString32 { length: 0, maximum_length: needed, buffer: asked.buffer };
        return NameReply { string, bytes: Vec::new() };
    }
    let mut bytes = utf16_bytes(module);
    let length = string_length(bytes.len());
    bytes.extend_from_slice(&[0, 0]);
    NameReply { string: abi::peb32::UnicodeString32 { length, ..asked }, bytes }
}

/// NtUserGetIconInfo, `lpResName` : le nom de ressource `resource` dans le
/// UNICODE_STRING `asked`. Un identifiant (MAKEINTRESOURCE) va dans
/// `Buffer`, les longueurs à 0. Un nom : si le tampon ne le tient pas avec un
/// NUL (la place de `strName`, que `user32` termine lui-même),
/// `Length` 0 et cette place en `MaximumLength` ; sinon le nom (sans NUL)
/// dans le tampon, sa longueur en `Length`.
pub fn resource_reply(asked: abi::peb32::UnicodeString32, resource: &Resource) -> NameReply {
    let name = match resource {
        Resource::Id(id) => {
            let string = abi::peb32::UnicodeString32 { length: 0, maximum_length: 0, buffer: u32::from(*id) };
            return NameReply { string, bytes: Vec::new() };
        }
        Resource::Name(name) => name,
    };
    let needed = string_length(2 * name.len() + 2);
    if asked.maximum_length < needed {
        let string = abi::peb32::UnicodeString32 { length: 0, maximum_length: needed, buffer: asked.buffer };
        return NameReply { string, bytes: Vec::new() };
    }
    let bytes = utf16_bytes(name);
    NameReply { string: abi::peb32::UnicodeString32 { length: string_length(bytes.len()), ..asked }, bytes }
}

/// Les curseurs par handle.
static CURSORS: KSpinLock<Vec<(u32, Arc<CurIcon>)>> = KSpinLock::new(Vec::new());
/// Les curseurs du système, dans l'ordre de [`OCR_CURSORS`] ; 0 : pas posé.
static SYSTEM: KSpinLock<[u32; 16]> = KSpinLock::new([0; 16]);

/// Le PID du processus courant (0 hors d'un thread de Ps).
fn current_pid() -> u32 {
    ps::ethread::current_thread().map_or(0, |thread| thread.pid())
}

/// IntCreateCurIconHandle : un curseur vide dans la table des handles USER,
/// au processus courant ; rend son handle. Un curseur animé n'est pas
/// encore fait (`STATUS_NOT_IMPLEMENTED`, journalisé une fois).
///
/// # Errors
/// `STATUS_INSUFFICIENT_RESOURCES` sans place.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn create_empty(animated: bool) -> Result<u32, NtStatus> {
    if animated {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("win32k: an animated cursor: not yet");
        }
        return Err(abi::ntstatus::STATUS_NOT_IMPLEMENTED);
    }
    let owner = ps::ethread::current_thread()
        .and_then(|thread| crate::existing_process_info(thread.process()))
        .map_or(0, |info| info.server);
    let cursor = Arc::new(CurIcon {
        pid: AtomicU32::new(current_pid()),
        current: AtomicBool::new(false),
        data: KSpinLock::new(None),
        head: KSpinLock::new(None),
    });
    // Comme pour un menu, l'entrée désigne l'objet du serveur, que `user32`
    // ne lit pas.
    let handle = crate::handles::alloc(Arc::as_ptr(&cursor) as u32, owner, TYPE_CURSOR)?;
    CURSORS.lock().push((handle, cursor));
    Ok(handle)
}

/// UserGetCurIconObject : le curseur `handle`, s'il existe.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn get(handle: u32) -> Option<Arc<CurIcon>> {
    if handle == 0 {
        return None;
    }
    CURSORS.lock().iter().find(|(at, _)| *at == handle).map(|(_, cursor)| cursor.clone())
}

/// Les pixels de 32 bits du bitmap `handle` (public ou au processus
/// courant), s'il a `width` × `height` pixels au moins.
fn bitmap_pixels(handle: u32, width: u32, height: u32) -> Option<Vec<u32>> {
    let surface = crate::gdi::surface::lock(handle, crate::gdi::dc::current_pid())?;
    let (w, h) = surface.size();
    if w < width || h < height {
        return None;
    }
    // The first `width` columns of the first `height` rows, and no more: the
    // program chooses the size of its bitmap.
    let area = Rect::new(0, 0, width as i32, height as i32);
    let mut pixels = crate::gdi::tiles::pixels(crate::gdi::tiles::count(area))?;
    surface.read(area, &mut pixels).then_some(pixels)
}

/// IntSetCursorData : le curseur `handle` reçoit ce que `user32` a fait
/// (`data`), la ressource `resource` du module `module` dont il vient ; ses
/// bitmaps deviennent publics, et le noyau en tire sa forme. Faux pour un
/// curseur qui n'existe pas ou n'est pas au processus, une taille nulle ou
/// trop grande, un masque absent ou trop petit, un curseur animé.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn set_data(handle: u32, module: Option<Vec<u16>>, resource: Option<Resource>, data: &CursorData32) -> bool {
    let Some(cursor) = get(handle) else { return false };
    let pid = current_pid();
    if cursor.pid.load(Ordering::Acquire) != pid || data.flags & cursorf::ACON != 0 {
        return false;
    }
    let (cx, cy) = (data.cx, data.cy);
    if cx == 0 || cy == 0 || cx > MAX_SIDE || cy > MAX_SIDE || data.hbm_mask == 0 {
        return false;
    }
    let mask_height = if data.hbm_color == 0 { 2 * cy } else { cy };
    let Some(mask) = bitmap_pixels(data.hbm_mask, cx, mask_height) else { return false };
    let color = match data.hbm_color {
        0 => None,
        handle => match bitmap_pixels(handle, cx, cy) {
            Some(pixels) => Some(pixels),
            None => return false,
        },
    };
    let alpha = match data.hbm_alpha {
        0 => None,
        handle => bitmap_pixels(handle, cx, cy),
    };
    let hotspot = (i32::from(data.x_hotspot), i32::from(data.y_hotspot));
    let Some(shape) = Shape::from_bitmaps((cx, cy), hotspot, &mask, color.as_deref(), alpha.as_deref()) else {
        return false;
    };
    let bitmaps = [data.hbm_mask, data.hbm_color, data.hbm_alpha];
    for &bitmap in bitmaps.iter().filter(|&&bitmap| bitmap != 0) {
        let _ = crate::gdi::handles::set_owner(bitmap, crate::gdi::handles::OWNER_PUBLIC, 0);
    }
    let flags = data.flags & (cursorf::FROMRESOURCE | cursorf::LRSHARED);
    let previous = cursor.data.lock().replace(Data {
        flags,
        icon: data.rt == RT_ICON,
        size: (cx, cy),
        bpp: data.bpp,
        bitmaps,
        shape: Arc::new(shape),
        module,
        resource,
    });
    if let Some(previous) = previous {
        release_bitmaps(&previous);
    }
    true
}

/// Les bitmaps d'un curseur reviennent au processus courant, qui les
/// supprime.
fn release_bitmaps(data: &Data) {
    let pid = crate::gdi::dc::current_pid();
    for &bitmap in data.bitmaps.iter().filter(|&&bitmap| bitmap != 0) {
        if crate::gdi::handles::set_owner(bitmap, pid, 0).is_ok() {
            crate::gdi::delete_object(bitmap);
        }
    }
}

/// NtUserFindExistingCursorIcon : le curseur (ou l'icône, `icon`) de la
/// ressource `resource` du module `module` que le processus courant a déjà
/// chargé avec LR_SHARED, sinon un curseur du système de cette ressource.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn find_existing(module: &[u16], resource: &Resource, icon: bool) -> Option<u32> {
    let pid = current_pid();
    let cursors = CURSORS.lock();
    let matches = |cursor: &CurIcon| {
        cursor.data.lock().as_ref().is_some_and(|data| {
            data.icon == icon && data.module.as_deref() == Some(module) && data.resource.as_ref() == Some(resource)
        })
    };
    let process = cursors.iter().find(|(_, cursor)| {
        cursor.pid.load(Ordering::Acquire) == pid && cursor.flags() & cursorf::LRSHARED != 0 && matches(cursor)
    });
    let system = || cursors.iter().find(|(_, cursor)| cursor.pid.load(Ordering::Acquire) == 0 && matches(cursor));
    process.or_else(system).map(|(handle, _)| *handle)
}

/// IntDestroyCurIconObject : le curseur `handle` quitte la table, ses
/// bitmaps supprimés. Sans `force`, comme NtUserDestroyCursor : un curseur
/// du système reste (vrai), celui d'un autre processus ou le curseur d'un
/// thread aussi (faux), un curseur LR_SHARED reste (vrai).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn destroy(handle: u32, force: bool) -> bool {
    let Some(cursor) = get(handle) else { return false };
    let owner = cursor.pid.load(Ordering::Acquire);
    if !force {
        if owner == 0 {
            return true;
        }
        if owner != current_pid() || cursor.current.load(Ordering::Acquire) {
            return false;
        }
        if cursor.flags() & cursorf::LRSHARED != 0 {
            return true;
        }
    }
    CURSORS.lock().retain(|(at, _)| *at != handle);
    let _ = crate::handles::free(handle);
    let data = cursor.data.lock().take();
    if let Some(data) = data {
        release_bitmaps(&data);
    }
    true
}

/// NtUserSetSystemCursor : le curseur `handle` devient le curseur du système
/// `id` (OCR_*) s'il n'y en a pas encore : il n'est plus à aucun processus.
/// Faux pour un identifiant inconnu, un curseur qui n'existe pas, une place
/// déjà prise (le curseur n'est pas copié, comme ReactOS).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn set_system_cursor(handle: u32, id: u32) -> bool {
    let Some(index) = OCR_CURSORS.iter().position(|&ocr| ocr == id) else { return false };
    let Some(cursor) = get(handle) else { return false };
    let mut system = SYSTEM.lock();
    if system[index] != 0 {
        return false;
    }
    system[index] = handle;
    cursor.pid.store(0, Ordering::Release);
    if let Some(data) = cursor.data.lock().as_mut() {
        data.flags |= cursorf::GLOBAL;
    }
    crate::handles::set_process(handle, 0);
    true
}

/// Le curseur du système `id` (OCR_*), s'il est posé.
pub fn system_cursor(id: u32) -> Option<u32> {
    let index = OCR_CURSORS.iter().position(|&ocr| ocr == id)?;
    Some(SYSTEM.lock()[index]).filter(|&handle| handle != 0)
}

/// `user32` a été prié de charger les curseurs du système.
static SYSTEM_LOADING: AtomicBool = AtomicBool::new(false);

/// co_IntLoadDefaultCursors, une fois : le thread courant, qui met un bureau
/// à l'écran pour la première fois, fait charger à `user32` les curseurs du
/// système (`crate::callback::load_default_cursors`) ; la flèche devient son
/// curseur. Journalisé une fois.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn load_system_cursors() {
    if SYSTEM_LOADING.swap(true, Ordering::AcqRel) {
        return;
    }
    match crate::callback::load_default_cursors() {
        Ok(arrow) => {
            let count = SYSTEM.lock().iter().filter(|&&handle| handle != 0).count();
            log::info!("win32k: user32 loaded {count} of 16 system cursors, the arrow {arrow:#x}");
        }
        Err(status) => log::warn!("win32k: the system cursors are not loaded: {status:?}"),
    }
}

/// Les icônes du système, dans l'ordre d'[`OIC_ICONS`] ; 0 : pas posée.
static SYSTEM_ICONS: KSpinLock<[u32; 7]> = KSpinLock::new([0; 7]);
/// `user32` a été prié de charger les icônes du système.
static ICONS_LOADING: AtomicBool = AtomicBool::new(false);

/// Le curseur `handle` n'est plus à aucun processus (IntLoadSystenIcons) :
/// la fin du sien ne le détruit pas, et tout processus le retrouve.
fn make_global(handle: u32) {
    let Some(cursor) = get(handle) else { return };
    cursor.pid.store(0, Ordering::Release);
    if let Some(data) = cursor.data.lock().as_mut() {
        data.flags |= cursorf::GLOBAL;
    }
    crate::handles::set_process(handle, 0);
}

/// co_IntSetWndIcons, une fois, après [`load_system_cursors`] : `user32`
/// charge les icônes du système (`crate::callback::set_wnd_icons`), qui ne
/// sont plus à aucun processus. Journalisé une fois.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn load_system_icons() {
    if ICONS_LOADING.swap(true, Ordering::AcqRel) {
        return;
    }
    match crate::callback::set_wnd_icons() {
        Ok(icons) => {
            let icons = icons.map(|handle| if get(handle).is_some() { handle } else { 0 });
            for &handle in icons.iter().filter(|&&handle| handle != 0) {
                make_global(handle);
            }
            *SYSTEM_ICONS.lock() = icons;
            let _ = icon_atoms();
            let count = icons.iter().filter(|&&handle| handle != 0).count();
            log::info!("win32k: user32 loaded {count} of 7 system icons");
        }
        Err(status) => log::warn!("win32k: the system icons are not loaded: {status:?}"),
    }
}

/// L'icône du système `oic` (OIC_*), si elle est posée.
pub fn system_icon(oic: u32) -> Option<u32> {
    let index = OIC_ICONS.iter().position(|&id| id == oic)?;
    Some(SYSTEM_ICONS.lock()[index]).filter(|&handle| handle != 0)
}

/// La petite icône de fenêtre du système (`gpsi->hIconSmWindows`), sinon la
/// grande (`hIconWindows`).
fn default_window_icon() -> Option<u32> {
    system_icon(OIC_ICONS[6]).or_else(|| system_icon(OIC_ICONS[5]))
}

/// InitUserAtoms, pour les icônes : les atomes `SysICS` et `SysIC` créés à
/// l'initialisation de USER, avant les classes, et publiés dans le
/// `SERVERINFO`.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, après la section partagée.
pub fn init_atoms() {
    let _ = icon_atoms();
}

/// Les atomes des propriétés des icônes d'une fenêtre (`SysICS`, la petite ;
/// `SysIC`, la grande), créés à l'initialisation ([`init_atoms`]) et
/// publiés dans le `SERVERINFO` (`atomIconSmProp`, `atomIconProp`), où
/// `user32` les lit (WM_GETICON, DefWndGetIcon).
fn icon_atoms() -> Option<(u16, u16)> {
    static PUBLISHED: AtomicBool = AtomicBool::new(false);
    let atom = |name: &str| {
        let name: Vec<u16> = name.encode_utf16().collect();
        crate::atom::add(crate::atom::AtomName::String(&name)).ok()
    };
    let atoms = (atom("SysICS")?, atom("SysIC")?);
    if !PUBLISHED.load(Ordering::Acquire) {
        let field = core::mem::offset_of!(abi::user::ServerInfo32, atom_icon_sm_prop);
        let at = u64::from(crate::shared::SERVER_INFO) + field as u64;
        let mut bytes = [0u8; 4];
        bytes[..2].copy_from_slice(&atoms.0.to_le_bytes());
        bytes[2..].copy_from_slice(&atoms.1.to_le_bytes());
        let written = crate::shared::section().is_some_and(|section| section.write_kernel(at, &bytes).is_ok());
        PUBLISHED.store(written, Ordering::Release);
    }
    Some(atoms)
}

/// DefWndGetIcon (WM_GETICON) : l'icône `which` de la fenêtre (ICON_BIG, ou
/// la petite : ICON_SMALL, ICON_SMALL2) ; 0 sans elle. `None` pour un `which`
/// inconnu.
pub fn window_icon(window: &Window, which: u32) -> Option<u32> {
    let (small, big) = icon_atoms()?;
    let atom = match which {
        ICON_BIG => big,
        ICON_SMALL | ICON_SMALL2 => small,
        _ => return None,
    };
    Some(crate::window::property(window, atom, true).unwrap_or(0))
}

/// DefWndSetIcon (WM_SETICON) : l'icône `which` de la fenêtre devient
/// `handle` (0 la retire), son cadre se repeint s'il a un titre ; rend
/// l'ancienne. `None` pour un `which` inconnu (ICON_SMALL2 ne pose rien,
/// comme ReactOS).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn set_window_icon(window: &Window, which: u32, handle: u32) -> Option<u32> {
    let (small, big) = icon_atoms()?;
    let (atom, old) = match which {
        ICON_BIG => (big, window_icon(window, ICON_BIG)?),
        ICON_SMALL => (small, window_icon(window, ICON_SMALL)?),
        ICON_SMALL2 => return window_icon(window, ICON_SMALL),
        _ => return None,
    };
    crate::window::set_property(window, atom, handle, true);
    if window.state().style & WS_CAPTION == WS_CAPTION {
        crate::paint::nc_paint(window, abi::user::HRGN_WINDOW);
    }
    Some(old)
}

/// NC_IconForWindow : la forme de l'icône du titre de la fenêtre ; `None`
/// sans elle (rien n'est alors dessiné, et le texte du titre ne se décale
/// pas).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn caption_icon(window: &Window) -> Option<Arc<Shape>> {
    let shape = |handle: u32| get(handle).and_then(|cursor| cursor.shape());
    let from_props =
        [ICON_SMALL, ICON_BIG].iter().filter_map(|&which| window_icon(window, which)).find(|&handle| handle != 0);
    if let Some(found) = from_props.and_then(shape) {
        return Some(found);
    }
    if let Some(class) = &window.class {
        if let Some(found) = [class.info.icon_sm, class.info.icon].into_iter().find_map(shape) {
            return Some(found);
        }
    }
    if window.state().ex_style & WS_EX_DLGMODALFRAME != 0 {
        return None;
    }
    default_window_icon().and_then(shape)
}

/// Dessine `shape` à la taille de `rect` sur `surface`, dans `clip` (à
/// l'écran) : DI_NORMAL comme le pointeur ; DI_IMAGE ses couleurs seules
/// (le noir où elle est transparente) ; DI_MASK son masque AND (blanc où elle
/// est transparente, noir ailleurs).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn draw_shape(surface: &mut Bitmap<'_>, shape: &Shape, rect: Rect, clip: Rect, flags: u32) {
    let part = rect.intersect(&clip).intersect(&surface.bounds());
    if part.is_empty() {
        return;
    }
    let layout = surface.layout();
    let (width, height) = ((rect.right - rect.left) as u32, (rect.bottom - rect.top) as u32);
    for y in part.top..part.bottom {
        for x in part.left..part.right {
            let pixel = shape.scaled_pixel((x - rect.left) as u32, (y - rect.top) as u32, width, height);
            let color = match (flags & di::NORMAL, pixel) {
                (di::NORMAL, Pixel::Transparent) => continue,
                (di::NORMAL, pixel) => {
                    let screen = surface.pixel(x as u32, y as u32).unwrap_or(0);
                    pixel.over(layout.color(screen))
                }
                (di::IMAGE, Pixel::Transparent) => ColorRef::rgb(0, 0, 0),
                (di::IMAGE, Pixel::Opaque(color) | Pixel::Xor(color) | Pixel::Blend(color, _)) => color,
                (_, Pixel::Transparent | Pixel::Xor(_)) => ColorRef::rgb(255, 255, 255),
                (_, Pixel::Blend(_, 0)) => ColorRef::rgb(255, 255, 255),
                _ => ColorRef::rgb(0, 0, 0),
            };
            surface.set_pixel(x as u32, y as u32, layout.pixel(color));
        }
    }
}

/// UserDrawIconEx : l'icône (ou le curseur) `handle` dessinée dans le DC
/// `hdc` en (`x`, `y`), à `width` × `height` (0 : sa taille, ou celle du
/// système avec DI_DEFAULTSIZE), selon `flags` (DI_NORMAL, DI_IMAGE,
/// DI_MASK), là où le DC peint. `Ok(false)` pour un DC qui n'est pas au
/// processus ; `Err` : l'erreur de Win32 (`ERROR_INVALID_CURSOR_HANDLE`).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn draw_icon_ex(
    hdc: u32,
    (x, y): (i32, i32),
    handle: u32,
    (width, height): (i32, i32),
    flags: u32,
) -> Result<bool, u32> {
    let Some(cursor) = get(handle) else { return Err(abi::winerror::ERROR_INVALID_CURSOR_HANDLE) };
    let (Some(shape), Some((cx, cy))) = (cursor.shape(), cursor.size()) else {
        return Err(abi::winerror::ERROR_INVALID_CURSOR_HANDLE);
    };
    let Some(dc) = crate::gdi::dc::lock(hdc) else { return Ok(false) };
    let default = flags & di::DEFAULTSIZE != 0;
    let width = match width {
        0 if default => crate::metrics::get(abi::user::sm::CXICON),
        0 => cx as i32,
        width => width,
    };
    let height = match height {
        0 if default => crate::metrics::get(abi::user::sm::CYICON),
        0 => cy as i32,
        height => height,
    };
    if width <= 0 || height <= 0 {
        return Ok(true);
    }
    let flags = if flags & di::NORMAL == 0 { di::NORMAL } else { flags };
    let state = dc.state();
    let (ox, oy) = crate::gdi::dc::logical_origin(&state, None);
    let rect = Rect::new(x + ox, y + oy, x + ox + width, y + oy + height);
    let clip: Vec<Rect> = state.rao().rects().to_vec();
    state.draw_in(rect, |surface| {
        for &visible in &clip {
            draw_shape(surface, &shape, rect, visible, flags);
        }
    });
    Ok(true)
}

/// Le thread (son adresse du serveur) dont l'écran montre le curseur : celui
/// de la fenêtre sous le pointeur, ou qui a la capture.
static POINTER_THREAD: AtomicU32 = AtomicU32::new(0);

/// L'écran montre le curseur `handle` (aucun : rien ; un curseur sans
/// données : la flèche).
fn show(handle: u32) {
    let image = match handle {
        0 => crate::display::CursorImage::Hidden,
        handle => match get(handle).and_then(|cursor| cursor.shape()) {
            Some(shape) => crate::display::CursorImage::Shape(shape),
            None => crate::display::CursorImage::Arrow,
        },
    };
    crate::display::set_cursor_image(image);
}

/// UserSetCursor : `handle` (0 : aucun) devient le curseur du thread
/// `thread`, et celui de l'écran si le pointeur est sur une de ses fenêtres.
/// Rend l'ancien.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn set_cursor(thread: &ThreadInfo, handle: u32) -> u32 {
    let old = thread.cursor.swap(handle, Ordering::AcqRel);
    if old != handle {
        if let Some(old) = get(old) {
            old.current.store(false, Ordering::Release);
        }
        if let Some(new) = get(handle) {
            new.current.store(true, Ordering::Release);
        }
    }
    if POINTER_THREAD.load(Ordering::Acquire) == thread.server {
        show(handle);
    }
    old
}

/// Le pointeur est passé sur une fenêtre du thread `server` (son adresse du
/// serveur) : l'écran montre son curseur, s'il en a un, ou la flèche du
/// système.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn pointer_over(server: u32) {
    if POINTER_THREAD.swap(server, Ordering::AcqRel) == server {
        return;
    }
    let handle = crate::gui::thread_info_of(server)
        .map(|thread| thread.cursor.load(Ordering::Acquire))
        .filter(|&handle| handle != 0)
        .or_else(|| system_cursor(OCR_NORMAL))
        .unwrap_or(0);
    show(handle);
}

/// IntSystemSetCursor : le curseur `handle` devient celui du thread courant.
fn system_set_cursor(handle: Option<u32>) {
    let Some(handle) = handle else { return };
    if let Some(thread) = ps::ethread::current_thread().and_then(|thread| thread.win32_thread()) {
        set_cursor(&crate::gui::thread_info(thread), handle);
    }
}

/// DefWindowProc de WM_SETCURSOR (`wParam` la fenêtre sous le pointeur,
/// `lParam` le code de l'endroit et le message de la souris) : une fenêtre
/// fille laisse d'abord son parent choisir, sauf sur un bord ; dans la zone
/// cliente, le curseur de la classe (FALSE : l'application peut faire
/// mieux) ; sur un bord ou un coin d'une fenêtre qui n'est pas agrandie, la
/// flèche double du système (TRUE) ; sur un code d'erreur, rien ; ailleurs,
/// la flèche (TRUE).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système. Envoie un message au parent.
pub fn def_set_cursor(window: &Arc<Window>, wparam: u32, lparam: u32) -> u32 {
    let hit = lparam & 0xFFFF;
    let style = window.state().style;
    if style & WS_CHILD != 0 && !(HTLEFT..=HTBOTTOMRIGHT).contains(&hit) {
        let parent = crate::window::get(window.state().parent).filter(|parent| !parent.is_desktop_window());
        if let Some(parent) = parent {
            if crate::window::send_message(&parent, WM_SETCURSOR, wparam, LParam::Value(lparam)).unwrap_or(0) != 0 {
                return 1;
            }
        }
    }
    if window.handle != wparam {
        return 0;
    }
    let maximized = style & WS_MAXIMIZE != 0;
    let size = |id| {
        if maximized {
            None
        } else {
            system_cursor(id)
        }
    };
    match hit {
        HTCLIENT => {
            let cursor = window.class.as_ref().map(|class| class.info.cursor).filter(|&cursor| get(cursor).is_some());
            system_set_cursor(cursor);
            0
        }
        HTERROR => 0,
        HTLEFT | HTRIGHT => set_size_cursor(size(OCR_SIZEWE)),
        HTTOP | HTBOTTOM => set_size_cursor(size(OCR_SIZENS)),
        HTTOPLEFT | HTBOTTOMRIGHT => set_size_cursor(size(OCR_SIZENWSE)),
        HTTOPRIGHT | HTBOTTOMLEFT => set_size_cursor(size(OCR_SIZENESW)),
        _ => {
            system_set_cursor(system_cursor(OCR_NORMAL));
            1
        }
    }
}

/// La flèche double `cursor` (aucune pour une fenêtre agrandie : la flèche)
/// devient le curseur du thread ; TRUE.
fn set_size_cursor(cursor: Option<u32>) -> u32 {
    system_set_cursor(cursor.or_else(|| system_cursor(OCR_NORMAL)));
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: u32 = 0x00FF_FFFF;
    const BLACK: u32 = 0;

    #[test]
    fn a_monochrome_cursor_has_its_xor_mask_under_its_and_mask() {
        // 2 × 1: AND over XOR, the four combinations over two pixels each.
        let mask = [WHITE, BLACK, /* XOR */ BLACK, BLACK];
        let shape = Shape::from_bitmaps((2, 1), (1, 0), &mask, None, None).expect("enough rows");
        assert_eq!(shape.pixels, [Pixel::Transparent, Pixel::Opaque(ColorRef::rgb(0, 0, 0))]);
        let mask = [WHITE, BLACK, /* XOR */ WHITE, WHITE];
        let shape = Shape::from_bitmaps((2, 1), (0, 0), &mask, None, None).expect("enough rows");
        assert_eq!(
            shape.pixels,
            [Pixel::Xor(ColorRef::rgb(255, 255, 255)), Pixel::Opaque(ColorRef::rgb(255, 255, 255))]
        );
        assert_eq!(Shape::from_bitmaps((2, 1), (0, 0), &mask[..3], None, None), None, "the XOR mask is short");
    }

    #[test]
    fn a_color_cursor_takes_its_colors_where_the_mask_is_black() {
        let red = 0x00FF_0000; // BGRX: red in the third byte.
        let shape = Shape::from_bitmaps((2, 1), (0, 0), &[BLACK, WHITE], Some(&[red, BLACK]), None).expect("valid");
        assert_eq!(shape.pixels, [Pixel::Opaque(ColorRef::rgb(255, 0, 0)), Pixel::Transparent]);
        let alpha = [0x8000_00FF, 0x0000_0000];
        let shape =
            Shape::from_bitmaps((2, 1), (0, 0), &[BLACK, BLACK], Some(&[red, red]), Some(&alpha)).expect("valid");
        assert_eq!(
            shape.pixels,
            [Pixel::Blend(ColorRef::rgb(0, 0, 255), 0x80), Pixel::Blend(ColorRef::rgb(0, 0, 0), 0)]
        );
    }

    #[test]
    fn pixels_over_the_screen() {
        let screen = ColorRef::rgb(10, 20, 30);
        assert_eq!(Pixel::Transparent.over(screen), screen);
        assert_eq!(Pixel::Opaque(ColorRef::rgb(1, 2, 3)).over(screen), ColorRef::rgb(1, 2, 3));
        assert_eq!(Pixel::Xor(ColorRef::rgb(255, 255, 255)).over(screen), ColorRef::rgb(245, 235, 225), "inverted");
        assert_eq!(Pixel::Blend(ColorRef::rgb(255, 255, 255), 255).over(screen), ColorRef::rgb(255, 255, 255));
        assert_eq!(Pixel::Blend(ColorRef::rgb(0, 0, 0), 0).over(screen), screen, "transparent: black, premultiplied");
        assert_eq!(
            Pixel::Blend(ColorRef::rgb(64, 0, 0), 128).over(ColorRef::rgb(200, 200, 200)),
            ColorRef::rgb(163, 99, 99),
            "premultiplied: the colour added"
        );
        assert_eq!(
            Pixel::Blend(ColorRef::rgb(0, 0, 0), 128).over(ColorRef::rgb(255, 255, 255)),
            ColorRef::rgb(127, 127, 127)
        );
    }

    #[test]
    fn a_shape_is_drawn_at_the_size_asked_for() {
        let (red, blue) = (ColorRef::rgb(255, 0, 0), ColorRef::rgb(0, 0, 255));
        // 2 × 1: red, then transparent; drawn at 4 × 2.
        let shape =
            Shape { width: 2, height: 1, hotspot: (0, 0), pixels: alloc::vec![Pixel::Opaque(red), Pixel::Transparent] };
        let layout = PixelLayout::Bgrx;
        let mut pixels = alloc::vec![layout.pixel(blue); 6 * 3];
        let mut surface = Bitmap::new(&mut pixels, 6, 3, 6, layout).unwrap();
        let rect = Rect::new(1, 1, 5, 3);
        draw_shape(&mut surface, &shape, rect, Rect::new(0, 0, 6, 3), di::NORMAL);
        let at = |surface: &Bitmap<'_>, x, y| layout.color(surface.pixel(x, y).unwrap());
        assert_eq!([at(&surface, 1, 1), at(&surface, 2, 2)], [red, red], "the first source column, twice");
        assert_eq!([at(&surface, 3, 1), at(&surface, 4, 2)], [blue, blue], "transparent: the screen stays");
        assert_eq!(at(&surface, 0, 1), blue, "outside the rectangle");
        draw_shape(&mut surface, &shape, rect, Rect::new(0, 0, 3, 3), di::IMAGE);
        assert_eq!([at(&surface, 2, 1), at(&surface, 3, 1)], [red, blue], "clipped at x 3");
        draw_shape(&mut surface, &shape, rect, Rect::new(0, 0, 6, 3), di::MASK);
        let (black, white) = (ColorRef::rgb(0, 0, 0), ColorRef::rgb(255, 255, 255));
        assert_eq!([at(&surface, 1, 1), at(&surface, 4, 1)], [black, white], "the AND mask");
    }

    /// Un curseur aux données `data`, hors de la table.
    fn cursor_with(data: Option<Data>) -> CurIcon {
        CurIcon {
            pid: AtomicU32::new(8),
            current: AtomicBool::new(false),
            data: KSpinLock::new(data),
            head: KSpinLock::new(None),
        }
    }

    fn icon_data(icon: bool, hotspot: (i32, i32), bpp: u32, bitmaps: [u32; 3]) -> Data {
        let shape = Shape { width: 1, height: 1, hotspot, pixels: alloc::vec![Pixel::Transparent] };
        Data {
            flags: cursorf::FROMRESOURCE | cursorf::LRSHARED,
            icon,
            size: (32, 32),
            bpp,
            bitmaps,
            shape: Arc::new(shape),
            module: Some("C:\\WINDOWS\\SYSTEM32\\SHELL32.DLL".encode_utf16().collect()),
            resource: Some(Resource::Id(1)),
        }
    }

    #[test]
    fn get_icon_info_tells_what_the_cursor_is() {
        let icon = cursor_with(Some(icon_data(true, (16, 16), 32, [0x10, 0x20, 0x30])));
        let record = abi::user::IconInfo32 { icon: 1, x_hotspot: 16, y_hotspot: 16, hbm_mask: 0x10, hbm_color: 0x20 };
        assert_eq!(icon.facts(), IconInfo { record, bpp: 32 }, "its own bitmaps, not the alpha one");
        let arrow = cursor_with(Some(icon_data(false, (3, 5), 1, [0x40, 0, 0])));
        let record = abi::user::IconInfo32 { icon: 0, x_hotspot: 3, y_hotspot: 5, hbm_mask: 0x40, hbm_color: 0 };
        assert_eq!(arrow.facts(), IconInfo { record, bpp: 1 }, "a monochrome cursor: no colors");
        assert_eq!(cursor_with(None).facts(), IconInfo::default(), "no data yet");
        assert_eq!(icon.resource(), Some(Resource::Id(1)));
        assert_eq!(cursor_with(None).module(), None);
    }

    #[test]
    fn get_icon_info_without_bitmaps_copies_nothing() {
        let empty = cursor_with(None);
        assert_eq!(icon_info(&empty), IconInfo::default());
    }

    const BUFFER: u32 = 0x0012_0000;

    fn asked(maximum_length: u16) -> abi::peb32::UnicodeString32 {
        abi::peb32::UnicodeString32 { length: 7, maximum_length, buffer: BUFFER }
    }

    #[test]
    fn the_module_name_or_the_room_it_needs() {
        let module: Vec<u16> = "C:\\A.DLL".encode_utf16().collect();
        // Eight characters and a NUL: 18 bytes.
        let reply = module_reply(asked(0), &module);
        assert_eq!(reply.string, abi::peb32::UnicodeString32 { length: 0, maximum_length: 18, buffer: BUFFER });
        assert!(reply.bytes.is_empty(), "nothing written");
        assert_eq!(module_reply(asked(17), &module).string.maximum_length, 18, "no room for the NUL");
        let reply = module_reply(asked(18), &module);
        assert_eq!(reply.string, abi::peb32::UnicodeString32 { length: 16, maximum_length: 18, buffer: BUFFER });
        assert_eq!(reply.bytes.len(), 18);
        assert_eq!(&reply.bytes[..4], &[b'C', 0, b':', 0]);
        assert_eq!(&reply.bytes[16..], &[0, 0], "terminated");
        assert_eq!(module_reply(asked(64), &module).string.maximum_length, 64, "the caller's room stays");
    }

    #[test]
    fn the_resource_an_identifier_or_a_name() {
        let id = resource_reply(asked(0), &Resource::Id(0x7F02));
        assert_eq!(id.string, abi::peb32::UnicodeString32 { length: 0, maximum_length: 0, buffer: 0x7F02 });
        assert!(id.bytes.is_empty());
        let name = Resource::Name("APP".encode_utf16().collect());
        let reply = resource_reply(asked(0), &name);
        assert_eq!(reply.string, abi::peb32::UnicodeString32 { length: 0, maximum_length: 8, buffer: BUFFER });
        assert!(reply.bytes.is_empty());
        let reply = resource_reply(asked(8), &name);
        assert_eq!(reply.string, abi::peb32::UnicodeString32 { length: 6, maximum_length: 8, buffer: BUFFER });
        assert_eq!(reply.bytes, [b'A', 0, b'P', 0, b'P', 0], "without the NUL, which user32 adds");
    }

    #[test]
    fn the_built_in_arrow_points_from_its_corner() {
        let arrow = Shape::arrow();
        assert_eq!((arrow.width, arrow.height, arrow.hotspot), (12, 19, (0, 0)));
        assert_eq!(arrow.pixels.len(), 12 * 19);
        assert_eq!(arrow.pixels[0], Pixel::Opaque(ColorRef::rgb(0, 0, 0)));
        assert_eq!(arrow.pixels[11], Pixel::Transparent);
    }
}
