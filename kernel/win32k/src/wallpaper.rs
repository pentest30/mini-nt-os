//! Le papier peint du bureau (SPI_SETDESKWALLPAPER, IntPaintDesktop ;
//! `sysparams.c`, `desktop.c` et `misc/file.c` de ReactOS, comme
//! spécification).
//!
//! L'image vient d'un fichier BMP que nomme SystemParametersInfo : les autres
//! formats (JPEG, PNG) sont convertis avant par l'onglet « Background » du
//! panneau Affichage, avec `gdiplus`. Le noyau la lit par morceaux de lignes
//! ([`load`]) dans des pages à elle, en BGRX : elle n'est pas un objet de
//! GDI, et survit au processus qui l'a choisie (`rundll32`, puis `userinit`
//! à l'ouverture d'une session, finissent aussitôt). Une image qui ne se
//! charge pas laisse la précédente, un écart voulu avec ReactOS, qui les
//! retire toutes les deux.
//!
//! Elle se peint de cinq façons ([`Mode`]), que disent `TileWallpaper` et
//! `WallpaperStyle` de `HKCU\Control Panel\Desktop`. [`plan`] calcule une
//! fois, avant de dessiner, la colonne et la ligne de l'image de chaque
//! colonne et de chaque ligne à peindre (le pixel le plus proche, sans
//! moyenne) ; ce qu'elle ne couvre pas garde la couleur du bureau. Les deux
//! peintres du bureau s'en servent : la fenêtre du bureau
//! (`crate::window`), et PaintDesktop, dont se sert `explorer` pour le sien
//! ([`paint_dc`]).
//!
//! Pas encore : les BMP compressés (RLE).

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::gdi::DIB_RGB_COLORS;
use abi::ntstatus::{NtStatus, STATUS_FILE_CORRUPT_ERROR, STATUS_INSUFFICIENT_RESOURCES, STATUS_NOT_SUPPORTED};
use hal::sync::KSpinLock;
use mm::section::Section;
use mm::system_view::{self, SystemView};
use mm::vad::PageProtect;

use crate::gdi::dib::{Bitmap, ColorRef, PixelLayout, Rect};
use crate::gdi::dibits::{source_of, Dib, DibFormat};
use crate::gdi::region::Region;

/// La taille d'un BITMAPFILEHEADER.
const FILE_HEADER_SIZE: usize = 14;
/// Ce qui suit le BITMAPFILEHEADER au plus : un BITMAPV5HEADER et une table
/// de 256 couleurs.
const INFO_MAX: usize = 124 + 256 * 4;
/// Les pixels d'une image au plus : 64 Mio en mémoire.
const MAX_PIXELS: u64 = 16 * 1024 * 1024;
/// Les octets d'un morceau de lignes lu en une fois.
const CHUNK: usize = 256 * 1024;

/// Comment l'image se pose sur le bureau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// À sa taille, au milieu.
    Center,
    /// À sa taille, répétée depuis le coin en haut à gauche.
    Tile,
    /// Aux dimensions du bureau.
    Stretch,
    /// En entier, sans la déformer.
    Fit,
    /// Sur tout le bureau, sans la déformer, ce qui dépasse coupé.
    Fill,
}

impl Mode {
    /// Le mode que disent les valeurs `TileWallpaper` et `WallpaperStyle`
    /// (des chaînes ; absentes ou illisibles : 0). La mosaïque ne vaut que
    /// sans style.
    pub fn from_registry(tile: Option<&str>, style: Option<&str>) -> Self {
        let number = |text: Option<&str>| text.and_then(|text| text.trim().parse::<u32>().ok()).unwrap_or(0);
        match (number(tile), number(style)) {
            (tile, 0) if tile != 0 => Mode::Tile,
            (0, 2) => Mode::Stretch,
            (0, 6) => Mode::Fit,
            (0, 10) => Mode::Fill,
            _ => Mode::Center,
        }
    }
}

/// Ce qui répond à une image dans un bureau ([`Mode::place`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    /// Ce qu'elle couvre, depuis le coin du bureau ; il peut en sortir.
    dest: Rect,
    /// La part de l'image qui y va ; répétée pour [`Mode::Tile`].
    source: Rect,
}

impl Mode {
    /// La place d'une image de `picture` pixels sur un bureau de `desktop`
    /// pixels (ni l'une ni l'autre vides).
    fn place(self, picture: (i32, i32), desktop: (i32, i32)) -> Place {
        let ((w, h), (cx, cy)) = (picture, desktop);
        let whole = Rect::new(0, 0, w, h);
        let screen = Rect::new(0, 0, cx, cy);
        let scaled = |side: i32, by: i32, of: i32| (i64::from(side) * i64::from(by) / i64::from(of)).max(1) as i32;
        let centered = |(width, height): (i32, i32)| {
            let (left, top) = (cx / 2 - width / 2, cy / 2 - height / 2);
            Rect::new(left, top, left + width, top + height)
        };
        // The desktop is wider than the picture, for their heights.
        let wide = i64::from(cx) * i64::from(h) > i64::from(cy) * i64::from(w);
        match self {
            Mode::Center => Place { dest: centered((w, h)), source: whole },
            Mode::Tile | Mode::Stretch => Place { dest: screen, source: whole },
            Mode::Fit if wide => Place { dest: centered((scaled(w, cy, h), cy)), source: whole },
            Mode::Fit => Place { dest: centered((cx, scaled(h, cx, w))), source: whole },
            Mode::Fill if wide => {
                let height = scaled(cy, w, cx);
                let top = (h - height) / 2;
                Place { dest: screen, source: Rect::new(0, top, w, top + height) }
            }
            Mode::Fill => {
                let width = scaled(cx, h, cy);
                let left = (w - width) / 2;
                Place { dest: screen, source: Rect::new(left, 0, left + width, h) }
            }
        }
    }
}

/// Une image lue : `width` × `height` pixels BGRX, la ligne du haut d'abord.
pub struct Picture {
    width: u32,
    height: u32,
    pixels: Pixels,
}

/// Où sont les pixels d'une [`Picture`].
enum Pixels {
    /// Dans une section du fichier d'échange, par sa vue du noyau.
    View(SystemView),
    #[cfg(test)]
    Owned(Vec<u32>),
}

impl Picture {
    /// Sa largeur et sa hauteur.
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Ses pixels.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn pixels(&self) -> &[u32] {
        match &self.pixels {
            Pixels::View(view) => {
                let count = self.width as usize * self.height as usize;
                // SAFETY: the system view maps at least `count` pixels
                // (`load`), of pages resident while it lives, which is as
                // long as `self`; nothing writes them once `load` has
                // returned the picture.
                unsafe { core::slice::from_raw_parts(view.base() as *const u32, count) }
            }
            #[cfg(test)]
            Pixels::Owned(pixels) => pixels,
        }
    }
}

/// Ce qu'un fichier BMP de `size` octets dit de son image, d'après son début
/// `head` : son format, et où ses lignes commencent.
///
/// # Errors
/// `STATUS_FILE_CORRUPT_ERROR` pour un fichier qui n'est pas un BMP ou que
/// son en-tête dépasse, `STATUS_NOT_SUPPORTED` pour un format que le moteur
/// ne lit pas ou une image trop grande.
fn describe(head: &[u8], size: u64) -> Result<(DibFormat, u64), NtStatus> {
    if head.len() <= FILE_HEADER_SIZE || head[..2] != *b"BM" {
        return Err(STATUS_FILE_CORRUPT_ERROR);
    }
    let bits = u64::from(u32::from_le_bytes([head[10], head[11], head[12], head[13]]));
    let format = DibFormat::parse(&head[FILE_HEADER_SIZE..], DIB_RGB_COLORS).map_err(|error| match error {
        abi::winerror::ERROR_CALL_NOT_IMPLEMENTED => STATUS_NOT_SUPPORTED,
        _ => STATUS_FILE_CORRUPT_ERROR,
    })?;
    if u64::from(format.width) * u64::from(format.height) > MAX_PIXELS {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if bits <= FILE_HEADER_SIZE as u64 || bits + format.bits_size() as u64 > size {
        return Err(STATUS_FILE_CORRUPT_ERROR);
    }
    Ok((format, bits))
}

/// Lit exactement `out.len()` octets à partir de l'octet donné.
type Read<'a> = dyn FnMut(u64, &mut [u8]) -> Result<(), NtStatus> + 'a;

/// Les lignes de l'image `format`, rangées à partir de l'octet `bits` du
/// fichier que lit `read`, dans `out` (BGRX, la ligne du haut d'abord), par
/// morceaux de [`CHUNK`] octets.
fn decode(format: &DibFormat, bits: u64, read: &mut Read<'_>, out: &mut [u32]) -> Result<(), NtStatus> {
    let (width, height, stride) = (format.width as usize, format.height as usize, format.stride());
    let lines = (CHUNK / stride).max(1);
    for first in (0..height).step_by(lines) {
        let count = lines.min(height - first);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(count * stride).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        bytes.resize(count * stride, 0);
        read(bits + (first * stride) as u64, &mut bytes)?;
        // The lines of the chunk, from the top one whatever their order.
        let chunk = DibFormat { height: count as u32, ..format.clone() };
        let dib = Dib::from_bits(&chunk, bytes).ok_or(STATUS_FILE_CORRUPT_ERROR)?;
        let top = if format.bottom_up { height - first - count } else { first };
        for y in 0..count {
            for (x, pixel) in out[(top + y) * width..][..width].iter_mut().enumerate() {
                let color = dib.pixel(x as u32, y as u32).unwrap_or(ColorRef(0));
                *pixel = PixelLayout::Bgrx.pixel(color);
            }
        }
    }
    Ok(())
}

/// UserLoadImage : l'image d'un fichier BMP de `size` octets, que lit `read`
/// (un décalage et de quoi le remplir, en entier).
///
/// # Errors
/// Celles de `read` et de la mémoire, `STATUS_FILE_CORRUPT_ERROR` pour un
/// fichier qui n'est pas un BMP entier, `STATUS_NOT_SUPPORTED` pour un BMP
/// compressé ou de plus de 16 millions de pixels.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir : `read` lit le disque.
pub fn load(size: u64, read: &mut Read<'_>) -> Result<Picture, NtStatus> {
    let mut head = alloc::vec![0u8; (FILE_HEADER_SIZE + INFO_MAX).min(size as usize)];
    read(0, &mut head)?;
    let (format, bits) = describe(&head, size)?;
    let count = format.width as usize * format.height as usize;
    let section = Section::create_pagefile(4 * count as u64, PageProtect::READWRITE)?;
    let view = system_view::map(&section, 0, 4 * count as u64)?;
    // SAFETY: the view maps `4 * count` bytes of resident, zeroed pages,
    // aligned on a page; the section was created above, and nothing else
    // sees it.
    let pixels = unsafe { core::slice::from_raw_parts_mut(view.base() as *mut u32, count) };
    decode(&format, bits, read, pixels)?;
    Ok(Picture { width: format.width, height: format.height, pixels: Pixels::View(view) })
}

/// Le papier peint choisi.
struct Wallpaper {
    /// Le nom de son fichier, tel que l'appelant l'a donné.
    name: Vec<u16>,
    picture: Picture,
    mode: Mode,
}

/// Le papier peint ; `None` : le bureau de sa seule couleur.
static CURRENT: KSpinLock<Option<Arc<Wallpaper>>> = KSpinLock::new(None);

/// Le bureau prend l'image `picture` du fichier `name`, posée selon `mode` ;
/// `None` : plus d'image. Il n'est pas repeint ([`redraw`]).
///
/// # IRQL
/// PASSIVE_LEVEL : l'image d'avant est rendue.
pub fn set(wallpaper: Option<(Vec<u16>, Picture, Mode)>) {
    let new = wallpaper.map(|(name, picture, mode)| Arc::new(Wallpaper { name, picture, mode }));
    let old = core::mem::replace(&mut *CURRENT.lock(), new);
    // Its pages go back without the lock.
    drop(old);
}

/// Le nom du fichier du papier peint (SPI_GETDESKWALLPAPER) ; vide sans
/// image.
///
/// # IRQL
/// <= APC_LEVEL.
pub fn name() -> Vec<u16> {
    current().map(|wallpaper| wallpaper.name.clone()).unwrap_or_default()
}

fn current() -> Option<Arc<Wallpaper>> {
    CURRENT.lock().clone()
}

/// Le bureau se repeint (NtUserRedrawWindow, RDW_INVALIDATE | RDW_ERASE) : la
/// fenêtre du shell, à son prochain WM_PAINT ; sans shell, celle du bureau du
/// thread courant, aussitôt.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn redraw() {
    let window = crate::shell::shell_window().or_else(|| {
        let thread = ps::ethread::current_thread()?.win32_thread().map(crate::gui::thread_info)?;
        thread.desktop().map(|desktop| desktop.desktop.window.clone())
    });
    if let Some(window) = window {
        crate::paint::redraw_window(&window, None, None, abi::user::RDW_INVALIDATE | abi::user::RDW_ERASE);
        if window.is_desktop_window() {
            // No thread of its own reads its WM_PAINT.
            crate::paint::update_window(&window, 0);
        }
    }
}

/// Ce que le papier peint met dans une région d'une surface, prêt à dessiner
/// sous le verrou de l'écran.
pub struct Plan {
    wallpaper: Arc<Wallpaper>,
    /// Ce que l'image couvre de la région, et le rectangle qui le tient.
    covered: Region,
    bounds: Rect,
    /// La colonne de l'image de chaque colonne de `bounds`, et la ligne de
    /// chaque ligne.
    columns: Vec<u32>,
    lines: Vec<u32>,
    /// Le reste de la région, de la couleur du bureau.
    pub background: Region,
}

/// Ce que le papier peint met dans `region` (sur la surface), pour un bureau
/// de `desktop` pixels dont le coin est en `origin` ; `None` sans image.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn plan(desktop: (i32, i32), origin: (i32, i32), region: &Region) -> Option<Plan> {
    if desktop.0 <= 0 || desktop.1 <= 0 {
        return None;
    }
    Some(plan_of(current()?, desktop, origin, region))
}

fn plan_of(wallpaper: Arc<Wallpaper>, desktop: (i32, i32), origin: (i32, i32), region: &Region) -> Plan {
    let picture = (wallpaper.picture.width as i32, wallpaper.picture.height as i32);
    let Place { dest, source } = wallpaper.mode.place(picture, desktop);
    let (ox, oy) = origin;
    let dest = Rect::new(
        dest.left.saturating_add(ox),
        dest.top.saturating_add(oy),
        dest.right.saturating_add(ox),
        dest.bottom.saturating_add(oy),
    );
    let mut covered = region.clone();
    covered.intersect_rect(dest);
    let mut background = region.clone();
    background.subtract_rect(dest);
    let bounds = if covered.is_empty() { Rect::default() } else { covered.bounds() };
    let tiled = wallpaper.mode == Mode::Tile;
    let axis = |range: core::ops::Range<i32>, dest: (i32, i32), source: (i32, i32)| {
        let (extent, length) = (dest.1 - dest.0, source.1 - source.0);
        range
            .map(|at| if tiled { (at - dest.0) % length } else { source_of(at - dest.0, extent, source.0, length) } as u32)
            .collect::<Vec<u32>>()
    };
    let columns = axis(bounds.left..bounds.right, (dest.left, dest.right), (source.left, source.right));
    let lines = axis(bounds.top..bounds.bottom, (dest.top, dest.bottom), (source.top, source.bottom));
    Plan { wallpaper, covered, bounds, columns, lines, background }
}

impl Plan {
    /// Peint l'image sur `surface`, là où elle va.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn draw(&self, surface: &mut Bitmap<'_>) {
        let (pixels, width) = (self.wallpaper.picture.pixels(), self.wallpaper.picture.width as usize);
        for part in self.covered.rects() {
            for y in part.top..part.bottom {
                let line = &pixels[self.lines[(y - self.bounds.top) as usize] as usize * width..][..width];
                let columns = &self.columns[(part.left - self.bounds.left) as usize..];
                surface.set_row(part.left..part.right, y, |at| line[columns[at] as usize]);
            }
        }
    }
}

/// IntPaintDesktop avec un papier peint : le DC `hdc`, dont l'origine est
/// celle du bureau de `desktop` pixels, le montre là où il peint, le reste
/// du pinceau `brush`. `Ok(None)` : il n'y a pas d'image.
///
/// # Errors
/// `ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn paint_dc(hdc: u32, brush: u32, desktop: (i32, i32)) -> Result<Option<bool>, u32> {
    let dc = crate::gdi::dc::lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    let state = dc.state();
    let Some(plan) = plan(desktop, crate::gdi::dc::logical_origin(&state, None), &state.rao()) else {
        return Ok(None);
    };
    if !plan.background.is_empty() && !crate::gdi::dc::fill_region(&state, plan.background.clone(), brush) {
        return Ok(Some(false));
    }
    state.draw(|surface| plan.draw(surface));
    Ok(Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un BMP de 24 bits de `width` × `height` pixels, celui de (x, y)
    /// (depuis le haut) de la couleur (x, y, 7).
    fn bmp(width: i32, height: i32) -> Vec<u8> {
        let stride = (width as usize * 3).div_ceil(4) * 4;
        let mut bytes = b"BM".to_vec();
        let size = 54 + stride * height.unsigned_abs() as usize;
        bytes.extend((size as u32).to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(54u32.to_le_bytes());
        bytes.extend(40u32.to_le_bytes());
        bytes.extend(width.to_le_bytes());
        bytes.extend(height.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(24u16.to_le_bytes());
        bytes.extend([0; 24]);
        for line in 0..height.unsigned_abs() {
            let y = if height > 0 { height as u32 - 1 - line } else { line };
            let start = bytes.len();
            for x in 0..width {
                bytes.extend([7, y as u8, x as u8]);
            }
            bytes.resize(start + stride, 0);
        }
        bytes
    }

    fn decoded(file: &[u8]) -> Result<(u32, u32, Vec<u32>), NtStatus> {
        let (format, bits) = describe(&file[..file.len().min(FILE_HEADER_SIZE + INFO_MAX)], file.len() as u64)?;
        let mut out = alloc::vec![0u32; (format.width * format.height) as usize];
        let mut read = |at: u64, out: &mut [u8]| {
            out.copy_from_slice(file.get(at as usize..at as usize + out.len()).ok_or(STATUS_FILE_CORRUPT_ERROR)?);
            Ok(())
        };
        decode(&format, bits, &mut read, &mut out)?;
        Ok((format.width, format.height, out))
    }

    fn color(x: u32, y: u32) -> u32 {
        PixelLayout::Bgrx.pixel(ColorRef::rgb(x as u8, y as u8, 7))
    }

    #[test]
    fn a_bitmap_is_read_from_its_top_line_whatever_its_order_and_its_chunks() {
        // 200 lines of 6000 bytes: more than four chunks.
        for height in [200, -200] {
            let (width, lines, pixels) = decoded(&bmp(2000, height)).unwrap();
            assert_eq!((width, lines), (2000, 200));
            for (x, y) in [(0, 0), (3, 0), (255, 1), (1999, 43), (17, 44), (0, 199), (1999, 199)] {
                assert_eq!(pixels[(y * width + x) as usize], color(x, y), "({x}, {y}) of a height of {height}");
            }
        }
    }

    #[test]
    fn a_file_that_is_not_a_whole_bitmap_is_refused() {
        let good = bmp(5, 4);
        assert!(decoded(&good).is_ok());
        let refused = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut file = good.clone();
            change(&mut file);
            decoded(&file).unwrap_err()
        };
        assert_eq!(refused(&|file| file[0] = b'P'), STATUS_FILE_CORRUPT_ERROR);
        assert_eq!(refused(&|file| file.truncate(20)), STATUS_FILE_CORRUPT_ERROR);
        assert_eq!(refused(&|file| file.truncate(0)), STATUS_FILE_CORRUPT_ERROR);
        // Its last line cut, its bits past its end or in its file header.
        assert_eq!(refused(&|file| file.truncate(good.len() - 1)), STATUS_FILE_CORRUPT_ERROR);
        assert_eq!(refused(&|file| file[10..14].fill(0xFF)), STATUS_FILE_CORRUPT_ERROR);
        assert_eq!(refused(&|file| file[10] = 0), STATUS_FILE_CORRUPT_ERROR);
        // RLE8 of 8 bits, and 5000 x 5000 pixels.
        assert_eq!(
            refused(&|file| {
                file[28] = 8;
                file[30] = 1;
            }),
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            refused(&|file| {
                file[18..22].copy_from_slice(&5000u32.to_le_bytes());
                file[22..26].copy_from_slice(&5000u32.to_le_bytes());
            }),
            STATUS_NOT_SUPPORTED
        );
    }

    #[test]
    fn the_registry_says_how_the_picture_lies() {
        let mode = |tile, style| Mode::from_registry(Some(tile), Some(style));
        assert_eq!(mode("0", "0"), Mode::Center);
        assert_eq!(mode("1", "0"), Mode::Tile);
        assert_eq!(mode("0", "2"), Mode::Stretch);
        assert_eq!(mode("0", "6"), Mode::Fit);
        assert_eq!(mode("0", "10"), Mode::Fill);
        assert_eq!(mode("1", "2"), Mode::Center);
        assert_eq!(mode("0", "7"), Mode::Center);
        assert_eq!(Mode::from_registry(None, Some("2")), Mode::Stretch);
        assert_eq!(Mode::from_registry(None, None), Mode::Center);
        assert_eq!(mode("x", ""), Mode::Center);
    }

    #[test]
    fn each_mode_places_a_picture_smaller_or_larger_than_the_desktop() {
        let desktop = (1024, 768);
        let whole = |w, h| Rect::new(0, 0, w, h);
        let screen = Rect::new(0, 0, 1024, 768);
        let place = |mode: Mode, picture| {
            let Place { dest, source } = mode.place(picture, desktop);
            (dest, source)
        };
        assert_eq!(place(Mode::Center, (100, 50)), (Rect::new(462, 359, 562, 409), whole(100, 50)));
        assert_eq!(place(Mode::Center, (1920, 1080)), (Rect::new(-448, -156, 1472, 924), whole(1920, 1080)));
        assert_eq!(place(Mode::Tile, (100, 50)), (screen, whole(100, 50)));
        assert_eq!(place(Mode::Stretch, (1920, 1080)), (screen, whole(1920, 1080)));
        // Bands above and below a wide picture, on the sides of a tall one.
        assert_eq!(place(Mode::Fit, (1920, 1080)), (Rect::new(0, 96, 1024, 672), whole(1920, 1080)));
        assert_eq!(place(Mode::Fit, (384, 768)), (Rect::new(320, 0, 704, 768), whole(384, 768)));
        // Cut on the sides, or above and below.
        assert_eq!(place(Mode::Fill, (1920, 1080)), (screen, Rect::new(240, 0, 1680, 1080)));
        assert_eq!(place(Mode::Fill, (1024, 1024)), (screen, Rect::new(0, 128, 1024, 896)));
        // A line of pixels still has a height.
        assert_eq!(place(Mode::Fit, (4096, 1)).0, Rect::new(0, 384, 1024, 385));
    }

    /// Un papier peint de `width` × `height` pixels ([`color`]).
    fn wallpaper(width: u32, height: u32, mode: Mode) -> Arc<Wallpaper> {
        let pixels = (0..height).flat_map(|y| (0..width).map(move |x| color(x, y))).collect();
        let picture = Picture { width, height, pixels: Pixels::Owned(pixels) };
        Arc::new(Wallpaper { name: Vec::new(), picture, mode })
    }

    /// Le bureau de 12 × 8 pixels peint dans `region`, son coin en `origin`
    /// d'une surface de 16 × 10 ; 0 où rien n'est peint, 1 le fond.
    fn painted(mode: Mode, picture: (u32, u32), origin: (i32, i32), region: &Region) -> Vec<u32> {
        let plan = plan_of(wallpaper(picture.0, picture.1, mode), (12, 8), origin, region);
        let mut pixels = alloc::vec![0u32; 160];
        let mut surface = Bitmap::new(&mut pixels, 16, 10, 16, PixelLayout::Bgrx).unwrap();
        for part in plan.background.rects() {
            for y in part.top..part.bottom {
                surface.set_row(part.left..part.right, y, |_| 1);
            }
        }
        plan.draw(&mut surface);
        pixels
    }

    #[test]
    fn the_plan_paints_the_picture_and_leaves_the_rest_to_the_background() {
        let all = Region::from_rect(Rect::new(0, 0, 12, 8));
        let at = |pixels: &[u32], x: usize, y: usize| pixels[y * 16 + x];
        let centered = painted(Mode::Center, (4, 2), (0, 0), &all);
        assert_eq!(at(&centered, 3, 3), 1);
        assert_eq!(at(&centered, 4, 3), color(0, 0));
        assert_eq!(at(&centered, 7, 4), color(3, 1));
        assert_eq!(at(&centered, 8, 4), 1);
        assert_eq!(at(&centered, 12, 0), 0);
        // Larger than the desktop: its middle.
        let cut = painted(Mode::Center, (20, 10), (0, 0), &all);
        assert_eq!((at(&cut, 0, 0), at(&cut, 11, 7)), (color(4, 1), color(15, 8)));
        let tiled = painted(Mode::Tile, (5, 3), (0, 0), &all);
        assert_eq!((at(&tiled, 4, 2), at(&tiled, 5, 3), at(&tiled, 11, 7)), (color(4, 2), color(0, 0), color(1, 1)));
        let stretched = painted(Mode::Stretch, (24, 4), (0, 0), &all);
        assert_eq!((at(&stretched, 1, 1), at(&stretched, 11, 7)), (color(2, 0), color(22, 3)));
        let fitted = painted(Mode::Fit, (6, 2), (0, 0), &all);
        assert_eq!((at(&fitted, 0, 1), at(&fitted, 0, 2), at(&fitted, 11, 5)), (1, color(0, 0), color(5, 1)));
        let filled = painted(Mode::Fill, (6, 2), (0, 0), &all);
        assert_eq!((at(&filled, 0, 0), at(&filled, 11, 7)), (color(1, 0), color(3, 1)));
    }

    #[test]
    fn a_region_of_parts_away_from_the_corner_gets_its_own_pixels() {
        let mut region = Region::from_rect(Rect::new(3, 2, 14, 9));
        region.subtract_rect(Rect::new(5, 3, 10, 6));
        let pixels = painted(Mode::Stretch, (12, 8), (2, 1), &region);
        for y in 0..10 {
            for x in 0..16 {
                let expected = if region.contains(x, y) { color(x as u32 - 2, y as u32 - 1) } else { 0 };
                assert_eq!(pixels[(y * 16 + x) as usize], expected, "({x}, {y})");
            }
        }
    }
}
