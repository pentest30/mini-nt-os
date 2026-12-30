//! Les bitmaps (SURFACE ; `surface.c` d'`eng`, `dibobj.c`, `bitmaps.c`,
//! `dcobjs.c` de ReactOS, comme spécification).
//!
//! Le bitmap par défaut d'un DC en mémoire est un objet de stock :
//! 1 × 1, monochrome ; rien ne s'y dessine. Une DIB section
//! (CreateDIBSection, [`create_dib_section`]) range ses pixels dans une
//! section du fichier d'échange, que voient à la fois son processus, par une
//! vue dont l'adresse lui est rendue (`ppvBits`), et le noyau, par une vue
//! système (`mm::system_view`) : `gdi32` et l'application y lisent et y
//! écrivent ce que win32k y dessine, et inversement, sans copie. Ses lignes
//! montent depuis celle du bas si `biHeight` est positif.
//!
//! Une DIB section de 1, 4 ou 8 bits par pixel ([`Format::Indexed`]) garde
//! des index dans sa table de couleurs, comme son processus les lit et les
//! écrit : le moteur dessine sur ses pixels décodés en 32 bits, puis réécrit
//! les pixels changés par l'index de la couleur la plus proche
//! ([`nearest_index`]). C'est le
//! format d'une liste d'images ILC_COLOR4 ou ILC_COLOR8 de `comctl32` (celle
//! du gestionnaire des tâches).
//!
//! Un bitmap de 24 bits par pixel ([`Format::Bgr`] : une DIB section, ou
//! CreateBitmap de 24 bits) garde ses pixels en BGR, trois octets, ses
//! lignes alignées sur 32 bits ; le moteur dessine de même sur ses pixels
//! décodés en 32 bits, puis réécrit ceux qui ont changé. C'est la profondeur
//! des images de la LCL de Lazarus
//! (PeaZip), qui n'avait sinon que des bitmaps nuls.
//!
//! Une DIB section de 16 bits par pixel ([`Format::Rgb16`]) garde ses pixels
//! sous trois masques : 5-5-5 en BI_RGB ([`RGB555_MASKS`]), ceux de
//! BI_BITFIELDS sinon (5-6-5, ou tout masque de bits consécutifs qui ne se
//! chevauchent pas : [`masks_fit_16`]). Le moteur dessine de même sur ses
//! pixels décodés en 32 bits (une composante de `n` bits étendue à 8 bits par
//! arrondi, comme les tables 5 → 8 de ReactOS), puis réécrit ceux qui ont
//! changé ([`pack_rgb16`] : les bits hauts de chaque composante, comme
//! EXLATEOBJ_iXlateRGBto555 et RGBto565).
//!
//! Un programme choisit la taille de ses bitmaps : jamais un bitmap entier ne
//! se décode ni ne se recopie d'un bloc. [`Surface::draw_in`] et
//! [`Surface::read`] vont par tuiles (`super::tiles`), sur la seule partie
//! demandée ; un bitmap que la mémoire ne tient pas se refuse
//! ([`insert_kernel_bitmap`]).
//!
//! Un bitmap n'est choisi que dans un DC à la fois (`hdc` du SURFACE) ; on
//! ne le supprime pas tant qu'il y est choisi (ce que dit la documentation
//! de DeleteObject ; ReactOS en diffère la suppression). Supprimé, une DIB
//! section quitte la mémoire de son processus.
//!
//! Un bitmap se copie (BITMAP_CopyBitmap : [`copy_bitmap`]) : GetIconInfo
//! donne ainsi les bitmaps d'une icône à son appelant ; GetDIBits les lit
//! (`super::dibits`).
//!
//! Pas encore : en 32 bits, d'autres masques que ceux de BI_RGB ; CreateBitmap
//! de 16 bits ; la section d'une application (`hSection`), une table
//! DIB_PAL_COLORS, SetDIBits ; les bitmaps d'un processus rendus à sa fin.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::gdi::{objt, BitmapInfoHeader32, BI_BITFIELDS, BI_RGB, LO_BITMAP_TYPE};
use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};
use abi::winerror::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_PARAMETER};
use hal::sync::KSpinLock;
use mm::section::Section;
use mm::system_view::{self, SystemView};
use mm::vad::PageProtect;

use super::dib::{Bitmap, ColorRef, PixelLayout, Rect, SRCCOPY};
use super::handles::{self, Object, OWNER_PUBLIC};
use super::tiles::{self, Order};

/// Les pixels d'un bitmap.
enum Pixels {
    /// Aucun : le bitmap par défaut d'un DC en mémoire.
    None,
    /// Ceux d'une section : la vue du noyau, et celle de son processus (son
    /// PID et son adresse) tant qu'elle n'est pas défaite. `dib` pour une
    /// DIB section (CreateDIBSection, le `hSecure` de ReactOS) ; les
    /// bitmaps du noyau (CreateBitmap, CreateCompatibleBitmap, leurs
    /// copies) sont dans une section aussi, sans vue chez le processus.
    Section { view: SystemView, user: KSpinLock<Option<(u32, u32)>>, dib: bool },
}

/// Le format des pixels d'un bitmap qui en a.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// 32 bits par pixel, BGRX ; l'octet haut tel que le processus l'écrit
    /// (l'alpha d'une icône).
    Bgrx,
    /// Des index de `bit_count` bits (1, 4 ou 8) dans `palette`, les lignes
    /// alignées sur 32 bits (les masques des images de la LCL : 1 bit).
    Indexed { bit_count: u16, palette: Vec<ColorRef> },
    /// 24 bits par pixel, BGR, les lignes alignées sur 32 bits.
    Bgr,
    /// 16 bits par pixel sous les masques du rouge, du vert et du bleu
    /// (`masks`), les lignes alignées sur 32 bits.
    Rgb16 { masks: [u32; 3] },
}

impl Format {
    /// Les bits d'un de ses pixels.
    pub fn bit_count(&self) -> u16 {
        match self {
            Format::Bgrx => 32,
            Format::Indexed { bit_count, .. } => *bit_count,
            Format::Bgr => 24,
            Format::Rgb16 { .. } => 16,
        }
    }

    /// Les pixels BGRX (l'octet haut à zéro, sauf en 32 bits) de `line`, une
    /// ligne de ce format, à partir de sa colonne `left`, dans `out`. Un index
    /// hors de la table donne le noir.
    fn decode_row(&self, line: &[u8], left: usize, out: &mut [u32]) {
        match self {
            Format::Bgrx => {
                for (pixel, p) in out.iter_mut().zip(line[4 * left..].chunks_exact(4)) {
                    *pixel = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                }
            }
            Format::Indexed { bit_count, palette } => {
                let mask = (1u16 << bit_count) - 1;
                for (x, pixel) in (left..).zip(out) {
                    let (at, shift) = index_place(x, *bit_count);
                    let index = (u16::from(line[at]) >> shift) & mask;
                    let color = palette.get(usize::from(index)).copied().unwrap_or(ColorRef::rgb(0, 0, 0));
                    *pixel = PixelLayout::Bgrx.pixel(color);
                }
            }
            Format::Bgr => {
                for (pixel, p) in out.iter_mut().zip(line[3 * left..].chunks_exact(3)) {
                    *pixel = u32::from_le_bytes([p[0], p[1], p[2], 0]);
                }
            }
            Format::Rgb16 { masks: [red, green, blue] } => {
                for (pixel, p) in out.iter_mut().zip(line[2 * left..].chunks_exact(2)) {
                    let word = u32::from(u16::from_le_bytes([p[0], p[1]]));
                    *pixel = u32::from_le_bytes([expand(word, *blue), expand(word, *green), expand(word, *red), 0]);
                }
            }
        }
    }

    /// Réécrit dans `line`, une ligne de ce format, à partir de sa colonne
    /// `left`, les pixels de `after` (BGRX) qui diffèrent de `before` ; les
    /// autres gardent leurs octets.
    fn encode_row(&self, line: &mut [u8], left: usize, before: &[u32], after: &[u32]) {
        let changed = before.iter().zip(after).zip(left..).filter(|((before, after), _)| before != after);
        for ((_, &pixel), x) in changed {
            match self {
                Format::Bgrx => line[4 * x..][..4].copy_from_slice(&pixel.to_le_bytes()),
                Format::Indexed { bit_count, palette } => {
                    let mask = ((1u16 << bit_count) - 1) as u8;
                    let index = nearest_index(palette, PixelLayout::Bgrx.color(pixel));
                    let (byte, shift) = index_place(x, *bit_count);
                    line[byte] = (line[byte] & !(mask << shift)) | ((index & mask) << shift);
                }
                Format::Bgr => line[3 * x..][..3].copy_from_slice(&pixel.to_le_bytes()[..3]),
                Format::Rgb16 { masks } => {
                    line[2 * x..][..2].copy_from_slice(&pack_rgb16(pixel, *masks).to_le_bytes());
                }
            }
        }
    }

    /// Les pixels de `tile`, une partie de la DIB `bytes` de ce format rangée
    /// selon `lines`, dans `out`, ligne par ligne ([`decode_row`](Self::decode_row)).
    fn decode(&self, bytes: &[u8], lines: Lines, tile: Rect, out: &mut [u32]) {
        for (y, out) in (tile.top..tile.bottom).zip(out.chunks_exact_mut(tile.width())) {
            self.decode_row(&bytes[lines.place(y, self.bit_count())], tile.left as usize, out);
        }
    }

    /// Réécrit les pixels de `tile` qui ont changé, de `before` à `after`,
    /// rangés comme les rend [`decode`](Self::decode).
    fn encode(&self, bytes: &mut [u8], lines: Lines, tile: Rect, before: &[u32], after: &[u32]) {
        let rows = before.chunks_exact(tile.width()).zip(after.chunks_exact(tile.width()));
        for (y, (before, after)) in (tile.top..tile.bottom).zip(rows) {
            self.encode_row(&mut bytes[lines.place(y, self.bit_count())], tile.left as usize, before, after);
        }
    }
}

/// Où sont les lignes d'une DIB dans ses octets.
#[derive(Clone, Copy, Debug)]
struct Lines {
    width: u32,
    height: u32,
    /// La ligne du haut est la dernière en mémoire.
    bottom_up: bool,
}

impl Lines {
    /// Le rang en mémoire de la ligne `y`, depuis le haut de la DIB.
    fn rank(self, y: i32) -> usize {
        let y = y as usize;
        if self.bottom_up {
            self.height as usize - 1 - y
        } else {
            y
        }
    }

    /// Les octets de la ligne `y`, de pixels de `bit_count` bits.
    fn place(self, y: i32, bit_count: u16) -> core::ops::Range<usize> {
        let stride = stride(self.width, bit_count);
        let first = self.rank(y) * stride;
        first..first + stride
    }
}

/// Les octets d'une ligne de `width` pixels de `bit_count` bits, alignée sur
/// 32 bits.
pub fn stride(width: u32, bit_count: u16) -> usize {
    (width as usize * usize::from(bit_count)).div_ceil(32) * 4
}

/// 5-5-5 : les masques d'une DIB de 16 bits en BI_RGB.
pub const RGB555_MASKS: [u32; 3] = [0x7C00, 0x03E0, 0x001F];
/// 5-6-5 : les masques que GetDIBits donne en BI_BITFIELDS de 16 bits pour un
/// bitmap qui n'est pas une DIB section de 16 bits.
pub const RGB565_MASKS: [u32; 3] = [0xF800, 0x07E0, 0x001F];

/// Des masques que tient une DIB de 16 bits : chacun non nul, de bits
/// consécutifs, dans les 16 bits du bas, sans bit commun à deux masques.
pub fn masks_fit_16(masks: [u32; 3]) -> bool {
    let contiguous = |mask: u32| {
        let run = mask.checked_shr(mask.trailing_zeros()).unwrap_or(0);
        mask != 0 && mask <= 0xFFFF && run & run.wrapping_add(1) == 0
    };
    let [red, green, blue] = masks;
    masks.iter().all(|&mask| contiguous(mask)) && red & green == 0 && red & blue == 0 && green & blue == 0
}

/// La composante de `word` sous `mask` (de bits consécutifs), étendue à
/// 8 bits par arrondi : 31 sur 5 bits donne 255, 16 donne 132.
fn expand(word: u32, mask: u32) -> u8 {
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    let value = (word & mask) >> shift;
    ((value * 255 + max / 2) / max) as u8
}

/// La composante `level` (8 bits) placée sous `mask` : ses bits hauts, ou,
/// pour plus de 8 bits, décalée vers le haut.
fn narrow(level: u8, mask: u32) -> u32 {
    let shift = mask.trailing_zeros();
    let width = (mask >> shift).count_ones();
    let value = if width <= 8 { u32::from(level) >> (8 - width) } else { u32::from(level) << (width - 8) };
    value << shift
}

/// Le pixel BGRX `pixel` en 16 bits sous `masks` (rouge, vert, bleu) : les
/// bits hauts de chaque composante ; les bits hors des masques à zéro.
pub fn pack_rgb16(pixel: u32, [red, green, blue]: [u32; 3]) -> u16 {
    let [b, g, r, _] = pixel.to_le_bytes();
    (narrow(r, red) | narrow(g, green) | narrow(b, blue)) as u16
}

/// L'index de `palette` dont la couleur est `color`, sinon la plus proche
/// (la plus petite somme des carrés des écarts) ; le premier à égalité.
pub fn nearest_index(palette: &[ColorRef], color: ColorRef) -> u8 {
    let (r, g, b) = color.components();
    let distance = |entry: &ColorRef| {
        let (er, eg, eb) = entry.components();
        let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
        d(r, er) + d(g, eg) + d(b, eb)
    };
    let mut best = (0usize, i32::MAX);
    for (index, entry) in palette.iter().enumerate() {
        let gap = distance(entry);
        if gap < best.1 {
            best = (index, gap);
        }
    }
    best.0 as u8
}

/// Le décalage, dans sa ligne, du pixel `x` d'une DIB de `bit_count` bits :
/// son octet et le décalage de ses bits dans l'octet (le premier pixel dans
/// les bits hauts).
fn index_place(x: usize, bit_count: u16) -> (usize, u32) {
    let bit = x * usize::from(bit_count);
    (bit / 8, (8 - u32::from(bit_count)) - (bit % 8) as u32)
}

/// Le DC où un bitmap est choisi (`hdc` du SURFACE), 0 sinon.
#[derive(Debug, Default)]
struct Selection(AtomicU32);

impl Selection {
    /// Dans le DC `hdc`, s'il n'est dans aucun.
    fn select(&self, hdc: u32) -> bool {
        self.0.compare_exchange(0, hdc, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Hors du DC `hdc`, s'il y est.
    fn deselect(&self, hdc: u32) {
        let _ = self.0.compare_exchange(hdc, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    fn is_selected(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }
}

/// Un bitmap.
pub struct Surface {
    width: u32,
    height: u32,
    /// La ligne du haut est la dernière en mémoire.
    bottom_up: bool,
    /// Un bitmap monochrome (CreateBitmap d'un bit par pixel) : ses pixels,
    /// de 32 bits comme les autres, ne sont que noirs ou blancs.
    monochrome: bool,
    format: Format,
    pixels: Pixels,
    selected: Selection,
    /// Un dessin à la fois.
    drawing: KSpinLock<()>,
}

impl core::fmt::Debug for Surface {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Surface({}x{})", self.width, self.height)
    }
}

impl Surface {
    /// Le bitmap par défaut d'un DC en mémoire.
    fn default_bitmap() -> Self {
        Self {
            width: 1,
            height: 1,
            bottom_up: false,
            monochrome: true,
            format: Format::Bgrx,
            pixels: Pixels::None,
            selected: Selection::default(),
            drawing: KSpinLock::new(()),
        }
    }

    /// Sa largeur et sa hauteur.
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Une DIB section dont les lignes montent depuis celle du bas.
    pub fn is_bottom_up(&self) -> bool {
        self.bottom_up
    }

    /// Le format de ses pixels.
    pub fn format(&self) -> &Format {
        &self.format
    }

    /// Ses bits par pixel : 1 (monochrome), 1, 4 ou 8 (une DIB section
    /// indexée), 16, 24, 32.
    pub fn bit_count(&self) -> u16 {
        if self.monochrome {
            1
        } else {
            self.format.bit_count()
        }
    }

    /// Monochrome : le bitmap par défaut, ou celui de CreateBitmap d'un bit
    /// par pixel, CreateCompatibleBitmap d'un DC qui en a un.
    pub fn is_monochrome(&self) -> bool {
        self.monochrome
    }

    /// Il a des pixels : il n'est pas le bitmap par défaut.
    pub fn has_pixels(&self) -> bool {
        matches!(self.pixels, Pixels::Section { .. })
    }

    /// Son rectangle entier.
    pub fn bounds(&self) -> Rect {
        // Its sides come from the `i32` of a header, or are 4096 at most.
        Rect::new(0, 0, self.width as i32, self.height as i32)
    }

    /// Ses pixels de 32 bits (BGRX, l'octet haut tel que le processus l'a
    /// écrit dans une DIB section : l'alpha d'une icône), de la ligne du haut
    /// à celle du bas ; `None` sans pixels (le bitmap par défaut), ou quand la
    /// mémoire manque. Le programme choisit sa taille : pour en lire une
    /// partie, [`read`](Self::read).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn raw_pixels(&self) -> Option<Vec<u32>> {
        if !self.has_pixels() {
            return None;
        }
        let mut pixels = tiles::pixels(tiles::count(self.bounds()))?;
        self.read(self.bounds(), &mut pixels).then_some(pixels)
    }

    /// Les pixels de `area`, comme [`raw_pixels`](Self::raw_pixels), dans
    /// `out`, ligne par ligne ; faux, sans rien lire, sans pixels, si `area`
    /// sort du bitmap ou si `out` n'est pas de sa taille.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn read(&self, area: Rect, out: &mut [u32]) -> bool {
        if !self.has_pixels() || area.intersect(&self.bounds()) != area || out.len() != tiles::count(area) {
            return false;
        }
        let mut rest = out;
        for tile in tiles::tiles(area, tiles::PLACE_PIXELS, Order::default()) {
            let (now, later) = rest.split_at_mut(tiles::count(tile));
            self.with_bytes(|bytes| self.format.decode(bytes, self.lines(), tile, now));
            rest = later;
        }
        true
    }

    /// Une DIB section (`hSecure`), pas un bitmap du noyau : choisie dans un
    /// DC en mémoire, ses attributs disent `DC_DIBSECTION`, et `gdi32` n'y met
    /// pas en lot ce qui y dessine et fait de CreateCompatibleBitmap une DIB
    /// section comme elle (d'après son DIBSECTION, qu'il faut que GetObject
    /// donne).
    pub fn is_dib_section(&self) -> bool {
        matches!(self.pixels, Pixels::Section { dib: true, .. })
    }

    /// L'adresse de ses pixels chez le processus `pid` : la vue d'une DIB
    /// section qu'il a encore ; `None` sinon.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn user_bits(&self, pid: u32) -> Option<u32> {
        let Pixels::Section { user, .. } = &self.pixels else { return None };
        let view = *user.lock();
        view.filter(|&(owner, _)| owner == pid).map(|(_, at)| at)
    }

    /// Choisi dans un DC.
    pub fn is_selected(&self) -> bool {
        self.selected.is_selected()
    }

    /// Le choisit dans le DC `hdc` ; faux s'il l'est déjà dans un autre. Le
    /// bitmap par défaut va dans tous les DC.
    pub fn select(&self, hdc: u32) -> bool {
        matches!(self.pixels, Pixels::None) || self.selected.select(hdc)
    }

    /// Il quitte le DC `hdc`.
    pub fn deselect(&self, hdc: u32) {
        self.selected.deselect(hdc);
    }

    /// Où sont ses lignes dans ses octets.
    fn lines(&self) -> Lines {
        Lines { width: self.width, height: self.height, bottom_up: self.bottom_up }
    }

    /// Appelle `work` avec ses octets, `drawing` tenu ; `None` sans pixels.
    fn with_bytes<R>(&self, work: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        let Pixels::Section { view, .. } = &self.pixels else { return None };
        let length = stride(self.width, self.format.bit_count()) * self.height as usize;
        let _one = self.drawing.lock();
        // SAFETY: the system view maps at least the DIB's `length` bytes
        // (`create_dib_section`, `insert_kernel_bitmap`), of pages resident
        // while the view lives, which is as long as `self`; `drawing` keeps
        // the kernel to one slice at a time. Another thread of the process,
        // on another processor (ADR-029), may write through its own view
        // meanwhile, as on XP: the pixels they both write end as either left
        // them.
        Some(work(unsafe { core::slice::from_raw_parts_mut(view.base() as *mut u8, length) }))
    }

    /// Appelle `work` avec ses pixels de 32 bits, `drawing` tenu ; `None`
    /// sans pixels, ou s'ils sont d'une autre profondeur.
    fn with_words<R>(&self, work: impl FnOnce(&mut [u32]) -> R) -> Option<R> {
        let Pixels::Section { view, .. } = &self.pixels else { return None };
        if !self.is_in_place() {
            return None;
        }
        let count = self.width as usize * self.height as usize;
        let _one = self.drawing.lock();
        // SAFETY: as in `with_bytes`: `count` pixels of 4 bytes, from the
        // start of a page.
        Some(work(unsafe { core::slice::from_raw_parts_mut(view.base() as *mut u32, count) }))
    }

    /// Le moteur dessine sur ses pixels mêmes : ils sont de 32 bits.
    pub fn is_in_place(&self) -> bool {
        self.format == Format::Bgrx
    }

    /// Appelle `draw` avec sa surface entière ; faux, sans l'appeler, sans
    /// pixels ou si le moteur doit les décoder ([`is_in_place`](Self::is_in_place)).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (`draw` y tourne).
    pub fn draw_in_place(&self, draw: impl FnOnce(&mut Bitmap<'_>)) -> bool {
        self.with_words(|pixels| {
            if let Some(bitmap) = Bitmap::new(pixels, self.width, self.height, self.width, PixelLayout::Bgrx) {
                draw(&mut if self.bottom_up { bitmap.bottom_up() } else { bitmap });
            }
        })
        .is_some()
    }

    /// [`draw_in`](Self::draw_in) sur le bitmap entier.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (`draw` y tourne).
    pub fn draw(&self, draw: impl FnMut(&mut Bitmap<'_>)) -> bool {
        self.draw_in(self.bounds(), draw)
    }

    /// Dessine par `draw` ce qui tombe dans `area` : `draw` est appelé avec
    /// chaque tuile de `area` ([`Bitmap::tile`]), et y fait le même dessin à
    /// chaque fois. Il ne lit pas la surface ailleurs que là où il écrit.
    /// Faux sans pixels (le bitmap par défaut), ou quand la mémoire manque
    /// même pour la plus petite tuile.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (`draw` y tourne).
    pub fn draw_in(&self, area: Rect, mut draw: impl FnMut(&mut Bitmap<'_>)) -> bool {
        if !self.has_pixels() {
            return false;
        }
        let area = area.intersect(&self.bounds());
        if area.is_empty() {
            return true;
        }
        let size = (self.width, self.height);
        if self.is_in_place() {
            let rows = (tiles::PLACE_PIXELS / self.width as usize).max(1);
            for top in (area.top..area.bottom).step_by(rows) {
                let band = Rect::new(0, top, self.width as i32, area.bottom.min(top.saturating_add(rows as i32)));
                self.with_words(|pixels| {
                    let first = self.lines().rank(if self.bottom_up { band.bottom - 1 } else { band.top });
                    let pixels = &mut pixels[first * self.width as usize..][..tiles::count(band)];
                    if let Some(bitmap) = Bitmap::tile(pixels, band, size, PixelLayout::Bgrx) {
                        draw(&mut if self.bottom_up { bitmap.bottom_up() } else { bitmap });
                    }
                });
            }
            return true;
        }
        // Indexed, 16 or 24 bits: drawn on their pixels decoded in 32 bits,
        // then the changed ones written back.
        let Some(mut buffer) = tiles::scratch(2 * tiles::count(area)) else { return false };
        let half = buffer.len() / 2;
        let (before, after) = buffer.split_at_mut(half);
        for tile in tiles::tiles(area, half, Order::default()) {
            let (before, after) = (&mut before[..tiles::count(tile)], &mut after[..tiles::count(tile)]);
            self.with_bytes(|bytes| {
                self.format.decode(bytes, self.lines(), tile, before);
                after.copy_from_slice(before);
                if let Some(mut bitmap) = Bitmap::tile(after, tile, size, PixelLayout::Bgrx) {
                    draw(&mut bitmap);
                }
                self.format.encode(bytes, self.lines(), tile, before, after);
            });
        }
        true
    }

    /// Tous ses pixels prennent ceux de `source`, de la même taille ; faux
    /// quand la mémoire manque, ou sans pixels.
    fn copy_from(&self, source: &Surface) -> bool {
        let area = self.bounds().intersect(&source.bounds());
        let Some(mut buffer) = tiles::scratch(tiles::count(area)) else { return false };
        tiles::tiles(area, buffer.len(), Order::default()).all(|tile| {
            let pixels = &mut buffer[..tiles::count(tile)];
            let size = (source.width, source.height);
            source.read(tile, pixels)
                && Bitmap::tile(pixels, tile, size, PixelLayout::Bgrx).is_some_and(|piece| {
                    let from = (tile.left, tile.top);
                    self.draw_in(tile, |bitmap| bitmap.blt_from(tile, &piece, from, SRCCOPY, ColorRef(0)))
                })
        })
    }

    /// Ses pixels quittent la mémoire du processus `pid`, s'il les y a
    /// encore et s'il est le processus courant (EngFreeUserMem).
    ///
    /// # IRQL
    /// <= APC_LEVEL.
    pub fn release_user_view(&self, pid: u32) {
        let Pixels::Section { user, .. } = &self.pixels else { return };
        let Some(thread) = ps::ethread::current_thread() else { return };
        if thread.pid() != pid {
            return;
        }
        let Some((owner, base)) = user.lock().take() else { return };
        if owner == pid {
            let _ = thread.process().with_space(|space| space.unmap_view(u64::from(base)));
        }
    }
}

/// Ce qu'est une DIB, tirée de son en-tête.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DibGeometry {
    pub width: u32,
    pub height: u32,
    /// `biHeight` positif : les lignes montent depuis celle du bas.
    pub bottom_up: bool,
    /// 1, 4, 8, 16, 24 ou 32.
    pub bit_count: u16,
    /// Ses octets.
    pub size: u32,
    /// En 16 bits, les masques du rouge, du vert et du bleu (5-5-5 en
    /// BI_RGB) ; `None` aux autres profondeurs.
    pub masks: Option<[u32; 3]>,
}

/// Les octets au plus d'une DIB section (256 Mio).
pub const MAX_DIB_SIZE: u32 = 0x1000_0000;
/// Les masques de BI_BITFIELDS que prend une DIB de 32 bits : ceux de BI_RGB.
pub const RGB_MASKS: [u32; 3] = [0x00FF_0000, 0x0000_FF00, 0x0000_00FF];

/// DIB_CreateDIBSection, ses vérifications : la DIB de l'en-tête `header`
/// (ses masques `masks` pour BI_BITFIELDS). `Err` : l'erreur de Win32,
/// `ERROR_INVALID_PARAMETER` (un en-tête trop court, une compression RLE,
/// une taille nulle, négative ou trop grande, plus d'un plan) ou
/// `ERROR_CALL_NOT_IMPLEMENTED` (une autre profondeur que 1, 4, 8, 16, 24 ou
/// 32 bits, BI_BITFIELDS hors de 16 et 32 bits, des masques de 16 bits que
/// [`masks_fit_16`] refuse, en 32 bits d'autres masques que ceux de BI_RGB).
pub fn dib_geometry(header: &BitmapInfoHeader32, masks: Option<[u32; 3]>) -> Result<DibGeometry, u32> {
    let valid = header.size as usize >= core::mem::size_of::<BitmapInfoHeader32>()
        && header.width > 0
        && header.height != 0
        && header.height != i32::MIN
        && header.planes == 1;
    if !valid || !matches!(header.compression, BI_RGB | BI_BITFIELDS) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let bitfields = header.compression == BI_BITFIELDS;
    let supported = match header.bit_count {
        1 | 4 | 8 | 24 => !bitfields,
        16 => !bitfields || masks.is_some_and(masks_fit_16),
        32 => !bitfields || masks == Some(RGB_MASKS),
        _ => false,
    };
    if !supported {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!(
                "win32k: a DIB section of {} bits per pixel, compression {}: not yet",
                header.bit_count,
                header.compression
            );
        }
        return Err(ERROR_CALL_NOT_IMPLEMENTED);
    }
    let (width, height) = (header.width as u32, header.height.unsigned_abs());
    // WIDTH_BYTES_ALIGN32.
    let line = u64::from(width) * u64::from(header.bit_count);
    let size = line.div_ceil(32) * 4 * u64::from(height);
    let size = u32::try_from(size).ok().filter(|&size| size <= MAX_DIB_SIZE).ok_or(ERROR_INVALID_PARAMETER)?;
    let masks = match header.bit_count {
        16 if bitfields => masks,
        16 => Some(RGB555_MASKS),
        _ => None,
    };
    Ok(DibGeometry { width, height, bottom_up: header.height > 0, bit_count: header.bit_count, size, masks })
}

/// DIB_CreateDIBSection, sans section d'application : une DIB section de
/// `geometry` (des pixels à zéro), au processus courant, sa table de
/// couleurs `palette` pour 1, 4 et 8 bits. Rend son handle et l'adresse de ses
/// pixels chez lui.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` hors d'un thread de Ps ; celles de la
/// section, des vues et de la table (rien ne reste alors).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn create_dib_section(geometry: DibGeometry, palette: Vec<ColorRef>) -> Result<(u32, u32), NtStatus> {
    let thread = ps::ethread::current_thread().ok_or(STATUS_INVALID_PARAMETER)?;
    let process = thread.process().clone();
    let size = u64::from(geometry.size).next_multiple_of(0x1000);
    if !tiles::room_for(size) {
        return Err(STATUS_NO_MEMORY);
    }
    let section = Section::create_pagefile(size, PageProtect::READWRITE)?;
    let view = system_view::map(&section, 0, size)?;
    let user = process.with_space(|space| space.map_view(&section, 0, 0, size, PageProtect::READWRITE))??;
    let pid = process.pid();
    let surface = Surface {
        width: geometry.width,
        height: geometry.height,
        bottom_up: geometry.bottom_up,
        monochrome: false,
        format: match geometry.bit_count {
            1 | 4 | 8 => Format::Indexed { bit_count: geometry.bit_count, palette },
            16 => Format::Rgb16 { masks: geometry.masks.unwrap_or(RGB555_MASKS) },
            24 => Format::Bgr,
            _ => Format::Bgrx,
        },
        pixels: Pixels::Section { view, user: KSpinLock::new(Some((pid, user.base as u32))), dib: true },
        selected: Selection::default(),
        drawing: KSpinLock::new(()),
    };
    match handles::insert(Object::Bitmap(Arc::new(surface)), LO_BITMAP_TYPE, objt::SURF, pid) {
        Ok(handle) => Ok((handle, user.base as u32)),
        Err(status) => {
            let _ = process.with_space(|space| space.unmap_view(user.base));
            Err(status)
        }
    }
}

/// `CreateBitmap` : un bitmap de `width` × `height`, ses pixels convertis
/// de `bits` (le contenu que l'appelant donne pour `planes` × `bits_pixel`
/// bits par pixel, les lignes du haut vers le bas, alignées sur 16 bits,
/// 0 = noir et 1 = blanc pour la monochrome, BGR en 24 bits ; sans `bits`,
/// noirs), dans une section vue du noyau seul : en 24 bits pour 24 bits,
/// en 32 bits BGRA sinon. Un bitmap d'un bit par pixel est monochrome. Rend
/// son handle GDI, au processus courant.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` pour des dimensions ou une profondeur que le
/// moteur ne tient pas (la monochrome, 24 et 32 bits, pour l'instant), hors
/// d'un thread de Ps ; `STATUS_NO_MEMORY` sans place.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn create_from_bits(
    width: u32,
    height: u32,
    planes: u32,
    bits_pixel: u32,
    bits: Option<&[u8]>,
) -> Result<u32, NtStatus> {
    if width == 0 || height == 0 || width > 4096 || height > 4096 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let depth = planes * bits_pixel;
    // The caller's lines are aligned on 16 bits.
    let line = match depth {
        1 => (width as usize).div_ceil(16) * 2,
        24 => (width as usize * 3).div_ceil(2) * 2,
        32 => width as usize * 4,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    if bits.is_some_and(|bits| bits.len() < line * height as usize) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let given = |bits: &[u8], x: usize, y: usize| {
        let line = &bits[y * line..];
        match depth {
            1 if line[x / 8] >> (7 - x % 8) & 1 == 0 => 0,
            1 => 0x00FF_FFFF,
            24 => u32::from_le_bytes([line[3 * x], line[3 * x + 1], line[3 * x + 2], 0]),
            _ => u32::from_le_bytes([line[4 * x], line[4 * x + 1], line[4 * x + 2], 0]),
        }
    };
    let format = if depth == 24 { Format::Bgr } else { Format::Bgrx };
    insert_kernel_bitmap((width, height), depth == 1, format, |surface| {
        // Without bits it is black: its pages are zeros.
        let Some(bits) = bits else { return true };
        surface.draw(|tile| {
            let at = tile.bounds();
            for y in at.top..at.bottom {
                for x in at.left..at.right {
                    tile.set_pixel(x as u32, y as u32, given(bits, x as usize, y as usize));
                }
            }
        })
    })
}

/// CreateCompatibleBitmap : un bitmap de `width` × `height`, noir,
/// monochrome si `monochrome` (celui d'un DC en mémoire qui en a un), de la
/// couleur de l'écran sinon. Rend son handle GDI, au processus courant.
///
/// # Errors
/// Celles de [`create_from_bits`].
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn create_compatible(width: u32, height: u32, monochrome: bool) -> Result<u32, NtStatus> {
    create_from_bits(width, height, 1, if monochrome { 1 } else { 32 }, None)
}

/// BITMAP_CopyBitmap : un bitmap neuf, au processus courant, de la taille, de
/// la profondeur et des pixels du bitmap `handle` (au processus courant, ou
/// public : ceux d'un curseur), l'octet haut compris (l'alpha d'une icône).
/// C'est un bitmap du noyau seul, comme ceux de CreateBitmap, même pour la
/// copie d'une DIB section (GreCreateBitmapEx ne lui donne pas de
/// `hSecure`). `None` pour un bitmap inconnu ou sans pixels (le bitmap par
/// défaut), ou sans place.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn copy_bitmap(handle: u32) -> Option<u32> {
    let surface = lock(handle, super::dc::current_pid())?;
    if !surface.has_pixels() {
        return None;
    }
    // A copy keeps 16 and 24 bits (and its masks); the others become 32 bits.
    let format = match surface.format() {
        format @ (Format::Bgr | Format::Rgb16 { .. }) => format.clone(),
        Format::Indexed { .. } | Format::Bgrx => Format::Bgrx,
    };
    insert_kernel_bitmap(surface.size(), surface.is_monochrome(), format, |copy| copy.copy_from(&surface)).ok()
}

/// Un bitmap de `width` × `height` pixels dans une section vue du noyau seul,
/// au processus courant, rangés en `format` (Bgrx, Bgr ou Rgb16 : les lignes
/// alignées sur 32 bits) : noir, puis ce que `fill` y met avant que personne
/// ne le voie. `STATUS_NO_MEMORY` quand la mémoire manque, ou si `fill` rend
/// faux.
fn insert_kernel_bitmap(
    (width, height): (u32, u32),
    monochrome: bool,
    format: Format,
    fill: impl FnOnce(&Surface) -> bool,
) -> Result<u32, NtStatus> {
    let thread = ps::ethread::current_thread().ok_or(STATUS_INVALID_PARAMETER)?;
    let process = thread.process().clone();
    let size = (stride(width, format.bit_count()) as u64 * u64::from(height)).next_multiple_of(0x1000);
    if !tiles::room_for(size) {
        return Err(STATUS_NO_MEMORY);
    }
    let section = Section::create_pagefile(size, PageProtect::READWRITE)?;
    let view = system_view::map(&section, 0, size)?;
    let surface = Surface {
        width,
        height,
        bottom_up: false,
        monochrome,
        format,
        pixels: Pixels::Section { view, user: KSpinLock::new(None), dib: false },
        selected: Selection::default(),
        drawing: KSpinLock::new(()),
    };
    if !fill(&surface) {
        return Err(STATUS_NO_MEMORY);
    }
    handles::insert(Object::Bitmap(Arc::new(surface)), LO_BITMAP_TYPE, objt::SURF, process.pid())
        .map_err(|_| STATUS_INVALID_PARAMETER)
}

/// Le bitmap par défaut, public ; rend son handle (pas encore de stock).
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, après la table des handles.
pub fn create_default_bitmap() -> Result<u32, NtStatus> {
    let object = Object::Bitmap(Arc::new(Surface::default_bitmap()));
    handles::insert(object, LO_BITMAP_TYPE, objt::SURF, OWNER_PUBLIC)
}

/// SURFACE_ShareLockSurface : le bitmap `handle`, s'il est au processus
/// `pid` ou public.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn lock(handle: u32, pid: u32) -> Option<Arc<Surface>> {
    match handles::get(handle, pid)? {
        Object::Bitmap(surface) => Some(surface),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les pixels de toute une DIB, la ligne du haut d'abord.
    fn decode(format: &Format, bytes: &[u8], (width, height): (u32, u32), bottom_up: bool) -> Vec<u32> {
        let mut pixels = alloc::vec![0; (width * height) as usize];
        let whole = Rect::new(0, 0, width as i32, height as i32);
        format.decode(bytes, Lines { width, height, bottom_up }, whole, &mut pixels);
        pixels
    }

    /// Réécrit les pixels de toute une DIB qui ont changé.
    fn encode(
        format: &Format,
        bytes: &mut [u8],
        (width, height): (u32, u32),
        bottom_up: bool,
        before: &[u32],
        after: &[u32],
    ) {
        let whole = Rect::new(0, 0, width as i32, height as i32);
        format.encode(bytes, Lines { width, height, bottom_up }, whole, before, after);
    }

    fn header(width: i32, height: i32, bit_count: u16, compression: u32) -> BitmapInfoHeader32 {
        BitmapInfoHeader32 { size: 40, width, height, planes: 1, bit_count, compression, ..Default::default() }
    }

    #[test]
    fn a_dib_of_32_bits_per_pixel() {
        let geometry = dib_geometry(&header(656, 400, 32, BI_RGB), None);
        let expected =
            DibGeometry { width: 656, height: 400, bottom_up: true, bit_count: 32, size: 656 * 400 * 4, masks: None };
        assert_eq!(geometry, Ok(expected));
        let top_down = dib_geometry(&header(3, -2, 32, BI_RGB), None).unwrap();
        assert_eq!((top_down.height, top_down.bottom_up, top_down.size), (2, false, 24));
        let masks = Some(RGB_MASKS);
        assert_eq!(dib_geometry(&header(1, 1, 32, BI_BITFIELDS), masks).map(|g| g.size), Ok(4));
        let largest = dib_geometry(&header(8192, -8192, 32, BI_RGB), None).map(|g| g.size);
        assert_eq!(largest, Ok(MAX_DIB_SIZE), "256 MiB, the most");
        let v5 = BitmapInfoHeader32 { size: 124, ..header(1, 1, 32, BI_RGB) };
        assert!(dib_geometry(&v5, None).is_ok(), "a longer header");
    }

    #[test]
    fn what_a_dib_section_refuses() {
        let refused = |header: BitmapInfoHeader32| dib_geometry(&header, None).err();
        assert_eq!(refused(BitmapInfoHeader32 { size: 12, ..header(1, 1, 32, BI_RGB) }), Some(ERROR_INVALID_PARAMETER));
        assert_eq!(refused(header(0, 1, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER), "no width");
        assert_eq!(refused(header(-1, 1, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER), "a negative width");
        assert_eq!(refused(header(1, 0, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER), "no height");
        assert_eq!(refused(header(1, i32::MIN, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER));
        assert_eq!(
            refused(BitmapInfoHeader32 { planes: 2, ..header(1, 1, 32, BI_RGB) }),
            Some(ERROR_INVALID_PARAMETER)
        );
        assert_eq!(refused(header(1, 1, 8, 1)), Some(ERROR_INVALID_PARAMETER), "BI_RLE8");
        assert_eq!(refused(header(65536, 65536, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER), "too big");
        assert_eq!(refused(header(8192, 8193, 32, BI_RGB)), Some(ERROR_INVALID_PARAMETER), "past 256 MiB");
        assert_eq!(refused(header(1, 1, 15, BI_RGB)), Some(ERROR_CALL_NOT_IMPLEMENTED), "15 bits");
        assert_eq!(refused(header(1, 1, 24, BI_BITFIELDS)), Some(ERROR_CALL_NOT_IMPLEMENTED), "masks of 24 bits");
        assert_eq!(refused(header(1, 1, 8, BI_BITFIELDS)), Some(ERROR_CALL_NOT_IMPLEMENTED), "masks of 8 bits");
        let other_masks = Some([0xFF, 0xFF00, 0x00FF_0000]);
        assert_eq!(dib_geometry(&header(1, 1, 32, BI_BITFIELDS), other_masks).err(), Some(ERROR_CALL_NOT_IMPLEMENTED));
    }

    #[test]
    fn dib_sections_of_one_four_and_eight_bits() {
        // A line of 33 pixels of 1 bit takes 5 bytes, aligned on 8.
        let one = dib_geometry(&header(33, 2, 1, BI_RGB), None).unwrap();
        assert_eq!((one.bit_count, one.size, one.bottom_up), (1, 16, true));
        // A line of 33 pixels of 4 bits takes 17 bytes, aligned on 20.
        let four = dib_geometry(&header(33, -2, 4, BI_RGB), None).unwrap();
        assert_eq!((four.bit_count, four.size, four.bottom_up), (4, 40, false));
        let eight = dib_geometry(&header(3, 2, 8, BI_RGB), None).unwrap();
        assert_eq!((eight.bit_count, eight.size), (8, 8));
    }

    #[test]
    fn dib_sections_of_twenty_four_bits() {
        // A line of 3 pixels takes 9 bytes, aligned on 12.
        let geometry = dib_geometry(&header(3, 2, 24, BI_RGB), None).unwrap();
        assert_eq!((geometry.bit_count, geometry.size, geometry.bottom_up), (24, 24, true));
        assert_eq!(stride(4, 24), 12, "4 pixels: 12 bytes, nothing to pad");
    }

    #[test]
    fn dib_sections_of_sixteen_bits() {
        // A line of 3 pixels takes 6 bytes, aligned on 8; BI_RGB is 5-5-5.
        let rgb = dib_geometry(&header(3, 2, 16, BI_RGB), None).unwrap();
        assert_eq!((rgb.bit_count, rgb.size, rgb.masks), (16, 16, Some(RGB555_MASKS)));
        let fields = dib_geometry(&header(2, -1, 16, BI_BITFIELDS), Some(RGB565_MASKS)).unwrap();
        assert_eq!((fields.size, fields.bottom_up, fields.masks), (4, false, Some(RGB565_MASKS)));
        let four = Some([0x0F00, 0x00F0, 0x000F]);
        assert_eq!(dib_geometry(&header(1, 1, 16, BI_BITFIELDS), four).map(|g| g.masks), Ok(four), "4-4-4");
        let refused = |masks: [u32; 3]| dib_geometry(&header(1, 1, 16, BI_BITFIELDS), Some(masks)).err();
        assert_eq!(refused([0xF00F, 0x07E0, 0x0010]), Some(ERROR_CALL_NOT_IMPLEMENTED), "not contiguous");
        assert_eq!(refused([0xF800, 0x0FE0, 0x001F]), Some(ERROR_CALL_NOT_IMPLEMENTED), "red and green overlap");
        assert_eq!(refused([0xF800, 0, 0x001F]), Some(ERROR_CALL_NOT_IMPLEMENTED), "no green");
        assert_eq!(refused([0x1F_0000, 0x07E0, 0x001F]), Some(ERROR_CALL_NOT_IMPLEMENTED), "past 16 bits");
        assert_eq!(dib_geometry(&header(1, 1, 32, BI_RGB), None).map(|g| g.masks), Ok(None), "16 bits only");
    }

    #[test]
    fn pixels_of_sixteen_bits_decode_and_encode_back() {
        // 3 x 2 in 5-5-5, from the bottom line up, each line padded from 6
        // to 8 bytes: bottom red, green, blue; top white, black, 16 of 31.
        let mut bytes = [0x00, 0x7C, 0xE0, 0x03, 0x1F, 0x00, 0xEE, 0xEE, 0xFF, 0x7F, 0, 0, 0x10, 0x42, 0xEE, 0xEE];
        let five = Format::Rgb16 { masks: RGB555_MASKS };
        let pixels = decode(&five, &bytes, (3, 2), true);
        let expected = [0x00FF_FFFF, 0, 0x0084_8484, 0x00FF_0000, 0x0000_FF00, 0x0000_00FF];
        assert_eq!(pixels, expected, "the top line first; 16 of 31 is 132, as ReactOS's table");
        let mut after = pixels.clone();
        after[0] = 0xFF08_10F8; // red 8, green 16, blue 248: their high bits, the alpha dropped
        after[5] = 0;
        encode(&five, &mut bytes, (3, 2), true, &pixels, &after);
        let word = (1u16 << 10) | (2 << 5) | 31;
        let [low, high] = word.to_le_bytes();
        let written = [0x00, 0x7C, 0xE0, 0x03, 0, 0, 0xEE, 0xEE, low, high, 0, 0, 0x10, 0x42, 0xEE, 0xEE];
        assert_eq!(bytes, written, "two pixels changed, the others and the padding kept");
        // 5-6-5, from the top line down: green has 6 bits.
        let mut wide = [0x00, 0xF8, 0x00, 0x04];
        let six = Format::Rgb16 { masks: RGB565_MASKS };
        let decoded = decode(&six, &wide, (2, 1), false);
        assert_eq!(decoded, [0x00FF_0000, 0x0000_8200], "red; green 32 of 63 is 130");
        let changed = [0x00FF_8200, 0x0000_8200];
        encode(&six, &mut wide, (2, 1), false, &decoded, &changed);
        assert_eq!(wide, [0x00, 0xFC, 0x00, 0x04], "red 31 and green 32");
        // Masks of 4 bits each.
        let format = Format::Rgb16 { masks: [0x0F00, 0x00F0, 0x000F] };
        assert_eq!(decode(&format, &[0x0F, 0x0F, 0, 0], (1, 1), false), [0x00FF_00FF]);
        let mut four = [0u8; 4];
        encode(&format, &mut four, (1, 1), false, &[0], &[0x0080_4020]);
        assert_eq!(four, [0x42, 0x08, 0, 0], "the high 4 bits: red 8, green 4, blue 2");
    }

    #[test]
    fn masks_of_sixteen_bits() {
        assert!(masks_fit_16(RGB555_MASKS) && masks_fit_16(RGB565_MASKS));
        assert!(masks_fit_16([0x001F, 0x07E0, 0xF800]), "blue high, red low");
        assert!(!masks_fit_16([0, 0x07E0, 0x001F]), "an empty mask");
        assert!(!masks_fit_16([0x1_0000, 0x07E0, 0x001F]), "a mask past 16 bits");
        assert!(!masks_fit_16([0xF800, 0x07E0, 0x003F]), "green and blue share a bit");
        assert!(!masks_fit_16([0xA000, 0x07E0, 0x001F]), "holes in red");
    }

    #[test]
    fn a_format_writes_its_pixels_whatever_its_depth() {
        // What insert_kernel_bitmap does: from black, each format's bytes.
        let pixels = [0x00FF_0000, 0, 0x0000_00FF];
        let zeros = [0u32; 3];
        let mut sixteen = alloc::vec![0u8; stride(3, 16)];
        encode(&Format::Rgb16 { masks: RGB565_MASKS }, &mut sixteen, (3, 1), false, &zeros, &pixels);
        assert_eq!(sixteen, [0x00, 0xF8, 0, 0, 0x1F, 0, 0, 0]);
        let mut thirty_two = alloc::vec![0u8; stride(3, 32)];
        encode(&Format::Bgrx, &mut thirty_two, (3, 1), false, &zeros, &[0x80FF_0000, 0, 0x0000_00FF]);
        assert_eq!(thirty_two, [0, 0, 0xFF, 0x80, 0, 0, 0, 0, 0xFF, 0, 0, 0], "the high byte kept");
        let back = decode(&Format::Bgrx, &thirty_two, (3, 1), false);
        assert_eq!(back, [0x80FF_0000, 0, 0x0000_00FF]);
        assert_eq!(Format::Rgb16 { masks: RGB555_MASKS }.bit_count(), 16);
    }

    #[test]
    fn pixels_of_twenty_four_bits_decode_and_encode_back() {
        // 2 x 2, from the bottom line up: bottom (1,2,3) (4,5,6), top
        // (7,8,9) (10,11,12), each line padded from 6 to 8 bytes.
        let mut bytes = [1, 2, 3, 4, 5, 6, 0xEE, 0xEE, 7, 8, 9, 10, 11, 12, 0xEE, 0xEE];
        let pixels = decode(&Format::Bgr, &bytes, (2, 2), true);
        assert_eq!(pixels, [0x0009_0807, 0x000C_0B0A, 0x0003_0201, 0x0006_0504], "the top line first, BGR");
        let mut after = pixels.clone();
        after[0] = 0xFF11_2233; // its high byte has no place
        after[3] = 0x0000_0000;
        encode(&Format::Bgr, &mut bytes, (2, 2), true, &pixels, &after);
        assert_eq!(bytes, [1, 2, 3, 0, 0, 0, 0xEE, 0xEE, 0x33, 0x22, 0x11, 10, 11, 12, 0xEE, 0xEE], "the padding kept");
        // From the top line down.
        assert_eq!(decode(&Format::Bgr, &[1, 2, 3, 0], (1, 1), false), [0x0003_0201]);
    }

    const BLACK: ColorRef = ColorRef::rgb(0, 0, 0);
    const RED: ColorRef = ColorRef::rgb(255, 0, 0);
    const GRAY: ColorRef = ColorRef::rgb(128, 128, 128);
    const WHITE: ColorRef = ColorRef::rgb(255, 255, 255);

    #[test]
    fn the_nearest_colour_of_a_table() {
        let palette = [BLACK, RED, GRAY, WHITE];
        assert_eq!(nearest_index(&palette, RED), 1, "exact");
        assert_eq!(nearest_index(&palette, ColorRef::rgb(200, 10, 10)), 1);
        assert_eq!(nearest_index(&palette, ColorRef::rgb(140, 120, 130)), 2);
        assert_eq!(nearest_index(&palette, ColorRef::rgb(250, 250, 240)), 3);
        assert_eq!(nearest_index(&[GRAY, GRAY], GRAY), 0, "the first of equals");
    }

    #[test]
    fn indexed_pixels_decode_and_encode_back() {
        let palette = alloc::vec![BLACK, RED, GRAY, WHITE];
        let four = Format::Indexed { bit_count: 4, palette: palette.clone() };
        // 3 x 2 of 4 bits, from the bottom line up: bottom 3 2 1, top 1 0 3.
        let mut bytes = [0x32, 0x10, 0, 0, 0x10, 0x30, 0, 0];
        let pixels = decode(&four, &bytes, (3, 2), true);
        let bgrx = |c| PixelLayout::Bgrx.pixel(c);
        assert_eq!(pixels, [bgrx(RED), bgrx(BLACK), bgrx(WHITE), bgrx(WHITE), bgrx(GRAY), bgrx(RED)]);
        let mut after = pixels.clone();
        after[1] = bgrx(ColorRef::rgb(250, 5, 0)); // near red
        after[5] = bgrx(BLACK);
        encode(&four, &mut bytes, (3, 2), true, &pixels, &after);
        assert_eq!(bytes, [0x32, 0x00, 0, 0, 0x11, 0x30, 0, 0], "two pixels changed, the others kept");
        // 1 bit, from the top line down: the first pixel in the high bit.
        let mut one = [0b1010_0000, 0, 0, 0];
        let two = Format::Indexed { bit_count: 1, palette: alloc::vec![BLACK, WHITE] };
        let decoded = decode(&two, &one, (3, 1), false);
        assert_eq!(decoded, [bgrx(WHITE), bgrx(BLACK), bgrx(WHITE)]);
        let mut changed = decoded.clone();
        changed[1] = bgrx(ColorRef::rgb(240, 240, 240)); // near white
        changed[2] = bgrx(ColorRef::rgb(100, 100, 100)); // nearer black than white (128 is nearer white)
        encode(&two, &mut one, (3, 1), false, &decoded, &changed);
        assert_eq!(one, [0b1100_0000, 0, 0, 0], "the second pixel set, the third cleared");
        // 8 bits, from the top line down; an index past the table is black.
        let bytes = [3, 9, 0, 0];
        let eight = Format::Indexed { bit_count: 8, palette };
        assert_eq!(decode(&eight, &bytes, (2, 1), false), [bgrx(WHITE), bgrx(BLACK)]);
    }

    #[test]
    fn a_part_of_a_dib_reads_and_writes_as_in_the_whole() {
        let palette: Vec<ColorRef> = (0..=255).map(|v| ColorRef::rgb(v, 255 - v, v / 2)).collect();
        let indexed = |bit_count: u16| Format::Indexed { bit_count, palette: palette[..1 << bit_count].to_vec() };
        let sixteen = Format::Rgb16 { masks: RGB565_MASKS };
        let (width, height) = (13, 5);
        for format in [indexed(1), indexed(4), indexed(8), sixteen, Format::Bgr, Format::Bgrx] {
            for bottom_up in [false, true] {
                let length = stride(width, format.bit_count()) * height as usize;
                let bytes: Vec<u8> = (0..length).map(|at| (at * 73 + 5) as u8).collect();
                let whole = decode(&format, &bytes, (width, height), bottom_up);
                let lines = Lines { width, height, bottom_up };
                let row = |y: i32, tile: Rect| (y * 13 + tile.left) as usize..(y * 13 + tile.right) as usize;
                let changed: Vec<u32> = whole.iter().map(|pixel| pixel ^ 0x00F0_F0F0).collect();
                let mut at_once = bytes.clone();
                encode(&format, &mut at_once, (width, height), bottom_up, &whole, &changed);
                for limit in [1, 5, 13, 30] {
                    let mut by_tiles = bytes.clone();
                    for tile in tiles::tiles(Rect::new(0, 0, 13, 5), limit, Order::default()) {
                        let mut before = alloc::vec![0; tiles::count(tile)];
                        format.decode(&bytes, lines, tile, &mut before);
                        let part =
                            |all: &[u32]| (tile.top..tile.bottom).flat_map(|y| all[row(y, tile)].to_vec()).collect();
                        let expected: Vec<u32> = part(&whole);
                        assert_eq!(before, expected, "{tile:?} of {} bits", format.bit_count());
                        let after: Vec<u32> = part(&changed);
                        format.encode(&mut by_tiles, lines, tile, &before, &after);
                    }
                    assert!(by_tiles == at_once, "written by {limit} pixels of {} bits", format.bit_count());
                }
            }
        }
    }

    #[test]
    fn a_bitmap_is_selected_in_one_dc_at_a_time() {
        let selection = Selection::default();
        assert!(selection.select(0x10) && selection.is_selected());
        assert!(!selection.select(0x20), "already in another DC");
        selection.deselect(0x20);
        assert!(selection.is_selected(), "the other DC cannot take it out");
        selection.deselect(0x10);
        assert!(!selection.is_selected() && selection.select(0x20));
    }

    #[test]
    fn the_default_bitmap_goes_in_every_dc_and_draws_nothing() {
        let surface = Surface::default_bitmap();
        assert!(surface.select(0x10) && surface.select(0x20));
        assert!(!surface.is_selected() && !surface.is_dib_section());
        assert_eq!(surface.size(), (1, 1));
        assert!(!surface.draw(|_| panic!("drawn")), "nothing to draw on");
        assert!(!surface.draw_in_place(|_| panic!("drawn")) && !surface.has_pixels());
        assert!(!surface.read(surface.bounds(), &mut [0]) && surface.raw_pixels().is_none(), "nothing to read");
    }
}
