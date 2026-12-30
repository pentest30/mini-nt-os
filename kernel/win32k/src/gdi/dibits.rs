//! StretchDIBits (NtGdiStretchDIBitsInternal ; `dibobj.c` de ReactOS, comme
//! spécification) : une DIB que l'appelant donne — son en-tête, sa table de
//! couleurs, ses lignes — peinte, étirée ou réduite, dans un rectangle d'un
//! DC. C'est ainsi que `user32` fait les bitmaps d'un curseur ou d'une
//! icône (CURSORICON_GetCursorDataFromBMI : la ressource dans un bitmap
//! compatible, son masque dans un bitmap monochrome).
//!
//! La DIB est lue en couleurs ([`Dib::pixel`]) : un en-tête BITMAPINFOHEADER
//! (ou plus long : V4, V5) ou BITMAPCOREHEADER, 1, 4 ou 8 bits par pixel avec
//! leur table (RGBQUAD, ou RGBTRIPLE après un BITMAPCOREHEADER), 16 bits
//! (5-5-5), 24 ou 32 bits, sans compression ou, en 16 et 32 bits, avec les
//! masques de BI_BITFIELDS (derrière un BITMAPINFOHEADER, ou dans un en-tête
//! V4 ou V5 : les bitmaps de la barre d'outils de `comctl32`) ; les lignes
//! alignées sur 32 bits,
//! montant depuis celle du bas si la hauteur est positive. Chaque pixel de la
//! destination prend celui de la source qui lui répond (le plus proche, sans
//! moyenne : STRETCH_DELETESCANS). Sur un bitmap monochrome, une couleur
//! devient le noir ou le blanc le plus proche (la table de deux couleurs du
//! bitmap).
//!
//! Le point de la source se compte depuis le coin en haut à gauche de
//! l'image, quel que soit le sens de ses lignes.
//!
//! La DIB reste telle que l'appelant l'a donnée ([`Dib::from_bits`]) : chaque
//! pixel se décode quand on le peint. Une DIB d'un bit par pixel tient
//! trente-deux fois plus de pixels que ses octets n'en prendraient décodés.
//!
//! Le chemin direct : d'une DIB de 32 bits sans compression (ou avec les
//! masques de BI_RGB), peinte 1:1 sur une surface qui n'est pas
//! monochrome, chaque ligne de la destination prend une suite de ses mots
//! (EngCopyBits : [`Bitmap::copy_bgra_row`]), sans division ni décodage par
//! pixel. C'est la copie que fait le SwapBuffers de l'ICD Mesa à chaque
//! trame. Les pixels sont ceux du cas général, que les tests comparent.
//!
//! SetDIBitsToDevice (NtGdiSetDIBitsToDeviceInternal : [`set_dibits_to_device`])
//! peint 1:1 des lignes qui se suivent d'une DIB, par les mêmes chemins ;
//! SetDIBits de `gdi32` passe par lui, et le SwapBuffers du rendu logiciel
//! d'`opengl32`. [`ToDevice`] dit où elles tombent. Un écart voulu avec
//! ReactOS : son noyau compte `ySrc` depuis le haut des lignes données et
//! `iStartScan` depuis le haut de la destination, ce qui décale les lignes
//! quand l'un des deux n'est pas nul ; ici, elles tombent où l'API les veut,
//! d'après ce que son `gdi32` passe (`docs/compat/m6-fenetres.md`, étape 50).
//!
//! GetDIBits (NtGdiGetDIBitsInternal, GreGetDIBitsInternal) fait l'inverse :
//! des lignes d'un bitmap en DIB de 1 bit (noir 0, blanc 1, la table de deux
//! couleurs), de 4 ou 8 bits (la table de la DIB section indexée de même
//! profondeur, sinon la table par défaut : [`default_palette`] ; l'index de
//! la couleur la plus proche), de 16 bits (5-5-5 en BI_RGB ; en BI_BITFIELDS,
//! les masques d'une DIB section de 16 bits, 5-6-5 pour un autre bitmap), de
//! 24 bits (BGR) ou de 32 bits (l'octet haut tel que le bitmap le garde :
//! l'alpha d'une DIB section), comptées depuis le bas du bitmap
//! ([`scan_window`], [`encode_pixels`]). Seules les lignes demandées se
//! lisent, une à une ([`DibLines`]). C'est ce que la liste d'images de
//! `comctl32` lit des copies des bitmaps d'une icône (ImageList_ReplaceIcon,
//! add_with_alpha), et la table qu'elle demande pour une liste ILC_COLOR4 ou
//! ILC_COLOR8.
//!
//! Une DIB de 32 bits (BI_RGB, ou les masques de BI_RGB) garde son octet
//! alpha sur un bitmap de 32 bits, comme EngCopyBits (une traduction
//! triviale) : les icônes de 32 bits et les bitmaps de la barre d'outils de
//! `comctl32` gardent leur transparence.
//!
//! CreateDIBitmap (NtGdiCreateDIBitmapInternal : [`create_dibitmap`],
//! IntCreateDIBitmap) : un bitmap monochrome ou en couleurs, initialisé
//! d'une DIB avec CBM_INIT ; `user32` en fait le bitmap d'alpha d'une icône
//! (create_alpha_bitmap).
//!
//! Pas encore : les ROP autres que SRCCOPY, DIB_PAL_COLORS, les compressions
//! (RLE, JPEG, PNG), les étendues négatives (l'image retournée), les DC
//! transformés ; la conversion vers le monochrome se fait couleur par
//! couleur, sans la couleur de fond du DC.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::gdi::{BitmapInfoHeader32, BI_BITFIELDS, BI_RGB, DIB_RGB_COLORS};
use abi::ntstatus::{NtStatus, STATUS_NO_MEMORY};
use abi::winerror::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};

use super::dc;
use super::dib::{Bitmap, ColorRef, Rect};
use super::surface::Surface;
use super::tiles;

/// La taille d'un BITMAPCOREHEADER.
const CORE_HEADER_SIZE: u32 = 12;
/// Une DIB a au plus 16 384 pixels de côté.
const MAX_SIDE: u32 = 16_384;

/// Ce qu'est une DIB, tiré de son en-tête et de sa table de couleurs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DibFormat {
    pub width: u32,
    pub height: u32,
    /// Ses lignes montent depuis celle du bas (une hauteur positive).
    pub bottom_up: bool,
    pub bit_count: u16,
    /// Les couleurs de ses index (1, 4 et 8 bits).
    pub palette: Vec<ColorRef>,
    /// Les masques du rouge, du vert et du bleu de BI_BITFIELDS (16 et 32
    /// bits) ; sans eux, 5-5-5 et BGRX.
    pub masks: Option<[u32; 3]>,
}

/// Une composante de `pixel` sous `mask`, ramenée à 8 bits.
fn channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    (u64::from((pixel & mask) >> shift) * 255 / u64::from(max)) as u8
}

impl DibFormat {
    /// DIB_GetBitmapInfo et la table de couleurs : la DIB de `info` (un
    /// BITMAPINFO, en-tête et table), pour `usage`. `Err` : l'erreur de Win32,
    /// `ERROR_INVALID_PARAMETER` pour un en-tête trop court ou invalide, une
    /// table qui ne tient pas ; `ERROR_CALL_NOT_IMPLEMENTED` pour ce que le
    /// moteur ne lit pas encore (une compression, DIB_PAL_COLORS), journalisé
    /// une fois.
    pub fn parse(info: &[u8], usage: u32) -> Result<Self, u32> {
        let size = read_u32(info, 0).ok_or(ERROR_INVALID_PARAMETER)?;
        let (width, height, planes, bit_count, compression, colors, entry) = if size == CORE_HEADER_SIZE {
            let half = |at| read_u16(info, at).ok_or(ERROR_INVALID_PARAMETER);
            let bit_count = half(10)?;
            (i32::from(half(4)?), i32::from(half(6)?), half(8)?, bit_count, BI_RGB, 0, 3usize)
        } else {
            let header = BitmapInfoHeader32::from_bytes(info).filter(|_| size >= 40).ok_or(ERROR_INVALID_PARAMETER)?;
            (header.width, header.height, header.planes, header.bit_count, header.compression, header.clr_used, 4)
        };
        if width <= 0 || height == 0 || height == i32::MIN || planes != 1 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let (width, abs_height) = (width as u32, height.unsigned_abs());
        if width > MAX_SIDE || abs_height > MAX_SIDE {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let bitfields = compression == BI_BITFIELDS && matches!(bit_count, 16 | 32) && size != CORE_HEADER_SIZE;
        if (compression != BI_RGB && !bitfields) || usage != DIB_RGB_COLORS {
            if !COMPRESSION_REPORTED.swap(true, Ordering::Relaxed) {
                log::warn!("win32k: a DIB of {bit_count} bits, compression {compression}, usage {usage}: not yet");
            }
            return Err(ERROR_CALL_NOT_IMPLEMENTED);
        }
        // The masks follow a BITMAPINFOHEADER, and are where a V4 or V5
        // header has them: from byte 40 either way.
        let masks = if bitfields {
            let mask = |at| read_u32(info, at).ok_or(ERROR_INVALID_PARAMETER);
            Some([mask(40)?, mask(44)?, mask(48)?])
        } else {
            None
        };
        let palette_size = match bit_count {
            1 | 4 | 8 => {
                let full = 1u32 << bit_count;
                if colors == 0 || colors > full {
                    full
                } else {
                    colors
                }
            }
            16 | 24 | 32 => 0,
            _ => return Err(ERROR_INVALID_PARAMETER),
        };
        let start = size as usize;
        let mut palette = Vec::with_capacity(palette_size as usize);
        for index in 0..palette_size as usize {
            let at = start + index * entry;
            let bytes = info.get(at..at + entry).ok_or(ERROR_INVALID_PARAMETER)?;
            palette.push(ColorRef::rgb(bytes[2], bytes[1], bytes[0]));
        }
        Ok(Self { width, height: abs_height, bottom_up: height > 0, bit_count, palette, masks })
    }

    /// Les octets d'une de ses lignes, alignés sur 32 bits.
    pub fn stride(&self) -> usize {
        (self.width as usize * usize::from(self.bit_count)).div_ceil(32) * 4
    }

    /// Le nombre de ses lignes, entières, que `size` octets tiennent ; au
    /// plus [`MAX_SIDE`], même si l'image en a moins.
    pub fn lines_in(&self, size: usize) -> u32 {
        (size / self.stride()).min(MAX_SIDE as usize) as u32
    }

    /// Les octets de ses lignes, toutes.
    pub fn bits_size(&self) -> usize {
        self.stride() * self.height as usize
    }
}

/// Une DIB, telle que l'appelant l'a donnée ; ses pixels se comptent depuis la
/// ligne du haut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dib {
    pub width: u32,
    pub height: u32,
    format: DibFormat,
    bytes: Vec<u8>,
}

/// Une DIB de 32 bits sans compression, ou avec les masques de BI_RGB : ses
/// mots sont bleu, vert, rouge, puis l'alpha.
fn is_bgra(format: &DibFormat) -> bool {
    format.bit_count == 32 && (format.masks.is_none() || format.masks == Some(super::surface::RGB_MASKS))
}

impl Dib {
    /// Les pixels de `format` dans `bits`, gardés tels quels ; `None` si
    /// `bits` ne tient pas ses lignes.
    pub fn from_bits(format: &DibFormat, bits: Vec<u8>) -> Option<Self> {
        if bits.len() < format.bits_size() {
            return None;
        }
        Some(Self { width: format.width, height: format.height, format: format.clone(), bytes: bits })
    }

    /// Les octets de la ligne `y`, depuis le haut ; `None` hors de la DIB.
    fn line(&self, y: u32) -> Option<&[u8]> {
        if y >= self.height {
            return None;
        }
        let line = if self.format.bottom_up { self.height - 1 - y } else { y };
        let stride = self.format.stride();
        self.bytes.get(line as usize * stride..)?.get(..stride)
    }

    /// Les octets de la ligne `y` (depuis le haut) d'une DIB de 32 bits sans
    /// compression (ou avec les masques de BI_RGB), que StretchDIBits copie
    /// par lignes : `width` mots BGRA ; `None` hors d'elle, ou pour une autre.
    pub fn bgra_line(&self, y: u32) -> Option<&[u8]> {
        if is_bgra(&self.format) {
            self.line(y)
        } else {
            None
        }
    }

    /// L'alpha du pixel en (`x`, `y`) ; 0 sans alpha, ou hors de la DIB.
    pub fn alpha(&self, x: u32, y: u32) -> u8 {
        if x >= self.width {
            return 0;
        }
        self.bgra_line(y).map_or(0, |line| line[4 * x as usize + 3])
    }

    /// La couleur du pixel en (`x`, `y`), depuis le coin en haut à gauche
    /// (noir pour un index qui sort de sa table) ; `None` hors de la DIB.
    pub fn pixel(&self, x: u32, y: u32) -> Option<ColorRef> {
        if x >= self.width {
            return None;
        }
        let (row, x, format) = (self.line(y)?, x as usize, &self.format);
        Some(match format.bit_count {
            1 | 4 | 8 => {
                let depth = usize::from(format.bit_count);
                let bit = x * depth;
                let index = (row[bit / 8] >> (8 - depth - bit % 8)) & ((1u16 << depth) - 1) as u8;
                // Black past a table shorter than the indices.
                format.palette.get(usize::from(index)).copied().unwrap_or(ColorRef::rgb(0, 0, 0))
            }
            16 | 32 if format.masks.is_some() => {
                let [red, green, blue] = format.masks.unwrap_or_default();
                let pixel = if format.bit_count == 16 {
                    u32::from(u16::from_le_bytes([row[2 * x], row[2 * x + 1]]))
                } else {
                    u32::from_le_bytes([row[4 * x], row[4 * x + 1], row[4 * x + 2], row[4 * x + 3]])
                };
                ColorRef::rgb(channel(pixel, red), channel(pixel, green), channel(pixel, blue))
            }
            16 => {
                let word = u16::from_le_bytes([row[2 * x], row[2 * x + 1]]);
                let five = |shift: u16| {
                    let value = ((word >> shift) & 0x1F) as u8;
                    (value << 3) | (value >> 2)
                };
                ColorRef::rgb(five(10), five(5), five(0))
            }
            24 => ColorRef::rgb(row[3 * x + 2], row[3 * x + 1], row[3 * x]),
            _ => ColorRef::rgb(row[4 * x + 2], row[4 * x + 1], row[4 * x]),
        })
    }
}

/// Le pixel de la source qui répond à la colonne (ou la ligne) `at` d'une
/// destination de `extent` pixels, d'une source de `source` pixels qui
/// commence à `start`.
pub fn source_of(at: i32, extent: i32, start: i32, source: i32) -> i32 {
    start + ((i64::from(at) * i64::from(source)) / i64::from(extent)) as i32
}

/// Le noir ou le blanc le plus proche de `color` (la table d'un bitmap
/// monochrome) : le blanc dès que la somme des composantes passe la moitié.
pub fn to_monochrome(color: ColorRef) -> ColorRef {
    let (r, g, b) = color.components();
    if u32::from(r) + u32::from(g) + u32::from(b) >= 3 * 128 {
        ColorRef::rgb(255, 255, 255)
    } else {
        ColorRef::rgb(0, 0, 0)
    }
}

static COMPRESSION_REPORTED: AtomicBool = AtomicBool::new(false);
static ROP_REPORTED: AtomicBool = AtomicBool::new(false);
static NEGATIVE_REPORTED: AtomicBool = AtomicBool::new(false);

fn not_yet(reported: &AtomicBool, what: &str) {
    if !reported.swap(true, Ordering::Relaxed) {
        log::warn!("win32k: StretchDIBits of {what}: not yet");
    }
}

/// NtGdiStretchDIBitsInternal : le rectangle `src` (`x`, `y`, largeur,
/// hauteur) de `dib` peint dans le rectangle `dst` du DC `hdc`, là où il
/// peint, par le ROP `rop`. Rend le nombre de lignes de la source ; `Ok(0)`
/// pour un DC qui n'est pas au processus (sans erreur, comme ReactOS).
/// `Err` : l'erreur de Win32, `ERROR_CALL_NOT_IMPLEMENTED` pour un ROP
/// autre que SRCCOPY ou une étendue négative (journalisé une fois).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn stretch_dibits(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    (x_src, y_src, width_src, height_src): (i32, i32, i32, i32),
    dib: &Dib,
    rop: u32,
) -> Result<i32, u32> {
    if rop != abi::gdi::rop::SRCCOPY {
        not_yet(&ROP_REPORTED, "another ROP than SRCCOPY");
        return Err(ERROR_CALL_NOT_IMPLEMENTED);
    }
    if width < 0 || height < 0 || width_src < 0 || height_src < 0 {
        not_yet(&NEGATIVE_REPORTED, "a negative extent (a mirrored image)");
        return Err(ERROR_CALL_NOT_IMPLEMENTED);
    }
    let Some(dc) = dc::lock(hdc) else { return Ok(0) };
    if width == 0 || height == 0 || width_src == 0 || height_src == 0 {
        return Ok(0);
    }
    paint_on(&dc.state(), (x, y), (width, height), (x_src, y_src, width_src, height_src), dib);
    Ok(height_src)
}

/// Le rectangle `src` (`x`, `y`, largeur, hauteur, depuis le coin en haut à
/// gauche) de `dib` peint sur le DC `state`, là où il peint, dans le
/// rectangle de coin logique (`x`, `y`) et de `width` × `height` pixels.
fn paint_on(
    state: &dc::DcState,
    (x, y): (i32, i32),
    (width, height): (i32, i32),
    src: (i32, i32, i32, i32),
    dib: &Dib,
) {
    let monochrome = state.bitmap.as_ref().is_some_and(|selected| selected.surface.is_monochrome());
    // A bitmap of 32 bits keeps the alpha byte (a trivial translation).
    let keep_alpha = state.bitmap.as_ref().is_some_and(|selected| selected.surface.bit_count() == 32);
    let (ox, oy) = dc::logical_origin(state, None);
    let left = x.saturating_add(ox);
    let top = y.saturating_add(oy);
    let rect = Rect::new(left, top, left.saturating_add(width), top.saturating_add(height));
    let clip: Vec<Rect> = state.rao().rects().iter().map(|visible| visible.intersect(&rect)).collect();
    let placement = Placement { dst: (left, top, width, height), src, monochrome, keep_alpha };
    state.draw_in(rect, |surface| paint(surface, &clip, &placement, dib));
}

/// Où et comment peindre une DIB : le rectangle de la destination (son coin
/// sur la surface, puis sa largeur et sa hauteur), celui de la source (depuis
/// le coin en haut à gauche de la DIB), et la surface : monochrome (chaque
/// couleur en noir ou blanc), ou de 32 bits (l'alpha de la DIB gardé).
#[derive(Clone, Copy, Debug)]
struct Placement {
    dst: (i32, i32, i32, i32),
    src: (i32, i32, i32, i32),
    monochrome: bool,
    keep_alpha: bool,
}

/// `dib` peinte sur `surface` selon `placement`, dans les rectangles de
/// `clip` (coupés à la destination) : par lignes copiées quand
/// [`paint_direct`] le peut, pixel par pixel sinon ([`paint_stretched`]).
fn paint(surface: &mut Bitmap<'_>, clip: &[Rect], placement: &Placement, dib: &Dib) {
    if !paint_direct(surface, clip, placement, dib) {
        paint_stretched(surface, clip, placement, dib);
    }
}

/// Le cas général : chaque pixel de la destination prend celui de la source
/// qui lui répond ([`source_of`]) ; rien là où il sort de la DIB.
fn paint_stretched(surface: &mut Bitmap<'_>, clip: &[Rect], placement: &Placement, dib: &Dib) {
    let (left, top, width, height) = placement.dst;
    let (x_src, y_src, width_src, height_src) = placement.src;
    let layout = surface.layout();
    for part in clip.iter().filter(|part| !part.is_empty()) {
        let part = part.intersect(&surface.bounds());
        for py in part.top..part.bottom {
            let sy = source_of(py - top, height, y_src, height_src);
            for px in part.left..part.right {
                let sx = source_of(px - left, width, x_src, width_src);
                let (Ok(sx), Ok(sy)) = (u32::try_from(sx), u32::try_from(sy)) else { continue };
                let Some(color) = dib.pixel(sx, sy) else { continue };
                let color = if placement.monochrome { to_monochrome(color) } else { color };
                let alpha = if placement.keep_alpha { u32::from(dib.alpha(sx, sy)) << 24 } else { 0 };
                surface.set_pixel(px as u32, py as u32, layout.pixel(color) | alpha);
            }
        }
    }
}

/// Le chemin direct, celui du SwapBuffers de l'ICD à chaque trame : une DIB
/// de 32 bits en BI_RGB ([`Dib::bgra_line`]), 1:1, sur une
/// surface qui n'est pas monochrome. Chaque ligne de la destination prend
/// une suite de mots de la ligne de la source ([`Bitmap::copy_bgra_row`]) :
/// les pixels de [`paint_stretched`], sans division ni décodage par pixel.
/// Faux, sans rien peindre, hors de ce cas.
fn paint_direct(surface: &mut Bitmap<'_>, clip: &[Rect], placement: &Placement, dib: &Dib) -> bool {
    let (left, top, width, height) = placement.dst;
    let (x_src, y_src, width_src, height_src) = placement.src;
    if placement.monochrome || width != width_src || height != height_src || !is_bgra(&dib.format) {
        return false;
    }
    // With the same extents, `source_of` is a shift: the destination's
    // column `px` takes the source's column `px + dx`, its line `py` the
    // source's line `py + dy` (in 64 bits: no sum wraps).
    let dx = i64::from(x_src) - i64::from(left);
    let dy = i64::from(y_src) - i64::from(top);
    for part in clip.iter().filter(|part| !part.is_empty()) {
        let part = part.intersect(&surface.bounds());
        // The columns whose source is in the DIB.
        let first = i64::from(part.left).max(-dx);
        let end = i64::from(part.right).min(i64::from(dib.width) - dx);
        if first >= end {
            continue;
        }
        let from = 4 * (first + dx) as usize;
        let to = 4 * (end + dx) as usize;
        for py in part.top..part.bottom {
            let Ok(sy) = u32::try_from(i64::from(py) + dy) else { continue };
            let Some(line) = dib.bgra_line(sy) else { continue };
            surface.copy_bgra_row((first as u32, py as u32), &line[from..to], placement.keep_alpha);
        }
    }
    true
}

/// Ce que SetDIBitsToDevice peint, et où, tel que `gdi32` le passe à
/// NtGdiSetDIBitsToDeviceInternal.
///
/// L'image a la largeur et la hauteur de l'en-tête ; l'appelant n'en donne
/// que des lignes qui se suivent. Comme dans l'API de XP, `src` est son coin
/// en bas à gauche et les lignes se comptent depuis celle du bas (`start`),
/// quel que soit leur ordre en mémoire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToDevice {
    /// Le coin en haut à gauche de la destination (`xDst`, `yDst`), logique.
    pub dst: (i32, i32),
    /// La taille du rectangle (`cx`, `cy`), en pixels du périphérique.
    pub extent: (u32, u32),
    /// Le coin en bas à gauche de la partie montrée de l'image (`xSrc`,
    /// `ySrc`) ; voir [`ToDevice::scan_above`] pour un `ySrc` nul.
    pub src: (i32, i32),
    /// La première ligne donnée, depuis le bas de l'image (`iStartScan`).
    pub start: u32,
    /// `cNumScan` : 0 ne peint rien. Ce n'est pas le nombre de lignes du
    /// tampon, `gdi32` y ajoute `ySrc` : ce nombre vient de sa taille.
    pub lines: u32,
}

/// Où tombe la partie des lignes données qu'un [`ToDevice`] montre : son coin
/// (logique) sur la destination, son coin en haut à gauche parmi ces lignes,
/// et sa taille, la même des deux côtés.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ToDevicePlacement {
    corner: (i32, i32),
    source: (i32, i32),
    size: (i32, i32),
}

impl ToDevice {
    /// La ligne de l'image, depuis le bas, juste au-dessus de la partie
    /// montrée : `ySrc + cy`.
    ///
    /// Quand `yDst` n'est pas négatif, `gdi32` met parfois `ySrc` à 0, après
    /// l'avoir ajouté à `cNumScan`, qui vaut alors `cy + ySrc` ; sans cet
    /// ajout, `cNumScan` ne passe pas `cy`. Une bande de moins de
    /// `cy - 2 * ySrc` lignes fait exception : elle tombe trop bas, de
    /// quelques lignes.
    fn scan_above(&self) -> i64 {
        let height = i64::from(self.extent.1);
        if self.dst.1 >= 0 && self.src.1 == 0 {
            height.max(i64::from(self.lines))
        } else {
            i64::from(self.src.1) + height
        }
    }

    /// Où tombe ce que montrent les `given` lignes données de l'image
    /// `format` ; `None` si rien n'en est visible.
    fn placement(&self, format: &DibFormat, given: u32) -> Option<ToDevicePlacement> {
        if self.lines_set(format, given) == 0 {
            return None;
        }
        let (given, start) = (i64::from(given), i64::from(self.start));
        // Among the lines given, from the top one: the one that falls on the
        // first row of the destination, then the visible ones. No row shows
        // a line above the image, which only bottom-up lines could give.
        let first = start + given - self.scan_above();
        let above_image = if format.bottom_up { start + given - i64::from(format.height) } else { 0 };
        let top = first.max(above_image).max(0);
        let bottom = given.min(first + i64::from(self.extent.1));
        let x_src = i64::from(self.src.0);
        let left = x_src.max(0);
        let right = i64::from(format.width).min(x_src + i64::from(self.extent.0));
        if left >= right || top >= bottom {
            return None;
        }
        // In 64 bits: a corner that 32 bits do not hold is off any surface.
        let narrow = |value: i64| i32::try_from(value).ok();
        Some(ToDevicePlacement {
            corner: (narrow(i64::from(self.dst.0) + left - x_src)?, narrow(i64::from(self.dst.1) + top - first)?),
            source: (narrow(left)?, narrow(top)?),
            size: (narrow(right - left)?, narrow(bottom - top)?),
        })
    }

    /// Le nombre de lignes que SetDIBitsToDevice rend pour `given` lignes
    /// données de l'image `format`, visibles ou non : au plus celles de
    /// l'image au-dessus de `start` si elles montent ; toutes si elles
    /// descendent. 0 sans ligne, ou à partir d'une ligne au-dessus de l'image.
    fn lines_set(&self, format: &DibFormat, given: u32) -> u32 {
        if self.lines == 0 || self.start >= format.height {
            return 0;
        }
        if format.bottom_up {
            given.min(format.height - self.start)
        } else {
            given
        }
    }
}

/// NtGdiSetDIBitsToDeviceInternal : les lignes `bits` de l'image `format`,
/// celles que `call` montre, peintes 1:1 sur le DC `hdc`, là où il peint. Le
/// nombre de lignes données vient de la taille de `bits` ; une ligne
/// incomplète ne compte pas. Rend le nombre de lignes prises, même si aucune
/// n'est visible (0 : aucune). `Err` : l'erreur de Win32,
/// `ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn set_dibits_to_device(hdc: u32, call: &ToDevice, format: &DibFormat, bits: Vec<u8>) -> Result<i32, u32> {
    let given = format.lines_in(bits.len());
    let lines = call.lines_set(format, given);
    if lines == 0 {
        return Ok(0);
    }
    let dc = dc::lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
    if let Some(ToDevicePlacement { corner, source, size }) = call.placement(format, given) {
        // The lines given are a DIB of their own.
        let block = DibFormat { height: given, ..format.clone() };
        let dib = Dib::from_bits(&block, bits).ok_or(ERROR_INVALID_PARAMETER)?;
        paint_on(&dc.state(), corner, size, (source.0, source.1, size.0, size.1), &dib);
    }
    Ok(lines as i32)
}

/// CBM_INIT : CreateDIBitmap initialise le bitmap des lignes données.
pub const CBM_INIT: u32 = 4;
/// CBM_CREATDIB (non documenté) : un bitmap du format de la DIB, et non de
/// celui du DC.
pub const CBM_CREATDIB: u32 = 2;

/// IntCreateDIBitmap, son choix : un bitmap monochrome pour une DIB d'un bit
/// dont la table est noir puis blanc (et donnée : CBM_INIT, `info`,
/// DIB_RGB_COLORS) ou sans initialisation, ou sans CBM_CREATDIB pour un DC
/// dont le bitmap est monochrome (un DC en mémoire et son bitmap par défaut,
/// comme IntCreateCompatibleBitmap) ; en couleurs sinon.
pub fn dibitmap_is_monochrome(format: Option<&DibFormat>, init: u32, usage: u32, dc_monochrome: bool) -> bool {
    let black_then_white = |format: &DibFormat| {
        format.palette.first() == Some(&ColorRef::rgb(0, 0, 0))
            && format.palette.get(1) == Some(&ColorRef::rgb(255, 255, 255))
    };
    match format {
        Some(format) if format.bit_count == 1 => {
            usage != DIB_RGB_COLORS || init & CBM_INIT == 0 || black_then_white(format)
        }
        Some(_) if init & CBM_CREATDIB != 0 => false,
        _ => dc_monochrome,
    }
}

/// NtGdiCreateDIBitmapInternal (GreCreateDIBitmapInternal) : un bitmap de
/// `width` × `height` au processus courant, monochrome ou de 32 bits
/// ([`dibitmap_is_monochrome`] ; le DC `hdc`, ou un DC en mémoire sans lui),
/// initialisé avec CBM_INIT de la DIB `info` et `bits` (l'alpha d'une DIB de
/// 32 bits gardé). `Err` : l'erreur de Win32 (`ERROR_INVALID_HANDLE` pour un
/// DC qui n'est pas au processus, celles de [`DibFormat::parse`], une taille
/// refusée, sans place).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn create_dibitmap(
    hdc: u32,
    (width, height): (i32, i32),
    init: u32,
    info: Option<&[u8]>,
    bits: Option<Vec<u8>>,
    usage: u32,
) -> Result<u32, u32> {
    let dc_monochrome = match hdc {
        0 => true,
        hdc => {
            let dc = dc::lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
            let state = dc.state();
            state.bitmap.as_ref().is_some_and(|selected| selected.surface.is_monochrome())
        }
    };
    let init = if bits.is_some() { init } else { init & !CBM_INIT };
    let format = match info {
        Some(info) if init & (CBM_INIT | CBM_CREATDIB) != 0 => Some(DibFormat::parse(info, usage)?),
        _ => None,
    };
    let (width, height) = (u32::try_from(width).map_err(|_| ERROR_INVALID_PARAMETER)?, height.unsigned_abs());
    let monochrome = dibitmap_is_monochrome(format.as_ref(), init, usage, dc_monochrome);
    let dib = match (&format, bits) {
        (Some(format), Some(bits)) if init & CBM_INIT != 0 => {
            Some(Dib::from_bits(format, bits).ok_or(ERROR_INVALID_PARAMETER)?)
        }
        _ => None,
    };
    let handle = super::surface::create_from_bits(width, height, 1, if monochrome { 1 } else { 32 }, None).map_err(
        |status| {
            if status == abi::ntstatus::STATUS_INVALID_PARAMETER {
                ERROR_INVALID_PARAMETER
            } else {
                abi::winerror::ERROR_NOT_ENOUGH_MEMORY
            }
        },
    )?;
    if let (Some(dib), Some(surface)) = (dib, super::surface::lock(handle, dc::current_pid())) {
        let whole = (0, 0, dib.width as i32, dib.height as i32);
        let placement = Placement { dst: whole, src: whole, monochrome, keep_alpha: !monochrome };
        surface.draw(|bitmap| {
            let clip = [bitmap.bounds().intersect(&Rect::new(0, 0, whole.2, whole.3))];
            paint(bitmap, &clip, &placement, &dib);
        });
    }
    Ok(handle)
}

/// GetDIBits sait rendre une DIB de `bit_count` bits par pixel : 1, 4, 8,
/// 16, 24 ou 32.
pub const fn encodes(bit_count: u16) -> bool {
    matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32)
}

/// Les 20 couleurs fixes de la palette par défaut (DefLogPaletteQuads) :
/// les 10 premières et les 10 dernières d'une table de 256.
const STATIC_COLORS: [(u8, u8, u8); 20] = [
    (0x00, 0x00, 0x00),
    (0x80, 0x00, 0x00),
    (0x00, 0x80, 0x00),
    (0x80, 0x80, 0x00),
    (0x00, 0x00, 0x80),
    (0x80, 0x00, 0x80),
    (0x00, 0x80, 0x80),
    (0xC0, 0xC0, 0xC0),
    (0xC0, 0xDC, 0xC0),
    (0xA6, 0xCA, 0xF0),
    (0xFF, 0xFB, 0xF0),
    (0xA0, 0xA0, 0xA4),
    (0x80, 0x80, 0x80),
    (0xFF, 0x00, 0x00),
    (0x00, 0xFF, 0x00),
    (0xFF, 0xFF, 0x00),
    (0x00, 0x00, 0xFF),
    (0xFF, 0x00, 0xFF),
    (0x00, 0xFF, 0xFF),
    (0xFF, 0xFF, 0xFF),
];

/// GetDIBColorTable (GreGetSetColorTable) : les couleurs `start` à `start` +
/// `count` du bitmap choisi dans le DC `hdc`, en RGBQUAD (B, G, R, 0). Une DIB
/// section de 1, 4 ou 8 bits a les couleurs que son en-tête donnait, puis du
/// noir ; un bitmap monochrome, noir et blanc ; `None` pour tout autre bitmap,
/// l'écran, ou un DC qui n'est pas au processus. Comme Windows 11.
///
/// `gdi32` recopie par là la table d'une DIB section (CreateCompatibleBitmap) :
/// un thème y fait l'image de ses contrôles.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn color_table(hdc: u32, start: u32, count: u32) -> Option<Vec<u8>> {
    let dc = dc::lock(hdc)?;
    let state = dc.state();
    let surface = &state.bitmap.as_ref()?.surface;
    let table = match surface.format() {
        super::surface::Format::Indexed { palette, .. } => palette.clone(),
        _ if surface.is_monochrome() => default_palette(1),
        _ => return None,
    };
    Some(color_table_part(&table, surface.bit_count(), start, count))
}

/// Les couleurs `start` à `start` + `count` de `table`, celle d'un bitmap de
/// `bit_count` bits (1, 4 ou 8), en RGBQUAD.
fn color_table_part(table: &[ColorRef], bit_count: u16, start: u32, count: u32) -> Vec<u8> {
    let end = start.saturating_add(count).min(1 << bit_count);
    (start..end)
        .flat_map(|index| {
            let (r, g, b) = table.get(index as usize).map_or((0, 0, 0), |color| color.components());
            [b, g, r, 0]
        })
        .collect()
}

/// La table par défaut d'une DIB de `bit_count` bits que GetDIBits rend d'un
/// bitmap qui n'en a pas (GreGetDIBitsInternal) : noir et blanc en 1 bit ;
/// les 16 couleurs de la VGA en 4 bits (les 8 premières couleurs fixes, puis
/// les 8 dernières) ; en 8 bits, les 10 premières couleurs fixes, le cube de
/// 6 × 6 × 6, des zéros, les 10 dernières. Vide pour 16 bits et plus.
pub fn default_palette(bit_count: u16) -> Vec<ColorRef> {
    let fixed = |range: core::ops::Range<usize>| STATIC_COLORS[range].iter().map(|&(r, g, b)| ColorRef::rgb(r, g, b));
    match bit_count {
        1 => alloc::vec![ColorRef::rgb(0, 0, 0), ColorRef::rgb(255, 255, 255)],
        4 => fixed(0..8).chain(fixed(12..20)).collect(),
        8 => {
            let mut table: Vec<ColorRef> = fixed(0..10).collect();
            for r in 0..6u32 {
                for g in 0..6u32 {
                    for b in 0..6u32 {
                        let level = |v: u32| (v * 0xFF / 5) as u8;
                        table.push(ColorRef::rgb(level(r), level(g), level(b)));
                    }
                }
            }
            table.resize(246, ColorRef::rgb(0, 0, 0));
            table.extend(fixed(10..20));
            table
        }
        _ => Vec::new(),
    }
}

/// Les octets d'une ligne de `width` pixels de `bit_count` bits, alignée
/// sur 32 bits (DIB_GetDIBWidthBytes).
pub fn dib_stride(width: u32, bit_count: u16) -> usize {
    (width as usize * usize::from(bit_count)).div_ceil(32) * 4
}

/// GreGetDIBitsInternal, les lignes copiées : pour un bitmap de
/// `bitmap_height` lignes et une DIB de `dib_height` lignes, les `lines`
/// lignes à partir de `start` (comptées depuis le bas de la DIB) ; rend la
/// ligne du bitmap (depuis le haut, négative au-dessus de lui) où commence
/// le bloc copié, et le nombre de lignes. `None` si `start` passe la DIB.
/// Une DIB moins haute que le bitmap en prend le haut : ReactOS ajoute à
/// `start` la différence des hauteurs.
pub fn scan_window(bitmap_height: u32, dib_height: u32, start: u32, lines: u32) -> Option<(i64, u32)> {
    if start >= dib_height {
        return None;
    }
    let lines = lines.min(dib_height - start);
    let start = if dib_height < bitmap_height { start + (bitmap_height - dib_height) } else { start };
    Some((i64::from(bitmap_height) - i64::from(start) - i64::from(lines), lines))
}

/// Ce que sont les pixels des lignes que GetDIBits rend : `width` pixels par
/// ligne, de `bit_count` bits (1, 4, 8, 16, 24 ou 32 : [`encodes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
struct LineFormat {
    width: u32,
    bit_count: u16,
    /// En 1, 4 et 8 bits, la table que GetDIBits rend : celle d'une DIB
    /// section indexée, sinon celle par défaut.
    palette: Vec<ColorRef>,
    /// En 16 bits, les masques du rouge, du vert et du bleu.
    masks: [u32; 3],
}

/// Écrit dans `out`, à zéro, les pixels `source` (BGRX) au format `format`, le
/// premier au début d'un octet. En 1, 4 et 8 bits, l'index de la couleur la
/// plus proche dans la table : EXLATEOBJ_iXlateRGBtoPal de ReactOS, dont la
/// palette d'une DIB n'est pas monochrome.
fn encode_pixels(source: &[u32], format: &LineFormat, out: &mut [u8]) {
    let index = |raw: u32| super::surface::nearest_index(&format.palette, super::dib::PixelLayout::Bgrx.color(raw));
    for (x, &raw) in source.iter().enumerate() {
        match format.bit_count {
            1 => {
                if index(raw) == 1 {
                    out[x / 8] |= 0x80 >> (x % 8);
                }
            }
            4 => out[x / 2] |= if x % 2 == 0 { index(raw) << 4 } else { index(raw) & 0x0F },
            8 => out[x] = index(raw),
            16 => out[2 * x..][..2].copy_from_slice(&super::surface::pack_rgb16(raw, format.masks).to_le_bytes()),
            24 => out[3 * x..][..3].copy_from_slice(&raw.to_le_bytes()[..3]),
            _ => out[4 * x..][..4].copy_from_slice(&raw.to_le_bytes()),
        }
    }
}

/// Les lignes que GetDIBits rend, à écrire chez l'appelant
/// ([`write`](Self::write)) : rien n'en est lu avant.
#[derive(Debug)]
pub struct DibLines {
    surface: Arc<Surface>,
    window: Window,
    format: LineFormat,
}

/// Les lignes du bitmap que prend une DIB ([`scan_window`]).
#[derive(Clone, Copy, Debug)]
struct Window {
    /// La première, depuis le haut du bitmap ; négative au-dessus de lui.
    top: i64,
    count: u32,
    /// La DIB les range du haut vers le bas.
    top_down: bool,
}

impl DibLines {
    /// Les octets qu'elles prennent chez l'appelant.
    pub fn size(&self) -> u64 {
        // Less than 2^33 bytes a line, 2^31 lines at most: 64 bits hold it.
        dib_stride(self.format.width, self.format.bit_count) as u64 * u64::from(self.window.count)
    }

    /// Donne leurs octets à `put`, morceau par morceau, chacun avec sa place
    /// depuis le début des lignes. Le verrou du bitmap ne se tient que le temps
    /// d'en lire une ligne au plus, jamais pendant `put`.
    ///
    /// # Errors
    /// La première erreur de `put`, où l'écriture s'arrête ;
    /// `STATUS_NO_MEMORY` quand la mémoire manque.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, sans rien tenir.
    pub fn write(&self, put: impl FnMut(u64, &[u8]) -> Result<(), NtStatus>) -> Result<(), NtStatus> {
        write_lines(self.surface.size(), &self.window, &self.format, |area, out| self.surface.read(area, out), put)
    }
}

/// [`DibLines::write`], d'un bitmap de `size` pixels dont `read` lit une
/// partie : la ligne du bas de `window` d'abord, sauf `top_down` ; des zéros
/// hors du bitmap.
fn write_lines(
    (width, height): (u32, u32),
    window: &Window,
    format: &LineFormat,
    mut read: impl FnMut(Rect, &mut [u32]) -> bool,
    mut put: impl FnMut(u64, &[u8]) -> Result<(), NtStatus>,
) -> Result<(), NtStatus> {
    let bits = usize::from(format.bit_count);
    let stride = dib_stride(format.width, format.bit_count);
    // A row goes by pieces of a multiple of 32 pixels: whole words at any
    // depth, whatever the width that the caller gives.
    let mut pixels = tiles::scratch((format.width as usize).next_multiple_of(32)).ok_or(STATUS_NO_MEMORY)?;
    let piece = pixels.len() / 32 * 32;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(piece * bits / 8).map_err(|_| STATUS_NO_MEMORY)?;
    for line in 0..window.count {
        let row = if window.top_down { line } else { window.count - 1 - line };
        let y = window.top + i64::from(row);
        let inside = (0..i64::from(height)).contains(&y);
        let start = u64::from(line) * stride as u64;
        for at in (0..stride).step_by(piece * bits / 8) {
            let left = at * 8 / bits;
            let right = (left + piece).min(format.width as usize).min(width as usize);
            bytes.clear();
            bytes.resize((stride - at).min(piece * bits / 8), 0);
            if inside && left < right {
                let source = &mut pixels[..right - left];
                if !read(Rect::new(left as i32, y as i32, right as i32, y as i32 + 1), source) {
                    return Err(STATUS_NO_MEMORY);
                }
                encode_pixels(source, format, &mut bytes);
            }
            put(start + at as u64, &bytes)?;
        }
    }
    Ok(())
}

/// Ce que GetDIBits rend : le nombre de lignes, l'en-tête rempli, ce qui le
/// suit (la table de deux couleurs d'une DIB de 1 bit, les masques de
/// BI_BITFIELDS), et les lignes à écrire si l'appelant en veut.
#[derive(Debug)]
pub struct DibBits {
    pub lines: u32,
    pub header: BitmapInfoHeader32,
    pub after_header: Vec<u8>,
    pub bits: Option<DibLines>,
}

static GET_DEPTH_REPORTED: AtomicBool = AtomicBool::new(false);

/// GreGetDIBitsInternal : les lignes `start..start + lines` (depuis le bas de
/// la DIB) du bitmap `hbm` (au processus courant ou public) dans la DIB que
/// décrit `header`, si `want_bits` ; le DC `hdc` doit être au processus. Un
/// en-tête de 0 bit par pixel ne demande que la description du bitmap (sa
/// taille, sa profondeur, BI_BITFIELDS en 32 bits ; la hauteur négative d'une
/// DIB section descendante) et rend sa hauteur. Sans `want_bits`, l'en-tête
/// et la table remplis, `lines` rendu tel quel, comme ReactOS. `Err` :
/// l'erreur de Win32 à poser, 0 pour aucune (un DC ou un bitmap qui n'est
/// pas au processus, un en-tête incohérent) ; `ERROR_CALL_NOT_IMPLEMENTED`
/// pour une profondeur que [`encodes`] ne tient pas (journalisé une fois).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn get_dibits(
    hdc: u32,
    hbm: u32,
    mut header: BitmapInfoHeader32,
    start: u32,
    lines: u32,
    want_bits: bool,
) -> Result<DibBits, u32> {
    if dc::lock(hdc).is_none() {
        return Err(0);
    }
    let pid = dc::current_pid();
    let Some(surface) = super::surface::lock(hbm, pid) else { return Err(0) };
    if header.size < 40 {
        not_yet(&GET_DEPTH_REPORTED, "GetDIBits into a BITMAPCOREHEADER");
        return Err(ERROR_INVALID_PARAMETER);
    }
    if header.width < 0 || (header.bit_count == 0 && want_bits) {
        return Err(0);
    }
    let consistent = header.height != 0 && header.width != 0 && matches!(header.compression, BI_RGB | BI_BITFIELDS);
    if (want_bits || header.bit_count != 0) && !consistent {
        return Err(0);
    }
    let (width, height) = surface.size();
    let depth = surface.bit_count();
    header.clr_used = 0;
    header.clr_important = 0;
    if header.bit_count == 0 {
        let top_down = surface.user_bits(pid).is_some() && !surface.is_bottom_up();
        header.width = width as i32;
        header.height = if top_down { -(height as i32) } else { height as i32 };
        header.planes = 1;
        header.bit_count = depth;
        header.size_image = (dib_stride(width, depth) * height as usize) as u32;
        header.compression = if depth == 16 || depth == 32 { BI_BITFIELDS } else { BI_RGB };
        header.x_pels_per_meter = 0;
        header.y_pels_per_meter = 0;
        if depth <= 8 {
            header.clr_used = 1 << depth;
        }
        return Ok(DibBits { lines: height, header, after_header: Vec::new(), bits: None });
    }
    if !encodes(header.bit_count) {
        if !GET_DEPTH_REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("win32k: GetDIBits of {} bits per pixel: not yet", header.bit_count);
        }
        return Err(ERROR_CALL_NOT_IMPLEMENTED);
    }
    // An indexed DIB section of the depth asked gives its own table (and
    // its count, unless 256, as ReactOS); any other bitmap the default one.
    let palette = match surface.format() {
        super::surface::Format::Indexed { bit_count, palette } if *bit_count == header.bit_count => {
            if palette.len() != 256 {
                header.clr_used = palette.len() as u32;
            }
            palette.clone()
        }
        _ => default_palette(header.bit_count),
    };
    // In 16 bits, 5-5-5 for BI_RGB; for BI_BITFIELDS, the masks of a DIB
    // section of 16 bits, 5-6-5 for any other bitmap (ReactOS gives the
    // masks of any DIB section's palette, which a 32-bit one does not fit).
    let masks = match surface.format() {
        _ if header.compression != BI_BITFIELDS => super::surface::RGB555_MASKS,
        super::surface::Format::Rgb16 { masks } if surface.is_dib_section() => *masks,
        _ => super::surface::RGB565_MASKS,
    };
    let after_header = match (header.bit_count, header.compression) {
        (1 | 4 | 8, _) => palette
            .iter()
            .flat_map(|color| {
                let (r, g, b) = color.components();
                [b, g, r, 0]
            })
            .collect(),
        (16, BI_BITFIELDS) => masks.iter().flat_map(|mask| mask.to_le_bytes()).collect(),
        (32, BI_BITFIELDS) => {
            [0x00FF_0000u32, 0x0000_FF00, 0x0000_00FF].iter().flat_map(|mask| mask.to_le_bytes()).collect()
        }
        _ => Vec::new(),
    };
    let dib_height = header.height.unsigned_abs();
    let size = dib_stride(header.width as u32, header.bit_count) as u64 * u64::from(dib_height);
    header.size_image = size as u32;
    if !want_bits || lines == 0 {
        return Ok(DibBits { lines, header, after_header, bits: None });
    }
    let Some((top, count)) = scan_window(height, dib_height, start, lines) else {
        // As ReactOS: a start past the DIB copies nothing and gives 1.
        return Ok(DibBits { lines: 1, header, after_header, bits: None });
    };
    if !surface.has_pixels() {
        return Err(0);
    }
    let format = LineFormat { width: header.width as u32, bit_count: header.bit_count, palette, masks };
    let window = Window { top, count, top_down: header.height < 0 };
    Ok(DibBits { lines: count, header, after_header, bits: Some(DibLines { surface, window, format }) })
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[cfg(test)]
mod tests {
    use super::super::dib::PixelLayout;
    use super::*;

    #[test]
    fn a_colour_table_has_every_index_of_its_depth() {
        let table = [ColorRef::rgb(1, 2, 3), ColorRef::rgb(4, 5, 6), ColorRef::rgb(7, 8, 9)];
        assert_eq!(color_table_part(&table, 4, 1, 3), [6, 5, 4, 0, 9, 8, 7, 0, 0, 0, 0, 0], "black after its colours");
        assert_eq!(color_table_part(&table, 4, 0, 256).len(), 16 * 4);
        assert_eq!(color_table_part(&table, 8, 254, 10).len(), 2 * 4);
        assert_eq!(color_table_part(&table, 1, 2, 1), [], "past the last");
        assert_eq!(color_table_part(&table, 8, u32::MAX, u32::MAX), []);
    }

    /// [`Dib::from_bits`], d'une copie de `bits`.
    fn read(format: &DibFormat, bits: &[u8]) -> Option<Dib> {
        Dib::from_bits(format, bits.to_vec())
    }

    /// Les octets de `lines` lignes, à partir de `top`, d'un bitmap de `size`
    /// pixels ([`write_lines`]) : `width` pixels par ligne au format donné.
    fn encode_lines(
        pixels: &[u32],
        size: (u32, u32),
        top: i64,
        lines: u32,
        (width, bit_count, palette, masks): (u32, u16, &[ColorRef], [u32; 3]),
        top_down: bool,
    ) -> Vec<u8> {
        let format = LineFormat { width, bit_count, palette: palette.to_vec(), masks };
        let window = Window { top, count: lines, top_down };
        let mut bytes = Vec::new();
        let source = |area: Rect, out: &mut [u32]| {
            assert_eq!(area.bottom, area.top + 1, "a line at a time");
            let row = area.top as usize * size.0 as usize;
            out.copy_from_slice(&pixels[row + area.left as usize..row + area.right as usize]);
            true
        };
        let put = |at: u64, piece: &[u8]| {
            assert_eq!(at, bytes.len() as u64, "one piece after the other");
            bytes.extend_from_slice(piece);
            Ok(())
        };
        write_lines(size, &window, &format, source, put).expect("written");
        assert_eq!(bytes.len(), dib_stride(width, bit_count) * lines as usize);
        bytes
    }

    #[test]
    fn a_line_longer_than_a_tile_goes_by_pieces() {
        // A line of a tile and a half, its pixels black but one in 7.
        let width = tiles::TILE_PIXELS as u32 * 3 / 2 + 5;
        let color = |x: u32| if x.is_multiple_of(7) { 0x00FF_FFFF } else { 0 };
        let pixels: Vec<u32> = (0..width).map(color).collect();
        let vga = default_palette(4);
        let long = encode_lines(&pixels, (width, 1), 0, 1, (width, 1, &default_palette(1), [0; 3]), true);
        let bit = |bytes: &[u8], x: u32| bytes[x as usize / 8] >> (7 - x % 8) & 1;
        assert!((0..width).all(|x| bit(&long, x) == u8::from(x.is_multiple_of(7))), "1 bit");
        let long = encode_lines(&pixels, (width, 1), 0, 1, (width, 4, &vga, [0; 3]), true);
        let nibble = |x: u32| long[x as usize / 2] >> (4 * (1 - x % 2)) & 0xF;
        assert!((0..width).all(|x| nibble(x) == if x.is_multiple_of(7) { 15 } else { 0 }), "4 bits");
        let long = encode_lines(&pixels, (width, 1), 0, 1, (width, 24, &[], [0; 3]), true);
        assert!((0..width as usize).all(|x| long[3 * x] == color(x as u32) as u8), "24 bits");
    }

    #[test]
    fn only_the_lines_asked_for_are_read() {
        // Two lines from line 5 of a bitmap of 40 000 x 60 000 of one bit.
        let format = LineFormat { width: 40_000, bit_count: 32, palette: Vec::new(), masks: [0; 3] };
        let window = Window { top: 5, count: 2, top_down: false };
        let mut read = Vec::new();
        let source = |area: Rect, out: &mut [u32]| {
            assert_eq!((out.len(), out.len() <= tiles::TILE_PIXELS), (area.width(), true));
            read.push((area.top, area.left, area.right));
            true
        };
        let mut written = 0;
        let put = |at: u64, bytes: &[u8]| {
            assert_eq!(at, written);
            written += bytes.len() as u64;
            Ok(())
        };
        write_lines((40_000, 60_000), &window, &format, source, put).expect("written");
        let half = tiles::TILE_PIXELS as i32;
        assert_eq!(read, [(6, 0, half), (6, half, 40_000), (5, 0, half), (5, half, 40_000)], "the bottom one first");
        assert_eq!(written, 2 * 40_000 * 4);
        // The first error ends it: the caller's memory is not there.
        let failed = write_lines((40_000, 60_000), &window, &format, |_, _| true, |_, _| Err(NtStatus(0xC000_0005)));
        assert_eq!(failed, Err(NtStatus(0xC000_0005)));
        // A bitmap that cannot be read says so.
        let failed = write_lines((40_000, 60_000), &window, &format, |_, _| false, |_, _| Ok(()));
        assert_eq!(failed, Err(STATUS_NO_MEMORY));
    }

    /// Un BITMAPINFOHEADER de `width` × `height`, `bit_count` bits, suivi de
    /// la table `palette` (RGBQUAD).
    fn info(width: i32, height: i32, bit_count: u16, palette: &[ColorRef]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&40u32.to_le_bytes());
        bytes.extend_from_slice(&width.to_le_bytes());
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&bit_count.to_le_bytes());
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&(palette.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        for color in palette {
            let (r, g, b) = color.components();
            bytes.extend_from_slice(&[b, g, r, 0]);
        }
        bytes
    }

    const BLACK: ColorRef = ColorRef::rgb(0, 0, 0);
    const WHITE: ColorRef = ColorRef::rgb(255, 255, 255);

    #[test]
    fn a_monochrome_dib_reads_from_the_bottom_line_up() {
        let format = DibFormat::parse(&info(3, 2, 1, &[BLACK, WHITE]), DIB_RGB_COLORS).expect("valid");
        assert_eq!((format.width, format.height, format.bottom_up, format.stride()), (3, 2, true, 4));
        // The bottom line first in memory: 1 0 1, then the top one: 0 1 0.
        let bits = [0b1010_0000, 0, 0, 0, 0b0100_0000, 0, 0, 0];
        let dib = read(&format, &bits).expect("enough bits");
        assert_eq!([dib.pixel(0, 0), dib.pixel(1, 0), dib.pixel(2, 0)], [Some(BLACK), Some(WHITE), Some(BLACK)]);
        assert_eq!([dib.pixel(0, 1), dib.pixel(1, 1), dib.pixel(2, 1)], [Some(WHITE), Some(BLACK), Some(WHITE)]);
        assert_eq!(dib.pixel(3, 0), None);
        assert_eq!(read(&format, &bits[..7]), None, "a line short");
    }

    #[test]
    fn palettes_and_direct_colors() {
        let red = ColorRef::rgb(255, 0, 0);
        let format = DibFormat::parse(&info(2, -1, 4, &[BLACK, red]), DIB_RGB_COLORS).expect("valid");
        assert!(!format.bottom_up);
        assert_eq!(read(&format, &[0x10, 0, 0, 0]).and_then(|dib| dib.pixel(0, 0)), Some(red));
        let format = DibFormat::parse(&info(2, -1, 4, &[BLACK, red]), DIB_RGB_COLORS).expect("valid");
        let past = read(&format, &[0x21, 0, 0, 0]).expect("a table shorter than the indices");
        assert_eq!((past.pixel(0, 0), past.pixel(1, 0)), (Some(BLACK), Some(red)), "black past the table");
        let format = DibFormat::parse(&info(1, 1, 24, &[]), DIB_RGB_COLORS).expect("valid");
        assert_eq!(
            read(&format, &[0x30, 0x20, 0x10, 0]).and_then(|dib| dib.pixel(0, 0)),
            Some(ColorRef::rgb(0x10, 0x20, 0x30))
        );
        let format = DibFormat::parse(&info(1, 1, 32, &[]), DIB_RGB_COLORS).expect("valid");
        assert_eq!(read(&format, &[1, 2, 3, 0xFF]).and_then(|dib| dib.pixel(0, 0)), Some(ColorRef::rgb(3, 2, 1)));
        let format = DibFormat::parse(&info(1, 1, 16, &[]), DIB_RGB_COLORS).expect("valid");
        assert_eq!(read(&format, &[0x00, 0x7C, 0, 0]).and_then(|dib| dib.pixel(0, 0)), Some(red), "5-5-5");
        let gray: Vec<ColorRef> = (0..=255).map(|level| ColorRef::rgb(level, level, level)).collect();
        let mut full = info(1, 1, 8, &gray);
        full[32..36].copy_from_slice(&0u32.to_le_bytes()); // biClrUsed 0: the full table.
        let format = DibFormat::parse(&full, DIB_RGB_COLORS).expect("a full table implied");
        assert_eq!((format.palette.len(), format.palette[200]), (256, ColorRef::rgb(200, 200, 200)));
        assert_eq!(DibFormat::parse(&info(1, 1, 8, &[]), DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER), "no table");
    }

    #[test]
    fn a_core_header_has_triples() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&12u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0xFF, 0xFF, 0xFF]);
        let format = DibFormat::parse(&bytes, DIB_RGB_COLORS).expect("valid");
        assert_eq!(format.palette, [BLACK, WHITE]);
    }

    #[test]
    fn bitfields_give_their_masks() {
        // A V4 header (108 bytes), 32 bits, BI_BITFIELDS: the masks at 40.
        let mut v4 = info(1, 1, 32, &[]);
        v4[0..4].copy_from_slice(&108u32.to_le_bytes());
        v4[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        v4.resize(108, 0);
        for (at, mask) in [(40, 0x00FF_0000u32), (44, 0x0000_FF00), (48, 0x0000_00FF), (52, 0xFF00_0000)] {
            v4[at..at + 4].copy_from_slice(&mask.to_le_bytes());
        }
        let format = DibFormat::parse(&v4, DIB_RGB_COLORS).expect("a V4 header with its masks");
        assert_eq!(format.masks, Some([0x00FF_0000, 0x0000_FF00, 0x0000_00FF]));
        assert_eq!(
            read(&format, &[0x30, 0x20, 0x10, 0x80]).and_then(|dib| dib.pixel(0, 0)),
            Some(ColorRef::rgb(0x10, 0x20, 0x30))
        );
        // A BITMAPINFOHEADER followed by 5-6-5 masks, 16 bits.
        let mut rgb565 = info(1, 1, 16, &[]);
        rgb565[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        for mask in [0xF800u32, 0x07E0, 0x001F] {
            rgb565.extend_from_slice(&mask.to_le_bytes());
        }
        let format = DibFormat::parse(&rgb565, DIB_RGB_COLORS).expect("three masks after the header");
        let green = read(&format, &[0xE0, 0x07, 0, 0]).and_then(|dib| dib.pixel(0, 0));
        assert_eq!(green, Some(ColorRef::rgb(0, 255, 0)), "six bits of green");
        assert_eq!(DibFormat::parse(&rgb565[..48], DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER), "a mask short");
        let mut indexed = info(1, 1, 8, &[BLACK]);
        indexed[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        assert_eq!(DibFormat::parse(&indexed, DIB_RGB_COLORS), Err(ERROR_CALL_NOT_IMPLEMENTED), "8 bits: no masks");
    }

    #[test]
    fn what_the_engine_refuses() {
        assert_eq!(DibFormat::parse(&info(0, 1, 32, &[]), DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(DibFormat::parse(&info(1, 1, 7, &[]), DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(DibFormat::parse(&info(1, 1, 32, &[])[..39], DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(DibFormat::parse(&info(1, 1, 1, &[BLACK]), DIB_RGB_COLORS).map(|f| f.palette.len()), Ok(1));
        let short = info(1, 1, 1, &[BLACK, WHITE]);
        let mut cut = short.clone();
        cut.truncate(short.len() - 1);
        assert_eq!(DibFormat::parse(&cut, DIB_RGB_COLORS), Err(ERROR_INVALID_PARAMETER), "the table does not fit");
        assert_eq!(DibFormat::parse(&info(1, 1, 32, &[]), abi::gdi::DIB_PAL_COLORS), Err(ERROR_CALL_NOT_IMPLEMENTED));
    }

    #[test]
    fn stretching_takes_the_nearest_source_pixel() {
        // Twice as wide: each source column twice.
        assert_eq!((0..4).map(|x| source_of(x, 4, 0, 2)).collect::<Vec<_>>(), [0, 0, 1, 1]);
        // Half as wide: every other column.
        assert_eq!((0..2).map(|x| source_of(x, 2, 10, 4)).collect::<Vec<_>>(), [10, 12]);
        assert_eq!(source_of(31, 32, 0, 32), 31, "the same size: the same pixel");
    }

    #[test]
    fn get_dibits_counts_its_lines_from_the_bottom() {
        assert_eq!(scan_window(16, 16, 0, 16), Some((0, 16)), "all of it");
        assert_eq!(scan_window(16, 16, 0, 100), Some((0, 16)), "no more lines than the DIB");
        assert_eq!(scan_window(16, 16, 4, 2), Some((10, 2)), "the 5th and 6th from the bottom");
        assert_eq!(scan_window(32, 16, 0, 16), Some((0, 16)), "a lower DIB: the bitmap's top half, as ReactOS");
        assert_eq!(scan_window(16, 16, 16, 1), None, "past the DIB");
    }

    #[test]
    fn get_dibits_encodes_one_and_thirty_two_bits() {
        // 2 x 2, top row white then red, bottom row black then gray; the high
        // byte of the red pixel is its alpha.
        let (white, red, black, gray) = (0x00FF_FFFF, 0x80FF_0000, 0, 0x0040_4040);
        let pixels = [white, red, black, gray];
        let bottom_up = encode_lines(&pixels, (2, 2), 0, 2, (2, 32, &[], [0; 3]), false);
        assert_eq!(bottom_up.len(), 16);
        assert_eq!(&bottom_up[..8], &[0, 0, 0, 0, 0x40, 0x40, 0x40, 0], "the bottom line first");
        assert_eq!(&bottom_up[8..], &[0xFF, 0xFF, 0xFF, 0, 0, 0, 0xFF, 0x80], "BGRA, the alpha kept");
        let top_down = encode_lines(&pixels, (2, 2), 0, 2, (2, 32, &[], [0; 3]), true);
        assert_eq!(&top_down[..8], &bottom_up[8..], "the top line first");
        let mono = encode_lines(&pixels, (2, 2), 0, 2, (2, 1, &default_palette(1), [0; 3]), false);
        assert_eq!(mono, [0b0000_0000, 0, 0, 0, 0b1000_0000, 0, 0, 0], "white is 1; lines of 4 bytes");
        let wider = encode_lines(&pixels, (2, 2), 0, 1, (3, 32, &[], [0; 3]), true);
        assert_eq!(wider.len(), 12);
        assert_eq!(&wider[8..], &[0, 0, 0, 0], "past the bitmap's width: zeros");
        let above = encode_lines(&pixels, (2, 2), -1, 2, (2, 32, &[], [0; 3]), true);
        assert_eq!(&above[..8], &[0; 8], "above the bitmap: zeros");
        assert_eq!(&above[8..12], &[0xFF, 0xFF, 0xFF, 0]);
        assert!(encodes(1) && encodes(4) && encodes(8) && encodes(16) && encodes(24) && encodes(32));
        assert!(!encodes(2) && !encodes(15));
        // 24 bits: BGR, no alpha, each line padded to 32 bits.
        let three = encode_lines(&pixels, (2, 2), 0, 2, (2, 24, &[], [0; 3]), false);
        assert_eq!(three.len(), 16);
        assert_eq!(&three[..8], &[0, 0, 0, 0x40, 0x40, 0x40, 0, 0], "the bottom line first, padded");
        assert_eq!(&three[8..], &[0xFF, 0xFF, 0xFF, 0, 0, 0xFF, 0, 0], "BGR, the alpha dropped");
        // 4 bits: the index of the nearest colour of the table, two a byte.
        let vga = default_palette(4);
        let four = encode_lines(&pixels, (2, 2), 0, 2, (2, 4, &vga, [0; 3]), true);
        assert_eq!(
            four,
            [0xF9, 0, 0, 0, 0x00, 0, 0, 0],
            "white 15 and red 9; black, and 40 40 40 as near black as gray: the first, 0"
        );
        let eight = encode_lines(&pixels, (2, 2), 0, 1, (2, 8, &default_palette(8), [0; 3]), true);
        assert_eq!(&eight[..2], &[225, 190], "white and red: the cube's, before the fixed colours at the end");
        assert_eq!((dib_stride(16, 1), dib_stride(33, 1), dib_stride(3, 32)), (4, 8, 12));
    }

    #[test]
    fn get_dibits_encodes_sixteen_bits_under_its_masks() {
        use super::super::surface::{RGB555_MASKS, RGB565_MASKS};
        // 3 x 1: white, red with an alpha, gray 40 40 40; a line of 6 bytes,
        // padded to 8.
        let pixels = [0x00FF_FFFF, 0x80FF_0000, 0x0040_4040];
        let rgb = encode_lines(&pixels, (3, 1), 0, 1, (3, 16, &[], RGB555_MASKS), false);
        assert_eq!(rgb, [0xFF, 0x7F, 0x00, 0x7C, 0x08, 0x21, 0, 0], "5-5-5: 0x7FFF, 0x7C00, 0x2108");
        let fields = encode_lines(&pixels, (3, 1), 0, 1, (3, 16, &[], RGB565_MASKS), false);
        assert_eq!(fields, [0xFF, 0xFF, 0x00, 0xF8, 0x08, 0x42, 0, 0], "5-6-5: 0xFFFF, 0xF800, 0x4208");
    }

    #[test]
    fn a_one_bit_dib_takes_the_index_of_its_table() {
        // A 1-bit DIB section whose table is white then black: GetDIBits
        // gives its table back, the bits are indexes in it.
        let (white, black) = (0x00FF_FFFF, 0);
        let inverted = [ColorRef::rgb(255, 255, 255), ColorRef::rgb(0, 0, 0)];
        let bits = encode_lines(&[white, black], (2, 1), 0, 1, (2, 1, &inverted, [0; 3]), true);
        assert_eq!(bits, [0b0100_0000, 0, 0, 0], "white is index 0, black index 1");
        let bits = encode_lines(&[white, black], (2, 1), 0, 1, (2, 1, &default_palette(1), [0; 3]), true);
        assert_eq!(bits, [0b1000_0000, 0, 0, 0], "black then white: white is 1");
    }

    #[test]
    fn a_dib_of_32_bits_keeps_its_alpha() {
        let format = DibFormat::parse(&info(2, -1, 32, &[]), DIB_RGB_COLORS).expect("valid");
        let dib = read(&format, &[1, 2, 3, 0x80, 4, 5, 6, 0xFF]).expect("one line");
        assert_eq!((dib.alpha(0, 0), dib.alpha(1, 0)), (0x80, 0xFF));
        assert_eq!(dib.pixel(0, 0), Some(ColorRef::rgb(3, 2, 1)));
        let format = DibFormat::parse(&info(1, 1, 24, &[]), DIB_RGB_COLORS).expect("valid");
        assert_eq!(read(&format, &[1, 2, 3, 0]).map(|dib| dib.alpha(0, 0)), Some(0), "24 bits: no alpha");
    }

    /// Une DIB de 32 bits de `width` × |`height`| pixels, tous différents,
    /// leur alpha compris (descendante si `height` est négative), avec les
    /// masques de BI_RGB si `bitfields`.
    fn bgra_dib(width: i32, height: i32, bitfields: bool) -> (DibFormat, Vec<u8>) {
        let mut header = info(width, height, 32, &[]);
        if bitfields {
            header[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
            for mask in super::super::surface::RGB_MASKS {
                header.extend_from_slice(&mask.to_le_bytes());
            }
        }
        let format = DibFormat::parse(&header, DIB_RGB_COLORS).expect("valid");
        let bits = (0..format.bits_size()).map(|at| (at * 37 + 11) as u8).collect();
        (format, bits)
    }

    #[test]
    fn only_a_dib_of_32_bits_without_masks_gives_its_words() {
        for (height, bitfields) in [(-5, false), (5, false), (5, true)] {
            let (format, bits) = bgra_dib(7, height, bitfields);
            let dib = read(&format, &bits).expect("enough bits");
            for y in 0..5 {
                // The bottom line first in memory, unless the height is negative.
                let line = if height < 0 { y } else { 4 - y } as usize * 28;
                assert_eq!(dib.bgra_line(y), Some(&bits[line..line + 28]), "line {y} of a DIB of height {height}");
                for x in 0..7 {
                    let p = &bits[line + 4 * x as usize..][..4];
                    assert_eq!(dib.pixel(x, y), Some(ColorRef::rgb(p[2], p[1], p[0])), "({x}, {y})");
                    assert_eq!(dib.alpha(x, y), p[3], "the alpha of ({x}, {y})");
                }
            }
            assert_eq!((dib.bgra_line(5), dib.pixel(0, 5), dib.pixel(7, 0)), (None, None, None), "outside");
            assert_eq!((dib.alpha(0, 5), dib.alpha(7, 0)), (0, 0));
            assert_eq!(Dib::from_bits(&format, bits[..bits.len() - 1].to_vec()), None, "a byte short");
        }
        // Another depth is read in colours.
        let format = DibFormat::parse(&info(1, 1, 24, &[]), DIB_RGB_COLORS).expect("valid");
        let dib = Dib::from_bits(&format, alloc::vec![0x30, 0x20, 0x10, 0]).expect("one line");
        assert_eq!((dib.pixel(0, 0), dib.bgra_line(0)), (Some(ColorRef::rgb(0x10, 0x20, 0x30)), None));
    }

    /// The DIB `bits` painted by each path on a
    /// surface of `size` pixels (`stride` a line) filled with a pattern;
    /// gives what each left, the stretched path's first.
    fn paint_both(
        (size, stride, layout, bottom_up): ((u32, u32), u32, PixelLayout, bool),
        clip: &[Rect],
        placement: &Placement,
        (format, bits): &(DibFormat, Vec<u8>),
    ) -> (Vec<u32>, Vec<u32>) {
        let dib = read(format, bits).expect("enough bits");
        let length = (stride * size.1) as usize;
        let pattern: Vec<u32> = (0..length as u32).map(|at| 0x5A00_0000 | at).collect();
        let mut stretched = pattern.clone();
        let mut direct = pattern;
        let surface = |pixels| {
            let bitmap = Bitmap::new(pixels, size.0, size.1, stride, layout).expect("a surface");
            if bottom_up {
                bitmap.bottom_up()
            } else {
                bitmap
            }
        };
        paint_stretched(&mut surface(&mut stretched), clip, placement, &dib);
        assert!(paint_direct(&mut surface(&mut direct), clip, placement, &dib), "the direct path: {placement:?}");
        (stretched, direct)
    }

    #[test]
    fn the_direct_path_paints_the_pixels_of_the_stretched_one() {
        // A DIB of 7 x 5 on a surface of 12 x 9 (13 pixels a line).
        let full = |left: i32, top: i32| [Rect::new(left, top, left + 7, top + 5)];
        // The destination's corner, the source's, and the parts of the region.
        type Case<'a> = ((i32, i32), (i32, i32), &'a [Rect]);
        let cases: [Case<'_>; 6] = [
            // All of it, inside the surface.
            ((3, 2), (0, 0), &full(3, 2)),
            // Two parts of the region, one past the surface's right edge.
            ((6, 1), (0, 0), &[Rect::new(6, 1, 13, 3), Rect::new(8, 4, 13, 6)]),
            // Past the top left corner of the surface.
            ((-2, -3), (0, 0), &full(-2, -3)),
            // A source window past the DIB's right and bottom edges.
            ((1, 1), (2, 3), &full(1, 1)),
            // Before its left and top edges.
            ((4, 3), (-3, -2), &full(4, 3)),
            // Past the surface's bottom edge, a part off it entirely.
            ((2, 6), (1, 0), &[Rect::new(2, 6, 9, 11), Rect::new(-9, -9, -2, -4)]),
        ];
        let mut painted = 0;
        for (height, bitfields) in [(-5, false), (5, false), (-5, true)] {
            let dib = bgra_dib(7, height, bitfields);
            for ((left, top), (x_src, y_src), clip) in cases {
                for keep_alpha in [false, true] {
                    for layout in [PixelLayout::Bgrx, PixelLayout::Rgbx] {
                        for bottom_up in [false, true] {
                            let placement = Placement {
                                dst: (left, top, 7, 5),
                                src: (x_src, y_src, 7, 5),
                                monochrome: false,
                                keep_alpha,
                            };
                            let (stretched, direct) =
                                paint_both(((12, 9), 13, layout, bottom_up), clip, &placement, &dib);
                            assert_eq!(direct, stretched, "{placement:?}, {layout:?}, bottom-up surface {bottom_up}");
                            painted += stretched.iter().filter(|&&pixel| pixel >> 24 != 0x5A).count();
                        }
                    }
                }
            }
        }
        assert!(painted > 1000, "the cases paint something: {painted} pixels");
    }

    #[test]
    fn the_direct_path_copies_words() {
        // Two pixels, top-down: B G R A each.
        let header = info(2, -1, 32, &[]);
        let format = DibFormat::parse(&header, DIB_RGB_COLORS).expect("valid");
        let dib = (format, alloc::vec![1, 2, 3, 0x80, 4, 5, 6, 0xFF]);
        let placement = Placement { dst: (0, 0, 2, 1), src: (0, 0, 2, 1), monochrome: false, keep_alpha: true };
        let all = [Rect::new(0, 0, 2, 1)];
        let (_, direct) = paint_both(((2, 1), 2, PixelLayout::Bgrx, false), &all, &placement, &dib);
        assert_eq!(direct, [0x8003_0201, 0xFF06_0504], "the words as they are");
        let placement = Placement { keep_alpha: false, ..placement };
        let (_, direct) = paint_both(((2, 1), 2, PixelLayout::Bgrx, false), &all, &placement, &dib);
        assert_eq!(direct, [0x0003_0201, 0x0006_0504], "no alpha but on a surface of 32 bits");
        let (_, direct) = paint_both(((2, 1), 2, PixelLayout::Rgbx, false), &all, &placement, &dib);
        assert_eq!(direct, [0x0001_0203, 0x0004_0506], "red first");
    }

    #[test]
    fn the_direct_path_declines_what_it_does_not_copy() {
        let (format, bits) = bgra_dib(4, -4, false);
        let kept = read(&format, &bits).expect("enough bits");
        let format = DibFormat::parse(&info(4, -4, 24, &[]), DIB_RGB_COLORS).expect("valid");
        let decoded = read(&format, &[0x55; 48]).expect("enough bits");
        let one_to_one = Placement { dst: (0, 0, 4, 4), src: (0, 0, 4, 4), monochrome: false, keep_alpha: false };
        let all = [Rect::new(0, 0, 4, 4)];
        let mut pixels = alloc::vec![0u32; 16];
        let mut surface = Bitmap::new(&mut pixels, 4, 4, 4, PixelLayout::Bgrx).expect("a surface");
        let wider = Placement { dst: (0, 0, 8, 4), ..one_to_one };
        let monochrome = Placement { monochrome: true, ..one_to_one };
        assert!(!paint_direct(&mut surface, &all, &wider, &kept), "stretched");
        assert!(!paint_direct(&mut surface, &all, &monochrome, &kept), "on a monochrome bitmap");
        assert!(!paint_direct(&mut surface, &all, &one_to_one, &decoded), "a DIB read in colours");
        assert_eq!(pixels, [0; 16], "nothing painted");
        // Monochrome, through `paint`: black or white, as before.
        let mut pixels = alloc::vec![0u32; 16];
        let mut surface = Bitmap::new(&mut pixels, 4, 4, 4, PixelLayout::Bgrx).expect("a surface");
        paint(&mut surface, &all, &monochrome, &kept);
        assert!(pixels.iter().all(|&pixel| pixel == 0 || pixel == 0x00FF_FFFF), "black or white: {pixels:x?}");
        assert!(pixels.contains(&0) && pixels.contains(&0x00FF_FFFF), "both");
    }

    /// Ce que SetDIBitsToDevice peint d'une DIB de `width` × |`height`|
    /// pixels dont l'appelant donne `given` lignes, sur une surface de 4 × 8 :
    /// chaque pixel de la DIB vaut `ligne * 16 + colonne + 1`, `ligne` étant
    /// sa place dans le tampon ; 0 là où rien n'est peint.
    fn to_device(call: &ToDevice, (width, height): (i32, i32), given: u32) -> [[u32; 4]; 8] {
        let format = DibFormat::parse(&info(width, height, 32, &[]), DIB_RGB_COLORS).expect("valid");
        let bits = (0..given).flat_map(|line| (0..width as u32).flat_map(move |x| (line * 16 + x + 1).to_le_bytes()));
        let block = DibFormat { height: given, ..format.clone() };
        let dib = Dib::from_bits(&block, bits.collect()).expect("the lines given");
        let mut pixels = [0u32; 32];
        if let Some(ToDevicePlacement { corner, source, size }) = call.placement(&format, given) {
            let placement = Placement {
                dst: (corner.0, corner.1, size.0, size.1),
                src: (source.0, source.1, size.0, size.1),
                monochrome: false,
                keep_alpha: false,
            };
            let clip = Rect::new(corner.0, corner.1, corner.0 + size.0, corner.1 + size.1);
            let mut surface = Bitmap::new(&mut pixels, 4, 8, 4, PixelLayout::Bgrx).expect("a surface");
            paint(&mut surface, &[clip], &placement, &dib);
        }
        core::array::from_fn(|y| core::array::from_fn(|x| pixels[4 * y + x]))
    }

    /// Les lignes du tampon que chaque ligne de la surface montre ([`to_device`],
    /// première colonne) ; `None` là où rien n'est peint.
    fn lines_shown(call: &ToDevice, size: (i32, i32), given: u32) -> [Option<u32>; 8] {
        to_device(call, size, given).map(|row| row[0].checked_sub(1).map(|value| value / 16))
    }

    /// Un appel d'une DIB large d'un pixel, à la colonne 0.
    const fn call(y: i32, height: u32, y_src: i32, start: u32, lines: u32) -> ToDevice {
        ToDevice { dst: (0, y), extent: (1, height), src: (0, y_src), start, lines }
    }

    #[test]
    fn set_dibits_to_device_shows_a_whole_image() {
        // The call of a SwapBuffers: every line of the image, 1:1.
        let whole = call(0, 8, 0, 0, 8);
        let from_the_bottom = [7, 6, 5, 4, 3, 2, 1, 0].map(Some);
        assert_eq!(lines_shown(&whole, (1, 8), 8), from_the_bottom, "bottom-up: the first line is the bottom one");
        assert_eq!(lines_shown(&whole, (1, -8), 8), [0, 1, 2, 3, 4, 5, 6, 7].map(Some), "top-down");
        let n = None;
        let lower = call(3, 2, 0, 0, 2);
        assert_eq!(lines_shown(&lower, (1, 2), 2), [n, n, n, Some(1), Some(0), n, n, n], "at its place");
    }

    #[test]
    fn set_dibits_to_device_puts_a_band_at_its_scan() {
        let n = None;
        // An image of 8 lines in two bands: the scans count from the bottom,
        // whatever the order of the lines. The upper band, scans 5 to 7:
        let upper = call(0, 8, 0, 5, 3);
        assert_eq!(lines_shown(&upper, (1, 8), 3), [Some(2), Some(1), Some(0), n, n, n, n, n]);
        assert_eq!(lines_shown(&upper, (1, -8), 3), [Some(0), Some(1), Some(2), n, n, n, n, n]);
        // The lower one, scans 0 to 4.
        let lower = call(0, 8, 0, 0, 5);
        assert_eq!(lines_shown(&lower, (1, 8), 5), [n, n, n, Some(4), Some(3), Some(2), Some(1), Some(0)]);
        assert_eq!(lines_shown(&lower, (1, -8), 5), [n, n, n, Some(0), Some(1), Some(2), Some(3), Some(4)]);
    }

    #[test]
    fn set_dibits_to_device_shows_a_part_of_the_image() {
        let n = None;
        // SetDIBitsToDevice(0, 4, 1, 3, 0, 2, 0, 8) of 8 lines, bottom-up:
        // scans 2 to 4. gdi32 gives the 5 lines from the bottom up to there,
        // and keeps ySrc.
        let kept = call(4, 3, 2, 0, 5);
        assert_eq!(lines_shown(&kept, (1, 8), 5), [n, n, n, n, Some(4), Some(3), Some(2), n]);
        // The same at y = 0: gdi32 puts 0 for ySrc, which it has added to
        // the count of lines (3 + 2).
        let zeroed = call(0, 3, 0, 0, 5);
        assert_eq!(lines_shown(&zeroed, (1, 8), 5), [Some(4), Some(3), Some(2), n, n, n, n, n]);
        // Top-down, gdi32 gives all the lines: scan 4 is the line 3.
        assert_eq!(lines_shown(&kept, (1, -8), 8), [n, n, n, n, Some(3), Some(4), Some(5), n]);
        assert_eq!(lines_shown(&zeroed, (1, -8), 8), [Some(3), Some(4), Some(5), n, n, n, n, n]);
        // The bottom of the image, ySrc = 0: the count is the height's.
        let bottom = call(0, 3, 0, 0, 3);
        assert_eq!(lines_shown(&bottom, (1, 8), 3), [Some(2), Some(1), Some(0), n, n, n, n, n]);
        assert_eq!(lines_shown(&bottom, (1, -8), 8), [Some(5), Some(6), Some(7), n, n, n, n, n]);
    }

    #[test]
    fn set_dibits_to_device_past_the_edges() {
        let n = None;
        // Above the surface (y = -2): gdi32 gives every line, ySrc kept.
        let above = call(-2, 8, 0, 0, 8);
        assert_eq!(lines_shown(&above, (1, 8), 8), [Some(5), Some(4), Some(3), Some(2), Some(1), Some(0), n, n]);
        let part = call(-1, 4, 2, 0, 8);
        assert_eq!(lines_shown(&part, (1, 8), 8), [Some(4), Some(3), Some(2), n, n, n, n, n], "scans 5 to 2");
        // A rectangle higher than the image shows it at its bottom, and no
        // line past the image even if the buffer has some (with bit fields,
        // gdi32 gives 8 lines of an image of 5).
        assert_eq!(
            lines_shown(&call(0, 8, 0, 0, 8), (1, 5), 8),
            [n, n, n, Some(4), Some(3), Some(2), Some(1), Some(0)]
        );
        // Below the image (ySrc = -2): the first scans are none of its own.
        assert_eq!(lines_shown(&call(0, 5, -2, 0, 3), (1, 8), 3), [Some(2), Some(1), Some(0), n, n, n, n, n]);
        // Columns: from xSrc, none before the first or past the last.
        let columns = |x, width, x_src| {
            let call = ToDevice { dst: (x, 0), extent: (width, 1), src: (x_src, 0), start: 0, lines: 1 };
            to_device(&call, (3, 1), 1)[0]
        };
        assert_eq!(columns(0, 3, 0), [1, 2, 3, 0]);
        assert_eq!(columns(0, 4, 1), [2, 3, 0, 0], "from the second");
        assert_eq!(columns(1, 2, 0), [0, 1, 2, 0], "two of them");
        assert_eq!(columns(0, 4, -1), [0, 1, 2, 3], "one to the right");
        assert_eq!(columns(-1, 3, 0), [2, 3, 0, 0], "one off the surface");
    }

    #[test]
    fn set_dibits_to_device_takes_any_number() {
        let image = DibFormat::parse(&info(4, 8, 32, &[]), DIB_RGB_COLORS).expect("valid");
        let top_down = DibFormat { bottom_up: false, ..image.clone() };
        let numbers = [i32::MIN, -1, 0, 1, i32::MAX];
        let counts = [0, 1, 8, i32::MAX as u32, u32::MAX];
        let mut visible = 0;
        for format in [&image, &top_down] {
            for (at, &y) in numbers.iter().enumerate() {
                let x = numbers[(at + 2) % numbers.len()];
                for y_src in numbers {
                    for height in counts {
                        for start in counts {
                            for lines in counts {
                                let call = ToDevice {
                                    dst: (x, y),
                                    extent: (height, height),
                                    src: (y_src, y_src),
                                    start,
                                    lines,
                                };
                                for given in [1, 8, MAX_SIDE] {
                                    let Some(placement) = call.placement(format, given) else { continue };
                                    visible += 1;
                                    let (left, top) = placement.source;
                                    let (width, height) = placement.size;
                                    assert!(left >= 0 && width > 0 && left + width <= 4, "{call:?}: {placement:?}");
                                    assert!(top >= 0 && height > 0, "{call:?}: {placement:?}");
                                    assert!((top + height) as u32 <= given, "{call:?}: {placement:?}");
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(visible > 100, "some of them show lines: {visible}");
    }

    #[test]
    fn set_dibits_to_device_gives_the_lines_set() {
        let format = |height| DibFormat::parse(&info(1, height, 32, &[]), DIB_RGB_COLORS).expect("valid");
        assert_eq!(call(0, 8, 0, 0, 8).lines_set(&format(8), 8), 8);
        assert_eq!(call(0, 8, 0, 5, 3).lines_set(&format(8), 3), 3, "a band");
        assert_eq!(call(4, 3, 2, 0, 7).lines_set(&format(8), 5), 5, "those given, not the count gdi32 enlarged");
        assert_eq!(call(0, 8, 0, 0, 8).lines_set(&format(5), 8), 5, "no more than the image has");
        assert_eq!(call(0, 8, 0, 1, 12).lines_set(&format(-8), 12), 12, "top-down: as given");
        assert_eq!(call(0, 8, 0, 8, 1).lines_set(&format(8), 1), 0, "from past the image");
        assert_eq!(call(0, 8, 0, 8, 1).lines_set(&format(-8), 1), 0);
        assert_eq!(call(0, 8, 0, 0, 0).lines_set(&format(8), 8), 0, "no line asked for");
        assert_eq!(call(0, 8, 0, 0, 8).lines_set(&format(8), 0), 0, "none given");
        // The lines given are those the buffer holds whole.
        assert_eq!([0, 3, 4, 31, 32, 400].map(|size| format(8).lines_in(size)), [0, 0, 1, 7, 8, 100]);
        assert_eq!(format(8).lines_in(usize::MAX), MAX_SIDE);
    }

    #[test]
    fn create_dibitmap_chooses_monochrome_as_reactos() {
        let mono_table = DibFormat::parse(&info(1, 1, 1, &[BLACK, WHITE]), DIB_RGB_COLORS).unwrap();
        let other_table = DibFormat::parse(&info(1, 1, 1, &[WHITE, BLACK]), DIB_RGB_COLORS).unwrap();
        let colors = DibFormat::parse(&info(1, 1, 32, &[]), DIB_RGB_COLORS).unwrap();
        assert!(dibitmap_is_monochrome(Some(&mono_table), CBM_INIT, DIB_RGB_COLORS, false), "black then white");
        assert!(!dibitmap_is_monochrome(Some(&other_table), CBM_INIT, DIB_RGB_COLORS, false), "white then black");
        assert!(dibitmap_is_monochrome(Some(&other_table), 0, DIB_RGB_COLORS, false), "one bit, no CBM_INIT");
        assert!(!dibitmap_is_monochrome(Some(&colors), CBM_CREATDIB, DIB_RGB_COLORS, true), "the DIB's format");
        assert!(dibitmap_is_monochrome(Some(&colors), CBM_INIT, DIB_RGB_COLORS, true), "the DC's: monochrome");
        assert!(!dibitmap_is_monochrome(None, 0, DIB_RGB_COLORS, false), "the screen's");
    }

    #[test]
    fn the_default_tables() {
        assert_eq!(default_palette(1), [BLACK, WHITE]);
        let vga = default_palette(4);
        assert_eq!(vga.len(), 16);
        assert_eq!(
            [vga[7], vga[8], vga[9], vga[15]],
            [ColorRef::rgb(0xC0, 0xC0, 0xC0), ColorRef::rgb(0x80, 0x80, 0x80), ColorRef::rgb(255, 0, 0), WHITE],
            "silver, then gray: the VGA order"
        );
        let table = default_palette(8);
        assert_eq!(table.len(), 256);
        assert_eq!(table[10], BLACK, "the cube starts black");
        assert_eq!(table[10 + 215], WHITE, "and ends white");
        assert_eq!(table[10 + 36], ColorRef::rgb(0x33, 0, 0), "red 1 of 5");
        assert_eq!((table[246], table[255]), (ColorRef::rgb(0xFF, 0xFB, 0xF0), WHITE));
        assert!(default_palette(32).is_empty());
    }

    #[test]
    fn colors_become_black_or_white_on_a_monochrome_bitmap() {
        assert_eq!(to_monochrome(ColorRef::rgb(200, 200, 200)), WHITE);
        assert_eq!(to_monochrome(ColorRef::rgb(0, 0, 255)), BLACK);
        assert_eq!(to_monochrome(ColorRef::rgb(128, 128, 128)), WHITE, "the middle goes to white");
    }
}
