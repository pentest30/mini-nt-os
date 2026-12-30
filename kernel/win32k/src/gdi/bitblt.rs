//! BitBlt (NtGdiBitBlt, NtGdiMaskBlt de `bitblt.c` dans ReactOS, comme
//! spécification) : un rectangle d'un DC reçoit celui d'un autre (ou du
//! même), combiné à ce qu'il a et au pinceau du DC par un ROP3.
//!
//! La destination est coupée là où son DC peint ; la source est lue dans la
//! surface de son DC (l'écran ou son bitmap), sans sa région : ce qui tombe
//! hors d'elle n'est pas écrit (IntEngBitBlt). Une étendue négative retourne
//! le rectangle de la destination et recule le point de la source d'autant :
//! BitBlt ne retourne pas l'image. Un ROP sans source est un PatBlt.
//!
//! Deux surfaces : les bitmaps se prennent avant l'écran, et deux bitmaps
//! dans l'ordre de leurs adresses, quand le moteur dessine sur leurs pixels
//! mêmes. S'il doit les décoder (1 à 24 bits) ou les convertir, la source se
//! lit et s'écrit par tuiles ([`blit_by_tiles`]), un verrou à la fois ; une
//! même surface copie en place
//! ([`Bitmap::blt_within`]), un rectangle de la région après l'autre dans
//! le sens du décalage ([`overlap_order`]) : aucun n'écrase la source d'un
//! suivant (ScrollDC, ScrollWindowEx sur une région découpée par des
//! fenêtres filles).
//!
//! Entre un bitmap monochrome et une surface en couleurs, les pixels se
//! convertissent comme EXLATEOBJ_vInitXlateFromDCs de ReactOS ([`Convert`]) :
//! d'une source monochrome, le noir donne la couleur du texte du DC de
//! destination et le blanc sa couleur de fond ; vers un bitmap monochrome, la
//! couleur de fond du DC source donne le blanc, toute autre le noir.
//! ImageList_AddMasked de `comctl32` en tire le masque d'une image (la
//! couleur de fond : celle que l'image tient pour transparente). Un ROP avec
//! une source porte sur les 32 bits d'un pixel, l'alpha compris.
//!
//! AlphaBlend ([`alpha_blend`], [`blend`]) : la source mélangée à la
//! destination par l'alpha constant et, avec AC_SRC_ALPHA, par celui de
//! chaque pixel, ses couleurs prémultipliées (DIB_32BPP_AlphaBlend) ; les
//! listes d'images de 32 bits de `comctl32` dessinent ainsi une image qui a
//! son alpha.
//!
//! StretchBlt ([`stretch_blt`]) : aux mêmes tailles, BitBlt ; sinon chaque
//! pixel de la destination prend celui de la source qui lui répond, le plus
//! proche (STRETCH_DELETESCANS, comme StretchDIBits), la source lue d'abord
//! dans un tampon ([`read_area`]) : une même surface ne s'écrase pas. Un
//! programme donne l'étendue qu'il veut : seul ce qui est sur la surface se
//! lit, et l'appel échoue si la mémoire ne le tient pas.
//!
//! Pas encore : MaskBlt avec un masque, les DC transformés, les motifs
//! autres que pleins, StretchBlt d'une étendue négative (l'image retournée).
//! CAPTUREBLT est ignoré : l'écran a toujours les images des fenêtres en
//! couches (`crate::layered`), c'est le même BitBlt.

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::gdi::rop::{CAPTUREBLT, NOMIRRORBITMAP};

use core::sync::atomic::{AtomicBool, Ordering};

use abi::winerror::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_NOT_ENOUGH_MEMORY};

use super::dc::{self, DcState};
use super::dib::{Bitmap, ColorRef, PixelLayout, Rect, SRCCOPY};
use super::dibits::source_of;
use super::surface::Surface;
use super::tiles::{self, Order};

/// Une étape de BitBlt : un rectangle de la destination, sur sa surface, et
/// le pixel de la source qui répond à son coin.
pub type Part = (Rect, (i32, i32));

/// ROP3 qui se sert du motif (ROP4_USES_PATTERN) : le résultat dépend de
/// P.
pub const fn uses_pattern(rop: u32) -> bool {
    let rop3 = (rop >> 16) & 0xFF;
    (rop3 >> 4) & 0x0F != rop3 & 0x0F
}

/// NtGdiMaskBlt, sans masque : la destination (`x`, `y`, `width`,
/// `height`) depuis l'origine `origin` de son DC, sur sa surface et bien
/// ordonnée, et le point de la source (`x_src`, `y_src`), depuis l'origine
/// `src_origin` du sien, qui répond à son coin.
pub fn geometry(
    (x, y, width, height): (i32, i32, i32, i32),
    origin: (i32, i32),
    (x_src, y_src): (i32, i32),
    src_origin: (i32, i32),
) -> (Rect, (i32, i32)) {
    let left = x.saturating_add(origin.0);
    let top = y.saturating_add(origin.1);
    let (right, bottom) = (left.saturating_add(width), top.saturating_add(height));
    let mut from = (x_src.saturating_add(src_origin.0), y_src.saturating_add(src_origin.1));
    // A negative extent does not flip: the source point moves back with it.
    if width < 0 {
        from.0 = from.0.saturating_add(width);
    }
    if height < 0 {
        from.1 = from.1.saturating_add(height);
    }
    let rect = Rect::new(left.min(right), top.min(bottom), left.max(right), top.max(bottom));
    (rect, from)
}

/// Les étapes de BitBlt de `rect` (de source `from`) dans les rectangles
/// `clip` où peint la destination.
pub fn parts(rect: Rect, from: (i32, i32), clip: &[Rect]) -> Vec<Part> {
    clip.iter()
        .map(|visible| visible.intersect(&rect))
        .filter(|part| !part.is_empty())
        .map(|part| (part, (from.0 + part.left - rect.left, from.1 + part.top - rect.top)))
        .collect()
}

/// Les étapes `parts` d'une copie dans une même surface, dans l'ordre où
/// aucune n'écrase la source d'une suivante : les bandes de la région
/// (rectangles de même haut) en partant du côté où va le décalage, et dans
/// une bande, les rectangles aussi. La source d'un rectangle est du côté
/// opposé au décalage : déjà lue quand on y écrit.
pub fn overlap_order(parts: &[Part]) -> Vec<Part> {
    let mut parts = parts.to_vec();
    let Some(&(rect, from)) = parts.first() else { return parts };
    let (dx, dy) = (rect.left - from.0, rect.top - from.1);
    parts.sort_by(|a, b| {
        let by_y = if dy > 0 { b.0.top.cmp(&a.0.top) } else { a.0.top.cmp(&b.0.top) };
        let by_x = if dx > 0 { b.0.left.cmp(&a.0.left) } else { a.0.left.cmp(&b.0.left) };
        by_y.then(by_x)
    });
    parts
}

/// La surface d'un DC.
#[derive(Clone)]
enum Target {
    Display,
    Bitmap(Arc<Surface>),
}

impl Target {
    fn of(state: &DcState) -> Self {
        match &state.bitmap {
            None => Self::Display,
            Some(selected) => Self::Bitmap(selected.surface.clone()),
        }
    }

    /// Son rectangle entier ; `None` sans pixels (le bitmap par défaut d'un
    /// DC en mémoire, ou pas d'écran).
    fn bounds(&self) -> Option<Rect> {
        match self {
            Self::Display => crate::display::mode().map(|mode| Rect::new(0, 0, mode.width as i32, mode.height as i32)),
            Self::Bitmap(surface) => surface.has_pixels().then(|| surface.bounds()),
        }
    }

    /// Le moteur dessine sur ses pixels mêmes.
    fn is_in_place(&self) -> bool {
        match self {
            Self::Display => true,
            Self::Bitmap(surface) => surface.is_in_place(),
        }
    }

    /// Dessine par `draw` ce qui tombe dans `area` ([`Surface::draw_in`]).
    fn draw_in(&self, area: Rect, draw: impl FnMut(&mut Bitmap<'_>)) -> bool {
        match self {
            Self::Display => crate::display::draw(draw),
            Self::Bitmap(surface) => surface.draw_in(area, draw),
        }
    }

    /// Les pixels de `area`, qui y est tout entière, dans `out`, ligne par
    /// ligne ; rend l'ordre de leurs octets.
    fn read(&self, area: Rect, out: &mut [u32]) -> Option<PixelLayout> {
        match self {
            Self::Display => {
                let mut layout = None;
                crate::display::draw(|screen| {
                    layout = Some(screen.layout());
                    for (y, row) in (area.top..area.bottom).zip(out.chunks_exact_mut(area.width())) {
                        for (x, pixel) in (area.left..area.right).zip(row) {
                            *pixel = screen.pixel(x as u32, y as u32).unwrap_or(0);
                        }
                    }
                });
                layout
            }
            Self::Bitmap(surface) => surface.read(area, out).then_some(PixelLayout::Bgrx),
        }
    }

    /// Un bitmap monochrome (l'écran ne l'est jamais).
    fn is_monochrome(&self) -> bool {
        matches!(self, Self::Bitmap(surface) if surface.is_monochrome())
    }
}

/// La conversion des pixels d'un BitBlt entre un bitmap monochrome et une
/// surface en couleurs (EXLATEOBJ_vInitialize de ReactOS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Convert {
    /// D'une source monochrome vers la couleur : le noir (0) donne `zero`
    /// (la couleur du texte du DC de destination), le blanc (1) `one` (sa
    /// couleur de fond) ; un gris, le plus proche des deux.
    MonoToColor { zero: ColorRef, one: ColorRef },
    /// De la couleur vers un bitmap monochrome : `background` (la couleur de
    /// fond du DC source) donne le blanc, toute autre couleur le noir.
    ColorToMono { background: ColorRef },
}

impl Convert {
    /// Celle d'une source monochrome ou non vers une destination monochrome
    /// ou non ; `None` sans changement de profondeur.
    pub fn between(
        (source_mono, dest_mono): (bool, bool),
        source_background: ColorRef,
        (dest_text, dest_background): (ColorRef, ColorRef),
    ) -> Option<Self> {
        match (source_mono, dest_mono) {
            (true, false) => Some(Self::MonoToColor { zero: dest_text, one: dest_background }),
            (false, true) => Some(Self::ColorToMono { background: source_background }),
            _ => None,
        }
    }

    /// Ce que devient la couleur `color` de la source.
    pub fn color(self, color: ColorRef) -> ColorRef {
        let rgb = |color: ColorRef| color.0 & 0x00FF_FFFF;
        match self {
            // A monochrome bitmap holds black or white, but text smoothed
            // on it leaves grays: the nearest of the two decides.
            Self::MonoToColor { zero, one } => {
                if super::dibits::to_monochrome(color) == ColorRef::rgb(255, 255, 255) {
                    one
                } else {
                    zero
                }
            }
            Self::ColorToMono { background } => {
                if rgb(color) == rgb(background) {
                    ColorRef::rgb(255, 255, 255)
                } else {
                    ColorRef::rgb(0, 0, 0)
                }
            }
        }
    }
}

/// La conversion d'un BitBlt de la surface de `source` vers celle de `dest`,
/// d'après leurs couleurs de texte et de fond (le noir et le blanc pour un
/// DC sans attributs lisibles).
fn conversion(source: &dc::Dc, dest: &dc::Dc, source_target: &Target, dest_target: &Target) -> Option<Convert> {
    let monochrome = (source_target.is_monochrome(), dest_target.is_monochrome());
    if monochrome.0 == monochrome.1 {
        return None;
    }
    let (black, white) = (ColorRef::rgb(0, 0, 0), ColorRef::rgb(255, 255, 255));
    let source_background = dc::text_attrs(source).map_or(white, |attrs| attrs.background);
    let dest_colors = dc::text_attrs(dest).map_or((black, white), |attrs| (attrs.color, attrs.background));
    Convert::between(monochrome, source_background, dest_colors)
}

/// Les étapes `parts` de BitBlt de `source` vers `dest` par `rop3`, une tuile
/// de la source après l'autre : lue, convertie par `convert` s'il le faut, puis
/// écrite sur la destination. Ce qui tombe hors de la source n'est pas écrit ;
/// dans une même surface, aucune tuile n'écrase la source d'une suivante.
/// `Err` : l'erreur de Win32, quand la mémoire manque.
fn blit_by_tiles(
    source: &Target,
    dest: &Target,
    parts: &[Part],
    convert: Option<Convert>,
    rop3: u8,
    pattern: ColorRef,
) -> Result<(), u32> {
    let Some(bounds) = source.bounds() else { return Ok(()) };
    let mut buffer = tiles::scratch(tiles::TILE_PIXELS).ok_or(ERROR_NOT_ENOUGH_MEMORY)?;
    for (rect, from) in overlap_order(parts) {
        let Some((target, shift)) = seen_part(rect, from, bounds) else { continue };
        for tile in tiles::tiles(target, buffer.len(), Order::of_shift(shift)) {
            let at = Rect::new(tile.left - shift.0, tile.top - shift.1, tile.right - shift.0, tile.bottom - shift.1);
            let pixels = &mut buffer[..tiles::count(tile)];
            let Some(mut layout) = source.read(at, pixels) else { continue };
            if let Some(convert) = convert {
                for pixel in pixels.iter_mut() {
                    *pixel = PixelLayout::Bgrx.pixel(convert.color(layout.color(*pixel)));
                }
                layout = PixelLayout::Bgrx;
            }
            let (width, height) = (tile.width() as u32, tile.top.abs_diff(tile.bottom));
            let Some(piece) = Bitmap::new(pixels, width, height, width, layout) else { continue };
            dest.draw_in(tile, |surface| surface.blt_from(tile, &piece, (0, 0), rop3, pattern));
        }
    }
    Ok(())
}

/// De l'étape de BitBlt de `rect`, dont le pixel `from` de la source répond au
/// coin, ce dont la source, de rectangle `bounds`, a les pixels : la partie de
/// `rect`, et son décalage depuis la source.
fn seen_part(rect: Rect, from: (i32, i32), bounds: Rect) -> Option<(Rect, (i32, i32))> {
    let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
    let area = Rect::new(from.0, from.1, from.0.saturating_add(width), from.1.saturating_add(height));
    let seen = area.intersect(&bounds);
    if seen.is_empty() {
        return None;
    }
    let (dx, dy) = (rect.left.checked_sub(from.0)?, rect.top.checked_sub(from.1)?);
    Some((Rect::new(seen.left + dx, seen.top + dy, seen.right + dx, seen.bottom + dy), (dx, dy)))
}

/// Fait les étapes `parts` de `source` vers `dest` par `rop3` avec le motif
/// `pattern`, les verrous pris dans l'ordre (voir le module). `Err` :
/// l'erreur de Win32, quand la mémoire manque.
fn blit(source: &Target, dest: &Target, parts: &[Part], rop3: u8, pattern: ColorRef) -> Result<(), u32> {
    if !source.is_in_place() || !dest.is_in_place() {
        return blit_by_tiles(source, dest, parts, None, rop3, pattern);
    }
    let between = |dest: &mut Bitmap<'_>, source: &Bitmap<'_>| {
        for &(rect, from) in parts {
            dest.blt_from(rect, source, from, rop3, pattern);
        }
    };
    let within = |surface: &mut Bitmap<'_>| {
        for (rect, from) in overlap_order(parts) {
            surface.blt_within(rect, from, rop3, pattern);
        }
    };
    match (source, dest) {
        (Target::Display, Target::Display) => {
            crate::display::draw(within);
        }
        (Target::Bitmap(a), Target::Bitmap(b)) if Arc::ptr_eq(a, b) => {
            a.draw_in_place(within);
        }
        (Target::Bitmap(a), Target::Display) => {
            a.draw_in_place(|source| {
                crate::display::draw(|dest| between(dest, source));
            });
        }
        (Target::Display, Target::Bitmap(b)) => {
            b.draw_in_place(|dest| {
                crate::display::draw(|source| between(dest, source));
            });
        }
        (Target::Bitmap(a), Target::Bitmap(b)) => {
            if Arc::as_ptr(a) < Arc::as_ptr(b) {
                a.draw_in_place(|source| {
                    b.draw_in_place(|dest| between(dest, source));
                });
            } else {
                b.draw_in_place(|dest| {
                    a.draw_in_place(|source| between(dest, source));
                });
            }
        }
    }
    Ok(())
}

/// NtGdiBitBlt : le rectangle (`x`, `y`, `width`, `height`) du DC `hdc`
/// reçoit celui du DC `hdc_src` à partir de (`x_src`, `y_src`), par le ROP
/// `rop`, avec le pinceau du DC s'il s'en sert. Un ROP sans source est un
/// PatBlt (sa source est ignorée). `Ok(false)` pour un DC qui n'est pas au
/// processus (comme ReactOS, sans erreur), ou sans pinceau quand il en
/// faut ; `Err` : l'erreur de Win32 de PatBlt, ou `ERROR_NOT_ENOUGH_MEMORY`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn bit_blt(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    hdc_src: u32,
    (x_src, y_src): (i32, i32),
    rop: u32,
) -> Result<bool, u32> {
    let rop = rop & !(NOMIRRORBITMAP | CAPTUREBLT);
    if !dc::uses_source(rop) {
        return dc::pat_blt(hdc, x, y, width, height, rop);
    }
    let (Some(dest), Some(source)) = (dc::lock(hdc), dc::lock(hdc_src)) else { return Ok(false) };
    let pattern = if uses_pattern(rop) {
        let Some((_, attr)) = dest.state().owner else { return Ok(false) };
        match dc::fill_brush(&dest, attr, None, false) {
            Ok(Some(brush)) if !brush.null => brush.color,
            _ => return Ok(false),
        }
    } else {
        ColorRef(0)
    };
    let (dest_state, source_state) = (dest.state(), source.state());
    let (rect, from) = geometry(
        (x, y, width, height),
        dc::logical_origin(&dest_state, None),
        (x_src, y_src),
        dc::logical_origin(&source_state, None),
    );
    let parts = parts(rect, from, dest_state.rao().rects());
    let (source_target, dest_target) = (Target::of(&source_state), Target::of(&dest_state));
    match conversion(&source, &dest, &source_target, &dest_target) {
        Some(convert) => {
            blit_by_tiles(&source_target, &dest_target, &parts, Some(convert), (rop >> 16) as u8, pattern)?;
        }
        None => blit(&source_target, &dest_target, &parts, (rop >> 16) as u8, pattern)?,
    }
    Ok(true)
}

/// La source d'un étirement, lue de la surface `target` : le rectangle
/// `area`, dont seule la partie sur la surface prend de la mémoire. `None`
/// pour un bitmap sans pixels. `Err` : l'erreur de Win32,
/// `ERROR_NOT_ENOUGH_MEMORY`.
fn read_area(target: &Target, area: Rect) -> Result<Option<Stretched>, u32> {
    let Some(bounds) = target.bounds() else { return Ok(None) };
    let seen = area.intersect(&bounds);
    let mut pixels = tiles::pixels(tiles::count(seen)).ok_or(ERROR_NOT_ENOUGH_MEMORY)?;
    let layout = if seen.is_empty() { Some(PixelLayout::Bgrx) } else { target.read(seen, &mut pixels) };
    Ok(layout.map(|layout| Stretched::new(pixels, layout, area, seen)))
}

/// Les pixels du rectangle (`x`, `y`, `width`, `height`, en coordonnées
/// logiques) du DC `hdc` du processus courant, la ligne du haut d'abord, et
/// l'ordre de leurs octets : l'image d'UpdateLayeredWindow.
///
/// # Errors
/// Celles d'[`alpha_blend`] pour sa source : `ERROR_INVALID_PARAMETER` pour
/// une étendue vide, un rectangle qui sort de la surface, un bitmap sans
/// alpha (pas de 32 bits) si `per_pixel` ; `ERROR_INVALID_HANDLE` pour un DC
/// inconnu ; `ERROR_NOT_ENOUGH_MEMORY`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn read_dc(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    per_pixel: bool,
) -> Result<(Vec<u32>, PixelLayout), u32> {
    use abi::winerror::{ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};
    let source = dc::lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
    let state = source.state();
    let target = Target::of(&state);
    if per_pixel && matches!(&target, Target::Bitmap(surface) if surface.bit_count() != 32) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (ox, oy) = dc::logical_origin(&state, None);
    let (left, top) = (x.saturating_add(ox), y.saturating_add(oy));
    let area = Rect::new(left, top, left.saturating_add(width), top.saturating_add(height));
    // Within the surface: its size bounds what is asked of the pool.
    let bounds = target.bounds().ok_or(ERROR_INVALID_PARAMETER)?;
    if area.is_empty() || area.intersect(&bounds) != area {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut pixels = tiles::pixels(tiles::count(area)).ok_or(ERROR_NOT_ENOUGH_MEMORY)?;
    let layout = target.read(area, &mut pixels).ok_or(ERROR_INVALID_PARAMETER)?;
    Ok((pixels, layout))
}

/// Une source de StretchBlt lue : `width` × `height` pixels, dont seuls ceux
/// de `seen` (depuis son coin) sont là, ligne par ligne, et l'ordre de leurs
/// octets ; les autres étaient hors de la surface.
pub struct Stretched {
    pixels: Vec<u32>,
    seen: Rect,
    width: i32,
    height: i32,
    layout: PixelLayout,
    /// Ce que vaut un pixel hors de la surface.
    outside: u32,
}

impl Stretched {
    /// La source `area` d'une surface, dont `pixels` sont ceux de `seen`, ce
    /// qu'elle a sur la surface.
    fn new(pixels: Vec<u32>, layout: PixelLayout, area: Rect, seen: Rect) -> Self {
        let seen = if seen.is_empty() {
            Rect::default()
        } else {
            // On the surface: from a corner of the area to the other.
            let from = |at: i32, start: i32| at.wrapping_sub(start);
            let (left, top) = (from(seen.left, area.left), from(seen.top, area.top));
            Rect::new(left, top, from(seen.right, area.left), from(seen.bottom, area.top))
        };
        Self { pixels, seen, width: area.width() as i32, height: area.bottom - area.top, layout, outside: 0 }
    }

    /// Son pixel (`x`, `y`), depuis son coin.
    fn pixel(&self, x: i32, y: i32) -> u32 {
        if !self.seen.contains(x, y) {
            return self.outside;
        }
        let row = (y - self.seen.top) as usize * self.seen.width();
        self.pixels[row + (x - self.seen.left) as usize]
    }

    /// Ses pixels convertis par `convert`, ceux du dehors compris.
    fn convert(&mut self, convert: Convert) {
        let layout = core::mem::replace(&mut self.layout, PixelLayout::Bgrx);
        for pixel in self.pixels.iter_mut().chain([&mut self.outside]) {
            *pixel = PixelLayout::Bgrx.pixel(convert.color(layout.color(*pixel)));
        }
    }
}

/// La partie `part` du rectangle `rect` de `dest` reçoit `source`, étirée ou
/// réduite à `rect` (le pixel le plus proche), par le ROP3 `rop3` avec le
/// motif plein `pattern`. SRCCOPY garde l'octet haut d'une source du même
/// ordre d'octets, comme BitBlt.
pub fn stretch_part(dest: &mut Bitmap<'_>, part: Rect, rect: Rect, source: &Stretched, rop3: u8, pattern: ColorRef) {
    let part = part.intersect(&rect).intersect(&dest.bounds());
    let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
    let layout = dest.layout();
    let pattern = layout.pixel(pattern);
    for y in part.top..part.bottom {
        let sy = source_of(y - rect.top, height, 0, source.height);
        for x in part.left..part.right {
            let sx = source_of(x - rect.left, width, 0, source.width);
            let raw = source.pixel(sx, sy);
            let pixel = if source.layout == layout { raw } else { layout.pixel(source.layout.color(raw)) };
            let value = if rop3 == SRCCOPY {
                pixel
            } else {
                let under = dest.pixel(x as u32, y as u32).unwrap_or(0);
                super::dib::rop3(rop3, pattern, pixel, under)
            };
            dest.set_pixel(x as u32, y as u32, value);
        }
    }
}

/// AC_SRC_OVER : la seule opération d'AlphaBlend.
pub const AC_SRC_OVER: u8 = 0;
/// AC_SRC_ALPHA : la source a l'alpha de chaque pixel, ses couleurs
/// prémultipliées.
pub const AC_SRC_ALPHA: u8 = 1;

/// DIB_32BPP_AlphaBlend, un pixel : la source (sa couleur, son alpha) sur la
/// destination (la sienne, son alpha), avec l'alpha constant `constant` et,
/// si `per_pixel` (AC_SRC_ALPHA), l'alpha de chaque pixel de la source, ses
/// couleurs prémultipliées : chaque composante de la source multipliée par
/// `constant`, puis ajoutée à celle de la destination multipliée par
/// 255 − l'alpha, plafonnée à 255.
pub fn blend(
    (source, source_alpha): (ColorRef, u8),
    (dest, dest_alpha): (ColorRef, u8),
    constant: u8,
    per_pixel: bool,
) -> (ColorRef, u8) {
    let scale = |value: u8| (u32::from(value) * u32::from(constant) / 255) as u8;
    let (sr, sg, sb) = source.components();
    let (sr, sg, sb, sa) = (scale(sr), scale(sg), scale(sb), scale(source_alpha));
    let alpha = if per_pixel { u32::from(sa) } else { u32::from(constant) };
    let over = |d: u8, s: u8| (u32::from(d) * (255 - alpha) / 255 + u32::from(s)).min(255) as u8;
    let (dr, dg, db) = dest.components();
    (ColorRef::rgb(over(dr, sr), over(dg, sg), over(db, sb)), over(dest_alpha, sa))
}

static NEGATIVE_STRETCH_REPORTED: AtomicBool = AtomicBool::new(false);

/// NtGdiStretchBlt (GreStretchBltMask sans masque) : le rectangle (`x`, `y`,
/// `width`, `height`) du DC `hdc` reçoit le rectangle (`x_src`, `y_src`,
/// `width_src`, `height_src`) du DC `hdc_src`, étiré ou réduit, par le ROP
/// `rop`, avec le pinceau du DC s'il s'en sert. Aux mêmes tailles, c'est
/// [`bit_blt`] ; un ROP sans source, PatBlt. `Ok(false)` comme BitBlt ; `Err`
/// : l'erreur de Win32, `ERROR_CALL_NOT_IMPLEMENTED` pour une étendue
/// négative (journalisé une fois), `ERROR_NOT_ENOUGH_MEMORY` si la mémoire
/// ne tient pas la source.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn stretch_blt(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    hdc_src: u32,
    (x_src, y_src, width_src, height_src): (i32, i32, i32, i32),
    rop: u32,
) -> Result<bool, u32> {
    let rop = rop & !(NOMIRRORBITMAP | CAPTUREBLT);
    if !dc::uses_source(rop) {
        return dc::pat_blt(hdc, x, y, width, height, rop);
    }
    if (width, height) == (width_src, height_src) {
        return bit_blt(hdc, (x, y, width, height), hdc_src, (x_src, y_src), rop);
    }
    if width < 0 || height < 0 || width_src < 0 || height_src < 0 {
        if !NEGATIVE_STRETCH_REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("win32k: StretchBlt of a negative extent (a mirrored image): not yet");
        }
        return Err(ERROR_CALL_NOT_IMPLEMENTED);
    }
    let (Some(dest), Some(source)) = (dc::lock(hdc), dc::lock(hdc_src)) else { return Ok(false) };
    if width == 0 || height == 0 || width_src == 0 || height_src == 0 {
        return Ok(true);
    }
    let pattern = if uses_pattern(rop) {
        let Some((_, attr)) = dest.state().owner else { return Ok(false) };
        match dc::fill_brush(&dest, attr, None, false) {
            Ok(Some(brush)) if !brush.null => brush.color,
            _ => return Ok(false),
        }
    } else {
        ColorRef(0)
    };
    let (dest_state, source_state) = (dest.state(), source.state());
    let (ox, oy) = dc::logical_origin(&dest_state, None);
    let (sx, sy) = dc::logical_origin(&source_state, None);
    let (left, top) = (x.saturating_add(ox), y.saturating_add(oy));
    let rect = Rect::new(left, top, left.saturating_add(width), top.saturating_add(height));
    let (src_left, src_top) = (x_src.saturating_add(sx), y_src.saturating_add(sy));
    let area = Rect::new(src_left, src_top, src_left.saturating_add(width_src), src_top.saturating_add(height_src));
    let (source_target, dest_target) = (Target::of(&source_state), Target::of(&dest_state));
    let Some(mut stretched) = read_area(&source_target, area)? else { return Ok(false) };
    if let Some(convert) = conversion(&source, &dest, &source_target, &dest_target) {
        stretched.convert(convert);
    }
    let clip: Vec<Rect> = dest_state.rao().rects().to_vec();
    let draw = |surface: &mut Bitmap<'_>| {
        for &visible in &clip {
            stretch_part(surface, visible, rect, &stretched, (rop >> 16) as u8, pattern);
        }
    };
    dest_target.draw_in(rect, draw);
    Ok(true)
}

/// NtGdiAlphaBlend (IntEngAlphaBlend, DIB_32BPP_AlphaBlend) : le rectangle
/// (`x_src`, `y_src`, `width_src`, `height_src`) du DC `hdc_src`, étiré ou
/// réduit au pixel le plus proche, mélangé ([`blend`]) au rectangle (`x`,
/// `y`, `width`, `height`) du DC `hdc`, là où il peint. `blend_function` est
/// un BLENDFUNCTION : BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat,
/// octet par octet. `Ok(false)` pour un DC qui n'est pas au processus ;
/// `Err(ERROR_INVALID_PARAMETER)` pour une étendue négative, une opération
/// autre qu'AC_SRC_OVER, des drapeaux, AC_SRC_ALPHA d'une source qui n'est
/// pas de 32 bits, une source hors de son bitmap ;
/// `Err(ERROR_NOT_ENOUGH_MEMORY)` si la mémoire ne tient pas la source.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn alpha_blend(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    hdc_src: u32,
    (x_src, y_src, width_src, height_src): (i32, i32, i32, i32),
    blend_function: u32,
) -> Result<bool, u32> {
    use abi::winerror::ERROR_INVALID_PARAMETER;
    let [op, flags, constant, format] = blend_function.to_le_bytes();
    if width < 0 || height < 0 || width_src < 0 || height_src < 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if op != AC_SRC_OVER || flags != 0 || format & !AC_SRC_ALPHA != 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (Some(dest), Some(source)) = (dc::lock(hdc), dc::lock(hdc_src)) else { return Ok(false) };
    let (dest_state, source_state) = (dest.state(), source.state());
    let (source_target, dest_target) = (Target::of(&source_state), Target::of(&dest_state));
    let per_pixel = format & AC_SRC_ALPHA != 0;
    if per_pixel && matches!(&source_target, Target::Bitmap(surface) if surface.bit_count() != 32) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if width == 0 || height == 0 || width_src == 0 || height_src == 0 {
        return Ok(true);
    }
    let (ox, oy) = dc::logical_origin(&dest_state, None);
    let (sx, sy) = dc::logical_origin(&source_state, None);
    let (left, top) = (x.saturating_add(ox), y.saturating_add(oy));
    let rect = Rect::new(left, top, left.saturating_add(width), top.saturating_add(height));
    let (src_left, src_top) = (x_src.saturating_add(sx), y_src.saturating_add(sy));
    let area = Rect::new(src_left, src_top, src_left.saturating_add(width_src), src_top.saturating_add(height_src));
    let Some(bounds) = source_target.bounds() else { return Ok(false) };
    if area.intersect(&bounds) != area {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let Some(stretched) = read_area(&source_target, area)? else { return Ok(false) };
    let layout = stretched.layout;
    let clip: Vec<Rect> = dest_state.rao().rects().to_vec();
    let draw = |surface: &mut Bitmap<'_>| {
        let dest_layout = surface.layout();
        for visible in &clip {
            let part = visible.intersect(&rect).intersect(&surface.bounds());
            for py in part.top..part.bottom {
                let row = source_of(py - top, height, 0, height_src);
                for px in part.left..part.right {
                    let column = source_of(px - left, width, 0, width_src);
                    let raw = stretched.pixel(column, row);
                    let under = surface.pixel(px as u32, py as u32).unwrap_or(0);
                    let (color, alpha) = blend(
                        (layout.color(raw), (raw >> 24) as u8),
                        (dest_layout.color(under), (under >> 24) as u8),
                        constant,
                        per_pixel,
                    );
                    surface.set_pixel(px as u32, py as u32, dest_layout.pixel(color) | (u32::from(alpha) << 24));
                }
            }
        }
    };
    dest_target.draw_in(rect, draw);
    Ok(true)
}

/// Le pixel de la source `raw` (de l'ordre `layout`) est-il de la couleur
/// transparente `transparent` (un COLORREF, sans son octet haut) ?
pub fn is_transparent(raw: u32, layout: PixelLayout, transparent: u32) -> bool {
    layout.color(raw).0 & 0x00FF_FFFF == transparent & 0x00FF_FFFF
}

/// NtGdiTransparentBlt (GreTransparentBlt, IntEngTransparentBlt) : le
/// rectangle (`x_src`, `y_src`, `width_src`, `height_src`) du DC `hdc_src`,
/// étiré ou réduit au pixel le plus proche, va au rectangle (`x`, `y`,
/// `width`, `height`) du DC `hdc`, là où il peint, sauf ses pixels de la
/// couleur `transparent`. `Ok(false)` pour un DC qui n'est pas au
/// processus ; `Err(ERROR_INVALID_PARAMETER)` pour une étendue négative,
/// `Err(ERROR_NOT_ENOUGH_MEMORY)` si la mémoire ne tient pas la source.
///
/// Une étendue nulle réussit sans rien peindre, comme dans ReactOS (Windows 11
/// rend FALSE) : pour une image sans marges, le GdiDrawStream de `gdi32` copie
/// d'abord des coins de 0 × 0 pixel, et ne dessine rien d'autre s'il échoue. Les
/// titres du thème Lunar sont ainsi.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn transparent_blt(
    hdc: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    hdc_src: u32,
    (x_src, y_src, width_src, height_src): (i32, i32, i32, i32),
    transparent: u32,
) -> Result<bool, u32> {
    use abi::winerror::ERROR_INVALID_PARAMETER;
    if width < 0 || height < 0 || width_src < 0 || height_src < 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (Some(dest), Some(source)) = (dc::lock(hdc), dc::lock(hdc_src)) else { return Ok(false) };
    if width == 0 || height == 0 || width_src == 0 || height_src == 0 {
        return Ok(true);
    }
    let (dest_state, source_state) = (dest.state(), source.state());
    let (source_target, dest_target) = (Target::of(&source_state), Target::of(&dest_state));
    let (ox, oy) = dc::logical_origin(&dest_state, None);
    let (sx, sy) = dc::logical_origin(&source_state, None);
    let (left, top) = (x.saturating_add(ox), y.saturating_add(oy));
    let rect = Rect::new(left, top, left.saturating_add(width), top.saturating_add(height));
    let (src_left, src_top) = (x_src.saturating_add(sx), y_src.saturating_add(sy));
    let area = Rect::new(src_left, src_top, src_left.saturating_add(width_src), src_top.saturating_add(height_src));
    let Some(stretched) = read_area(&source_target, area)? else { return Ok(false) };
    let layout = stretched.layout;
    let convert = conversion(&source, &dest, &source_target, &dest_target);
    let clip: Vec<Rect> = dest_state.rao().rects().to_vec();
    let draw = |surface: &mut Bitmap<'_>| {
        let dest_layout = surface.layout();
        for visible in &clip {
            let part = visible.intersect(&rect).intersect(&surface.bounds());
            for py in part.top..part.bottom {
                let row = source_of(py - top, height, 0, height_src);
                for px in part.left..part.right {
                    let column = source_of(px - left, width, 0, width_src);
                    let raw = stretched.pixel(column, row);
                    if is_transparent(raw, layout, transparent) {
                        continue;
                    }
                    let color = layout.color(raw);
                    let color = convert.as_ref().map_or(color, |convert| convert.color(color));
                    surface.set_pixel(px as u32, py as u32, dest_layout.pixel(color));
                }
            }
        }
    };
    dest_target.draw_in(rect, draw);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::gdi::rop;

    /// Une source d'étirement de `width` × `height` pixels, tous là.
    fn whole(pixels: &[u32], width: i32, height: i32, layout: PixelLayout) -> Stretched {
        let area = Rect::new(0, 0, width, height);
        Stretched::new(pixels.to_vec(), layout, area, area)
    }

    #[test]
    fn a_source_past_its_surface_is_only_read_on_it() {
        // Of a surface of 2 x 2 pixels, a source of 40 000 x 60 000 from
        // (-1, 0): its first row holds nothing, then 1 2, below 3 4.
        let area = Rect::new(-1, 0, 39_999, 60_000);
        let seen = area.intersect(&Rect::new(0, 0, 2, 2));
        let mut source = Stretched::new(alloc::vec![1, 2, 3, 4], PixelLayout::Rgbx, area, seen);
        assert_eq!((source.width, source.height), (40_000, 60_000));
        assert_eq!([source.pixel(0, 0), source.pixel(1, 0), source.pixel(2, 0), source.pixel(3, 0)], [0, 1, 2, 0]);
        assert_eq!([source.pixel(1, 1), source.pixel(2, 1), source.pixel(1, 2)], [3, 4, 0]);
        assert_eq!(source.pixel(39_999, 59_999), 0, "no index wraps");
        let (black, white) = (ColorRef::rgb(0, 0, 0), ColorRef::rgb(255, 255, 255));
        source.convert(Convert::ColorToMono { background: black });
        assert_eq!([source.pixel(0, 0), source.pixel(1, 0)], [PixelLayout::Bgrx.pixel(white), 0], "outside is black");
        // Nothing of it on the surface.
        let away = Rect::new(i32::MIN, 5, i32::MIN + 9, 6);
        let none = Stretched::new(Vec::new(), PixelLayout::Bgrx, away, away.intersect(&Rect::new(0, 0, 2, 2)));
        assert_eq!((none.pixel(0, 0), none.pixel(8, 0)), (0, 0));
    }

    #[test]
    fn a_step_keeps_what_its_source_has() {
        let bounds = Rect::new(0, 0, 10, 8);
        let rect = Rect::new(100, 50, 120, 60);
        assert_eq!(seen_part(rect, (0, 0), bounds), Some((Rect::new(100, 50, 110, 58), (100, 50))));
        assert_eq!(seen_part(rect, (-3, 6), bounds), Some((Rect::new(103, 50, 113, 52), (103, 44))));
        assert_eq!(seen_part(rect, (10, 0), bounds), None, "past the right edge");
        assert_eq!(seen_part(rect, (i32::MAX, i32::MIN), bounds), None);
    }

    #[test]
    fn the_transparent_colour_is_compared_without_its_high_byte() {
        let magenta = 0x00FF_00FF;
        assert!(is_transparent(0x00FF_00FF, PixelLayout::Bgrx, magenta), "BGRX magenta");
        assert!(is_transparent(0x80FF_00FF, PixelLayout::Bgrx, magenta | 0x0100_0000), "high bytes ignored");
        assert!(!is_transparent(0x00FF_00FE, PixelLayout::Bgrx, magenta));
        assert!(!is_transparent(0x0000_FF00, PixelLayout::Bgrx, magenta), "green");
    }

    #[test]
    fn alpha_blending_adds_the_premultiplied_source() {
        let (white, black) = (ColorRef::rgb(255, 255, 255), ColorRef::rgb(0, 0, 0));
        let gray = ColorRef::rgb(128, 128, 128);
        // Per pixel: opaque replaces, transparent (black, 0) leaves.
        assert_eq!(blend((gray, 255), (white, 0), 255, true), (gray, 255));
        assert_eq!(blend((black, 0), (white, 0x40), 255, true), (white, 0x40));
        // Half transparent, premultiplied: 64 + 200 * 127 / 255.
        let (color, alpha) = blend((ColorRef::rgb(64, 64, 64), 128), (ColorRef::rgb(200, 200, 200), 0), 255, true);
        assert_eq!((color, alpha), (ColorRef::rgb(163, 163, 163), 128));
        // Constant alpha alone: the source scaled, the destination by 255 - it.
        let (color, _) = blend((white, 0), (black, 0), 128, false);
        assert_eq!(color, ColorRef::rgb(128, 128, 128));
        // Both: the constant scales the source and its alpha.
        let (color, alpha) = blend((white, 255), (black, 0), 128, true);
        assert_eq!((color, alpha), (ColorRef::rgb(128, 128, 128), 128));
        // Saturated: a source that is not premultiplied cannot pass 255.
        assert_eq!(blend((white, 64), (white, 255), 255, true).0, white);
    }

    #[test]
    fn monochrome_and_colours_convert_by_the_dcs_colours() {
        let (black, white) = (ColorRef::rgb(0, 0, 0), ColorRef::rgb(255, 255, 255));
        let (face, text, back) = (ColorRef::rgb(0xD4, 0xD0, 0xC8), ColorRef::rgb(1, 2, 3), ColorRef::rgb(4, 5, 6));
        assert_eq!(Convert::between((false, false), face, (text, back)), None, "colour to colour");
        assert_eq!(Convert::between((true, true), face, (text, back)), None, "monochrome to monochrome");
        let to_mono = Convert::between((false, true), face, (text, back)).unwrap();
        assert_eq!(to_mono.color(face), white, "the source's background: white");
        assert_eq!(to_mono.color(ColorRef(0x8000_0000 | face.0)), white, "whatever its high byte");
        assert_eq!([to_mono.color(black), to_mono.color(ColorRef::rgb(0xD4, 0xD0, 0xC9))], [black, black]);
        let to_colour = Convert::between((true, false), face, (text, back)).unwrap();
        assert_eq!([to_colour.color(black), to_colour.color(white)], [text, back], "0: text, 1: background");
        let (dark, light) = (ColorRef::rgb(0x40, 0x40, 0x40), ColorRef::rgb(0xC0, 0xC0, 0xC0));
        assert_eq!([to_colour.color(dark), to_colour.color(light)], [text, back], "smoothed text: the nearest");
    }

    #[test]
    fn stretching_takes_the_nearest_pixel_where_the_destination_paints() {
        // A 2 x 1 source, red then blue, drawn at 4 x 2 from (1, 1) of a 6 x 3
        // surface, then shrunk back from a 4 x 2 source.
        let layout = PixelLayout::Bgrx;
        let (red, blue) = (layout.pixel(ColorRef::rgb(255, 0, 0)), layout.pixel(ColorRef::rgb(0, 0, 255)));
        let source = [red | 0x8000_0000, blue];
        let stretched = whole(&source, 2, 1, layout);
        let mut pixels = alloc::vec![0u32; 6 * 3];
        let mut surface = Bitmap::new(&mut pixels, 6, 3, 6, layout).unwrap();
        let rect = Rect::new(1, 1, 5, 3);
        stretch_part(&mut surface, Rect::new(0, 0, 4, 3), rect, &stretched, SRCCOPY, ColorRef(0));
        let at = |surface: &Bitmap<'_>, x, y| surface.pixel(x, y).unwrap();
        assert_eq!([at(&surface, 1, 1), at(&surface, 2, 2)], [red | 0x8000_0000, red | 0x8000_0000], "twice as big");
        assert_eq!(at(&surface, 3, 1), blue);
        assert_eq!(at(&surface, 4, 1), 0, "clipped at x 4");
        assert_eq!(at(&surface, 0, 1), 0, "outside the rectangle");
        // SRCAND with white keeps the destination, with black clears it.
        let white = layout.pixel(ColorRef::rgb(255, 255, 255));
        let mask = [white, 0];
        let and = whole(&mask, 2, 1, layout);
        stretch_part(&mut surface, rect, rect, &and, 0x88, ColorRef(0));
        assert_eq!([at(&surface, 1, 1), at(&surface, 3, 1)], [red, 0], "SRCAND; the high byte cleared");
        // Shrunk: a 4 x 1 source drawn at 2 x 1 takes every other pixel.
        let four = [1, 2, 3, 4];
        let shrunk = whole(&four, 4, 1, layout);
        stretch_part(&mut surface, rect, Rect::new(0, 0, 2, 1), &shrunk, SRCCOPY, ColorRef(0));
        assert_eq!([at(&surface, 0, 0), at(&surface, 1, 0)], [0, 0], "outside the part");
        stretch_part(&mut surface, Rect::new(0, 0, 6, 3), Rect::new(0, 0, 2, 1), &shrunk, SRCCOPY, ColorRef(0));
        assert_eq!([at(&surface, 0, 0), at(&surface, 1, 0)], [1, 3]);
        // Taller: a 1 x 2 source (5 over 6) drawn at 1 x 4 — rows apart from
        // columns, the extents not square.
        let column = [5, 6];
        let tall = whole(&column, 1, 2, layout);
        let mut pixels = alloc::vec![0u32; 4];
        let mut surface = Bitmap::new(&mut pixels, 1, 4, 1, layout).unwrap();
        stretch_part(&mut surface, Rect::new(0, 0, 1, 4), Rect::new(0, 0, 1, 4), &tall, SRCCOPY, ColorRef(0));
        assert_eq!((0..4).map(|y| at(&surface, 0, y)).collect::<Vec<_>>(), [5, 5, 6, 6], "each source row twice");
    }

    #[test]
    fn which_rops_use_the_pattern() {
        assert!(uses_pattern(rop::PATCOPY) && uses_pattern(rop::PATINVERT));
        assert!(!uses_pattern(rop::SRCCOPY) && !uses_pattern(rop::DSTINVERT) && !uses_pattern(rop::BLACKNESS));
        assert!(uses_pattern(0x00C0_00CA), "MERGECOPY");
        assert!(!uses_pattern(0x0066_0046), "SRCINVERT");
    }

    #[test]
    fn the_destination_moves_with_its_origin_and_the_source_with_its_own() {
        let (rect, from) = geometry((10, 20, 30, 40), (100, 200), (1, 2), (5, 6));
        assert_eq!((rect, from), (Rect::new(110, 220, 140, 260), (6, 8)));
    }

    #[test]
    fn a_negative_extent_moves_the_source_back_without_flipping() {
        let (rect, from) = geometry((10, 20, -4, -6), (0, 0), (50, 60), (0, 0));
        assert_eq!(rect, Rect::new(6, 14, 10, 20), "well ordered");
        assert_eq!(from, (46, 54), "the source's corner moves back by the extents");
    }

    #[test]
    fn copies_in_one_surface_go_the_way_of_the_shift() {
        use super::super::dib::{PixelLayout, SRCCOPY};
        // A 10 x 10 surface, each pixel its own value; a region of two bands
        // (rows 0 to 5 in two rectangles, rows 5 to 10) scrolled down 3 and
        // right 2: each part copied in the other order would read pixels
        // already overwritten.
        let start: Vec<u32> = (0..100).collect();
        let clip = [Rect::new(0, 0, 4, 5), Rect::new(6, 0, 10, 5), Rect::new(0, 5, 10, 10)];
        let scrolled = parts(Rect::new(0, 0, 10, 10), (-2, -3), &clip);
        let ordered = overlap_order(&scrolled);
        assert_eq!(ordered[0].0, Rect::new(0, 5, 10, 10), "the band the shift goes to first");
        assert_eq!(ordered[1].0, Rect::new(6, 0, 10, 5), "then right to left");
        let mut pixels = start.clone();
        let mut surface = Bitmap::new(&mut pixels, 10, 10, 10, PixelLayout::Rgbx).unwrap();
        for (rect, from) in ordered {
            surface.blt_within(rect, from, SRCCOPY, ColorRef(0));
        }
        let value = |x: i32, y: i32| pixels[(y * 10 + x) as usize];
        let original = |x: i32, y: i32| start[(y * 10 + x) as usize];
        // Inside the region, each pixel holds what was 2 left and 3 up, if
        // that was on the surface.
        for &rect in &clip {
            for y in rect.top.max(3)..rect.bottom {
                for x in rect.left.max(2)..rect.right {
                    assert_eq!(value(x, y), original(x - 2, y - 3), "({x}, {y})");
                }
            }
        }
        let up = overlap_order(&parts(Rect::new(0, 0, 10, 10), (0, 3), &clip));
        assert_eq!(up[0].0, Rect::new(0, 0, 4, 5), "scrolled up: the top band first, left to right");
    }

    #[test]
    fn each_visible_rectangle_takes_its_part_of_the_source() {
        let clip = [Rect::new(0, 0, 15, 100), Rect::new(20, 0, 100, 12), Rect::new(200, 200, 300, 300)];
        let parts = parts(Rect::new(10, 10, 30, 30), (100, 200), &clip);
        assert_eq!(parts, [(Rect::new(10, 10, 15, 30), (100, 200)), (Rect::new(20, 10, 30, 12), (110, 200))]);
    }
}
