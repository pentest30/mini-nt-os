//! Le moteur DIB : ce que fait la bibliothèque `Eng*` d'un pilote
//! d'affichage, sur une surface de 32 bits par pixel ([`Bitmap`]).
//!
//! Une surface range ses pixels ligne par ligne, `stride` pixels par ligne
//! (au moins sa largeur), dans l'ordre de ses octets ([`PixelLayout`]) : une
//! couleur ([`ColorRef`], `0x00BBGGRR`) y devient un pixel par
//! [`PixelLayout::pixel`].
//!
//! Les lignes d'une DIB dont `biHeight` est positif montent depuis celle du
//! bas ([`Bitmap::bottom_up`]) : la ligne `y` de la surface est la ligne
//! `height - 1 - y` en mémoire.
//!
//! Une surface trop grande pour tenir entière en 32 bits se dessine par
//! tuiles ([`Bitmap::tile`]) : chacune ne tient qu'un de ses rectangles,
//! sous les coordonnées de la surface.
//!
//! BitBlt ([`Bitmap::blt_from`], [`Bitmap::blt_within`]) combine la source,
//! le motif d'un pinceau plein et la destination par un ROP3 quelconque
//! ([`rop3`]) ; une copie entre surfaces de même ordre d'octets passe ligne
//! par ligne.
//!
//! Pas encore : les autres profondeurs (1, 4, 8, 16, 24 bits), StretchBlt,
//! le motif d'un pinceau dans un BitBlt, l'alpha, les lignes.

use alloc::sync::Arc;
use alloc::vec::Vec;

/// COLORREF : une couleur, `0x00BBGGRR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColorRef(pub u32);

impl ColorRef {
    /// RGB(r, g, b).
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(r as u32 | (g as u32) << 8 | (b as u32) << 16)
    }

    /// Ses composantes rouge, verte et bleue.
    pub const fn components(self) -> (u8, u8, u8) {
        (self.0 as u8, (self.0 >> 8) as u8, (self.0 >> 16) as u8)
    }
}

/// L'ordre des octets d'un pixel de 32 bits, le quatrième inutilisé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelLayout {
    /// Bleu, vert, rouge, puis l'octet inutilisé (GOP
    /// `PixelBlueGreenRedReserved8BitPerColor`, les DIB de 32 bits).
    Bgrx,
    /// Rouge, vert, bleu, puis l'octet inutilisé (GOP
    /// `PixelRedGreenBlueReserved8BitPerColor`).
    Rgbx,
}

impl PixelLayout {
    /// La couleur du pixel `pixel` : l'inverse de [`pixel`](Self::pixel).
    pub const fn color(self, pixel: u32) -> ColorRef {
        let (high, middle, low) = ((pixel >> 16) as u8, (pixel >> 8) as u8, pixel as u8);
        match self {
            PixelLayout::Bgrx => ColorRef::rgb(high, middle, low),
            PixelLayout::Rgbx => ColorRef::rgb(low, middle, high),
        }
    }

    /// Le pixel de `color`, tel qu'il s'écrit en mémoire (un mot petit-boutiste).
    pub const fn pixel(self, color: ColorRef) -> u32 {
        let (r, g, b) = color.components();
        match self {
            PixelLayout::Bgrx => (r as u32) << 16 | (g as u32) << 8 | b as u32,
            PixelLayout::Rgbx => (b as u32) << 16 | (g as u32) << 8 | r as u32,
        }
    }
}

/// Un rectangle : de (`left`, `top`) inclus à (`right`, `bottom`) exclus,
/// comme un RECT de GDI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self { left, top, right, bottom }
    }

    /// `(x, y)` est dedans (bords gauche/haut compris, droit/bas exclus).
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    /// Vide : sans largeur ou sans hauteur.
    pub const fn is_empty(&self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    /// Le nombre de ses colonnes.
    pub const fn width(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            self.left.abs_diff(self.right) as usize
        }
    }

    /// Le rectangle qui tient `points` et ce qui en est à `margin` pixels au
    /// plus (0 pour une marge négative) ; vide sans points.
    pub fn around(points: impl IntoIterator<Item = (i32, i32)>, margin: i32) -> Self {
        let margin = margin.max(0);
        let reach = |(x, y): (i32, i32)| {
            let far = margin.saturating_add(1);
            let (left, top) = (x.saturating_sub(margin), y.saturating_sub(margin));
            Self::new(left, top, x.saturating_add(far), y.saturating_add(far))
        };
        points.into_iter().map(reach).reduce(|all, one| all.union(&one)).unwrap_or_default()
    }

    /// Le plus petit rectangle qui tient les deux.
    pub fn union(&self, other: &Rect) -> Rect {
        Rect::new(
            self.left.min(other.left),
            self.top.min(other.top),
            self.right.max(other.right),
            self.bottom.max(other.bottom),
        )
    }

    /// Son intersection avec `other`, vide s'ils ne se touchent pas.
    pub fn intersect(&self, other: &Rect) -> Rect {
        Rect::new(
            self.left.max(other.left),
            self.top.max(other.top),
            self.right.min(other.right),
            self.bottom.min(other.bottom),
        )
    }
}

/// Un motif monochrome de 8 × 8 pixels posé sur une surface, pour
/// [`Bitmap::pat_blt_mono`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonoFill {
    /// Les lignes du motif, le bit 7 à gauche.
    pub rows: [u8; 8],
    /// La couleur des bits à 0 (celle du texte du DC).
    pub zero: ColorRef,
    /// La couleur des bits à 1 (celle de son fond).
    pub one: ColorRef,
    /// Le pixel de la surface où tombe le coin du motif (l'origine du
    /// pinceau : celle du DC, plus SetBrushOrgEx).
    pub origin: (i32, i32),
}

/// Un motif de toute taille posé sur une surface, pour
/// [`Bitmap::pat_blt_tile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TileFill {
    /// Sa largeur et sa hauteur, aucune nulle.
    pub size: (u32, u32),
    /// Ses pixels (BGRX), de la ligne du haut à celle du bas.
    pub pixels: Arc<Vec<u32>>,
    /// Un motif monochrome : la couleur de ses pixels noirs et celle des
    /// autres. `None` : ses pixels ont leur couleur.
    pub colors: Option<(ColorRef, ColorRef)>,
    /// Le pixel de la surface où tombe son coin, comme [`MonoFill::origin`].
    pub origin: (i32, i32),
}

/// Ce qui a changé sur une surface depuis [`Touched::take`] : sur chaque ligne, du
/// premier au dernier pixel écrit. Pour un écran dessiné en mémoire, dont le pilote
/// n'envoie que cela à la carte.
pub struct Touched {
    /// Les colonnes de chaque ligne ; vides : rien.
    lines: Vec<core::ops::Range<u32>>,
    /// Les lignes où il y a quelque chose sont parmi celles-là.
    rows: core::ops::Range<u32>,
}

impl Touched {
    /// Rien n'a changé sur les `height` lignes d'une surface.
    pub fn new(height: u32) -> Self {
        Self { lines: alloc::vec![0..0; height as usize], rows: 0..0 }
    }

    fn add(&mut self, y: u32, columns: core::ops::Range<u32>) {
        let Some(line) = self.lines.get_mut(y as usize) else { return };
        let join = |old: &core::ops::Range<u32>, new: core::ops::Range<u32>| {
            if old.is_empty() {
                new
            } else {
                old.start.min(new.start)..old.end.max(new.end)
            }
        };
        *line = join(line, columns);
        self.rows = join(&self.rows, y..y + 1);
    }

    /// Donne à `line` chaque ligne qui a changé et ses colonnes, et oublie tout.
    pub fn take(&mut self, mut line: impl FnMut(u32, core::ops::Range<u32>)) {
        for y in core::mem::take(&mut self.rows) {
            let columns = core::mem::take(&mut self.lines[y as usize]);
            if !columns.is_empty() {
                line(y, columns);
            }
        }
    }
}

/// Une surface de 32 bits par pixel, `stride` pixels par ligne, dans
/// `pixels` ; ou l'une de ses tuiles ([`tile`](Self::tile)).
pub struct Bitmap<'a> {
    pixels: &'a mut [u32],
    /// Le coin, sur la surface, de ce que `pixels` tient d'elle : (0, 0)
    /// sauf pour une tuile.
    left: u32,
    top: u32,
    /// L'étendue de ce que `pixels` tient.
    width: u32,
    height: u32,
    /// Le plus grand côté de la surface, tuile ou non.
    side: u32,
    stride: u32,
    layout: PixelLayout,
    /// La ligne du haut est la dernière en mémoire.
    bottom_up: bool,
    /// Où noter ce qui s'y écrit.
    touched: Option<&'a mut Touched>,
}

impl<'a> Bitmap<'a> {
    /// La surface de `pixels`. `None` si `stride` est plus petit que
    /// `width` ou si `pixels` ne tient pas `height` lignes.
    pub fn new(pixels: &'a mut [u32], width: u32, height: u32, stride: u32, layout: PixelLayout) -> Option<Self> {
        let needed = (stride as usize).checked_mul(height.saturating_sub(1) as usize)?.checked_add(width as usize)?;
        if stride < width || (height > 0 && pixels.len() < needed) {
            return None;
        }
        let side = width.max(height);
        Some(Self { pixels, left: 0, top: 0, width, height, side, stride, layout, bottom_up: false, touched: None })
    }

    /// La tuile `window` d'une surface de `size` pixels : ses pixels dans
    /// `pixels`, sans rien entre les lignes. Les coordonnées restent celles
    /// de la surface ; [`bounds`](Self::bounds) est `window`, et ce qui se
    /// dessine à côté n'est nulle part. Dessiner la même chose sur chaque
    /// tuile d'une surface donne donc ce que la surface entière aurait, si
    /// chaque pixel ne dépend que de lui-même et de ce qui est hors d'elle.
    /// `None` si `window` est vide ou sort de la surface, ou si `pixels` ne
    /// la tient pas.
    pub fn tile(pixels: &'a mut [u32], window: Rect, size: (u32, u32), layout: PixelLayout) -> Option<Self> {
        let (right, bottom) = (u32::try_from(window.right).ok()?, u32::try_from(window.bottom).ok()?);
        let (left, top) = (u32::try_from(window.left).ok()?, u32::try_from(window.top).ok()?);
        if window.is_empty() || right > size.0 || bottom > size.1 {
            return None;
        }
        let bitmap = Self::new(pixels, right - left, bottom - top, right - left, layout)?;
        Some(Self { left, top, side: size.0.max(size.1), ..bitmap })
    }

    /// La même surface, ses lignes montant depuis celle du bas (une DIB de
    /// `biHeight` positif).
    pub fn bottom_up(self) -> Self {
        Self { bottom_up: true, ..self }
    }

    /// La même surface, qui note dans `touched` ce qui s'y écrit.
    pub fn noting(self, touched: &'a mut Touched) -> Self {
        Self { touched: Some(touched), ..self }
    }

    /// Note que `width` pixels de la ligne `y`, à partir de `x`, sont écrits.
    fn touch(&mut self, x: u32, y: u32, width: usize) {
        if let Some(touched) = &mut self.touched {
            touched.add(y, x..x + width as u32);
        }
    }

    /// Note que les pixels de `rect`, non vide et sur la surface, sont écrits.
    fn touch_rect(&mut self, rect: Rect) {
        if self.touched.is_some() {
            for y in rect.top..rect.bottom {
                self.touch(rect.left as u32, y as u32, rect.width());
            }
        }
    }

    /// L'indice, dans `pixels`, du premier pixel de la ligne `y` (sur la
    /// surface) : ajouter la colonne donne celui d'un pixel. D'une tuile qui
    /// ne commence pas à la colonne 0, ce premier pixel n'est pas là, et
    /// l'indice ne vaut qu'avec une de ses colonnes ([`at`](Self::at)).
    fn row(&self, y: u32) -> usize {
        let line = if self.bottom_up { self.height - 1 - (y - self.top) } else { y - self.top };
        (line as usize * self.stride as usize).wrapping_sub(self.left as usize)
    }

    /// L'indice, dans `pixels`, du pixel (`x`, `y`), qui y est.
    fn at(&self, x: u32, y: u32) -> usize {
        self.row(y).wrapping_add(x as usize)
    }

    /// Le pixel (`x`, `y`) est dans `pixels`.
    fn holds(&self, x: u32, y: u32) -> bool {
        x >= self.left && x - self.left < self.width && y >= self.top && y - self.top < self.height
    }

    /// Le rectangle de la surface que `pixels` tient : elle entière, ou la
    /// tuile.
    pub fn bounds(&self) -> Rect {
        Rect::new(self.left as i32, self.top as i32, (self.left + self.width) as i32, (self.top + self.height) as i32)
    }

    pub fn layout(&self) -> PixelLayout {
        self.layout
    }

    /// Le pixel en (`x`, `y`), s'il est sur la surface.
    pub fn pixel(&self, x: u32, y: u32) -> Option<u32> {
        self.holds(x, y).then(|| self.pixels[self.at(x, y)])
    }

    /// Le pixel en (`x`, `y`) prend la valeur `value` (dans le format de la
    /// surface), s'il est sur elle.
    pub fn set_pixel(&mut self, x: u32, y: u32, value: u32) {
        if self.holds(x, y) {
            let at = self.at(x, y);
            self.pixels[at] = value;
            self.touch(x, y, 1);
        }
    }

    /// Les pixels de la ligne `y`, dans `columns` coupées à la surface,
    /// prennent la valeur (BGRX) que `pixel` donne à leur rang depuis le
    /// début de `columns`.
    pub fn set_row(&mut self, columns: core::ops::Range<i32>, y: i32, pixel: impl Fn(usize) -> u32) {
        let line = Rect::new(columns.start, y, columns.end, y.saturating_add(1)).intersect(&self.bounds());
        if line.is_empty() {
            return;
        }
        self.touch_rect(line);
        let (first, skipped) = (self.at(line.left as u32, line.top as u32), (line.left - columns.start) as usize);
        let layout = self.layout;
        for (at, to) in self.pixels[first..first + line.width()].iter_mut().enumerate() {
            let value = pixel(skipped + at);
            *to = if layout == PixelLayout::Bgrx { value } else { layout.pixel(PixelLayout::Bgrx.color(value)) };
        }
    }

    /// Une ligne d'une DIB de 32 bits sans compression (EngCopyBits, une
    /// traduction triviale) : les pixels de `bgra`, 4 octets chacun (bleu,
    /// vert, rouge, alpha), posés de (`x`, `y`) vers la droite, coupés au
    /// bord de la surface. Chacun prend le pixel de sa couleur
    /// ([`PixelLayout::pixel`]), avec son alpha dans l'octet haut si
    /// `keep_alpha` (une surface de 32 bits), à zéro sinon.
    pub fn copy_bgra_row(&mut self, (x, y): (u32, u32), bgra: &[u8], keep_alpha: bool) {
        // What of the row is left of a tile stays out of it.
        let skipped = self.left.saturating_sub(x);
        let (x, bgra) = (x + skipped, bgra.get(4 * skipped as usize..).unwrap_or(&[]));
        if !self.holds(x, y) {
            return;
        }
        let count = (bgra.len() / 4).min((self.left + self.width - x) as usize);
        let at = self.at(x, y);
        self.touch(x, y, count);
        let row = &mut self.pixels[at..at + count];
        let keep = if keep_alpha { u32::MAX } else { 0x00FF_FFFF };
        match self.layout {
            // A word of the DIB is already the pixel of its colour.
            PixelLayout::Bgrx => {
                for (pixel, bytes) in row.iter_mut().zip(bgra.chunks_exact(4)) {
                    *pixel = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & keep;
                }
            }
            PixelLayout::Rgbx => {
                for (pixel, bytes) in row.iter_mut().zip(bgra.chunks_exact(4)) {
                    *pixel = u32::from_le_bytes([bytes[2], bytes[1], bytes[0], bytes[3]]) & keep;
                }
            }
        }
    }

    /// PatBlt avec un pinceau plein (PATCOPY) : `rect`, coupé aux bords de
    /// la surface, prend la couleur `color`.
    pub fn fill_rect(&mut self, rect: Rect, color: ColorRef) {
        let rect = rect.intersect(&self.bounds());
        if rect.is_empty() {
            return;
        }
        self.touch_rect(rect);
        let pixel = self.layout.pixel(color);
        let width = (rect.right - rect.left) as usize;
        for y in rect.top as u32..rect.bottom as u32 {
            let at = self.at(rect.left as u32, y);
            self.pixels[at..at + width].fill(pixel);
        }
    }

    /// Un masque de couverture de `width` colonnes (de 0, rien, à 255, tout)
    /// en `color`, son coin en (`x`, `y`) : chaque pixel va vers `color` à
    /// proportion de sa couverture, dans `clip` et les bords de la surface.
    pub fn blend_coverage(&mut self, (x, y): (i32, i32), width: usize, coverage: &[u8], color: ColorRef, clip: Rect) {
        if width == 0 {
            return;
        }
        let height = (coverage.len() / width) as i32;
        let area = Rect::new(x, y, x + width as i32, y + height).intersect(&clip).intersect(&self.bounds());
        if area.is_empty() {
            return;
        }
        self.touch_rect(area);
        let full = self.layout.pixel(color);
        let (r, g, b) = color.components();
        for py in area.top..area.bottom {
            let first = self.at(area.left as u32, py as u32);
            let line = (py - y) as usize * width;
            for px in area.left..area.right {
                let alpha = u32::from(coverage[line + (px - x) as usize]);
                let pixel = &mut self.pixels[first + (px - area.left) as usize];
                *pixel = match alpha {
                    0 => continue,
                    255 => full,
                    _ => {
                        let (dr, dg, db) = self.layout.color(*pixel).components();
                        let mix =
                            |d: u8, s: u8| ((u32::from(d) * (255 - alpha) + u32::from(s) * alpha + 127) / 255) as u8;
                        self.layout.pixel(ColorRef::rgb(mix(dr, r), mix(dg, g), mix(db, b)))
                    }
                };
            }
        }
    }

    /// PatBlt avec un motif monochrome de 8 × 8 pixels ([`MonoFill`]) :
    /// `rect`, coupé aux bords de la surface, prend le pixel du motif qui y
    /// tombe par le ROP3 `rop3` ([`rop3_without_source`]).
    /// Le trait que `pen` trace de `from` à `to` (Bresenham) : plein, ou
    /// pointillé (un pixel sur deux, l'approximation des motifs de XP
    /// suffit aux axes) ; PS_NULL ne dessine rien. Une largeur au-delà
    /// d'un pixel épaissit le trait perpendiculairement à sa direction.
    /// Chaque pixel reste dans les bornes ([`set_pixel`]). D'un trait plus
    /// long que [`MAX_UNCUT_LINE`], seuls sont parcourus les pas qui peuvent
    /// atteindre `clip` (élargi de son épaisseur, [`cut_steps`]), depuis
    /// l'état que la marche entière y a ([`LineWalk::at`]) : les mêmes
    /// pixels et les mêmes pointillés, sans parcourir des milliards de
    /// points sous le verrou de la surface quand les coordonnées sont
    /// absurdes (un LOGFONT jamais rempli).
    pub fn draw_line(&mut self, from: (i32, i32), to: (i32, i32), pen: &super::pen::Pen, clip: &[Rect]) {
        self.stroke(from, to, pen, PATCOPY, true, clip);
    }

    /// IntEngLineTo : le trait de [`draw_line`](Self::draw_line), sans son
    /// dernier pixel (LineTo, le contour d'un polygone : un sommet partagé
    /// n'est pas dessiné deux fois), chaque pixel mélangé à la surface par
    /// le mode `rop2` (R2_COPYPEN … : [`rop3_of_rop2`]).
    pub fn draw_segment(&mut self, from: (i32, i32), to: (i32, i32), pen: &super::pen::Pen, rop2: u8, clip: &[Rect]) {
        self.stroke(from, to, pen, rop3_of_rop2(rop2), false, clip);
    }

    /// Le trait de `from` à `to` (avec son dernier pixel si `with_end`),
    /// chaque pixel posé par le ROP3 sans source `rop3`.
    fn stroke(
        &mut self,
        from: (i32, i32),
        to: (i32, i32),
        pen: &super::pen::Pen,
        rop3: u8,
        with_end: bool,
        clip: &[Rect],
    ) {
        use super::pen::{PS_NULL, PS_SOLID};
        if pen.style == PS_NULL || clip.is_empty() {
            return;
        }
        let thickness = self.line_thickness(pen.width);
        let steps = u64::from(from.0.abs_diff(to.0).max(from.1.abs_diff(to.1)));
        if !with_end && steps == 0 {
            return;
        }
        // Each tile of a surface gets the whole line: only the steps near it.
        let is_tile = self.side > self.width.max(self.height);
        let reach = if is_tile {
            Some(self.bounds())
        } else if steps > u64::from(MAX_UNCUT_LINE) {
            Some(clip.iter().skip(1).fold(clip[0], |all, part| all.union(part)))
        } else {
            None
        };
        let (first, last) = match reach.map(|reach| cut_steps(from, to, reach, thickness)) {
            Some(Some(range)) => range,
            Some(None) => return,
            None => (0, steps),
        };
        // Sans son dernier pixel : un pas de moins (il en a un au moins).
        let last = if with_end { last } else { last.min(steps - 1) };
        if first > last {
            return;
        }
        let pixel = self.layout.pixel(pen.color);
        let mut walk = LineWalk::at(from, to, first);
        // Le pas des pointillés : un pixel dessiné, un sauté, comptés depuis
        // le début du trait.
        let dotted = pen.style != PS_SOLID;
        // L'épaisseur : autant de reproductions du trait, décalées
        // perpendiculairement.
        for step in first..=last {
            if !dotted || step.is_multiple_of(2) {
                if let (Ok(x), Ok(y)) = (i32::try_from(walk.x), i32::try_from(walk.y)) {
                    if clip.iter().any(|part| part.contains(x, y)) {
                        self.set_line_pixel(x, y, pixel, rop3, thickness, walk.sx as i32, walk.sy as i32);
                    }
                }
            }
            walk.advance();
        }
    }

    /// L'épaisseur d'un trait d'un stylo de largeur `width`, entre 1 et le
    /// plus grand côté de la surface : chaque pas de l'épaississement décale
    /// d'un pixel au moins, et aucun pixel de la surface n'est plus loin
    /// d'un autre. Un stylo plus large ne dessine rien de plus, et ferait
    /// seulement tourner la boucle (CreatePen prend toute largeur, jusqu'à
    /// 2^31 - 1) et élargir la coupe d'un trait démesuré, sous le verrou de
    /// la surface.
    fn line_thickness(&self, width: i32) -> i32 {
        width.clamp(1, i32::try_from(self.side).unwrap_or(i32::MAX).max(1))
    }

    /// Le pixel épais d'un trait : `(x, y)` et ses voisins perpendiculaires,
    /// hors du négatif, chacun prenant `pixel` (déjà dans l'ordre d'octets
    /// de la surface) par le ROP3 sans source `rop3`.
    #[expect(clippy::too_many_arguments, reason = "a pixel of a line: where, what, how, and the line's direction")]
    fn set_line_pixel(&mut self, x: i32, y: i32, pixel: u32, rop3: u8, thickness: i32, sx: i32, sy: i32) {
        for at in 0..thickness {
            let (ox, oy) = (x + sy * at, y - sx * at);
            if ox >= 0 && oy >= 0 {
                self.mix_pixel(ox as u32, oy as u32, pixel, rop3);
            }
        }
    }

    /// Le pixel (`x`, `y`), s'il est sur la surface, prend `pattern` par le
    /// ROP3 sans source `rop3` (PATCOPY : `pattern` tel quel).
    pub fn mix_pixel(&mut self, x: u32, y: u32, pattern: u32, rop3: u8) {
        if self.holds(x, y) {
            let at = self.at(x, y);
            self.touch(x, y, 1);
            let pixel = &mut self.pixels[at];
            // The unused byte stays zero.
            *pixel = if rop3 == PATCOPY { pattern } else { rop3_without_source(rop3, pattern, *pixel) & 0x00FF_FFFF };
        }
    }

    pub fn pat_blt_mono(&mut self, rect: Rect, fill: &MonoFill, rop3: u8) {
        let rect = rect.intersect(&self.bounds());
        if rect.is_empty() {
            return;
        }
        self.touch_rect(rect);
        let colors = [self.layout.pixel(fill.zero), self.layout.pixel(fill.one)];
        for y in rect.top..rect.bottom {
            let bits = fill.rows[(y.wrapping_sub(fill.origin.1) & 7) as usize];
            let first = self.at(rect.left as u32, y as u32);
            for x in rect.left..rect.right {
                let bit = (bits >> (7 - (x.wrapping_sub(fill.origin.0) & 7))) & 1;
                let pixel = &mut self.pixels[first + (x - rect.left) as usize];
                // The unused byte stays zero.
                *pixel = rop3_without_source(rop3, colors[usize::from(bit)], *pixel) & 0x00FF_FFFF;
            }
        }
    }

    /// PatBlt avec un motif de toute taille : `rect`, coupé aux bords de la
    /// surface, prend `fill`, répété depuis son origine, par le ROP3 `rop3`
    /// ([`rop3_without_source`]).
    pub fn pat_blt_tile(&mut self, rect: Rect, fill: &TileFill, rop3: u8) {
        let rect = rect.intersect(&self.bounds());
        let (width, height) = (fill.size.0 as usize, fill.size.1 as usize);
        if rect.is_empty() || width == 0 || fill.pixels.len() != width * height {
            return;
        }
        self.touch_rect(rect);
        let phase = |at: i32, origin: i32, size: usize| (i64::from(at) - i64::from(origin)).rem_euclid(size as i64);
        let colors = fill.colors.map(|(zero, one)| [self.layout.pixel(zero), self.layout.pixel(one)]);
        let first = phase(rect.left, fill.origin.0, width) as usize;
        for y in rect.top..rect.bottom {
            let line = phase(y, fill.origin.1, height) as usize * width;
            let from = fill.pixels[line..line + width].iter().cycle().skip(first);
            let row = self.at(rect.left as u32, y as u32);
            let to = row..row + rect.width();
            for (at, &pixel) in to.zip(from) {
                let pattern = match colors {
                    Some(colors) => colors[usize::from(pixel & 0x00FF_FFFF != 0)],
                    None => self.converted(pixel, PixelLayout::Bgrx),
                };
                let pixel = &mut self.pixels[at];
                // The unused byte stays zero.
                *pixel = rop3_without_source(rop3, pattern, *pixel) & 0x00FF_FFFF;
            }
        }
    }

    /// PatBlt avec un pinceau plein : `rect`, coupé aux bords de la surface,
    /// prend `color` par le ROP3 `rop3` ([`rop3_without_source`]).
    pub fn pat_blt(&mut self, rect: Rect, color: ColorRef, rop3: u8) {
        if rop3 == PATCOPY {
            return self.fill_rect(rect, color);
        }
        let rect = rect.intersect(&self.bounds());
        if rect.is_empty() {
            return;
        }
        self.touch_rect(rect);
        let pattern = self.layout.pixel(color);
        let width = (rect.right - rect.left) as usize;
        for y in rect.top as u32..rect.bottom as u32 {
            let at = self.at(rect.left as u32, y);
            for pixel in &mut self.pixels[at..at + width] {
                // The unused byte stays zero.
                *pixel = rop3_without_source(rop3, pattern, *pixel) & 0x00FF_FFFF;
            }
        }
    }
}

impl Bitmap<'_> {
    /// `rect` coupé à cette surface et à `source` dont le pixel `from`
    /// répond à son coin ; le décalage de `source` à cette surface.
    fn blt_area(&self, rect: Rect, source: Rect, from: (i32, i32)) -> (Rect, (i32, i32)) {
        let (dx, dy) = (from.0.saturating_sub(rect.left), from.1.saturating_sub(rect.top));
        let seen = Rect::new(
            source.left.saturating_sub(dx),
            source.top.saturating_sub(dy),
            source.right.saturating_sub(dx),
            source.bottom.saturating_sub(dy),
        );
        (rect.intersect(&self.bounds()).intersect(&seen), (dx, dy))
    }

    /// Le pixel `pixel` de l'ordre d'octets `from` dans celui de cette
    /// surface.
    fn converted(&self, pixel: u32, from: PixelLayout) -> u32 {
        if from == self.layout {
            pixel
        } else {
            self.layout.pixel(from.color(pixel))
        }
    }

    /// BitBlt d'une autre surface (EngBitBlt) : `rect` reçoit les pixels de
    /// `source` à partir de `from` (le pixel qui répond à son coin), par le
    /// ROP3 `rop3` avec le motif plein `pattern` ; coupé aux deux surfaces.
    pub fn blt_from(&mut self, rect: Rect, source: &Bitmap<'_>, from: (i32, i32), rop3: u8, pattern: ColorRef) {
        let (area, (dx, dy)) = self.blt_area(rect, source.bounds(), from);
        if area.is_empty() {
            return;
        }
        self.touch_rect(area);
        let pattern = self.layout.pixel(pattern);
        let (left, width) = (area.left as u32, (area.right - area.left) as usize);
        let source_left = (area.left + dx) as u32;
        for y in area.top..area.bottom {
            let (to, at) = (self.at(left, y as u32), source.at(source_left, (y + dy) as u32));
            let from = &source.pixels[at..at + width];
            if rop3 == SRCCOPY && source.layout == self.layout {
                self.pixels[to..to + width].copy_from_slice(from);
                continue;
            }
            for (x, &pixel) in from.iter().enumerate() {
                let pixel = self.converted(pixel, source.layout);
                let dest = &mut self.pixels[to + x];
                // On all 32 bits, as the 32-bit DIB engine of ReactOS: the
                // alpha of a bitmap goes through the ROP (ImageList_AddMasked
                // takes out the background by NOTSRCAND and keeps it).
                *dest = self::rop3(rop3, pattern, pixel, *dest);
            }
        }
    }

    /// BitBlt dans la même surface (un défilement) : comme
    /// [`blt_from`](Self::blt_from), la source et la destination pouvant se
    /// chevaucher. Chaque pixel de la source est lu avant d'être écrit : les
    /// lignes vont vers la source, et les colonnes aussi sur une même ligne.
    /// La surface est entière : une tuile n'a pas toute la source.
    pub fn blt_within(&mut self, rect: Rect, from: (i32, i32), rop3: u8, pattern: ColorRef) {
        let (area, (dx, dy)) = self.blt_area(rect, self.bounds(), from);
        if area.is_empty() {
            return;
        }
        self.touch_rect(area);
        let pattern = self.layout.pixel(pattern);
        let (left, width) = (area.left as u32, (area.right - area.left) as usize);
        let source_left = (area.left + dx) as u32;
        let rows: &mut dyn Iterator<Item = i32> =
            if dy > 0 { &mut (area.top..area.bottom) } else { &mut (area.top..area.bottom).rev() };
        for y in rows {
            let (to, at) = (self.at(left, y as u32), self.at(source_left, (y + dy) as u32));
            if rop3 == SRCCOPY {
                self.pixels.copy_within(at..at + width, to);
                continue;
            }
            let columns: &mut dyn Iterator<Item = usize> = if dx > 0 { &mut (0..width) } else { &mut (0..width).rev() };
            for x in columns {
                let pixel = self.pixels[at + x];
                let dest = &mut self.pixels[to + x];
                *dest = self::rop3(rop3, pattern, pixel, *dest);
            }
        }
    }
}

/// Le ROP3 de SRCCOPY : la source.
pub const SRCCOPY: u8 = 0xCC;

/// Le ROP3 `rop3`, bit à bit, du motif `pattern`, de la source `source` et
/// de la destination `dest` : chaque bit du résultat est le bit
/// `4 P + 2 S + D` de `rop3`.
pub const fn rop3(rop3: u8, pattern: u32, source: u32, dest: u32) -> u32 {
    let mut out = 0;
    let mut index = 0;
    while index < 8 {
        if rop3 & (1 << index) != 0 {
            let p = if index & 4 != 0 { pattern } else { !pattern };
            let s = if index & 2 != 0 { source } else { !source };
            let d = if index & 1 != 0 { dest } else { !dest };
            out |= p & s & d;
        }
        index += 1;
    }
    out
}

/// Le ROP3 de PATCOPY : le motif.
pub const PATCOPY: u8 = 0xF0;

/// Le ROP3 `rop3` sans source, bit à bit, du motif `pattern` et de la
/// destination `dest` : chaque bit du résultat est le bit `4 P + D` de
/// `rop3` (une source à 0 : `P·4 + S·2 + D`).
pub const fn rop3_without_source(rop3: u8, pattern: u32, dest: u32) -> u32 {
    let mut out = 0;
    if rop3 & 0x01 != 0 {
        out |= !pattern & !dest;
    }
    if rop3 & 0x02 != 0 {
        out |= !pattern & dest;
    }
    if rop3 & 0x10 != 0 {
        out |= pattern & !dest;
    }
    if rop3 & 0x20 != 0 {
        out |= pattern & dest;
    }
    out
}

/// Le ROP3 sans source d'un mode de mélange de SetROP2 (`rop2`, de R2_BLACK
/// à R2_WHITE ; un autre, R2_COPYPEN) : les quatre bits du ROP2 (le résultat
/// pour chaque couple stylo, destination), la source ignorée. R2_COPYPEN
/// donne PATCOPY, R2_XORPEN PATINVERT, R2_NOT DSTINVERT.
pub fn rop3_of_rop2(rop2: u8) -> u8 {
    if !(abi::gdi::R2_BLACK..=abi::gdi::R2_WHITE).contains(&rop2) {
        return PATCOPY;
    }
    let table = rop2 - 1;
    let mut rop3 = 0;
    for (pen, source, dest) in (0..8).map(|index| ((index >> 2) & 1, (index >> 1) & 1, index & 1)) {
        if (table >> (pen * 2 + dest)) & 1 != 0 {
            rop3 |= 1 << (pen * 4 + source * 2 + dest);
        }
    }
    rop3
}

/// La longueur (en pas, sur l'axe le plus long) au-delà de laquelle
/// [`Bitmap::draw_line`] ne parcourt que les pas d'un trait qui peuvent
/// atteindre sa région ; en deçà, il les parcourt tous.
pub const MAX_UNCUT_LINE: u32 = 1 << 14;

/// La marche de Bresenham de [`Bitmap::draw_line`] (la variante à une seule
/// erreur pour toutes les directions), sur 64 bits.
struct LineWalk {
    x: i64,
    y: i64,
    error: i64,
    /// |Δx| et −|Δy|.
    dx: i64,
    dy: i64,
    sx: i64,
    sy: i64,
}

impl LineWalk {
    /// L'état de la marche de `from` à `to` après `k` pas, sans les faire :
    /// l'axe le plus long avance d'un pixel à chaque pas, l'autre de
    /// ⌊(2·k·court + long) / (2·long)⌋ (`k·court / long` arrondi), et
    /// l'erreur en suit.
    fn at(from: (i32, i32), to: (i32, i32), k: u64) -> Self {
        let (a, b) = (i64::from(from.0.abs_diff(to.0)), i64::from(from.1.abs_diff(to.1)));
        let (sx, sy) = (if from.0 < to.0 { 1 } else { -1 }, if from.1 < to.1 { 1 } else { -1 });
        let (wide, tall, k) = (i128::from(a), i128::from(b), i128::from(k));
        let (along_x, along_y, error) = if a >= b {
            let m = if a == 0 { 0 } else { (2 * tall * k + wide) / (2 * wide) };
            (k, m, wide - tall - k * tall + m * wide)
        } else {
            let n = (2 * wide * k + tall) / (2 * tall);
            (n, k, wide - tall + k * wide - n * tall)
        };
        // Bounded by the line's own size: 64 bits hold them.
        Self {
            x: i64::from(from.0) + sx * along_x as i64,
            y: i64::from(from.1) + sy * along_y as i64,
            error: error as i64,
            dx: a,
            dy: -b,
            sx,
            sy,
        }
    }

    /// Un pas.
    fn advance(&mut self) {
        let twice = 2 * self.error;
        if twice >= self.dy {
            self.error += self.dy;
            self.x += self.sx;
        }
        if twice <= self.dx {
            self.error += self.dx;
            self.y += self.sy;
        }
    }
}

/// Les pas de la marche de `from` à `to` ([`LineWalk`]) dont le pixel peut
/// tomber dans `reach` élargi de `margin` : le pixel du pas `k` est sur
/// l'axe long au point exact du trait en `k / pas`, à un demi-pixel au plus
/// sur l'autre ; d'où les fractions où le trait exact entre dans `reach`
/// élargi d'un pixel de plus, et en sort, arrondies vers l'extérieur.
/// `None` s'il n'y passe pas.
pub fn cut_steps(from: (i32, i32), to: (i32, i32), reach: Rect, margin: i32) -> Option<(u64, u64)> {
    let (enter, leave) = crossing(from, to, reach, margin.saturating_add(1))?;
    let steps = i128::from(from.0.abs_diff(to.0).max(from.1.abs_diff(to.1)));
    let first = (enter.0 * steps).div_euclid(enter.1) - 1;
    let last = -((-(leave.0 * steps)).div_euclid(leave.1)) + 1;
    Some((first.clamp(0, steps) as u64, last.clamp(0, steps) as u64))
}

/// Les fractions de t (numérateur, dénominateur positif) où le trait de
/// `from` à `to` (`from` + t·(`to` − `from`), t de 0 à 1) entre dans `reach`
/// élargi de `margin` de chaque côté et en sort (Liang–Barsky, en
/// rationnels exacts sur 128 bits) ; `None` s'il n'y passe pas.
fn crossing(from: (i32, i32), to: (i32, i32), reach: Rect, margin: i32) -> Option<((i128, i128), (i128, i128))> {
    let (left, top) = (i64::from(reach.left) - i64::from(margin), i64::from(reach.top) - i64::from(margin));
    let (right, bottom) =
        (i64::from(reach.right) - 1 + i64::from(margin), i64::from(reach.bottom) - 1 + i64::from(margin));
    let (x0, y0) = (i64::from(from.0), i64::from(from.1));
    let (dx, dy) = (i64::from(to.0) - x0, i64::from(to.1) - y0);
    // Les fractions de t (numérateur, dénominateur positif) où le trait
    // entre dans le rectangle et en sort.
    let (mut enter, mut leave) = ((0i128, 1i128), (1i128, 1i128));
    for (p, q) in [(-dx, x0 - left), (dx, right - x0), (-dy, y0 - top), (dy, bottom - y0)] {
        let (p, q) = (i128::from(p), i128::from(q));
        if p == 0 {
            if q < 0 {
                return None;
            }
            continue;
        }
        if p < 0 {
            let t = (-q, -p);
            if t.0 * enter.1 > enter.0 * t.1 {
                enter = t;
            }
        } else if q * leave.1 < leave.0 * p {
            leave = (q, p);
        }
    }
    if enter.0 * leave.1 > leave.0 * enter.1 {
        return None;
    }
    Some((enter, leave))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_far_outside_is_cut_to_what_it_can_reach() {
        let mut pixels = alloc::vec![0u32; 16 * 16];
        let pen = super::super::pen::Pen::BLACK;
        let white = super::super::pen::Pen { color: ColorRef(0xFF_FFFF), ..pen };
        let all = [Rect::new(0, 0, 16, 16)];
        {
            let mut bitmap = Bitmap::new(&mut pixels, 16, 16, 16, PixelLayout::Bgrx).unwrap();
            // Across the surface from two billion pixels on each side: the
            // row, and nothing else, in a few steps.
            bitmap.draw_line((-2_000_000_000, 5), (2_000_000_000, 5), &white, &all);
            // Where Task Manager hung (a button's prefix underline from a
            // LOGFONT never filled): far away, and through nothing.
            bitmap.draw_line((0x56FB_AE85, 0x28F8_1DE0), (i32::MIN, i32::MAX), &white, &all);
        }
        let row = |pixels: &[u32], y: usize| pixels[y * 16..(y + 1) * 16].iter().filter(|&&p| p != 0).count();
        assert_eq!(row(&pixels, 5), 16, "the whole row");
        assert_eq!(pixels.iter().filter(|&&p| p != 0).count(), 16, "only it");
        // A diagonal from far up-left: the same pixels as the short one.
        let mut far = alloc::vec![0u32; 16 * 16];
        let mut near = alloc::vec![0u32; 16 * 16];
        Bitmap::new(&mut far, 16, 16, 16, PixelLayout::Bgrx).unwrap().draw_line(
            (-100_000, -100_000),
            (15, 15),
            &white,
            &all,
        );
        Bitmap::new(&mut near, 16, 16, 16, PixelLayout::Bgrx).unwrap().draw_line((0, 0), (15, 15), &white, &all);
        assert_eq!(far, near);
        assert_eq!(cut_steps((-50_000, 40), (50_000, 40), Rect::new(0, 0, 16, 16), 1), None, "below it");
    }

    #[test]
    fn the_mix_modes_are_rop3_without_a_source() {
        use abi::gdi::{R2_BLACK, R2_COPYPEN, R2_NOT, R2_WHITE, R2_XORPEN};
        assert_eq!(rop3_of_rop2(R2_COPYPEN), 0xF0, "PATCOPY");
        assert_eq!(rop3_of_rop2(R2_XORPEN), 0x5A, "PATINVERT");
        assert_eq!(rop3_of_rop2(R2_NOT), 0x55, "DSTINVERT");
        assert_eq!((rop3_of_rop2(R2_BLACK), rop3_of_rop2(R2_WHITE)), (0x00, 0xFF), "BLACKNESS, WHITENESS");
        assert_eq!(rop3_of_rop2(11), 0xAA, "R2_NOP: the destination");
        assert_eq!((rop3_of_rop2(0), rop3_of_rop2(17)), (0xF0, 0xF0), "out of range: R2_COPYPEN");
    }

    #[test]
    fn a_segment_stops_before_its_last_pixel_and_mixes_by_its_mode() {
        let pen = super::super::pen::Pen::BLACK;
        let all = [Rect::new(0, 0, 16, 16)];
        let mut pixels = alloc::vec![0x0012_3456u32; 16 * 16];
        {
            let mut bitmap = Bitmap::new(&mut pixels, 16, 16, 16, PixelLayout::Bgrx).unwrap();
            bitmap.draw_segment((2, 3), (8, 3), &pen, abi::gdi::R2_NOT, &all);
            // A point: nothing (LineTo to where it is).
            bitmap.draw_segment((5, 9), (5, 9), &pen, abi::gdi::R2_NOT, &all);
        }
        let row: alloc::vec::Vec<u32> = pixels[3 * 16..4 * 16].to_vec();
        assert!(row[2..8].iter().all(|&p| p == 0x00ED_CBA9), "inverted, from 2 to 7");
        assert_eq!((row[1], row[8]), (0x0012_3456, 0x0012_3456), "not the last pixel");
        assert_eq!(pixels[9 * 16 + 5], 0x0012_3456, "a point draws nothing");
    }

    #[test]
    fn a_line_takes_its_pen_s_colour_in_the_surface_s_order() {
        // A red pen (COLORREF 0x0000FF): red on both layouts, not blue.
        let red = super::super::pen::Pen { color: ColorRef::rgb(255, 0, 0), ..super::super::pen::Pen::BLACK };
        for layout in [PixelLayout::Bgrx, PixelLayout::Rgbx] {
            let mut pixels = alloc::vec![0u32; 16 * 16];
            Bitmap::new(&mut pixels, 16, 16, 16, layout).unwrap().draw_line(
                (0, 0),
                (4, 0),
                &red,
                &[Rect::new(0, 0, 16, 16)],
            );
            assert_eq!(layout.color(pixels[2]), ColorRef::rgb(255, 0, 0), "{layout:?}");
        }
    }

    #[test]
    fn a_pen_wider_than_the_surface_draws_as_one_as_wide() {
        // CreatePen takes any width: 2^31 - 1 would loop that many times
        // per pixel, and widen the cut of a far line to all its steps.
        let all = [Rect::new(0, 0, 16, 16)];
        let white = super::super::pen::Pen { color: ColorRef(0xFF_FFFF), ..super::super::pen::Pen::BLACK };
        let draw = |width: i32| {
            let mut pixels = alloc::vec![0u32; 16 * 16];
            let pen = super::super::pen::Pen { width, ..white };
            let mut bitmap = Bitmap::new(&mut pixels, 16, 16, 16, PixelLayout::Bgrx).unwrap();
            bitmap.draw_line((-2_000_000_000, 15), (2_000_000_000, 15), &pen, &all);
            bitmap.draw_line((3, 3), (12, 9), &pen, &all);
            pixels
        };
        assert_eq!(draw(i32::MAX), draw(16), "nothing more than the surface's side");
        assert_ne!(draw(16), draw(1), "the width still counts");
        let mut pixels = alloc::vec![0u32; 16 * 8];
        let bitmap = Bitmap::new(&mut pixels, 16, 8, 16, PixelLayout::Bgrx).unwrap();
        let widths = [i32::MAX, 17, 16, 3, 1, 0, -5, i32::MIN].map(|width| bitmap.line_thickness(width));
        assert_eq!(widths, [16, 16, 16, 3, 1, 1, 1, 1], "between 1 and the larger side");
    }

    /// The pixels of the whole walk from `from` to `to` (the same Bresenham
    /// as `draw_line`, every step, on 64 bits), a pixel on two for a
    /// dotted pen: what a cut line must give.
    fn walked(from: (i32, i32), to: (i32, i32), dotted: bool, size: usize) -> alloc::vec::Vec<u32> {
        let mut pixels = alloc::vec![0u32; size * size];
        let (x1, y1) = (i64::from(to.0), i64::from(to.1));
        let (mut x, mut y) = (i64::from(from.0), i64::from(from.1));
        let (dx, dy) = (x1.abs_diff(x) as i64, -(y1.abs_diff(y) as i64));
        let (sx, sy) = (if x < x1 { 1 } else { -1 }, if y < y1 { 1 } else { -1 });
        let (mut error, mut step) = (dx + dy, 0u64);
        loop {
            let inside = (0..size as i64).contains(&x) && (0..size as i64).contains(&y);
            if inside && (!dotted || step.is_multiple_of(2)) {
                pixels[y as usize * size + x as usize] = 0xFF_FFFF;
            }
            if x == x1 && y == y1 {
                return pixels;
            }
            let twice = 2 * error;
            if twice >= dy {
                error += dy;
                x += sx;
            }
            if twice <= dx {
                error += dx;
                y += sy;
            }
            step += 1;
        }
    }

    #[test]
    fn the_state_after_k_steps_is_the_walk_s() {
        // Every line between points of a 21 x 21 square: the closed form at
        // each step is where the walk is.
        for (x0, y0, x1, y1) in (0..21 * 21 * 21 * 21).map(|i| (i % 21 - 10, i / 21 % 21 - 10, i / 441 % 21, i / 9261))
        {
            let (from, to) = ((x0, y0), (x1 - 10, y1 - 10));
            let mut walk = LineWalk::at(from, to, 0);
            let steps = u64::from(from.0.abs_diff(to.0).max(from.1.abs_diff(to.1)));
            for k in 0..=steps {
                let state = LineWalk::at(from, to, k);
                assert_eq!((state.x, state.y, state.error), (walk.x, walk.y, walk.error), "{from:?} to {to:?}, {k}");
                walk.advance();
            }
        }
    }

    #[test]
    fn a_cut_line_keeps_the_pixels_and_the_dots_of_the_whole_one() {
        let white = super::super::pen::Pen { color: ColorRef(0xFF_FFFF), ..super::super::pen::Pen::BLACK };
        // PS_DOT (2): any style but PS_SOLID and PS_NULL is dotted.
        let dots = super::super::pen::Pen { style: 2, ..white };
        let drawn = |from, to, pen: &super::super::pen::Pen| {
            let mut pixels = alloc::vec![0u32; 16 * 16];
            Bitmap::new(&mut pixels, 16, 16, 16, PixelLayout::Bgrx).unwrap().draw_line(
                from,
                to,
                pen,
                &[Rect::new(0, 0, 16, 16)],
            );
            pixels
        };
        // A slope that is not 1: the same rows as the whole walk.
        let slope = ((-20_000, -10_000), (15, 10));
        assert_eq!(drawn(slope.0, slope.1, &white), walked(slope.0, slope.1, false, 16));
        // Dotted: the same phase (the even steps from the start).
        let row = ((-20_000, 5), (15, 5));
        assert_eq!(drawn(row.0, row.1, &dots), walked(row.0, row.1, true, 16));
        // A shallow slope across a larger surface (0.35, from and to far
        // away): the rows of the whole walk, not of a line between rounded
        // cut ends.
        let large = |from, to| {
            let mut pixels = alloc::vec![0u32; 100 * 100];
            Bitmap::new(&mut pixels, 100, 100, 100, PixelLayout::Bgrx).unwrap().draw_line(
                from,
                to,
                &white,
                &[Rect::new(0, 0, 100, 100)],
            );
            pixels
        };
        let shallow = ((-20_000, -7_000), (20_000, 7_000));
        assert_eq!(large(shallow.0, shallow.1), walked(shallow.0, shallow.1, false, 100));
        // Lines of all directions, from and to far away.
        let mut seed = 0x2545_F491_u32;
        let mut next = |range: i32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed % (2 * range as u32 + 1)) as i32 - range
        };
        for _ in 0..200 {
            let from = (next(30_000), next(30_000));
            let to = (next(40) + 8, next(40) + 8);
            let (from, to) = if next(1) > 0 { (from, to) } else { (to, from) };
            assert_eq!(drawn(from, to, &white), walked(from, to, false, 16), "{from:?} to {to:?}");
            assert_eq!(drawn(from, to, &dots), walked(from, to, true, 16), "{from:?} to {to:?}, dotted");
        }
    }

    #[test]
    fn a_color_becomes_the_pixel_of_its_layout() {
        let blue = ColorRef::rgb(58, 110, 165);
        assert_eq!(blue, ColorRef(0x00A5_6E3A), "COLORREF is 0x00BBGGRR");
        assert_eq!(PixelLayout::Bgrx.pixel(blue), 0x003A_6EA5, "bytes A5 6E 3A: blue, green, red");
        assert_eq!(PixelLayout::Rgbx.pixel(blue), 0x00A5_6E3A, "bytes 3A 6E A5: red, green, blue");
    }

    #[test]
    fn a_pixel_gives_back_its_colour() {
        let color = ColorRef::rgb(1, 2, 3);
        for layout in [PixelLayout::Bgrx, PixelLayout::Rgbx] {
            assert_eq!(layout.color(layout.pixel(color)), color, "{layout:?}");
        }
    }

    #[test]
    fn coverage_blends_toward_its_colour_within_the_clip() {
        let mut pixels = [PixelLayout::Rgbx.pixel(ColorRef::rgb(0, 0, 0)); 4 * 2];
        let mut bitmap = Bitmap::new(&mut pixels, 4, 2, 4, PixelLayout::Rgbx).unwrap();
        let white = ColorRef::rgb(255, 255, 255);
        // A 3 × 2 mask at (1, 0), cut at x = 3.
        bitmap.blend_coverage((1, 0), 3, &[255, 128, 255, 0, 64, 255], white, Rect::new(0, 0, 3, 2));
        let at = |x: u32, y: u32| PixelLayout::Rgbx.color(bitmap.pixel(x, y).unwrap());
        assert_eq!(at(0, 0), ColorRef::rgb(0, 0, 0), "outside the mask");
        assert_eq!(at(1, 0), white, "covered");
        assert_eq!(at(2, 0), ColorRef::rgb(128, 128, 128), "half covered");
        assert_eq!(at(3, 0), ColorRef::rgb(0, 0, 0), "clipped");
        assert_eq!((at(1, 1), at(2, 1)), (ColorRef::rgb(0, 0, 0), ColorRef::rgb(64, 64, 64)));
    }

    #[test]
    fn a_rectangle_is_filled_within_the_surface() {
        let mut pixels = [0u32; 5 * 4];
        let mut bitmap = Bitmap::new(&mut pixels, 4, 4, 5, PixelLayout::Bgrx).unwrap();
        bitmap.fill_rect(Rect::new(2, 1, 9, 3), ColorRef::rgb(0xFF, 0, 0));
        let red = 0x00FF_0000;
        assert_eq!((bitmap.pixel(1, 1), bitmap.pixel(2, 1), bitmap.pixel(3, 2)), (Some(0), Some(red), Some(red)));
        assert_eq!((bitmap.pixel(2, 0), bitmap.pixel(2, 3), bitmap.pixel(4, 1)), (Some(0), Some(0), None));
        assert_eq!(pixels[5 + 4], 0, "the padding of a row past the width is left alone");
    }

    #[test]
    fn empty_or_outside_rectangles_draw_nothing() {
        let mut pixels = [0u32; 16];
        let mut bitmap = Bitmap::new(&mut pixels, 4, 4, 4, PixelLayout::Bgrx).unwrap();
        bitmap.fill_rect(Rect::new(3, 3, 3, 9), ColorRef::rgb(1, 2, 3));
        bitmap.fill_rect(Rect::new(-5, -5, 0, 2), ColorRef::rgb(1, 2, 3));
        bitmap.fill_rect(Rect::new(4, 0, 8, 4), ColorRef::rgb(1, 2, 3));
        assert!(pixels.iter().all(|&pixel| pixel == 0));
    }

    #[test]
    fn the_raster_operations_of_pat_blt() {
        let (p, d) = (0b1100, 0b1010);
        assert_eq!(rop3_without_source(0xF0, p, d) & 0xF, p, "PATCOPY");
        assert_eq!(rop3_without_source(0x5A, p, d) & 0xF, p ^ d, "PATINVERT");
        assert_eq!(rop3_without_source(0x55, p, d) & 0xF, !d & 0xF, "DSTINVERT");
        assert_eq!(rop3_without_source(0x00, p, d), 0, "BLACKNESS");
        assert_eq!(rop3_without_source(0xFF, p, d), u32::MAX, "WHITENESS");
        assert_eq!(rop3_without_source(0x0A, p, d) & 0xF, !p & d & 0xF, "PDna");
        assert_eq!(rop3_without_source(0xA0, p, d) & 0xF, p & d, "DPa");
    }

    #[test]
    fn pat_blt_combines_the_brush_with_the_screen() {
        let mut pixels = [0x0012_3456u32; 4];
        let mut bitmap = Bitmap::new(&mut pixels, 2, 2, 2, PixelLayout::Bgrx).unwrap();
        bitmap.pat_blt(Rect::new(1, 0, 5, 2), ColorRef::rgb(0xFF, 0, 0), 0x5A);
        assert_eq!(bitmap.pixel(0, 0), Some(0x0012_3456), "outside");
        assert_eq!(bitmap.pixel(1, 1), Some(0x00ED_3456), "PATINVERT: red flips 0x12");
        bitmap.pat_blt(Rect::new(0, 0, 1, 1), ColorRef(0), 0xFF);
        assert_eq!(bitmap.pixel(0, 0), Some(0x00FF_FFFF), "WHITENESS leaves the unused byte zero");
        bitmap.pat_blt(Rect::new(0, 1, 2, 2), ColorRef::rgb(0, 0, 0xFF), PATCOPY);
        assert_eq!((bitmap.pixel(0, 1), bitmap.pixel(1, 1)), (Some(0xFF), Some(0xFF)));
    }

    #[test]
    fn a_mono_pattern_repeats_from_the_brush_origin() {
        let mut pixels = [0x0012_3456u32; 10 * 3];
        let mut bitmap = Bitmap::new(&mut pixels, 10, 3, 10, PixelLayout::Bgrx).unwrap();
        let fill = MonoFill {
            rows: [0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA],
            zero: ColorRef::rgb(0, 0, 0),
            one: ColorRef::rgb(0xFF, 0xFF, 0xFF),
            origin: (1, 0),
        };
        bitmap.pat_blt_mono(Rect::new(0, 0, 12, 2), &fill, PATCOPY);
        let row =
            |bitmap: &Bitmap<'_>, y: u32| -> [u32; 10] { core::array::from_fn(|x| bitmap.pixel(x as u32, y).unwrap()) };
        let (black, white) = (0, 0x00FF_FFFF);
        assert_eq!(row(&bitmap, 0)[..4], [white, black, white, black], "0x55 from x = 1: x = 0 is its last bit");
        assert_eq!(row(&bitmap, 1)[..4], [black, white, black, white], "0xAA on the next row");
        assert_eq!(row(&bitmap, 0)[8..], [white, black], "it repeats every 8 pixels");
        assert_eq!(row(&bitmap, 2), [0x0012_3456; 10], "outside the rectangle");
        bitmap.pat_blt_mono(Rect::new(0, 2, 2, 3), &MonoFill { origin: (-7, -6), ..fill }, 0x5A);
        assert_eq!(row(&bitmap, 2)[..3], [0x00ED_CBA9, 0x0012_3456, 0x0012_3456], "PATINVERT; a negative origin");
    }

    #[test]
    fn a_tile_repeats_from_the_brush_origin_in_its_colours_or_in_those_of_the_dc() {
        let mut pixels = [0x0012_3456u32; 8 * 3];
        let mut bitmap = Bitmap::new(&mut pixels, 8, 3, 8, PixelLayout::Rgbx).unwrap();
        // 3 x 2: red, green, blue; white, black, white.
        let motif = [0xFFFF_0000, 0x0000_FF00, 0x0000_00FF, 0x00FF_FFFF, 0, 0x00FF_FFFF];
        let fill = TileFill { size: (3, 2), pixels: Arc::new(motif.to_vec()), colors: None, origin: (1, -1) };
        let row =
            |bitmap: &Bitmap<'_>, y: u32| -> [u32; 8] { core::array::from_fn(|x| bitmap.pixel(x as u32, y).unwrap()) };
        bitmap.pat_blt_tile(Rect::new(-5, 1, 6, 9), &fill, PATCOPY);
        let (red, green, blue, kept) = (0xFF, 0xFF00, 0x00FF_0000, 0x0012_3456);
        assert_eq!(row(&bitmap, 0), [kept; 8], "above the rectangle");
        assert_eq!(row(&bitmap, 1), [blue, red, green, blue, red, green, kept, kept], "red falls on x = 1");
        assert_eq!(row(&bitmap, 2)[..4], [0x00FF_FFFF, 0x00FF_FFFF, 0, 0x00FF_FFFF], "its second row");
        let colors = Some((ColorRef::rgb(1, 0, 0), ColorRef::rgb(2, 0, 0)));
        bitmap.pat_blt_tile(Rect::new(0, 2, 3, 3), &TileFill { colors, ..fill.clone() }, PATCOPY);
        assert_eq!(row(&bitmap, 2)[..3], [2, 2, 1], "a monochrome one: the text's colour for black");
        bitmap.pat_blt_tile(Rect::new(6, 1, 8, 2), &TileFill { origin: (i32::MIN, i32::MAX), ..fill }, 0x5A);
        assert_ne!(row(&bitmap, 1)[6..], [kept; 2], "PATINVERT, an origin far away");
    }

    #[test]
    fn the_rows_of_a_bottom_up_dib_go_up_from_the_last() {
        let mut pixels = [0u32; 3 * 2];
        let mut bitmap = Bitmap::new(&mut pixels, 3, 2, 3, PixelLayout::Bgrx).unwrap().bottom_up();
        bitmap.fill_rect(Rect::new(0, 0, 2, 1), ColorRef::rgb(0, 0, 0xFF));
        bitmap.pat_blt(Rect::new(2, 1, 3, 2), ColorRef::rgb(0, 0xFF, 0), PATCOPY);
        bitmap.blend_coverage((0, 1), 1, &[255], ColorRef::rgb(0xFF, 0, 0), Rect::new(0, 0, 3, 2));
        assert_eq!((bitmap.pixel(0, 0), bitmap.pixel(0, 1)), (Some(0xFF), Some(0x00FF_0000)));
        assert_eq!(pixels, [0x00FF_0000, 0, 0x0000_FF00, 0xFF, 0xFF, 0], "the top row is the last in memory");
    }

    #[test]
    fn the_raster_operations_with_a_source() {
        let (p, s, d) = (0b1111_0000, 0b1100_1100, 0b1010_1010);
        assert_eq!(rop3(0xCC, p, s, d) & 0xFF, s, "SRCCOPY");
        assert_eq!(rop3(0x66, p, s, d) & 0xFF, s ^ d, "SRCINVERT");
        assert_eq!(rop3(0x88, p, s, d) & 0xFF, s & d, "SRCAND");
        assert_eq!(rop3(0xEE, p, s, d) & 0xFF, s | d, "SRCPAINT");
        assert_eq!(rop3(0xC0, p, s, d) & 0xFF, p & s, "MERGECOPY");
        assert_eq!(rop3(0x33, p, s, d) & 0xFF, !s & 0xFF, "NOTSRCCOPY");
        for rop in 0..=255u8 {
            assert_eq!(rop3(rop, p, s, d) & 0xFF, u32::from(rop), "a ROP3 code is its result on 0xF0, 0xCC, 0xAA");
        }
        for rop in [0x00u8, 0x5A, 0xA0, 0xF0, 0xFF] {
            assert_eq!(rop3(rop, p, s, d), rop3_without_source(rop, p, d), "{rop:#x} does not use the source");
        }
    }

    #[test]
    fn blt_copies_from_another_surface_within_both() {
        let mut source = [0u32; 4 * 3];
        for (i, pixel) in source.iter_mut().enumerate() {
            *pixel = i as u32 + 1;
        }
        let source = Bitmap::new(&mut source, 4, 3, 4, PixelLayout::Bgrx).unwrap().bottom_up();
        let mut pixels = [0u32; 5 * 2];
        let mut dest = Bitmap::new(&mut pixels, 5, 2, 5, PixelLayout::Bgrx).unwrap();
        // The source's (2, 1) at (0, 0): two columns are left of the source,
        // past (4, y), cut.
        dest.blt_from(Rect::new(0, 0, 5, 2), &source, (2, 1), SRCCOPY, ColorRef(0));
        // Bottom-up: the source's row 1 is its second row in memory (5..8),
        // row 2 its first (1..4).
        assert_eq!(pixels, [7, 8, 0, 0, 0, 3, 4, 0, 0, 0]);
    }

    #[test]
    fn blt_converts_between_layouts_and_combines() {
        let red = ColorRef::rgb(0xFF, 0, 0);
        let mut source = [PixelLayout::Bgrx.pixel(red)];
        let source = Bitmap::new(&mut source, 1, 1, 1, PixelLayout::Bgrx).unwrap();
        let mut pixels = [PixelLayout::Rgbx.pixel(ColorRef::rgb(0, 0, 0xFF)); 2];
        let mut dest = Bitmap::new(&mut pixels, 2, 1, 2, PixelLayout::Rgbx).unwrap();
        dest.blt_from(Rect::new(0, 0, 1, 1), &source, (0, 0), SRCCOPY, ColorRef(0));
        assert_eq!(PixelLayout::Rgbx.color(pixels[0]), red, "converted");
        let mut dest = Bitmap::new(&mut pixels, 2, 1, 2, PixelLayout::Rgbx).unwrap();
        dest.blt_from(Rect::new(1, 0, 2, 1), &source, (0, 0), 0xEE, ColorRef(0));
        assert_eq!(PixelLayout::Rgbx.color(pixels[1]), ColorRef::rgb(0xFF, 0, 0xFF), "SRCPAINT");
    }

    #[test]
    fn a_rop_with_a_source_keeps_the_alpha_byte() {
        // NOTSRCAND (D and not S): under a white mask pixel the destination
        // keeps its alpha, under a black one all of it.
        let mut mask = [0x00FF_FFFFu32, 0];
        let source = Bitmap::new(&mut mask, 2, 1, 2, PixelLayout::Bgrx).unwrap();
        let mut pixels = [0x8012_3456u32, 0xFF65_4321];
        let mut dest = Bitmap::new(&mut pixels, 2, 1, 2, PixelLayout::Bgrx).unwrap();
        dest.blt_from(Rect::new(0, 0, 2, 1), &source, (0, 0), 0x22, ColorRef(0));
        assert_eq!(pixels, [0x8000_0000, 0xFF65_4321]);
    }

    #[test]
    fn blt_within_reads_each_pixel_before_writing_it() {
        let numbered = || core::array::from_fn::<u32, 16, _>(|i| i as u32);
        for (from, rop) in [((0, 1), SRCCOPY), ((0, 1), 0x66), ((1, 0), 0x66), ((0, 0), SRCCOPY)] {
            // Down by one row (a scroll up), left by one column, or onto itself.
            let mut pixels = numbered();
            let mut bitmap = Bitmap::new(&mut pixels, 4, 4, 4, PixelLayout::Bgrx).unwrap();
            bitmap.blt_within(Rect::new(0, 0, 4, 4), from, rop, ColorRef(0));
            let mut expected = numbered();
            for y in 0..4 {
                for x in 0..4 {
                    let (sx, sy) = (x + from.0 as usize, y + from.1 as usize);
                    if sx < 4 && sy < 4 {
                        let (s, d) = (numbered()[sy * 4 + sx], numbered()[y * 4 + x]);
                        expected[y * 4 + x] = rop3(rop, 0, s, d);
                    }
                }
            }
            assert_eq!(pixels, expected, "from {from:?}, ROP {rop:#x}");
        }
        // Up by one row (a scroll down), right by one column.
        let mut pixels = numbered();
        let mut bitmap = Bitmap::new(&mut pixels, 4, 4, 4, PixelLayout::Bgrx).unwrap().bottom_up();
        bitmap.blt_within(Rect::new(1, 1, 4, 4), (0, 0), SRCCOPY, ColorRef(0));
        let at = |bitmap: &Bitmap<'_>, x, y| bitmap.pixel(x, y).unwrap();
        assert_eq!((at(&bitmap, 1, 1), at(&bitmap, 3, 3), at(&bitmap, 0, 3)), (12, 6, 0));
    }

    #[test]
    fn a_rectangle_around_points() {
        assert_eq!(Rect::around([(3, 9), (-2, 4)], 2), Rect::new(-4, 2, 6, 12));
        assert_eq!(Rect::around([(5, 6)], 0), Rect::new(5, 6, 6, 7), "a pixel");
        assert_eq!(Rect::around([(5, 6)], -7), Rect::new(5, 6, 6, 7), "a width that the caller gives");
        assert!(Rect::around([], 3).is_empty());
        let far = Rect::around([(i32::MIN, 0), (i32::MAX, 1)], i32::MAX);
        assert_eq!((far.left, far.right), (i32::MIN, i32::MAX), "nothing wraps");
    }

    /// Ce que `draw` fait sur une surface de `size` pixels, entière puis par
    /// tuiles de `tile` pixels.
    fn whole_and_tiled(
        size: (u32, u32),
        tile: (i32, i32),
        draw: impl Fn(&mut Bitmap<'_>),
    ) -> [alloc::vec::Vec<u32>; 2] {
        let start: alloc::vec::Vec<u32> =
            (0..size.0 * size.1).map(|at| at.wrapping_mul(0x0001_0307) & 0xFF_FFFF).collect();
        let mut whole = start.clone();
        draw(&mut Bitmap::new(&mut whole, size.0, size.1, size.0, PixelLayout::Bgrx).unwrap());
        let mut tiled = start;
        for top in (0..size.1 as i32).step_by(tile.1 as usize) {
            for left in (0..size.0 as i32).step_by(tile.0 as usize) {
                let window = Rect::new(left, top, left + tile.0, top + tile.1).intersect(&Rect::new(
                    0,
                    0,
                    size.0 as i32,
                    size.1 as i32,
                ));
                let place = |x: i32, y: i32| (y * size.0 as i32 + x) as usize;
                let mut pixels: alloc::vec::Vec<u32> = (window.top..window.bottom)
                    .flat_map(|y| tiled[place(window.left, y)..place(window.right, y)].to_vec())
                    .collect();
                draw(&mut Bitmap::tile(&mut pixels, window, size, PixelLayout::Bgrx).unwrap());
                let width = (window.right - window.left) as usize;
                for (y, row) in (window.top..).zip(pixels.chunks_exact(width)) {
                    tiled[place(window.left, y)..place(window.right, y)].copy_from_slice(row);
                }
            }
        }
        [whole, tiled]
    }

    #[test]
    fn drawing_on_each_tile_draws_on_the_whole_surface() {
        use super::super::pen::Pen;
        let (red, gray) = (ColorRef::rgb(255, 0, 0), ColorRef::rgb(0x80, 0x80, 0x80));
        let clip = [Rect::new(1, 1, 30, 9), Rect::new(3, 9, 25, 20)];
        let fill =
            MonoFill { rows: [0x81, 0x42, 0x24, 0x18, 0xF0, 0x0F, 0xAA, 0x55], zero: red, one: gray, origin: (3, -2) };
        let motif = Arc::new((0..5 * 3).map(|at| at * 0x0011_2305).collect());
        let motif = TileFill { size: (5, 3), pixels: motif, colors: None, origin: (4, -7) };
        let coverage: alloc::vec::Vec<u8> = (0..12 * 9).map(|at| (at * 7) as u8).collect();
        let row: alloc::vec::Vec<u8> = (0..4 * 20).map(|at| at as u8).collect();
        let mut source: alloc::vec::Vec<u32> = (0..15 * 11).map(|at| at * 0x0102_0304).collect();
        let source = Bitmap::new(&mut source, 15, 11, 15, PixelLayout::Bgrx).unwrap().bottom_up();
        let thick = Pen { style: 0, width: 9, color: red };
        let dotted = Pen { style: 2, width: 1, color: gray };
        for tile in [(32, 1), (7, 1), (32, 6), (5, 4), (1, 1)] {
            let [whole, tiled] = whole_and_tiled((32, 21), tile, |surface| {
                surface.fill_rect(Rect::new(2, 1, 20, 12), gray);
                surface.pat_blt(Rect::new(-5, 4, 40, 8), red, 0x5A);
                surface.pat_blt_mono(Rect::new(6, 6, 28, 40), &fill, 0x5A);
                surface.blend_coverage((4, 10), 12, &coverage, red, Rect::new(0, 0, 14, 17));
                surface.pat_blt_tile(Rect::new(13, 9, 30, 21), &motif, 0x5A);
                surface.copy_bgra_row((9, 13), &row, true);
                surface.copy_bgra_row((9, 14), &row, false);
                surface.set_row(-3..29, 18, |at| at as u32 * 0x0301);
                surface.blt_from(Rect::new(11, 3, 40, 40), &source, (2, 1), 0x66, red);
                surface.blt_from(Rect::new(1, 15, 9, 40), &source, (0, 0), SRCCOPY, red);
                surface.draw_line((-4, -2), (33, 22), &dotted, &clip);
                surface.draw_segment((28, 2), (3, 17), &thick, 7, &clip);
                surface.set_pixel(31, 20, 5);
                surface.mix_pixel(0, 20, 0xFF_FFFF, 0x5A);
                let under = surface.pixel(7, 7);
                surface.set_pixel(7, 7, under.map_or(0, |pixel| pixel ^ 1));
            });
            assert_eq!(whole, tiled, "tiles of {tile:?}");
        }
    }

    #[test]
    fn a_tile_is_on_its_surface() {
        let mut pixels = [0u32; 6];
        let mut tile = |window| Bitmap::tile(&mut pixels, window, (8, 4), PixelLayout::Bgrx).map(|tile| tile.bounds());
        assert_eq!(tile(Rect::new(5, 2, 8, 4)), Some(Rect::new(5, 2, 8, 4)));
        assert_eq!(tile(Rect::new(6, 2, 9, 4)), None, "past the right edge");
        assert_eq!(tile(Rect::new(5, 3, 8, 5)), None, "past the last row");
        assert_eq!(tile(Rect::new(-1, 0, 2, 2)), None, "before the first column");
        assert_eq!(tile(Rect::new(5, 2, 5, 4)), None, "empty");
        assert_eq!(tile(Rect::new(0, 0, 7, 1)), None, "more pixels than given");
    }

    /// Every way to draw notes all that it writes: a screen sent from what is noted
    /// is the one drawn in memory.
    #[test]
    fn what_is_written_is_noted() {
        const SIDE: u32 = 24;
        let pen = crate::gdi::pen::Pen { style: 0, width: 3, color: ColorRef::rgb(1, 2, 3) };
        let pen = &pen;
        let red = ColorRef::rgb(255, 0, 0);
        let all = Rect::new(-5, -5, 90, 90);
        let mono = MonoFill { rows: [0xA5; 8], zero: red, one: ColorRef::rgb(0, 9, 0), origin: (1, 2) };
        let tile = TileFill { size: (2, 1), pixels: Arc::new(alloc::vec![7, 8]), colors: None, origin: (0, 0) };
        let mut other = [0x00AB_CDEF_u32; 64];
        let other = Bitmap::new(&mut other, 8, 8, 8, PixelLayout::Rgbx).unwrap();
        let draws: [&dyn Fn(&mut Bitmap<'_>); 13] = [
            &|b| b.set_pixel(23, 23, 5),
            &|b| b.set_row(-3..6, 4, |at| at as u32 + 1),
            &|b| b.copy_bgra_row((20, 7), &[9; 64], false),
            &|b| b.fill_rect(Rect::new(3, 3, 9, 5), red),
            &|b| b.blend_coverage((21, 10), 6, &[200; 18], red, all),
            &|b| b.draw_line((2, 20), (15, 12), pen, &[all]),
            &|b| b.draw_segment((15, 2), (30, 9), pen, 7, &[all]),
            &|b| b.mix_pixel(0, 23, 0x77, 0x5A),
            &|b| b.pat_blt_mono(Rect::new(10, 14, 20, 17), &mono, PATCOPY),
            &|b| b.pat_blt_tile(Rect::new(1, 9, 5, 11), &tile, PATCOPY),
            &|b| b.pat_blt(Rect::new(12, 18, 14, 22), red, 0x5A),
            &|b| b.blt_from(Rect::new(18, 18, 40, 22), &other, (0, 0), SRCCOPY, red),
            &|b| b.blt_within(Rect::new(0, 0, 24, 24), (1, 1), SRCCOPY, red),
        ];
        let mut drawn = [0x0011_2233_u32; (SIDE * SIDE) as usize];
        let mut sent = drawn;
        let mut touched = Touched::new(SIDE);
        for (at, draw) in draws.iter().enumerate() {
            let before = drawn;
            draw(&mut Bitmap::new(&mut drawn, SIDE, SIDE, SIDE, PixelLayout::Bgrx).unwrap().noting(&mut touched));
            assert!(drawn != before, "the drawing {at} writes something");
            touched.take(|y, columns| {
                let line = (y * SIDE + columns.start) as usize..(y * SIDE + columns.end) as usize;
                sent[line.clone()].copy_from_slice(&drawn[line]);
            });
            assert!(sent == drawn, "the drawing {at} is noted whole");
        }
        touched.take(|y, _| panic!("the line {y} was given already"));
    }

    #[test]
    fn a_surface_must_hold_its_rows() {
        let mut pixels = [0u32; 10];
        assert!(Bitmap::new(&mut pixels, 4, 3, 4, PixelLayout::Bgrx).is_none(), "12 pixels needed");
        assert!(Bitmap::new(&mut pixels, 4, 2, 3, PixelLayout::Bgrx).is_none(), "a stride under the width");
        assert!(Bitmap::new(&mut pixels, 4, 2, 6, PixelLayout::Bgrx).is_some(), "the last row needs no padding");
    }
}
