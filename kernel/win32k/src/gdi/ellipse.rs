//! Ellipse (`fillshap.c` et `drawing.c` de ReactOS, comme spécification) :
//! l'ellipse qui tient dans un rectangle, son contour du stylo du DC, le
//! dedans de son pinceau ([`ellipse`]). Les économiseurs d'écran et les
//! programmes de dessin s'en servent.
//!
//! La forme se calcule ligne par ligne, en entiers ([`row`]) : un pixel en est
//! si son centre y est. Son contour d'un pixel est ce qui n'a pas ses quatre
//! voisins dans la forme ; celui d'un stylo large est ce qui sépare deux
//! ellipses de même centre. Le bord droit et le bord bas du rectangle en sont
//! exclus, comme pour Rectangle, dont un stylo nul retire encore un pixel.
//!
//! Pas encore : les pointillés d'un stylo (le contour se dessine plein), Arc,
//! Pie, Chord et RoundRect.

use alloc::vec::Vec;

use super::dc::{self, Fill};
use super::dib::{rop3_of_rop2, Rect};
use super::pen::{Pen, PS_INSIDEFRAME};
use super::polyfill::clamp_point;

/// Les lignes d'une ellipse calculées et peintes à la fois : 48 Kio.
const ROWS: usize = 0x400;

/// Les colonnes, depuis la gauche, de la ligne `y` de l'ellipse de `width` par
/// `height` pixels : celles dont le centre est dans la forme, une ou deux au
/// milieu au moins (une ellipse fine touche ses quatre bords) ; `None` hors de
/// ses lignes.
fn row(width: i32, height: i32, y: i32) -> Option<(i32, i32)> {
    if width <= 0 || !(0..height).contains(&y) {
        return None;
    }
    // (2x + 1 - w)² / w² + (2y + 1 - h)² / h² <= 1.
    let (w, h) = (i128::from(width), i128::from(height));
    let from_middle = 2 * i128::from(y) + 1 - h;
    let reach = (w * w * (h * h - from_middle * from_middle) / (h * h)).isqrt() as i32;
    let left = (width - reach) / 2;
    let left = left.min((width - 1) / 2);
    Some((left, width - left))
}

/// Les colonnes de la ligne `y` de l'ellipse de `rect`, en coordonnées du
/// rectangle.
fn row_of(rect: &Rect, y: i32) -> Option<(i32, i32)> {
    let (left, right) = row(rect.right - rect.left, rect.bottom - rect.top, y - rect.top)?;
    Some((rect.left + left, rect.left + right))
}

/// `rect` élargi de `by` pixels de chaque côté (rétréci s'il est négatif).
fn grown(rect: &Rect, by: i32) -> Rect {
    Rect::new(rect.left - by, rect.top - by, rect.right + by, rect.bottom + by)
}

/// Une ellipse à dessiner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ellipse {
    /// Ce qui tient toute la forme.
    outer: Rect,
    /// Ce qui tient son dedans, sous un stylo large ; `None` pour un contour
    /// d'un pixel.
    inner: Option<Rect>,
    /// Sans contour : un stylo nul.
    bare: bool,
}

impl Ellipse {
    /// L'ellipse du rectangle de (`left`, `top`) à (`right`, `bottom`), ses
    /// coins en tout ordre, tracée par `pen` ; `None` si elle est vide.
    pub fn new((left, top): (i32, i32), (right, bottom): (i32, i32), pen: &Pen) -> Option<Self> {
        let mut rect = Rect::new(left.min(right), top.min(bottom), left.max(right), top.max(bottom));
        let bare = pen.is_null();
        if bare {
            (rect.right, rect.bottom) = (rect.right - 1, rect.bottom - 1);
        }
        if rect.is_empty() {
            return None;
        }
        // A pen no wider than what it goes around.
        let width = pen.width.min((rect.right - rect.left).max(rect.bottom - rect.top));
        if bare || width <= 1 {
            return Some(Self { outer: rect, inner: None, bare });
        }
        let outside = if pen.style == PS_INSIDEFRAME { 0 } else { width / 2 };
        Some(Self { outer: grown(&rect, outside), inner: Some(grown(&rect, outside - width)), bare })
    }

    /// Le dedans de la ligne `y` : ce que le pinceau remplit.
    fn inside(&self, y: i32) -> Option<(i32, i32)> {
        if let Some(inner) = &self.inner {
            return row_of(inner, y);
        }
        let (left, right) = row_of(&self.outer, y)?;
        if self.bare {
            return Some((left, right));
        }
        let (above, below) = (row_of(&self.outer, y - 1)?, row_of(&self.outer, y + 1)?);
        let left = (left + 1).max(above.0).max(below.0);
        let right = (right - 1).min(above.1).min(below.1);
        (left < right).then_some((left, right))
    }

    /// Les lignes qui touchent `bounds` : le dedans, et le contour.
    pub fn parts(&self, bounds: &Rect) -> (Vec<Rect>, Vec<Rect>) {
        let (mut fill, mut outline) = (Vec::new(), Vec::new());
        for y in self.outer.top.max(bounds.top)..self.outer.bottom.min(bounds.bottom) {
            let Some((left, right)) = row_of(&self.outer, y) else { continue };
            match self.inside(y) {
                Some((from, to)) => {
                    fill.push(Rect::new(from, y, to, y + 1));
                    outline.push(Rect::new(left, y, from, y + 1));
                    outline.push(Rect::new(to, y, right, y + 1));
                }
                None => outline.push(Rect::new(left, y, right, y + 1)),
            }
        }
        outline.retain(|part| !part.is_empty());
        (fill, outline)
    }
}

/// `area` par suites de [`ROWS`] lignes, de haut en bas : un programme choisit
/// la hauteur d'une ellipse, et chaque ligne en prend 48 octets.
fn bands(area: Rect) -> impl Iterator<Item = Rect> {
    let rows = if area.is_empty() { 0..0 } else { area.top..area.bottom };
    rows.step_by(ROWS)
        .map(move |top| Rect::new(area.left, top, area.right, area.bottom.min(top.saturating_add(ROWS as i32))))
}

/// NtGdiEllipse : sur le DC `hdc`, l'ellipse du rectangle de `corner` à `far`
/// (coordonnées logiques) ; son dedans prend le pinceau du DC, son contour le
/// stylo ([`dc::line_pen`]), par son mode de mélange. `Ok(false)` pour un DC
/// sans attributs. `Err` : l'erreur de Win32.
///
/// # Errors
/// `ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn ellipse(hdc: u32, corner: (i32, i32), far: (i32, i32)) -> Result<bool, u32> {
    let dc = dc::lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    let Some((_, attr)) = dc.state().owner else { return Ok(false) };
    let brush = dc::fill_brush(&dc, attr, None, false).ok().flatten();
    let pen = dc::line_pen(&dc);
    let state = dc.state();
    let (dx, dy) = dc::logical_origin(&state, None);
    let device = |(x, y): (i32, i32)| clamp_point((x.saturating_add(dx), y.saturating_add(dy)));
    let Some(shape) = Ellipse::new(device(corner), device(far), &pen) else { return Ok(true) };
    let rao = state.rao();
    let fill = brush.map_or(Fill::Nothing, |brush| dc::fill_of(&state, &brush, None));
    let (rop2, _) = dc::draw_modes(&state);
    let rop3 = rop3_of_rop2(rop2);
    for band in bands(shape.outer.intersect(&rao.bounds())) {
        let (inside, outline) = shape.parts(&band);
        state.draw_in(band, |surface| {
            for part in rao.rects() {
                for line in &inside {
                    fill.apply(surface, part.intersect(line), rop3);
                }
                for line in &outline {
                    surface.pat_blt(part.intersect(line), pen.color, rop3);
                }
            }
        });
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::super::pen::{PS_NULL, PS_SOLID};
    use super::*;
    use alloc::string::String;

    /// La forme, une ligne de texte par ligne : `#` son contour, `o` son
    /// dedans.
    fn picture(shape: &Ellipse, width: i32, height: i32) -> Vec<String> {
        let (fill, outline) = shape.parts(&Rect::new(0, 0, width, height));
        let has = |parts: &[Rect], x: i32, y: i32| parts.iter().any(|part| part.contains(x, y));
        let at = |x: i32, y: i32| match (has(&fill, x, y), has(&outline, x, y)) {
            (true, true) => 'X',
            (true, false) => 'o',
            (false, true) => '#',
            (false, false) => '.',
        };
        (0..height).map(|y| (0..width).map(|x| at(x, y)).collect()).collect()
    }

    fn pen(style: u32, width: i32) -> Pen {
        Pen { style, width, ..Pen::BLACK }
    }

    #[test]
    fn a_circle_has_an_outline_of_one_pixel() {
        let shape = Ellipse::new((0, 0), (8, 8), &Pen::BLACK).unwrap();
        let expected = ["..####..", ".#oooo#.", "#oooooo#", "#oooooo#", "#oooooo#", "#oooooo#", ".#oooo#.", "..####.."];
        assert_eq!(picture(&shape, 8, 8), expected);
        assert_eq!(Ellipse::new((8, 8), (0, 0), &Pen::BLACK), Some(shape), "its corners in any order");
    }

    #[test]
    fn without_a_pen_the_brush_fills_one_pixel_less() {
        let shape = Ellipse::new((0, 0), (6, 6), &pen(PS_NULL, 1)).unwrap();
        assert_eq!(picture(&shape, 6, 6), [".ooo..", "ooooo.", "ooooo.", "ooooo.", ".ooo..", "......"]);
    }

    #[test]
    fn a_wide_pen_goes_around_the_edge() {
        let centered = Ellipse::new((2, 2), (12, 12), &pen(PS_SOLID, 4)).unwrap();
        assert_eq!((centered.outer, centered.inner), (Rect::new(0, 0, 14, 14), Some(Rect::new(4, 4, 10, 10))));
        let within = Ellipse::new((2, 2), (12, 12), &pen(PS_INSIDEFRAME, 4)).unwrap();
        assert_eq!((within.outer, within.inner), (Rect::new(2, 2, 12, 12), Some(Rect::new(6, 6, 8, 8))));
        assert!(picture(&centered, 14, 14).iter().all(|line| !line.contains('X')), "no pixel is painted twice");
        // Wider than the shape: no inside is left.
        let full = Ellipse::new((2, 2), (6, 6), &pen(PS_INSIDEFRAME, 100)).unwrap();
        assert!(full.parts(&Rect::new(0, 0, 20, 20)).0.is_empty());
    }

    #[test]
    fn a_thin_ellipse_reaches_its_four_edges() {
        for (width, height) in [(3, 200), (4, 201), (200, 3), (1, 50), (50, 1), (1, 1), (7, 30)] {
            let shape = Ellipse::new((0, 0), (width, height), &Pen::BLACK).unwrap();
            let lines = picture(&shape, width, height);
            assert!(lines.iter().all(|line| line.contains('#')), "{width} × {height}: a line is empty");
            for column in [0, width as usize - 1] {
                assert!(lines.iter().any(|line| line.as_bytes()[column] == b'#'), "{width} × {height}: {column}");
            }
            assert!(!lines.iter().any(|line| line.contains('X')));
        }
    }

    #[test]
    fn a_tall_one_is_the_same_by_bands() {
        let shape = Ellipse::new((0, 0), (9, 10_000), &Pen::BLACK).unwrap();
        let area = Rect::new(0, 100, 9, 9_900);
        let rows: Vec<(i32, i32)> = bands(area).map(|band| (band.top, band.bottom)).collect();
        assert_eq!((rows.len(), rows[0], rows[9]), (10, (100, 1124), (9316, 9900)));
        assert!(rows.windows(2).all(|pair| pair[0].1 == pair[1].0));
        let mut whole = (Vec::new(), Vec::new());
        for band in bands(area) {
            let (fill, outline) = shape.parts(&band);
            assert!(fill.len() <= ROWS && outline.len() <= 2 * ROWS);
            whole.0.extend(fill);
            whole.1.extend(outline);
        }
        assert_eq!(whole, shape.parts(&area));
        assert_eq!(bands(Rect::new(0, 5, 9, 2)).count(), 0);
    }

    #[test]
    fn an_empty_one_and_a_huge_one() {
        assert_eq!(Ellipse::new((5, 0), (5, 9), &Pen::BLACK), None);
        assert_eq!(Ellipse::new((5, 0), (6, 9), &pen(PS_NULL, 1)), None, "one column, less one");
        let (corner, far) = (clamp_point((i32::MIN, i32::MIN)), clamp_point((i32::MAX, i32::MAX)));
        let shape = Ellipse::new(corner, far, &pen(PS_SOLID, i32::MAX)).unwrap();
        let (fill, outline) = shape.parts(&Rect::new(0, 0, 4, 4));
        assert_eq!((fill.len() + outline.len()) % 4, 0, "only the lines that are asked for");
    }
}
