//! Les dégradés de GDI (GradientFill de `msimg32`, GdiGradientFill de
//! `gdi32` : GreGradientFill de ReactOS, comme spécification) :
//! [`fill_rects`] remplit des rectangles dont la couleur va d'un sommet à
//! l'autre, de gauche à droite (`GRADIENT_FILL_RECT_H`) ou de haut en bas
//! (`GRADIENT_FILL_RECT_V`). Le panneau Affichage dessine ainsi les titres de
//! son aperçu.
//!
//! La couleur d'un sommet le suit : un rectangle donné de droite à gauche se
//! dessine avec la couleur du sommet de gauche à gauche, comme Windows 11
//! (mesuré). (Le
//! noyau de ReactOS part toujours de la couleur du premier sommet : un écart
//! voulu.)
//!
//! Pas encore : les triangles (`GRADIENT_FILL_TRIANGLE`), que le service
//! refuse.

use alloc::vec::Vec;

use abi::winerror::{ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};

use super::dc;
use super::dib::{Bitmap, ColorRef, Rect};

/// Un sommet (`TRIVERTEX`) : sa place, et ses composantes rouge, verte et
/// bleue de 16 bits. Son alpha ne sert pas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vertex {
    pub x: i32,
    pub y: i32,
    pub color: [u16; 3],
}

/// Un rectangle et son dégradé, de `from` (à gauche ou en haut) à `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gradient {
    pub rect: Rect,
    pub vertical: bool,
    pub from: [u16; 3],
    pub to: [u16; 3],
}

impl Gradient {
    /// Le dégradé entre deux coins opposés, dans n'importe quel ordre.
    pub fn between(a: Vertex, b: Vertex, vertical: bool) -> Self {
        let reversed = if vertical { a.y > b.y } else { a.x > b.x };
        let (first, last) = if reversed { (b, a) } else { (a, b) };
        let rect = Rect::new(a.x.min(b.x), a.y.min(b.y), a.x.max(b.x), a.y.max(b.y));
        Self { rect, vertical, from: first.color, to: last.color }
    }

    /// La couleur de la colonne (ou de la ligne) `at` : chaque composante
    /// interpolée en ligne sur ses 16 bits, dont restent les 8 plus hauts. La
    /// couleur `to` est celle du bord, exclu : la dernière colonne en est
    /// proche.
    pub fn color(&self, at: i32) -> ColorRef {
        let (start, end) =
            if self.vertical { (self.rect.top, self.rect.bottom) } else { (self.rect.left, self.rect.right) };
        let length = (i64::from(end) - i64::from(start)).max(1);
        let position = (i64::from(at) - i64::from(start)).clamp(0, length);
        let mix = |index: usize| {
            let (a, b) = (i64::from(self.from[index]), i64::from(self.to[index]));
            (((a * (length - position) + b * position) / length) >> 8) as u8
        };
        ColorRef::rgb(mix(0), mix(1), mix(2))
    }

    /// Le peint sur `surface`, dans le rectangle `clip`.
    pub fn paint(&self, surface: &mut Bitmap<'_>, clip: &Rect) {
        let part = self.rect.intersect(clip).intersect(&surface.bounds());
        if self.vertical {
            for y in part.top..part.bottom {
                surface.fill_rect(Rect::new(part.left, y, part.right, y + 1), self.color(y));
            }
        } else {
            for x in part.left..part.right {
                surface.fill_rect(Rect::new(x, part.top, x + 1, part.bottom), self.color(x));
            }
        }
    }
}

/// Les dégradés des rectangles `mesh` (les indices de deux coins opposés dans
/// `vertices`) ; `None` si un indice sort de `vertices`.
pub fn gradients(vertices: &[Vertex], mesh: &[(u32, u32)], vertical: bool) -> Option<Vec<Gradient>> {
    let vertex = |index: u32| vertices.get(index as usize).copied();
    mesh.iter().map(|&(a, b)| Some(Gradient::between(vertex(a)?, vertex(b)?, vertical))).collect()
}

/// NtGdiGradientFill pour des rectangles : ceux de `mesh`, sur le DC `hdc`,
/// leurs sommets en coordonnées logiques. Un DC en mémoire sans bitmap n'a
/// rien à peindre, et l'appel réussit, comme ReactOS.
///
/// # Errors
/// Une erreur de Win32 : `ERROR_INVALID_PARAMETER` pour un sommet qui n'existe
/// pas, `ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn fill_rects(hdc: u32, vertices: &[Vertex], mesh: &[(u32, u32)], vertical: bool) -> Result<(), u32> {
    let mut gradients = gradients(vertices, mesh, vertical).ok_or(ERROR_INVALID_PARAMETER)?;
    let dc = dc::lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
    let state = dc.state();
    let (dx, dy) = dc::logical_origin(&state, None);
    let parts: Vec<Rect> = state.rao().rects().to_vec();
    for gradient in &mut gradients {
        let rect = gradient.rect;
        gradient.rect = Rect::new(
            rect.left.saturating_add(dx),
            rect.top.saturating_add(dy),
            rect.right.saturating_add(dx),
            rect.bottom.saturating_add(dy),
        );
        // One rectangle at a time: the surface is not held for all of them.
        state.draw_in(gradient.rect, |surface| {
            for part in &parts {
                gradient.paint(surface, part);
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::dib::PixelLayout;
    use super::*;

    const RED: [u16; 3] = [0xFF00, 0, 0];
    const BLUE: [u16; 3] = [0, 0, 0xFF00];

    fn vertex(x: i32, y: i32, color: [u16; 3]) -> Vertex {
        Vertex { x, y, color }
    }

    #[test]
    fn a_color_stays_with_its_vertex() {
        let gradient = Gradient::between(vertex(0, 0, RED), vertex(4, 2, BLUE), false);
        assert_eq!(gradient.rect, Rect::new(0, 0, 4, 2));
        let row: Vec<ColorRef> = (0..4).map(|x| gradient.color(x)).collect();
        let (first, half) = (ColorRef::rgb(0xFF, 0, 0), ColorRef::rgb(0x7F, 0, 0x7F));
        assert_eq!((row[0], row[2]), (first, half));
        assert_eq!(row[3], ColorRef::rgb(0x3F, 0, 0xBF), "the last colour is the one of the excluded edge");
        // Given from right to left, or from the bottom up: the same picture.
        assert_eq!(Gradient::between(vertex(4, 2, BLUE), vertex(0, 0, RED), false), gradient);
        assert_eq!(Gradient::between(vertex(4, 0, BLUE), vertex(0, 2, RED), false), gradient);
        let down = Gradient::between(vertex(0, 4, BLUE), vertex(3, 0, RED), true);
        assert_eq!((down.color(0), down.color(2)), (first, half));
    }

    #[test]
    fn a_gradient_paints_its_clip_only() {
        let mut pixels = alloc::vec![0u32; 8 * 8];
        let mut surface = Bitmap::new(&mut pixels, 8, 8, 8, PixelLayout::Rgbx).unwrap();
        let gradient = Gradient::between(vertex(-4, 0, RED), vertex(4, 8, BLUE), false);
        gradient.paint(&mut surface, &Rect::new(-100, 2, 100, 4));
        let at = |x: usize, y: usize| pixels[y * 8 + x];
        assert_eq!(at(0, 2), ColorRef::rgb(0x7F, 0, 0x7F).0, "half of it is out of the bitmap, on the left");
        assert_eq!((at(0, 1), at(0, 4), at(4, 2)), (0, 0, 0), "above, below and beyond");
    }

    #[test]
    fn a_huge_rectangle_does_not_overflow() {
        let gradient = Gradient::between(vertex(i32::MIN, 0, RED), vertex(i32::MAX, 1, BLUE), false);
        assert_eq!(gradient.color(0), ColorRef::rgb(0x7F, 0, 0x7F));
        assert_eq!(gradient.color(i32::MAX), ColorRef::rgb(0, 0, 0xFF));
        let empty = Gradient::between(vertex(3, 3, RED), vertex(3, 3, BLUE), true);
        assert_eq!(empty.color(3), ColorRef::rgb(0xFF, 0, 0), "nothing to divide by");
    }

    #[test]
    fn a_vertex_that_is_not_there_is_refused() {
        let vertices = [vertex(0, 0, RED), vertex(1, 1, BLUE)];
        assert_eq!(gradients(&vertices, &[(0, 1), (1, 0)], false).map(|all| all.len()), Some(2));
        assert_eq!(gradients(&vertices, &[(0, 1), (0, 2)], false), None);
        assert_eq!(gradients(&vertices, &[(u32::MAX, 0)], true), None);
    }
}
