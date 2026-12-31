//! Les polygones, polylignes et courbes de GDI (`fillshap.c` et `line.c` de
//! ReactOS, comme spécification) : ce que NtGdiPolyPolyDraw dessine
//! ([`poly_poly_draw`]) — Polygon et PolyPolygon (remplis du pinceau du DC
//! selon son mode, `super::polyfill`, puis leur contour fermé du stylo),
//! Polyline et PolyPolyline, PolylineTo, PolyBezier et PolyBezierTo (des
//! traits du stylo) — et la région qu'il crée ([`create_poly_polygon_rgn`],
//! CreatePolyPolygonRgn).
//!
//! Le pinceau et le stylo sont ceux des attributs du DC
//! (DC_vUpdateFillBrush, DC_vUpdateLineBrush : `gdi32` les y choisit sans
//! appeler le noyau). Le remplissage et les traits suivent son mode de
//! mélange (`jROP2`, SetROP2 : R2_NOT inverse, comme VCL le fait pour ses
//! cadres). Un trait s'arrête avant son dernier point (IntEngLineTo) : le
//! contour fermé d'un polygone ne repasse pas sur ses sommets.
//!
//! Pas encore : les chemins (BeginPath… : une figure s'y ajouterait au lieu
//! de se dessiner), les stylos larges en chemins (un stylo large épaissit
//! chaque trait, `super::dib::Bitmap::draw_segment`), les transformations
//! autres que la translation MM_TEXT.

use alloc::vec::Vec;

use abi::gdi::poly_func::{POLY_BEZIER, POLY_BEZIER_TO, POLY_LINE_TO, POLY_POLYGON, POLY_POLYLINE};
use abi::ntstatus::{NtStatus, STATUS_NO_MEMORY};

use super::dc::{self, Fill};
use super::dib::{rop3_of_rop2, Bitmap, Rect};
use super::polyfill::{self, FillMode};
use super::region::Region;

/// La borne d'une région de polygones : ±32767, les coordonnées de 16 bits
/// qu'avaient les régions de Windows 9x. Un polygone se parcourt ligne à
/// ligne : ses lignes sont bornées, quel qu'il soit. Ses rectangles ne le sont
/// pas (un par ligne et par morceau) : [`super::region::MAX_RECTS`] l'est.
pub const REGION_LIMIT: i32 = 0x7FFF;

/// Les rectangles du dedans d'un polygone peints à la fois : 64 Kio.
const FILL_RECTS: usize = 0x1000;
/// Les courbes de Bézier aplaties à la fois : 16 384 segments au plus.
const CURVES: usize = 0x40;

/// Les figures de `points` : `counts[i]` points pour la i-ème (leur somme est
/// le nombre de points).
fn figures<'a>(points: &'a [(i32, i32)], counts: &'a [usize]) -> impl Iterator<Item = &'a [(i32, i32)]> + 'a {
    counts.iter().scan(0, move |start, &count| {
        let figure = points.get(*start..*start + count)?;
        *start += count;
        Some(figure)
    })
}

/// NtGdiPolyPolyDraw, sauf la région : `function` ([`abi::gdi::poly_func`])
/// sur le DC `hdc`, de `points` (coordonnées logiques, translatées par
/// l'origine du DC) répartis en figures de `counts` points (au moins deux
/// chacune). PolyPolygon remplit ses figures ensemble puis trace leur
/// contour fermé ; PolyPolyline trace chacune ; PolyBezier (1 + 3n points),
/// PolylineTo et PolyBezierTo (3n points, depuis la position courante) ne
/// prennent que la première, et les deux derniers mettent la position
/// courante à son dernier point. `Ok(false)` pour des courbes au mauvais
/// compte, ou un DC sans attributs. `Err` : l'erreur de Win32
/// (`ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus,
/// `ERROR_INVALID_PARAMETER` pour une autre fonction,
/// `ERROR_NOT_ENOUGH_MEMORY`).
///
/// Le dedans d'un polygone se peint par suites de [`FILL_RECTS`] rectangles,
/// et des courbes se tracent par suites de [`CURVES`] : la mémoire que prend
/// l'appel suit le nombre de points donnés, et non ce qu'ils dessinent.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn poly_poly_draw(hdc: u32, points: &[(i32, i32)], counts: &[usize], function: u32) -> Result<bool, u32> {
    use abi::winerror::{ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY};
    if !matches!(function, POLY_POLYGON | POLY_POLYLINE | POLY_BEZIER | POLY_LINE_TO | POLY_BEZIER_TO) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let dc = dc::lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
    let Some((_, attr)) = dc.state().owner else { return Ok(false) };
    let brush = dc::fill_brush(&dc, attr, None, false).ok().flatten();
    let pen = dc::line_pen(&dc);
    let state = dc.state();
    let (dx, dy) = dc::logical_origin(&state, None);
    let device = |(x, y): (i32, i32)| polyfill::clamp_point((x.saturating_add(dx), y.saturating_add(dy)));
    let first = figures(points, counts).next().unwrap_or(&[]);
    // From the current position: it comes first.
    let from_current = |curve: &[(i32, i32)]| {
        let mut all = Vec::with_capacity(curve.len() + 1);
        all.push(dc::current_position(&state));
        all.extend_from_slice(curve);
        all
    };
    let (rop2, mode) = dc::draw_modes(&state);
    let rao = state.rao();
    let parts = rao.rects();
    let stroke = |surface: &mut Bitmap<'_>, figure: &[(i32, i32)], closed: bool| {
        if pen.is_null() {
            return;
        }
        for pair in figure.windows(2) {
            surface.draw_segment(pair[0], pair[1], &pen, rop2, parts);
        }
        if let (true, [start, .., end]) = (closed, figure) {
            surface.draw_segment(*end, *start, &pen, rop2, parts);
        }
    };
    let around = |figures: &[Vec<(i32, i32)>]| {
        Rect::around(figures.iter().flatten().copied(), pen.width).intersect(&rao.bounds())
    };
    if matches!(function, POLY_BEZIER | POLY_BEZIER_TO) {
        let curves = if function == POLY_BEZIER { first.to_vec() } else { from_current(first) };
        if curves.len() % 3 != 1 {
            return Ok(false);
        }
        for group in curve_groups(&curves) {
            let Some(lines) = polyfill::flatten_beziers(group) else { break };
            let lines = [lines.into_iter().map(device).collect()];
            state.draw_in(around(&lines), |surface| stroke(surface, &lines[0], false));
        }
    } else {
        let figures: Vec<Vec<(i32, i32)>> = match function {
            POLY_LINE_TO => alloc::vec![from_current(first).into_iter().map(device).collect()],
            _ => figures(points, counts).map(|figure| figure.iter().copied().map(device).collect()).collect(),
        };
        let closed = function == POLY_POLYGON;
        let fill = brush
            .filter(|_| closed)
            .map(|brush| dc::fill_of(&state, &brush, None))
            .filter(|fill| *fill != Fill::Nothing);
        let mut spans = match fill {
            Some(_) => {
                let outlines: Vec<&[(i32, i32)]> = figures.iter().map(Vec::as_slice).collect();
                Some(polyfill::spans(&outlines, mode, rao.bounds()).ok_or(ERROR_NOT_ENOUGH_MEMORY)?)
            }
            None => None,
        };
        let rop3 = rop3_of_rop2(rop2);
        let mut inside: Vec<Rect> = Vec::new();
        loop {
            inside.clear();
            inside.extend(spans.iter_mut().flatten().take(FILL_RECTS));
            // The outline goes over the whole inside: with its last piece.
            let last = inside.len() < FILL_RECTS;
            let area = if last && !pen.is_null() {
                around(&figures)
            } else {
                inside.iter().copied().reduce(|all, one| all.union(&one)).unwrap_or_default()
            };
            state.draw_in(area, |surface| {
                for span in &inside {
                    for part in parts {
                        if let Some(fill) = &fill {
                            fill.apply(surface, part.intersect(span), rop3);
                        }
                    }
                }
                if last {
                    figures.iter().for_each(|figure| stroke(surface, figure, closed));
                }
            });
            if last {
                break;
            }
        }
    }
    if matches!(function, POLY_LINE_TO | POLY_BEZIER_TO) {
        if let Some(&last) = first.last() {
            dc::set_current_position(&dc, last);
        }
    }
    Ok(true)
}

/// Les points d'une suite de courbes de Bézier (un, puis trois par courbe) par
/// groupes de [`CURVES`] courbes au plus, le dernier point d'un groupe étant le
/// premier du suivant.
fn curve_groups(points: &[(i32, i32)]) -> impl Iterator<Item = &[(i32, i32)]> {
    let step = 3 * CURVES;
    let last = points.len().saturating_sub(1);
    (0..last.max(1)).step_by(step).map(move |start| &points[start..points.len().min(start + step + 1)])
}

/// GreCreatePolyPolygonRgn : la région des polygones de `points` répartis
/// en figures de `counts` points, remplis ensemble selon `mode` (WINDING, ou
/// ALTERNATE : ce que CreatePolyPolygonRgn passe à la place du DC), coupée
/// à ±[`REGION_LIMIT`], au processus courant ; rend son handle.
///
/// # Errors
/// `STATUS_NO_MEMORY` quand la mémoire manque, ou pour plus de
/// [`super::region::MAX_RECTS`] rectangles ; celles de
/// `super::rgnobj::create`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn create_poly_polygon_rgn(points: &[(i32, i32)], counts: &[usize], mode: i32) -> Result<u32, NtStatus> {
    let outlines: Vec<&[(i32, i32)]> = figures(points, counts).collect();
    let within = Rect::new(-REGION_LIMIT, -REGION_LIMIT, REGION_LIMIT, REGION_LIMIT);
    let region = polyfill::spans(&outlines, FillMode::from_mode(mode), within).and_then(Region::from_disjoint);
    super::rgnobj::create(region.ok_or(STATUS_NO_MEMORY)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_split_into_their_figures() {
        let points = [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)];
        let split: Vec<&[(i32, i32)]> = figures(&points, &[2, 3]).collect();
        assert_eq!(split, [&points[..2], &points[2..]]);
        // Counts beyond the points: the figures that fit.
        assert_eq!(figures(&points, &[4, 4]).count(), 1);
    }

    #[test]
    fn groups_of_curves_draw_the_same_segments() {
        for curves in [0, 1, 63, 64, 65, 128, 200] {
            let points: Vec<(i32, i32)> = (0..3 * curves + 1).map(|i| (i * 7 % 100, i * 13 % 90)).collect();
            let segments = |points: &[(i32, i32)]| {
                let lines = polyfill::flatten_beziers(points).unwrap();
                lines.windows(2).map(|pair| (pair[0], pair[1])).collect::<Vec<_>>()
            };
            let grouped: Vec<_> = curve_groups(&points).flat_map(segments).collect();
            assert_eq!(grouped, segments(&points), "{curves} curves");
            assert!(curve_groups(&points).all(|group| group.len() <= 3 * CURVES + 1));
            assert_eq!(curve_groups(&points).count(), (curves as usize).div_ceil(CURVES).max(1));
        }
    }

    #[test]
    fn a_region_of_one_piece_a_row_is_made_on_every_row() {
        let within = Rect::new(-REGION_LIMIT, -REGION_LIMIT, REGION_LIMIT, REGION_LIMIT);
        let bar = [(-32767, -32767), (32763, 32767), (32765, 32767), (-32765, -32767)];
        let region = |points: &[(i32, i32)]| {
            polyfill::spans(&[points], FillMode::Alternate, within).and_then(Region::from_disjoint)
        };
        assert!(region(&bar).is_some_and(|region| region.rects().len() > 65_000));
        // Two of them: too many.
        let two = [&bar[..], &bar.map(|(x, y)| (x / 2, y))[..]].concat();
        assert_eq!(region(&two), None);
    }
}
