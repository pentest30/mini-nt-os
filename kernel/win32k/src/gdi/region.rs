//! Les régions : une union de rectangles disjoints, pour couper un dessin
//! à la partie visible d'une fenêtre (VIS_ComputeVisibleRegion) ou à ce
//! qu'un changement découvre.
//!
//! Une région se coupe à un rectangle ([`Region::intersect_rect`]) et s'en
//! retire ([`Region::subtract_rect`]) : chacun de ses rectangles perd la
//! partie commune, et ce qui en reste tient en quatre bandes au plus.
//!
//! Elle s'étend à un rectangle ([`Region::union_rect`]) : ce qu'elle en a
//! déjà s'ôte du rectangle avant qu'il s'ajoute.
//!
//! Deux régions se combinent comme le fait CombineRgn ([`combine`]) ; une
//! région se réduit à un rectangle quand ses morceaux remplissent le
//! rectangle qui les tient ([`Region::complexity`]).
//!
//! Le nombre de morceaux d'une combinaison peut être le produit de ceux des
//! deux régions : ce qu'un programme fait en a [`MAX_RECTS`] au plus.
//!
//! Ses rectangles ne sont pas rangés : deux régions égales peuvent en avoir
//! de différents. [`Region::bands`] en donne la forme normalisée, en bandes,
//! celle que montre GetRegionData.

use alloc::vec::Vec;

use abi::gdi::{rgn, COMPLEXREGION, NULLREGION, SIMPLEREGION};

use super::dib::Rect;

/// Le plus de rectangles d'une région qu'un programme fait, 1 Mio : assez pour
/// un morceau par ligne sur toutes les lignes d'une région de polygones
/// (`super::shape::REGION_LIMIT`).
pub const MAX_RECTS: usize = 1 << 16;

/// Une région : des rectangles disjoints, non vides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Region {
    rects: Vec<Rect>,
}

impl Region {
    /// La région de `rect` (vide s'il l'est).
    pub fn from_rect(rect: Rect) -> Self {
        let mut rects = Vec::new();
        if !rect.is_empty() {
            rects.push(rect);
        }
        Self { rects }
    }

    /// La région de rectangles `rects` déjà disjoints (ceux d'un polygone,
    /// `super::polyfill::spans`) ; les vides partent. `None` au-delà de
    /// [`MAX_RECTS`], ou quand la mémoire manque.
    pub fn from_disjoint(rects: impl IntoIterator<Item = Rect>) -> Option<Self> {
        let mut kept = Vec::new();
        for rect in rects.into_iter().filter(|rect| !rect.is_empty()) {
            if kept.len() == MAX_RECTS {
                return None;
            }
            kept.try_reserve(1).ok()?;
            kept.push(rect);
        }
        Some(Self { rects: kept })
    }

    /// L'union de `rects`, non vides, dans n'importe quel ordre. Rangés en
    /// bandes comme ceux de [`Self::bands`], ils sont pris tels quels ;
    /// autrement ils sont `limit` au plus, leur union aussi, sinon `None`.
    pub fn from_rects(rects: Vec<Rect>, limit: usize) -> Option<Self> {
        let sorted = rects.windows(2).all(|pair| {
            let (a, b) = (pair[0], pair[1]);
            b.top >= a.bottom || ((a.top, a.bottom) == (b.top, b.bottom) && b.left >= a.right)
        });
        if sorted {
            return Some(Self { rects });
        }
        if rects.len() > limit {
            return None;
        }
        let mut region = Self::default();
        for rect in rects {
            region.union_rect(rect);
            if region.rects.len() > limit {
                return None;
            }
        }
        Some(region)
    }

    /// Ses rectangles.
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    /// Son aire, en pixels.
    pub fn area(&self) -> i64 {
        self.rects.iter().map(|r| i64::from(r.right - r.left) * i64::from(r.bottom - r.top)).sum()
    }

    /// Elle contient le pixel (`x`, `y`).
    pub fn contains(&self, x: i32, y: i32) -> bool {
        self.rects.iter().any(|r| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
    }

    /// Elle se réduit à sa partie dans `rect` (RGN_AND).
    pub fn intersect_rect(&mut self, rect: Rect) {
        self.rects = self.rects.iter().map(|r| r.intersect(&rect)).filter(|r| !r.is_empty()).collect();
    }

    /// Elle perd sa partie dans `rect` (RGN_DIFF).
    pub fn subtract_rect(&mut self, rect: Rect) {
        let mut rects = Vec::new();
        for &r in &self.rects {
            subtract(r, rect, &mut rects);
        }
        self.rects = rects;
    }

    /// Elle perd sa partie dans `other`.
    pub fn subtract(&mut self, other: &Region) {
        self.subtract_within(other, usize::MAX);
    }

    /// [`subtract`](Self::subtract), arrêté (faux) dès qu'elle a plus de
    /// `limit` rectangles.
    fn subtract_within(&mut self, other: &Region, limit: usize) -> bool {
        other.rects.iter().all(|&rect| {
            self.subtract_rect(rect);
            self.rects.len() <= limit
        })
    }

    /// Sa partie commune avec `other` (RGN_AND).
    pub fn intersect(&self, other: &Region) -> Region {
        self.intersect_within(other, usize::MAX).unwrap_or_default()
    }

    /// [`intersect`](Self::intersect) ; `None` si elle a plus de `limit`
    /// rectangles.
    fn intersect_within(&self, other: &Region, limit: usize) -> Option<Region> {
        let mut rects = Vec::new();
        for &a in &self.rects {
            for &b in &other.rects {
                let common = a.intersect(&b);
                if !common.is_empty() {
                    if rects.len() == limit {
                        return None;
                    }
                    rects.push(common);
                }
            }
        }
        Some(Region { rects })
    }

    /// Elle s'étend à `rect` (RGN_OR) : ses rectangles restent disjoints.
    pub fn union_rect(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        self.subtract_rect(rect);
        self.rects.push(rect);
    }

    /// Le plus petit rectangle qui la tient (vide pour une région vide).
    pub fn bounds(&self) -> Rect {
        let Some(first) = self.rects.first() else { return Rect::default() };
        self.rects.iter().fold(*first, |bounds, rect| bounds.union(rect))
    }

    /// La région en bandes, comme la tiennent XP et ReactOS : des rectangles
    /// rangés de haut en bas, puis de gauche à droite ; ceux d'une bande ont
    /// le même haut et le même bas et ne se touchent pas ; deux bandes qui se
    /// suivent sans intervalle diffèrent. Deux régions égales ont les mêmes.
    /// `None` si elles en ont plus de [`MAX_RECTS`] : des colonnes de hauteurs
    /// différentes se coupent chacune à la fin de toutes les autres.
    pub fn bands(&self) -> Option<Vec<Rect>> {
        let mut waiting = self.rects.clone();
        waiting.sort_unstable_by_key(|r| r.top);
        let mut edges: Vec<i32> = waiting.iter().flat_map(|r| [r.top, r.bottom]).collect();
        edges.sort_unstable();
        edges.dedup();
        let mut waiting = waiting.into_iter().peekable();
        // The rectangles that cross the band.
        let mut crossing: Vec<Rect> = Vec::new();
        let mut bands: Vec<Rect> = Vec::new();
        // Where the last band starts in `bands`.
        let mut last = 0;
        for edge in edges.windows(2) {
            let (top, bottom) = (edge[0], edge[1]);
            crossing.retain(|r| r.bottom > top);
            while let Some(rect) = waiting.next_if(|r| r.top == top) {
                crossing.push(rect);
            }
            crossing.sort_unstable_by_key(|r| r.left);
            let start = bands.len();
            for rect in &crossing {
                match bands[start..].last_mut() {
                    Some(left) if left.right == rect.left => left.right = rect.right,
                    _ => bands.push(Rect::new(rect.left, top, rect.right, bottom)),
                }
            }
            let (above, band) = bands[last..].split_at(start - last);
            let continues = !band.is_empty()
                && above.len() == band.len()
                && above.iter().zip(band).all(|(a, b)| (a.bottom, a.left, a.right) == (b.top, b.left, b.right));
            if continues {
                bands.truncate(start);
                bands[last..].iter_mut().for_each(|r| r.bottom = bottom);
            } else if start < bands.len() {
                last = start;
            }
            if bands.len() > MAX_RECTS {
                return None;
            }
        }
        Some(bands)
    }

    /// Elle se déplace de `dx`, `dy` (sans dépasser les entiers : une région
    /// d'un client peut être n'importe où).
    pub fn offset(&mut self, dx: i32, dy: i32) {
        for r in &mut self.rects {
            *r = Rect::new(
                r.left.saturating_add(dx),
                r.top.saturating_add(dy),
                r.right.saturating_add(dx),
                r.bottom.saturating_add(dy),
            );
        }
        self.rects.retain(|r| !r.is_empty());
    }

    /// Elle déplacée de `dx`, `dy`.
    pub fn offset_by(&self, dx: i32, dy: i32) -> Region {
        let mut moved = self.clone();
        moved.offset(dx, dy);
        moved
    }

    /// REGION_SetRectRgn : la région du rectangle de ces coins, dans
    /// n'importe quel ordre ; vide s'il n'a ni largeur ni hauteur.
    pub fn from_corners(x1: i32, y1: i32, x2: i32, y2: i32) -> Self {
        Self::from_rect(Rect::new(x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2)))
    }

    /// Elle s'étend à `other` (RGN_OR).
    pub fn union(&mut self, other: &Region) {
        self.union_within(other, usize::MAX);
    }

    /// [`union`](Self::union), arrêtée (faux) dès qu'elle a plus de `limit`
    /// rectangles.
    fn union_within(&mut self, other: &Region, limit: usize) -> bool {
        other.rects.iter().all(|&rect| {
            self.union_rect(rect);
            self.rects.len() <= limit
        })
    }

    /// REGION_Complexity : NULLREGION (vide), SIMPLEREGION (un rectangle :
    /// ses morceaux, disjoints, remplissent le rectangle qui les tient) ou
    /// COMPLEXREGION.
    pub fn complexity(&self) -> i32 {
        if self.rects.is_empty() {
            return NULLREGION;
        }
        let bounds = self.bounds();
        let area = i64::from(bounds.right - bounds.left) * i64::from(bounds.bottom - bounds.top);
        if area == self.area() {
            SIMPLEREGION
        } else {
            COMPLEXREGION
        }
    }
}

/// Ce qui empêche deux régions de se combiner ([`combine`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombineError {
    /// Un mode inconnu, ou pas de seconde région quand il la faut.
    Invalid,
    /// Plus de [`MAX_RECTS`] rectangles.
    TooLarge,
}

/// IntGdiCombineRgn : `a` combinée à `b` selon `mode` (`RGN_AND` … :
/// [`rgn`]) ; `RGN_COPY` ne lit pas `b`.
///
/// # Errors
/// [`CombineError`].
pub fn combine(a: &Region, b: Option<&Region>, mode: i32) -> Result<Region, CombineError> {
    if mode == rgn::COPY {
        return Ok(a.clone());
    }
    let b = b.ok_or(CombineError::Invalid)?;
    let without = |a: &Region, b: &Region| {
        let mut left = a.clone();
        left.subtract_within(b, MAX_RECTS).then_some(left)
    };
    let combined = match mode {
        rgn::AND => a.intersect_within(b, MAX_RECTS),
        rgn::OR => {
            let mut union = a.clone();
            union.union_within(b, MAX_RECTS).then_some(union)
        }
        rgn::XOR => without(a, b).zip(without(b, a)).and_then(|(mut only_a, only_b)| {
            only_a.rects.extend(only_b.rects);
            (only_a.rects.len() <= MAX_RECTS).then_some(only_a)
        }),
        rgn::DIFF => without(a, b),
        _ => return Err(CombineError::Invalid),
    };
    combined.ok_or(CombineError::TooLarge)
}

/// Ce qui reste de `a` hors de `b`, ajouté à `out` : au plus une bande au-dessus,
/// une au-dessous, une à gauche et une à droite de la partie commune.
fn subtract(a: Rect, b: Rect, out: &mut Vec<Rect>) {
    let common = a.intersect(&b);
    if common.is_empty() {
        out.push(a);
        return;
    }
    let pieces = [
        Rect::new(a.left, a.top, a.right, common.top),
        Rect::new(a.left, common.bottom, a.right, a.bottom),
        Rect::new(a.left, common.top, common.left, common.bottom),
        Rect::new(common.right, common.top, a.right, common.bottom),
    ];
    out.extend(pieces.into_iter().filter(|r| !r.is_empty()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hole_leaves_four_bands() {
        let mut region = Region::from_rect(Rect::new(0, 0, 10, 10));
        region.subtract_rect(Rect::new(3, 4, 6, 7));
        assert_eq!(region.area(), 100 - 9);
        assert_eq!(region.rects().len(), 4);
        assert!(!region.contains(3, 4) && !region.contains(5, 6), "the hole");
        assert!(region.contains(2, 4) && region.contains(6, 6) && region.contains(4, 3) && region.contains(4, 7));
        for (i, a) in region.rects().iter().enumerate() {
            for b in &region.rects()[i + 1..] {
                assert!(a.intersect(b).is_empty(), "disjoint: {a:?} {b:?}");
            }
        }
    }

    #[test]
    fn subtracting_and_intersecting() {
        let mut region = Region::from_rect(Rect::new(0, 0, 10, 10));
        region.subtract_rect(Rect::new(20, 20, 30, 30));
        assert_eq!(region.rects(), [Rect::new(0, 0, 10, 10)], "nothing in common");
        region.subtract_rect(Rect::new(-5, -5, 15, 5));
        assert_eq!(region.rects(), [Rect::new(0, 5, 10, 10)], "the top half gone");
        region.intersect_rect(Rect::new(2, 0, 4, 8));
        assert_eq!(region.rects(), [Rect::new(2, 5, 4, 8)]);
        region.subtract_rect(Rect::new(0, 0, 100, 100));
        assert!(region.is_empty());
        assert!(Region::from_rect(Rect::new(5, 5, 5, 9)).is_empty(), "an empty rectangle");
    }

    #[test]
    fn regions_intersect() {
        let mut a = Region::from_rect(Rect::new(0, 0, 10, 10));
        a.subtract_rect(Rect::new(0, 0, 10, 5));
        let b = Region::from_rect(Rect::new(5, 0, 20, 8));
        assert_eq!(a.intersect(&b).rects(), [Rect::new(5, 5, 10, 8)]);
        assert!(a.intersect(&Region::default()).is_empty());
    }

    #[test]
    fn a_union_stays_disjoint_and_bounded() {
        let mut region = Region::default();
        assert_eq!(region.bounds(), Rect::default());
        region.union_rect(Rect::new(0, 0, 10, 10));
        region.union_rect(Rect::new(5, 5, 15, 15));
        assert_eq!(region.area(), 100 + 100 - 25, "the common part counted once");
        assert_eq!(region.bounds(), Rect::new(0, 0, 15, 15));
        region.union_rect(Rect::new(20, 0, 20, 30));
        assert_eq!(region.bounds(), Rect::new(0, 0, 15, 15), "an empty rectangle adds nothing");
        region.union_rect(Rect::new(30, 30, 40, 40));
        assert_eq!(region.bounds(), Rect::new(0, 0, 40, 40));
        for (i, a) in region.rects().iter().enumerate() {
            for b in &region.rects()[i + 1..] {
                assert!(a.intersect(b).is_empty(), "disjoint: {a:?} {b:?}");
            }
        }
        region.subtract_rect(Rect::new(0, 0, 15, 15));
        region.subtract_rect(Rect::new(30, 30, 40, 40));
        assert!(region.is_empty(), "two pieces, taken away one after the other");
    }

    fn square(left: i32, top: i32, size: i32) -> Region {
        Region::from_rect(Rect::new(left, top, left + size, top + size))
    }

    #[test]
    fn regions_combine_like_combine_rgn() {
        let (a, b) = (square(0, 0, 10), square(5, 5, 10));
        assert_eq!(combine(&a, Some(&b), rgn::AND).unwrap().rects(), [Rect::new(5, 5, 10, 10)]);
        let or = combine(&a, Some(&b), rgn::OR).unwrap();
        assert_eq!((or.area(), or.bounds()), (175, Rect::new(0, 0, 15, 15)));
        let xor = combine(&a, Some(&b), rgn::XOR).unwrap();
        assert_eq!(xor.area(), 150);
        assert!(!xor.contains(7, 7) && xor.contains(2, 2) && xor.contains(12, 12));
        let diff = combine(&a, Some(&b), rgn::DIFF).unwrap();
        assert_eq!(diff.area(), 75);
        assert!(!diff.contains(7, 7) && diff.contains(2, 2) && !diff.contains(12, 12));
        assert_eq!(combine(&a, None, rgn::COPY), Ok(a.clone()), "a copy without the second");
        assert_eq!(combine(&a, None, rgn::AND), Err(CombineError::Invalid), "the second missing");
        assert_eq!(combine(&a, Some(&b), 0), Err(CombineError::Invalid));
        assert_eq!(combine(&a, Some(&b), 6), Err(CombineError::Invalid));
    }

    /// `count` rows and `count` columns that cross each other.
    fn grid(count: i32) -> (Region, Region) {
        let rows = (0..count).map(|i| Rect::new(0, 2 * i, 2 * count, 2 * i + 1));
        let columns = (0..count).map(|i| Rect::new(2 * i, 0, 2 * i + 1, 2 * count));
        (Region::from_disjoint(rows).unwrap(), Region::from_disjoint(columns).unwrap())
    }

    #[test]
    fn a_combination_of_too_many_rectangles_is_refused() {
        // Every row crosses every column: 512 x 512 pieces and more.
        let (rows, columns) = grid(512);
        for mode in [rgn::AND, rgn::OR, rgn::XOR, rgn::DIFF] {
            assert_eq!(combine(&rows, Some(&columns), mode), Err(CombineError::TooLarge), "mode {mode}");
        }
        // The most there may be: 256 x 256.
        let (rows, columns) = grid(256);
        assert_eq!(combine(&rows, Some(&columns), rgn::AND).map(|common| common.rects().len()), Ok(MAX_RECTS));
        assert_eq!(rows.intersect(&columns).rects().len(), MAX_RECTS);
        // XOR: each side fits, not both.
        let (rows, columns) = grid(200);
        assert!(combine(&rows, Some(&columns), rgn::DIFF).is_ok());
        assert_eq!(combine(&rows, Some(&columns), rgn::XOR), Err(CombineError::TooLarge));
    }

    #[test]
    fn a_region_has_so_many_rectangles_and_no_more() {
        let rows = |count: i32| (0..count).map(|y| Rect::new(y, y, y + 1, y + 1));
        assert_eq!(Region::from_disjoint(rows(1 << 16)).map(|region| region.rects().len()), Some(MAX_RECTS));
        assert_eq!(Region::from_disjoint(rows((1 << 16) + 1)), None);
        // Each column a row shorter than the one before: one more on each row.
        let stairs = |count: i32| Region::from_disjoint((0..count).map(|i| Rect::new(2 * i, i, 2 * i + 1, count)));
        assert_eq!(stairs(8192).unwrap().bands(), None);
        assert_eq!(stairs(300).unwrap().bands().map(|bands| bands.len()), Some(300 * 301 / 2));
    }

    #[test]
    fn bands_are_sorted_joined_and_the_same_for_equal_regions() {
        // Two squares that overlap: three bands, the middle one the widest.
        let (a, b) = (Rect::new(0, 0, 20, 10), Rect::new(10, 5, 30, 15));
        let mut one = Region::from_rect(a);
        one.union_rect(b);
        let mut other = Region::from_rect(b);
        other.union_rect(a);
        assert_ne!(one.rects(), other.rects(), "cut differently");
        let bands = [Rect::new(0, 0, 20, 5), Rect::new(0, 5, 30, 10), Rect::new(10, 10, 30, 15)];
        assert_eq!(one.bands().unwrap(), bands);
        assert_eq!(other.bands().unwrap(), bands);
        // A hole: two rectangles in the middle band, left to right.
        let mut ring = Region::from_rect(Rect::new(0, 0, 30, 30));
        ring.subtract_rect(Rect::new(10, 10, 20, 20));
        assert_eq!(
            ring.bands().unwrap(),
            [Rect::new(0, 0, 30, 10), Rect::new(0, 10, 10, 20), Rect::new(20, 10, 30, 20), Rect::new(0, 20, 30, 30)]
        );
        // The hole filled again: one rectangle, whatever its pieces.
        ring.union_rect(Rect::new(10, 10, 20, 20));
        assert!(ring.rects().len() > 1);
        assert_eq!(ring.bands().unwrap(), [Rect::new(0, 0, 30, 30)]);
        assert_eq!(Region::default().bands().unwrap(), []);
    }

    #[test]
    fn bands_apart_stay_apart() {
        // The same columns with a gap between them, then just below.
        let rects = alloc::vec![Rect::new(0, 20, 5, 30), Rect::new(0, 0, 5, 10), Rect::new(0, 30, 5, 40)];
        let region = Region::from_disjoint(rects).unwrap();
        assert_eq!(region.bands().unwrap(), [Rect::new(0, 0, 5, 10), Rect::new(0, 20, 5, 40)]);
    }

    #[test]
    fn a_union_of_rectangles_in_any_order() {
        let banded = [Rect::new(0, 0, 5, 5), Rect::new(8, 0, 12, 5), Rect::new(0, 5, 12, 9), Rect::new(3, 20, 4, 21)];
        let region = Region::from_rects(banded.to_vec(), 1).unwrap();
        assert_eq!(region.rects(), banded, "in bands: as they are, however many");
        let mut turned = banded.to_vec();
        turned.reverse();
        assert_eq!(Region::from_rects(turned.clone(), 4).unwrap().bands().unwrap(), region.bands().unwrap());
        assert!(Region::from_rects(turned, 3).is_none(), "too many");
        // The second in the first: disjoint all the same.
        let nested = Region::from_rects(alloc::vec![Rect::new(0, 0, 9, 9), Rect::new(2, 2, 4, 4)], 8).unwrap();
        assert_eq!(nested.area(), 81);
        // A grid of bars: more pieces than bars.
        let bars = (0..8).flat_map(|i| [Rect::new(0, 4 * i, 32, 4 * i + 1), Rect::new(4 * i, 0, 4 * i + 1, 32)]);
        assert!(Region::from_rects(bars.clone().collect(), 16).is_none());
        assert_eq!(Region::from_rects(bars.collect(), 1000).unwrap().area(), 2 * 8 * 32 - 64);
    }

    #[test]
    fn a_region_is_simple_when_it_fills_its_bounds() {
        assert_eq!(Region::default().complexity(), NULLREGION);
        assert_eq!(square(0, 0, 10).complexity(), SIMPLEREGION);
        let mut halves = square(0, 0, 10);
        halves.subtract_rect(Rect::new(0, 0, 10, 5));
        halves.union_rect(Rect::new(0, 0, 10, 5));
        assert_eq!((halves.rects().len(), halves.complexity()), (2, SIMPLEREGION), "two pieces, one rectangle");
        let mut l = square(0, 0, 10);
        l.subtract_rect(Rect::new(5, 5, 10, 10));
        assert_eq!(l.complexity(), COMPLEXREGION);
    }

    #[test]
    fn corners_come_in_any_order() {
        assert_eq!(Region::from_corners(10, 20, 0, 5).rects(), [Rect::new(0, 5, 10, 20)]);
        assert!(Region::from_corners(3, 0, 3, 9).is_empty(), "no width");
    }

    #[test]
    fn a_region_moves_without_overflowing() {
        let mut region = square(i32::MAX - 5, 0, 5);
        region.offset(10, 0);
        assert!(region.is_empty(), "pushed past the last coordinate");
        assert_eq!(square(0, 0, 2).offset_by(-1, 3).rects(), [Rect::new(-1, 3, 1, 5)]);
    }

    #[test]
    fn regions_subtract_and_move() {
        let mut region = Region::from_rect(Rect::new(0, 0, 4, 4));
        let mut other = Region::from_rect(Rect::new(0, 0, 2, 4));
        other.offset(2, 0);
        region.subtract(&other);
        assert_eq!(region.rects(), [Rect::new(0, 0, 2, 4)]);
    }
}
