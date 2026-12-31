//! La mémoire que GDI prend pour des pixels dont un programme choisit le
//! nombre.
//!
//! Un programme crée un bitmap de la taille qu'il veut, et un bitmap d'un bit
//! par pixel tient trente-deux fois plus de pixels que ses octets n'en
//! prendraient en 32 bits. Le noyau ne décode donc jamais un bitmap entier : il
//! le lit et le dessine par tuiles ([`tiles`]) de [`TILE_PIXELS`] pixels, dans
//! un tampon ([`scratch`]) de taille fixe, et ne tient son verrou que le temps
//! d'une tuile.
//!
//! Ce qui doit tenir d'un bloc (un bitmap neuf, les octets qu'un appelant
//! donne, la source d'un étirement) se demande par [`room_for`] ou
//! [`pixels`] : l'appel échoue quand la mémoire manque, et un refus ne prend pas
//! d'abord les dernières pages libres, dont le reste du noyau a besoin.

use alloc::vec::Vec;

use super::dib::Rect;

/// Les pixels au plus d'une tuile décodée en 32 bits : 128 Kio.
pub const TILE_PIXELS: usize = 0x8000;
/// Les pixels au plus dessinés en place sous le verrou d'un bitmap.
pub const PLACE_PIXELS: usize = 0x4_0000;
/// Les pixels au moins d'un tampon de [`scratch`].
const LEAST_PIXELS: usize = 0x100;
/// Les octets qu'une demande prend sans regarder ce qu'il reste.
const SMALL: u64 = 0x10_0000;
/// Les mêmes, pour ce qu'un programme garde ([`room_to_keep`]).
const SMALL_KEPT: u64 = 0x1000;
/// Les pages qu'une plus grande demande laisse libres (8 Mio).
const KEPT_PAGES: u64 = 0x800;

/// Le nombre de pixels de `rect`.
pub fn count(rect: Rect) -> usize {
    if rect.is_empty() {
        return 0;
    }
    rect.left.abs_diff(rect.right) as usize * rect.top.abs_diff(rect.bottom) as usize
}

/// L'ordre où [`tiles`] donne ses tuiles : de gauche à droite et de haut en
/// bas, sauf ce qui est retourné.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Order {
    pub from_right: bool,
    pub from_bottom: bool,
}

impl Order {
    /// Celui d'une copie dans une même surface, dont la destination est à
    /// (`dx`, `dy`) de la source : aucune tuile n'écrase la source d'une
    /// suivante.
    pub fn of_shift((dx, dy): (i32, i32)) -> Self {
        Self { from_right: dx > 0, from_bottom: dy > 0 }
    }
}

/// `rect` en tuiles de `limit` pixels au plus : des suites de lignes entières,
/// ou les morceaux d'une ligne quand elle en a plus à elle seule. Dans l'ordre
/// par défaut, les pixels des tuiles se suivent comme ceux de `rect` ligne par
/// ligne.
pub fn tiles(rect: Rect, limit: usize, order: Order) -> impl Iterator<Item = Rect> {
    let limit = u32::try_from(limit).unwrap_or(u32::MAX).max(1);
    let (width, height) =
        if rect.is_empty() { (0, 0) } else { (rect.left.abs_diff(rect.right), rect.top.abs_diff(rect.bottom)) };
    let (w, h) = if width > limit { (limit, 1) } else { (width.max(1), limit / width.max(1)) };
    let (columns, rows) = (width.div_ceil(w), height.div_ceil(h));
    let place = |index: u32, of: u32, backwards: bool| if backwards { of - 1 - index } else { index };
    (0..rows).flat_map(move |row| {
        (0..columns).map(move |column| {
            let (x, y) = (place(column, columns, order.from_right) * w, place(row, rows, order.from_bottom) * h);
            // Both are less than the rectangle's own extents.
            let (left, top) = (rect.left.wrapping_add_unsigned(x), rect.top.wrapping_add_unsigned(y));
            let (right, bottom) = (x.saturating_add(w).min(width), y.saturating_add(h).min(height));
            Rect::new(left, top, rect.left.wrapping_add_unsigned(right), rect.top.wrapping_add_unsigned(bottom))
        })
    })
}

/// Mm a de quoi donner `bytes` octets d'un coup, et assez de pages pour le
/// reste du système après.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn room_for(bytes: u64) -> bool {
    leaves_enough(bytes, SMALL, || mm::pfn::stats().free)
}

/// [`room_for`] pour `bytes` octets du pool qu'un programme garde, en autant
/// d'exemplaires qu'il veut (une région) : au-dessus d'une page, chacun
/// regarde ce qu'il reste.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn room_to_keep(bytes: u64) -> bool {
    leaves_enough(bytes, SMALL_KEPT, || mm::pfn::stats().free)
}

/// Des pages libres que `free` compte, il reste [`KEPT_PAGES`] pages une fois
/// `bytes` octets pris ; `small` octets au plus se prennent sans compter.
fn leaves_enough(bytes: u64, small: u64, free: impl FnOnce() -> u64) -> bool {
    bytes <= small || free() >= bytes.div_ceil(0x1000).saturating_add(KEPT_PAGES)
}

/// `count` pixels à zéro ; `None` quand la mémoire manque ([`room_for`]).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn pixels(count: usize) -> Option<Vec<u32>> {
    let bytes = u64::try_from(count).ok()?.checked_mul(4)?;
    room_for(bytes).then(|| zeroed(count)).flatten()
}

/// Un tableau vide, avec la place de `count` éléments si le pool l'a.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn reserved<T>(count: usize) -> Option<Vec<T>> {
    let mut items = Vec::new();
    items.try_reserve_exact(count).ok()?;
    Some(items)
}

/// `count` pixels à zéro, si le pool les a.
fn zeroed(count: usize) -> Option<Vec<u32>> {
    let mut pixels = reserved(count)?;
    pixels.resize(count, 0);
    Some(pixels)
}

/// Un tampon de travail de `count` pixels, [`TILE_PIXELS`] au plus, ou de la
/// moitié, du quart... quand la mémoire manque : le travail se fait alors par
/// tuiles plus petites. `None` sans même [`LEAST_PIXELS`] pixels.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn scratch(count: usize) -> Option<Vec<u32>> {
    let mut count = count.clamp(1, TILE_PIXELS);
    loop {
        match zeroed(count) {
            Some(pixels) => return Some(pixels),
            None if count <= LEAST_PIXELS => return None,
            None => count /= 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(rect: Rect, limit: usize, order: Order) -> Vec<Rect> {
        tiles(rect, limit, order).collect()
    }

    #[test]
    fn tiles_are_whole_rows_or_pieces_of_one() {
        let rect = Rect::new(-2, 5, 8, 12);
        let rows = all(rect, 35, Order::default());
        assert_eq!(rows, [Rect::new(-2, 5, 8, 8), Rect::new(-2, 8, 8, 11), Rect::new(-2, 11, 8, 12)]);
        let pieces = all(Rect::new(3, 1, 13, 3), 4, Order::default());
        let row = |y| [Rect::new(3, y, 7, y + 1), Rect::new(7, y, 11, y + 1), Rect::new(11, y, 13, y + 1)];
        assert_eq!(pieces, [row(1), row(2)].concat());
        assert_eq!(all(rect, 1000, Order::default()), [rect], "one tile holds it");
        assert_eq!(all(rect, 0, Order::default()).len(), 70, "a pixel at a time at least");
        assert_eq!(all(Rect::new(4, 4, 4, 9), 10, Order::default()), [], "empty");
    }

    #[test]
    fn tiles_cover_a_rectangle_once_in_any_order() {
        let rect = Rect::new(1, 2, 20, 13);
        for limit in [1, 7, 19, 20, 57, 500] {
            for (from_right, from_bottom) in [(false, false), (true, false), (false, true), (true, true)] {
                let mut seen = alloc::vec![0; count(rect)];
                for tile in tiles(rect, limit, Order { from_right, from_bottom }) {
                    assert!(count(tile) <= limit && tile.intersect(&rect) == tile, "{tile:?} of {limit} pixels");
                    for y in tile.top..tile.bottom {
                        (tile.left..tile.right).for_each(|x| seen[((y - 2) * 19 + x - 1) as usize] += 1);
                    }
                }
                assert!(seen.iter().all(|&times| times == 1), "tiles of {limit} pixels");
            }
        }
    }

    #[test]
    fn the_tiles_of_a_shift_start_on_the_side_it_goes_to() {
        assert_eq!(Order::of_shift((3, -1)), Order { from_right: true, from_bottom: false });
        let down = all(Rect::new(0, 0, 4, 4), 8, Order::of_shift((0, 1)));
        assert_eq!(down, [Rect::new(0, 2, 4, 4), Rect::new(0, 0, 4, 2)]);
        let right = all(Rect::new(0, 0, 5, 1), 2, Order::of_shift((1, 0)));
        assert_eq!(right, [Rect::new(4, 0, 5, 1), Rect::new(2, 0, 4, 1), Rect::new(0, 0, 2, 1)]);
    }

    #[test]
    fn the_widest_rectangle_there_is() {
        let widest = Rect::new(i32::MIN, 0, i32::MAX, 1);
        let mut pieces = tiles(widest, 1 << 31, Order::default());
        assert_eq!(pieces.next(), Some(Rect::new(i32::MIN, 0, 0, 1)));
        assert_eq!(pieces.next(), Some(Rect::new(0, 0, i32::MAX, 1)));
        assert_eq!(pieces.next(), None);
        assert_eq!(count(widest), u32::MAX as usize);
    }

    #[test]
    fn a_large_request_leaves_pages_to_the_others() {
        let free = |pages| move || pages;
        assert!(leaves_enough(SMALL, SMALL, || panic!("counted for a small one")));
        assert!(leaves_enough(64 << 20, SMALL, free(0x4000 + KEPT_PAGES)));
        assert!(!leaves_enough(64 << 20, SMALL, free(0x4000 + KEPT_PAGES - 1)));
        assert!(!leaves_enough(u64::MAX, SMALL, free(u64::MAX / 0x1000)));
        // What a program keeps is counted from a page on.
        assert!(leaves_enough(SMALL_KEPT, SMALL_KEPT, || panic!("counted for a page")));
        assert!(leaves_enough(SMALL, SMALL_KEPT, free(0x100 + KEPT_PAGES)));
        assert!(!leaves_enough(SMALL, SMALL_KEPT, free(0x100 + KEPT_PAGES - 1)));
    }

    #[test]
    fn a_buffer_is_never_larger_than_a_tile() {
        assert_eq!(scratch(usize::MAX).map(|pixels| pixels.len()), Some(TILE_PIXELS));
        assert_eq!(scratch(9).map(|pixels| pixels.len()), Some(9));
        assert_eq!(scratch(0).map(|pixels| pixels.len()), Some(1));
    }
}
