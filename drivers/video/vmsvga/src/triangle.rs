//! Le triangle de l'auto-test et la vérification de ses pixels. La même
//! image se calcule ici en nombres entiers, selon les règles de Direct3D (un
//! pixel est dans le triangle si son centre y est, sa couleur est celle de
//! son centre), et tous les pixels de la carte lui sont comparés : le fond
//! exactement, l'intérieur à [`TOLERANCE`] près.
//!
//! Les sommets tombent sur des coins de pixels et aucun côté ne passe par un
//! centre : la carte n'a aucun choix à faire.

use core::fmt;

/// The width and height of the image.
pub const SIZE: u32 = 256;

/// The background: three different values, so that a swap of red and blue
/// shows, and none of them 0, which a memory never written holds.
pub const BACKGROUND: [f32; 4] = [0.2, 0.4, 0.8, 1.0];
/// The same, as a B8G8R8A8 pixel: 0.2, 0.4 and 0.8 are 51, 102 and 204
/// two-hundred-and-fifty-fifths.
pub const BACKGROUND_PIXEL: u32 = 0xFF33_66CC;

/// What a colour may differ by: the card interpolates and rounds its way.
pub const TOLERANCE: u32 = 2;

/// The corners, in pixels: the top, the right, the left. One pure colour each.
const CORNERS: [(i64, i64); 3] = [(128, 64), (192, 192), (64, 192)];
const COLOURS: [[u32; 3]; 3] = [[255, 0, 0], [0, 255, 0], [0, 0, 255]];

/// The size of a vertex: a position and a colour of four floats.
pub const STRIDE: u32 = 32;

/// The three vertices, as the card reads them: x and y from -1 to 1, y up.
#[rustfmt::skip]
pub const VERTICES: [f32; 24] = [
     0.0,  0.5, 0.0, 1.0,   1.0, 0.0, 0.0, 1.0,
     0.5, -0.5, 0.0, 1.0,   0.0, 1.0, 0.0, 1.0,
    -0.5, -0.5, 0.0, 1.0,   0.0, 0.0, 1.0, 1.0,
];

/// The colour the triangle has at the pixel (x, y), `None` outside of it.
fn colour_at(x: u32, y: u32) -> Option<[u32; 3]> {
    // Coordinates in half pixels, so that the centres are whole.
    let (px, py) = (2 * i64::from(x) + 1, 2 * i64::from(y) + 1);
    let mut weights = [0i64; 3];
    for (corner, weight) in weights.iter_mut().enumerate() {
        let (ax, ay) = CORNERS[(corner + 1) % 3];
        let (bx, by) = CORNERS[(corner + 2) % 3];
        *weight = (2 * bx - 2 * ax) * (py - 2 * ay) - (2 * by - 2 * ay) * (px - 2 * ax);
        if *weight < 0 {
            return None;
        }
    }
    let area: i64 = weights.iter().sum();
    Some([0, 1, 2].map(|channel| {
        let sum: i64 = (0..3).map(|corner| weights[corner] * i64::from(COLOURS[corner][channel])).sum();
        ((sum + area / 2) / area) as u32
    }))
}

/// A pixel that is not what it should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub x: u32,
    pub y: u32,
    pub found: u32,
    pub expected: u32,
    /// How many pixels are wrong in all.
    pub count: u32,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { x, y, found, expected, count } = *self;
        write!(f, "{count} wrong pixels, the first at ({x}, {y}): {found:#010x} instead of {expected:#010x}")
    }
}

/// What a checked triangle was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Drawn {
    pub inside: u32,
    pub outside: u32,
    /// The largest difference of a colour, under [`TOLERANCE`].
    pub difference: u32,
}

/// The red, green and blue of a B8G8R8A8 pixel.
fn channels(pixel: u32) -> [u32; 3] {
    [pixel >> 16 & 0xFF, pixel >> 8 & 0xFF, pixel & 0xFF]
}

/// Checks every pixel of an image against `expected`, which gives a pixel and
/// how much its colours may differ by.
fn check(pixel: impl Fn(u32, u32) -> u32, expected: impl Fn(u32, u32) -> (u32, u32)) -> Result<u32, Mismatch> {
    let mut wrong: Option<Mismatch> = None;
    let mut difference = 0;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let found = pixel(x, y);
            let (expected, tolerance) = expected(x, y);
            let off = (0..3).map(|c| channels(found)[c].abs_diff(channels(expected)[c])).max().unwrap_or(0);
            if off <= tolerance && found >> 24 == expected >> 24 {
                difference = difference.max(off);
                continue;
            }
            wrong.get_or_insert(Mismatch { x, y, found, expected, count: 0 }).count += 1;
        }
    }
    wrong.map_or(Ok(difference), Err)
}

/// Is the image, given by its pixels, the background alone?
pub fn check_cleared(pixel: impl Fn(u32, u32) -> u32) -> Result<(), Mismatch> {
    check(pixel, |_, _| (BACKGROUND_PIXEL, 0)).map(|_| ())
}

/// Is the image, given by its pixels, the triangle on its background?
pub fn check_drawn(pixel: impl Fn(u32, u32) -> u32) -> Result<Drawn, Mismatch> {
    let difference = check(pixel, |x, y| match colour_at(x, y) {
        Some([red, green, blue]) => (0xFF << 24 | red << 16 | green << 8 | blue, TOLERANCE),
        None => (BACKGROUND_PIXEL, 0),
    })?;
    let inside = (0..SIZE * SIZE).filter(|i| colour_at(i % SIZE, i / SIZE).is_some()).count() as u32;
    Ok(Drawn { inside, outside: SIZE * SIZE - inside, difference })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The right image.
    fn drawn(x: u32, y: u32) -> u32 {
        colour_at(x, y).map_or(BACKGROUND_PIXEL, |[r, g, b]| 0xFF << 24 | r << 16 | g << 8 | b)
    }

    #[test]
    fn the_right_image_passes() {
        let report = check_drawn(drawn).unwrap();
        // Half of 128 by 128 pixels.
        assert_eq!(report, Drawn { inside: 8192, outside: 65536 - 8192, difference: 0 });
    }

    #[test]
    fn the_corners_have_their_colours() {
        assert_eq!(colour_at(128, 63), None);
        assert!(matches!(colour_at(128, 65), Some([250..=255, ..=5, ..=5])));
        assert!(matches!(colour_at(190, 191), Some([..=5, 250..=255, ..=5])));
        assert!(matches!(colour_at(65, 191), Some([..=5, ..=5, 250..=255])));
        assert_eq!(colour_at(65, 192), None);
    }

    #[test]
    fn the_vertices_are_the_corners() {
        for (corner, &(x, y)) in CORNERS.iter().enumerate() {
            let vertex = &VERTICES[corner * 8..];
            let half = SIZE as f32 / 2.0;
            assert_eq!((half + vertex[0] * half, half - vertex[1] * half), (x as f32, y as f32));
            for channel in 0..3 {
                assert_eq!(vertex[4 + channel] * 255.0, COLOURS[corner][channel] as f32);
            }
        }
        assert_eq!(core::mem::size_of_val(&VERTICES) as u32, 3 * STRIDE);
    }

    /// What the card gives when it does nothing, or something else.
    #[test]
    fn a_wrong_image_fails() {
        // The clear alone, a memory never written, the sentinel, a flat colour.
        assert_eq!(check_drawn(|_, _| BACKGROUND_PIXEL).unwrap_err().count, 8192);
        for pixel in [0, 0xA5A5_A5A5, 0xFFFF_0000] {
            assert!(check_drawn(|_, _| pixel).is_err());
            assert!(check_cleared(|_, _| pixel).is_err());
        }
        // Upside down, shifted by a pixel, red and blue swapped.
        assert!(check_drawn(|x, y| drawn(x, SIZE - 1 - y)).is_err());
        assert!(check_drawn(|x, y| drawn(x + 1, y)).is_err());
        let swapped = |pixel: u32| pixel & 0xFF00_FF00 | pixel >> 16 & 0xFF | (pixel & 0xFF) << 16;
        assert!(check_drawn(|x, y| swapped(drawn(x, y))).is_err());
        assert!(check_cleared(|_, _| swapped(BACKGROUND_PIXEL)).is_err());
        // One pixel of the background, and one colour just past the tolerance.
        let one = |at: (u32, u32), add: u32| move |x, y| if (x, y) == at { drawn(x, y) + add } else { drawn(x, y) };
        assert_eq!(check_drawn(one((0, 0), 1)).unwrap_err().count, 1);
        assert_eq!(check_drawn(one((128, 150), TOLERANCE)).unwrap().difference, TOLERANCE);
        assert!(check_drawn(one((128, 150), TOLERANCE + 1)).is_err());
    }

    #[test]
    fn the_background_is_checked_exactly() {
        assert_eq!(check_cleared(|_, _| BACKGROUND_PIXEL), Ok(()));
        let wrong = check_cleared(|x, y| BACKGROUND_PIXEL + u32::from((x, y) == (3, 5))).unwrap_err();
        assert_eq!((wrong.x, wrong.y, wrong.count), (3, 5, 1));
    }
}
