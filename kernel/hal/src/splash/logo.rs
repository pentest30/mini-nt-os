//! Le logo de Mino : une image de 366 × 352 pixels avec sa transparence, tirée
//! de l'illustration du mainteneur (800 × 520), dont le fond, un dégradé et
//! une vague, est redessiné à la taille de l'écran (`splash::backdrop`).
//!
//! `logo.qoi` est au format QOI (<https://qoiformat.org>), que la plupart des
//! visionneuses ouvrent : un décodeur de quelques lignes, sans mémoire à
//! allouer, car le rideau se montre avant le tas.

/// Le fichier.
static FILE: &[u8] = include_bytes!("logo.qoi");
/// « qoif », la largeur, la hauteur, le nombre de canaux, l'espace de couleur.
const HEADER: usize = 14;
/// La marque de fin.
const END: usize = 8;

/// La taille du logo, en pixels.
pub const WIDTH: u32 = 366;
pub const HEIGHT: u32 = 352;
/// La place de son coin dans l'illustration.
pub const LEFT: i32 = 230;
pub const TOP: i32 = 75;

/// Les pixels du logo, ligne après ligne : rouge, vert, bleu, opacité.
pub struct Pixels {
    bytes: &'static [u8],
    /// Les pixels déjà vus, rangés par une empreinte de leur couleur.
    seen: [[u8; 4]; 64],
    pixel: [u8; 4],
    /// Combien de fois encore le pixel se répète.
    run: u8,
}

/// Les pixels, du premier au dernier.
pub fn pixels() -> Pixels {
    let bytes = FILE.get(HEADER..FILE.len() - END).unwrap_or_default();
    Pixels { bytes, seen: [[0; 4]; 64], pixel: [0, 0, 0, 255], run: 0 }
}

impl Pixels {
    /// The next `N` bytes; `None` at the end of the file.
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.bytes.split_first_chunk::<N>()?;
        self.bytes = rest;
        Some(*taken)
    }

    /// Adds a difference to the pixel's colour.
    fn add(&mut self, red: u8, green: u8, blue: u8) {
        for (channel, difference) in self.pixel.iter_mut().zip([red, green, blue]) {
            *channel = channel.wrapping_add(difference);
        }
    }
}

impl Iterator for Pixels {
    type Item = [u8; 4];

    fn next(&mut self) -> Option<[u8; 4]> {
        if self.run > 0 {
            self.run -= 1;
            return Some(self.pixel);
        }
        let [tag] = self.take()?;
        match (tag >> 6, tag & 0x3F) {
            (3, 0x3F) => self.pixel = self.take()?,
            (3, 0x3E) => {
                let [red, green, blue] = self.take()?;
                self.pixel = [red, green, blue, self.pixel[3]];
            }
            (3, run) => self.run = run,
            (0, place) => self.pixel = self.seen[usize::from(place)],
            // Three differences from -2 to 1.
            (1, bits) => {
                let difference = |shift: u8| ((bits >> shift) & 3).wrapping_sub(2);
                self.add(difference(4), difference(2), difference(0));
            }
            // Green's difference from -32 to 31, then red's and blue's from it.
            (_, green) => {
                let [others] = self.take()?;
                let green = green.wrapping_sub(32);
                let around = |bits: u8| green.wrapping_add(bits).wrapping_sub(8);
                self.add(around(others >> 4), green, around(others & 0xF));
            }
        }
        let [red, green, blue, alpha] = self.pixel.map(usize::from);
        self.seen[(red * 3 + green * 5 + blue * 7 + alpha * 11) % 64] = self.pixel;
        Some(self.pixel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_says_the_size_of_the_logo() {
        assert_eq!(&FILE[..4], b"qoif");
        assert_eq!(FILE[4..8], WIDTH.to_be_bytes());
        assert_eq!(FILE[8..12], HEIGHT.to_be_bytes());
        assert_eq!(FILE[12], 4, "with its opacity");
        assert_eq!(FILE[FILE.len() - END..], [0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn the_file_holds_every_pixel_and_no_more() {
        assert_eq!(pixels().count(), (WIDTH * HEIGHT) as usize);
    }

    #[test]
    fn the_colours_are_those_of_the_illustration() {
        // Points of the illustration, inside the icon and the letters.
        let at = |x: i32, y: i32| pixels().nth(((y - TOP) * WIDTH as i32 + x - LEFT) as usize).unwrap();
        for (x, y, colour) in [
            (400, 120, [0x72, 0xA5, 0xEF, 255]),
            (400, 200, [0xF3, 0xF7, 0xFC, 255]),
            (400, 280, [0xFB, 0xCD, 0x30, 255]),
            (400, 320, [0xDA, 0x1A, 0x26, 255]),
        ] {
            assert_eq!(at(x, y), colour, "({x}, {y})");
        }
        assert_eq!(at(LEFT, TOP)[3], 0, "transparent around the icon");
    }
}
