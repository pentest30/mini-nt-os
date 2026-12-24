//! Le rideau de démarrage : un écran d'attente à la marque Mino — le logo
//! ([`logo`]) sur son fond clair, un dégradé et une vague, une barre de
//! progression à trois blocs, les mentions du bas — pendant que le journal ne
//! parle plus qu'à COM1.
//!
//! Le rideau s'affiche dès que le framebuffer est prêt
//! ([`show`], appelé par le démarrage du noyau), s'anime à chaque battement
//! d'horloge ([`tick`], depuis l'interruption du temporisateur) et se lève
//! quand quelqu'un d'autre prend l'écran : le premier dessin de win32k
//! ([`hide`]), un pilote d'affichage ([`fb::set_exclusive`]) ou un
//! écran fatal ([`fb::write_str_fatal`], qui efface le rideau avant d'écrire).
//!
//! Rien de Microsoft ici : le logo et son fond viennent de l'illustration du
//! mainteneur ; l'agencement (marque centrée, barre, mentions du bas) est un
//! motif d'écran d'attente générique.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::fb;

mod logo;

/// Le rideau est affiché : le miroir écran du journal est silencié.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Les battements d'horloge depuis l'affichage ; l'animation y lit sa phase.
static BEATS: AtomicU32 = AtomicU32::new(0);

/// Un pas d'animation tous les trois battements (~30 ms à 100 Hz).
const BEATS_PER_STEP: u32 = 3;
/// Chaque pas avance de deux pixels.
const STEP_PX: u32 = 2;

// Les couleurs (convention de fb : 0x00_RR_GG_BB) : le cadre et l'intérieur de
// la barre, ses blocs (le bleu du « OS » du logo), les mentions (le bleu nuit
// de son « MINO »).
const FRAME: [u8; 3] = [0x8F, 0xB4, 0xE0];
const WHITE: u32 = 0x00_FF_FF_FF;
const BLOCK_COLOR: u32 = 0x00_00_A4_FF;
const NAVY: u32 = 0x00_0E_2C_69;

/// La licence : celle du code de Mino (`LICENSE`), puis ce qui n'en relève pas.
const LICENSE: [&str; 2] =
    ["Licensed under the Apache License, Version 2.0", "ReactOS and other components keep their own licenses"];

/// La barre : 240 × 20, cadre de 2 px.
const BAR: (u32, u32) = (240, 20);
/// L'illustration : sa largeur, et la hauteur du milieu de ce que le rideau en
/// garde (le logo, puis la barre).
const ART_WIDTH: i32 = 800;
const ART_MIDDLE: i32 = 276;
/// Le haut de la barre, dans l'illustration.
const BAR_TOP: i32 = 448;
/// Le plus petit écran où le rideau tient.
const SMALLEST: (u32, u32) = (640, 480);

/// Affiche le rideau : le fond, le logo, la barre vide et les mentions du
/// bas. Rien sur un écran plus petit que [`SMALLEST`], ni sans framebuffer.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn show() {
    let (width, height) = fb::dimensions();
    if width < SMALLEST.0 || height < SMALLEST.1 {
        return;
    }
    let backdrop = Backdrop::new(width, height);
    for y in 0..height {
        draw_line(0, y, width, |x| pack(backdrop.at(x, y)));
    }
    let mut pixels = logo::pixels();
    let (left, top) = backdrop.on_screen(logo::LEFT, logo::TOP);
    for y in top..top + logo::HEIGHT {
        draw_line(left, y, logo::WIDTH, |x| {
            let [red, green, blue, alpha] = pixels.next().unwrap_or_default();
            pack(blend(backdrop.at(x, y), [red, green, blue], u32::from(alpha), 255))
        });
    }
    // La barre de progression, son cadre, et son intérieur.
    let (bar_x, bar_y) = bar_place(width, height);
    for y in 0..BAR.1 {
        draw_line(bar_x, bar_y + y, BAR.0, |screen_x| {
            let (x, y) = ((screen_x - bar_x) as i32, y as i32);
            let outside = blend(backdrop.at(screen_x, bar_y + y as u32), FRAME, rounded(x, y, BAR, 8), 16);
            let inside = (BAR.0 - 4, BAR.1 - 4);
            pack(blend(outside, [255; 3], rounded(x - 2, y - 2, inside, 6), 16))
        });
    }
    // Les mentions du bas, comme il se doit.
    for (line, y) in LICENSE.iter().zip((height - 40..).step_by(12)) {
        draw_mention(&backdrop, 24, y, line);
    }
    let name = "MINO OS";
    draw_mention(&backdrop, width - 24 - 8 * name.len() as u32, height - 40, name);
    BEATS.store(0, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
}

/// Dessine `width` pixels depuis (x, y), par morceaux que la pile et le verrou
/// de la console tiennent sans peine ; `color` les donne de gauche à droite.
fn draw_line(x: u32, y: u32, width: u32, mut color: impl FnMut(u32) -> u32) {
    let mut line = [0; 64];
    for start in (x..x + width).step_by(line.len()) {
        let part = &mut line[..(x + width - start).min(64) as usize];
        for (pixel, x) in part.iter_mut().zip(start..) {
            *pixel = color(x);
        }
        fb::draw_pixels(start, y, part);
    }
}

/// Une mention du bas, en 8 × 8, sur le fond.
fn draw_mention(backdrop: &Backdrop, x: u32, y: u32, text: &str) {
    for (character, left) in text.bytes().zip((x..).step_by(8)) {
        for (bits, y) in fb::glyph(character).into_iter().zip(y..) {
            draw_line(left, y, 8, |x| if bits & (1 << (x - left)) != 0 { NAVY } else { pack(backdrop.at(x, y)) });
        }
    }
}

/// Une couleur dans la convention de fb.
fn pack([red, green, blue]: [u8; 3]) -> u32 {
    u32::from_be_bytes([0, red, green, blue])
}

/// `over` par-dessus `under`, avec l'opacité `part` / `whole`.
fn blend(under: [u8; 3], over: [u8; 3], part: u32, whole: u32) -> [u8; 3] {
    let mut mixed = under;
    for (channel, over) in mixed.iter_mut().zip(over) {
        let sum = u32::from(*channel) * (whole - part) + u32::from(over) * part;
        *channel = ((sum + whole / 2) / whole) as u8;
    }
    mixed
}

/// Le fond de l'illustration, à la taille de l'écran : son dégradé, le même
/// autour du logo, continué au-delà ; sa vague, étirée d'un bord à l'autre.
struct Backdrop {
    /// La place du coin de l'illustration sur l'écran.
    left: i32,
    top: i32,
    width: u32,
}

/// Le dégradé du rouge, du vert et du bleu, en 1/65536 : au coin de
/// l'illustration, puis par pixel vers la droite et vers le bas (ajusté sur
/// ses pixels par moindres carrés).
const GRADIENT: [(i32, i32, i32); 3] = [(16_024_429, -1_472, -2_299), (16_352_958, -817, -1_289), (16_711_680, 0, 0)];

/// Les bords de la vague, en haut et en bas, en 1/16 de pixel, tous les 20
/// pixels de l'illustration, sauf sa pointe, à droite : le bord de l'écran la
/// coupe avant.
const WAVE: [(i32, i32); 40] = [
    (6715, 7354),
    (6648, 7305),
    (6578, 7257),
    (6521, 7212),
    (6461, 7175),
    (6417, 7138),
    (6380, 7107),
    (6343, 7079),
    (6313, 7053),
    (6295, 7037),
    (6281, 7018),
    (6284, 7008),
    (6282, 7000),
    (6299, 6991),
    (6318, 6998),
    (6349, 7007),
    (6386, 7017),
    (6435, 7036),
    (6496, 7054),
    (6558, 7081),
    (6642, 7112),
    (6730, 7148),
    (6831, 7190),
    (6934, 7235),
    (7033, 7291),
    (7117, 7347),
    (7187, 7416),
    (7243, 7485),
    (7283, 7557),
    (7306, 7630),
    (7312, 7696),
    (7302, 7754),
    (7273, 7807),
    (7224, 7850),
    (7152, 7880),
    (7061, 7899),
    (6948, 7900),
    (6810, 7871),
    (6643, 7801),
    (6452, 7651),
];
/// L'opacité de la vague, blanche, en 1/256.
const WAVE_ALPHA: u32 = 90;

impl Backdrop {
    fn new(width: u32, height: u32) -> Self {
        Self { left: width as i32 / 2 - ART_WIDTH / 2, top: height as i32 / 2 - ART_MIDDLE, width }
    }

    /// La place à l'écran du point (x, y) de l'illustration, qui y est.
    fn on_screen(&self, x: i32, y: i32) -> (u32, u32) {
        ((x + self.left) as u32, (y + self.top) as u32)
    }

    /// La couleur du fond au point (x, y) de l'écran.
    fn at(&self, x: u32, y: u32) -> [u8; 3] {
        let (art_x, art_y) = (x as i32 - self.left, y as i32 - self.top);
        let color = GRADIENT
            .map(|(corner, right, down)| ((corner + right * art_x + down * art_y + 0x8000) >> 16).clamp(0, 255) as u8);
        match self.wave(x, art_y) {
            0 => color,
            covered => blend(color, [255; 3], WAVE_ALPHA * covered, 256 * 16),
        }
    }

    /// Combien de seizièmes du pixel la vague couvre, dans la colonne `x` de
    /// l'écran et la ligne `art_y` de l'illustration.
    fn wave(&self, x: u32, art_y: i32) -> u32 {
        // Above and below all of it.
        if !(385..500).contains(&art_y) {
            return 0;
        }
        let last = WAVE.len() as u32 - 1;
        let place = x * last * 256 / self.width;
        let (step, part) = ((place / 256) as usize, (place % 256) as i32);
        let ((top, bottom), (next_top, next_bottom)) = (WAVE[step], WAVE[step + 1]);
        let between = |from: i32, to: i32| from + (to - from) * part / 256;
        let under_top = (art_y * 16 + 16 - between(top, next_top)).clamp(0, 16);
        let over_bottom = (between(bottom, next_bottom) - art_y * 16).clamp(0, 16);
        under_top.min(over_bottom) as u32
    }
}

/// Un battement d'horloge : un pas d'animation tous les
/// [`BEATS_PER_STEP`], tant que le rideau est affiché. Les trois blocs
/// avancent de [`STEP_PX`] et rebondissent aux extrémités de la barre.
///
/// # IRQL
/// CLOCK_LEVEL (l'interruption d'horloge). Les écritures écran passent par
/// le verrou de la console, qui désactive les interruptions : pas de
/// blocage, et quelques microsecondes de plus au plus fort de l'attente.
#[inline]
pub fn tick() {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let beats = BEATS.fetch_add(1, Ordering::Relaxed);
    if !beats.is_multiple_of(BEATS_PER_STEP) {
        return;
    }
    let (width, height) = fb::dimensions();
    if width == 0 || height == 0 {
        return;
    }
    let (bar_x, bar_y) = bar_place(width, height);
    // L'intérieur de la barre (le cadre de 2 px reste).
    let (inner_x, inner_y) = (bar_x + 4, bar_y + 4);
    let (inner_w, inner_h) = (BAR.0 - 8, BAR.1 - 8);
    // Le train : trois blocs de 14 px, espacés de 6.
    let (block, gap) = (14u32, 6u32);
    let train = 3 * block + 2 * gap;
    let range = inner_w - train;
    let phase = (beats / BEATS_PER_STEP) * STEP_PX % (2 * range);
    let pos = if phase >= range { 2 * range - phase } else { phase };
    fb::draw_rect(inner_x, inner_y, inner_w, inner_h, WHITE);
    for index in 0..3 {
        let x = inner_x + pos + index * (block + gap);
        fb::draw_rect(x, inner_y + (inner_h - 10) / 2, block, 10, BLOCK_COLOR);
    }
}

/// Le rideau se lève : `true` s'il était affiché (celui qui prend l'écran
/// doit donc l'effacer d'abord).
///
/// # IRQL
/// Tout niveau.
pub fn hide() -> bool {
    ACTIVE.swap(false, Ordering::AcqRel)
}

/// Le rideau est-il affiché ?
///
/// # IRQL
/// Tout niveau.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// La place de la barre, recalculée à l'identique pour l'animation.
fn bar_place(width: u32, height: u32) -> (u32, u32) {
    Backdrop::new(width, height).on_screen((ART_WIDTH - BAR.0 as i32) / 2, BAR_TOP)
}

/// Combien de seizièmes du pixel (x, y) un rectangle aux coins arrondis
/// couvre, son coin en (0, 0) : seize points par pixel, en 1/8 de pixel.
fn rounded(x: i32, y: i32, (width, height): (u32, u32), radius: i32) -> u32 {
    // How far a point is from the span of the corners' centres.
    let beyond = |point: i32, size: u32| (radius * 8 - point).max(point - (size as i32 - radius) * 8).max(0);
    let points = |place: i32| [1, 3, 5, 7].map(|point| place * 8 + point);
    let rows = points(y).map(|y| beyond(y, height).pow(2));
    let columns = points(x).map(|x| beyond(x, width).pow(2));
    let covered = |row: &i32| columns.iter().filter(|&column| row + column <= (radius * 8).pow(2)).count();
    rows.iter().map(covered).sum::<usize>() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// At the illustration's own size: its points are the screen's.
    fn illustration() -> Backdrop {
        Backdrop { left: 0, top: 0, width: 780 }
    }

    #[test]
    fn the_backdrop_is_the_illustrations() {
        // Points of the illustration: the gradient, then in the wave.
        for (x, y, expected) in [
            (0, 0, [0xF3, 0xF8, 0xFF]),
            (799, 0, [0xE3, 0xF0, 0xFF]),
            (610, 360, [0xD9, 0xEA, 0xFF]),
            (0, 440, [0xEE, 0xF6, 0xFF]),
            (700, 480, [0xE2, 0xEF, 0xFF]),
        ] {
            let found = illustration().at(x, y);
            let near = found.iter().zip(expected).all(|(&a, b): (&u8, u8)| a.abs_diff(b) <= 2);
            assert!(near, "({x}, {y}): {found:02x?} instead of {expected:02x?}");
        }
    }

    #[test]
    fn the_curtain_fits_the_screens() {
        for (width, height) in [SMALLEST, (800, 600), (1024, 768), (1280, 800), (2560, 1600)] {
            let backdrop = Backdrop::new(width, height);
            let (left, top) = backdrop.on_screen(logo::LEFT, logo::TOP);
            let (_, bar) = bar_place(width, height);
            assert!(left + logo::WIDTH <= width && top + logo::HEIGHT < bar, "{width}x{height}");
            assert!(bar + BAR.1 <= height - 40, "{width}x{height}: the bar above the mentions");
            // The licence ends before the name on the right.
            let longest = LICENSE.iter().map(|line| line.len() as u32).max().unwrap();
            assert!(24 + 8 * longest < width - 24 - 8 * 7, "{width}x{height}: the mentions side by side");
            // The wave's table up to the last column.
            (0..width).for_each(|x| assert!(backdrop.wave(x, 440) <= 16));
        }
    }

    #[test]
    fn the_bar_has_four_same_round_corners() {
        let (width, height) = (BAR.0 as i32, BAR.1 as i32);
        let covered = |x, y| rounded(x, y, BAR, 8);
        for (x, y) in (0..width).flat_map(|x| (0..height).map(move |y| (x, y))) {
            let mirrored = [(width - 1 - x, y), (x, height - 1 - y), (width - 1 - x, height - 1 - y)];
            assert!(mirrored.iter().all(|&(a, b)| covered(a, b) == covered(x, y)), "({x}, {y})");
        }
        assert_eq!([covered(0, 0), covered(8, 0), covered(0, 8), covered(-1, 10)], [0, 16, 16, 0]);
        assert!((1..16).contains(&covered(2, 2)), "a smooth edge");
    }

    #[test]
    fn a_blend_goes_from_one_colour_to_the_other() {
        let (under, over) = ([0, 100, 255], [255, 200, 0]);
        assert_eq!(blend(under, over, 0, 255), under);
        assert_eq!(blend(under, over, 255, 255), over);
        assert_eq!(blend(under, over, 128, 256), [128, 150, 128]);
    }
}
