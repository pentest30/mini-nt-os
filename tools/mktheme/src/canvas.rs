//! La surface où se dessinent les images du thème : des pixels de 32 bits à
//! alpha non prémultiplié, des formes lissées par échantillons, des dégradés.
//!
//! **Tout le calcul est entier** : le même code donne les mêmes octets sur
//! chaque machine, et un scénario peut vérifier un pixel à l'unité près.
//! Une longueur de forme se compte en seizièmes de pixel ([`PX`]).

/// Un pixel, en unités des formes.
pub const PX: i32 = 16;

/// Une couleur et son opacité.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Colour {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

/// La couleur opaque `0xRRVVBB`.
pub const fn rgb(value: u32) -> Colour {
    Colour { r: (value >> 16) as u8, g: (value >> 8) as u8, b: value as u8, a: 255 }
}

/// Rien : un pixel transparent.
pub const CLEAR: Colour = Colour { r: 0, g: 0, b: 0, a: 0 };

impl Colour {
    /// La même couleur, à `percent` pour cent d'opacité.
    pub const fn percent(self, percent: u32) -> Self {
        Self { a: ((percent * 255 + 50) / 100) as u8, ..self }
    }

    /// `self`, dont l'opacité est réduite à `coverage` 64ᵉˢ, posée sur
    /// `under`.
    fn over(self, under: Self, coverage: u32) -> Self {
        let alpha = u32::from(self.a) * coverage; // sur 255 × 64
        let rest = u32::from(under.a) * (FULL - alpha) / 255; // sur 255 × 64
        let total = alpha + rest;
        if total == 0 {
            return CLEAR;
        }
        let mix = |s: u8, u: u8| ((u32::from(s) * alpha + u32::from(u) * rest + total / 2) / total) as u8;
        Self {
            r: mix(self.r, under.r),
            g: mix(self.g, under.g),
            b: mix(self.b, under.b),
            a: ((total * 255 + FULL / 2) / FULL) as u8,
        }
    }

    /// À `t` 65536ᵉˢ du chemin de `self` à `other`.
    fn towards(self, other: Self, t: i64) -> Self {
        let mix = |a: u8, b: u8| (i64::from(a) + ((i64::from(b) - i64::from(a)) * t + 32768).div_euclid(65536)) as u8;
        Self { r: mix(self.r, other.r), g: mix(self.g, other.g), b: mix(self.b, other.b), a: mix(self.a, other.a) }
    }
}

/// L'opacité pleine d'un pixel entièrement couvert.
const FULL: u32 = 255 * 64;

/// Un dégradé : des couleurs et leur place, en pour cent, dans l'ordre.
#[derive(Clone, Copy, Debug)]
pub struct Gradient<'a>(pub &'a [(i64, Colour)]);

impl Gradient<'_> {
    /// La couleur au milieu du pixel `at` d'une longueur de `length` pixels.
    pub fn at(self, at: i32, length: i32) -> Colour {
        self.along(i64::from(2 * at + 1), i64::from(2 * length))
    }

    /// La couleur à `at / length` du dégradé.
    pub fn along(self, at: i64, length: i64) -> Colour {
        let t = at * 65536 / length;
        let place = |stop: usize| self.0[stop].0 * 65536 / 100;
        match (0..self.0.len()).find(|&i| t < place(i)) {
            Some(0) => self.0[0].1,
            Some(i) => {
                let (from, to) = (place(i - 1), place(i));
                self.0[i - 1].1.towards(self.0[i].1, (t - from) * 65536 / (to - from))
            }
            None => self.0[self.0.len() - 1].1,
        }
    }
}

/// Une forme : vrai pour un point, en seizièmes de pixel, qui est dedans.
pub type Shape<'a> = &'a dyn Fn(i32, i32) -> bool;

/// Le rectangle de `w` × `h` pixels en (`x`, `y`), aux coins arrondis de
/// `radius` pixels.
pub fn rounded(x: i32, y: i32, w: i32, h: i32, radius: i32) -> impl Fn(i32, i32) -> bool {
    let (left, top, right, bottom, radius) = (x * PX, y * PX, (x + w) * PX, (y + h) * PX, radius * PX);
    move |px, py| {
        if px < left || py < top || px >= right || py >= bottom {
            return false;
        }
        // La distance au rectangle des centres des coins.
        let dx = (left + radius - px).max(px - (right - radius)).max(0);
        let dy = (top + radius - py).max(py - (bottom - radius)).max(0);
        dx * dx + dy * dy <= radius * radius
    }
}

/// Le cercle de centre (`x`, `y`) et de rayon `radius`, en seizièmes.
pub fn disc(x: i32, y: i32, radius: i32) -> impl Fn(i32, i32) -> bool {
    move |px, py| (px - x) * (px - x) + (py - y) * (py - y) <= radius * radius
}

/// Un trait qui joint les points de `path`, en seizièmes, à bouts et angles
/// ronds, de `half` seizièmes de chaque côté.
pub fn stroke(path: Vec<(i32, i32)>, half: i32) -> impl Fn(i32, i32) -> bool {
    // La place du trait : presque tous les points essayés sont dehors.
    let range = |of: fn(&(i32, i32)) -> i32| {
        let all = || path.iter().map(of);
        all().min().unwrap_or(0) - half..=all().max().unwrap_or(0) + half
    };
    let (across, down) = (range(|p| p.0), range(|p| p.1));
    move |px, py| {
        across.contains(&px)
            && down.contains(&py)
            && path.windows(2).any(|ends| near_segment((px, py), ends[0], ends[1], half))
    }
}

/// Si `point` est à `half` au plus du segment de `from` à `to`.
fn near_segment(point: (i32, i32), from: (i32, i32), to: (i32, i32), half: i32) -> bool {
    let (dx, dy) = (i64::from(to.0 - from.0), i64::from(to.1 - from.1));
    let (px, py) = (i64::from(point.0 - from.0), i64::from(point.1 - from.1));
    let half = i64::from(half);
    let length = dx * dx + dy * dy;
    let along = px * dx + py * dy;
    if along <= 0 || length == 0 {
        return px * px + py * py <= half * half;
    }
    if along >= length {
        let (qx, qy) = (px - dx, py - dy);
        return qx * qx + qy * qy <= half * half;
    }
    // La distance à la droite, au carré, fois la longueur au carré.
    let across = px * dy - py * dx;
    across * across <= half * half * length
}

/// Huit segments le long de la courbe de Bézier de points `p`.
pub fn bezier(p: [(i32, i32); 4]) -> Vec<(i32, i32)> {
    const STEPS: i64 = 8;
    (0..=STEPS)
        .map(|t| {
            let s = STEPS - t;
            let weights = [s * s * s, 3 * s * s * t, 3 * s * t * t, t * t * t];
            let axis = |of: fn((i32, i32)) -> i32| {
                let sum: i64 = p.iter().zip(weights).map(|(&point, w)| i64::from(of(point)) * w).sum();
                (sum + STEPS * STEPS * STEPS / 2).div_euclid(STEPS * STEPS * STEPS) as i32
            };
            (axis(|q| q.0), axis(|q| q.1))
        })
        .collect()
}

/// Une image en cours de dessin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canvas {
    pub width: i32,
    pub height: i32,
    /// De haut en bas.
    pixels: Vec<Colour>,
}

impl Canvas {
    /// Une image transparente.
    pub fn new(width: i32, height: i32) -> Self {
        Self { width, height, pixels: vec![CLEAR; (width * height) as usize] }
    }

    /// `count` images de cette taille, l'une sous l'autre, comme les états
    /// d'une partie ; `draw` dessine chacune d'après son numéro.
    pub fn states(width: i32, height: i32, count: i32, draw: impl Fn(&mut Self, i32)) -> Self {
        let mut all = Self::new(width, height * count);
        for state in 0..count {
            let mut one = Self::new(width, height);
            draw(&mut one, state);
            let start = (state * height * width) as usize;
            all.pixels[start..start + one.pixels.len()].copy_from_slice(&one.pixels);
        }
        all
    }

    pub fn get(&self, x: i32, y: i32) -> Colour {
        assert!((0..self.width).contains(&x) && (0..self.height).contains(&y), "({x}, {y}) is out of the image");
        self.pixels[(y * self.width + x) as usize]
    }

    /// Remplace le pixel ; hors de l'image, rien.
    pub fn set(&mut self, x: i32, y: i32, colour: Colour) {
        if (0..self.width).contains(&x) && (0..self.height).contains(&y) {
            self.pixels[(y * self.width + x) as usize] = colour;
        }
    }

    /// Pose `colour` sur le pixel.
    pub fn blend(&mut self, x: i32, y: i32, colour: Colour) {
        self.cover(x, y, colour, 64);
    }

    /// Pose `colour` sur le rectangle.
    pub fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, colour: Colour) {
        self.paint(x, y, w, h, |_, _| colour);
    }

    /// Pose sur chaque pixel du rectangle la couleur que `paint` donne
    /// d'après sa place dans ce rectangle.
    pub fn paint(&mut self, x: i32, y: i32, w: i32, h: i32, paint: impl Fn(i32, i32) -> Colour) {
        for dy in 0..h {
            for dx in 0..w {
                self.blend(x + dx, y + dy, paint(dx, dy));
            }
        }
    }

    /// Remplit `shape`, à bords lissés, de la couleur que `paint` donne à
    /// chaque pixel.
    pub fn fill(&mut self, shape: Shape, paint: impl Fn(i32, i32) -> Colour) {
        for y in 0..self.height {
            for x in 0..self.width {
                let coverage = coverage(shape, x, y);
                if coverage != 0 {
                    self.cover(x, y, paint(x, y), coverage);
                }
            }
        }
    }

    fn cover(&mut self, x: i32, y: i32, colour: Colour, coverage: u32) {
        if (0..self.width).contains(&x) && (0..self.height).contains(&y) {
            let pixel = &mut self.pixels[(y * self.width + x) as usize];
            *pixel = colour.over(*pixel, coverage);
        }
    }

    /// Les octets d'une ressource RT_BITMAP : l'en-tête BITMAPINFOHEADER,
    /// puis les lignes de bas en haut. 24 bits si l'image est opaque, 32
    /// avec son alpha sinon : c'est à cela qu'`uxtheme` reconnaît une image
    /// à mélanger.
    pub fn bitmap(&self) -> Vec<u8> {
        let alpha = self.pixels.iter().any(|p| p.a != 255);
        let bytes: usize = if alpha { 4 } else { 3 };
        let stride = (self.width as usize * bytes).next_multiple_of(4);
        let size = stride * self.height as usize;
        let mut out = Vec::with_capacity(40 + size);
        for field in [40, self.width as u32, self.height as u32] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(&1u16.to_le_bytes()); // un plan
        out.extend_from_slice(&(8 * bytes as u16).to_le_bytes());
        for field in [0, size as u32, 0, 0, 0, 0] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        for row in self.pixels.chunks_exact(self.width as usize).rev() {
            let start = out.len();
            for p in row {
                out.extend_from_slice(&[p.b, p.g, p.r, p.a][..bytes]);
            }
            out.resize(start + stride, 0);
        }
        out
    }
}

/// La part du pixel (`x`, `y`) dans `shape`, en 64ᵉˢ : huit échantillons
/// dans chaque sens.
pub fn coverage(shape: Shape, x: i32, y: i32) -> u32 {
    let mut inside = 0;
    for sy in 0..8 {
        for sx in 0..8 {
            inside += u32::from(shape(x * PX + 2 * sx + 1, y * PX + 2 * sy + 1));
        }
    }
    inside
}
