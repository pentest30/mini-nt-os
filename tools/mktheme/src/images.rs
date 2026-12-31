//! Les images de « Sillage », toutes dessinées ici, aux tailles où Mino les
//! peint. Aucune ne vient d'ailleurs : ni d'un thème de Microsoft, ni d'un
//! thème de ReactOS, ni d'une police.
//!
//! Le sillage est l'arc de lumière du logo de Mino : un trait clair, blanc à
//! gauche, qui passe au bleu vers la droite, en haut de la fenêtre active, de
//! l'onglet choisi et de la barre des tâches.
//!
//! `uxtheme` découpe une image en neuf morceaux (`SizingMargins`) et étire
//! ceux du milieu sans lisser : ce qui varie dans le sens où l'on étire est
//! dans les marges, ou dans un dégradé assez long.

use crate::canvas::{bezier, coverage, disc, rgb, rounded, stroke, Canvas, Colour, Gradient, Shape, CLEAR, PX};

const WHITE: Colour = rgb(0xFFFFFF);
/// La couleur qu'`uxtheme` ne peint pas (`TransparentColor`, sa valeur par
/// défaut), et qui découpe le coin d'une fenêtre.
pub const MAGENTA: Colour = rgb(0xFF00FF);
/// Le texte.
const INK: Colour = rgb(0x16233B);
/// Le bord des champs, des boutons et des pages.
const BORDER: Colour = rgb(0x8AA2C4);
/// Le fond d'une page à onglets.
const PAGE: Colour = rgb(0xF8FAFD);
/// Le bleu vif : le bouton par défaut, une coche.
const BRIGHT: Colour = rgb(0x1573D6);
/// Le bord d'un petit bouton (liste, défilement), et son fond.
const SMALL_BORDER: Colour = rgb(0x9FB8D8);
const SMALL_FILL: Gradient = Gradient(&[(0, rgb(0xF8FBFE)), (100, rgb(0xCFE0F2))]);
const SMALL_HOT: Gradient = Gradient(&[(0, rgb(0xFFFFFF)), (100, rgb(0xB5DEFF))]);
const SMALL_PRESSED: Gradient = Gradient(&[(0, rgb(0xA9C8E8)), (100, rgb(0xCADFF4))]);
const SMALL_DISABLED: Gradient = Gradient(&[(0, rgb(0xF1F4F8)), (100, rgb(0xE6ECF3))]);
/// Le fond d'une barre de défilement.
const TRACK: Colour = rgb(0xE3EAF3);

/// Les images du thème, sous le nom que `sillage.ini` leur donne.
pub fn all() -> Vec<(&'static str, Canvas)> {
    vec![
        ("caption", caption(30, true)),
        ("caption_max", caption(30, false)),
        ("caption_small", caption(22, true)),
        ("frame_left", frame_side(false)),
        ("frame_right", frame_side(true)),
        ("frame_bottom", frame_bottom()),
        ("caption_close", caption_button(21, 30, Glyph::Close)),
        ("caption_max_button", caption_button(21, 30, Glyph::Maximize)),
        ("caption_min_button", caption_button(21, 30, Glyph::Minimize)),
        ("caption_restore", caption_button(21, 30, Glyph::Restore)),
        ("caption_close_small", caption_button(13, 22, Glyph::SmallClose)),
        ("button", push_button()),
        ("checkbox", check_box()),
        ("radio", radio_button()),
        ("group", group_box()),
        ("combo", combo_button()),
        ("scroll_arrows", scroll_arrows()),
        ("scroll_thumb_h", scroll_thumb(true)),
        ("scroll_thumb_v", scroll_thumb(false)),
        ("scroll_track_h", scroll_track(true)),
        ("scroll_track_v", scroll_track(false)),
        ("scroll_grip_h", scroll_grip(true)),
        ("scroll_grip_v", scroll_grip(false)),
        ("size_box", size_box()),
        ("spin_up", spin(Point::Up)),
        ("spin_down", spin(Point::Down)),
        ("spin_right", spin(Point::Right)),
        ("spin_left", spin(Point::Left)),
        ("header", header()),
        ("tab", tab(false)),
        ("tab_top", tab(true)),
        ("tab_body", flat(8, 8, PAGE)),
        ("progress", progress()),
        ("chunk_h", chunk(true)),
        ("chunk_v", chunk(false)),
        ("status", status()),
        ("status_pane", status_pane()),
        ("grip", grip()),
        ("tool", tool_button()),
        ("tool_arrow", tool_arrow()),
        ("tool_separator_h", tool_separator(true)),
        ("tool_separator_v", tool_separator(false)),
        ("rebar_grip_h", rebar_grip(true, rgb(0xA0B2CD), WHITE)),
        ("rebar_grip_v", rebar_grip(false, rgb(0xA0B2CD), WHITE)),
        ("chevron", chevron(rgb(0x1D5DBD))),
        ("chevron_light", chevron(WHITE)),
        ("slider_track_h", slider_track(true)),
        ("slider_track_v", slider_track(false)),
        ("slider", slider(None)),
        ("slider_down", slider(Some(Point::Down))),
        ("slider_up", slider(Some(Point::Up))),
        ("slider_v", slider_flat()),
        ("slider_left", slider(Some(Point::Left))),
        ("slider_right", slider(Some(Point::Right))),
        ("tree_glyph", tree_glyph()),
        ("taskbar_bottom", taskbar(Side::Bottom)),
        ("taskbar_top", taskbar(Side::Top)),
        ("taskbar_left", taskbar(Side::Left)),
        ("taskbar_right", taskbar(Side::Right)),
        ("sizing_h", flat(8, 4, rgb(0x0D2C63))),
        ("sizing_v", flat(4, 8, rgb(0x0D2C63))),
        ("start", start_button()),
        ("task", task_button()),
        ("tray_h", tray(true)),
        ("tray_v", tray(false)),
        ("tray_button", tray_button()),
        ("taskbar_grip_h", rebar_grip(true, rgb(0x0A2454), rgb(0x5E90D8))),
        ("taskbar_grip_v", rebar_grip(false, rgb(0x0A2454), rgb(0x5E90D8))),
    ]
}

fn flat(width: i32, height: i32, colour: Colour) -> Canvas {
    let mut c = Canvas::new(width, height);
    c.rect(0, 0, width, height, colour);
    c
}

/// Un cadre d'un pixel, aux coins arrondis de `radius`, et son fond, sur le
/// rectangle (`x`, `y`, `w`, `h`).
fn panel(c: &mut Canvas, (x, y, w, h): (i32, i32, i32, i32), radius: i32, border: Colour, fill: Gradient) {
    boxed(c, (x, y, w, h), radius, border, |_, py| fill.at(py - y - 1, h - 2));
}

/// Comme [`panel`], pour un fond que `fill` donne à chaque pixel.
fn boxed(
    c: &mut Canvas,
    (x, y, w, h): (i32, i32, i32, i32),
    radius: i32,
    border: Colour,
    fill: impl Fn(i32, i32) -> Colour,
) {
    let outer = rounded(x, y, w, h, radius);
    let inner = rounded(x + 1, y + 1, w - 2, h - 2, (radius - 1).max(0));
    c.fill(&inner, fill);
    c.fill(&|px, py| outer(px, py) && !inner(px, py), |_, _| border);
}

/// Un point ou une longueur, en seizièmes, donné en dixièmes de pixel.
const fn tenths(value: i32) -> i32 {
    (value * PX + 5).div_euclid(10)
}

fn path(points: &[(i32, i32)], (x, y): (i32, i32)) -> Vec<(i32, i32)> {
    points.iter().map(|p| (x * PX + tenths(p.0), y * PX + tenths(p.1))).collect()
}

fn curve(p: [(i32, i32); 4], at: (i32, i32)) -> Vec<(i32, i32)> {
    let p = path(&p, at);
    bezier([p[0], p[1], p[2], p[3]])
}

// ---------------------------------------------------------------- Fenêtres

/// Le fond du titre d'une fenêtre active, sous le sillage.
const CAPTION_ON: Gradient = Gradient(&[(0, rgb(0x2B72D6)), (45, rgb(0x2163C2)), (100, rgb(0x1A55AE))]);
const CAPTION_OFF: Gradient = Gradient(&[(0, rgb(0xD3DEEC)), (100, rgb(0xB9CAE0))]);
/// Le bord extérieur d'une fenêtre, puis son cadre, active et inactive.
const EDGE: [Colour; 2] = [rgb(0x0A2C66), rgb(0x7C92B2)];
const FRAME: [Colour; 2] = [rgb(0x1B58B4), rgb(0xB7C8DF)];
/// Le sillage.
const WAKE: Gradient = Gradient(&[(0, rgb(0xFFFFFF)), (25, rgb(0xBDF0FF)), (65, rgb(0x4DB5FF)), (100, rgb(0x2468CA))]);
/// La lueur qu'il laisse à gauche du titre.
const SHEEN: Gradient = Gradient(&[
    (0, rgb(0xA6E6FF).percent(12)),
    (35, rgb(0x3FA9FF).percent(10)),
    (62, rgb(0x3FA9FF).percent(0)),
    (100, rgb(0x3FA9FF).percent(0)),
]);
/// Les pixels ôtés à chaque ligne d'un coin, depuis le haut : le bord, puis
/// l'intérieur du bord.
const CORNER: [i32; 6] = [6, 4, 3, 2, 1, 1];
const INNER_CORNER: [i32; 5] = [5, 3, 2, 1, 1];

fn inset(corner: &[i32], y: i32) -> i32 {
    usize::try_from(y).ok().and_then(|y| corner.get(y)).copied().unwrap_or(0)
}

/// La couleur du titre à la ligne `y` d'un titre de `height` lignes, là où
/// la lueur est éteinte : sous les boutons.
fn caption_row(y: i32, height: i32, active: bool) -> Colour {
    (if active { CAPTION_ON } else { CAPTION_OFF }).at((y - 1).max(0), height - 2)
}

/// Le titre : actif, inactif, désactivé. `corners` : ses coins sont
/// découpés, ce que la fenêtre agrandie n'a pas.
fn caption(height: i32, corners: bool) -> Canvas {
    const WIDTH: i32 = 256;
    Canvas::states(WIDTH, height, 3, |c, state| {
        let active = state == 0;
        let which = usize::from(!active);
        for y in 0..height {
            for x in 0..WIDTH {
                let side = x.min(WIDTH - 1 - x);
                if corners && side < inset(&CORNER, y) {
                    c.set(x, y, MAGENTA);
                    continue;
                }
                c.set(x, y, caption_row(y, height, active));
                if active {
                    // Un dégradé incliné de 10 degrés.
                    c.blend(x, y, SHEEN.along(i64::from(x * 1000 + y * 176), i64::from(WIDTH * 1000)));
                }
                if (1..3).contains(&y) {
                    c.set(x, y, if active { WAKE.at(x, WIDTH) } else { rgb(0xEAF1F8) });
                }
                if y == height - 1 {
                    c.set(x, y, if active { rgb(0x164C9F) } else { rgb(0xA9BCD6) });
                }
                let edge = if corners { side == 0 || side - 1 < inset(&INNER_CORNER, y - 1) } else { false };
                if y == 0 || edge {
                    c.set(x, y, EDGE[which]);
                }
            }
        }
    })
}

/// Le bord gauche ou droit : l'arête, puis le cadre ; actif, inactif.
fn frame_side(right: bool) -> Canvas {
    Canvas::states(4, 8, 2, |c, state| {
        c.rect(0, 0, 4, 8, FRAME[state as usize]);
        c.rect(if right { 3 } else { 0 }, 0, 1, 8, EDGE[state as usize]);
    })
}

/// Le bas, avec le bout des deux arêtes.
fn frame_bottom() -> Canvas {
    Canvas::states(12, 4, 2, |c, state| {
        c.rect(0, 0, 12, 4, EDGE[state as usize]);
        c.rect(1, 0, 10, 3, FRAME[state as usize]);
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Glyph {
    Close,
    SmallClose,
    Maximize,
    Minimize,
    Restore,
}

/// Un bouton du titre, ses huit états : normal, sous la souris, enfoncé,
/// désactivé, puis les mêmes d'une fenêtre inactive.
///
/// `uxtheme` repeint un bouton sans repeindre le titre dessous : le bouton
/// est donc opaque, dessiné d'avance sur le titre de `height` lignes, et ses
/// coins, que rien ne touche, sont transparents.
fn caption_button(size: i32, height: i32, glyph: Glyph) -> Canvas {
    /// La première ligne du bouton dans le titre.
    const TOP: i32 = 6;
    let radius = if size < 16 { 3 } else { 4 };
    let close = matches!(glyph, Glyph::Close | Glyph::SmallClose);
    Canvas::states(size, size, 8, |c, state| {
        let active = state < 4;
        for y in 0..size {
            c.rect(0, y, size, 1, caption_row(TOP + y, height, active));
        }
        let quiet = rgb(0x5B7196);
        let (border, fill, ink) = match (state, close) {
            (0, _) => (WHITE.percent(55), [WHITE.percent(30), WHITE.percent(10)], WHITE),
            (1 | 5, true) => (rgb(0xFFD9CC), [rgb(0xFF9C7A), rgb(0xE2512F)], WHITE),
            (1 | 5, false) => (rgb(0xE3F7FF), [rgb(0x8FD6FF), rgb(0x3FA2F2)], WHITE),
            (2 | 6, true) => (rgb(0xF2A48F), [rgb(0xA8321A), rgb(0xC9442A)], WHITE),
            (2 | 6, false) => (rgb(0x7FB8F5), [rgb(0x123F86), rgb(0x1B58B4)], WHITE),
            (3, _) => (WHITE.percent(25), [WHITE.percent(12), WHITE.percent(4)], WHITE.percent(45)),
            (4, _) => (rgb(0x43587A).percent(35), [WHITE.percent(35), WHITE.percent(35)], quiet),
            _ => (rgb(0x43587A).percent(20), [WHITE.percent(15), WHITE.percent(15)], quiet.percent(45)),
        };
        panel(c, (0, 0, size, size), radius, border, Gradient(&[(0, fill[0]), (100, fill[1])]));
        caption_glyph(c, glyph, ink);
        let outer = rounded(0, 0, size, size, radius);
        for y in 0..size {
            for x in 0..size {
                if coverage(&outer, x, y) == 0 {
                    c.set(x, y, MAGENTA);
                }
            }
        }
    })
}

fn caption_glyph(c: &mut Canvas, glyph: Glyph, ink: Colour) {
    // Une fenêtre : son titre de deux pixels et son cadre.
    let window = |x: i32, y: i32, w: i32, h: i32| {
        move |px: i32, py: i32| {
            let inside =
                |l: i32, t: i32, r: i32, b: i32| (l * PX..r * PX).contains(&px) && (t * PX..b * PX).contains(&py);
            inside(x, y, x + w, y + h) && !inside(x + 1, y + 2, x + w - 1, y + h - 1)
        }
    };
    let cross = |from: i32, to: i32, half: i32| {
        let down = stroke(vec![(tenths(from), tenths(from)), (tenths(to), tenths(to))], half);
        let up = stroke(vec![(tenths(from), tenths(to)), (tenths(to), tenths(from))], half);
        move |px: i32, py: i32| down(px, py) || up(px, py)
    };
    match glyph {
        Glyph::Close => c.fill(&cross(70, 140, PX), |_, _| ink),
        Glyph::SmallClose => c.fill(&cross(42, 88, 13), |_, _| ink),
        Glyph::Minimize => c.rect(6, 14, 7, 2, ink),
        Glyph::Maximize => c.fill(&window(6, 6, 9, 9), |_, _| ink),
        Glyph::Restore => {
            let (front, back) = (window(5, 9, 8, 7), window(8, 5, 8, 7));
            let hidden = rounded(5, 9, 8, 7, 0);
            c.fill(&|px, py| front(px, py) || (back(px, py) && !hidden(px, py)), |_, _| ink);
        }
    }
}

// --------------------------------------------------------------- Contrôles

/// Normal, sous la souris, enfoncé, désactivé, par défaut.
fn push_button() -> Canvas {
    let rest = Gradient(&[(0, rgb(0xFFFFFF)), (50, rgb(0xF1F5FA)), (100, rgb(0xDDE6F1))]);
    let hot = Gradient(&[(0, rgb(0xFFFFFF)), (50, rgb(0xE4F4FF)), (100, rgb(0xBFE3FF))]);
    let pressed = Gradient(&[(0, rgb(0xB9D3EE)), (100, rgb(0xD3E4F6))]);
    let disabled = Gradient(&[(0, rgb(0xEEF2F7)), (100, rgb(0xEEF2F7))]);
    Canvas::states(12, 23, 5, |c, state| {
        let whole = (0, 0, 12, 23);
        match state {
            0 => panel(c, whole, 4, BORDER, rest),
            1 => panel(c, whole, 4, BRIGHT, hot),
            2 => panel(c, whole, 4, rgb(0x0F55A6), pressed),
            3 => panel(c, whole, 4, rgb(0xC3CEDD), disabled),
            _ => {
                panel(c, whole, 4, BRIGHT, rest);
                panel(c, (1, 1, 10, 21), 3, rgb(0x6CC1FF), rest);
            }
        }
    })
}

/// Le fond d'une case ou d'un bouton rond, d'après l'état dans son groupe de
/// quatre : normal, sous la souris, enfoncé, désactivé.
fn mark_field(state: i32) -> (Colour, [Colour; 2], Colour) {
    match state % 4 {
        0 => (rgb(0x6F8DB8), [rgb(0xE3EAF3), WHITE], BRIGHT),
        1 => (BRIGHT, [rgb(0xD3EEFF), WHITE], BRIGHT),
        2 => (rgb(0x0F55A6), [rgb(0xB9D3EE), rgb(0xD3E4F6)], rgb(0x0F55A6)),
        _ => (rgb(0xC3CEDD), [rgb(0xF1F4F8), rgb(0xF1F4F8)], rgb(0xAEBBCD)),
    }
}

/// Le dégradé d'une case, du coin en haut à gauche à celui d'en face.
fn diagonal(fill: [Colour; 2]) -> impl Fn(i32, i32) -> Colour {
    move |x, y| Gradient(&[(0, fill[0]), (100, fill[1])]).at(x + y - 2, 21)
}

/// Vide, cochée, puis mixte, quatre états chacune.
fn check_box() -> Canvas {
    Canvas::states(13, 13, 12, |c, state| {
        let (border, fill, ink) = mark_field(state);
        boxed(c, (0, 0, 13, 13), 2, border, diagonal(fill));
        match state / 4 {
            1 => c.fill(&stroke(path(&[(32, 64), (54, 88), (98, 38)], (0, 0)), 15), |_, _| ink),
            2 => c.rect(3, 3, 7, 7, ink),
            _ => {}
        }
    })
}

/// Vide, puis choisi, quatre états chacun.
fn radio_button() -> Canvas {
    const MIDDLE: i32 = 13 * PX / 2;
    Canvas::states(13, 13, 8, |c, state| {
        let (border, fill, ink) = mark_field(state);
        c.fill(&disc(MIDDLE, MIDDLE, MIDDLE), |_, _| border);
        c.fill(&disc(MIDDLE, MIDDLE, MIDDLE - PX), diagonal(fill));
        if state >= 4 {
            c.fill(&disc(MIDDLE, MIDDLE, tenths(27)), |_, _| ink);
        }
    })
}

fn group_box() -> Canvas {
    let mut c = Canvas::new(12, 12);
    boxed(&mut c, (0, 0, 12, 12), 4, rgb(0xB9C7DA), |_, _| CLEAR);
    c
}

/// Un petit bouton de `w` × `h` sur un fond `under` : son bord et son fond
/// d'après l'état, normal, sous la souris, enfoncé, désactivé. Rend la
/// couleur de ce qu'on y dessine.
fn small_button(c: &mut Canvas, under: Colour, state: i32, across: bool) -> Colour {
    let (w, h) = (c.width, c.height);
    let (border, fill, ink) = match state {
        0 => (SMALL_BORDER, SMALL_FILL, rgb(0x1D5DBD)),
        1 => (rgb(0x4FA3EA), SMALL_HOT, rgb(0x0F55A6)),
        2 => (rgb(0x5F8CC4), SMALL_PRESSED, rgb(0x0F55A6)),
        _ => (rgb(0xC9D4E2), SMALL_DISABLED, rgb(0xAEBBCD)),
    };
    c.rect(0, 0, w, h, under);
    boxed(c, (0, 0, w, h), 3, border, |x, y| if across { fill.at(x - 1, w - 2) } else { fill.at(y - 1, h - 2) });
    ink
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    Up,
    Down,
    Left,
    Right,
}

/// Une flèche pleine de `rows` rangées, dont la base va de `2 * rows - 1`
/// pixels à un, au milieu de l'image.
fn arrow(c: &mut Canvas, towards: Point, rows: i32, ink: Colour) {
    let across = matches!(towards, Point::Left | Point::Right);
    let (along, wide) = if across { (c.width, c.height) } else { (c.height, c.width) };
    let start = (along - rows) / 2;
    let left = (wide - (2 * rows - 1)) / 2;
    for row in 0..rows {
        // La pointe est du côté où va la flèche.
        let from_tip = if matches!(towards, Point::Up | Point::Left) { row } else { rows - 1 - row };
        let (at, length) = (left + rows - 1 - from_tip, 2 * from_tip + 1);
        if across {
            c.rect(start + row, at, 1, length, ink);
        } else {
            c.rect(at, start + row, length, 1, ink);
        }
    }
}

/// Le bouton d'une liste déroulante, sur le blanc du champ.
fn combo_button() -> Canvas {
    Canvas::states(16, 17, 4, |c, state| {
        let ink = small_button(c, WHITE, state, false);
        arrow(c, Point::Down, 4, ink);
    })
}

/// Haut, bas, gauche, droite, quatre états chacune.
fn scroll_arrows() -> Canvas {
    Canvas::states(16, 16, 16, |c, state| {
        let towards = [Point::Up, Point::Down, Point::Left, Point::Right][(state / 4) as usize];
        let ink = small_button(c, TRACK, state % 4, matches!(towards, Point::Up | Point::Down));
        arrow(c, towards, 4, ink);
    })
}

fn scroll_thumb(across: bool) -> Canvas {
    Canvas::states(16, 16, 4, |c, state| {
        let (border, fill) = match state {
            0 => (rgb(0x7FA3D2), [rgb(0xDCEBFA), rgb(0xA9CBEF)]),
            1 => (rgb(0x4FA3EA), [rgb(0xEAF6FF), rgb(0x9ED2FF)]),
            2 => (rgb(0x4C7DBB), [rgb(0x9DC0E6), rgb(0xBAD5F1)]),
            _ => (rgb(0xC9D4E2), [rgb(0xF1F4F8), rgb(0xE6ECF3)]),
        };
        let fill = Gradient(&[(0, fill[0]), (100, fill[1])]);
        c.rect(0, 0, 16, 16, TRACK);
        boxed(c, (0, 0, 16, 16), 3, border, |x, y| fill.at(if across { y } else { x } - 1, 14));
    })
}

fn scroll_track(across: bool) -> Canvas {
    let (width, height) = if across { (8, 16) } else { (16, 8) };
    Canvas::states(width, height, 4, |c, state| {
        c.rect(0, 0, width, height, if state == 2 { rgb(0xC3D3E6) } else { TRACK });
        // Une ombre d'un pixel du côté du contenu.
        let (w, h) = if across { (width, 1) } else { (1, height) };
        c.rect(0, 0, w, h, rgb(0xD0DBE8));
    })
}

/// Les trois traits au milieu du curseur.
fn scroll_grip(across: bool) -> Canvas {
    let (width, height) = if across { (7, 6) } else { (6, 7) };
    Canvas::states(width, height, 4, |c, state| {
        for line in 0..3 {
            let (dark, light) = if state == 3 { (rgb(0xC9D4E2), WHITE) } else { (rgb(0x5D8CC6), rgb(0xF1F8FF)) };
            if across {
                c.rect(3 * line, 0, 1, 6, dark);
                if line < 2 {
                    c.rect(3 * line + 1, 0, 1, 6, light);
                }
            } else {
                c.rect(0, 3 * line, 6, 1, dark);
                if line < 2 {
                    c.rect(0, 3 * line + 1, 6, 1, light);
                }
            }
        }
    })
}

/// Les points d'une poignée d'angle, dans le coin en bas à droite.
fn grip_dots(c: &mut Canvas, mirrored: bool) {
    for (column, row) in [(2, 0), (1, 1), (2, 1), (0, 2), (1, 2), (2, 2)] {
        let x = c.width - 12 + 4 * column;
        let x = if mirrored { c.width - 2 - x } else { x };
        let y = c.height - 12 + 4 * row;
        c.rect(x + 1, y + 1, 2, 2, WHITE);
        c.rect(x, y, 2, 2, rgb(0x9FB1CA));
    }
}

/// Le coin entre deux barres : à droite, puis à gauche.
fn size_box() -> Canvas {
    Canvas::states(16, 16, 2, |c, state| {
        c.rect(0, 0, 16, 16, rgb(0xEDF1F7));
        grip_dots(c, state == 1);
    })
}

fn grip() -> Canvas {
    let mut c = Canvas::new(14, 14);
    grip_dots(&mut c, false);
    c
}

fn spin(towards: Point) -> Canvas {
    let across = matches!(towards, Point::Left | Point::Right);
    let (width, height) = if across { (11, 17) } else { (15, 10) };
    Canvas::states(width, height, 4, |c, state| {
        let ink = small_button(c, CLEAR, state, false);
        arrow(c, towards, 3, ink);
    })
}

/// Normal, sous la souris, enfoncé.
fn header() -> Canvas {
    Canvas::states(12, 20, 3, |c, state| {
        let fill = match state {
            0 => Gradient(&[(0, WHITE), (100, rgb(0xE2E9F2))]),
            1 => Gradient(&[(0, WHITE), (100, rgb(0xCDE8FF))]),
            _ => Gradient(&[(0, rgb(0xC6D8EC)), (100, rgb(0xDAE6F3))]),
        };
        c.paint(0, 0, 12, 20, |_, y| fill.at(y, 19));
        c.rect(11, 0, 1, 19, rgb(0xB9C7DA));
        c.rect(0, 19, 12, 1, rgb(0x9FB1CA));
    })
}

/// Un onglet : normal, sous la souris, choisi, désactivé, au clavier. `top` :
/// celui du dessus, dont le bas rejoint la page.
fn tab(top: bool) -> Canvas {
    Canvas::states(16, 20, 5, |c, state| {
        let chosen = top || state == 2;
        let (border, fill) = match (chosen, state) {
            (true, _) => (BORDER, Gradient(&[(0, PAGE), (100, PAGE)])),
            (_, 1) => (rgb(0x8AA2C4), Gradient(&[(0, WHITE), (100, rgb(0xCDE8FF))])),
            (_, 3) => (rgb(0xC3CEDD), Gradient(&[(0, rgb(0xF1F4F8)), (100, rgb(0xE6ECF3))])),
            _ => (rgb(0x9FB1CA), Gradient(&[(0, rgb(0xFBFCFE)), (100, rgb(0xDEE7F1))])),
        };
        // Le cadre descend sous l'image : l'onglet n'a pas de bas.
        let outer = rounded(0, 0, 16, 30, 3);
        let inner = rounded(1, 1, 14, 30, 2);
        c.fill(&inner, |_, y| fill.at(y - 1, 19));
        c.fill(&|x, y| outer(x, y) && !inner(x, y), |_, _| border);
        if chosen {
            // Le sillage, sur les deux premières lignes.
            let wake = Gradient(&[(0, rgb(0xA6E6FF)), (100, rgb(0x1E9BFF))]);
            c.fill(&|x, y| outer(x, y) && y < 2 * PX, |x, _| wake.at(x, 16));
        }
    })
}

fn progress() -> Canvas {
    let mut c = Canvas::new(12, 14);
    panel(&mut c, (0, 0, 12, 14), 3, BORDER, Gradient(&[(0, rgb(0xE3EAF3)), (60, WHITE), (100, WHITE)]));
    c
}

/// Ce qui est fait, d'un seul tenant.
fn chunk(across: bool) -> Canvas {
    let fill = Gradient(&[(0, rgb(0x8FD6FF)), (50, rgb(0x1E94F4)), (52, rgb(0x0B72D8)), (100, rgb(0x3BA6F8))]);
    let (width, height) = if across { (8, 10) } else { (10, 8) };
    let mut c = Canvas::new(width, height);
    c.paint(0, 0, width, height, |x, y| if across { fill.at(y, 10) } else { fill.at(x, 10) });
    c
}

fn status() -> Canvas {
    let mut c = flat(8, 20, rgb(0xEDF1F7));
    c.rect(0, 0, 8, 1, rgb(0xC3CEDD));
    c.rect(0, 1, 8, 1, WHITE);
    c
}

/// Une case de la barre d'état : le trait à sa droite.
fn status_pane() -> Canvas {
    let mut c = Canvas::new(8, 18);
    c.rect(6, 3, 1, 12, rgb(0xB9C7DA));
    c.rect(7, 3, 1, 12, WHITE);
    c
}

/// Normal, sous la souris, enfoncé, désactivé, coché, coché sous la souris.
fn tool_button() -> Canvas {
    Canvas::states(12, 22, 6, |c, state| {
        let (border, fill) = match state {
            1 => (rgb(0x7FB4E6), Gradient(&[(0, WHITE), (100, rgb(0xC9E6FF))])),
            2 => (rgb(0x5F8CC4), SMALL_PRESSED),
            4 => (SMALL_BORDER, Gradient(&[(0, rgb(0xDCE8F5)), (100, rgb(0xEAF2FA))])),
            5 => (rgb(0x4FA3EA), Gradient(&[(0, rgb(0xCDE4F9)), (100, rgb(0xE1F2FF))])),
            _ => return,
        };
        panel(c, (0, 0, 12, 22), 3, border, fill);
    })
}

/// La flèche à droite d'un bouton à menu, dans les mêmes états.
fn tool_arrow() -> Canvas {
    Canvas::states(7, 4, 6, |c, state| arrow(c, Point::Down, 4, if state == 3 { rgb(0xAEBBCD) } else { INK }))
}

/// Un trait gravé, au bout de la marge gauche (ou du haut) de l'image.
fn tool_separator(across: bool) -> Canvas {
    let mut c = Canvas::new(8, 8);
    let (dark, light) = (rgb(0xB9C7DA), WHITE);
    if across {
        c.rect(3, 0, 1, 8, dark);
        c.rect(4, 0, 1, 8, light);
    } else {
        c.rect(0, 3, 8, 1, dark);
        c.rect(0, 4, 8, 1, light);
    }
    c
}

/// La poignée d'une bande : un trait gravé.
fn rebar_grip(across: bool, dark: Colour, light: Colour) -> Canvas {
    let (width, height) = if across { (4, 8) } else { (8, 4) };
    let mut c = Canvas::new(width, height);
    if across {
        c.rect(1, 1, 1, 6, dark);
        c.rect(2, 1, 1, 6, light);
    } else {
        c.rect(1, 1, 6, 1, dark);
        c.rect(1, 2, 6, 1, light);
    }
    c
}

/// « Il y en a d'autres » : normal, sous la souris, enfoncé.
fn chevron(ink: Colour) -> Canvas {
    Canvas::states(8, 6, 3, |c, state| {
        let ink = if state == 0 { ink.percent(80) } else { ink };
        for x in [10, 45] {
            c.fill(&stroke(path(&[(x, 8), (x + 22, 30), (x, 52)], (0, 0)), 11), |_, _| ink);
        }
    })
}

fn slider_track(across: bool) -> Canvas {
    let mut c = Canvas::new(8, 8);
    let fill = Gradient(&[(0, rgb(0xD3DDEA)), (100, WHITE)]);
    boxed(&mut c, (0, 0, 8, 8), 2, SMALL_BORDER, |x, y| fill.at(if across { y } else { x } - 1, 6));
    c
}

/// Les couleurs du curseur : normal, sous la souris, enfoncé, au clavier,
/// désactivé.
fn slider_colours(state: i32) -> (Colour, [Colour; 2]) {
    match state {
        0 => (rgb(0x6F8DB8), [rgb(0xF8FBFE), rgb(0xBBD4EF)]),
        1 => (BRIGHT, [WHITE, rgb(0x9ED2FF)]),
        2 => (rgb(0x0F55A6), [rgb(0xA9C8E8), rgb(0xCADFF4)]),
        3 => (BRIGHT, [rgb(0xF8FBFE), rgb(0xBBD4EF)]),
        _ => (rgb(0xC3CEDD), [rgb(0xF1F4F8), rgb(0xE6ECF3)]),
    }
}

/// Le curseur d'une glissière, avec une pointe ou sans.
fn slider(towards: Option<Point>) -> Canvas {
    let across = matches!(towards, Some(Point::Left | Point::Right));
    let (width, height) = if across { (20, 11) } else { (11, 20) };
    Canvas::states(width, height, 5, |c, state| {
        let (border, fill) = slider_colours(state);
        let fill = Gradient(&[(0, fill[0]), (100, fill[1])]);
        let whole = |inset: i32| pointed(towards, width, height, inset);
        let (outer, inner) = (whole(0), whole(PX));
        c.fill(&outer, |_, _| border);
        c.fill(&inner, |x, y| if across { fill.at(x, width) } else { fill.at(y, height) });
    })
}

/// Le curseur couché d'une glissière verticale sans pointe.
fn slider_flat() -> Canvas {
    Canvas::states(20, 11, 5, |c, state| {
        let (border, fill) = slider_colours(state);
        let fill = Gradient(&[(0, fill[0]), (100, fill[1])]);
        boxed(c, (0, 0, 20, 11), 2, border, |x, _| fill.at(x, 20));
    })
}

/// La forme d'un curseur dont un côté finit en pointe, réduite de `inset`
/// seizièmes.
fn pointed(towards: Option<Point>, width: i32, height: i32, inset: i32) -> impl Fn(i32, i32) -> bool {
    let body = rounded(0, 0, width, height, 2);
    move |x, y| {
        let (w, h) = (width * PX, height * PX);
        // La distance à la pointe, et celle à l'axe du curseur.
        let (from_tip, from_axis) = match towards {
            Some(Point::Down) => (h - y, (2 * x - w).abs()),
            Some(Point::Up) => (y, (2 * x - w).abs()),
            Some(Point::Right) => (w - x, (2 * y - h).abs()),
            Some(Point::Left) => (x, (2 * y - h).abs()),
            None => (i32::MAX / 4, 0),
        };
        let within = x >= inset && y >= inset && x < w - inset && y < h - inset;
        // La pente est de 45 degrés : le bord y est plus épais de racine de 2.
        body(x, y) && within && 2 * from_tip >= from_axis + 3 * inset
    }
}

/// Fermé, puis ouvert.
fn tree_glyph() -> Canvas {
    Canvas::states(9, 9, 2, |c, state| {
        boxed(c, (0, 0, 9, 9), 1, rgb(0x7FA3D2), |x, y| SMALL_FILL.at(x + y - 2, 13));
        c.rect(2, 4, 5, 1, INK);
        if state == 0 {
            c.rect(4, 2, 1, 5, INK);
        }
    })
}

// --------------------------------------------------------- Barre des tâches

const BAR: Gradient = Gradient(&[(0, rgb(0x1D4C98)), (30, rgb(0x143B7D)), (100, rgb(0x0D2C63))]);
const BAR_WAKE: Gradient =
    Gradient(&[(0, rgb(0xE6FAFF)), (18, rgb(0xA6E6FF)), (55, rgb(0x3FA9FF)), (100, rgb(0x1F5DB4))]);
const TRAY: Gradient = Gradient(&[(0, rgb(0x2A66BC)), (40, rgb(0x1C4F9C)), (100, rgb(0x17448A))]);
/// L'épaisseur de la barre des tâches.
const BAR_SIZE: i32 = 30;

/// Le bord de l'écran où est la barre : le sillage est du côté du bureau.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Bottom,
    Top,
    Left,
    Right,
}

fn taskbar(side: Side) -> Canvas {
    const LENGTH: i32 = 256;
    let across = matches!(side, Side::Bottom | Side::Top);
    let (width, height) = if across { (LENGTH, BAR_SIZE) } else { (BAR_SIZE, LENGTH) };
    let mut c = Canvas::new(width, height);
    c.paint(0, 0, width, height, |x, y| {
        let (along, depth) = match side {
            Side::Bottom => (x, y),
            Side::Top => (x, height - 1 - y),
            Side::Left => (y, width - 1 - x),
            Side::Right => (y, x),
        };
        if depth < 2 {
            BAR_WAKE.at(along, LENGTH)
        } else {
            BAR.at(depth - 2, BAR_SIZE - 2)
        }
    });
    c
}

/// La zone de l'horloge : son fond et le trait qui la sépare.
fn tray(across: bool) -> Canvas {
    let (width, height) = if across { (8, BAR_SIZE) } else { (BAR_SIZE, 8) };
    let mut c = Canvas::new(width, height);
    if across {
        c.paint(0, 2, 8, BAR_SIZE - 2, |_, y| TRAY.at(y, BAR_SIZE - 2));
        c.rect(0, 2, 1, BAR_SIZE - 2, rgb(0x6FB6F5));
    } else {
        c.paint(0, 0, BAR_SIZE, 8, |x, _| TRAY.at(x, BAR_SIZE));
        c.rect(0, 0, BAR_SIZE, 1, rgb(0x6FB6F5));
    }
    c
}

/// Un bouton de la barre, normal, sous la souris, enfoncé, désactivé,
/// coché, coché sous la souris, dans une image de `height` lignes.
fn bar_button(rest: Option<[Colour; 2]>) -> impl Fn(&mut Canvas, i32) {
    move |c, state| {
        let line = rgb(0xBEE1FF);
        let (border, fill) = match state {
            1 => (line.percent(60), [WHITE.percent(32), WHITE.percent(14)]),
            2 | 4 => (rgb(0x7FCBFF), [rgb(0x0F54A8), rgb(0x1F74D2)]),
            5 => (rgb(0xBDEBFF), [rgb(0x1766C2), rgb(0x2C88E8)]),
            _ => match rest {
                Some(fill) => (line.percent(28), fill),
                None => return,
            },
        };
        panel(c, (1, 2, c.width - 2, c.height - 4), 4, border, Gradient(&[(0, fill[0]), (100, fill[1])]));
    }
}

fn task_button() -> Canvas {
    Canvas::states(16, 28, 6, bar_button(Some([WHITE.percent(17), WHITE.percent(6)])))
}

fn tray_button() -> Canvas {
    Canvas::states(16, 24, 6, bar_button(None))
}

/// La taille du bouton Démarrer, que `sillage.ini` obtient par ses marges.
const START: (i32, i32) = (92, BAR_SIZE);

/// Le bouton Démarrer : normal, sous la souris, enfoncé, désactivé, par
/// défaut. Tout y est dessiné, le signe et le mot : `explorer` y mettrait le
/// logo de ReactOS.
fn start_button() -> Canvas {
    let rest = Gradient(&[(0, rgb(0x4FB4FA)), (48, rgb(0x1A86E4)), (52, rgb(0x0A69C8)), (100, rgb(0x0E7ADC))]);
    let hot = Gradient(&[(0, rgb(0x8ED7FF)), (48, rgb(0x45AEFF)), (52, rgb(0x1C87EC)), (100, rgb(0x2E9BFB))]);
    let pressed = Gradient(&[(0, rgb(0x0A5CB0)), (50, rgb(0x0B69C6)), (100, rgb(0x0F78DC))]);
    Canvas::states(START.0, START.1, 5, |c, state| {
        let (border, fill) = match state {
            1 => (WHITE, hot),
            2 => (rgb(0x7CC6F5), pressed),
            _ => (rgb(0xBDEBFF), rest),
        };
        panel(c, (3, 4, 86, 24), 6, border, fill);
        let down = i32::from(state == 2);
        mark(c, (10 + down, 8 + down));
        word(c, (37 + down, 21 + down));
    })
}

/// Le signe de Mino en blanc : le M et l'arc de lumière qui le traverse.
fn mark(c: &mut Canvas, at: (i32, i32)) {
    let m = stroke(path(&[(42, 140), (42, 32), (100, 96), (158, 32), (158, 140)], at), tenths(18));
    c.fill(&m, |_, _| WHITE);
    let arc = || curve([(5, 146), (80, 166), (170, 125), (225, 50)], at);
    c.fill(&stroke(arc(), tenths(15)), |_, _| rgb(0x0B5DB5));
    c.fill(&stroke(arc(), tenths(7)), |_, _| rgb(0xD5F5FF));
}

/// Le mot « Start », tracé lettre à lettre au-dessus de la ligne `at.1`.
fn word(c: &mut Canvas, at: (i32, i32)) {
    // Le milieu des traits, en dixièmes de pixel : x depuis la gauche de la
    // lettre, y depuis la ligne de base.
    type Curve = [(i32, i32); 4];
    const S: [Curve; 3] = [
        [(58, -74), (44, -84), (11, -86), (11, -64)],
        [(11, -64), (11, -42), (59, -52), (59, -28)],
        [(59, -28), (59, -4), (24, -8), (10, -18)],
    ];
    const T: [Curve; 3] = [
        [(20, -84), (20, -70), (20, -40), (20, -26)],
        [(20, -26), (20, -10), (32, -8), (44, -12)],
        [(8, -60), (18, -60), (34, -60), (43, -60)],
    ];
    const A: [Curve; 4] = [
        [(12, -56), (24, -64), (52, -66), (52, -42)],
        [(52, -42), (52, -30), (52, -20), (52, -10)],
        [(52, -36), (30, -38), (11, -36), (11, -21)],
        [(11, -21), (11, -5), (40, -7), (52, -22)],
    ];
    const R: [Curve; 2] = [[(11, -60), (11, -45), (11, -25), (11, -10)], [(11, -42), (16, -56), (28, -62), (42, -58)]];
    let letters: [(i32, &[Curve]); 5] = [(0, &S), (71, &T), (123, &A), (193, &R), (240, &T)];
    let strokes: Vec<_> = letters
        .iter()
        .flat_map(|&(x, letter)| letter.iter().map(move |p| stroke(curve(p.map(|q| (q.0 + x, q.1)), at), tenths(10))))
        .collect();
    let shape: Shape = &|x, y| strokes.iter().any(|stroke| stroke(x, y));
    c.fill(shape, |_, _| WHITE);
}
