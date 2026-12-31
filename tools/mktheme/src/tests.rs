//! Le fichier relu comme `uxtheme` le lit : ses recherches de ressources, son
//! ini, ses parties et ses états. Une faute ne se verrait sinon qu'à l'écran.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use pe::resources::ResourceId;
use pe::Pe32;

use crate::canvas::{Canvas, Colour};
use crate::images::{self, MAGENTA};
use crate::*;

/// Une section : `app::classe.partie(état)`, sans casse.
type Section = (String, String, String, String);
type Ini = BTreeMap<Section, BTreeMap<String, String>>;

/// Le fichier, l'ini qu'il porte et ses images, faits une fois pour tous les
/// tests.
static FILE: LazyLock<Vec<u8>> = LazyLock::new(sillage);
static INI_READ: LazyLock<Ini> = LazyLock::new(read_ini);
/// Les images par le nom que l'ini leur donne.
static PICTURES: LazyLock<BTreeMap<String, Canvas>> =
    LazyLock::new(|| images::all().into_iter().map(|(name, image)| (format!("{name}.bmp"), image)).collect());

fn text(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    String::from_utf16(&units).unwrap()
}

/// Une ressource du fichier, trouvée comme le chargeur la cherche.
fn resource(kind: ResourceId, name: ResourceId) -> &'static [u8] {
    let found = Pe32::parse(&FILE).unwrap().resource(&kind, &name);
    found.unwrap_or_else(|| panic!("no resource {name:?} of type {kind:?}"))
}

fn named(kind: &str, name: ResourceId) -> &'static [u8] {
    resource(ResourceId::name(kind), name)
}

/// L'ini que porte le fichier : `(app, classe, partie, état)`, vides s'ils
/// manquent, et les propriétés de chacune.
fn read_ini() -> Ini {
    let mut sections = Ini::new();
    let mut current = None;
    for line in text(named("TEXTFILE", ResourceId::name(INI_NAME))).lines() {
        if let Some(name) = line.strip_prefix('[') {
            // `uxtheme` veut le crochet au bout de la ligne.
            let name = name.strip_suffix(']').unwrap_or_else(|| panic!("{line}"));
            let (app, rest) = name.split_once("::").unwrap_or(("", name));
            let (rest, state) = match rest.split_once('(') {
                Some((rest, state)) => (rest, state.strip_suffix(')').unwrap()),
                None => (rest, ""),
            };
            let (class, part) = rest.split_once('.').unwrap_or((rest, ""));
            let section = (app.into(), class.into(), part.into(), state.into());
            assert!(sections.insert(section.clone(), BTreeMap::new()).is_none(), "[{name}] twice");
            current = Some(section);
        } else {
            let (property, value) = line.split_once('=').unwrap_or_else(|| panic!("{line}"));
            let section = sections.get_mut(current.as_ref().expect("a section first")).unwrap();
            let twice = section.insert(property.trim().into(), value.trim().into());
            assert!(twice.is_none(), "{property} twice in {current:?}");
        }
    }
    sections
}

/// La valeur d'une propriété, cherchée comme MSSTYLES_FindProperty : l'état,
/// la partie, puis la classe. Le thème n'a pas de `[Globals]`.
fn property(app: &str, class: &str, part: &str, state: &str, name: &str) -> Option<&'static str> {
    let ini: &'static Ini = &INI_READ;
    // Sans classe à ce nom d'application, la fenêtre a la classe ordinaire.
    let app = if ini.keys().any(|k| k.0 == app && k.1 == class) { app } else { "" };
    [(part, state), (part, ""), ("", "")].iter().find_map(|(part, state)| {
        let section = (app.to_string(), class.to_string(), part.to_string(), state.to_string());
        ini.get(&section)?.get(name).map(String::as_str)
    })
}

fn numbers(value: &str) -> Vec<i32> {
    value.split(',').flat_map(|v| v.split_whitespace()).map(|v| v.parse().unwrap()).collect()
}

/// Ce que dessinent `uxtheme`, `comctl32` 6 et `explorer` de ReactOS 0.4.16,
/// et combien d'états chacun demande : une partie sans image serait un cadre
/// noir, un état de trop, l'image d'un autre.
const DRAWN: &[(&str, &str, &str, i32)] = &[
    // uxtheme : nonclient.c, ncscrollbar.c.
    ("", "Window", "Caption", 3),
    ("", "Window", "MinCaption", 3),
    ("", "Window", "MaxCaption", 3),
    ("", "Window", "SmallCaption", 3),
    ("", "Window", "FrameLeft", 2),
    ("", "Window", "FrameRight", 2),
    ("", "Window", "FrameBottom", 2),
    ("", "Window", "CloseButton", 8),
    ("", "Window", "MaxButton", 8),
    ("", "Window", "MinButton", 8),
    ("", "Window", "RestoreButton", 8),
    ("", "Window", "SmallCloseButton", 8),
    ("", "Scrollbar", "ArrowBtn", 16),
    ("", "Scrollbar", "ThumbBtnHorz", 4),
    ("", "Scrollbar", "ThumbBtnVert", 4),
    ("", "Scrollbar", "LowerTrackHorz", 4),
    ("", "Scrollbar", "UpperTrackHorz", 4),
    ("", "Scrollbar", "LowerTrackVert", 4),
    ("", "Scrollbar", "UpperTrackVert", 4),
    ("", "Scrollbar", "GripperHorz", 4),
    ("", "Scrollbar", "GripperVert", 4),
    ("", "Scrollbar", "SizeBox", 2),
    // comctl32 : une classe par contrôle.
    ("", "Button", "PushButton", 5),
    ("", "Button", "CheckBox", 12),
    ("", "Button", "RadioButton", 8),
    ("", "Button", "GroupBox", 1),
    ("", "Combobox", "DropDownButton", 4),
    ("", "TreeView", "Glyph", 2),
    ("", "Header", "HeaderItem", 3),
    ("", "Spin", "Up", 4),
    ("", "Spin", "Down", 4),
    ("", "Spin", "UpHorz", 4),
    ("", "Spin", "DownHorz", 4),
    ("", "Tab", "TabItem", 5),
    ("", "Tab", "TabItemLeftEdge", 5),
    ("", "Tab", "TabItemRightEdge", 5),
    ("", "Tab", "TabItemBothEdge", 5),
    ("", "Tab", "TopTabItem", 5),
    ("", "Tab", "TopTabItemLeftEdge", 5),
    ("", "Tab", "TopTabItemRightEdge", 5),
    ("", "Tab", "TopTabItemBothEdge", 5),
    ("", "Tab", "Body", 1),
    ("", "Progress", "Bar", 1),
    ("", "Progress", "BarVert", 1),
    ("", "Progress", "Chunk", 1),
    ("", "Progress", "ChunkVert", 1),
    ("", "Status", "", 1),
    ("", "Status", "Pane", 1),
    ("", "Status", "Gripper", 1),
    ("", "Toolbar", "Button", 6),
    ("", "Toolbar", "SplitButton", 6),
    ("", "Toolbar", "DropDownButton", 6),
    ("", "Toolbar", "SplitButtonDropDown", 6),
    ("", "Toolbar", "Separator", 1),
    ("", "Toolbar", "SeparatorVert", 1),
    ("", "Rebar", "Gripper", 1),
    ("", "Rebar", "GripperVert", 1),
    ("", "Rebar", "Chevron", 3),
    ("", "Trackbar", "Track", 1),
    ("", "Trackbar", "TrackVert", 1),
    ("", "Trackbar", "Thumb", 5),
    ("", "Trackbar", "ThumbBottom", 5),
    ("", "Trackbar", "ThumbTop", 5),
    ("", "Trackbar", "ThumbVert", 5),
    ("", "Trackbar", "ThumbLeft", 5),
    ("", "Trackbar", "ThumbRight", 5),
    // explorer : traywnd.cpp, taskswnd.cpp, trayntfy.cpp, traydeskbtn.cpp.
    ("", "TaskBar", "BackgroundBottom", 1),
    ("", "TaskBar", "BackgroundTop", 1),
    ("", "TaskBar", "BackgroundLeft", 1),
    ("", "TaskBar", "BackgroundRight", 1),
    ("", "TaskBar", "SizingBarBottom", 1),
    ("", "TaskBar", "SizingBarTop", 1),
    ("", "TaskBar", "SizingBarLeft", 1),
    ("", "TaskBar", "SizingBarRight", 1),
    ("Start", "Button", "PushButton", 5),
    ("TaskBar", "Rebar", "Gripper", 1),
    ("TaskBar", "Rebar", "GripperVert", 1),
    ("TaskBar", "Rebar", "Chevron", 3),
    ("TaskBand", "Toolbar", "Button", 6),
    ("TaskBar", "Toolbar", "Button", 6),
    ("TrayNotifyHoriz", "TrayNotify", "Background", 1),
    ("TrayNotifyVert", "TrayNotify", "Background", 1),
];

/// Les autres parties de l'ini : sans image, et ce qu'elles donnent.
const PLAIN: &[(&str, &str, &str, &str)] = &[
    ("", "Edit", "", "FillColor"),
    ("", "Edit", "EditText", "FillColor"),
    ("", "ListBox", "", "FillColor"),
    ("", "ListView", "", "FillColor"),
    ("", "TreeView", "", "FillColor"),
    ("", "Combobox", "", "FillColor"),
    ("", "Tab", "Pane", "FillColor"),
    ("", "Progress", "", "ProgressChunkSize"),
    ("", "Status", "GripperPane", "BgType"),
    ("", "Rebar", "", "FillColor"),
    ("", "Trackbar", "Tics", "Color"),
    ("", "Trackbar", "TicsVert", "Color"),
    ("TaskBar", "Rebar", "", "BgType"),
    ("TrayNotify", "Clock", "Time", "TextColor"),
];

/// Les états que l'ini nomme (`stylemap.c`).
const STATES: &[(&str, &str, &[&str])] = &[
    ("Button", "PushButton", &["Disabled"]),
    ("Button", "CheckBox", &["UncheckedDisabled", "CheckedDisabled", "MixedDisabled"]),
    ("Button", "RadioButton", &["UncheckedDisabled", "CheckedDisabled"]),
    ("Button", "GroupBox", &["Disabled"]),
    ("Edit", "EditText", &["Focused", "ReadOnly", "Disabled"]),
];

#[test]
fn uxtheme_opens_the_file() {
    let one = || ResourceId::Id(1);
    assert_eq!(named("PACKTHEM_VERSION", one()), [3, 0]);
    // Un jeu de couleurs, une taille, un ini. Une liste vide arrêterait
    // l'énumération des thèmes, ceux de ReactOS compris.
    assert_eq!(text(named("COLORNAMES", one())), "Blue\0\0");
    assert_eq!(text(named("SIZENAMES", one())), "NormalSize\0\0");
    assert_eq!(text(named("FILERESNAMES", one())), format!("{INI_NAME}\0\0"));
    let documentation = text(named("TEXTFILE", ResourceId::name("THEMES_INI")));
    assert!(documentation.starts_with("[documentation]\r\ndisplayname=Sillage\r\n"), "{documentation}");
}

/// LoadString : la table `numéro / 16 + 1`, puis `numéro % 16` textes à
/// sauter.
#[test]
fn the_panel_finds_the_names() {
    let load = |id: u16| {
        let table = resource(ResourceId::Id(6), ResourceId::Id(id / 16 + 1));
        let mut at = 0;
        for _ in 0..id % 16 {
            at += 2 + 2 * usize::from(u16::from_le_bytes([table[at], table[at + 1]]));
        }
        let length = 2 * usize::from(u16::from_le_bytes([table[at], table[at + 1]]));
        text(&table[at + 2..at + 2 + length])
    };
    assert_eq!([load(5000), load(1000), load(3000)], ["Sillage", "Blue", "Normal"]);
    assert_eq!([load(1001), load(3001), load(5005)], ["", "", ""]);
    assert!(load(5004).contains("Apache License 2.0"));
}

#[test]
fn every_drawn_part_has_its_image_and_its_states() {
    let mut used = BTreeSet::new();
    for &(app, class, part, states) in DRAWN {
        let get = |name| property(app, class, part, "", name);
        let what = format!("[{app}::{class}.{part}]");
        assert_eq!(get("BgType"), Some("ImageFile"), "{what}");
        let file = get("ImageFile").unwrap_or_else(|| panic!("{what} has no image"));
        let image = PICTURES.get(file).unwrap_or_else(|| panic!("{what}: no image {file}"));
        used.insert(file.to_string());
        assert_eq!(get("ImageCount").map(|n| n.parse()), Some(Ok(states)), "{what}");
        // Côte à côte, si rien ne le dit.
        assert_eq!(get("ImageLayout") == Some("Vertical"), states > 1, "{what}");
        assert_eq!(image.height % states, 0, "{what}: {} lines for {states} states", image.height);
        let height = image.height / states;
        if let Some(margins) = get("SizingMargins").map(numbers) {
            assert!(margins[0] + margins[1] <= image.width && margins[2] + margins[3] <= height, "{what}");
        }
        // Un fond à trous veut `Transparent`, qu'une image de 32 bits n'a pas
        // besoin de dire.
        let holes = (0..image.height).any(|y| (0..image.width).any(|x| image.get(x, y) == MAGENTA));
        assert_eq!(holes, get("Transparent") == Some("True"), "{what}");
        if get("SizingType").is_none() {
            assert!(image.width >= 4, "{what}");
        }
    }
    let all: BTreeSet<String> = PICTURES.keys().cloned().collect();
    assert_eq!(all.difference(&used).collect::<Vec<_>>(), Vec::<&String>::new(), "images that nothing draws");
}

/// La ressource RT_BITMAP d'un `ImageFile` : son chemin, où `\`, `/` et `.`
/// deviennent `_`.
#[test]
fn every_image_is_a_bitmap_resource() {
    for (name, image) in PICTURES.iter() {
        let bitmap = resource(ResourceId::Id(2), ResourceId::name(&name.replace('.', "_")));
        let field = |at: usize| i32::from_le_bytes(bitmap[at..at + 4].try_into().unwrap());
        assert_eq!([field(0), field(4), field(8)], [40, image.width, image.height], "{name}");
        let bits = u16::from_le_bytes([bitmap[14], bitmap[15]]);
        let stride = (image.width as usize * usize::from(bits) / 8).next_multiple_of(4);
        assert_eq!(bitmap.len(), 40 + stride * image.height as usize, "{name}");
        // La première ligne est celle du bas.
        let last = image.get(0, image.height - 1);
        assert_eq!(bitmap[40..43], [last.b, last.g, last.r], "{name}");
    }
}

/// Une section dont `uxtheme` ne connaît pas la partie ou l'état est sautée
/// sans rien dire, comme une propriété inconnue.
#[test]
fn the_ini_says_nothing_that_uxtheme_skips() {
    const PROPERTIES: &[&str] = &[
        "BgType",
        "ImageFile",
        "ImageCount",
        "ImageLayout",
        "SizingType",
        "SizingMargins",
        "ContentMargins",
        "Transparent",
        "HAlign",
        "VAlign",
        "BorderSize",
        "BorderColor",
        "FillColor",
        "TextColor",
        "Font",
        "Color",
        "ProgressChunkSize",
        "ProgressSpaceSize",
    ];
    for ((app, class, part, state), properties) in INI_READ.iter() {
        if class == "SysMetrics" {
            continue;
        }
        let what = format!("[{app}::{class}.{part}({state})]");
        let known = |a: &str, c: &str, p: &str| a == app && c == class && p == part;
        let drawn = DRAWN.iter().any(|d| known(d.0, d.1, d.2));
        let plain = PLAIN.iter().find(|d| known(d.0, d.1, d.2));
        assert!(drawn || plain.is_some(), "{what}: nothing draws it");
        if let (Some(plain), "") = (plain, state.as_str()) {
            assert!(properties.contains_key(plain.3), "{what}: no {}", plain.3);
        }
        let states = STATES.iter().find(|s| s.0 == class && s.1 == part).map_or(&[][..], |s| s.2);
        assert!(state.is_empty() || states.contains(&state.as_str()), "{what}: unknown state");
        for name in properties.keys() {
            assert!(PROPERTIES.contains(&name.as_str()), "{what}: {name}");
        }
        // Une classe d'application n'hérite de rien : son fond est à dire.
        if !app.is_empty() && class != "Clock" {
            assert!(property(app, class, part, "", "BgType").is_some(), "{what}");
        }
    }
    for plain in PLAIN {
        let section = (plain.0.to_string(), plain.1.to_string(), plain.2.to_string(), String::new());
        assert!(INI_READ.contains_key(&section), "{plain:?}");
    }
}

fn metric(name: &str) -> Vec<i32> {
    let metrics = &INI_READ[&(String::new(), "SysMetrics".into(), String::new(), String::new())];
    numbers(metrics.get(name).unwrap_or_else(|| panic!("no {name}")))
}

/// Le titre et ses boutons sont peints à la taille de leurs images : les
/// hauteurs que `uxtheme` calcule des métriques (`nonclient.c`).
#[test]
fn the_caption_is_painted_at_its_size() {
    let states = |name: &str, count: i32| (PICTURES[name].width, PICTURES[name].height / count);
    // SM_CXFRAME : 3 et SizingBorderWidth ; SM_CYCAPTION et SM_CYSIZE : la
    // hauteur du titre et un.
    let border = 3 + metric("SizingBorderWidth")[0];
    let caption = |bar: &str| border + metric(bar)[0] + 1;
    assert_eq!(states("caption.bmp", 3).1, caption("CaptionBarHeight"));
    assert_eq!(states("caption_small.bmp", 3).1, caption("SMCaptionBarHeight"));
    // Un bouton : SM_CYSIZE moins 4, en gardant les proportions de l'image.
    let size = metric("CaptionBarHeight")[0] - 4;
    for name in ["caption_close.bmp", "caption_max_button.bmp", "caption_min_button.bmp", "caption_restore.bmp"] {
        assert_eq!(states(name, 8), (size, size), "{name}");
    }
    let small = metric("SMCaptionBarHeight")[0] - 4;
    assert_eq!(states("caption_close_small.bmp", 8), (small, small));
    for name in ["frame_left.bmp", "frame_right.bmp"] {
        assert_eq!(states(name, 2).0, border, "{name}");
    }
    assert_eq!(states("frame_bottom.bmp", 2).1, border);
    assert_eq!(states("scroll_arrows.bmp", 16), (metric("ScrollBarWidth")[0], metric("ScrollBarHeight")[0]));
}

/// `uxtheme` découpe la fenêtre là où le titre est magenta, et repeint un
/// bouton sans repeindre dessous : l'un et l'autre sont opaques.
#[test]
fn the_corners_are_cut_and_the_rest_is_opaque() {
    let cut = |name: &str, y: i32| (0..PICTURES[name].width).filter(|&x| PICTURES[name].get(x, y) == MAGENTA).count();
    assert_eq!([0, 1, 2, 3, 4, 5, 6].map(|y| cut("caption.bmp", y)), [12, 8, 6, 4, 2, 2, 0]);
    assert_eq!((0..30).map(|y| cut("caption_max.bmp", y)).sum::<usize>(), 0);
    for (name, image) in PICTURES.iter() {
        let opaque = (0..image.height).all(|y| (0..image.width).all(|x| image.get(x, y).a == 255));
        if name.starts_with("caption") || name.starts_with("frame") || name.starts_with("scroll_track") {
            assert!(opaque, "{name}");
        }
        // Le magenta ne se mélange à rien : aucun autre pixel n'en approche.
        for (x, y) in (0..image.height).flat_map(|y| (0..image.width).map(move |x| (x, y))) {
            let p = image.get(x, y);
            assert!(p == MAGENTA || !(p.a > 0 && p.r > 200 && p.g < 100 && p.b > 200), "{name} ({x}, {y}): {p:?}");
        }
    }
}

/// Le bouton Démarrer : `explorer` calcule sa taille de son logo, d'un texte
/// de 5 × 4 et des marges, puis peint ce logo dans la place du contenu.
#[test]
fn the_start_button_has_its_size_and_hides_the_logo() {
    const LOGO: (i32, i32) = (25, 20);
    let margins = numbers(property("Start", "Button", "PushButton", "", "ContentMargins").unwrap());
    let image = &PICTURES["start.bmp"];
    let width = LOGO.0 + 2 + 5 + 2 + margins[0] + margins[1];
    assert_eq!(width, image.width);
    assert!(margins[0] >= image.width, "the logo would show");
    // La barre des tâches est haute comme le bouton, moins SM_CYEDGE.
    assert_eq!(LOGO.1 + 2 + margins[2] + margins[3] - 2, image.height / 5);
    assert_eq!(image.height / 5, PICTURES["taskbar_bottom.bmp"].height);
    assert_eq!(property("Start", "Button", "PushButton", "", "Font"), Some("Arial, 1"));
    // Un bouton de fenêtre : l'icône de 16, 6 de comctl32 et les marges.
    let task = numbers(property("TaskBand", "Toolbar", "Button", "", "ContentMargins").unwrap());
    assert_eq!(16 + 6 + task[2] + task[3], PICTURES["task.bmp"].height / 6);
}

/// `explorer` détruit la police de ces boutons au changement de thème (son
/// horloge la partage) : sans celle du thème, leur texte serait en « System ».
#[test]
fn the_taskbar_buttons_have_their_own_font() {
    assert_eq!(property("TaskBand", "Toolbar", "Button", "", "Font"), Some("Tahoma, 8"));
}

/// La luminance relative d'une couleur, sur un million (WCAG 2).
fn luminance(c: Colour) -> f64 {
    let linear = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b)
}

fn contrast(a: Colour, b: Colour) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

fn colour(value: &[i32]) -> Colour {
    Colour { r: value[0] as u8, g: value[1] as u8, b: value[2] as u8, a: 255 }
}

/// Un texte se lit sur son fond : 4,5 au moins (WCAG 2, niveau AA).
#[test]
fn texts_can_be_read() {
    let system = |name: &str| colour(&metric(name));
    let pairs = [
        ("WindowText", "Window"),
        ("MenuText", "Menu"),
        ("MenuText", "MenuBar"),
        ("BtnText", "BtnFace"),
        ("HighlightText", "Highlight"),
        ("HighlightText", "MenuHilight"),
        ("InfoText", "InfoBk"),
        ("CaptionText", "ActiveCaption"),
        ("InactiveCaptionText", "InactiveCaption"),
        ("InactiveCaptionText", "GradientInactiveCaption"),
    ];
    for (text, under) in pairs {
        let found = contrast(system(text), system(under));
        assert!(found >= 4.5, "{text} on {under}: {found:.2}");
    }
    // Le titre écrit sur l'image, aux lignes où est le texte.
    let caption = &PICTURES["caption.bmp"];
    for (state, text) in [(0, "CaptionText"), (1, "InactiveCaptionText")] {
        for (x, y) in (9..24).flat_map(|y| (8..240).map(move |x| (x, y))) {
            let found = contrast(system(text), caption.get(x, 30 * state + y));
            assert!(found >= 4.5, "{text} at ({x}, {y}): {found:.2}");
        }
    }
    let button = &PICTURES["button.bmp"];
    for (state, y) in [0, 1, 2, 4].into_iter().flat_map(|s| (5..18).map(move |y| (s, y))) {
        assert!(contrast(system("BtnText"), button.get(6, 23 * state + y)) >= 4.5, "button {state}, line {y}");
    }
}
