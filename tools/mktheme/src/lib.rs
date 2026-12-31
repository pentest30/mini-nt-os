//! `mktheme` : le thème visuel de Mino, « Sillage », que l'onglet Appearance
//! du panneau Affichage propose à côté des quatre thèmes de ReactOS.
//!
//! Un thème est un fichier `.msstyles` : une DLL sans code, qui n'a que des
//! ressources, et que lit `uxtheme.dll` de ReactOS. Rien n'est déposé tout
//! fait dans le dépôt : `src/images.rs` dessine chaque image, `sillage.ini`
//! dit à quelle partie de quel contrôle elle va, et [`sillage`] assemble le
//! tout, au même octet près sur chaque machine. `xtask` le met sur le disque.
//!
//! Le format vient de la lecture d'`uxtheme` (`msstyles.c`, `uxini.c`,
//! `draw.c`), qui sert de spécification. `uxtheme` se tait devant une faute :
//! une image mal nommée laisse un cadre noir, une liste vide fait disparaître
//! tous les thèmes du panneau. Les tests refont donc ses recherches.

pub mod canvas;
pub mod images;

use pe::builder::Pe32Builder;
use pe::resources::{Resource, ResourceId};

/// Le nom du fichier sur le disque de Mino. `uxtheme` veut que le répertoire
/// et le fichier aient le même nom.
pub const PATH: &str = "WINDOWS/Resources/Themes/Sillage/Sillage.msstyles";

/// Les propriétés des contrôles, lues par `uxtheme`.
pub const INI: &str = include_str!("sillage.ini");

/// Le nom de l'ini dans les ressources.
const INI_NAME: &str = "BLUE_INI";
/// L'adresse de base de la DLL : `uxtheme` la charge comme des données.
const BASE: u32 = 0x5E00_0000;
/// Les types RT_BITMAP et RT_STRING.
const RT_BITMAP: u16 = 2;
const RT_STRING: u16 = 6;

/// Ce qu'`uxtheme` dit du thème, avec le numéro de chaque texte.
const STRINGS: [(u16, &str); 12] = [
    // Le jeu de couleurs, puis la taille : leur nom et leur infobulle.
    (1000, "Blue"),
    (2000, "Blue"),
    (3000, "Normal"),
    (4000, "Normal"),
    (5000, "Sillage"),
    (5001, "Sillage"),
    (5002, "Mino"),
    (5003, "Mino"),
    (5004, "Copyright 2026 Mino contributors. Apache License 2.0."),
    (5005, ""),
    (5006, "1.0"),
    (5007, "The visual style of Mino: a trail of light over deep blue."),
];

/// Les textes de `[documentation]`, dans l'ordre des numéros depuis 5000.
const DOCUMENTATION: [&str; 8] =
    ["displayname", "tooltip", "company", "author", "copyright", "url", "version", "description"];

/// Les octets de `Sillage.msstyles`.
pub fn sillage() -> Vec<u8> {
    let text = |name: &str| ResourceId::name(name);
    let resource = |kind, name, data| Resource { kind, name, language: 0, data };
    let mut resources = vec![
        resource(text("PACKTHEM_VERSION"), ResourceId::Id(1), vec![3, 0]),
        // Le nom de l'ini : l'élément `couleur × nombre de tailles + taille`.
        resource(text("COLORNAMES"), ResourceId::Id(1), multi_string(&["Blue"])),
        resource(text("SIZENAMES"), ResourceId::Id(1), multi_string(&["NormalSize"])),
        resource(text("FILERESNAMES"), ResourceId::Id(1), multi_string(&[INI_NAME])),
        resource(text("TEXTFILE"), text(INI_NAME), utf16(&stripped(INI))),
        resource(text("TEXTFILE"), text("THEMES_INI"), utf16(&documentation())),
    ];
    for (block, data) in string_tables(&STRINGS) {
        resources.push(resource(ResourceId::Id(RT_STRING), ResourceId::Id(block), data));
    }
    for (name, image) in images::all() {
        resources.push(resource(ResourceId::Id(RT_BITMAP), text(&format!("{name}_BMP")), image.bitmap()));
    }
    Pe32Builder::new(BASE).dll().resources(&resources).build()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Des chaînes finies chacune par un zéro, et la liste par un autre.
fn multi_string(items: &[&str]) -> Vec<u8> {
    utf16(&items.iter().map(|item| format!("{item}\0")).chain(["\0".into()]).collect::<String>())
}

/// L'ini sans ses commentaires ni ses lignes vides : `uxtheme` le relit dans
/// chaque programme.
fn stripped(ini: &str) -> String {
    let lines = ini.lines().map(|line| line.split(';').next().unwrap_or("").trim());
    lines.filter(|line| !line.is_empty()).map(|line| format!("{line}\r\n")).collect()
}

/// `THEMES_INI` : les mêmes textes que les ressources, par nom.
fn documentation() -> String {
    let value = |id: usize| STRINGS.iter().find(|s| usize::from(s.0) == id).map_or("", |s| s.1);
    let lines = DOCUMENTATION.iter().enumerate().map(|(i, name)| format!("{name}={}\r\n", value(5000 + i)));
    std::iter::once("[documentation]\r\n".to_string()).chain(lines).collect()
}

/// Les tables RT_STRING de `strings` : seize textes chacune, précédés de leur
/// longueur, sous le numéro `texte / 16 + 1`.
fn string_tables(strings: &[(u16, &str)]) -> Vec<(u16, Vec<u8>)> {
    let mut blocks: Vec<u16> = strings.iter().map(|s| s.0 / 16).collect();
    blocks.sort_unstable();
    blocks.dedup();
    let table = |block: u16| {
        (0..16)
            .flat_map(|i| {
                let text = strings.iter().find(|s| s.0 == block * 16 + i).map_or("", |s| s.1);
                let mut entry = (text.encode_utf16().count() as u16).to_le_bytes().to_vec();
                entry.extend(utf16(text));
                entry
            })
            .collect()
    };
    blocks.into_iter().map(|block| (block + 1, table(block))).collect()
}

#[cfg(test)]
mod tests;
