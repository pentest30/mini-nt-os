//! Ce que l'installation de ReactOS écrit d'après ses `.inf`, et que la ruche
//! épinglée, celle d'un live CD, n'a pas ou n'a qu'en partie.
//!
//! Les classes d'installation des périphériques ([`class`]), sous
//! `HKLM\SYSTEM\CurrentControlSet\Control\Class` : leur nom et leur icône, que
//! montre le Gestionnaire de périphériques (SetupDiInstallClass).

use std::collections::BTreeMap;

use super::{add_action, fields, logical_lines, route, utf16z, Action, Entry, Layer, REG_SZ};

/// Où sont les clés des classes, sous `HKLM`.
const CLASSES: &str = "SYSTEM\\CurrentControlSet\\Control\\Class";

/// Les lignes logiques de la section `name`, avec leur numéro.
fn section(text: &str, name: &str) -> Vec<(usize, String)> {
    let mut inside = false;
    let mut lines = Vec::new();
    for (number, line) in logical_lines(text) {
        match line.trim().strip_prefix('[') {
            Some(header) => inside = header.trim_end_matches(']').trim().eq_ignore_ascii_case(name),
            None if inside && !line.trim().is_empty() => lines.push((number, line)),
            None => {}
        }
    }
    lines
}

/// Les lignes `NOM = valeur, …` de la section `name` : les valeurs, par nom en
/// minuscules ; la première ligne d'un nom gagne.
fn assignments(text: &str, name: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut found = BTreeMap::new();
    for (number, line) in section(text, name) {
        if let Some((key, value)) = line.split_once('=') {
            let value = fields(value).map_err(|why| format!("line {number}: {why}"))?;
            found.entry(key.trim().to_lowercase()).or_insert(value);
        }
    }
    Ok(found)
}

/// Remplace chaque `%NOM%` de `field` par sa valeur de `[Strings]` ; un nom
/// inconnu reste, comme `%SystemRoot%`.
fn substitute(field: &str, strings: &BTreeMap<String, Vec<String>>) -> String {
    let mut out = String::new();
    let mut rest = field;
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        match after.split_once('%').map(|(name, after)| (strings.get(&name.to_lowercase()), after)) {
            Some((Some(value), after)) => {
                out.push_str(&value.join(","));
                rest = after;
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out + rest
}

/// La clé de la classe que le `.inf` `text` installe (`[Version]`, puis les
/// `AddReg` de `[ClassInstall32.NT]`, à défaut `[ClassInstall32]`) : son nom
/// court (`Class`) et ses lignes `HKR`, les textes de `[Strings]` mis à leur
/// place. Les lignes d'une autre racine, que seule une installation suit, sont
/// laissées.
///
/// # Errors
/// Un `.inf` qui n'installe pas de classe, ou une ligne illisible.
pub fn class(text: &str) -> Result<Layer, String> {
    let version = assignments(text, "Version")?;
    let first = |name: &str| version.get(name).and_then(|values| values.first()).filter(|value| !value.is_empty());
    let (name, guid) = first("class").zip(first("classguid")).ok_or("[Version]: no Class or no ClassGUID")?;
    let own = format!("{CLASSES}\\{guid}");
    let (hive, path) = route("HKLM", Some(&own))?;
    let named = Action::Set { name: "Class".into(), data_type: REG_SZ, data: utf16z(name), keep_existing: false };
    let mut add = vec![Entry { hive, path, action: named, line: 0 }];

    let strings = assignments(text, "Strings")?;
    let install = ["ClassInstall32.NT", "ClassInstall32"].into_iter().find(|name| !section(text, name).is_empty());
    let sections = assignments(text, install.ok_or("no [ClassInstall32]")?)?.remove("addreg").unwrap_or_default();
    for (number, line) in sections.iter().flat_map(|name| section(text, name)) {
        let at = |why: String| format!("line {number}: {why}");
        let fields: Vec<String> = fields(&line).map_err(at)?.iter().map(|f| substitute(f, &strings)).collect();
        if !fields[0].eq_ignore_ascii_case("HKR") {
            continue;
        }
        let key = fields.get(1).map(String::as_str).unwrap_or("");
        let (hive, path) = route("HKLM", Some(&format!("{own}\\{key}"))).map_err(at)?;
        let flags = fields.get(3).map(String::as_str);
        let action = add_action(fields.get(2).cloned(), flags, &fields[fields.len().min(4)..]).map_err(at)?;
        add.push(Entry { hive, path, action, line: number });
    }
    if add.len() == 1 {
        return Err("no value for the class".into());
    }
    Ok(Layer { delete: Vec::new(), add })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{apply, Hive, KeyNode};

    const INF: &str = "[Version]\nClass = Net ; the class\nClassGUID = {4d36e972-e325-11ce-bfc1-08002be10318}\n\
        [ClassInstall32.NT]\nAddReg = NetClass.NT.AddReg\n\
        [NetClass.NT.AddReg]\n\
        HKR, , ,                0, %DisplayClassName%\n\
        HKR, , Icon,            0, \"-5\"\n\
        HKR, , Installer32,     0, \"%SystemRoot%\\NetCfgx.dll,NetClassInstaller\"\n\
        HKLM,\"SYSTEM\\CurrentControlSet\\Control\\Class\\{X}\\0000\",\"\",0x00010000,\"\"\n\
        [Strings]\nDisplayClassName = \"Network Adapters, all\"\n\
        [Strings.040C]\nDisplayClassName = \"Cartes réseau\"\n";

    #[test]
    fn a_class_has_its_name_its_icon_and_nothing_of_an_installation() {
        let layer = class(INF).expect("a class");
        let mut hives = BTreeMap::from([(Hive::System, KeyNode::new("SYSTEM"))]);
        apply(&layer, &mut hives).unwrap();
        let classes = hives.get_mut(&Hive::System).unwrap().key_mut("ControlSet001\\Control\\Class");
        assert_eq!(classes.subkeys.len(), 1, "no key for a device");
        let net = classes.key_mut("{4D36E972-E325-11CE-BFC1-08002BE10318}");
        let value = |name: &str| {
            net.values.iter().find(|value| value.name == name).map(|value| value.data.clone()).expect("a value")
        };
        assert_eq!(value("Class"), utf16z("Net"));
        assert_eq!(value(""), utf16z("Network Adapters, all"), "the neutral language");
        assert_eq!(value("Icon"), utf16z("-5"));
        assert_eq!(value("Installer32"), utf16z("%SystemRoot%\\NetCfgx.dll,NetClassInstaller"));
    }

    #[test]
    fn an_inf_that_installs_no_class_is_refused() {
        assert!(class("[Version]\nClass = Net\nClassGUID = {1}\n").is_err(), "no section");
        assert!(class(&INF.replace("Class = Net", "X = Net")).is_err(), "no name");
        assert!(class(&INF.replace("HKR", "HKLM").replace(", ,", ",\"SYSTEM\\X\",")).is_err(), "no value");
    }
}
