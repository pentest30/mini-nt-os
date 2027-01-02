//! Ce que l'installation de ReactOS écrit d'après ses `.inf`, et que la ruche
//! épinglée, celle d'un live CD, n'a pas ou n'a qu'en partie.
//!
//! Les classes d'installation des périphériques ([`class`]), sous
//! `HKLM\SYSTEM\CurrentControlSet\Control\Class` : leur nom et leur icône, que
//! montre le Gestionnaire de périphériques (SetupDiInstallClass).
//!
//! Les composants du réseau ([`component`]), sous
//! `HKLM\SYSTEM\CurrentControlSet\Control\Network` : la fenêtre des propriétés
//! d'une connexion montre ceux-là (InstallNetworkComponent de `netcfgx`, lu comme
//! spécification).

use std::collections::BTreeMap;

use super::{add_action, fields, logical_lines, number, route, utf16z, Action, Entry, Hive, Layer, REG_DWORD, REG_SZ};

/// Où sont les clés des classes, sous `HKLM`.
const CLASSES: &str = "SYSTEM\\CurrentControlSet\\Control\\Class";

/// Où sont les composants du réseau, sous `HKLM`.
const NETWORK: &str = "SYSTEM\\CurrentControlSet\\Control\\Network";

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

/// Les lignes `HKR` des sections `sections` (des `AddReg`), sous la clé `own` de
/// `HKLM`, les textes de `[Strings]` mis à leur place. Celles d'une autre racine
/// sont laissées.
fn own_values(
    text: &str,
    strings: &BTreeMap<String, Vec<String>>,
    sections: &[String],
    own: &str,
) -> Result<Vec<Entry>, String> {
    let mut add = Vec::new();
    for (number, line) in sections.iter().flat_map(|name| section(text, name)) {
        let at = |why: String| format!("line {number}: {why}");
        let fields: Vec<String> = fields(&line).map_err(at)?.iter().map(|f| substitute(f, strings)).collect();
        if !fields[0].eq_ignore_ascii_case("HKR") {
            continue;
        }
        let key = fields.get(1).map(String::as_str).unwrap_or("");
        let (hive, path) = route("HKLM", Some(&format!("{own}\\{key}"))).map_err(at)?;
        let flags = fields.get(3).map(String::as_str);
        let action = add_action(fields.get(2).cloned(), flags, &fields[fields.len().min(4)..]).map_err(at)?;
        add.push(Entry { hive, path, action, line: number });
    }
    Ok(add)
}

/// Une valeur qui n'est pas d'une ligne du `.inf`.
fn value((hive, path): &(Hive, String), name: &str, data_type: u32, data: Vec<u8>) -> Entry {
    let action = Action::Set { name: name.into(), data_type, data, keep_existing: false };
    Entry { hive: *hive, path: path.clone(), action, line: 0 }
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
    let mut add = vec![value(&route("HKLM", Some(&own))?, "Class", REG_SZ, utf16z(name))];

    let strings = assignments(text, "Strings")?;
    let install = ["ClassInstall32.NT", "ClassInstall32"].into_iter().find(|name| !section(text, name).is_empty());
    let sections = assignments(text, install.ok_or("no [ClassInstall32]")?)?.remove("addreg").unwrap_or_default();
    add.extend(own_values(text, &strings, &sections, &own)?);
    if add.len() == 1 {
        return Err("no value for the class".into());
    }
    Ok(Layer { delete: Vec::new(), add })
}

/// La clé du composant de réseau `id` (`MS_TCPIP`) que le `.inf` `text`, de nom
/// `file`, installe sous l'instance `instance` (un GUID entre accolades) : ce que
/// `[Manufacturer]` mène à en dire (son nom, sa section, ses `Characteristics`),
/// et les lignes `HKR` de sa section (`Ndi`). Les lignes `HKLM` sont à lire à part
/// ([`parse_section`](super::parse_section)).
///
/// # Errors
/// Un `.inf` qui n'a pas ce composant, ou une ligne illisible.
pub fn component(text: &str, file: &str, id: &str, instance: &str) -> Result<Layer, String> {
    let strings = assignments(text, "Strings")?;
    let version = assignments(text, "Version")?;
    let guid = version.get("classguid").and_then(|values| values.first()).ok_or("[Version]: no ClassGUID")?;
    let models = assignments(text, "Manufacturer")?;
    let found = models.values().filter_map(|values| values.first()).find_map(|models| {
        let models = assignments(text, models).ok()?;
        models.into_iter().find(|(_, model)| model.get(1).is_some_and(|known| known.eq_ignore_ascii_case(id)))
    });
    let (description, model) = found.ok_or_else(|| format!("{id}: no such component"))?;
    let mut install = assignments(text, &model[0])?;
    let characteristics = install.get("characteristics").and_then(|values| values.first());
    let characteristics = number(characteristics.ok_or("no Characteristics")?)?;

    let own = format!("{NETWORK}\\{guid}\\{instance}");
    let key = route("HKLM", Some(&own))?;
    let mut add = vec![value(&key, "Characteristics", REG_DWORD, characteristics.to_le_bytes().to_vec())];
    for (name, text) in [
        ("ComponentId", id),
        ("Description", &substitute(&description, &strings)),
        ("InfPath", file),
        ("InfSection", &model[0]),
    ] {
        add.push(value(&key, name, REG_SZ, utf16z(text)));
    }
    add.extend(own_values(text, &strings, &install.remove("addreg").unwrap_or_default(), &own)?);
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

    const TCPIP: &str = "[Version]\nClassGUID = {4D36E975-E325-11CE-BFC1-08002BE10318}\n\
        [Manufacturer]\n%Maker% = Models\n\
        [Models]\n%Other.Name% = Other.Install, OTHER\n%IP.Name% = IP.Install, MS_TCPIP\n\
        [IP.Install]\nCharacteristics = 0xA0 ; has a page\nAddReg = IP.AddReg\n\
        [IP.AddReg]\n\
        HKR,\"Ndi\",\"HelpText\",0x00000000,\"%IP.Help%\"\n\
        HKR,\"Ndi\",\"Service\",0x00000000,\"Tcpip\"\n\
        HKLM,\"SYSTEM\\CurrentControlSet\\Services\\Tcpip\",\"X\",0x00000000,\"1\"\n\
        [Strings]\nMaker = \"M\"\nIP.Name = \"Internet Protocol (TCP/IP)\"\nIP.Help = \"Help, and more\"\n";

    #[test]
    fn a_component_has_its_name_what_it_can_do_and_its_notify_object() {
        let layer = component(TCPIP, "nettcpip.inf", "MS_TCPIP", "{1}").expect("a component");
        let mut hives = BTreeMap::from([(Hive::System, KeyNode::new("SYSTEM"))]);
        apply(&layer, &mut hives).unwrap();
        let system = hives.get_mut(&Hive::System).unwrap();
        assert_eq!(system.key_mut("ControlSet001").subkeys.len(), 1, "nothing of the service");
        let key = system.key_mut("ControlSet001\\Control\\Network\\{4D36E975-E325-11CE-BFC1-08002BE10318}\\{1}");
        let read = |key: &KeyNode, name: &str| {
            key.values.iter().find(|value| value.name == name).map(|value| value.data.clone()).expect("a value")
        };
        assert_eq!(read(key, "Characteristics"), 0xA0u32.to_le_bytes());
        assert_eq!(read(key, "ComponentId"), utf16z("MS_TCPIP"));
        assert_eq!(read(key, "Description"), utf16z("Internet Protocol (TCP/IP)"));
        assert_eq!(read(key, "InfPath"), utf16z("nettcpip.inf"));
        assert_eq!(read(key, "InfSection"), utf16z("IP.Install"));
        let ndi = key.key_mut("Ndi");
        assert_eq!(read(ndi, "HelpText"), utf16z("Help, and more"));
        assert_eq!(read(ndi, "Service"), utf16z("Tcpip"));
    }

    #[test]
    fn an_unknown_component_is_refused() {
        assert!(component(TCPIP, "nettcpip.inf", "MS_NWLINK", "{1}").is_err());
        assert!(component(&TCPIP.replace("Characteristics", "X"), "nettcpip.inf", "MS_TCPIP", "{1}").is_err());
    }

    #[test]
    fn an_inf_that_installs_no_class_is_refused() {
        assert!(class("[Version]\nClass = Net\nClassGUID = {1}\n").is_err(), "no section");
        assert!(class(&INF.replace("Class = Net", "X = Net")).is_err(), "no name");
        assert!(class(&INF.replace("HKR", "HKLM").replace(", ,", ",\"SYSTEM\\X\",")).is_err(), "no value");
    }
}
