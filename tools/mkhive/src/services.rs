//! Les services qu'un disque peut démarrer.
//!
//! La ruche SYSTEM épinglée démarre d'office les services d'un ReactOS
//! entier, alors qu'un petit disque de Mino n'a que les fichiers de ses
//! programmes. Un service sans son fichier ne peut que s'arrêter aussitôt,
//! et dans un `svchost` partagé il emporte les autres : `services.exe` de
//! ReactOS 0.4.16 regarde sans verrou s'il est le dernier du processus, et
//! peut arrêter un `svchost` où d'autres services ont démarré entre-temps
//! (`docs/compat/m8-son.md`). [`without_their_file`] les passe donc au
//! démarrage à la demande : qui les démarre reçoit l'erreur, et rien d'autre
//! ne change.

use super::{current_control_set, find, string_value, value, Action, Entry, Hive, KeyNode, Layer, REG_DWORD};

/// SERVICE_WIN32_OWN_PROCESS et SERVICE_WIN32_SHARE_PROCESS : un service, pas
/// un pilote.
const SERVICE_WIN32: u32 = 0x30;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_DEMAND_START: u32 = 3;

/// La couche qui met au démarrage à la demande chaque service de `system`
/// (l'arbre d'une ruche SYSTEM) démarré d'office alors qu'un de ses fichiers
/// n'est pas sur le disque. `on_disk` reçoit le chemin d'un fichier sous le
/// répertoire de Windows, en majuscules (`SYSTEM32\SRVSVC.DLL`). Un service
/// dont le chemin ne commence pas par `%SystemRoot%\` reste tel quel.
pub fn without_their_file(system: &KeyNode, on_disk: impl Fn(&str) -> bool) -> Layer {
    let services = format!("ControlSet{:03}\\Services", current_control_set(system));
    let missing = |service: &&KeyNode| {
        starts_automatically(service) && files(service).is_some_and(|files| !files.iter().all(|file| on_disk(file)))
    };
    let to_demand = |service: &KeyNode| Entry {
        hive: Hive::System,
        path: format!("{services}\\{}", service.name),
        action: Action::Set {
            name: "Start".into(),
            data_type: REG_DWORD,
            data: SERVICE_DEMAND_START.to_le_bytes().to_vec(),
            keep_existing: false,
        },
        line: 0,
    };
    let add = find(system, &services)
        .map(|services| services.subkeys.iter().filter(missing).map(to_demand).collect())
        .unwrap_or_default();
    Layer { delete: Vec::new(), add }
}

fn starts_automatically(service: &KeyNode) -> bool {
    dword_value(service, "Type").is_some_and(|kind| kind & SERVICE_WIN32 != 0)
        && dword_value(service, "Start") == Some(SERVICE_AUTO_START)
}

/// Les fichiers sans lesquels un service ne peut pas démarrer : son programme
/// et, dans un `svchost`, sa DLL. `None` si un chemin manque ou ne se lit pas.
fn files(service: &KeyNode) -> Option<Vec<String>> {
    let command = string_value(service, "", "ImagePath")?;
    let program = match command.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => command.split(' ').next()?,
    };
    let program = under_windows(program)?;
    if program != "SYSTEM32\\SVCHOST.EXE" {
        return Some(vec![program]);
    }
    let dll = under_windows(&string_value(service, "Parameters", "ServiceDll")?)?;
    Some(vec![program, dll])
}

/// Le chemin de `path` sous `%SystemRoot%`, en majuscules.
fn under_windows(path: &str) -> Option<String> {
    path.to_ascii_uppercase().strip_prefix("%SYSTEMROOT%\\").map(String::from)
}

fn dword_value(key: &KeyNode, name: &str) -> Option<u32> {
    let data = value(key, "", name)?.data.get(..4)?;
    Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}
