//! Ce que le gestionnaire PnP écrit d'un périphérique trouvé au démarrage,
//! et que lisent `setupapi` et `cfgmgr32` (par `umpnpmgr`) : son instance
//! sous `Enum` (IoReportDetectedDevice), ses interfaces sous `DeviceClasses`
//! (IoRegisterDeviceInterface, puis IoSetDeviceInterfaceState), et le lien
//! symbolique de chaque interface vers le périphérique.
//!
//! Tout est volatil : refait à chaque démarrage d'après le matériel, jamais
//! écrit sur le disque avec la ruche.
//!
//! SetupDiGetClassDevs(DIGCF_DEVICEINTERFACE | DIGCF_PRESENT), comme le
//! `setupapi` épinglé le fait (SETUP_CreateInterfaceList, lu comme
//! spécification), lit :
//! - `DeviceClasses\{classe}\##?#<instance>#{classe}`, sa valeur
//!   `DeviceInstance` ;
//! - `Enum\<instance>`, son `ClassGUID` (38 caractères) ;
//! - chaque sous-clé `#<référence>`, sa valeur `SymbolicLink`, et
//!   `Control\Linked` à 1 : l'interface active.
//!
//! Une interface s'ouvre par son lien (`\\?\<instance>#{classe}\<référence>`) :
//! `\GLOBAL??\<instance>#{classe}` mène au périphérique, qui reçoit la
//! référence comme suite du nom.
//!
//! Pas encore : l'arbre des périphériques (les devnodes de NtPlugPlayControl),
//! les événements PnP (NtGetPlugPlayEvent), le retrait d'un périphérique.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ks::{Guid, GUID_DEVCLASS_NET};
use abi::ntstatus::{NtStatus, STATUS_OBJECT_NAME_COLLISION, STATUS_UNSUCCESSFUL};
use abi::registry::{REG_DWORD, REG_MULTI_SZ, REG_SZ};

/// `CurrentControlSet`, par le lien de la ruche SYSTEM.
const CONTROL_SET: &str = "\\Registry\\Machine\\System\\CurrentControlSet";

/// Un périphérique, comme son instance l'inscrit sous `Enum`.
pub struct Instance<'a> {
    /// Son chemin sous `Enum` et ses identifiants matériels, du plus précis au moins
    /// précis ([`PciDevice::instance_id`](io_manager::pci_device::PciDevice::instance_id)).
    pub id: &'a str,
    pub hardware_ids: &'a [String],
    /// Le nom de sa classe d'installation (`MEDIA`).
    pub class: &'a str,
    /// Le GUID de sa classe d'installation.
    pub class_guid: Guid,
    /// `Driver` : la clé de son pilote sous `Control\Class`, si elle existe.
    pub driver: Option<&'a str>,
    /// `DeviceDesc`.
    pub description: &'a str,
    /// `Mfg`.
    pub manufacturer: &'a str,
}

/// Un REG_SZ : le texte et son nul, en UTF-16.
fn sz(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// Un REG_MULTI_SZ : chaque texte et son nul, puis un nul.
fn multi_sz(texts: &[String]) -> Vec<u8> {
    texts.iter().flat_map(|text| text.encode_utf16().chain([0])).chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// La clé `name` du registre, ouverte par le noyau.
fn open_key(name: &str) -> Result<Arc<ob::Object<cm::Key>>, NtStatus> {
    let object = ob::namespace().open(name, None, Some(&cm::KEY_TYPE), 0)?;
    ob::downcast::<cm::Key>(&object).ok_or(STATUS_UNSUCCESSFUL)
}

/// La clé `path` (des composants séparés par `\`) sous `root`, chaque
/// composant créé volatil s'il manque.
fn create_path(root: &cm::Key, path: &str) -> Result<cm::Key, NtStatus> {
    let mut components = path.split('\\');
    let first = components.next().ok_or(STATUS_UNSUCCESSFUL)?;
    let (mut key, _) = root.create_subkey(first, &[], true)?;
    for component in components {
        key = key.create_subkey(component, &[], true)?.0;
    }
    Ok(key)
}

/// Inscrit `instance` sous `Enum`, installée (sa classe, `ConfigFlags` à
/// 0 : `umpnpmgr` n'installe pas une instance qui a une classe).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn register_instance(instance: &Instance) -> Result<(), NtStatus> {
    let control_set = open_key(CONTROL_SET)?;
    let key = create_path(&control_set, &format!("Enum\\{}", instance.id))?;
    let class_guid = format!("{}", instance.class_guid);
    for (name, data_type, data) in [
        ("Class", REG_SZ, sz(instance.class)),
        ("ClassGUID", REG_SZ, sz(&class_guid)),
        ("HardwareID", REG_MULTI_SZ, multi_sz(instance.hardware_ids)),
        ("DeviceDesc", REG_SZ, sz(instance.description)),
        ("Mfg", REG_SZ, sz(instance.manufacturer)),
        ("ConfigFlags", REG_DWORD, 0u32.to_le_bytes().to_vec()),
    ] {
        key.set_value(&units(name), data_type, data)?;
    }
    if let Some(driver) = instance.driver {
        key.set_value(&units("Driver"), REG_SZ, sz(driver))?;
    }
    Ok(())
}

/// La classe d'installation des cartes réseau, telle que la ruche épinglée
/// l'écrit.
const NET_CLASS: &str = "{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// Inscrit la carte réseau d'instance `id`, d'interface `adapter` (un GUID entre
/// accolades), comme l'installation de réseau de ReactOS le fait (`netcfgx`, InstallNetDevice, lu
/// comme spécification) :
/// - sous sa classe, son nom et `description`, où `ipconfig` les lit, et sa
///   liaison, où le service DHCP la reconnaît ;
/// - sous `Enum`, le périphérique, dont `Driver` mène à cette clé : la fenêtre
///   « Connexions réseau » (`netshell`) part de lui ;
/// - sous `Control\Network`, le nom de sa connexion, `connection` ;
/// - sous les paramètres de TCP/IP, ses réglages. Ceux-là restent : le service DHCP
///   y écrit son bail, et l'utilisateur peut y mettre une adresse fixe. Le noyau
///   n'écrit donc que ceux d'une carte nouvelle, dont DHCP donne l'adresse.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn register_network_adapter(
    id: &str,
    hardware_ids: &[String],
    adapter: &str,
    description: &str,
    connection: &str,
) -> Result<(), NtStatus> {
    let control_set = open_key(CONTROL_SET)?;
    let driver = format!("{NET_CLASS}\\0000");
    register_instance(&Instance {
        id,
        hardware_ids,
        class: "Net",
        class_guid: GUID_DEVCLASS_NET,
        driver: Some(&driver),
        description,
        manufacturer: "Mino",
    })?;
    let class = create_path(&control_set, &format!("Control\\Class\\{driver}"))?;
    class.set_value(&units("DriverDesc"), REG_SZ, sz(description))?;
    class.set_value(&units("NetCfgInstanceId"), REG_SZ, sz(adapter))?;
    create_path(&class, "Linkage")?.set_value(&units("RootDevice"), REG_SZ, sz(adapter))?;
    let network = create_path(&control_set, &format!("Control\\Network\\{NET_CLASS}\\{adapter}\\Connection"))?;
    network.set_value(&units("Name"), REG_SZ, sz(connection))?;

    let interfaces = open_key(&format!("{CONTROL_SET}\\Services\\Tcpip\\Parameters\\Interfaces"))?;
    let (settings, is_new) = interfaces.create_subkey(adapter, &[], false)?;
    if is_new {
        settings.set_value(&units("EnableDHCP"), REG_DWORD, 1u32.to_le_bytes().to_vec())?;
        for name in ["IPAddress", "SubnetMask", "DefaultGateway"] {
            settings.set_value(&units(name), REG_MULTI_SZ, multi_sz(&[String::from("0.0.0.0")]))?;
        }
    }
    Ok(())
}

/// Le nom d'une interface sans son préfixe : `<instance>#{classe}`, les `\`
/// de l'instance changés en `#` (IopBuildSymbolicLinkName).
pub fn interface_name(instance: &str, class: Guid) -> String {
    format!("{}#{class}", instance.replace('\\', "#"))
}

/// Inscrit l'interface de classe `class` de l'instance `instance`, de
/// référence `reference`, active, dont le lien mène au périphérique
/// `device` ; `friendly_name` est le nom que les programmes en montrent.
/// Rend le lien de l'interface (`\\?\<instance>#{classe}\<référence>`).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn register_interface(
    instance: &str,
    class: Guid,
    reference: &str,
    friendly_name: &str,
    device: &str,
) -> Result<String, NtStatus> {
    let name = interface_name(instance, class);
    let link: ob::ObjectRef = ob::SymbolicLink::create(device);
    match ob::namespace().insert(&link, &format!("\\GLOBAL??\\{name}"), None, abi::object::OBJ_PERMANENT) {
        Ok(_) | Err(STATUS_OBJECT_NAME_COLLISION) => {}
        Err(status) => return Err(status),
    }
    let symbolic_link = format!("\\\\?\\{name}\\{reference}");
    let control_set = open_key(CONTROL_SET)?;
    let interface = create_path(&control_set, &format!("Control\\DeviceClasses\\{class}\\##?#{name}"))?;
    interface.set_value(&units("DeviceInstance"), REG_SZ, sz(instance))?;
    let (referenced, _) = interface.create_subkey(&format!("#{reference}"), &[], true)?;
    referenced.set_value(&units("SymbolicLink"), REG_SZ, sz(&symbolic_link))?;
    referenced.set_value(&units("FriendlyName"), REG_SZ, sz(friendly_name))?;
    let (parameters, _) = referenced.create_subkey("Device Parameters", &[], true)?;
    parameters.set_value(&units("FriendlyName"), REG_SZ, sz(friendly_name))?;
    let (control, _) = referenced.create_subkey("Control", &[], true)?;
    control.set_value(&units("Linked"), REG_DWORD, 1u32.to_le_bytes().to_vec())?;
    Ok(symbolic_link)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_is_named_from_its_instance_and_class() {
        let name = interface_name("PCI\\VEN_8086&DEV_2668\\0&20", abi::ks::KSCATEGORY_AUDIO);
        assert_eq!(name, "PCI#VEN_8086&DEV_2668#0&20#{6994ad04-93ef-11d0-a3cc-00a0c9223196}");
    }

    #[test]
    fn a_multi_string_ends_with_two_nulls() {
        let data = multi_sz(&[String::from("A"), String::from("BC")]);
        assert_eq!(data, [b'A', 0, 0, 0, b'B', 0, b'C', 0, 0, 0, 0, 0]);
    }
}
