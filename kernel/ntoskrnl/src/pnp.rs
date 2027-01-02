//! Ce que le gestionnaire PnP écrit des périphériques de la machine, et que
//! lisent `setupapi` et `cfgmgr32` (par `umpnpmgr`) : leur instance sous
//! `Enum` (IoReportDetectedDevice), leurs interfaces sous `DeviceClasses`
//! (IoRegisterDeviceInterface, puis IoSetDeviceInterfaceState), et le lien
//! symbolique de chaque interface vers le périphérique.
//!
//! Chaque pilote dit ce qu'il sert ([`add`]) ; [`register`] complète la liste
//! (`io_manager::devices`) de ce que personne ne sert, au démarrage, quand la
//! ruche SYSTEM est là. Le Gestionnaire de périphériques la montre par type
//! (`docs/compat/m9-materiel.md`).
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
//! Pas encore : l'arbre des périphériques (qui est branché à quoi), les événements
//! PnP (NtGetPlugPlayEvent).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ks::Guid;
use abi::ntstatus::{NtStatus, STATUS_OBJECT_NAME_COLLISION, STATUS_UNSUCCESSFUL};
use abi::pnp::SetupClass;
use abi::registry::{REG_DWORD, REG_MULTI_SZ, REG_SZ};
use hal::sync::Once;
use io_manager::devices::{self, Device, Devices, State};
use io_manager::pci_device::PciDevice;
use ke::guarded_mutex::KGuardedMutex;

/// `CurrentControlSet`, par le lien de la ruche SYSTEM.
const CONTROL_SET: &str = "\\Registry\\Machine\\System\\CurrentControlSet";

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

/// Les périphériques de la machine, et s'ils vont déjà au registre.
struct List {
    devices: Devices,
    hive: bool,
}

fn list() -> &'static KGuardedMutex<List> {
    static LIST: Once<KGuardedMutex<List>> = Once::new();
    LIST.call_once(|| KGuardedMutex::new(List { devices: Devices::new(), hive: false }))
}

/// Ajoute `device` à la liste, à la place de celui de même instance, et au
/// registre si la ruche SYSTEM est là ; sinon, [`register`] l'y écrira.
///
/// # IRQL
/// PASSIVE_LEVEL. Peut bloquer.
pub fn add(device: Device) {
    let mut list = list().lock();
    if list.hive {
        write(&device);
    }
    list.devices.add(device);
}

/// Le périphérique `id` est parti : il quitte la liste et le registre.
///
/// # IRQL
/// PASSIVE_LEVEL. Peut bloquer.
pub fn remove(id: &str) {
    let mut list = list().lock();
    list.devices.remove(id);
    if list.hive {
        let deleted = open_key(&format!("{CONTROL_SET}\\Enum\\{id}")).and_then(|key| key.delete());
        if let Err(status) = deleted {
            log::warn!("[pnp] {id}: still in the registry: {status}");
        }
    }
}

/// L'état (`DN_*`) et le problème (`CM_PROB_*`) du périphérique `id`, s'il est là.
///
/// # IRQL
/// PASSIVE_LEVEL. Peut bloquer.
pub fn status(id: &str) -> Option<(u32, u32)> {
    list().lock().devices.status(id)
}

/// La carte graphique dont l'écran est en `address` (physique) : le pilote
/// d'affichage `name` s'en sert.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, avant les autres processeurs (`hal::pci`).
pub fn add_display(address: u64, name: &str) {
    const DISPLAY: u32 = 0x03;
    let cards: Vec<PciDevice> = PciDevice::all().into_iter().filter(|card| card.class_code >> 16 == DISPLAY).collect();
    let bars = |card: &PciDevice| (0..6).filter_map(|bar| hal::pci::memory_bar(card.function, bar)).collect();
    if let Some(card) = devices::owner_of(address, &cards, bars) {
        add(Device::driven(&card, SetupClass::DISPLAY, name, State::Started));
    }
}

/// Complète la liste : les cartes PCI que personne ne sert, les processeurs, le
/// clavier et la souris PS/2 ; puis l'écrit dans le registre.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, au démarrage, quand la ruche SYSTEM est montée et que
/// les autres processeurs sont démarrés ; personne d'autre ne lit alors l'espace
/// de configuration PCI.
pub fn register() {
    let cards = PciDevice::all();
    let vendor = String::from_utf8_lossy(&hal::cpuid::vendor()).into_owned();
    let (identifier, brand) = (crate::hardware::processor_identifier(), crate::hardware::processor_brand());
    let mut list = list().lock();
    list.devices.complete(&cards);
    for number in 0..hal::pcr::active_count() {
        list.devices.add(Device::processor(number, &vendor, &identifier, brand.as_deref().unwrap_or("")));
    }
    if hal::ps2::controller_present() {
        list.devices.add(Device::of_the_board("PNP0303", SetupClass::KEYBOARD, "PS/2 keyboard"));
    }
    if hal::ps2::mouse_packet_size().is_some() {
        list.devices.add(Device::of_the_board("PNP0F13", SetupClass::MOUSE, "PS/2 mouse"));
    }
    list.hive = true;
    list.devices.iter().for_each(write);
    let without_driver = list.devices.iter().filter(|device| device.state == State::NoDriver).count();
    log::info!("[boot] pnp: {} devices, {without_driver} without a driver", list.devices.iter().count());
}

/// Écrit `device` sous `Enum`, installé (sa classe, `ConfigFlags` à 0 :
/// `umpnpmgr` n'installe pas une instance qui a une classe).
fn write(device: &Device) {
    if let Err(status) = write_instance(device) {
        log::warn!("[pnp] {}: not in the registry: {status}", device.id);
    }
}

fn write_instance(device: &Device) -> Result<(), NtStatus> {
    let control_set = open_key(CONTROL_SET)?;
    let key = create_path(&control_set, &format!("Enum\\{}", device.id))?;
    let class_guid = format!("{}", device.class.guid);
    for (name, data_type, data) in [
        ("Class", REG_SZ, sz(device.class.name)),
        ("ClassGUID", REG_SZ, sz(&class_guid)),
        ("HardwareID", REG_MULTI_SZ, multi_sz(&device.hardware_ids)),
        ("DeviceDesc", REG_SZ, sz(&device.name)),
        ("Mfg", REG_SZ, sz(&device.manufacturer)),
        ("ConfigFlags", REG_DWORD, 0u32.to_le_bytes().to_vec()),
    ] {
        key.set_value(&units(name), data_type, data)?;
    }
    if !device.location.is_empty() {
        key.set_value(&units("LocationInformation"), REG_SZ, sz(&device.location))?;
    }
    if let Some(driver) = &device.driver {
        key.set_value(&units("Driver"), REG_SZ, sz(driver))?;
    }
    Ok(())
}

/// La classe d'installation des cartes réseau, telle que la ruche épinglée
/// l'écrit.
const NET_CLASS: &str = "{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// Inscrit la carte réseau `card`, d'interface `adapter` (un GUID entre
/// accolades), comme l'installation de réseau de ReactOS le fait (`netcfgx`, InstallNetDevice, lu
/// comme spécification) :
/// - sous sa classe, le nom de la carte, où `ipconfig` le lit, et sa
///   liaison, où le service DHCP la reconnaît ;
/// - sous `Enum`, le périphérique, dont `Driver` mène à cette clé : la fenêtre
///   « Connexions réseau » (`netshell`) part de lui ;
/// - sous `Control\Network`, le nom de sa connexion, `connection`, et le
///   périphérique dont elle vient ;
/// - sous le service de TCP/IP, sa liaison à la carte : les propriétés de la
///   connexion montrent TCP/IP coché ;
/// - sous les paramètres de TCP/IP, ses réglages. Ceux-là restent : le service DHCP
///   y écrit son bail, et l'utilisateur peut y mettre une adresse fixe. Le noyau
///   n'écrit donc que ceux d'une carte nouvelle, dont DHCP donne l'adresse.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn register_network_adapter(mut card: Device, adapter: &str, connection: &str) -> Result<(), NtStatus> {
    let control_set = open_key(CONTROL_SET)?;
    let driver = format!("{NET_CLASS}\\0000");
    let class = create_path(&control_set, &format!("Control\\Class\\{driver}"))?;
    class.set_value(&units("DriverDesc"), REG_SZ, sz(&card.name))?;
    class.set_value(&units("NetCfgInstanceId"), REG_SZ, sz(adapter))?;
    if let Some(hardware_id) = card.hardware_ids.last() {
        class.set_value(&units("ComponentId"), REG_SZ, sz(hardware_id))?;
    }
    create_path(&class, "Linkage")?.set_value(&units("RootDevice"), REG_SZ, sz(adapter))?;
    let network = create_path(&control_set, &format!("Control\\Network\\{NET_CLASS}\\{adapter}\\Connection"))?;
    network.set_value(&units("Name"), REG_SZ, sz(connection))?;
    network.set_value(&units("PnpInstanceID"), REG_SZ, sz(&card.id))?;
    let bound = [format!("\\Device\\{adapter}")];
    create_path(&control_set, "Services\\Tcpip\\Linkage")?.set_value(&units("Bind"), REG_MULTI_SZ, multi_sz(&bound))?;

    let interfaces = open_key(&format!("{CONTROL_SET}\\Services\\Tcpip\\Parameters\\Interfaces"))?;
    let (settings, is_new) = interfaces.create_subkey(adapter, &[], false)?;
    if is_new {
        settings.set_value(&units("EnableDHCP"), REG_DWORD, 1u32.to_le_bytes().to_vec())?;
        for name in ["IPAddress", "SubnetMask", "DefaultGateway"] {
            settings.set_value(&units(name), REG_MULTI_SZ, multi_sz(&[String::from("0.0.0.0")]))?;
        }
    }
    card.driver = Some(driver);
    add(card);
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
