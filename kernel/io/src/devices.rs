//! Les périphériques de la machine, tels que le Gestionnaire de périphériques les
//! montre (`docs/compat/m9-materiel.md`) : leur instance, leur classe, leur nom
//! et leur état. Le noyau en tient la liste ([`Devices`]) et l'écrit dans le
//! registre (`ntoskrnl::pnp`).
//!
//! Un périphérique dont Mino a un pilote est dans sa classe, sous le nom que ce
//! pilote lui donne. Un autre est parmi les « Other Devices », sans pilote : son
//! nom dit ce qu'il est d'après son code de classe PCI ou USB, jamais son modèle,
//! que Mino ne connaît pas ; ses identifiants matériels le disent. Un pont ou un
//! composant de la carte mère marche sans pilote.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use abi::pnp::{
    SetupClass, CM_PROB_FAILED_INSTALL, CM_PROB_FAILED_START, DN_DRIVER_LOADED, DN_HAS_PROBLEM, DN_ROOT_ENUMERATED,
    DN_STARTED,
};

use crate::pci_device::PciDevice;

/// Le fabricant d'un périphérique dont seul le genre est connu.
const STANDARD: &str = "(Standard devices)";
/// La racine de l'arbre des périphériques, qui n'est pas dans la liste.
const ROOT: &str = "HTREE\\ROOT\\0";

/// Ce que fait un périphérique.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Il marche.
    Started,
    /// Son pilote n'a pas pu le mettre en route.
    Failed,
    /// Mino n'a pas de pilote pour lui.
    NoDriver,
}

impl State {
    /// Ce que CM_Get_DevNode_Status en dit : l'état (`DN_*`) et le problème
    /// (`CM_PROB_*`).
    pub fn status(self) -> (u32, u32) {
        match self {
            State::Started => (DN_DRIVER_LOADED | DN_STARTED, 0),
            State::Failed => (DN_DRIVER_LOADED | DN_HAS_PROBLEM, CM_PROB_FAILED_START),
            State::NoDriver => (DN_HAS_PROBLEM, CM_PROB_FAILED_INSTALL),
        }
    }
}

/// Un périphérique, comme son instance l'inscrit sous `Enum`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Son chemin sous `Enum` : `<énumérateur>\<périphérique>\<instance>`.
    pub id: String,
    /// Ses identifiants matériels, du plus précis au moins précis.
    pub hardware_ids: Vec<String>,
    pub class: SetupClass,
    /// La clé de son pilote sous `Control\Class`, s'il en a une.
    pub driver: Option<String>,
    /// `DeviceDesc`.
    pub name: String,
    /// `Mfg`.
    pub manufacturer: String,
    /// `LocationInformation`, ou vide.
    pub location: String,
    pub state: State,
}

impl Device {
    /// La carte `card`, que Mino sert sous le nom `name`.
    pub fn driven(card: &PciDevice, class: SetupClass, name: &str, state: State) -> Self {
        Self { class, name: name.to_string(), manufacturer: "Mino".to_string(), state, ..Self::found(card) }
    }

    /// La carte `card`, d'après son seul code de classe.
    pub fn found(card: &PciDevice) -> Self {
        let (name, needs_driver) = pci_kind(card.class_code);
        let f = card.function;
        Self {
            id: card.instance_id(),
            hardware_ids: card.hardware_ids(),
            class: if needs_driver { SetupClass::UNKNOWN } else { SetupClass::SYSTEM },
            driver: None,
            name: name.to_string(),
            manufacturer: STANDARD.to_string(),
            location: format!("PCI bus {}, device {}, function {}", f.bus, f.device, f.function),
            state: if needs_driver { State::NoDriver } else { State::Started },
        }
    }

    /// Le disque ou le lecteur `model`, d'une classe de disque, qu'atteint le bus
    /// `bus` (`IDE`) à la place `place`, unique sur ce bus.
    pub fn drive(bus: &str, class: SetupClass, model: &str, place: &str) -> Self {
        let kind = if class == SetupClass::CD_DRIVE { "CDROM" } else { "DISK" };
        let hardware_id = format!("{bus}\\{kind}{}", id_part(model));
        Self {
            id: format!("{hardware_id}\\{}", id_part(place)),
            hardware_ids: vec![hardware_id],
            class,
            driver: None,
            name: if model.is_empty() { format!("{bus} drive") } else { model.to_string() },
            manufacturer: STANDARD.to_string(),
            location: place.to_string(),
            state: State::Started,
        }
    }

    /// Le processeur `number`, de marque `brand`, du fabricant `vendor`, que
    /// `identifier` (`x86 Family 6 Model 15 Stepping 11`) décrit.
    pub fn processor(number: u32, vendor: &str, identifier: &str, brand: &str) -> Self {
        let family = identifier.split(" Stepping").next().unwrap_or(identifier);
        let hardware_id = format!("ACPI\\{}_-_{}", id_part(vendor), id_part(family));
        Self {
            id: format!("{hardware_id}\\_{number}"),
            hardware_ids: vec![hardware_id, "ACPI\\Processor".to_string()],
            class: SetupClass::PROCESSOR,
            driver: None,
            name: if brand.is_empty() { identifier.to_string() } else { brand.to_string() },
            manufacturer: vendor.to_string(),
            location: String::new(),
            state: State::Started,
        }
    }

    /// Un périphérique de la carte mère que son identifiant Plug and Play
    /// `pnp_id` (`PNP0303`) désigne.
    pub fn of_the_board(pnp_id: &str, class: SetupClass, name: &str) -> Self {
        Self {
            id: format!("ACPI\\{pnp_id}\\0"),
            hardware_ids: vec![format!("ACPI\\{pnp_id}"), format!("*{pnp_id}")],
            class,
            driver: None,
            name: name.to_string(),
            manufacturer: STANDARD.to_string(),
            location: String::new(),
            state: State::Started,
        }
    }

    /// Un périphérique qui n'est sur aucun bus, du genre `kind` (`NET`).
    pub fn of_no_bus(kind: &str, class: SetupClass, name: &str) -> Self {
        let hardware_id = format!("ROOT\\{kind}");
        Self {
            id: format!("{hardware_id}\\0000"),
            hardware_ids: vec![hardware_id],
            class,
            driver: None,
            name: name.to_string(),
            manufacturer: "Mino".to_string(),
            location: String::new(),
            state: State::Started,
        }
    }

    /// Ce qui est branché dans le port `port` du contrôleur `controller`, d'après
    /// ses numéros de fabricant et de modèle.
    pub fn usb(ids: (u16, u16), controller: &PciDevice, port: u8) -> UsbDevice {
        let hardware_id = format!("USB\\VID_{:04X}&PID_{:04X}", ids.0, ids.1);
        UsbDevice { place: format!("{}&{port}", controller.place()), port, hardware_id }
    }
}

/// Un périphérique USB, dont il reste à dire ce qu'il est.
pub struct UsbDevice {
    hardware_id: String,
    place: String,
    port: u8,
}

impl UsbDevice {
    /// Mino le sert, sous le nom `name`. `role` distingue ce qu'un seul
    /// périphérique joue à la fois (un clavier qui est aussi une souris).
    pub fn driven(&self, role: usize, class: SetupClass, name: &str) -> Device {
        Device {
            id: format!("{}\\{}&{role}", self.hardware_id, self.place),
            hardware_ids: vec![self.hardware_id.clone()],
            class,
            driver: None,
            name: name.to_string(),
            manufacturer: STANDARD.to_string(),
            location: format!("USB port {}", self.port),
            state: State::Started,
        }
    }

    /// Mino n'a pas de pilote pour lui : son nom vient de la classe de sa
    /// première interface.
    pub fn unknown(&self, class: Option<u8>) -> Device {
        Device { state: State::NoDriver, ..self.driven(0, SetupClass::UNKNOWN, usb_kind(class)) }
    }
}

/// Un texte tel qu'une partie d'un chemin d'instance le porte : des caractères
/// ASCII visibles, sans `\`, `,` ni espace, remplacés par `_`.
fn id_part(text: &str) -> String {
    text.chars().map(|c| if c.is_ascii_graphic() && c != '\\' && c != ',' { c } else { '_' }).collect()
}

/// Ce qu'est une fonction PCI d'après son code de classe (classe, sous-classe,
/// interface), et s'il lui faut un pilote pour servir.
fn pci_kind(code: u32) -> (&'static str, bool) {
    match ((code >> 16) as u8, (code >> 8) as u8) {
        (0x01, 0x00) => ("SCSI controller", true),
        (0x01, 0x01) => ("IDE controller", true),
        (0x01, 0x04) => ("RAID controller", true),
        (0x01, 0x06) => ("SATA controller", true),
        (0x01, 0x07) => ("SAS controller", true),
        (0x01, 0x08) => ("NVMe controller", true),
        (0x01, _) => ("Mass storage controller", true),
        (0x02, 0x00) => ("Ethernet controller", true),
        (0x02, _) => ("Network controller", true),
        (0x03, _) => ("Video controller", true),
        (0x04, 0x01 | 0x03) => ("Audio controller", true),
        (0x04, _) => ("Multimedia controller", true),
        (0x05, _) => ("PCI memory", false),
        (0x06, 0x00) => ("PCI host bridge", false),
        (0x06, 0x01) => ("PCI to ISA bridge", false),
        (0x06, 0x04) => ("PCI to PCI bridge", false),
        (0x06, _) => ("PCI bridge", false),
        (0x07, 0x00) => ("PCI serial port", true),
        (0x07, _) => ("PCI communications controller", true),
        (0x08, 0x00..=0x03 | 0x06) => ("System component", false),
        (0x08, 0x05) => ("SD card controller", true),
        (0x08, _) => ("System peripheral", true),
        (0x09, _) => ("PCI input device", true),
        (0x0C, 0x03) => ("USB controller", true),
        (0x0C, 0x05) => ("SMBus controller", true),
        (0x0C, _) => ("Serial bus controller", true),
        (0x0D, _) => ("Wireless controller", true),
        (0x10, _) => ("Encryption controller", true),
        (0x11, _) => ("Signal processing controller", true),
        (0x12, _) => ("Processing accelerator", true),
        _ => ("PCI device", true),
    }
}

/// Ce qu'est un périphérique USB d'après la classe d'une interface.
fn usb_kind(class: Option<u8>) -> &'static str {
    match class {
        Some(0x01) => "USB audio device",
        Some(0x02 | 0x0A) => "USB communications device",
        Some(0x03) => "USB input device",
        Some(0x06) => "USB still camera",
        Some(0x07) => "USB printer",
        Some(0x08) => "USB storage device",
        Some(0x09) => "USB hub",
        Some(0x0B) => "USB smart card reader",
        Some(0x0E) => "USB camera",
        Some(0xE0) => "USB wireless adapter",
        _ => "USB device",
    }
}

/// Les périphériques de la machine.
#[derive(Default)]
pub struct Devices(Vec<Device>);

impl Devices {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Ajoute `device`, à la place de celui de même instance s'il y est.
    pub fn add(&mut self, device: Device) {
        match self.0.iter_mut().find(|known| known.id.eq_ignore_ascii_case(&device.id)) {
            Some(known) => *known = device,
            None => self.0.push(device),
        }
    }

    /// Ajoute les cartes de `cards` que personne n'a ajoutées.
    pub fn complete(&mut self, cards: &[PciDevice]) {
        for card in cards {
            let found = Device::found(card);
            if !self.0.iter().any(|known| known.id == found.id) {
                self.0.push(found);
            }
        }
    }

    /// Le périphérique `id` est parti.
    pub fn remove(&mut self, id: &str) {
        self.0.retain(|device| !device.id.eq_ignore_ascii_case(id));
    }

    /// L'état (`DN_*`) et le problème (`CM_PROB_*`) du périphérique `id`, sans
    /// regarder la casse ; `None` s'il n'est pas là.
    pub fn status(&self, id: &str) -> Option<(u32, u32)> {
        if id.eq_ignore_ascii_case(ROOT) {
            return Some((DN_ROOT_ENUMERATED | DN_DRIVER_LOADED | DN_STARTED, 0));
        }
        self.0.iter().find(|device| device.id.eq_ignore_ascii_case(id)).map(|device| device.state.status())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.0.iter()
    }
}

/// Parmi `cards`, celle dont une barre de mémoire commence au plus près sous
/// `address` : la carte graphique dont l'écran est à cette adresse. `bars` donne
/// les barres de mémoire d'une carte.
pub fn owner_of(address: u64, cards: &[PciDevice], bars: impl Fn(&PciDevice) -> Vec<u64>) -> Option<PciDevice> {
    let below = |card: &PciDevice| bars(card).into_iter().filter(|&base| base != 0 && base <= address).max();
    cards.iter().filter_map(|card| Some((below(card)?, *card))).max_by_key(|&(base, _)| base).map(|(_, card)| card)
}

#[cfg(test)]
mod tests;
