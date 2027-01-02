//! Une carte PCI telle que le gestionnaire PnP la nomme : les identifiants
//! matériels et le chemin d'instance que `setupapi` lit sous `Enum`
//! (IoReportDetectedDevice).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use hal::pci::{self, read32, Function};

/// Une carte PCI, telle que son espace de configuration la nomme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciDevice {
    pub function: Function,
    pub vendor: u16,
    pub device: u16,
    /// Le sous-système (fabricant en bas, modèle en haut, comme le registre
    /// 0x2C).
    pub subsystem: u32,
    pub revision: u8,
    /// Sa classe, sa sous-classe et son interface de programmation (`0x030000`).
    pub class_code: u32,
}

impl PciDevice {
    /// Toutes celles de la machine.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage ([`hal::pci`]).
    pub fn all() -> Vec<Self> {
        let mut cards = Vec::new();
        pci::each(|function| cards.push(Self::read(function)));
        cards
    }

    /// La carte de la fonction `function`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage ([`hal::pci`]).
    pub fn read(function: Function) -> Self {
        let ids = read32(function, 0x00);
        let class = read32(function, 0x08);
        Self {
            function,
            vendor: ids as u16,
            device: (ids >> 16) as u16,
            subsystem: read32(function, 0x2C),
            revision: class as u8,
            class_code: class >> 8,
        }
    }

    /// Ses identifiants matériels, du plus précis au moins précis
    /// (`HardwareID` de son instance, comme les écrit le pilote du bus PCI).
    pub fn hardware_ids(&self) -> Vec<String> {
        let device = format!("PCI\\VEN_{:04X}&DEV_{:04X}", self.vendor, self.device);
        vec![
            format!("{device}&SUBSYS_{:08X}&REV_{:02X}", self.subsystem, self.revision),
            format!("{device}&SUBSYS_{:08X}", self.subsystem),
            device,
        ]
    }

    /// Sa place, telle que les chemins d'instance la portent :
    /// `<bus>&<périphérique, fonction>`.
    pub fn place(&self) -> String {
        let place = u32::from(self.function.device) << 3 | u32::from(self.function.function);
        format!("{}&{:02X}", self.function.bus, place)
    }

    /// Le chemin de son instance sous `Enum` : son premier identifiant
    /// matériel, puis sa place ([`place`](Self::place)) :
    /// `PCI\VEN_8086&DEV_2668&SUBSYS_11001AF4&REV_01\0&20`.
    pub fn instance_id(&self) -> String {
        format!("{}\\{}", self.hardware_ids()[0], self.place())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pci_device_is_named_from_its_ids_and_place() {
        let device = PciDevice {
            function: Function { bus: 0, device: 4, function: 0 },
            vendor: 0x8086,
            device: 0x2668,
            subsystem: 0x1100_1AF4,
            revision: 1,
            class_code: 0x04_0300,
        };
        assert_eq!(
            device.hardware_ids(),
            [
                "PCI\\VEN_8086&DEV_2668&SUBSYS_11001AF4&REV_01",
                "PCI\\VEN_8086&DEV_2668&SUBSYS_11001AF4",
                "PCI\\VEN_8086&DEV_2668"
            ]
        );
        assert_eq!(device.instance_id(), "PCI\\VEN_8086&DEV_2668&SUBSYS_11001AF4&REV_01\\0&20");
    }
}
