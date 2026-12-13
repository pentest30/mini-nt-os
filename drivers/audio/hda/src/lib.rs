//! Le son HD Audio (02 §8, `drivers/audio/hda` ; ADR-030) : le contrôleur
//! Intel HDA trouvé sur le PCI, et le filtre KS qu'il sert à `mmixer`.
//!
//! Le premier pas (`docs/compat/m8-son.md`) : le contrôleur est trouvé
//! ([`Controller::probe`] : l'ICH6 de QEMU, `intel-hda`, que VirtualBox
//! émule aussi, et l'ICH9, `ich9-intel-hda`), son filtre de rendu s'ouvre
//! par la chaîne de référence de son interface ([`REFERENCE`]) et répond aux
//! propriétés de `mmixer` ([`HdaDriver`]). Le noyau l'inscrit comme
//! périphérique et déclare ses interfaces (`ntoskrnl::sound`).
//!
//! Pas encore : le contrôleur lui-même (CORB et RIRB, le codec, le flux de
//! sortie), les pins (KsCreatePin) et les données. Les formats du filtre
//! sont ceux qu'un codec HDA prend presque toujours (16 bits, stéréo, 44,1 et
//! 48 kHz) : le codec les donnera (AC_PAR_PCM).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use abi::ks::{KsDataRangeAudio, IOCTL_KS_PROPERTY};
use abi::ntstatus::{NtStatus, STATUS_INVALID_DEVICE_REQUEST, STATUS_OBJECT_NAME_NOT_FOUND};
use hal::pci::{self, Function};
use io_manager::device_file::{Control, DeviceControl, Driver};
use io_manager::request::Completed;
use ks::Filter;

/// Les contrôleurs HDA connus : (fabricant, modèle, nom).
const CONTROLLERS: [(u16, u16, &str); 2] = [(0x8086, 0x2668, "ICH6"), (0x8086, 0x293E, "ICH9")];

/// Le nom du périphérique du premier contrôleur.
pub const DEVICE_NAME: &str = "\\Device\\HdAudio0";

/// La chaîne de référence de l'interface du filtre de rendu, comme celle du
/// filtre *wave* de `portcls` : le nom s'ouvre en `…\Wave`.
pub const REFERENCE: &str = "Wave";

/// Le nom du filtre montré aux programmes (`FriendlyName` de son
/// interface : le `szPname` de waveOutGetDevCaps, 31 caractères au plus).
pub const FRIENDLY_NAME: &str = "Mino HD Audio";

/// Un contrôleur HDA sur le PCI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub function: Function,
    pub vendor: u16,
    pub device: u16,
    /// Le sous-système (fabricant en bas, modèle en haut, comme le registre
    /// 0x2C).
    pub subsystem: u32,
    pub revision: u8,
    /// Le nom du modèle (« ICH6 »).
    pub model: &'static str,
}

impl Controller {
    /// Le premier contrôleur HDA connu sur le PCI.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn probe() -> Option<Self> {
        CONTROLLERS.iter().find_map(|&(vendor, device, model)| {
            let function = pci::find(vendor, device)?;
            Some(Self {
                function,
                vendor,
                device,
                subsystem: pci::read32(function, 0x2C),
                revision: pci::read32(function, 0x08) as u8,
                model,
            })
        })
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

    /// Le chemin de son instance sous `Enum` : son premier identifiant
    /// matériel, puis son bus et sa place (`<bus>&<périphérique, fonction>`).
    pub fn instance_id(&self) -> String {
        let place = u32::from(self.function.device) << 3 | u32::from(self.function.function);
        format!("{}\\{}&{:02X}", self.hardware_ids()[0], self.function.bus, place)
    }
}

/// Les formats du pin du flux.
fn ranges() -> Vec<KsDataRangeAudio> {
    vec![KsDataRangeAudio {
        maximum_channels: 2,
        minimum_bits_per_sample: 16,
        maximum_bits_per_sample: 16,
        minimum_sample_frequency: 44100,
        maximum_sample_frequency: 48000,
    }]
}

/// Le pilote d'un contrôleur : son filtre de rendu.
pub struct HdaDriver {
    controller: Controller,
    filter: Arc<Filter>,
}

impl HdaDriver {
    pub fn new(controller: Controller) -> Self {
        Self { controller, filter: Arc::new(ks::audio::render_filter(ranges())) }
    }

    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    /// Son filtre de rendu.
    pub fn filter(&self) -> &Arc<Filter> {
        &self.filter
    }
}

impl Driver for HdaDriver {
    /// Le filtre, par la chaîne de référence de son interface (sans casse,
    /// comme un nom d'Ob).
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        let reference = remaining.strip_prefix('\\').unwrap_or(remaining);
        if !reference.eq_ignore_ascii_case(REFERENCE) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        Ok(Arc::new(FilterFile { filter: self.filter.clone() }))
    }
}

/// Un handle ouvert sur le filtre.
struct FilterFile {
    filter: Arc<Filter>,
}

impl DeviceControl for FilterFile {
    fn control(&self, control: &Control) -> Result<Completed, NtStatus> {
        match control.code {
            IOCTL_KS_PROPERTY => {
                let answer = self.filter.property(control.input, control.output, control.output.len())?;
                Ok(Completed { status: answer.status, information: answer.information, data: answer.data })
            }
            _ => Err(STATUS_INVALID_DEVICE_REQUEST),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> Controller {
        Controller {
            function: Function { bus: 0, device: 4, function: 0 },
            vendor: 0x8086,
            device: 0x2668,
            subsystem: 0x1100_1AF4,
            revision: 1,
            model: "ICH6",
        }
    }

    #[test]
    fn its_instance_is_named_from_its_ids_and_place() {
        let controller = controller();
        assert_eq!(controller.hardware_ids()[2], "PCI\\VEN_8086&DEV_2668");
        assert_eq!(controller.instance_id(), "PCI\\VEN_8086&DEV_2668&SUBSYS_11001AF4&REV_01\\0&20");
    }

    #[test]
    fn the_filter_opens_by_its_reference_and_answers_properties() {
        let driver = HdaDriver::new(controller());
        assert_eq!(driver.create("\\Nope").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert!(driver.create("").is_err());
        let file = driver.create("\\wave").unwrap();
        let request =
            abi::ks::KsProperty { set: abi::ks::KSPROPSETID_PIN, id: abi::ks::KSPROPERTY_PIN_CTYPES, flags: 1 }
                .to_bytes();
        let completed = file.control(&Control { code: IOCTL_KS_PROPERTY, input: &request, output: &[0; 4] }).unwrap();
        assert_eq!((completed.data, completed.information), (3u32.to_le_bytes().to_vec(), 4));
        let size = file.control(&Control { code: IOCTL_KS_PROPERTY, input: &request, output: &[] }).unwrap();
        assert_eq!((size.status, size.information), (abi::ntstatus::STATUS_BUFFER_OVERFLOW, 4));
        let other = file.control(&Control { code: abi::ks::IOCTL_KS_WRITE_STREAM, input: &[], output: &[] });
        assert_eq!(other.err(), Some(STATUS_INVALID_DEVICE_REQUEST));
    }
}
