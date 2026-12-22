//! Le son HD Audio (02 §8, `drivers/audio/hda` ; ADR-030) : le contrôleur
//! Intel HDA trouvé sur le PCI, et le filtre KS qu'il sert à `mmixer`.
//!
//! Le contrôleur est trouvé ([`Controller::probe`] : l'ICH6 de QEMU,
//! `intel-hda`, que VirtualBox émule aussi, et l'ICH9, `ich9-intel-hda`), son
//! filtre de rendu s'ouvre par la chaîne de référence de son interface
//! ([`REFERENCE`]) et répond aux propriétés de `mmixer` ([`HdaDriver`]). Le
//! noyau l'inscrit comme périphérique et déclare ses interfaces
//! (`ntoskrnl::sound`), puis le met en route ([`output::HdaOutput`] : ses
//! anneaux de commandes, la première sortie de son codec, un flux de sortie).
//! Un pin du flux se crée sous le filtre (KsCreatePin), [`STREAMS`] fois au
//! plus à la fois, de n'importe quels processus : chacun est une voix de la
//! sortie ([`stream::Playback`]), qui mélange leurs données (le rôle de
//! `kmixer` sous XP ; ADR-030), et ses écritures finissent une fois jouées
//! (`docs/compat/m8-son.md`, le troisième et le cinquième pas).
//!
//! Pas encore : le volume du mixer appliqué aux données, les interruptions
//! du contrôleur, plusieurs fréquences à la fois (le rééchantillonnage). Les
//! formats du filtre sont ceux qu'un codec HDA prend presque toujours
//! (16 bits, mono ou stéréo, 44,1 et 48 kHz) : le codec les donnera
//! (AC_PAR_PCM).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

pub mod codec;
pub mod controller;
pub mod output;
pub mod stream;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::ks::{
    create_parameters, KsDataRangeAudio, KsProperty, KsStreamHeader, IOCTL_KS_PROPERTY, IOCTL_KS_RESET_STATE,
    IOCTL_KS_WRITE_STREAM, KSAUDIO_POSITION_SIZE, KSPROPERTY_AUDIO_POSITION, KSPROPERTY_CONNECTION_STATE,
    KSPROPERTY_TYPE_GET, KSPROPERTY_TYPE_SET, KSPROPSETID_AUDIO, KSPROPSETID_CONNECTION, KSRESET_BEGIN, KSRESET_END,
    KSSTREAM_HEADER_SIZE, KSSTRING_PIN,
};
use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_DEVICE_NOT_READY, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};
use hal::pci::{self, Function};
use io_manager::device_file::{Control, DeviceControl, Driver};
use io_manager::request::{Completed, Io, Request};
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

/// Les formats du pin du flux : une plage par fréquence que le flux sait
/// jouer ([`codec::stream_format`]), 44,1 kHz d'abord (`mmixer` ne lit que la
/// première plage pour les capacités de la sortie).
fn ranges() -> Vec<KsDataRangeAudio> {
    [44100, 48000]
        .into_iter()
        .map(|rate| KsDataRangeAudio {
            maximum_channels: 2,
            minimum_bits_per_sample: 16,
            maximum_bits_per_sample: 16,
            minimum_sample_frequency: rate,
            maximum_sample_frequency: rate,
        })
        .collect()
}

/// Les pins du flux ouverts à la fois : autant de voix mélangées.
pub const STREAMS: u32 = 8;

/// Le flux de sortie d'un contrôleur, sur son anneau.
pub type SoundStream = stream::Playback<Box<dyn stream::Ring>>;

/// Le pilote d'un contrôleur : son filtre de rendu, et son flux s'il a pu
/// être démarré.
pub struct HdaDriver {
    controller: Controller,
    filter: Arc<Filter>,
    playback: Option<Arc<SoundStream>>,
}

impl HdaDriver {
    pub fn new(controller: Controller, playback: Option<Arc<SoundStream>>) -> Self {
        Self { controller, filter: Arc::new(ks::audio::render_filter(ranges(), STREAMS)), playback }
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
        Ok(Arc::new(FilterFile { filter: self.filter.clone(), playback: self.playback.clone() }))
    }
}

/// Un handle ouvert sur le filtre.
struct FilterFile {
    filter: Arc<Filter>,
    playback: Option<Arc<SoundStream>>,
}

fn done(status: NtStatus, data: Vec<u8>) -> Result<Io, NtStatus> {
    Ok(Io::Done(Completed { status, information: data.len() as u32, data }))
}

impl DeviceControl for FilterFile {
    fn control(&self, control: &Control, _request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_KS_PROPERTY => {
                let answer = self.filter.property(control.input, control.output, control.output.len())?;
                Ok(Io::Done(Completed { status: answer.status, information: answer.information, data: answer.data }))
            }
            _ => Err(STATUS_INVALID_DEVICE_REQUEST),
        }
    }

    /// KsCreatePin : une instance du pin du flux, au format demandé, et sa
    /// voix ; une autre fréquence que celle des voix ouvertes est refusée
    /// (`STATUS_NO_MATCH`), l'instance rendue.
    fn create(&self, name: &[u8]) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        let parameters = create_parameters(name, KSSTRING_PIN).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let playback = self.playback.clone().ok_or(STATUS_DEVICE_NOT_READY)?;
        let (pin, format) = self.filter.connect(parameters)?;
        let voice = playback.open(format).inspect_err(|_| self.filter.release(pin))?;
        Ok(Arc::new(PinFile { filter: self.filter.clone(), pin, playback, voice, closed: AtomicBool::new(false) }))
    }
}

/// La plus grande écriture d'un flux (`mmebuddy` en fait de 16 Kio).
const LARGEST_WRITE: usize = 1024 * 1024;

/// Un pin ouvert : une voix de la sortie du contrôleur.
struct PinFile {
    filter: Arc<Filter>,
    pin: usize,
    playback: Arc<SoundStream>,
    voice: stream::VoiceId,
    closed: AtomicBool,
}

impl PinFile {
    /// KSPROPERTY_CONNECTION_STATE et KSPROPERTY_AUDIO_POSITION.
    fn property(&self, control: &Control) -> Result<Io, NtStatus> {
        let property = KsProperty::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let get = property.flags & KSPROPERTY_TYPE_GET != 0;
        let set = property.flags & KSPROPERTY_TYPE_SET != 0;
        if property.set == KSPROPSETID_CONNECTION && property.id == KSPROPERTY_CONNECTION_STATE {
            if set {
                let value = control.output.get(..4).ok_or(STATUS_BUFFER_TOO_SMALL)?;
                self.playback.set_state(self.voice, u32::from_le_bytes([value[0], value[1], value[2], value[3]]))?;
                return done(STATUS_SUCCESS, Vec::new());
            }
            if get {
                if control.output.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                return done(STATUS_SUCCESS, self.playback.state(self.voice).to_le_bytes().to_vec());
            }
        }
        if property.set == KSPROPSETID_AUDIO && property.id == KSPROPERTY_AUDIO_POSITION && get {
            if control.output.len() < KSAUDIO_POSITION_SIZE {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            let (played, written) = self.playback.position(self.voice);
            let mut data = played.to_le_bytes().to_vec();
            data.extend_from_slice(&written.to_le_bytes());
            return done(STATUS_SUCCESS, data);
        }
        Err(STATUS_NOT_FOUND)
    }

    /// IOCTL_KS_WRITE_STREAM : les en-têtes du tampon de sortie, leurs
    /// données lues chez l'appelant ; la demande finit quand elles sont
    /// jouées.
    fn write(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let mut data = Vec::new();
        let mut at = 0;
        while at < control.output.len() || at == 0 {
            let header = KsStreamHeader::parse(&control.output[at..]).ok_or(STATUS_INVALID_PARAMETER)?;
            let size = header.size as usize;
            if size < KSSTREAM_HEADER_SIZE
                || !size.is_multiple_of(8)
                || at + size > control.output.len()
                || header.data_used > header.frame_extent
                || data.len() + header.data_used as usize > LARGEST_WRITE
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if header.data_used != 0 {
                data.extend_from_slice(&control.user.read(header.data, header.data_used as usize)?);
            }
            at += size;
        }
        self.playback.write(self.voice, request.clone(), data);
        Ok(Io::Pending)
    }

    /// IOCTL_KS_RESET_STATE.
    fn reset(&self, control: &Control) -> Result<Io, NtStatus> {
        let value = control.input.get(..4).ok_or(STATUS_INVALID_PARAMETER)?;
        let begin = match u32::from_le_bytes([value[0], value[1], value[2], value[3]]) {
            KSRESET_BEGIN => true,
            KSRESET_END => false,
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        self.playback.reset(self.voice, begin);
        done(STATUS_SUCCESS, Vec::new())
    }

    /// La fermeture : la voix s'arrête, l'instance du pin est rendue.
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.playback.close(self.voice);
            self.filter.release(self.pin);
        }
    }
}

impl DeviceControl for PinFile {
    fn control(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_KS_PROPERTY => self.property(control),
            IOCTL_KS_WRITE_STREAM => self.write(control, request),
            IOCTL_KS_RESET_STATE => self.reset(control),
            _ => Err(STATUS_INVALID_DEVICE_REQUEST),
        }
    }

    fn cancel(&self, thread: u32) {
        self.playback.cancel(self.voice, thread);
    }

    fn cleanup(&self) {
        self.close();
    }
}

impl Drop for PinFile {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A requester that receives nothing.
    struct Nobody;

    impl io_manager::request::Requester for Nobody {
        fn thread_id(&self) -> u32 {
            4
        }
        fn abandoned(&self) -> bool {
            false
        }
        fn deliver(&self, _completed: &Completed) {}
    }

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
    fn its_ranges_take_only_what_the_stream_plays() {
        let ranges = ranges();
        for rate in (8000..=96000).step_by(50).chain([11025, 22050, 44100]) {
            for channels in 1..=2u16 {
                let wave = abi::ks::WaveFormat {
                    format_tag: abi::ks::WAVE_FORMAT_PCM,
                    channels,
                    samples_per_sec: rate,
                    avg_bytes_per_sec: rate * 2 * u32::from(channels),
                    block_align: 2 * channels,
                    bits_per_sample: 16,
                };
                let accepted = ranges.iter().any(|range| range.accepts(&wave));
                assert_eq!(
                    accepted,
                    codec::stream_format(rate, channels).is_some(),
                    "{rate} Hz, {channels} channel(s)"
                );
            }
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
        let driver = HdaDriver::new(controller(), None);
        assert_eq!(driver.create("\\Nope").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert!(driver.create("").is_err());
        let file = driver.create("\\wave").unwrap();
        let request =
            abi::ks::KsProperty { set: abi::ks::KSPROPSETID_PIN, id: abi::ks::KSPROPERTY_PIN_CTYPES, flags: 1 }
                .to_bytes();
        let user = io_manager::device_file::NoUserMemory;
        let pending = io_manager::request::Request::new(1, alloc::boxed::Box::new(Nobody));
        let call =
            |code, output: &[u8]| file.control(&Control { code, input: &request, output, user: &user }, &pending);
        let Ok(Io::Done(completed)) = call(IOCTL_KS_PROPERTY, &[0; 4]) else { panic!("done") };
        assert_eq!((completed.data, completed.information), (3u32.to_le_bytes().to_vec(), 4));
        let Ok(Io::Done(size)) = call(IOCTL_KS_PROPERTY, &[]) else { panic!("done") };
        assert_eq!((size.status, size.information), (abi::ntstatus::STATUS_BUFFER_OVERFLOW, 4));
        assert_eq!(call(IOCTL_KS_WRITE_STREAM, &[]).err(), Some(STATUS_INVALID_DEVICE_REQUEST));
        // No stream (the controller was not brought up): no pin.
        let wave = abi::ks::WaveFormat {
            format_tag: 1,
            channels: 2,
            samples_per_sec: 44100,
            avg_bytes_per_sec: 176_400,
            block_align: 4,
            bits_per_sample: 16,
        };
        let mut name: Vec<u8> =
            KSSTRING_PIN.encode_utf16().chain([u16::from(b'\\')]).flat_map(u16::to_le_bytes).collect();
        name.extend_from_slice(&abi::ks::PinConnect::audio(0, &wave));
        assert_eq!(file.create(&name).err(), Some(STATUS_DEVICE_NOT_READY));
        assert_eq!(file.create(&name[..20]).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    }
}
