//! Kernel streaming (KS) as an i386 process sees it (CLAUDE.md, rule 5):
//! the controls of a KS file (`IOCTL_KS_*`), the property requests and
//! their answers, the GUIDs of the property sets, categories, node types and
//! data formats that the pinned `wdmaud.drv` (its `mmixer` library) uses to
//! find and drive an audio filter (ADR-030). Values are those of the DDK
//! headers (`ks.h`, `ksmedia.h`); layouts are checked at compile time.

use core::fmt;
use core::mem::size_of;

/// A GUID, laid out as in memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const NULL: Guid = Guid::new(0, 0, 0, [0; 8]);

    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self { data1, data2, data3, data4 }
    }

    /// Its 16 bytes.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0; 16];
        out[0..4].copy_from_slice(&self.data1.to_le_bytes());
        out[4..6].copy_from_slice(&self.data2.to_le_bytes());
        out[6..8].copy_from_slice(&self.data3.to_le_bytes());
        out[8..16].copy_from_slice(&self.data4);
        out
    }

    /// The GUID of the 16 bytes at the start of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 16] = bytes.get(..16)?.try_into().ok()?;
        let mut data4 = [0; 8];
        data4.copy_from_slice(&bytes[8..16]);
        Some(Self {
            data1: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_le_bytes([bytes[4], bytes[5]]),
            data3: u16::from_le_bytes([bytes[6], bytes[7]]),
            data4,
        })
    }
}

/// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`, in lower case, as the registry
/// keeps the GUID of a device class or of an interface class.
impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = &self.data4;
        write!(
            f,
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

/// FILE_DEVICE_KS: the device type of the KS controls.
pub const FILE_DEVICE_KS: u32 = 0x0000_002F;

/// CTL_CODE(FILE_DEVICE_KS, function, METHOD_NEITHER, access).
const fn ks_control(function: u32, access: u32) -> u32 {
    (FILE_DEVICE_KS << 16) | (access << 14) | (function << 2) | 3
}

const FILE_ANY_ACCESS: u32 = 0;
const FILE_READ_ACCESS: u32 = 1;
const FILE_WRITE_ACCESS: u32 = 2;

/// The controls of a KS file; all are METHOD_NEITHER (the buffers are the
/// caller's).
pub const IOCTL_KS_PROPERTY: u32 = ks_control(0, FILE_ANY_ACCESS);
pub const IOCTL_KS_ENABLE_EVENT: u32 = ks_control(1, FILE_ANY_ACCESS);
pub const IOCTL_KS_DISABLE_EVENT: u32 = ks_control(2, FILE_ANY_ACCESS);
pub const IOCTL_KS_METHOD: u32 = ks_control(3, FILE_ANY_ACCESS);
pub const IOCTL_KS_WRITE_STREAM: u32 = ks_control(4, FILE_WRITE_ACCESS);
pub const IOCTL_KS_READ_STREAM: u32 = ks_control(5, FILE_READ_ACCESS);
pub const IOCTL_KS_RESET_STATE: u32 = ks_control(6, FILE_ANY_ACCESS);

/// KSPROPERTY.Flags.
pub const KSPROPERTY_TYPE_GET: u32 = 0x0000_0001;
pub const KSPROPERTY_TYPE_SET: u32 = 0x0000_0002;
pub const KSPROPERTY_TYPE_BASICSUPPORT: u32 = 0x0000_0200;
pub const KSPROPERTY_TYPE_TOPOLOGY: u32 = 0x1000_0000;

/// The node of a connection that is a pin of the filter itself.
pub const KSFILTER_NODE: u32 = 0xFFFF_FFFF;

/// KSPROPSETID_Pin.
pub const KSPROPSETID_PIN: Guid =
    Guid::new(0x8C13_4960, 0x51AD, 0x11CF, [0x87, 0x8A, 0x94, 0xF8, 0x01, 0xC1, 0x00, 0x00]);
pub const KSPROPERTY_PIN_CINSTANCES: u32 = 0;
pub const KSPROPERTY_PIN_CTYPES: u32 = 1;
pub const KSPROPERTY_PIN_DATAFLOW: u32 = 2;
pub const KSPROPERTY_PIN_DATARANGES: u32 = 3;
pub const KSPROPERTY_PIN_COMMUNICATION: u32 = 7;
pub const KSPROPERTY_PIN_PHYSICALCONNECTION: u32 = 10;
pub const KSPROPERTY_PIN_CATEGORY: u32 = 11;
pub const KSPROPERTY_PIN_NAME: u32 = 12;

/// KSPROPSETID_Topology.
pub const KSPROPSETID_TOPOLOGY: Guid =
    Guid::new(0x720D_4AC0, 0x7533, 0x11D0, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);
pub const KSPROPERTY_TOPOLOGY_CATEGORIES: u32 = 0;
pub const KSPROPERTY_TOPOLOGY_NODES: u32 = 1;
pub const KSPROPERTY_TOPOLOGY_CONNECTIONS: u32 = 2;
pub const KSPROPERTY_TOPOLOGY_NAME: u32 = 3;

/// KSPROPSETID_Audio.
pub const KSPROPSETID_AUDIO: Guid =
    Guid::new(0x45FF_AAA0, 0x6E1B, 0x11D0, [0xBC, 0xF2, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00]);
pub const KSPROPERTY_AUDIO_VOLUMELEVEL: u32 = 4;
pub const KSPROPERTY_AUDIO_POSITION: u32 = 5;
pub const KSPROPERTY_AUDIO_MUTE: u32 = 13;

/// KSPROPSETID_General.
pub const KSPROPSETID_GENERAL: Guid =
    Guid::new(0x1464_EDA5, 0x6A8F, 0x11D1, [0x9A, 0xA7, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);
pub const KSPROPERTY_GENERAL_COMPONENTID: u32 = 0;

/// KSPROPSETID_Connection.
pub const KSPROPSETID_CONNECTION: Guid =
    Guid::new(0x1D58_C920, 0xAC9B, 0x11CF, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);
pub const KSPROPERTY_CONNECTION_STATE: u32 = 0;

/// The categories of interfaces and pins.
pub const KSCATEGORY_AUDIO: Guid =
    Guid::new(0x6994_AD04, 0x93EF, 0x11D0, [0xA3, 0xCC, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);
pub const KSCATEGORY_RENDER: Guid =
    Guid::new(0x65E8_773E, 0x8F56, 0x11D0, [0xA3, 0xB9, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);
pub const KSCATEGORY_CAPTURE: Guid =
    Guid::new(0x65E8_773D, 0x8F56, 0x11D0, [0xA3, 0xB9, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);

/// The node types of a filter's topology.
pub const KSNODETYPE_DAC: Guid =
    Guid::new(0x507A_E360, 0xC554, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_ADC: Guid =
    Guid::new(0x4D83_7FE0, 0xC555, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_VOLUME: Guid =
    Guid::new(0x3A5A_CC00, 0xC557, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_MUTE: Guid =
    Guid::new(0x02B2_23C0, 0xC557, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_SUM: Guid =
    Guid::new(0xDA44_1A60, 0xC556, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
/// The category of a pin that ends at the speakers.
pub const KSNODETYPE_SPEAKER: Guid =
    Guid::new(0xDFF2_1CE1, 0xF70F, 0x11D0, [0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);
/// The category of a pin fed by a line input (DEFINE_USB_TERMINAL_GUID(0x0603)).
pub const KSNODETYPE_LINE_CONNECTOR: Guid =
    Guid::new(0xDFF2_1FE3, 0xF70F, 0x11D0, [0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);

/// The data formats of an audio pin.
pub const KSDATAFORMAT_TYPE_AUDIO: Guid =
    Guid::new(0x7364_7561, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
pub const KSDATAFORMAT_SUBTYPE_PCM: Guid =
    Guid::new(0x0000_0001, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
pub const KSDATAFORMAT_SPECIFIER_WAVEFORMATEX: Guid =
    Guid::new(0x0558_9F81, 0xC356, 0x11CE, [0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A]);

/// KSNAME_Pin: the name of a pin's creation, relative to its filter
/// (`{146F1A80-4791-11D0-A5D6-28DB04C10000}\`, then KSPIN_CONNECT).
pub const KSNAME_PIN: Guid = Guid::new(0x146F_1A80, 0x4791, 0x11D0, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);

/// The device setup class of sound devices (GUID_DEVCLASS_MEDIA), the
/// `ClassGUID` of their `Enum` key.
pub const GUID_DEVCLASS_MEDIA: Guid =
    Guid::new(0x4D36_E96C, 0xE325, 0x11CE, [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]);

/// The device setup class of network cards (GUID_DEVCLASS_NET).
pub const GUID_DEVCLASS_NET: Guid =
    Guid::new(0x4D36_E972, 0xE325, 0x11CE, [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]);

/// KSPIN_DATAFLOW.
pub const KSPIN_DATAFLOW_IN: u32 = 1;
pub const KSPIN_DATAFLOW_OUT: u32 = 2;

/// KSPIN_COMMUNICATION.
pub const KSPIN_COMMUNICATION_NONE: u32 = 0;
pub const KSPIN_COMMUNICATION_SINK: u32 = 1;
pub const KSPIN_COMMUNICATION_BRIDGE: u32 = 4;

/// KSPROPERTY_MEMBERSHEADER: MembersFlags, Flags.
pub const KSPROPERTY_MEMBER_STEPPEDRANGES: u32 = 0x0000_0002;
pub const KSPROPERTY_MEMBER_FLAG_BASICSUPPORT_MULTICHANNEL: u32 = 0x0000_0002;

/// KSPROPERTY_DESCRIPTION.AccessFlags (the property's GET and SET).
pub const KSPROPERTY_DESCRIPTION_ACCESS: u32 = KSPROPERTY_TYPE_GET | KSPROPERTY_TYPE_SET;

/// KSPROPERTY (KSIDENTIFIER): the property set, the property and what is
/// asked (GET, SET, BASICSUPPORT…).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KsProperty {
    pub set: Guid,
    pub id: u32,
    pub flags: u32,
}

/// The size of KSPROPERTY.
pub const KSPROPERTY_SIZE: usize = 24;
/// KSP_PIN, KSP_NODE and KSNODEPROPERTY: KSPROPERTY, then the pin or the node
/// (`PinId`, `NodeId`) and a reserved word.
pub const KSP_PIN_SIZE: usize = 32;
/// KSNODEPROPERTY_AUDIO_CHANNEL: KSNODEPROPERTY, then the channel (a LONG)
/// and a reserved word.
pub const KSNODEPROPERTY_AUDIO_CHANNEL_SIZE: usize = 40;

impl KsProperty {
    /// The KSPROPERTY at the start of a request.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KSPROPERTY_SIZE {
            return None;
        }
        Some(Self { set: Guid::from_bytes(bytes)?, id: get32(bytes, 16), flags: get32(bytes, 20) })
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> [u8; KSPROPERTY_SIZE] {
        let mut out = [0; KSPROPERTY_SIZE];
        out[..16].copy_from_slice(&self.set.to_bytes());
        put32(&mut out, 16, self.id);
        put32(&mut out, 20, self.flags);
        out
    }
}

/// The word after KSPROPERTY in a request (`PinId` of KSP_PIN, `NodeId` of
/// KSP_NODE), if the request has it.
pub fn request_word(bytes: &[u8], at: usize) -> Option<u32> {
    (bytes.len() >= at + 4).then(|| get32(bytes, at))
}

/// KSMULTIPLE_ITEM: the size of the answer, header included, and the count
/// of its items.
pub const KSMULTIPLE_ITEM_SIZE: usize = 8;

/// KSTOPOLOGY_CONNECTION: from a node's pin to a node's pin
/// ([`KSFILTER_NODE`] for a pin of the filter).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KsTopologyConnection {
    pub from_node: u32,
    pub from_node_pin: u32,
    pub to_node: u32,
    pub to_node_pin: u32,
}

impl KsTopologyConnection {
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0; 16];
        put32(&mut out, 0, self.from_node);
        put32(&mut out, 4, self.from_node_pin);
        put32(&mut out, 8, self.to_node);
        put32(&mut out, 12, self.to_node_pin);
        out
    }
}

/// KSDATARANGE_AUDIO: KSDATARANGE (its size, flags, sample size, the major
/// format, sub-format and specifier), then the channels, bits and
/// frequencies it takes. KSDATARANGE is aligned on 8 bytes (its union with
/// a LONGLONG): the structure takes 88 bytes, its `FormatSize`, which
/// `mmixer` checks.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KsDataRangeAudio {
    pub maximum_channels: u32,
    pub minimum_bits_per_sample: u32,
    pub maximum_bits_per_sample: u32,
    pub minimum_sample_frequency: u32,
    pub maximum_sample_frequency: u32,
}

/// sizeof(KSDATARANGE).
pub const KSDATARANGE_SIZE: usize = 64;
/// sizeof(KSDATARANGE_AUDIO), rounded up to its alignment.
pub const KSDATARANGE_AUDIO_SIZE: usize = 88;

impl KsDataRangeAudio {
    /// Whether `wave`, a PCM format, is in the range.
    pub fn accepts(&self, wave: &WaveFormat) -> bool {
        let block = u32::from(wave.channels) * u32::from(wave.bits_per_sample) / 8;
        wave.format_tag == WAVE_FORMAT_PCM
            && (1..=self.maximum_channels).contains(&u32::from(wave.channels))
            && (self.minimum_bits_per_sample..=self.maximum_bits_per_sample).contains(&u32::from(wave.bits_per_sample))
            && (self.minimum_sample_frequency..=self.maximum_sample_frequency).contains(&wave.samples_per_sec)
            && u32::from(wave.block_align) == block
            && block != 0
    }

    /// Its bytes: a PCM range of WAVEFORMATEX formats.
    pub fn to_bytes(&self) -> [u8; KSDATARANGE_AUDIO_SIZE] {
        let mut out = [0; KSDATARANGE_AUDIO_SIZE];
        put32(&mut out, 0, KSDATARANGE_AUDIO_SIZE as u32);
        out[16..32].copy_from_slice(&KSDATAFORMAT_TYPE_AUDIO.to_bytes());
        out[32..48].copy_from_slice(&KSDATAFORMAT_SUBTYPE_PCM.to_bytes());
        out[48..64].copy_from_slice(&KSDATAFORMAT_SPECIFIER_WAVEFORMATEX.to_bytes());
        put32(&mut out, 64, self.maximum_channels);
        put32(&mut out, 68, self.minimum_bits_per_sample);
        put32(&mut out, 72, self.maximum_bits_per_sample);
        put32(&mut out, 76, self.minimum_sample_frequency);
        put32(&mut out, 80, self.maximum_sample_frequency);
        out
    }
}

/// KSPROPERTY_DESCRIPTION: the access, the size of the whole description,
/// the type of the property's value (a KSIDENTIFIER) and the count of the
/// member lists that follow.
pub const KSPROPERTY_DESCRIPTION_SIZE: usize = 40;
/// KSPROPERTY_MEMBERSHEADER.
pub const KSPROPERTY_MEMBERSHEADER_SIZE: usize = 16;
/// KSPROPERTY_STEPPING_LONG: the step, a reserved word, the bounds.
pub const KSPROPERTY_STEPPING_LONG_SIZE: usize = 16;

/// VT_I4, the type of a LONG property (KSPROPERTY_DESCRIPTION.PropTypeSet.Id).
pub const VT_I4: u32 = 3;
/// KSPROPTYPESETID_General: the set of the value types.
pub const KSPROPTYPESETID_GENERAL: Guid =
    Guid::new(0x97E9_9BA0, 0xBDEA, 0x11CF, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);

/// KSPIN_CINSTANCES.
pub const KSPIN_CINSTANCES_SIZE: usize = 8;

/// KSCOMPONENTID: the manufacturer, product, component and name GUIDs, the
/// version and the revision.
pub const KSCOMPONENTID_SIZE: usize = 72;

/// KSSTATE.
pub const KSSTATE_STOP: u32 = 0;
pub const KSSTATE_ACQUIRE: u32 = 1;
pub const KSSTATE_PAUSE: u32 = 2;
pub const KSSTATE_RUN: u32 = 3;

/// KSRESET, the input of IOCTL_KS_RESET_STATE.
pub const KSRESET_BEGIN: u32 = 0;
pub const KSRESET_END: u32 = 1;

/// KSNAME_Pin as KsCreatePin (`ksuser`) writes it before the `\` and the
/// parameters of a pin's creation.
pub const KSSTRING_PIN: &str = "{146F1A80-4791-11D0-A5D6-28DB04C10000}";

/// The parameters of a creation relative to a KS object: the bytes after
/// `object` (KSSTRING_Pin…) and a `\` in `name`, the UTF-16LE bytes of the
/// ObjectName. The object's name is compared without case, as KS does.
pub fn create_parameters<'a>(name: &'a [u8], object: &str) -> Option<&'a [u8]> {
    let prefix = object.len() * 2 + 2;
    if name.len() < prefix {
        return None;
    }
    let units = name[..prefix].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let expected = object.encode_utf16().chain(core::iter::once(u16::from(b'\\')));
    let same = units.zip(expected).all(|(unit, want)| match (u8::try_from(unit), u8::try_from(want)) {
        (Ok(a), Ok(b)) => a.eq_ignore_ascii_case(&b),
        _ => unit == want,
    });
    same.then(|| &name[prefix..])
}

/// KSPIN_CONNECT: the interface and the medium (two KSIDENTIFIERs), the
/// pin to create (`PinId`), the pin it connects to (`PinToHandle`, NULL for
/// a sink) and its priority.
pub const KSPIN_CONNECT_SIZE: usize = 64;
/// KSDATAFORMAT: its size, flags, sample size, a reserved word, then the
/// major format, the sub-format and the specifier.
pub const KSDATAFORMAT_SIZE: usize = 64;
/// WAVEFORMATEX, packed as `mmsystem.h` declares it.
pub const WAVEFORMATEX_SIZE: usize = 18;
/// WAVEFORMATEX.wFormatTag of PCM.
pub const WAVE_FORMAT_PCM: u16 = 1;

/// A WAVEFORMATEX.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaveFormat {
    pub format_tag: u16,
    pub channels: u16,
    pub samples_per_sec: u32,
    pub avg_bytes_per_sec: u32,
    pub block_align: u16,
    pub bits_per_sample: u16,
}

impl WaveFormat {
    /// The WAVEFORMATEX at the start of `bytes`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < WAVEFORMATEX_SIZE {
            return None;
        }
        let get16 = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        Some(Self {
            format_tag: get16(0),
            channels: get16(2),
            samples_per_sec: get32(bytes, 4),
            avg_bytes_per_sec: get32(bytes, 8),
            block_align: get16(12),
            bits_per_sample: get16(14),
        })
    }

    /// Its 18 bytes (`cbSize` 0).
    pub fn to_bytes(&self) -> [u8; WAVEFORMATEX_SIZE] {
        let mut out = [0; WAVEFORMATEX_SIZE];
        out[0..2].copy_from_slice(&self.format_tag.to_le_bytes());
        out[2..4].copy_from_slice(&self.channels.to_le_bytes());
        put32(&mut out, 4, self.samples_per_sec);
        put32(&mut out, 8, self.avg_bytes_per_sec);
        out[12..14].copy_from_slice(&self.block_align.to_le_bytes());
        out[14..16].copy_from_slice(&self.bits_per_sample.to_le_bytes());
        out
    }
}

/// What a pin's creation asks: KSPIN_CONNECT, then its KSDATAFORMAT (here,
/// one of audio, its WAVEFORMATEX after it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinConnect {
    pub pin_id: u32,
    /// `PinToHandle`: 0 for a pin that others connect to (a sink).
    pub pin_to_handle: u32,
    pub major_format: Guid,
    pub sub_format: Guid,
    pub specifier: Guid,
    /// The WAVEFORMATEX after the data format, if its specifier says so.
    pub wave: Option<WaveFormat>,
}

impl PinConnect {
    /// The parameters of a pin's creation ([`create_parameters`]).
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KSPIN_CONNECT_SIZE + KSDATAFORMAT_SIZE {
            return None;
        }
        let format = &bytes[KSPIN_CONNECT_SIZE..];
        let format_size = get32(format, 0) as usize;
        let specifier = Guid::from_bytes(&format[48..])?;
        let wave = if specifier == KSDATAFORMAT_SPECIFIER_WAVEFORMATEX {
            if format_size < KSDATAFORMAT_SIZE + WAVEFORMATEX_SIZE {
                return None;
            }
            Some(WaveFormat::parse(&format[KSDATAFORMAT_SIZE..])?)
        } else {
            None
        };
        Some(Self {
            pin_id: get32(bytes, 48),
            pin_to_handle: get32(bytes, 52),
            major_format: Guid::from_bytes(&format[16..])?,
            sub_format: Guid::from_bytes(&format[32..])?,
            specifier,
            wave,
        })
    }

    /// The parameters for `pin_id` and an audio `wave` format, as `mmixer`
    /// builds them (KSINTERFACE_STANDARD_STREAMING, KSMEDIUM_TYPE_ANYINSTANCE,
    /// KSDATAFORMAT_WAVEFORMATEX of 88 bytes).
    pub fn audio(pin_id: u32, wave: &WaveFormat) -> [u8; KSPIN_CONNECT_SIZE + KSDATAFORMAT_WAVEFORMATEX_SIZE] {
        let mut out = [0; KSPIN_CONNECT_SIZE + KSDATAFORMAT_WAVEFORMATEX_SIZE];
        out[0..16].copy_from_slice(&KSINTERFACESETID_STANDARD.to_bytes());
        out[24..40].copy_from_slice(&KSMEDIUMSETID_STANDARD.to_bytes());
        put32(&mut out, 48, pin_id);
        put32(&mut out, 56, 1); // KSPRIORITY_NORMAL
        let format = &mut out[KSPIN_CONNECT_SIZE..];
        put32(format, 0, KSDATAFORMAT_WAVEFORMATEX_SIZE as u32);
        put32(format, 8, u32::from(wave.block_align));
        format[16..32].copy_from_slice(&KSDATAFORMAT_TYPE_AUDIO.to_bytes());
        format[32..48].copy_from_slice(&KSDATAFORMAT_SUBTYPE_PCM.to_bytes());
        format[48..64].copy_from_slice(&KSDATAFORMAT_SPECIFIER_WAVEFORMATEX.to_bytes());
        format[64..82].copy_from_slice(&wave.to_bytes());
        out
    }
}

/// sizeof(KSDATAFORMAT_WAVEFORMATEX): KSDATAFORMAT, then WAVEFORMATEX,
/// rounded up to the alignment of KSDATAFORMAT (8).
pub const KSDATAFORMAT_WAVEFORMATEX_SIZE: usize = 88;
/// KSINTERFACESETID_Standard and KSMEDIUMSETID_Standard.
pub const KSINTERFACESETID_STANDARD: Guid =
    Guid::new(0x1A8766A0, 0x62CE, 0x11CF, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);
pub const KSMEDIUMSETID_STANDARD: Guid =
    Guid::new(0x4747B320, 0x62CE, 0x11CF, [0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00]);

/// KSSTREAM_HEADER of an i386 process: its size, flags, presentation time
/// (KSTIME) and duration, then `FrameExtent`, `DataUsed`, `Data` and
/// `OptionsFlags`.
pub const KSSTREAM_HEADER_SIZE: usize = 48;

/// What a KSSTREAM_HEADER says of its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KsStreamHeader {
    /// `Size`: this header, and what follows it, up to the next one.
    pub size: u32,
    pub frame_extent: u32,
    pub data_used: u32,
    /// `Data`, an address in the caller's process.
    pub data: u32,
    pub options_flags: u32,
}

impl KsStreamHeader {
    /// The header at the start of `bytes`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KSSTREAM_HEADER_SIZE {
            return None;
        }
        Some(Self {
            size: get32(bytes, 0),
            frame_extent: get32(bytes, 32),
            data_used: get32(bytes, 36),
            data: get32(bytes, 40),
            options_flags: get32(bytes, 44),
        })
    }
}

/// KSAUDIO_POSITION: `PlayOffset` and `WriteOffset`, two DWORDLONGs.
pub const KSAUDIO_POSITION_SIZE: usize = 16;

const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<KsProperty>() == KSPROPERTY_SIZE);
    assert!(size_of::<KsTopologyConnection>() == 16);
    assert!(KSDATARANGE_SIZE + size_of::<KsDataRangeAudio>() == 84);
    assert!(KSDATARANGE_AUDIO_SIZE == 84_usize.next_multiple_of(8));
    assert!(IOCTL_KS_PROPERTY == 0x002F_0003);
    assert!(IOCTL_KS_ENABLE_EVENT == 0x002F_0007);
    assert!(IOCTL_KS_WRITE_STREAM == 0x002F_8013);
    assert!(IOCTL_KS_READ_STREAM == 0x002F_4017);
    assert!(IOCTL_KS_RESET_STATE == 0x002F_001B);
    assert!(KSDATAFORMAT_WAVEFORMATEX_SIZE == (KSDATAFORMAT_SIZE + WAVEFORMATEX_SIZE).next_multiple_of(8));
};

fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn get32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::format;

    #[test]
    fn a_guid_reads_as_the_registry_writes_it() {
        assert_eq!(format!("{KSCATEGORY_AUDIO}"), "{6994ad04-93ef-11d0-a3cc-00a0c9223196}");
        assert_eq!(format!("{GUID_DEVCLASS_MEDIA}"), "{4d36e96c-e325-11ce-bfc1-08002be10318}");
        assert_eq!(Guid::from_bytes(&KSNODETYPE_DAC.to_bytes()), Some(KSNODETYPE_DAC));
    }

    #[test]
    fn a_pin_is_created_by_its_name_and_its_connect_parameters() {
        let wave = WaveFormat {
            format_tag: WAVE_FORMAT_PCM,
            channels: 2,
            samples_per_sec: 44100,
            avg_bytes_per_sec: 176_400,
            block_align: 4,
            bits_per_sample: 16,
        };
        let parameters = PinConnect::audio(0, &wave);
        // KsCreatePin: KSSTRING_Pin in upper case, `\`, the parameters.
        let mut name: alloc::vec::Vec<u8> =
            "{146f1a80-4791-11d0-a5d6-28db04c10000}\\".encode_utf16().flat_map(u16::to_le_bytes).collect();
        name.extend_from_slice(&parameters);
        let rest = create_parameters(&name, KSSTRING_PIN).expect("the pin's name");
        let connect = PinConnect::parse(rest).unwrap();
        assert_eq!((connect.pin_id, connect.pin_to_handle, connect.wave), (0, 0, Some(wave)));
        assert_eq!(connect.sub_format, KSDATAFORMAT_SUBTYPE_PCM);
        assert_eq!(create_parameters(&name[..10], KSSTRING_PIN), None);
        assert_eq!(create_parameters(&name, "{0}"), None);
        assert_eq!(PinConnect::parse(&rest[..100]), None, "a short format");
    }

    #[test]
    fn a_stream_header_gives_its_data() {
        let mut header = [0u8; KSSTREAM_HEADER_SIZE];
        put32(&mut header, 0, 48);
        put32(&mut header, 32, 16384);
        put32(&mut header, 36, 16000);
        put32(&mut header, 40, 0x0012_0000);
        let parsed = KsStreamHeader::parse(&header).unwrap();
        assert_eq!((parsed.size, parsed.frame_extent, parsed.data_used, parsed.data), (48, 16384, 16000, 0x12_0000));
        assert_eq!(KsStreamHeader::parse(&header[..40]), None);
    }

    #[test]
    fn a_data_range_has_the_size_mmixer_checks() {
        let range = KsDataRangeAudio {
            maximum_channels: 2,
            minimum_bits_per_sample: 16,
            maximum_bits_per_sample: 16,
            minimum_sample_frequency: 8000,
            maximum_sample_frequency: 48000,
        }
        .to_bytes();
        assert_eq!(get32(&range, 0), 0x58);
        assert_eq!(Guid::from_bytes(&range[16..]), Some(KSDATAFORMAT_TYPE_AUDIO));
        assert_eq!(get32(&range, 80), 48000);
    }
}
