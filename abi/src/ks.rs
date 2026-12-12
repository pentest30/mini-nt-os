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

/// The node types of a filter's topology.
pub const KSNODETYPE_DAC: Guid =
    Guid::new(0x507A_E360, 0xC554, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_VOLUME: Guid =
    Guid::new(0x3A5A_CC00, 0xC557, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_MUTE: Guid =
    Guid::new(0x02B2_23C0, 0xC557, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
pub const KSNODETYPE_SUM: Guid =
    Guid::new(0xDA44_1A60, 0xC556, 0x11D0, [0x8A, 0x2B, 0x00, 0xA0, 0xC9, 0x25, 0x5A, 0xC1]);
/// The category of a pin that ends at the speakers.
pub const KSNODETYPE_SPEAKER: Guid =
    Guid::new(0xDFF2_1CE1, 0xF70F, 0x11D0, [0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);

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
