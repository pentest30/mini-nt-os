//! AFD, the driver of sockets, as an i386 process sees it (CLAUDE.md, rule 5):
//! the extended attribute that opens a socket, the controls of
//! `\Device\Afd\Endpoint` and their structures, which `msafd.dll` of the pinned
//! ReactOS uses (`sdk/include/reactos/drivers/afd/shared.h`, 0.4.16). Layouts
//! are checked at compile time.

use core::mem::{offset_of, size_of};

/// The name of the device in the kernel's namespace.
pub const DEVICE_NAME: &str = r"\Device\Afd";

/// FILE_DEVICE_NETWORK, the base of AFD's controls.
const FILE_DEVICE_NETWORK: u32 = 0x12;

/// _AFD_CONTROL_CODE(operation, METHOD_NEITHER): not a CTL_CODE, the device is
/// at bit 12 and there is no access to ask for.
const fn afd_control(operation: u32) -> u32 {
    (FILE_DEVICE_NETWORK << 12) | (operation << 2) | 3
}

/// In, [`AfdInfo`] whose value is set.
pub const IOCTL_AFD_SET_INFO: u32 = afd_control(14);
/// Out, the size of the context (u32).
pub const IOCTL_AFD_GET_CONTEXT_SIZE: u32 = afd_control(15);
/// Out, the context: what `msafd` keeps with its socket, which the kernel does
/// not read.
pub const IOCTL_AFD_GET_CONTEXT: u32 = afd_control(16);
/// In, the context.
pub const IOCTL_AFD_SET_CONTEXT: u32 = afd_control(17);
/// In, [`AfdInfo`] with its class; out, the same with its value.
pub const IOCTL_AFD_GET_INFO: u32 = afd_control(30);

/// The operation of an AFD control, whatever its method (the two low bits);
/// `None` for a code that is not AFD's.
pub const fn operation(code: u32) -> Option<u32> {
    if code >> 12 == FILE_DEVICE_NETWORK {
        Some((code & 0xFFF) >> 2)
    } else {
        None
    }
}

/// The extended attribute that makes a socket of a file of AFD (`AfdCommand`).
pub const OPEN_PACKET: &[u8] = b"AfdOpenPacketXX";

/// AFD_CREATE_PACKET.EndpointFlags: datagrams, without a connection.
pub const AFD_ENDPOINT_CONNECTIONLESS: u32 = 0x1;
pub const AFD_ENDPOINT_MESSAGE_ORIENTED: u32 = 0x10;
pub const AFD_ENDPOINT_RAW: u32 = 0x100;

/// AFD_CREATE_PACKET, up to the name.
#[repr(C)]
struct CreatePacketHeader {
    endpoint_flags: u32,
    group: u32,
    /// In bytes.
    size_of_transport_name: u32,
}

const _: () = {
    assert!(size_of::<CreatePacketHeader>() == 12);
    assert!(offset_of!(CreatePacketHeader, group) == 4);
    assert!(offset_of!(CreatePacketHeader, size_of_transport_name) == 8);
};

/// AFD_CREATE_PACKET, the value of [`OPEN_PACKET`]: what the socket is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatePacket<'a> {
    /// `AFD_ENDPOINT_*`.
    pub endpoint_flags: u32,
    pub group: u32,
    /// The device of its transport (`\Device\Udp`), in UTF-16.
    pub transport: &'a [u8],
}

impl<'a> CreatePacket<'a> {
    /// `None` if the name goes past `value`, or has half a character.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let length = get32(value, offset_of!(CreatePacketHeader, size_of_transport_name))? as usize;
        let transport = value.get(size_of::<CreatePacketHeader>()..)?.get(..length)?;
        length.is_multiple_of(2).then_some(())?;
        Some(Self {
            endpoint_flags: get32(value, offset_of!(CreatePacketHeader, endpoint_flags))?,
            group: get32(value, offset_of!(CreatePacketHeader, group))?,
            transport,
        })
    }

    /// The UTF-16 units of the transport's name.
    pub fn transport_units(&self) -> impl Iterator<Item = u16> + 'a {
        self.transport.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
    }
}

/// AFD_INFO.InformationClass. Out-of-band data comes with the rest (BOOLEAN).
pub const AFD_INFO_INLINING_MODE: u32 = 0x01;
/// A call that would wait fails instead (BOOLEAN).
pub const AFD_INFO_BLOCKING_MODE: u32 = 0x02;
/// The sends that are not over (ULONG).
pub const AFD_INFO_SENDS_IN_PROGRESS: u32 = 0x04;
/// SO_RCVBUF (ULONG).
pub const AFD_INFO_RECEIVE_WINDOW_SIZE: u32 = 0x06;
/// SO_SNDBUF (ULONG).
pub const AFD_INFO_SEND_WINDOW_SIZE: u32 = 0x07;
/// The socket's group, then the type of the group (LARGE_INTEGER).
pub const AFD_INFO_GROUP_ID_TYPE: u32 = 0x10;
/// The bytes received that no one has read (ULONG).
pub const AFD_INFO_RECEIVE_CONTENT_SIZE: u32 = 0x11;

/// AFD_INFO: a class, and its value, which a LARGE_INTEGER of the union aligns
/// on 8 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AfdInfo {
    pub class: u32,
    pub value: u64,
    pub padding: u32,
}

const _: () = {
    assert!(size_of::<AfdInfo>() == 24);
    assert!(offset_of!(AfdInfo, value) == 8);
    assert!(offset_of!(AfdInfo, padding) == 16);
};

impl AfdInfo {
    /// Where its value is.
    pub const VALUE: usize = offset_of!(AfdInfo, value);

    /// Its class and its value, whose type is the class's: a BOOLEAN or a ULONG
    /// is in the low bytes, and the others are the caller's leftovers. `None` if
    /// `bytes` is shorter than the structure.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..size_of::<Self>())?;
        let low = get32(bytes, Self::VALUE)?;
        let high = get32(bytes, Self::VALUE + 4)?;
        Some(Self {
            class: get32(bytes, offset_of!(AfdInfo, class))?,
            value: u64::from(high) << 32 | u64::from(low),
            padding: get32(bytes, offset_of!(AfdInfo, padding))?,
        })
    }

    /// The value as a ULONG.
    pub const fn ulong(&self) -> u32 {
        self.value as u32
    }

    /// The value as a BOOLEAN.
    pub const fn boolean(&self) -> bool {
        self.value as u8 != 0
    }
}

fn get32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk().map(|bytes| u32::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_controls_are_those_of_msafd() {
        // From the ReactOS macros: FILE_DEVICE_NETWORK << 12 | operation << 2 |
        // METHOD_NEITHER.
        assert_eq!(IOCTL_AFD_SET_INFO, 0x1203B);
        assert_eq!(IOCTL_AFD_GET_INFO, 0x1207B);
        assert_eq!(IOCTL_AFD_SET_CONTEXT, 0x12047);
        assert_eq!(operation(IOCTL_AFD_GET_INFO), Some(30));
        // AFD_SELECT is METHOD_BUFFERED.
        assert_eq!(operation(0x12024), Some(9));
        assert_eq!(operation(0x0022_2003), None);
        assert_eq!(operation(0x1001_2024), None);
    }

    /// What `msafd` gives for a UDP socket.
    fn udp() -> [u8; 38] {
        let mut value = [0; 38];
        value[0] = AFD_ENDPOINT_CONNECTIONLESS as u8 | AFD_ENDPOINT_MESSAGE_ORIENTED as u8;
        value[4] = 7;
        value[8] = 22;
        for (at, byte) in br"\Device\Udp".iter().enumerate() {
            value[12 + 2 * at] = *byte;
        }
        value
    }

    #[test]
    fn a_packet_says_what_the_socket_is() {
        let value = udp();
        let packet = CreatePacket::parse(&value).expect("a packet of msafd");
        assert_eq!((packet.endpoint_flags, packet.group), (0x11, 7));
        assert!(packet.transport_units().eq(r"\Device\Udp".encode_utf16()));
    }

    #[test]
    fn a_name_past_the_value_or_cut_in_a_character_is_refused() {
        let mut value = udp();
        value[8] = 26;
        assert!(CreatePacket::parse(&value).is_some(), "to the last byte");
        for length in [27u32, 28, u32::MAX, 21] {
            value[8..12].copy_from_slice(&length.to_le_bytes());
            assert_eq!(CreatePacket::parse(&value), None, "a name of {length} bytes");
        }
        assert_eq!(CreatePacket::parse(&value[..11]), None);
        assert_eq!(CreatePacket::parse(&[]), None);
    }

    #[test]
    fn a_value_is_read_as_its_class_has_it() {
        let mut bytes = [0xEE; 24];
        bytes[..4].copy_from_slice(&AFD_INFO_BLOCKING_MODE.to_le_bytes());
        bytes[8] = 1;
        let info = AfdInfo::parse(&bytes).unwrap();
        assert_eq!((info.class, info.boolean(), info.ulong()), (AFD_INFO_BLOCKING_MODE, true, 0xEEEE_EE01));
        bytes[8] = 0;
        assert!(!AfdInfo::parse(&bytes).unwrap().boolean());
        assert_eq!(AfdInfo::parse(&bytes[..23]), None);
    }
}
