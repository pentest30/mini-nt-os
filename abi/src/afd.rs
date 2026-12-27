//! AFD, the driver of sockets, as an i386 process sees it (CLAUDE.md, rule 5):
//! the extended attribute that opens a socket, the controls of
//! `\Device\Afd\Endpoint` and their structures, which `msafd.dll` of the pinned
//! ReactOS uses (`sdk/include/reactos/drivers/afd/shared.h`, 0.4.16). Layouts
//! are checked at compile time.

use core::mem::{offset_of, size_of};

use core::net::SocketAddrV4;

use crate::tdi::{TransportAddress, TRANSPORT_ADDRESS_BYTES};

/// The name of the device in the kernel's namespace.
pub const DEVICE_NAME: &str = r"\Device\Afd";

/// FILE_DEVICE_NETWORK, the base of AFD's controls.
const FILE_DEVICE_NETWORK: u32 = 0x12;

/// _AFD_CONTROL_CODE(operation, METHOD_NEITHER): not a CTL_CODE, the device is
/// at bit 12 and there is no access to ask for.
const fn afd_control(operation: u32) -> u32 {
    (FILE_DEVICE_NETWORK << 12) | (operation << 2) | 3
}

/// _AFD_CONTROL_CODE(operation, METHOD_BUFFERED).
const fn buffered_control(operation: u32) -> u32 {
    (FILE_DEVICE_NETWORK << 12) | (operation << 2)
}

/// In, [`BindData`].
pub const IOCTL_AFD_BIND: u32 = afd_control(0);
/// In, AFD_CONNECT_INFO ([`connect_address`]).
pub const IOCTL_AFD_CONNECT: u32 = afd_control(1);
/// In, AFD_LISTEN_DATA ([`backlog`]).
pub const IOCTL_AFD_START_LISTEN: u32 = afd_control(2);
/// Out, AFD_RECEIVED_ACCEPT_DATA ([`received_connection`]).
pub const IOCTL_AFD_WAIT_FOR_LISTEN: u32 = buffered_control(3);
/// In, [`AcceptData`].
pub const IOCTL_AFD_ACCEPT: u32 = buffered_control(4);
/// In, [`TransferInfo`].
pub const IOCTL_AFD_RECV: u32 = afd_control(5);
/// In, [`ReceiveDatagram`].
pub const IOCTL_AFD_RECV_DATAGRAM: u32 = afd_control(6);
/// In, [`TransferInfo`].
pub const IOCTL_AFD_SEND: u32 = afd_control(7);
/// In, [`SendDatagram`].
pub const IOCTL_AFD_SEND_DATAGRAM: u32 = afd_control(8);
/// In and out, AFD_POLL_INFO ([`PollInfo`]).
pub const IOCTL_AFD_SELECT: u32 = buffered_control(9);
/// In, AFD_DISCONNECT_INFO, which begins by its `AFD_DISCONNECT_*` (u32).
pub const IOCTL_AFD_DISCONNECT: u32 = afd_control(10);
/// Out, a TDI_ADDRESS_INFO ([`crate::tdi::address_info`]).
pub const IOCTL_AFD_GET_SOCK_NAME: u32 = afd_control(11);
/// Out, a TRANSPORT_ADDRESS ([`TransportAddress::of`]).
pub const IOCTL_AFD_GET_PEER_NAME: u32 = afd_control(12);
/// In, which (u32); out, AFD_TDI_HANDLE_DATA: two handles.
pub const IOCTL_AFD_GET_TDI_HANDLES: u32 = afd_control(13);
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
/// In, [`EventSelect`].
pub const IOCTL_AFD_EVENT_SELECT: u32 = afd_control(33);
/// In, and out in the same buffer, [`NetworkEvents`].
pub const IOCTL_AFD_ENUM_NETWORK_EVENTS: u32 = afd_control(34);
/// In, [`DeferData`].
pub const IOCTL_AFD_DEFER_ACCEPT: u32 = afd_control(35);
/// ConnectEx. In, AFD_SUPER_CONNECT_INFO ([`super_connect_address`]); the buffer
/// that others write to holds what to send once connected.
pub const IOCTL_AFD_SUPER_CONNECT: u32 = afd_control(49);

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

/// AFD_BIND_DATA.ShareType: nobody else on the address, unless it says the
/// contrary too.
pub const AFD_SHARE_UNIQUE: u32 = 0;
/// SO_REUSEADDR.
pub const AFD_SHARE_REUSE: u32 = 1;
/// Any port.
pub const AFD_SHARE_WILDCARD: u32 = 2;
/// SO_EXCLUSIVEADDRUSE.
pub const AFD_SHARE_EXCLUSIVE: u32 = 3;

/// AFD_BIND_DATA: how the address is shared, then a TRANSPORT_ADDRESS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindData {
    /// `AFD_SHARE_*`.
    pub share: u32,
    pub address: TransportAddress,
}

impl BindData {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self { share: get32(bytes, 0)?, address: TransportAddress::parse(bytes.get(4..)?)? })
    }
}

/// The address of an AFD_CONNECT_INFO, after UseSAN, Root and Unknown.
pub fn connect_address(bytes: &[u8]) -> Option<TransportAddress> {
    TransportAddress::parse(bytes.get(12..)?)
}

/// The address of an AFD_SUPER_CONNECT_INFO, after SanActive.
pub fn super_connect_address(bytes: &[u8]) -> Option<TransportAddress> {
    TransportAddress::parse(bytes.get(4..)?)
}

/// The size of a SOCK_SHARED_INFO: what `msafd` knows of a socket, which it puts
/// first in the context that it leaves here. It asks for these bytes only to hear
/// of a connection that ConnectEx made (SO_UPDATE_CONNECT_CONTEXT). They begin by
/// a `SOCKET_*`.
pub const SHARED_INFO_BYTES: usize = 140;
/// SOCKET_STATE: it has no address.
pub const SOCKET_OPEN: u32 = 0;
pub const SOCKET_BOUND: u32 = 1;
pub const SOCKET_CONNECTED: u32 = 3;

/// AFD_LISTEN_DATA.
#[repr(C)]
struct ListenData {
    /// BOOLEAN.
    use_san: u32,
    backlog: u32,
    /// BOOLEAN.
    use_delayed_acceptance: u32,
}

/// AFD_ACCEPT_DATA: a connection that waits takes the place of a new socket.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptData {
    pub use_san: u32,
    /// The connection, as [`received_connection`] named it.
    pub sequence: u32,
    /// The new socket, in spite of its name in ReactOS (`ListenHandle`).
    pub handle: u32,
}

/// AFD_DEFER_ACCEPT_DATA: the program does not take a connection now.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeferData {
    /// As in [`AcceptData`].
    pub sequence: u32,
    /// BOOLEAN: never; otherwise the next accept has it again.
    pub reject: u32,
}

const _: () = {
    assert!(size_of::<ListenData>() == 12);
    assert!(offset_of!(ListenData, backlog) == 4);
    assert!(size_of::<AcceptData>() == 12);
    assert!(offset_of!(AcceptData, sequence) == 4);
    assert!(offset_of!(AcceptData, handle) == 8);
    assert!(size_of::<DeferData>() == 8);
    assert!(offset_of!(DeferData, reject) == 4);
};

/// The connections that may wait on a socket that listens, from an
/// AFD_LISTEN_DATA: what `listen` was given.
pub fn backlog(bytes: &[u8]) -> Option<u32> {
    get32(bytes.get(..size_of::<ListenData>())?, offset_of!(ListenData, backlog))
}

/// The bytes of an AFD_RECEIVED_ACCEPT_DATA with an IPv4 address.
pub const RECEIVED_CONNECTION_BYTES: usize = 4 + TRANSPORT_ADDRESS_BYTES;

/// AFD_RECEIVED_ACCEPT_DATA: the number of a connection that waits, and who
/// called.
pub fn received_connection(sequence: u32, from: SocketAddrV4) -> [u8; RECEIVED_CONNECTION_BYTES] {
    let mut bytes = [0; RECEIVED_CONNECTION_BYTES];
    bytes[..4].copy_from_slice(&sequence.to_le_bytes());
    bytes[4..].copy_from_slice(&TransportAddress::of(from));
    bytes
}

impl AcceptData {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let word = |at: usize| get32(bytes, 4 * at);
        Some(Self { use_san: word(0)?, sequence: word(1)?, handle: word(2)? })
    }
}

impl DeferData {
    /// Only the low byte of the BOOLEAN is the caller's.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..size_of::<Self>())?;
        Some(Self { sequence: get32(bytes, 0)?, reject: bytes[offset_of!(Self, reject)].into() })
    }
}

/// AfdFlags: a call on a socket that does not wait.
pub const AFD_OVERLAPPED: u32 = 0x2;
pub const AFD_IMMEDIATE: u32 = 0x4;

/// TdiFlags of a receive: out-of-band data.
pub const TDI_RECEIVE_EXPEDITED: u32 = 0x40;
/// TdiFlags of a receive: what is read stays.
pub const TDI_RECEIVE_PEEK: u32 = 0x80;
/// TdiFlags of a send: out-of-band data.
pub const TDI_SEND_EXPEDITED: u32 = 0x20;

/// AFD_RECV_INFO and AFD_SEND_INFO: the caller's buffers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferInfo {
    /// The address of `buffers` [`WsaBuffer`]s.
    pub array: u32,
    pub buffers: u32,
    /// `AFD_OVERLAPPED`, `AFD_IMMEDIATE`.
    pub flags: u32,
    /// `TDI_RECEIVE_*` or `TDI_SEND_*`.
    pub tdi_flags: u32,
}

/// AFD_RECV_INFO_UDP.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveDatagram {
    pub info: TransferInfo,
    /// Where the sender's `sockaddr` goes, or 0.
    pub address: u32,
    /// Where its length is, in and out, or 0.
    pub address_length: u32,
}

/// AFD_SEND_INFO_UDP, less what `msafd` leaves as it finds it: the TDI request,
/// and the data and the options of the TDI connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendDatagram {
    /// `tdi_flags` is 0.
    pub info: TransferInfo,
    /// The address of a TRANSPORT_ADDRESS, and its length at most.
    pub address: u32,
    pub address_length: u32,
}

const _: () = {
    assert!(size_of::<TransferInfo>() == 16);
    assert!(offset_of!(TransferInfo, tdi_flags) == 12);
    assert!(size_of::<ReceiveDatagram>() == 24);
    assert!(offset_of!(ReceiveDatagram, address) == 16);
};

impl TransferInfo {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let word = |at: usize| get32(bytes, 4 * at);
        Some(Self { array: word(0)?, buffers: word(1)?, flags: word(2)?, tdi_flags: word(3)? })
    }

    /// The call fails rather than waits, on a socket whose own mode is
    /// `non_blocking`. An overlapped one waits all the same: its caller does
    /// not.
    pub const fn immediate(&self, non_blocking: bool) -> bool {
        self.flags & AFD_OVERLAPPED == 0 && (non_blocking || self.flags & AFD_IMMEDIATE != 0)
    }
}

impl ReceiveDatagram {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            info: TransferInfo::parse(bytes)?,
            address: get32(bytes, offset_of!(Self, address))?,
            address_length: get32(bytes, offset_of!(Self, address_length))?,
        })
    }
}

impl SendDatagram {
    /// The bytes of an AFD_SEND_INFO_UDP: the buffers (12), then
    /// TDI_REQUEST_SEND_DATAGRAM (20), then TDI_CONNECTION_INFORMATION (24),
    /// which ends by RemoteAddressLength and RemoteAddress.
    pub const BYTES: usize = 12 + 20 + 24;

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..Self::BYTES)?;
        Some(Self {
            info: TransferInfo { tdi_flags: 0, ..TransferInfo::parse(bytes)? },
            address: get32(bytes, Self::BYTES - 4)?,
            address_length: get32(bytes, Self::BYTES - 8)?,
        })
    }
}

/// AFD_WSABUF: a buffer of the caller.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsaBuffer {
    pub length: u32,
    pub address: u32,
}

impl WsaBuffer {
    pub const BYTES: usize = size_of::<Self>();

    /// The buffers of an array, whose last one is left if it is cut.
    pub fn all(bytes: &[u8]) -> impl Iterator<Item = Self> + '_ {
        bytes
            .chunks_exact(Self::BYTES)
            .filter_map(|entry| Some(Self { length: get32(entry, 0)?, address: get32(entry, 4)? }))
    }
}

/// AFD_DISCONNECT_INFO.DisconnectType: nothing more is sent.
pub const AFD_DISCONNECT_SEND: u32 = 0x1;
/// Nothing more is received.
pub const AFD_DISCONNECT_RECV: u32 = 0x2;
/// What waits to be read is lost.
pub const AFD_DISCONNECT_ABORT: u32 = 0x4;
/// The socket has no peer any more.
pub const AFD_DISCONNECT_DATAGRAM: u32 = 0x8;

/// What happens to a socket: something to read.
pub const AFD_EVENT_RECEIVE: u32 = 1 << 0;
/// Room to send.
pub const AFD_EVENT_SEND: u32 = 1 << 2;
/// The other end has nothing more to send, and all it sent was read.
pub const AFD_EVENT_DISCONNECT: u32 = 1 << 3;
/// This end cut the connection.
pub const AFD_EVENT_ABORT: u32 = 1 << 4;
/// The connection was cut.
pub const AFD_EVENT_CLOSE: u32 = 1 << 5;
/// `connect` succeeded.
pub const AFD_EVENT_CONNECT: u32 = 1 << 6;
/// A connection waits to be accepted.
pub const AFD_EVENT_ACCEPT: u32 = 1 << 7;
/// `connect` failed.
pub const AFD_EVENT_CONNECT_FAIL: u32 = 1 << 8;

/// AFD_HANDLE: a socket of an AFD_POLL_INFO.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollHandle {
    pub handle: u32,
    /// `AFD_EVENT_*`: those waited for, then those that came.
    pub events: u32,
    pub status: i32,
}

/// AFD_POLL_INFO, up to its sockets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollInfo {
    /// In 100 ns: none (0), from now (negative), or without end (`msafd` gives
    /// `i64::MAX`).
    pub timeout: i64,
    pub count: u32,
    /// Not 0: it ends, cancelled, the exclusive ones on its sockets before it.
    pub exclusive: u32,
}

const _: () = {
    assert!(size_of::<PollHandle>() == 12);
    assert!(size_of::<PollInfo>() == 16);
    assert!(offset_of!(PollInfo, count) == 8);
    assert!(offset_of!(PollInfo, exclusive) == 12);
};

impl PollInfo {
    /// The structure and its sockets; `None` if they go past `bytes`, which may
    /// be longer than they are.
    pub fn parse(bytes: &[u8]) -> Option<(Self, impl Iterator<Item = PollHandle> + '_)> {
        let info = Self {
            timeout: i64::from_le_bytes(*bytes.first_chunk()?),
            count: get32(bytes, offset_of!(Self, count))?,
            exclusive: get32(bytes, offset_of!(Self, exclusive))?,
        };
        let length = (info.count as usize).checked_mul(size_of::<PollHandle>())?;
        let handles = bytes[size_of::<Self>()..].get(..length)?;
        let handles = handles.chunks_exact(size_of::<PollHandle>()).filter_map(|entry| {
            Some(PollHandle { handle: get32(entry, 0)?, events: get32(entry, 4)?, status: get32(entry, 8)? as i32 })
        });
        Some((info, handles))
    }

    /// The bytes of the structure, which those of its `count` sockets follow.
    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        let mut bytes = [0; size_of::<Self>()];
        bytes[..8].copy_from_slice(&self.timeout.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.count.to_le_bytes());
        bytes[12..].copy_from_slice(&self.exclusive.to_le_bytes());
        bytes
    }
}

impl PollHandle {
    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        let mut bytes = [0; size_of::<Self>()];
        for (at, word) in [self.handle, self.events, self.status as u32].into_iter().enumerate() {
            bytes[4 * at..][..4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

/// AFD_EVENT_SELECT_INFO: the event to set when one of `events` comes, or 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventSelect {
    pub event: u32,
    /// `AFD_EVENT_*`.
    pub events: u32,
}

impl EventSelect {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self { event: get32(bytes, 0)?, events: get32(bytes, 4)? })
    }
}

/// AFD_ENUM_NETWORK_EVENTS_INFO: an event to reset, or 0; what came.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkEvents {
    pub event: u32,
    /// `AFD_EVENT_*`.
    pub events: u32,
    /// How each ended, by the number that Winsock gives it (FD_READ_BIT…), which
    /// is not AFD's.
    pub status: [i32; 10],
}

/// Where [`NetworkEvents::status`] says how `connect` ended (FD_CONNECT_BIT).
pub const FD_CONNECT_BIT: usize = 4;
/// Where it says how the connection did (FD_CLOSE_BIT).
pub const FD_CLOSE_BIT: usize = 5;

const _: () = {
    assert!(size_of::<NetworkEvents>() == 48);
    assert!(offset_of!(NetworkEvents, status) == 8);
};

impl NetworkEvents {
    pub const BYTES: usize = size_of::<Self>();

    /// The event to reset; `None` if `bytes` is shorter than the structure.
    pub fn event_to_reset(bytes: &[u8]) -> Option<u32> {
        get32(bytes.get(..Self::BYTES)?, 0)
    }

    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        let words = [self.event, self.events].into_iter().chain(self.status.iter().map(|&status| status as u32));
        for (at, word) in words.enumerate() {
            bytes[4 * at..][..4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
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
        assert_eq!(IOCTL_AFD_SELECT, 0x12024);
        assert_eq!((IOCTL_AFD_EVENT_SELECT, IOCTL_AFD_ENUM_NETWORK_EVENTS), (0x12087, 0x1208B));
        assert_eq!(operation(IOCTL_AFD_SELECT), Some(9));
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

    #[test]
    fn a_poll_says_its_sockets_and_comes_back_whole() {
        let sockets = [PollHandle { handle: 4, events: 5, status: 6 }, PollHandle { handle: 7, events: 8, status: -9 }];
        let info = PollInfo { timeout: -10_000, count: 2, exclusive: 1 };
        let mut bytes = [0; 40];
        bytes[..16].copy_from_slice(&info.to_bytes());
        bytes[16..28].copy_from_slice(&sockets[0].to_bytes());
        bytes[28..].copy_from_slice(&sockets[1].to_bytes());
        assert_eq!((bytes[8], bytes[12], bytes[16], bytes[20], bytes[24], bytes[28]), (2, 1, 4, 5, 6, 7));
        let count = |bytes: &[u8]| PollInfo::parse(bytes).map(|(_, sockets)| sockets.count());
        let (parsed, found) = PollInfo::parse(&bytes).unwrap();
        assert_eq!(parsed, info);
        assert!(found.eq(sockets));
        // `msafd` gives the whole structure, padded, for one socket.
        bytes[8] = 1;
        assert!(PollInfo::parse(&bytes).unwrap().1.eq([sockets[0]]));
        for many in [3u32, 0x1555_5556, u32::MAX] {
            bytes[8..12].copy_from_slice(&many.to_le_bytes());
            assert_eq!(count(&bytes), None);
        }
        assert_eq!(count(&bytes[..15]), None);
        bytes[8..12].fill(0);
        assert_eq!(count(&bytes[..16]), Some(0));
    }

    #[test]
    fn the_events_that_came_are_after_the_one_to_reset() {
        let mut status = [0; 10];
        status[5] = -1;
        let bytes = NetworkEvents { event: 0x44, events: AFD_EVENT_SEND, status }.to_bytes();
        assert_eq!((bytes[0], bytes[4]), (0x44, 4));
        assert_eq!((&bytes[24..28], &bytes[28..32]), (&[0; 4][..], &[0xFF; 4][..]));
        assert_eq!(NetworkEvents::event_to_reset(&bytes), Some(0x44));
        assert_eq!(NetworkEvents::event_to_reset(&bytes[..47]), None);
        assert_eq!(EventSelect::parse(&bytes[..8]), Some(EventSelect { event: 0x44, events: 4 }));
        assert_eq!(EventSelect::parse(&bytes[..7]), None);
    }

    /// The words 1, 2, 3… : each field says which one it is.
    fn words<const N: usize>() -> [u8; N] {
        core::array::from_fn(|at| if at % 4 == 0 { at as u8 / 4 + 1 } else { 0 })
    }

    #[test]
    fn a_transfer_says_where_its_buffers_are() {
        let info = TransferInfo { array: 1, buffers: 2, flags: 3, tdi_flags: 4 };
        assert_eq!(TransferInfo::parse(&words::<16>()), Some(info));
        assert_eq!(TransferInfo::parse(&words::<15>()), None);
        let receive = ReceiveDatagram { info, address: 5, address_length: 6 };
        assert_eq!(ReceiveDatagram::parse(&words::<24>()), Some(receive));
        assert_eq!(ReceiveDatagram::parse(&words::<23>()), None);
        // The TDI request is not looked at.
        let send = SendDatagram { info: TransferInfo { tdi_flags: 0, ..info }, address: 14, address_length: 13 };
        assert_eq!(SendDatagram::parse(&words::<56>()), Some(send));
        assert_eq!(SendDatagram::parse(&words::<55>()), None);
        let buffers = [WsaBuffer { length: 1, address: 2 }, WsaBuffer { length: 3, address: 4 }];
        assert!(WsaBuffer::all(&words::<20>()).eq(buffers));
    }

    #[test]
    fn a_call_waits_unless_its_socket_or_itself_says_not_to() {
        let flags = |flags| TransferInfo { flags, ..Default::default() };
        assert!(!flags(0).immediate(false));
        assert!(flags(AFD_IMMEDIATE).immediate(false));
        assert!(flags(0).immediate(true));
        for non_blocking in [false, true] {
            assert!(!flags(AFD_IMMEDIATE | AFD_OVERLAPPED).immediate(non_blocking));
        }
    }

    #[test]
    fn a_connection_that_waits_is_named_then_taken_or_left() {
        assert_eq!((IOCTL_AFD_START_LISTEN, IOCTL_AFD_DEFER_ACCEPT), (0x1200B, 0x1208F));
        // METHOD_BUFFERED.
        assert_eq!((IOCTL_AFD_WAIT_FOR_LISTEN, IOCTL_AFD_ACCEPT), (0x1200C, 0x12010));
        assert_eq!(backlog(&words::<12>()), Some(2));
        assert_eq!(backlog(&words::<11>()), None);
        let accept = AcceptData { use_san: 1, sequence: 2, handle: 3 };
        assert_eq!(AcceptData::parse(&words::<12>()), Some(accept));
        assert_eq!(AcceptData::parse(&words::<11>()), None);
        let mut defer = words::<8>();
        defer[5..].fill(0xEE);
        assert_eq!(DeferData::parse(&defer), Some(DeferData { sequence: 1, reject: 2 }));
        assert_eq!(DeferData::parse(&defer[..7]), None);
        let from = SocketAddrV4::new([10, 0, 2, 2].into(), 0x1234);
        let bytes = received_connection(7, from);
        assert_eq!((&bytes[..4], bytes.len()), (&[7, 0, 0, 0][..], 26));
        assert_eq!(TransportAddress::parse(&bytes[4..]), Some(TransportAddress::Ip(from)));
    }

    #[test]
    fn a_bind_and_a_connection_name_an_address() {
        let end = SocketAddrV4::new([10, 0, 2, 2].into(), 69);
        let mut bytes = [0; 12 + crate::tdi::TRANSPORT_ADDRESS_BYTES];
        bytes[12..].copy_from_slice(&TransportAddress::of(end));
        assert_eq!(connect_address(&bytes), Some(TransportAddress::Ip(end)));
        assert_eq!(connect_address(&bytes[..11]), None);
        assert_eq!(super_connect_address(&bytes[8..]), Some(TransportAddress::Ip(end)));
        assert_eq!(super_connect_address(&bytes[8..11]), None);
        bytes[8] = AFD_SHARE_WILDCARD as u8;
        let bind = BindData { share: AFD_SHARE_WILDCARD, address: TransportAddress::Ip(end) };
        assert_eq!(BindData::parse(&bytes[8..]), Some(bind));
        assert_eq!(BindData::parse(&bytes[8..30]), None);
    }
}
