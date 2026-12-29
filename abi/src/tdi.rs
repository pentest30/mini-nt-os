//! TDI, the interface of NT's transports, as far as the i386 libraries of the
//! pinned ReactOS see it (CLAUDE.md, rule 5; `sdk/include/psdk/tdi.h`,
//! `tdiinfo.h` and `tcpioctl.h`, 0.4.16): the addresses that `msafd` gives to
//! AFD and takes from it, and what `wshtcpip` and `iphlpapi` ask `\Device\Tcp`.
//! Layouts are checked at compile time.

use core::mem::{offset_of, size_of};
use core::net::{Ipv4Addr, SocketAddrV4};

/// The device of TCP, by which the libraries ask about the whole network.
pub const TCP_DEVICE_NAME: &str = r"\Device\Tcp";

/// TA_ADDRESS.AddressType, and the family of a `sockaddr`: IPv4.
pub const TDI_ADDRESS_TYPE_IP: u16 = 2;

/// TRANSPORT_ADDRESS of one IPv4 address (TA_IP_ADDRESS, packed). The port and
/// the address are in the order of the network.
#[repr(C, packed)]
struct TaIpAddress {
    /// TAAddressCount.
    count: u32,
    /// AddressLength: the bytes after `kind`.
    length: u16,
    /// AddressType.
    kind: u16,
    port: [u8; 2],
    address: [u8; 4],
    zero: [u8; 8],
}

const _: () = {
    assert!(size_of::<TaIpAddress>() == TRANSPORT_ADDRESS_BYTES);
    assert!(offset_of!(TaIpAddress, length) == 4);
    assert!(offset_of!(TaIpAddress, kind) == 6);
    assert!(offset_of!(TaIpAddress, port) == 8);
    assert!(offset_of!(TaIpAddress, address) == 10);
};

/// The bytes of a TRANSPORT_ADDRESS of one IPv4 address.
pub const TRANSPORT_ADDRESS_BYTES: usize = 22;
/// The bytes of a `sockaddr_in`.
pub const SOCKADDR_BYTES: usize = 16;

/// A TRANSPORT_ADDRESS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportAddress {
    Ip(SocketAddrV4),
    /// Of another family.
    Other(u16),
}

impl TransportAddress {
    /// The first address of `bytes`, which may be longer. `None` if it is cut,
    /// or if there is none.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..offset_of!(TaIpAddress, port))?;
        if get32(header, offset_of!(TaIpAddress, count))? == 0 {
            return None;
        }
        let kind = get16(header, offset_of!(TaIpAddress, kind))?;
        if kind != TDI_ADDRESS_TYPE_IP {
            return Some(Self::Other(kind));
        }
        // The port and the address; the zeros after them are not looked at.
        let length = usize::from(get16(header, offset_of!(TaIpAddress, length))?);
        let value = bytes[header.len()..].get(..length)?;
        let port = u16::from_be_bytes(*value.first_chunk()?);
        let address: [u8; 4] = *value.get(2..)?.first_chunk()?;
        Some(Self::Ip(SocketAddrV4::new(address.into(), port)))
    }

    /// `end` as a TRANSPORT_ADDRESS.
    pub fn of(end: SocketAddrV4) -> [u8; TRANSPORT_ADDRESS_BYTES] {
        let mut bytes = [0; TRANSPORT_ADDRESS_BYTES];
        bytes[offset_of!(TaIpAddress, count)] = 1;
        bytes[offset_of!(TaIpAddress, length)] = (TRANSPORT_ADDRESS_BYTES - offset_of!(TaIpAddress, port)) as u8;
        // The type, the port and the address are a `sockaddr_in`.
        bytes[offset_of!(TaIpAddress, kind)..].copy_from_slice(&sockaddr(end));
        bytes
    }
}

/// `end` as a `sockaddr_in`.
pub fn sockaddr(end: SocketAddrV4) -> [u8; SOCKADDR_BYTES] {
    let mut bytes = [0; SOCKADDR_BYTES];
    bytes[..2].copy_from_slice(&TDI_ADDRESS_TYPE_IP.to_le_bytes());
    bytes[2..4].copy_from_slice(&end.port().to_be_bytes());
    bytes[4..8].copy_from_slice(&end.ip().octets());
    bytes
}

/// The bytes of a TDI_ADDRESS_INFO of one IPv4 address.
pub const ADDRESS_INFO_BYTES: usize = 4 + TRANSPORT_ADDRESS_BYTES;

/// `end` as a TDI_ADDRESS_INFO: ActivityCount, the files opened on the address,
/// then the address.
pub fn address_info(end: SocketAddrV4) -> [u8; ADDRESS_INFO_BYTES] {
    let mut bytes = [0; ADDRESS_INFO_BYTES];
    bytes[0] = 1;
    bytes[4..].copy_from_slice(&TransportAddress::of(end));
    bytes
}

/// Any address, any port: a socket bound to nothing in particular.
pub const WILDCARD: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);

/// CTL_CODE(FILE_DEVICE_NETWORK, function, method, access).
const fn tcp_control(function: u32, method: u32, access: u32) -> u32 {
    (0x12 << 16) | (access << 14) | (function << 2) | method
}

/// In, a TCP_REQUEST_QUERY_INFORMATION_EX; out, what it asks
/// (METHOD_NEITHER). Without an output buffer, only its size, in the status
/// block.
pub const IOCTL_TCP_QUERY_INFORMATION_EX: u32 = tcp_control(0, 3, 0);
/// In, a TCP_REQUEST_SET_INFORMATION_EX (METHOD_BUFFERED, FILE_WRITE_ACCESS).
pub const IOCTL_TCP_SET_INFORMATION_EX: u32 = tcp_control(1, 0, 2);
/// In, a [`crate::mib::SetAddress`] (METHOD_BUFFERED, FILE_WRITE_ACCESS). The
/// status block says the context of the address, by which it is taken away.
pub const IOCTL_SET_IP_ADDRESS: u32 = tcp_control(14, 0, 2);
/// In, the context of an address, a USHORT (METHOD_BUFFERED, FILE_WRITE_ACCESS).
pub const IOCTL_DELETE_IP_ADDRESS: u32 = tcp_control(16, 0, 2);

/// TCP_REQUEST_QUERY_INFORMATION_EX: TDIObjectID, then a context of 16 bytes
/// for a table read in several times.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryInformation {
    /// The entity it is about (TDIEntityID).
    pub entity: u32,
    pub instance: u32,
    /// `INFO_CLASS_*`.
    pub class: u32,
    /// `INFO_TYPE_*`.
    pub kind: u32,
    pub id: u32,
    pub context: [u32; 4],
}

const _: () = {
    assert!(size_of::<QueryInformation>() == 36);
    assert!(offset_of!(QueryInformation, context) == 20);
};

impl QueryInformation {
    /// `None` if `bytes` is not of its size.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != size_of::<Self>() {
            return None;
        }
        let word = |at: usize| get32(bytes, 4 * at);
        Some(Self {
            entity: word(0)?,
            instance: word(1)?,
            class: word(2)?,
            kind: word(3)?,
            id: word(4)?,
            context: [word(5)?, word(6)?, word(7)?, word(8)?],
        })
    }
}

/// TCP_REQUEST_SET_INFORMATION_EX: a TDIObjectID, then a value and its size.
#[repr(C)]
struct SetInformationHeader {
    entity: u32,
    instance: u32,
    class: u32,
    kind: u32,
    id: u32,
    /// BufferSize: the bytes of the value, which follow.
    length: u32,
}

const _: () = assert!(size_of::<SetInformationHeader>() == 24);

/// What a TCP_REQUEST_SET_INFORMATION_EX sets, and to what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetInformation<'a> {
    /// The entity it is about (TDIEntityID).
    pub entity: u32,
    pub instance: u32,
    /// `INFO_CLASS_*`.
    pub class: u32,
    /// `INFO_TYPE_*`.
    pub kind: u32,
    pub id: u32,
    pub value: &'a [u8],
}

impl<'a> SetInformation<'a> {
    /// `None` if the value goes past `bytes`, which may be longer.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let word = |at: usize| get32(bytes, 4 * at);
        let length = word(5)? as usize;
        Some(Self {
            entity: word(0)?,
            instance: word(1)?,
            class: word(2)?,
            kind: word(3)?,
            id: word(4)?,
            value: bytes[size_of::<SetInformationHeader>()..].get(..length)?,
        })
    }
}

/// QueryInformation.class: about the entities themselves.
pub const INFO_CLASS_GENERIC: u32 = 0x100;
/// QueryInformation.kind.
pub const INFO_TYPE_PROVIDER: u32 = 0x100;
/// SetInformation.class: about a protocol.
pub const INFO_CLASS_PROTOCOL: u32 = 0x200;
/// SetInformation.kind: of one connection.
pub const INFO_TYPE_CONNECTION: u32 = 0x300;
/// SetInformation.id, of a connection: what it is given to send does not wait
/// for more (TCP_NODELAY).
pub const TCP_SOCKET_NODELAY: u32 = 1;
/// QueryInformation.id, of the generic class: the list of the entities.
pub const ENTITY_LIST_ID: u32 = 0;
/// QueryInformation.id, of the generic class: what an entity is, one of `IF_MIB`,
/// `AT_ARP`, `AT_NULL`, `CL_NL_IP`.
pub const ENTITY_TYPE_ID: u32 = 1;
/// QueryInformation.id, of the class of a protocol. Of an `IF_ENTITY`, an
/// [`InterfaceEntry`](crate::mib::InterfaceEntry); of a `CL_NL_ENTITY`, an
/// [`IpStatistics`](crate::mib::IpStatistics); of an `AT_ENTITY`, 0 and the
/// index of its interface.
pub const MIB_STATS_ID: u32 = 1;
/// The same. Of a `CL_NL_ENTITY`, each [`RouteEntry`](crate::mib::RouteEntry) of
/// its interface, and SetInformation.id sets one; of an `AT_ENTITY`, each
/// [`NeighbourEntry`](crate::mib::NeighbourEntry) that it knows.
pub const IP_MIB_ARPTABLE_ENTRY_ID: u32 = 0x101;
/// The same. Of a `CL_NL_ENTITY`, each [`AddressEntry`](crate::mib::AddressEntry)
/// of its interface.
pub const IP_MIB_ADDRTABLE_ENTRY_ID: u32 = 0x102;
/// QueryInformation.entity, of the generic class.
pub const GENERIC_ENTITY: u32 = 0;
/// An entity: an interface.
pub const IF_ENTITY: u32 = 0x200;
/// An entity: what finds the station of an address, on an interface.
pub const AT_ENTITY: u32 = 0x280;
/// An entity: a network layer without connections, on an interface.
pub const CL_NL_ENTITY: u32 = 0x301;
/// An entity: a transport with connections.
pub const CO_TL_ENTITY: u32 = 0x400;
/// An entity: a transport without connections.
pub const CL_TL_ENTITY: u32 = 0x401;

/// What an `IF_ENTITY` is: one that tells its state.
pub const IF_MIB: u32 = 0x202;
/// What an `AT_ENTITY` is: ARP.
pub const AT_ARP: u32 = 0x280;
/// What an `AT_ENTITY` is: nothing, for the loopback has no station.
pub const AT_NULL: u32 = 0x282;
/// What a `CL_NL_ENTITY` is: IP.
pub const CL_NL_IP: u32 = 0x303;

/// TDIEntityID: an entity, and its number among those of its kind.
pub fn entity(kind: u32, instance: u32) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&kind.to_le_bytes());
    bytes[4..].copy_from_slice(&instance.to_le_bytes());
    bytes
}

fn get16(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..)?.first_chunk().map(|bytes| u16::from_le_bytes(*bytes))
}

fn get32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk().map(|bytes| u32::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 2), 0x1234);

    #[test]
    fn an_address_is_in_the_order_of_the_network() {
        let bytes = TransportAddress::of(END);
        assert_eq!(bytes[..14], [1, 0, 0, 0, 14, 0, 2, 0, 0x12, 0x34, 10, 0, 2, 2]);
        assert_eq!(bytes[14..], [0; 8]);
        assert_eq!(TransportAddress::parse(&bytes), Some(TransportAddress::Ip(END)));
        assert_eq!(sockaddr(END)[..8], [2, 0, 0x12, 0x34, 10, 0, 2, 2]);
        let info = address_info(END);
        assert_eq!((info.len(), &info[..4], &info[4..]), (26, &[1, 0, 0, 0][..], &bytes[..]));
    }

    #[test]
    fn an_address_that_is_cut_or_absent_is_none() {
        let bytes = TransportAddress::of(END);
        for length in 0..bytes.len() {
            assert_eq!(TransportAddress::parse(&bytes[..length]), None, "{length} bytes");
        }
        // Its own length: the port and the address at least, and no more than
        // there is.
        for (length, there) in [(0, false), (5, false), (6, true), (14, true), (15, false), (255, false)] {
            let mut bytes = bytes;
            bytes[4] = length;
            assert_eq!(TransportAddress::parse(&bytes).is_some(), there, "a length of {length}");
        }
        let mut none = bytes;
        none[0] = 0;
        assert_eq!(TransportAddress::parse(&none), None);
        let mut other = bytes;
        other[6] = 23;
        assert_eq!(TransportAddress::parse(&other), Some(TransportAddress::Other(23)));
    }

    #[test]
    fn the_controls_of_tcp_are_those_of_the_libraries() {
        assert_eq!(IOCTL_TCP_QUERY_INFORMATION_EX, 0x0012_0003);
        assert_eq!(IOCTL_TCP_SET_INFORMATION_EX, 0x0012_8004);
        assert_eq!((IOCTL_SET_IP_ADDRESS, IOCTL_DELETE_IP_ADDRESS), (0x0012_8038, 0x0012_8040));
        let mut bytes = [0; 36];
        bytes[8..12].copy_from_slice(&INFO_CLASS_GENERIC.to_le_bytes());
        bytes[12..16].copy_from_slice(&INFO_TYPE_PROVIDER.to_le_bytes());
        bytes[32] = 9;
        let query = QueryInformation::parse(&bytes).unwrap();
        assert_eq!((query.class, query.kind, query.id), (INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_LIST_ID));
        assert_eq!((query.entity, query.context), (GENERIC_ENTITY, [0, 0, 0, 9]));
        assert_eq!(QueryInformation::parse(&bytes[..35]), None);
        assert_eq!(entity(CL_TL_ENTITY, 3), [1, 4, 0, 0, 3, 0, 0, 0]);
    }

    #[test]
    fn a_value_to_set_is_whole_or_refused() {
        // The words 1 to 5, the size of the value, then more than the value.
        let mut bytes = [0; 32];
        (0..5).for_each(|at| bytes[4 * at] = at as u8 + 1);
        bytes[20] = 4;
        bytes[24..].copy_from_slice(b"valuable");
        let set = SetInformation { entity: 1, instance: 2, class: 3, kind: 4, id: 5, value: b"valu" };
        assert_eq!(SetInformation::parse(&bytes), Some(set));
        assert_eq!(SetInformation::parse(&bytes[..28]), Some(set));
        for length in 0..28 {
            assert_eq!(SetInformation::parse(&bytes[..length]), None, "{length} bytes");
        }
        bytes[20..24].fill(0xFF);
        assert_eq!(SetInformation::parse(&bytes), None);
        bytes[20..24].fill(0);
        assert_eq!(SetInformation::parse(&bytes[..24]).map(|set| set.value), Some(&[][..]));
    }
}
