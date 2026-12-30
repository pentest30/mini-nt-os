//! What `iphlpapi` reads and changes of the interfaces, of their addresses and of
//! the routes, by `\Device\Tcp` (CLAUDE.md, rule 5; `sdk/include/psdk/tcpioctl.h`
//! and `drivers/network/tcpip/include/info.h` of the pinned ReactOS, 0.4.16; the
//! controls and the identifiers are in [`crate::tdi`]). Layouts are checked at
//! compile time.
//!
//! An IPv4 address is in the order of the network, as `octets` gives it.

use core::mem::{offset_of, size_of};
use core::net::Ipv4Addr;

/// IFEntry, which a MIB_IFROW ends with: an interface. The bytes of its name
/// (if_descr) follow, then a nul.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceEntry {
    pub index: u32,
    /// `MIB_IF_TYPE_*`.
    pub kind: u32,
    /// The longest datagram.
    pub mtu: u32,
    /// In bits a second.
    pub speed: u32,
    /// The bytes of `address` that count.
    pub address_length: u32,
    pub address: [u8; 8],
    /// `MIB_IF_ADMIN_STATUS_UP`.
    pub admin_status: u32,
    /// `MIB_IF_OPER_STATUS_*`.
    pub operational_status: u32,
    pub last_change: u32,
    pub received: InterfaceCounters,
    /// Of a protocol that is not there.
    pub received_unknown: u32,
    pub sent: InterfaceCounters,
    /// The frames that wait to be sent.
    pub sending: u32,
    /// The bytes of the name, without the nul.
    pub name_length: u32,
}

/// What an interface counts in one direction; each goes back to 0 past `u32::MAX`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub bytes: u32,
    /// Frames for one machine, or all of them when they are not told apart.
    pub unicast: u32,
    pub others: u32,
    pub discarded: u32,
    pub errors: u32,
}

const _: () = {
    assert!(size_of::<InterfaceCounters>() == 20);
    assert!(size_of::<InterfaceEntry>() == 92);
    assert!(offset_of!(InterfaceEntry, address) == 20);
    assert!(offset_of!(InterfaceEntry, admin_status) == 28);
    assert!(offset_of!(InterfaceEntry, received) == 40);
    assert!(offset_of!(InterfaceEntry, received_unknown) == 60);
    assert!(offset_of!(InterfaceEntry, sent) == 64);
    assert!(offset_of!(InterfaceEntry, name_length) == 88);
};

pub const MIB_IF_TYPE_ETHERNET: u32 = 6;
pub const MIB_IF_TYPE_LOOPBACK: u32 = 24;
pub const MIB_IF_ADMIN_STATUS_UP: u32 = 1;
/// Its cable is out.
pub const MIB_IF_OPER_STATUS_DISCONNECTED: u32 = 2;
pub const MIB_IF_OPER_STATUS_OPERATIONAL: u32 = 5;

/// IPSNMPInfo, a MIB_IPSTATS: what IP counts, and what there is.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpStatistics {
    /// `MIB_IP_NOT_FORWARDING`.
    pub forwarding: u32,
    pub time_to_live: u32,
    /// From ipsi_inreceives to ipsi_fragcreates.
    pub counters: [u32; 18],
    pub interfaces: u32,
    pub addresses: u32,
    pub routes: u32,
}

const _: () = {
    assert!(size_of::<IpStatistics>() == 92);
    assert!(offset_of!(IpStatistics, interfaces) == 80);
};

/// What is not for the computer goes no further.
pub const MIB_IP_NOT_FORWARDING: u32 = 2;

/// IPAddrEntry, a MIB_IPADDRROW: the address of an interface, 0.0.0.0 without one.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressEntry {
    pub address: [u8; 4],
    /// The interface.
    pub index: u32,
    pub mask: [u8; 4],
    pub broadcast: [u8; 4],
    /// The longest datagram that comes whole.
    pub reassembly: u32,
    /// What takes the address away (IOCTL_DELETE_IP_ADDRESS).
    pub context: u16,
    pub reserved: u16,
}

const _: () = {
    assert!(size_of::<AddressEntry>() == 24);
    assert!(offset_of!(AddressEntry, context) == 20);
};

/// IPRouteEntry: by where a network is reached.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteEntry {
    pub destination: [u8; 4],
    /// The interface.
    pub index: u32,
    /// -1 for what is not used.
    pub metrics: [u32; 4],
    /// The machine that passes on, or the interface's own address.
    pub gateway: [u8; 4],
    /// `IP_ROUTE_TYPE_*`.
    pub kind: u32,
    pub protocol: u32,
    pub age: u32,
    pub mask: [u8; 4],
    pub metric5: u32,
    pub info: u32,
}

const _: () = {
    assert!(size_of::<RouteEntry>() == 52);
    assert!(offset_of!(RouteEntry, gateway) == 24);
    assert!(offset_of!(RouteEntry, mask) == 40);
};

/// IPArpEntry, a MIB_IPNETROW: the station of a neighbour.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NeighbourEntry {
    /// The interface.
    pub index: u32,
    pub station_length: u32,
    pub station: [u8; 8],
    pub address: [u8; 4],
    /// `MIB_IPNET_TYPE_*`.
    pub kind: u32,
}

const _: () = {
    assert!(size_of::<NeighbourEntry>() == 24);
    assert!(offset_of!(NeighbourEntry, address) == 16);
};

/// NeighbourEntry.kind: learned from the network.
pub const MIB_IPNET_TYPE_DYNAMIC: u32 = 3;

/// RouteEntry.kind, to set one: take it away. MIB_IPROUTE_TYPE_INVALID.
pub const IP_ROUTE_TYPE_DELETE: u32 = 2;
/// Set it. Read, a network that the interface is on: MIB_IPROUTE_TYPE_DIRECT.
pub const IP_ROUTE_TYPE_ADD: u32 = 3;
/// Read, a network that a gateway passes to: MIB_IPROUTE_TYPE_INDIRECT.
pub const IP_ROUTE_TYPE_INDIRECT: u32 = 4;
/// RouteEntry.protocol: set by a program (MIB_IPPROTO_NETMGMT).
pub const IP_ROUTE_PROTOCOL_SET: u32 = 3;

impl RouteEntry {
    /// `None` if `bytes` is shorter; what is after is not looked at.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..size_of::<Self>())?;
        let word = |at: usize| u32::from_le_bytes(octets(bytes, at));
        Some(Self {
            destination: octets(bytes, 0),
            index: word(1),
            metrics: [word(2), word(3), word(4), word(5)],
            gateway: octets(bytes, 6),
            kind: word(7),
            protocol: word(8),
            age: word(9),
            mask: octets(bytes, 10),
            metric5: word(11),
            info: word(12),
        })
    }
}

/// `as_bytes` for records of integers whose sizes, checked above, leave no
/// padding.
macro_rules! as_bytes {
    ($($record:ty),*) => {$(
        impl $record {
            /// Its bytes, as they go to user mode.
            pub fn as_bytes(&self) -> &[u8] {
                // SAFETY: a `#[repr(C)]` record of integers without padding
                // (its size is checked above): every byte is initialised.
                unsafe { core::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
            }
        }
    )*};
}

as_bytes!(InterfaceEntry, IpStatistics, AddressEntry, RouteEntry, NeighbourEntry);

/// IP_SET_DATA: the address that an interface gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetAddress {
    /// The interface.
    pub index: u32,
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl SetAddress {
    pub const BYTES: usize = 12;

    /// `None` if `bytes` is shorter; what is after is not looked at.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..Self::BYTES)?;
        Some(Self {
            index: u32::from_le_bytes(octets(bytes, 0)),
            address: octets(bytes, 1).into(),
            mask: octets(bytes, 2).into(),
        })
    }
}

/// The word `at` of `bytes`, which has it.
fn octets(bytes: &[u8], at: usize) -> [u8; 4] {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[4 * at..][..4]);
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_is_read_as_it_is_written() {
        let route = RouteEntry {
            destination: [192, 0, 2, 0],
            index: 1,
            metrics: [2, 3, 4, 5],
            gateway: [10, 0, 2, 2],
            kind: IP_ROUTE_TYPE_ADD,
            protocol: IP_ROUTE_PROTOCOL_SET,
            age: 6,
            mask: [255, 255, 255, 0],
            metric5: 7,
            info: 8,
        };
        let bytes = route.as_bytes();
        assert_eq!(bytes[..8], [192, 0, 2, 0, 1, 0, 0, 0]);
        assert_eq!((&bytes[24..28], &bytes[40..44]), (&[10, 0, 2, 2][..], &[255, 255, 255, 0][..]));
        assert_eq!(RouteEntry::parse(bytes), Some(route));
        assert_eq!(RouteEntry::parse(&bytes[..51]), None);
        assert_eq!(RouteEntry::parse(&[bytes, &[0xFF]].concat()), Some(route));
    }

    #[test]
    fn an_address_to_set_is_whole() {
        let bytes = [1, 0, 0, 0, 10, 0, 2, 15, 255, 255, 255, 0, 9];
        let set = SetAddress { index: 1, address: [10, 0, 2, 15].into(), mask: [255, 255, 255, 0].into() };
        assert_eq!(SetAddress::parse(&bytes), Some(set));
        assert_eq!(SetAddress::parse(&bytes[..11]), None);
    }
}
