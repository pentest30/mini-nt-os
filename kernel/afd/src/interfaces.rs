//! What `iphlpapi` asks `\Device\Tcp` about the interfaces of the computer: the
//! loopback and the card, their state, their address, the routes; and what it sets
//! of the card, for the DHCP service: its address and its gateway.
//!
//! An interface has the same number everywhere: its index, that of its entities,
//! and its rank in the list of the entities, by which `iphlpapi` finds the IP of
//! the interface that a route names. The loopback has 0, for the DHCP service takes
//! the context 0 of an address for none.
//!
//! **What is said and what is.** The counters of IP are at 0.
//!
//! **The neighbours** (GetIpNetTable, `arp -a`) are those that the card heard,
//! told as long as it keeps its address (`net::Stack::neighbours`). ReactOS's
//! `iphlpapi` reads 24 bytes too far when there is none, which can end a program
//! (`docs/compat/m9-reseau.md`): a card with a gateway has one at once, unless it
//! is not there.
//!
//! Pas encore : d'autres routes que celle de la passerelle, les tables de
//! connexions (`netstat`), SendARP (`\Device\Ip`).

use alloc::vec::Vec;
use core::iter;

use abi::mib::*;
use abi::ntstatus::{
    NtStatus, STATUS_DEVICE_DOES_NOT_EXIST, STATUS_DUPLICATE_OBJECTID, STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED, STATUS_UNSUCCESSFUL,
};
use abi::tdi::*;
use net::{Ipv4Addr, Stack, MAXIMUM_FRAME};

/// The index of the loopback, and that of the card.
const LOOPBACK: u32 = 0;
const CARD: u32 = 1;
/// The entities of an interface, in the order of the list.
const ENTITIES: [u32; 3] = [IF_ENTITY, AT_ENTITY, CL_NL_ENTITY];
/// The longest datagram of IP on Ethernet: a frame without its header. The
/// loopback takes no longer.
const LONGEST: u32 = MAXIMUM_FRAME as u32 - 14;
/// The time to live of what Mino sends.
const TIME_TO_LIVE: u32 = 64;
/// The name of the loopback, as ReactOS gives it.
const LOOPBACK_NAME: &str = "Loopback";

/// The interfaces of a computer, whose card is known by `name`.
pub(crate) struct Interfaces<'a> {
    pub(crate) stack: &'a mut Stack,
    pub(crate) name: &'a str,
}

impl Interfaces<'_> {
    /// How many there are: the loopback, and the card if the computer has one.
    fn count(&self) -> u32 {
        if self.stack.card().is_some() {
            CARD + 1
        } else {
            LOOPBACK + 1
        }
    }

    /// Their entities, those of an interface together.
    pub(crate) fn entities(&self) -> impl Iterator<Item = [u8; 8]> {
        (0..self.count()).flat_map(|index| ENTITIES.map(|kind| entity(kind, index)))
    }

    /// The answer to `query`, about one of their entities. `None` if it is not one
    /// that Mino knows how to answer.
    pub(crate) fn query(&self, query: &QueryInformation) -> Option<Result<Vec<u8>, NtStatus>> {
        let index = query.instance;
        let answer = match (query.class, query.kind, query.id, query.entity) {
            (INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_TYPE_ID, entity) => {
                let kind = match entity {
                    IF_ENTITY => IF_MIB,
                    AT_ENTITY if index == LOOPBACK => AT_NULL,
                    AT_ENTITY => AT_ARP,
                    CL_NL_ENTITY => CL_NL_IP,
                    _ => return None,
                };
                kind.to_le_bytes().to_vec()
            }
            (INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, id, entity) => match (entity, id) {
                (IF_ENTITY, MIB_STATS_ID) => self.state(index),
                (AT_ENTITY, MIB_STATS_ID) => [0, index].iter().flat_map(|word| word.to_le_bytes()).collect(),
                (AT_ENTITY, IP_MIB_ARPTABLE_ENTRY_ID) => {
                    self.neighbours(index).flat_map(|neighbour| neighbour.as_bytes().to_vec()).collect()
                }
                (CL_NL_ENTITY, MIB_STATS_ID) => self.statistics(index).as_bytes().to_vec(),
                (CL_NL_ENTITY, IP_MIB_ADDRTABLE_ENTRY_ID) => self.address(index).as_bytes().to_vec(),
                (CL_NL_ENTITY, IP_MIB_ARPTABLE_ENTRY_ID) => {
                    self.routes(index).flat_map(|route| route.as_bytes().to_vec()).collect()
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(if index < self.count() { Ok(answer) } else { Err(STATUS_INVALID_PARAMETER) })
    }

    /// The state of an interface, then its name.
    fn state(&self, index: u32) -> Vec<u8> {
        let (mut entry, name) = match self.stack.card().filter(|_| index == CARD) {
            None => {
                let speed = 10_000_000;
                (InterfaceEntry { index, kind: MIB_IF_TYPE_LOOPBACK, speed, ..Default::default() }, LOOPBACK_NAME)
            }
            Some(card) => {
                let counters = |traffic: net::Traffic| InterfaceCounters {
                    bytes: traffic.bytes as u32,
                    unicast: traffic.frames as u32,
                    ..Default::default()
                };
                let mut address = [0; 8];
                address[..card.address.len()].copy_from_slice(&card.address);
                let entry = InterfaceEntry {
                    index,
                    kind: MIB_IF_TYPE_ETHERNET,
                    speed: card.speed.unwrap_or(0).min(u32::MAX.into()) as u32,
                    address_length: card.address.len() as u32,
                    address,
                    received: counters(card.received),
                    sent: counters(card.sent),
                    ..Default::default()
                };
                (entry, self.name)
            }
        };
        let is_out = index == CARD && entry.speed == 0;
        entry.mtu = LONGEST;
        entry.admin_status = MIB_IF_ADMIN_STATUS_UP;
        entry.operational_status =
            if is_out { MIB_IF_OPER_STATUS_DISCONNECTED } else { MIB_IF_OPER_STATUS_OPERATIONAL };
        entry.name_length = name.len() as u32;
        [entry.as_bytes(), name.as_bytes(), &[0]].concat()
    }

    fn statistics(&self, index: u32) -> IpStatistics {
        IpStatistics {
            forwarding: MIB_IP_NOT_FORWARDING,
            time_to_live: TIME_TO_LIVE,
            interfaces: self.count(),
            addresses: 1,
            routes: self.routes(index).count() as u32,
            ..Default::default()
        }
    }

    /// The address of an interface, and the bits of its network.
    fn network(&self, index: u32) -> Option<(Ipv4Addr, u8)> {
        if index == LOOPBACK {
            Some((Ipv4Addr::LOCALHOST, 8))
        } else {
            self.stack.network()
        }
    }

    /// The entry of an interface, with or without an address.
    fn address(&self, index: u32) -> AddressEntry {
        let Some((address, prefix)) = self.network(index) else {
            return AddressEntry { index, reassembly: LONGEST, ..Default::default() };
        };
        let mask = mask(prefix);
        AddressEntry {
            address: address.octets(),
            index,
            mask: mask.octets(),
            broadcast: (address | !mask).octets(),
            reassembly: LONGEST,
            context: index as u16,
            reserved: 0,
        }
    }

    /// The neighbours of an interface: the loopback has none.
    fn neighbours(&self, index: u32) -> impl Iterator<Item = NeighbourEntry> + '_ {
        let heard = (index == CARD).then(|| self.stack.neighbours()).into_iter().flatten();
        heard.map(move |(address, station)| {
            let mut entry = NeighbourEntry {
                index,
                station_length: station.len() as u32,
                address: address.octets(),
                kind: MIB_IPNET_TYPE_DYNAMIC,
                ..Default::default()
            };
            entry.station[..station.len()].copy_from_slice(&station);
            entry
        })
    }

    /// The network of an interface, then what goes by the gateway.
    fn routes(&self, index: u32) -> impl Iterator<Item = RouteEntry> {
        let route = move |destination: Ipv4Addr, mask: Ipv4Addr, gateway: Ipv4Addr, kind| RouteEntry {
            destination: destination.octets(),
            index,
            metrics: [1, u32::MAX, u32::MAX, u32::MAX],
            gateway: gateway.octets(),
            kind,
            protocol: IP_ROUTE_PROTOCOL_SET,
            age: 0,
            mask: mask.octets(),
            metric5: u32::MAX,
            info: 0,
        };
        let own = self.network(index).map(|(address, prefix)| {
            let mask = mask(prefix);
            route(address & mask, mask, address, IP_ROUTE_TYPE_ADD)
        });
        let gateway = self.stack.gateway().filter(|_| index == CARD);
        let everywhere = Ipv4Addr::UNSPECIFIED;
        let rest = gateway.map(|gateway| route(everywhere, everywhere, gateway, IP_ROUTE_TYPE_INDIRECT));
        iter::chain(own, rest)
    }

    /// Gives its address to the card; the context of the address.
    pub(crate) fn set_address(&mut self, set: SetAddress) -> Result<u32, NtStatus> {
        if self.stack.owns(set.address) {
            return Err(STATUS_DUPLICATE_OBJECTID);
        }
        if set.index != CARD || self.stack.card().is_none() {
            return Err(STATUS_DEVICE_DOES_NOT_EXIST);
        }
        let prefix = set.mask.to_bits().leading_ones() as u8;
        if mask(prefix) != set.mask {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.stack.set_address(set.address, prefix, None).map_err(|_| STATUS_INVALID_PARAMETER)?;
        Ok(CARD)
    }

    /// Takes away the address of this context, at `now`.
    pub(crate) fn delete_address(&mut self, context: u16, now: u64) -> Result<(), NtStatus> {
        if u32::from(context) != CARD || self.stack.card().is_none() {
            return Err(STATUS_UNSUCCESSFUL);
        }
        self.stack.remove_address(now);
        Ok(())
    }

    /// Adds a route of the interface `index`, or takes it away: the gateway, or a
    /// network that is there as long as its address is.
    pub(crate) fn set_route(&mut self, index: u32, value: &[u8]) -> Result<(), NtStatus> {
        let route = RouteEntry::parse(value).ok_or(STATUS_INVALID_PARAMETER)?;
        if index != CARD || self.stack.card().is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let everywhere = route.destination == [0; 4];
        let gateway = Ipv4Addr::from(route.gateway);
        match route.kind {
            IP_ROUTE_TYPE_ADD if everywhere && route.mask == [0; 4] => {
                self.stack.set_gateway(Some(gateway)).map_err(|_| STATUS_INVALID_PARAMETER)
            }
            // The mask of a route to take away says nothing.
            IP_ROUTE_TYPE_DELETE if everywhere && self.stack.gateway() == Some(gateway) => {
                self.stack.set_gateway(None).map_err(|_| STATUS_INVALID_PARAMETER)
            }
            IP_ROUTE_TYPE_DELETE if everywhere => Err(STATUS_INVALID_PARAMETER),
            IP_ROUTE_TYPE_ADD | IP_ROUTE_TYPE_DELETE => Err(STATUS_NOT_IMPLEMENTED),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }
}

/// The mask of a network of `prefix` bits.
fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from_bits(u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0))
}
