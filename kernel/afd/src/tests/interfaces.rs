//! `\Device\Tcp` as `iphlpapi` asks it: the interfaces, their addresses, the
//! routes, and what the DHCP service sets.

use super::*;
use crate::Tcp;
use abi::mib::*;
use abi::tdi::*;
use net::Ipv4Addr;

const MINE: [u8; 4] = [10, 0, 2, 15];
const MASK: [u8; 4] = [255, 255, 255, 0];
const GATEWAY: [u8; 4] = [10, 0, 2, 2];

/// `\Device\Tcp` of a machine with a card, that has no address.
fn tcp() -> (Arc<dyn DeviceControl>, Arc<Sockets>) {
    let stack = net::Stack::new(Some(Box::new(Deserted)), 1, 0);
    let sockets = Sockets::new(stack, 1, || NOW.get(), || WOKEN.set(WOKEN.get() + 1));
    (Tcp { sockets: sockets.clone(), card: CARD }.create("").unwrap(), sockets)
}

fn query(file: &dyn DeviceControl, words: [u32; 5], room: usize) -> Result<Completed, NtStatus> {
    let query: Vec<u8> = words.iter().chain(&[0; 4]).flat_map(|word| word.to_le_bytes()).collect();
    ask(file, IOCTL_TCP_QUERY_INFORMATION_EX, &query, &vec![0; room])
}

/// What a protocol says of `entity`, asked as `tdiGetSetOfThings` does: its size,
/// then the whole.
fn told(file: &dyn DeviceControl, entity: (u32, u32), id: u32) -> Vec<u8> {
    let words = [entity.0, entity.1, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, id];
    let size = query(file, words, 0).unwrap();
    let whole = query(file, words, size.information as usize).unwrap();
    assert_eq!((size.data.len(), whole.information as usize), (0, whole.data.len()));
    whole.data
}

fn set_address(file: &dyn DeviceControl, index: u8, address: [u8; 4], mask: [u8; 4]) -> Result<u32, NtStatus> {
    let set = [[index, 0, 0, 0], address, mask].concat();
    ask(file, IOCTL_SET_IP_ADDRESS, &set, &set).map(|completed| completed.information)
}

/// A route of the card, by its fields.
fn set_route(
    file: &dyn DeviceControl,
    instance: u32,
    kind: u32,
    [destination, mask, gateway]: [[u8; 4]; 3],
) -> Result<Completed, NtStatus> {
    let route = RouteEntry { destination, mask, gateway, kind, ..Default::default() };
    let head = [CL_NL_ENTITY, instance, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, IP_MIB_ARPTABLE_ENTRY_ID, 52];
    // As `iphlpapi` gives it, with more than the route.
    let request = [&words(&head)[..], route.as_bytes(), &[0; 4]].concat();
    ask(file, IOCTL_TCP_SET_INFORMATION_EX, &request, &[])
}

fn routes(file: &dyn DeviceControl, instance: u32) -> Vec<(u32, [[u8; 4]; 3])> {
    let bytes = told(file, (CL_NL_ENTITY, instance), IP_MIB_ARPTABLE_ENTRY_ID);
    let routes = bytes.chunks_exact(52).map(|route| RouteEntry::parse(route).unwrap());
    routes.map(|route| (route.index, [route.destination, route.mask, route.gateway])).collect()
}

#[test]
fn each_interface_tells_what_it_is() {
    let (tcp, _) = tcp();
    let list = query(&*tcp, [0, 0, INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_LIST_ID], 64).unwrap().data;
    let entities =
        [(IF_ENTITY, 0), (AT_ENTITY, 0), (CL_NL_ENTITY, 0), (IF_ENTITY, 1), (AT_ENTITY, 1), (CL_NL_ENTITY, 1)];
    assert_eq!(list, entities.map(|(kind, instance)| entity(kind, instance)).concat());
    let kinds = entities.map(|(kind, instance)| {
        let words = [kind, instance, INFO_CLASS_GENERIC, INFO_TYPE_PROVIDER, ENTITY_TYPE_ID];
        u32::from_le_bytes(query(&*tcp, words, 4).unwrap().data.try_into().unwrap())
    });
    assert_eq!(kinds, [IF_MIB, AT_NULL, CL_NL_IP, IF_MIB, AT_ARP, CL_NL_IP]);

    let card = told(&*tcp, (IF_ENTITY, 1), MIB_STATS_ID);
    let word = |at: usize| u32::from_le_bytes(card[at..][..4].try_into().unwrap());
    assert_eq!([0, 4, 8, 12, 16].map(word), [1, MIB_IF_TYPE_ETHERNET, 1500, 1_000_000_000, 6]);
    assert_eq!(card[20..28], [0x52, 0x54, 0, 0, 0, 1, 0, 0]);
    assert_eq!([28, 32].map(word), [MIB_IF_ADMIN_STATUS_UP, MIB_IF_OPER_STATUS_OPERATIONAL]);
    assert_eq!((word(88), &card[92..]), (38, &[CARD.as_bytes(), &[0]].concat()[..]));
    let loopback = told(&*tcp, (IF_ENTITY, 0), MIB_STATS_ID);
    assert_eq!((loopback[4], loopback[16], loopback[32]), (24, 0, 5));
    assert_eq!(&loopback[92..], b"Loopback\0");

    assert_eq!(told(&*tcp, (AT_ENTITY, 1), MIB_STATS_ID), [0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(told(&*tcp, (AT_ENTITY, 1), IP_MIB_ARPTABLE_ENTRY_ID), [], "nobody was heard");
}

#[test]
fn the_card_tells_the_neighbours_that_it_heard() {
    let ([one, two], _) = cabled();
    let to = std::net::SocketAddrV4::new(MACHINES[1], 7);
    one.with_stack(|stack| {
        let port = stack.open_udp(None, 7000, 1000).unwrap();
        let from = std::net::SocketAddrV4::new(MACHINES[0], 7000);
        stack.send_udp(&port, from, to, b"who are you".to_vec(), NOW.get()).unwrap();
    });
    for _ in 0..4 {
        for sockets in [&one, &two] {
            sockets.with_stack(|stack| stack.poll(NOW.get()));
        }
    }
    let tcp = Tcp { sockets: one, card: CARD }.create("").unwrap();
    let neighbour = NeighbourEntry {
        index: 1,
        station_length: 6,
        station: [0x52, 0x54, 0, 0, 0, 1, 0, 0],
        address: MACHINES[1].octets(),
        kind: MIB_IPNET_TYPE_DYNAMIC,
    };
    assert_eq!(told(&*tcp, (AT_ENTITY, 1), IP_MIB_ARPTABLE_ENTRY_ID), neighbour.as_bytes());
    assert_eq!(told(&*tcp, (AT_ENTITY, 0), IP_MIB_ARPTABLE_ENTRY_ID), [], "the loopback has no station");
}

#[test]
fn what_is_not_there_is_refused() {
    let (tcp, _) = tcp();
    for (kind, id) in [(IF_ENTITY, 1), (AT_ENTITY, 1), (CL_NL_ENTITY, 1), (CL_NL_ENTITY, 0x101), (CL_NL_ENTITY, 0x102)]
    {
        let words = |instance| [kind, instance, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, id];
        assert_eq!(query(&*tcp, words(2), 999), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(query(&*tcp, words(u32::MAX), 0), Err(STATUS_INVALID_PARAMETER));
    }
    let unknown = [IF_ENTITY, 1, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, 0x102];
    assert_eq!(query(&*tcp, unknown, 0), Err(STATUS_NOT_IMPLEMENTED));

    let alone = Tcp { sockets: sockets(), card: CARD }.create("").unwrap();
    let card = [IF_ENTITY, 1, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, MIB_STATS_ID];
    assert_eq!(query(&*alone, card, 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set_address(&*alone, 1, MINE, MASK), Err(STATUS_DEVICE_DOES_NOT_EXIST));
    assert_eq!(ask(&*alone, IOCTL_DELETE_IP_ADDRESS, &[1, 0], &[]), Err(STATUS_UNSUCCESSFUL));
}

/// AddIPAddress, CreateIpForwardEntry, then DeleteIPAddress.
#[test]
fn the_card_gets_its_address_and_its_gateway() {
    let (tcp, sockets) = tcp();
    let address = |index: u32| told(&*tcp, (CL_NL_ENTITY, index), IP_MIB_ADDRTABLE_ENTRY_ID);
    let entry = |address, mask, broadcast, index, context| {
        AddressEntry { address, mask, broadcast, index, context, reassembly: 1500, reserved: 0 }.as_bytes().to_vec()
    };
    let loopback = (0, [[127, 0, 0, 0], [255, 0, 0, 0], [127, 0, 0, 1]]);
    assert_eq!(address(0), entry([127, 0, 0, 1], [255, 0, 0, 0], [127, 255, 255, 255], 0, 0));
    assert_eq!(address(1), entry([0; 4], [0; 4], [0; 4], 1, 0), "none yet, and an entry all the same");
    assert_eq!((routes(&*tcp, 0), routes(&*tcp, 1)), (vec![loopback], vec![]));

    let woken = WOKEN.get();
    assert_eq!(set_address(&*tcp, 1, MINE, MASK), Ok(1));
    assert_eq!(WOKEN.get(), woken + 1, "the stack has to tell itself its address");
    assert_eq!(address(1), entry(MINE, MASK, [10, 0, 2, 255], 1, 1));
    let network = (1, [[10, 0, 2, 0], MASK, MINE]);
    let everywhere = [[0; 4], [0; 4], GATEWAY];
    assert_eq!(routes(&*tcp, 1), [network]);
    let done = Ok(Completed::status(STATUS_SUCCESS, 0));
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_ADD, everywhere), done);
    assert_eq!(routes(&*tcp, 1), [network, (1, everywhere)]);
    let statistics = told(&*tcp, (CL_NL_ENTITY, 1), MIB_STATS_ID);
    assert_eq!((statistics.len(), statistics[0], statistics[4]), (92, 2, 64));
    assert_eq!([80, 84, 88].map(|at: usize| statistics[at]), [2, 1, 2], "interfaces, addresses, routes");
    assert_eq!(sockets.with_stack(|stack| stack.gateway()), Some(GATEWAY.into()));

    // The mask of a route to take away is -1.
    let far = [[0; 4], [0xFF; 4], [10, 0, 2, 3]];
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_DELETE, far), Err(STATUS_INVALID_PARAMETER), "another one");
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_DELETE, [[0; 4], [0xFF; 4], GATEWAY]), done);
    assert_eq!(routes(&*tcp, 1), [network]);

    assert_eq!(ask(&*tcp, IOCTL_DELETE_IP_ADDRESS, &[0, 0], &[]), Err(STATUS_UNSUCCESSFUL), "the loopback's");
    assert_eq!(ask(&*tcp, IOCTL_DELETE_IP_ADDRESS, &[1], &[]), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(ask(&*tcp, IOCTL_DELETE_IP_ADDRESS, &[1, 0], &[]), done);
    assert_eq!(address(1), entry([0; 4], [0; 4], [0; 4], 1, 0));
    assert_eq!(routes(&*tcp, 1), []);
    assert_eq!(ask(&*tcp, IOCTL_DELETE_IP_ADDRESS, &[1, 0], &[]), done, "nothing more to take away, as in ReactOS");
    assert_eq!(set_address(&*tcp, 1, MINE, MASK), Ok(1), "as at each renewal");
}

#[test]
fn an_address_or_a_route_that_cannot_be_is_refused() {
    let (tcp, _) = tcp();
    let everywhere = [[0; 4], [0; 4], GATEWAY];
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_ADD, everywhere), Err(STATUS_INVALID_PARAMETER), "of no network");
    assert_eq!(set_address(&*tcp, 0, MINE, MASK), Err(STATUS_DEVICE_DOES_NOT_EXIST));
    assert_eq!(set_address(&*tcp, 2, MINE, MASK), Err(STATUS_DEVICE_DOES_NOT_EXIST));
    assert_eq!(set_address(&*tcp, 1, [127, 0, 0, 1], MASK), Err(STATUS_DUPLICATE_OBJECTID));
    for (address, mask) in [
        ([0; 4], MASK),
        (MINE, [0; 4]),
        (MINE, [255, 0, 255, 0]),
        (MINE, [0, 255, 255, 255]),
        ([10, 0, 2, 255], MASK),
        ([224, 0, 0, 1], MASK),
        ([255; 4], [255; 4]),
    ] {
        assert_eq!(set_address(&*tcp, 1, address, mask), Err(STATUS_INVALID_PARAMETER), "{address:?} {mask:?}");
    }
    assert_eq!(ask(&*tcp, IOCTL_SET_IP_ADDRESS, &[0; 11], &[]), Err(STATUS_INVALID_PARAMETER));

    set_address(&*tcp, 1, MINE, MASK).unwrap();
    assert_eq!(set_address(&*tcp, 1, MINE, MASK), Err(STATUS_DUPLICATE_OBJECTID));
    assert_eq!(set_route(&*tcp, 0, IP_ROUTE_TYPE_ADD, everywhere), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(set_route(&*tcp, 1, 9, everywhere), Err(STATUS_INVALID_PARAMETER));
    let outside = [[0; 4], [0; 4], [10, 0, 3, 2]];
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_ADD, outside), Err(STATUS_INVALID_PARAMETER));
    let other = [[192, 0, 2, 0], MASK, GATEWAY];
    assert_eq!(set_route(&*tcp, 1, IP_ROUTE_TYPE_ADD, other), Err(STATUS_NOT_IMPLEMENTED));
    let short = [CL_NL_ENTITY, 1, INFO_CLASS_PROTOCOL, INFO_TYPE_PROVIDER, IP_MIB_ARPTABLE_ENTRY_ID, 4, 0];
    assert_eq!(ask(&*tcp, IOCTL_TCP_SET_INFORMATION_EX, &words(&short), &[]), Err(STATUS_INVALID_PARAMETER));
}

/// The dialogue of a DHCP client, by the sockets: it asks everyone from no
/// address, and hears the answer.
#[test]
fn a_socket_asks_everyone_for_an_address() {
    let ([client, server], _) = cabled();
    client.with_stack(|stack| stack.remove_address(0));
    NOW.set(30_000_000);
    let asks = Caller::udp_at(&client, 68);
    let answers = Caller::udp_at(&server, 67);
    let everyone = |port| end(Ipv4Addr::BROADCAST, port);
    asks.send_to(everyone(67), b"an address?", 0).unwrap();
    settle(&server);
    assert_eq!(answers.receive(), Ok((b"an address?".to_vec(), end(Ipv4Addr::UNSPECIFIED, 68))));
    answers.send_to(everyone(68), b"this one", 0).unwrap();
    settle(&client);
    assert_eq!(asks.receive(), Ok((b"this one".to_vec(), end(MACHINES[1], 67))));
}
