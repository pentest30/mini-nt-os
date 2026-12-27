//! A file of AFD, asked as `msafd` asks it, and with buffers that are not
//! what they should be.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use abi::afd::*;
use abi::ntstatus::*;
use alloc::sync::Arc;
use io_manager::device_file::{Control, DeviceControl, Driver, NoUserMemory};
use io_manager::request::{Completed, Io, Request, Requester};

use crate::endpoint::{EndpointFile, Socket};
use crate::{Afd, Sockets};

mod datagram;
mod interfaces;
mod program;
mod select;
mod stream;

use program::*;

/// The name of the card, for the registry.
const CARD: &str = "{4D494E4F-0000-0000-0000-000000000002}";

/// The sockets of a machine without a card.
fn sockets() -> Arc<Sockets> {
    Sockets::new(net::Stack::new(None, 1, 0), 1, || 0, || {})
}

/// A control file.
fn file() -> EndpointFile {
    EndpointFile::open(&sockets())
}

fn socket_of(file: &EndpointFile) -> Option<Socket> {
    file.with(|endpoint, _| Ok(endpoint.socket.clone())).unwrap()
}

struct Nobody;

impl Requester for Nobody {
    fn thread_id(&self) -> u32 {
        4
    }
    fn abandoned(&self) -> bool {
        false
    }
    fn deliver(&self, _completed: &Completed, _increment: u8) {
        panic!("a control that ends in the call is not delivered");
    }
}

fn ask(file: &dyn DeviceControl, code: u32, input: &[u8], output: &[u8]) -> Result<Completed, NtStatus> {
    let request = Request::new(1, Box::new(Nobody));
    match file.control(&Control { code, input, input_address: 0, output, user: &NoUserMemory }, &request)? {
        Io::Done(completed) => Ok(completed),
        Io::Pending => panic!("the control waits"),
    }
}

/// The attribute that `msafd` gives: flags, group, then the transport's name.
fn attribute(name: &[u8], flags: u32, group: u32, transport: &str) -> Vec<u8> {
    let units: Vec<u8> = transport.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    let mut value: Vec<u8> =
        [flags, group, units.len() as u32 - 2].iter().flat_map(|word| word.to_le_bytes()).collect();
    value.extend(units);
    let mut list = vec![0, 0, 0, 0, 0, name.len() as u8];
    list.extend((value.len() as u16).to_le_bytes());
    list.extend(name);
    list.push(0);
    list.extend(value);
    list
}

fn info(class: u32, value: u64) -> Vec<u8> {
    let mut bytes = vec![0xEE; 24];
    bytes[..4].copy_from_slice(&class.to_le_bytes());
    bytes[8..16].copy_from_slice(&value.to_le_bytes());
    bytes
}

/// The 24 bytes that `msafd` gives, in and out, and what comes back in them.
fn get(file: &dyn DeviceControl, class: u32) -> Result<u64, NtStatus> {
    let asked = info(class, u64::MAX);
    let completed = ask(file, IOCTL_AFD_GET_INFO, &asked, &asked)?;
    assert_eq!((completed.status, completed.information, completed.data.len()), (STATUS_SUCCESS, 0, 24));
    assert_eq!((&completed.data[..8], &completed.data[16..]), (&asked[..8], &asked[16..]), "only the value changes");
    Ok(u64::from_le_bytes(completed.data[8..16].try_into().unwrap()))
}

fn set(file: &dyn DeviceControl, class: u32, value: u64) -> Result<Completed, NtStatus> {
    ask(file, IOCTL_AFD_SET_INFO, &info(class, value), &[])
}

#[test]
fn an_attribute_makes_a_socket_of_the_file() {
    let file = file();
    assert_eq!(socket_of(&file), None, "a control file");
    file.set_extended_attributes(&attribute(OPEN_PACKET, 0x11, 7, r"\Device\Udp")).unwrap();
    let socket = socket_of(&file).unwrap();
    assert_eq!((socket.flags, socket.group, &*socket.transport), (0x11, 7, r"\Device\Udp"));
    assert_eq!(get(&file, AFD_INFO_GROUP_ID_TYPE), Ok(7));
}

#[test]
fn an_attribute_that_describes_no_socket_is_refused() {
    let file = file();
    let other = attribute(b"SomethingElse", 0x11, 0, r"\Device\Udp");
    let mut long = attribute(OPEN_PACKET, 0x11, 0, r"\Device\Udp");
    // The length of the transport's name: past the value.
    long[8 + 15 + 1 + 8] = 200;
    let mut lone_surrogate = attribute(OPEN_PACKET, 0x11, 0, "x");
    lone_surrogate[8 + 15 + 1 + 12 + 1] = 0xD8;
    for list in [&other[..], &long, &lone_surrogate, &[]] {
        assert_eq!(file.set_extended_attributes(list), Err(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(socket_of(&file), None);
}

#[test]
fn the_values_of_a_socket_are_kept_each_in_its_type() {
    let file = file();
    // A BOOLEAN changes one byte of the value, a ULONG four.
    assert_eq!(get(&file, AFD_INFO_BLOCKING_MODE), Ok(0xFFFF_FFFF_FFFF_FF00));
    assert_eq!(get(&file, AFD_INFO_RECEIVE_WINDOW_SIZE), Ok(0xFFFF_FFFF_0000_2000));
    assert_eq!(get(&file, AFD_INFO_SEND_WINDOW_SIZE), Ok(0xFFFF_FFFF_0000_2000));
    assert_eq!(get(&file, AFD_INFO_RECEIVE_CONTENT_SIZE), Ok(0xFFFF_FFFF_0000_0000));
    assert_eq!(get(&file, AFD_INFO_SENDS_IN_PROGRESS), Ok(0xFFFF_FFFF_0000_0000));
    assert_eq!(get(&file, AFD_INFO_GROUP_ID_TYPE), Ok(0));

    set(&file, AFD_INFO_BLOCKING_MODE, 0xEEEE_EE01).unwrap();
    set(&file, AFD_INFO_RECEIVE_WINDOW_SIZE, 0xEEEE_EEEE_0000_4000).unwrap();
    set(&file, AFD_INFO_SEND_WINDOW_SIZE, 100).unwrap();
    assert_eq!(get(&file, AFD_INFO_RECEIVE_WINDOW_SIZE), Ok(0xFFFF_FFFF_0000_4000));
    // A program does not take the kernel's memory by asking.
    set(&file, AFD_INFO_RECEIVE_WINDOW_SIZE, 0x7FFF_FFFF).unwrap();
    assert_eq!(get(&file, AFD_INFO_RECEIVE_WINDOW_SIZE), Ok(0xFFFF_FFFF_0004_0000));
    assert_eq!(get(&file, AFD_INFO_BLOCKING_MODE), Ok(0xFFFF_FFFF_FFFF_FF01));
    assert_eq!(get(&file, AFD_INFO_INLINING_MODE), Ok(0xFFFF_FFFF_FFFF_FF00), "another one");
    assert_eq!(get(&file, AFD_INFO_SEND_WINDOW_SIZE), Ok(0xFFFF_FFFF_0000_0064));
    set(&file, AFD_INFO_BLOCKING_MODE, 0xEEEE_EE00).unwrap();
    set(&file, AFD_INFO_INLINING_MODE, 1).unwrap();
    assert_eq!(get(&file, AFD_INFO_BLOCKING_MODE), Ok(0xFFFF_FFFF_FFFF_FF00));
    assert_eq!(get(&file, AFD_INFO_INLINING_MODE), Ok(0xFFFF_FFFF_FFFF_FF01));

    assert_eq!(get(&file, 0x55), Err(STATUS_INVALID_PARAMETER));
    for class in [0x55, AFD_INFO_GROUP_ID_TYPE, AFD_INFO_SENDS_IN_PROGRESS] {
        assert_eq!(set(&file, class, 1), Err(STATUS_INVALID_PARAMETER), "class {class:#x} is not set");
    }
    let asked = info(AFD_INFO_BLOCKING_MODE, 0);
    assert_eq!(ask(&file, IOCTL_AFD_GET_INFO, &asked[..23], &asked), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(ask(&file, IOCTL_AFD_GET_INFO, &asked, &asked[..23]), Err(STATUS_BUFFER_TOO_SMALL));
    assert_eq!(ask(&file, IOCTL_AFD_SET_INFO, &asked[..23], &[]), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_context_comes_back_as_it_was_given() {
    let file = file();
    let size = |file: &EndpointFile| ask(file, IOCTL_AFD_GET_CONTEXT_SIZE, &[], &[0; 4]).unwrap().data;
    assert_eq!(size(&file), [0; 4]);
    assert_eq!(ask(&file, IOCTL_AFD_GET_CONTEXT, &[], &[0; 8]), Err(STATUS_INVALID_PARAMETER), "none yet");

    assert_eq!(ask(&file, IOCTL_AFD_SET_CONTEXT, b"first", &[]), Ok(Completed::status(STATUS_SUCCESS, 0)));
    ask(&file, IOCTL_AFD_SET_CONTEXT, b"the second", &[]).unwrap();
    assert_eq!(size(&file), [10, 0, 0, 0]);
    let whole = ask(&file, IOCTL_AFD_GET_CONTEXT, &[], &[0; 64]).unwrap();
    assert_eq!((whole.information, &*whole.data), (10, &b"the second"[..]));
    let cut = ask(&file, IOCTL_AFD_GET_CONTEXT, &[], &[0; 3]).unwrap();
    assert_eq!((cut.information, &*cut.data), (3, &b"the"[..]));
    assert_eq!(ask(&file, IOCTL_AFD_GET_CONTEXT_SIZE, &[], &[0; 3]), Err(STATUS_BUFFER_TOO_SMALL));
}

#[test]
fn every_name_opens_and_what_is_not_there_yet_says_so() {
    let afd = Afd(sockets());
    let files: Vec<Arc<dyn DeviceControl>> =
        ["", r"\Endpoint", r"\AsyncSelectHlp"].iter().map(|name| afd.create(name).unwrap()).collect();
    // Each has its own values.
    set(&*files[0], AFD_INFO_SEND_WINDOW_SIZE, 1).unwrap();
    assert_eq!(get(&*files[1], AFD_INFO_SEND_WINDOW_SIZE), Ok(0xFFFF_FFFF_0000_2000));
    // AFD_BIND on a control file, twice: it is logged once, and refused each time.
    for _ in 0..2 {
        assert_eq!(ask(&*files[1], 0x12003, &[], &[]), Err(STATUS_NOT_IMPLEMENTED));
    }
    assert_eq!(ask(&*files[1], 0x12FFF, &[], &[]), Err(STATUS_NOT_IMPLEMENTED), "an operation past the last");
    assert_eq!(ask(&*files[1], 0x0022_2003, &[], &[]), Err(STATUS_NOT_SUPPORTED), "another device's control");
}
