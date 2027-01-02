//! Devices plugged into the controller in memory ([`super::super::fake`]).

use std::vec::Vec;

use super::super::fake::*;
use super::*;
use crate::descriptors::interfaces;
use crate::descriptors::tests::KEYBOARD;

const FULL: u32 = 1;
const LOW: u32 = 2;
const HIGH: u32 = 3;
const SUPER: u32 = 4;

/// A keyboard with `packet` bytes in the packets of endpoint 0.
fn keyboard(speed: u32, packet: u8) -> Gadget {
    let device = std::vec![18, 1, 0, 2, 0, 0, 0, packet, 0x27, 0x06, 1, 0, 0, 0, 1, 2, 3, 1];
    Gadget { speed, device, configuration: KEYBOARD.to_vec(), ..Gadget::default() }
}

/// A controller with nothing on its ports but `gadget` on port 2.
fn with(gadget: Gadget) -> (Fake, Controller<Fake, Host>) {
    let fake = Fake::new();
    fake.set(FIRST_PORT, 0);
    fake.usb2_ports(1, 4);
    let mut controller = start(&fake).expect("a controller");
    assert!(controller.next_change().is_none());
    fake.plug(2, Some(gadget));
    controller.serve();
    (fake, controller)
}

/// The slot of the device that came to port 2.
fn plugged(controller: &mut Controller<Fake, Host>) -> u8 {
    match controller.next_change() {
        Some((2, Change::Plugged(slot))) => slot,
        Some((2, Change::Refused(reason))) => panic!("{reason}"),
        _ => panic!("no device came to port 2"),
    }
}

#[test]
fn a_device_plugged_in_says_what_it_is() {
    for (speed, packet) in [(LOW, 8), (FULL, 8), (FULL, 64), (HIGH, 64)] {
        let (fake, mut controller) = with(keyboard(speed, packet));
        let slot = plugged(&mut controller);
        let device = controller.device(slot).expect("a device");
        assert_eq!(u32::from(device.speed.identifier()), speed);
        assert_eq!((device.port, device.descriptor.vendor, device.descriptor.product), (2, 0x0627, 1));
        assert_eq!(device.configuration, KEYBOARD);
        let used = fake.0.slots.borrow();
        assert_eq!(used[&slot].port, 2);
        assert_eq!(used[&slot].endpoints[&1][1] >> 16, u32::from(packet), "the packets of endpoint 0");
        drop(used);
        assert!(controller.next_change().is_none());
    }
}

#[test]
fn a_device_there_before_the_controller_ran_is_found() {
    let fake = Fake::new();
    fake.usb2_ports(1, 4);
    fake.0.gadgets.borrow_mut().insert(1, keyboard(HIGH, 64));
    // Connected, and it does not say that this is new.
    fake.set(FIRST_PORT, 1);
    let mut controller = start(&fake).expect("a controller");
    assert!(matches!(controller.next_change(), Some((1, Change::Plugged(1)))));
}

/// A controller whose port 2 speaks USB 3, with `gadget` on it.
fn with_usb3(gadget: Gadget, trains: bool) -> (Fake, Controller<Fake, Host>) {
    let fake = Fake::new();
    fake.set(FIRST_PORT, 0);
    fake.usb2_ports(1, 1);
    fake.0.untrained.set(!trains);
    let mut controller = start(&fake).expect("a controller");
    fake.plug(2, Some(gadget));
    controller.serve();
    (fake, controller)
}

#[test]
fn a_device_on_a_port_of_usb_3_says_what_it_is() {
    // Its link trains by itself, or once the port has been reset.
    for (speed, trains) in [(SUPER, true), (SUPER, false), (5, true)] {
        let (fake, mut controller) = with_usb3(keyboard(speed, 9), trains);
        let slot = plugged(&mut controller);
        let device = controller.device(slot).expect("a device");
        let expected = if speed == SUPER { Speed::Super } else { Speed::SuperPlus };
        assert_eq!((device.speed, device.port), (expected, 2));
        assert_eq!(fake.0.slots.borrow()[&slot].endpoints[&1][1] >> 16, 512, "the packets of endpoint 0");
        assert_eq!(fake.0.trained.get(), u32::from(!trains), "a link that works is left alone");
        fake.plug(2, None);
        controller.serve();
        assert!(matches!(controller.next_change(), Some((2, Change::Unplugged(_)))));
    }
}

#[test]
fn a_link_that_does_not_train_is_left() {
    let (fake, mut controller) = with_usb3(keyboard(SUPER, 9), false);
    fake.0.stubborn_link.set(true);
    assert!(matches!(controller.next_change(), Some((2, Change::Refused("its link does not train")))));
    assert!(controller.next_change().is_none() && fake.0.slots.borrow().is_empty());
}

#[test]
fn a_device_unplugged_gives_back_its_slot_and_its_memory() {
    let (fake, mut controller) = with(keyboard(HIGH, 64));
    let slot = plugged(&mut controller);
    let blocks = controller.system().blocks.len();
    for _ in 0..100 {
        fake.plug(2, None);
        controller.serve();
        assert!(matches!(controller.next_change(), Some((2, Change::Unplugged(gone))) if gone == slot));
        assert!(controller.device(slot).is_none() && fake.0.slots.borrow().is_empty());
        assert!(controller.next_change().is_none());
        fake.plug(2, Some(keyboard(HIGH, 64)));
        controller.serve();
        assert_eq!(plugged(&mut controller), slot);
    }
    assert_eq!(controller.system().blocks.len(), blocks);
}

#[test]
fn a_device_changed_for_another_at_once_is_seen_twice() {
    let (fake, mut controller) = with(keyboard(HIGH, 64));
    plugged(&mut controller);
    fake.plug(2, None);
    fake.plug(2, Some(keyboard(FULL, 8)));
    controller.serve();
    assert!(matches!(controller.next_change(), Some((2, Change::Unplugged(_)))));
    let slot = plugged(&mut controller);
    assert_eq!(controller.device(slot).map(|device| device.speed), Some(Speed::Full));
}

#[test]
fn a_device_that_fails_is_reset_then_left() {
    // It refuses to say what it is.
    let refuses = Gadget { refuses: std::vec![6], ..keyboard(HIGH, 64) };
    // It says nothing at all, then too little of what it has.
    let silent = Gadget { silent: 100, ..keyboard(HIGH, 64) };
    let short = Gadget { configuration: KEYBOARD[..20].to_vec(), ..keyboard(HIGH, 64) };
    let empty = Gadget { device: Vec::new(), ..keyboard(HIGH, 64) };
    for (gadget, expected) in [
        (refuses, "it refuses a request"),
        (silent, "it does not answer"),
        (short, "it gives less of a descriptor than it said"),
        (empty, "it gives less of a descriptor than it said"),
    ] {
        let (fake, mut controller) = with(gadget);
        match controller.next_change() {
            Some((2, Change::Refused(reason))) => assert_eq!(reason, expected),
            _ => panic!("it was taken: {expected}"),
        }
        assert!(fake.0.slots.borrow().is_empty(), "its slot is free again");
        assert!(controller.next_change().is_none(), "and it is left alone");
    }
    // Once is not enough to leave it.
    let (_, mut controller) = with(Gadget { silent: 2, ..keyboard(HIGH, 64) });
    plugged(&mut controller);
}

#[test]
fn a_request_refused_does_not_stop_the_next() {
    let (fake, mut controller) = with(Gadget { refuses: std::vec![0x0A], ..keyboard(HIGH, 64) });
    let slot = plugged(&mut controller);
    for _ in 0..40 {
        assert_eq!(controller.request(slot, [0x21, 0x0A, 0, 0, 0, 0], 0), Err("it refuses a request"));
        assert_eq!(controller.request(slot, [0x80, 6, 0, 1, 0, 0], 18).map(|bytes| bytes.len()), Ok(18));
    }
    // Less than asked for is what the device has.
    assert_eq!(controller.request(slot, [0x80, 6, 0, 2, 0, 0], 4096).as_deref(), Ok(&KEYBOARD[..]));
    assert_eq!(controller.request(9, [0; 6], 0), Err("no device has this slot"));
    assert_eq!(fake.0.gadgets.borrow()[&2].asked.last(), Some(&[0x80, 6, 0, 2, 0, 0, 0, 16]));
}

#[test]
fn a_request_brings_data_to_the_device() {
    let (fake, mut controller) = with(Gadget { refuses: std::vec![0x0A], ..keyboard(HIGH, 64) });
    let slot = plugged(&mut controller);
    let long: Vec<u8> = (0..4096).map(|n| n as u8).collect();
    for data in [&long[..24], &long[..64], &long] {
        assert_eq!(controller.send_request(slot, [0x21, 0, 0, 0, 1, 0], data), Ok(()));
        assert_eq!(fake.0.gadgets.borrow_mut().get_mut(&2).expect("a gadget").told.pop().as_deref(), Some(data));
        let length = (data.len() as u16).to_le_bytes();
        let asked = [0x21, 0, 0, 0, 1, 0, length[0], length[1]];
        assert_eq!(fake.0.gadgets.borrow()[&2].asked.last(), Some(&asked));
    }
    assert_eq!(controller.send_request(slot, [0x21, 0x0A, 0, 0, 1, 0], &[1, 2]), Err("it refuses a request"));
    assert_eq!(controller.send_request(slot, [0x21, 0, 0, 0, 1, 0], &[0; 4097]), Err("it is asked too much"));
    assert_eq!(controller.send_request(slot, [0x21, 0, 0, 0, 1, 0], &[]), Ok(()), "without data");
}

/// The keyboard of port 2, listened to.
fn listened(speed: u32) -> (Fake, Controller<Fake, Host>, u8) {
    let (fake, mut controller) = with(keyboard(speed, 64));
    let slot = plugged(&mut controller);
    let configuration = controller.device(slot).expect("a device").configuration.clone();
    let inputs: Vec<_> = interfaces(&configuration).filter_map(|interface| interface.input).collect();
    controller.configure(slot, &inputs, None).expect("its configuration");
    assert_eq!(fake.0.gadgets.borrow()[&2].asked.last(), Some(&[0, 9, 1, 0, 0, 0, 0, 0]));
    controller.listen(slot, 1, 8).expect("its endpoint");
    (fake, controller, slot)
}

#[test]
fn the_reports_of_a_device_come_in_their_order() {
    let (fake, mut controller, slot) = listened(HIGH);
    // Endpoint 1 that gives: the context 3; 2^6 times 125 µs; packets of 8 bytes.
    assert_eq!(fake.0.slots.borrow()[&slot].endpoints[&3], [6 << 16, 8 << 16 | 7 << 3 | 3 << 1]);
    let reports: Vec<_> = (0..100u8).map(|n| std::vec![n; if n % 3 == 0 { 8 } else { 5 }]).collect();
    // More at once than there are buffers: the device keeps the others.
    for some in reports.chunks(9) {
        some.iter().for_each(|report| fake.say(2, Some(report)));
        controller.serve();
    }
    let came = core::mem::take(&mut controller.system().reports);
    assert!(came.iter().all(|&(of, endpoint, _)| (of, endpoint) == (slot, 1)));
    assert!(came.into_iter().map(|(_, _, report)| report).eq(reports));
}

#[test]
fn a_device_of_low_speed_is_listened_to() {
    // As many real mice and keyboards, and none of QEMU's.
    let (fake, mut controller) = with(keyboard(LOW, 8));
    let slot = plugged(&mut controller);
    let executed = fake.0.executed.borrow().clone();
    assert!(!executed.contains(&EVALUATE_CONTEXT), "its packets are of 8 bytes, and known");
    let input = crate::descriptors::InterruptIn { number: 1, packet: 8, interval: 10 };
    controller.configure(slot, &[input], None).expect("its configuration");
    controller.listen(slot, 1, 8).expect("its endpoint");
    // At most every 10 ms: every 8, 2^6 times 125 µs.
    assert_eq!(fake.0.slots.borrow()[&slot].endpoints[&3][0], 6 << 16);
    fake.say(2, Some(&[0, 0, 4, 0, 0, 0, 0, 0]));
    controller.serve();
    assert_eq!(controller.system().reports, [(slot, 1, std::vec![0, 0, 4, 0, 0, 0, 0, 0])]);
}

#[test]
fn an_endpoint_goes_on_after_an_error() {
    let (fake, mut controller, slot) = listened(FULL);
    // An error, then a report that works, more often than an endpoint is
    // allowed errors in a row.
    for n in 0..20 {
        fake.say(2, None);
        controller.serve();
        assert!(controller.has_stopped_endpoints());
        assert_eq!(controller.mend(), None);
        fake.say(2, Some(&[n]));
        controller.serve();
        assert_eq!(controller.system().reports.pop(), Some((slot, 1, std::vec![n])));
    }
    // The device was told each time: CLEAR_FEATURE of its endpoint 0x81.
    assert_eq!(fake.0.gadgets.borrow()[&2].asked.last(), Some(&[2, 1, 0, 0, 0x81, 0, 0, 0]));
    // Nothing but errors: it is left.
    (0..100).for_each(|_| fake.0.gadgets.borrow_mut().get_mut(&2).expect("a gadget").reports.push_back(None));
    fake.say(2, None);
    let mut mended = 0;
    let left = loop {
        controller.watch(1000);
        match controller.mend() {
            Some(left) => break left,
            None => mended += 1,
        }
    };
    assert_eq!((left, mended), ((slot, 0x81), 5));
    controller.watch(1000);
    assert!(!controller.has_stopped_endpoints() && controller.system().reports.is_empty());
}

#[test]
fn a_device_pulled_out_while_it_speaks_is_only_unplugged() {
    let (fake, mut controller, slot) = listened(FULL);
    fake.say(2, None);
    fake.plug(2, None);
    controller.watch(1000);
    assert_eq!(controller.mend(), None, "its port says that it went");
    assert!(matches!(controller.next_change(), Some((2, Change::Unplugged(gone))) if gone == slot));
    assert!(!controller.has_stopped_endpoints());
}

#[test]
fn an_endpoint_that_does_not_fit_is_refused() {
    let (_, mut controller) = with(keyboard(HIGH, 64));
    let slot = plugged(&mut controller);
    assert_eq!(controller.listen(slot, 1, 8), Err("it has too many endpoints"), "not configured");
    let input = crate::descriptors::InterruptIn { number: 1, packet: 8, interval: 4 };
    assert_eq!(controller.configure(slot, &[input, input], None), Err("it has the same endpoint twice"));
    let many: Vec<_> = (1..=9).map(|number| crate::descriptors::InterruptIn { number, ..input }).collect();
    assert_eq!(controller.configure(slot, &many, None), Ok(()));
    assert_eq!(controller.listen(slot, 4, 256), Ok(()));
    assert_eq!(controller.listen(slot, 5, 8), Err("it has too many endpoints"));
    assert_eq!(controller.listen(slot, 1, 257), Err("its reports are too long"));
    assert_eq!(controller.configure(7, &[], None), Err("no device has this slot"));
}
