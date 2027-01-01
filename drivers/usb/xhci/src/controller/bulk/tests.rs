//! A device that gives and takes data in bulk, plugged into the controller in
//! memory ([`super::super::fake`]).

use std::vec::Vec;

use super::super::fake::*;
use super::super::Change;
use super::*;
use crate::descriptors::tests::KEYBOARD;
use crate::descriptors::InterruptIn;

const FULL: u32 = 1;
const HIGH: u32 = 3;

const CONTROLS: InterruptIn = InterruptIn { number: 1, packet: 8, interval: 9 };

/// The endpoints 2, that gives, and 3, that takes, by packets of `packet` bytes.
fn data(packet: u16) -> [Bulk; 2] {
    [2, 3].map(|number| Bulk { number, packet })
}

fn phone(speed: u32) -> Gadget {
    let device = std::vec![18, 1, 0, 2, 0xE0, 0, 0, 64, 0xE8, 0x04, 0x63, 0x68, 0, 4, 1, 2, 3, 1];
    Gadget { speed, device, configuration: KEYBOARD.to_vec(), ..Gadget::default() }
}

/// Plugs a phone into port 2 and configures it; its slot.
fn plug(fake: &Fake, controller: &mut Controller<Fake, Host>, speed: u32) -> u8 {
    fake.plug(2, Some(phone(speed)));
    controller.serve();
    let Some((2, Change::Plugged(slot))) = controller.next_change() else { panic!("no device came to port 2") };
    let packet = if speed == HIGH { 512 } else { 64 };
    controller.configure(slot, &[CONTROLS], Some(data(packet))).expect("its configuration");
    slot
}

/// A controller with a phone on its port 2, whose data goes.
fn opened(speed: u32) -> (Fake, Controller<Fake, Host>, u8) {
    let fake = Fake::new();
    fake.set(FIRST_PORT, 0);
    fake.usb2_ports(1, 4);
    let mut controller = start(&fake).expect("a controller");
    let slot = plug(&fake, &mut controller, speed);
    controller.open(slot).expect("its data");
    (fake, controller, slot)
}

/// The transfers that the phone took since the last time.
fn taken(fake: &Fake) -> Vec<Vec<u8>> {
    core::mem::take(&mut fake.0.gadgets.borrow_mut().get_mut(&2).expect("a gadget").taken)
}

fn received(controller: &mut Controller<Fake, Host>) -> Vec<(u8, Vec<u8>)> {
    core::mem::take(&mut controller.system().received)
}

/// A transfer that no other is like.
fn transfer(n: usize, length: usize) -> Vec<u8> {
    (0..length).map(|at| (n * 31 + at) as u8).collect()
}

#[test]
fn what_a_device_gives_comes_whole_and_in_its_order() {
    for speed in [FULL, HIGH] {
        let (fake, mut controller, slot) = opened(speed);
        let packet = if speed == HIGH { 512 } else { 64 };
        // The contexts 5 and 6: the endpoint 2 that gives, the 3 that takes.
        let endpoints = fake.0.slots.borrow()[&slot].endpoints.clone();
        assert_eq!(endpoints[&5], [0, packet << 16 | 6 << 3 | 3 << 1]);
        assert_eq!(endpoints[&6], [0, packet << 16 | 2 << 3 | 3 << 1]);
        let lengths = [1, 63, 64, 65, 511, 512, 513, 1558, 4096, 8191, 8192, 100];
        let given: Vec<_> = (0..100).map(|n| transfer(n, lengths[n % lengths.len()])).collect();
        // More at once than there are buffers: the device keeps the others.
        for some in given.chunks(19) {
            some.iter().for_each(|transfer| fake.pour(2, Some(transfer)));
            controller.serve();
        }
        assert!(received(&mut controller).into_iter().eq(given.into_iter().map(|transfer| (slot, transfer))));
        assert!(controller.system().reports.is_empty());
    }
}

#[test]
fn what_the_system_has_goes_as_buffers_are_free() {
    for speed in [FULL, HIGH] {
        let (fake, mut controller, slot) = opened(speed);
        // A whole number of packets is the protocol's to avoid: not here.
        let sent: Vec<_> = (0..200).map(|n| transfer(n, 1 + n * 10 + n % 2)).filter(|t| t.len() % 64 != 0).collect();
        controller.system().outgoing.extend(sent.iter().map(|transfer| (slot, transfer.clone())));
        controller.serve();
        // The phone took them at once, and each end left room for another.
        for _ in 0..sent.len() {
            controller.serve();
        }
        assert_eq!(taken(&fake), sent);
        assert!(controller.system().outgoing.is_empty());
    }
}

#[test]
fn a_transfer_of_whole_packets_goes_on_in_the_next() {
    // What a device sees, and why the protocols make such a transfer longer.
    let (fake, mut controller, slot) = opened(HIGH);
    controller.system().outgoing.extend([1024, 10].map(|length| (slot, transfer(0, length))));
    controller.serve();
    assert_eq!(taken(&fake).iter().map(Vec::len).collect::<Vec<_>>(), [1034]);
}

#[test]
fn nothing_goes_before_it_is_opened() {
    let fake = Fake::new();
    fake.set(FIRST_PORT, 0);
    fake.usb2_ports(1, 4);
    let mut controller = start(&fake).expect("a controller");
    let slot = plug(&fake, &mut controller, HIGH);
    controller.system().outgoing.push_back((slot, transfer(0, 100)));
    fake.pour(2, Some(&[1; 100]));
    controller.serve();
    assert!(taken(&fake).is_empty() && received(&mut controller).is_empty());
    assert_eq!(controller.open(slot), Ok(()));
    controller.serve();
    assert_eq!((taken(&fake).len(), received(&mut controller).len()), (1, 1));
    // Twice is once: the buffers are in the ring already.
    assert_eq!(controller.open(slot), Ok(()));
    assert_eq!(controller.open(9), Err("no device has this slot"));
    (0..50).for_each(|n| fake.pour(2, Some(&transfer(n, 300))));
    controller.serve();
    assert_eq!(received(&mut controller).len(), 50);
}

#[test]
fn a_device_without_data_in_bulk_is_not_opened() {
    let fake = Fake::new();
    fake.usb2_ports(1, 4);
    let mut controller = start(&fake).expect("a controller");
    fake.plug(2, Some(phone(HIGH)));
    controller.serve();
    let slot = loop {
        match controller.next_change() {
            Some((2, Change::Plugged(slot))) => break slot,
            Some(_) => {}
            None => panic!("no device came to port 2"),
        }
    };
    controller.configure(slot, &[CONTROLS], None).expect("its configuration");
    assert_eq!(controller.open(slot), Err("it gives no data in bulk"));
    // The endpoint 1 gives by interrupts, and in bulk.
    let twice = Some([Bulk { number: 1, packet: 512 }, Bulk { number: 1, packet: 512 }]);
    assert_eq!(controller.configure(slot, &[CONTROLS], twice), Err("it has the same endpoint twice"));
}

#[test]
fn the_data_goes_on_after_an_error() {
    let (fake, mut controller, slot) = opened(HIGH);
    for n in 0..20 {
        // Each way fails, then works: more often than it may in a row.
        fake.pour(2, None);
        fake.0.gadgets.borrow_mut().get_mut(&2).expect("a gadget").chokes = 1;
        controller.system().outgoing.push_back((slot, transfer(n, 99)));
        controller.serve();
        assert!(controller.has_stopped_endpoints());
        assert_eq!(controller.mend(), None);
        assert!(!controller.has_stopped_endpoints());
        controller.system().outgoing.push_back((slot, transfer(n, 77)));
        fake.pour(2, Some(&transfer(n, 55)));
        controller.serve();
        assert_eq!(taken(&fake), [transfer(n, 77)], "the one that failed is lost");
        assert_eq!(received(&mut controller), [(slot, transfer(n, 55))]);
    }
    // The device was told each time, of both.
    let asked = fake.0.gadgets.borrow()[&2].asked.clone();
    let cleared = |address| asked.iter().filter(|&&packet| packet == [2, 1, 0, 0, address, 0, 0, 0]).count();
    assert_eq!((cleared(0x82), cleared(3)), (20, 20));
}

#[test]
fn data_that_always_fails_is_left() {
    for gives in [true, false] {
        let (fake, mut controller, slot) = opened(FULL);
        if gives {
            (0..100).for_each(|_| fake.pour(2, None));
        } else {
            fake.0.gadgets.borrow_mut().get_mut(&2).expect("a gadget").chokes = 100;
            controller.system().outgoing.extend((0..100).map(|n| (slot, transfer(n, 99))));
        }
        let mut mended = 0;
        let left = loop {
            controller.watch(1000);
            match controller.mend() {
                Some(left) => break left,
                None => mended += 1,
            }
        };
        assert_eq!((left, mended), ((slot, if gives { 0x82 } else { 3 }), 5));
        let waiting = controller.system().outgoing.len();
        controller.watch(1000);
        assert!(!controller.has_stopped_endpoints());
        assert_eq!(controller.system().outgoing.len(), waiting, "nothing more goes");
    }
}

#[test]
fn a_device_unplugged_gives_back_all_its_memory() {
    let (fake, mut controller, slot) = opened(HIGH);
    let blocks = controller.system().blocks.len();
    for n in 0..50 {
        controller.system().outgoing.push_back((slot, transfer(n, 100)));
        fake.pour(2, Some(&transfer(n, 200)));
        controller.serve();
        assert_eq!((taken(&fake).len(), received(&mut controller).len()), (1, 1));
        fake.plug(2, None);
        controller.serve();
        assert!(matches!(controller.next_change(), Some((2, Change::Unplugged(gone))) if gone == slot));
        assert_eq!(plug(&fake, &mut controller, HIGH), slot);
        assert_eq!(controller.open(slot), Ok(()));
    }
    assert_eq!(controller.system().blocks.len(), blocks);
}
