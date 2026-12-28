//! The driver against a controller in memory ([`super::fake`]).

use std::vec::Vec;

use super::fake::*;
use super::*;

#[test]
fn a_controller_starts_with_its_memory_and_its_ports_powered() {
    let fake = Fake::new();
    let controller = start(&fake).expect("a controller");
    assert_eq!(fake.get(LEGACY) & (FIRMWARE_OWNS | SYSTEM_OWNS), SYSTEM_OWNS);
    assert_eq!(fake.get(LEGACY + 4), SMI_CAUSES, "no more calls to the firmware");
    assert_eq!(fake.get(OPERATIONAL + USBCMD), RUN | INTERRUPTS);
    assert_eq!(fake.get(OPERATIONAL + CONFIG), u32::from(SLOTS));
    let contexts = Fake::at(fake.get64(OPERATIONAL + DCBAAP), 8);
    let list = Fake::at(u64::from(contexts.read32(0)) | u64::from(contexts.read32(4)) << 32, 24);
    let pages: Vec<u64> =
        (0..3).map(|i| u64::from(list.read32(i * 8)) | u64::from(list.read32(i * 8 + 4)) << 32).collect();
    assert!(pages.iter().all(|&page| page != 0 && page % 4096 == 0), "{pages:x?}");
    assert!((0..4).all(|port| fake.get(FIRST_PORT + port * PORT_BYTES) & 1 << 9 != 0));
    assert!(controller.port(1).connected() && !controller.port(2).connected());
    assert!(controller.works());
}

#[test]
fn a_firmware_that_does_not_let_go_loses_the_controller() {
    let fake = Fake::new();
    fake.0.stubborn.set(true);
    assert!(start(&fake).is_ok());
    assert_eq!(fake.get(LEGACY) & (FIRMWARE_OWNS | SYSTEM_OWNS), SYSTEM_OWNS);
}

#[test]
fn commands_go_around_both_rings_and_interrupt_once_each() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    let interrupts = Interrupts::new(fake.clone(), controller.capabilities());
    assert!(!interrupts.claim(), "nothing happened yet");
    // More than the 63 commands and the 256 events that the rings hold.
    for done in 1..=600 {
        controller.no_op().expect("a command");
        assert_eq!(fake.0.interrupted.get(), done);
        assert!(interrupts.claim() && !interrupts.claim());
    }
    assert_eq!(*fake.0.executed.borrow(), std::vec![NO_OP_COMMAND; 600]);
}

#[test]
fn a_change_of_a_port_is_acknowledged_without_disabling_it() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    assert_eq!(fake.get(FIRST_PORT), 1 | 1 << 9, "what it said before it ran");
    fake.set(FIRST_PORT, 1 | 1 << 1 | 1 << 9 | 1 << 17);
    fake.event([1 << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
    // A port that the controller does not have.
    fake.event([200 << 24, 0, 1 << 24, PORT_STATUS_CHANGE << 10]);
    controller.serve();
    assert_eq!(fake.get(FIRST_PORT), 1 | 1 << 1 | 1 << 9);
}

#[test]
fn a_controller_that_fails_is_refused() {
    let fake = Fake::new();
    fake.0.stuck_in_reset.set(true);
    assert_eq!(start(&fake).err(), Some("it does not come back from its reset"));
    let fake = Fake::new();
    fake.set(OPERATIONAL + PAGESIZE, 2);
    assert_eq!(start(&fake).err(), Some("its pages are not 4 KiB long"));
    for left in 0..6 {
        let system = Host { left: Some(left), ..Host::default() };
        assert_eq!(start_in(&Fake::new(), system).err(), Some("no memory for it"), "{left} blocks");
    }
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    fake.0.deaf.set(true);
    assert_eq!(controller.no_op(), Err("it does not execute a command"));
    fake.set(OPERATIONAL + USBSTS, u32::MAX);
    assert!(!controller.works(), "the card is gone");
}

#[test]
fn the_end_of_a_command_given_up_is_not_taken_for_another() {
    let fake = Fake::new();
    let mut controller = start(&fake).expect("a controller");
    fake.0.deaf.set(true);
    assert!(controller.no_op().is_err());
    // It wakes up: the late event comes with the next command's.
    fake.0.deaf.set(false);
    assert_eq!(controller.no_op(), Ok(()));
    assert_eq!(fake.0.executed.borrow().len(), 2);
    assert!(controller.executed.is_none() && controller.executing.is_none());
}
