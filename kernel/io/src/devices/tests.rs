use alloc::vec;

use abi::pnp::*;
use hal::pci::Function;

use super::*;

fn card(device: u8, class_code: u32) -> PciDevice {
    PciDevice {
        function: Function { bus: 0, device, function: 0 },
        vendor: 0x8086,
        device: 0x1000 + u16::from(device),
        subsystem: 0,
        revision: 2,
        class_code,
    }
}

#[test]
fn a_card_without_a_driver_is_named_by_its_class_code() {
    let wireless = Device::found(&card(4, 0x02_8000));
    assert_eq!(wireless.name, "Network controller");
    assert_eq!(wireless.class, SetupClass::UNKNOWN, "among the other devices, as XP does");
    assert_eq!(wireless.state.status(), (DN_HAS_PROBLEM, CM_PROB_FAILED_INSTALL));
    assert_eq!(wireless.location, "PCI bus 0, device 4, function 0");
}

#[test]
fn a_bridge_works_without_a_driver() {
    let bridge = Device::found(&card(0, 0x06_0000));
    assert_eq!((bridge.class, bridge.name.as_str()), (SetupClass::SYSTEM, "PCI host bridge"));
    assert_eq!(bridge.state.status(), (DN_DRIVER_LOADED | DN_STARTED, 0));
}

#[test]
fn what_a_driver_says_of_its_card_stays() {
    let (network, video) = (card(3, 0x02_0000), card(2, 0x03_0000));
    let mut devices = Devices::new();
    devices.add(Device::driven(&network, SetupClass::NET, "Intel 82540EM", State::Started));
    devices.complete(&[video, network]);
    let names: Vec<_> = devices.iter().map(|device| device.name.as_str()).collect();
    assert_eq!(names, ["Intel 82540EM", "Video controller"], "each card once");
}

#[test]
fn a_device_added_again_takes_the_place_of_the_first() {
    let mut devices = Devices::new();
    devices.complete(&[card(3, 0x02_0000)]);
    devices.add(Device::driven(&card(3, 0x02_0000), SetupClass::NET, "Intel 82540EM", State::Failed));
    assert_eq!(devices.iter().count(), 1);
    let id = card(3, 0x02_0000).instance_id();
    assert_eq!(devices.status(&id), Some((DN_DRIVER_LOADED | DN_HAS_PROBLEM, CM_PROB_FAILED_START)));
}

#[test]
fn a_state_is_found_whatever_the_case_and_goes_with_the_device() {
    let mut devices = Devices::new();
    let mouse = Device::usb((0x0627, 0x0001), &card(4, 0x0C_0330), 2).driven(0, SetupClass::MOUSE, "USB mouse");
    assert_eq!(mouse.id, "USB\\VID_0627&PID_0001\\0&20&2&0");
    let id = mouse.id.clone();
    devices.add(mouse);
    assert_eq!(devices.status(&id.to_lowercase()), Some((DN_DRIVER_LOADED | DN_STARTED, 0)));
    devices.remove(&id);
    assert_eq!(devices.status(&id), None);
    assert!(devices.status("HTREE\\ROOT\\0").is_some_and(|(status, _)| status & DN_STARTED != 0), "the root");
}

#[test]
fn a_usb_device_without_a_driver_is_named_by_its_interface() {
    let hub = Device::usb((0x0409, 0x55AA), &card(4, 0x0C_0330), 3).unknown(Some(9));
    assert_eq!((hub.name.as_str(), hub.class, hub.state), ("USB hub", SetupClass::UNKNOWN, State::NoDriver));
}

/// An instance path has three parts (umpnpmgr, IsValidDeviceInstanceID); the model
/// of a disk may hold anything.
#[test]
fn an_instance_path_has_three_parts() {
    let disk = Device::drive("SCSI", SetupClass::DISK_DRIVE, "KIOXIA EXCERIA, 1 TB \\ X", "NVMe 01:00.0");
    assert_eq!(disk.id, "SCSI\\DISKKIOXIA_EXCERIA__1_TB___X\\NVMe_01:00.0");
    assert_eq!(disk.name, "KIOXIA EXCERIA, 1 TB \\ X", "the name stays whole");
    let processor = Device::processor(1, "GenuineIntel", "x86 Family 6 Model 15 Stepping 11", "");
    assert_eq!(processor.id, "ACPI\\GenuineIntel_-_x86_Family_6_Model_15\\_1");
    assert_eq!(processor.name, "x86 Family 6 Model 15 Stepping 11", "without a brand");
    for id in [disk.id, processor.id, Device::of_the_board("PNP0303", SetupClass::KEYBOARD, "k").id] {
        assert_eq!(id.split('\\').filter(|part| !part.is_empty()).count(), 3, "{id}");
    }
}

#[test]
fn the_screen_belongs_to_the_card_whose_memory_holds_it() {
    let (integrated, discrete) = (card(2, 0x03_0000), card(5, 0x03_0200));
    let bars = |card: &PciDevice| match card.function.device {
        2 => vec![0x6000_0000, 0x40_0000_0000],
        _ => vec![0x50_0000_0000, 0],
    };
    let cards = [integrated, discrete];
    assert_eq!(owner_of(0x40_0000_0000, &cards, bars), Some(integrated));
    assert_eq!(owner_of(0x50_0030_0000, &cards, bars), Some(discrete), "a screen further in its memory");
    assert_eq!(owner_of(0x1000, &cards, bars), None);
}
