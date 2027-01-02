//! What a device says of itself (USB 2.0, chapter 9): its device descriptor,
//! then its configuration, a list of descriptors of all kinds one after the
//! other. Nothing of it is trusted: a length of 0, or past the end, ends the
//! list.

use crate::Failure;

/// The types of descriptors.
pub(crate) const DEVICE: u8 = 1;
pub(crate) const CONFIGURATION: u8 = 2;
/// The type of the descriptor of an interface.
pub const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
/// Of an interface for people (HID, 6.2.1): it says how long its report
/// descriptor is.
const HID: u8 = 0x21;
const REPORT: u8 = 0x22;

pub(crate) const DEVICE_BYTES: usize = 18;
pub(crate) const CONFIGURATION_BYTES: usize = 9;

/// The device descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub vendor: u16,
    pub product: u16,
    /// 0: each interface has its own class.
    pub class: u8,
}

impl Device {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Failure> {
        match bytes {
            [18..=u8::MAX, DEVICE, _, _, class, _, _, _, vendor @ .., _, _, _, _, _, _] if vendor.len() == 4 => {
                Ok(Self {
                    vendor: u16::from_le_bytes([vendor[0], vendor[1]]),
                    product: u16::from_le_bytes([vendor[2], vendor[3]]),
                    class: *class,
                })
            }
            _ => Err("its device descriptor makes no sense"),
        }
    }
}

/// The packet size of endpoint 0, in the first 8 bytes of the device descriptor; on
/// `usb3`, it is a power of two, and always 512 (USB 3.2, 9.6.1).
pub(crate) fn control_packet(bytes: &[u8], usb3: bool) -> Result<u16, Failure> {
    match bytes {
        [_, DEVICE, .., 9] if bytes.len() == 8 && usb3 => Ok(512),
        [_, DEVICE, .., packet @ (8 | 16 | 32 | 64)] if bytes.len() == 8 && !usb3 => Ok(u16::from(*packet)),
        _ => Err("its device descriptor makes no sense"),
    }
}

/// How long the whole configuration is, from its first descriptor.
pub(crate) fn configuration_length(bytes: &[u8]) -> Result<usize, Failure> {
    match bytes {
        [9..=u8::MAX, CONFIGURATION, low, high, ..] => match usize::from(u16::from_le_bytes([*low, *high])) {
            length if length >= CONFIGURATION_BYTES => Ok(length),
            _ => Err("its configuration is empty"),
        },
        _ => Err("its configuration descriptor makes no sense"),
    }
}

/// An endpoint that gives data by interrupts: the device is asked for some at
/// each interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptIn {
    /// Its number, 1 to 15.
    pub number: u8,
    pub packet: u16,
    /// In frames (full and low speed), or as a power of two (high speed).
    pub interval: u8,
}

/// An endpoint that gives or takes a lot of data, in bulk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bulk {
    /// Its number, 1 to 15.
    pub number: u8,
    pub packet: u16,
    /// On USB 3, how many packets go in a row, less one; 0 otherwise.
    pub burst: u8,
}

/// An interface, in its default setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// Its first endpoint that gives data by interrupts.
    pub input: Option<InterruptIn>,
    /// How long its report descriptor is, for an interface for people; 0
    /// otherwise.
    pub report_descriptor: u16,
}

/// The value that chooses the configuration `bytes`.
pub(crate) fn configuration_value(bytes: &[u8]) -> Option<u8> {
    bytes.get(5).copied()
}

/// The descriptors of the configuration `bytes`, one after the other: the type and
/// the whole of each.
///
/// # IRQL
/// Any.
pub fn descriptors(bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    Descriptors(bytes)
}

/// The interfaces of the configuration `bytes`, each in its default setting.
///
/// # IRQL
/// Any.
pub fn interfaces(bytes: &[u8]) -> impl Iterator<Item = Interface> + '_ {
    let mut descriptors = Descriptors(bytes).peekable();
    core::iter::from_fn(move || loop {
        let (kind, body) = descriptors.next()?;
        let &[_, _, number, setting, _, class, subclass, protocol, ..] = body else { continue };
        if kind != INTERFACE || setting != 0 {
            continue;
        }
        let mut found = Interface { number, class, subclass, protocol, input: None, report_descriptor: 0 };
        while let Some((_, body)) = descriptors.next_if(|&(kind, _)| kind != INTERFACE) {
            found.input = found.input.or_else(|| interrupt_in(body));
            if let &[_, HID, _, _, _, _, REPORT, low, high, ..] = body {
                found.report_descriptor = u16::from_le_bytes([low, high]);
            }
        }
        return Some(found);
    })
}

/// The endpoint that the descriptor `body` describes, if it gives data by
/// interrupts.
fn interrupt_in(body: &[u8]) -> Option<InterruptIn> {
    let &[_, ENDPOINT, address, attributes, low, high, interval, ..] = body else { return None };
    let packet = u16::from_le_bytes([low, high]) & 0x7FF;
    let number = address & 0xF;
    (address & 0x80 != 0 && attributes & 0b11 == 0b11 && number != 0 && packet != 0).then_some(InterruptIn {
        number,
        packet,
        interval,
    })
}

/// The descriptors one after the other: the type and the whole of each.
struct Descriptors<'a>(&'a [u8]);

impl<'a> Iterator for Descriptors<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let &[length @ 2..=u8::MAX, kind, ..] = self.0 else { return None };
        let (body, rest) = self.0.split_at_checked(usize::from(length))?;
        self.0 = rest;
        Some((kind, body))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// QEMU's keyboard: one HID interface of the boot keyboards.
    pub(crate) const KEYBOARD: [u8; 34] = [
        9, 2, 34, 0, 1, 1, 8, 0xA0, 50, // configuration 1
        9, 4, 0, 0, 1, 3, 1, 1, 0, // interface 0
        9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x3F, 0, // HID
        7, 5, 0x81, 3, 8, 0, 7, // endpoint 1
    ];

    #[test]
    fn a_keyboard_has_an_interface_that_interrupts() {
        assert_eq!(configuration_length(&KEYBOARD), Ok(34));
        assert_eq!(configuration_value(&KEYBOARD), Some(1));
        let input = Some(InterruptIn { number: 1, packet: 8, interval: 7 });
        let keyboard = Interface { number: 0, class: 3, subclass: 1, protocol: 1, input, report_descriptor: 63 };
        assert!(interfaces(&KEYBOARD).eq([keyboard]));
    }

    #[test]
    fn the_other_settings_of_an_interface_are_left() {
        let two = [
            &KEYBOARD[..18],
            // Its other setting, with an endpoint of its own.
            &[9, 4, 0, 1, 1, 3, 0, 0, 0, 7, 5, 0x82, 3, 64, 0, 1],
            // Interface 1: an output endpoint, a bulk one, then the one looked for.
            &[9, 4, 1, 0, 3, 3, 1, 2, 0, 7, 5, 0x02, 3, 8, 0, 1, 7, 5, 0x83, 2, 8, 0, 1, 7, 5, 0x84, 3, 5, 0x18, 10],
        ]
        .concat();
        let found: Vec<_> = interfaces(&two).map(|interface| (interface.number, interface.input)).collect();
        assert_eq!(found, [(0, None), (1, Some(InterruptIn { number: 4, packet: 5, interval: 10 }))]);
    }

    #[test]
    fn a_list_that_lies_ends() {
        // A length of 0, of 1, past the end: whatever is damaged, it ends.
        for at in 0..KEYBOARD.len() {
            for value in [0, 1, 2, 0x7F, 0xFF] {
                let mut bytes = KEYBOARD;
                bytes[at] = value;
                assert!(interfaces(&bytes).count() <= 1);
            }
            assert!(interfaces(&KEYBOARD[..at]).count() <= 1);
        }
        assert_eq!(interfaces(&[2, 4, 2, 4, 2, 4]).count(), 0, "interfaces too short");
        assert!(configuration_length(&[9, 2, 8, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(configuration_length(&[]).is_err() && configuration_length(&[9, 4, 34, 0]).is_err());
    }

    #[test]
    fn a_device_descriptor_names_the_device() {
        let mouse = [18, 1, 0, 2, 0, 0, 0, 64, 0x27, 0x06, 0x01, 0x00, 0, 0, 1, 2, 3, 1];
        assert_eq!(Device::parse(&mouse), Ok(Device { vendor: 0x0627, product: 0x0001, class: 0 }));
        assert!(Device::parse(&mouse[..17]).is_err() && Device::parse(&[0; 18]).is_err());
        assert_eq!(control_packet(&mouse[..8], false), Ok(64));
        let usb3 = [18, 1, 0x20, 3, 0, 0, 0, 9];
        assert_eq!(control_packet(&usb3, true), Ok(512));
        assert!(control_packet(&usb3, false).is_err() && control_packet(&mouse[..8], true).is_err());
        assert!(control_packet(&mouse, false).is_err());
    }
}
