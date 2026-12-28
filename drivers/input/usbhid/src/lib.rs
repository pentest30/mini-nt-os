//! USB keyboards and mice (M9, `docs/compat/m9-usb.md`): what their reports say,
//! as the keys and moves that win32k takes (KEYBOARD_INPUT_DATA,
//! MOUSE_INPUT_DATA). Written from two public specifications: "Device Class
//! Definition for Human Interface Devices (HID)", revision 1.11, and "HID Usage
//! Tables", 1.12.
//!
//! The crate reads and writes no hardware: `ntoskrnl::usb` gives it the reports.
//!
//! A keyboard is used in its boot protocol, a report of 8 bytes that every
//! keyboard knows ([`keyboard`]). A mouse says itself what its report holds
//! ([`report`]): the wheel, and the positions of a tablet, are not in the boot
//! protocol ([`mouse`]).

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod keyboard;
pub mod mouse;
pub mod queue;
pub mod report;

/// The class of an interface for people (HID 4.1), and its subclass and
/// protocols: an interface that also knows the boot protocol, of a keyboard or
/// of a mouse (HID 4.2, 4.3).
pub const CLASS: u8 = 3;
pub const BOOT: u8 = 1;
pub const BOOT_KEYBOARD: u8 = 1;
pub const BOOT_MOUSE: u8 = 2;

/// What a request of the class is about: an interface.
pub const TO_INTERFACE: u8 = 0x21;
pub const FROM_INTERFACE: u8 = 0x81;
/// The requests of the class (HID 7.2): the value of SET_PROTOCOL chooses the
/// boot protocol (0) or the report protocol (1); that of SET_IDLE, a time in its
/// high byte, 0 for a report only when something changes.
pub const SET_IDLE: u8 = 0x0A;
pub const SET_PROTOCOL: u8 = 0x0B;
/// The type of a report descriptor (HID 7.1).
pub const REPORT_DESCRIPTOR: u8 = 0x22;
