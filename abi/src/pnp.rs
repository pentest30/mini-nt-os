//! What the user-mode PnP manager (`umpnpmgr`) asks the kernel about the
//! devices of the machine (NtPlugPlayControl), the state of a device
//! (`DN_*`, `CM_PROB_*`), and the device setup classes that Mino puts its
//! devices in. Layouts and values of ReactOS 0.4.16's SDK
//! (`sdk/include/ndk/iotypes.h`, `psdk/cfg.h`, `psdk/devguid.h`).

use core::mem::{offset_of, size_of};

use crate::ks::{Guid, GUID_DEVCLASS_MEDIA, GUID_DEVCLASS_NET};
use crate::peb32::UnicodeString32;

/// PLUGPLAY_CONTROL_CLASS: PlugPlayControlDeviceStatus.
pub const PLUG_PLAY_CONTROL_DEVICE_STATUS: u32 = 0x0E;

/// PLUGPLAY_CONTROL_STATUS_DATA: the state of the device that an instance
/// path names.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PlugPlayStatusData32 {
    pub device_instance: UnicodeString32,
    /// [`PNP_GET_DEVICE_STATUS`], `PNP_SET_DEVICE_STATUS` (1) or
    /// `PNP_CLEAR_DEVICE_STATUS` (2).
    pub operation: u32,
    /// `DN_*`.
    pub device_status: u32,
    /// `CM_PROB_*`.
    pub device_problem: u32,
}

const _: () = {
    assert!(size_of::<PlugPlayStatusData32>() == 0x14);
    assert!(offset_of!(PlugPlayStatusData32, operation) == 0x08);
    assert!(offset_of!(PlugPlayStatusData32, device_status) == 0x0C);
    assert!(offset_of!(PlugPlayStatusData32, device_problem) == 0x10);
};

pub const PNP_GET_DEVICE_STATUS: u32 = 0;

/// The root of the device tree, which no one enumerated.
pub const DN_ROOT_ENUMERATED: u32 = 0x0000_0001;
pub const DN_DRIVER_LOADED: u32 = 0x0000_0002;
pub const DN_STARTED: u32 = 0x0000_0008;
pub const DN_HAS_PROBLEM: u32 = 0x0000_0400;

/// The device cannot start.
pub const CM_PROB_FAILED_START: u32 = 0x0A;
/// The drivers for the device are not installed.
pub const CM_PROB_FAILED_INSTALL: u32 = 0x1C;

/// A device setup class: the name and the GUID that a device has under `Enum`,
/// the GUID naming its key under `Control\Class`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupClass {
    pub name: &'static str,
    pub guid: Guid,
}

impl SetupClass {
    /// One of the classes whose GUIDs differ only by their first field.
    const fn of_the_system(name: &'static str, data1: u32) -> Self {
        Self { name, guid: Guid::new(data1, 0xE325, 0x11CE, [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]) }
    }

    pub const CD_DRIVE: Self = Self::of_the_system("CDROM", 0x4D36_E965);
    pub const DISK_DRIVE: Self = Self::of_the_system("DiskDrive", 0x4D36_E967);
    pub const DISPLAY: Self = Self::of_the_system("Display", 0x4D36_E968);
    /// The controllers of ATA disks.
    pub const HDC: Self = Self::of_the_system("hdc", 0x4D36_E96A);
    pub const KEYBOARD: Self = Self::of_the_system("Keyboard", 0x4D36_E96B);
    pub const MOUSE: Self = Self::of_the_system("Mouse", 0x4D36_E96F);
    /// The other disk controllers.
    pub const SCSI_ADAPTER: Self = Self::of_the_system("SCSIAdapter", 0x4D36_E97B);
    pub const SYSTEM: Self = Self::of_the_system("System", 0x4D36_E97D);
    /// « Other Devices »: those without a driver.
    pub const UNKNOWN: Self = Self::of_the_system("Unknown", 0x4D36_E97E);
    pub const MEDIA: Self = Self { name: "MEDIA", guid: GUID_DEVCLASS_MEDIA };
    pub const NET: Self = Self { name: "Net", guid: GUID_DEVCLASS_NET };
    pub const PROCESSOR: Self = Self {
        name: "Processor",
        guid: Guid::new(0x5012_7DC3, 0x0F36, 0x415E, [0xA6, 0xCC, 0x4C, 0xB3, 0xBE, 0x91, 0x0B, 0x65]),
    };
    /// The controllers of USB ports, and hubs.
    pub const USB: Self = Self {
        name: "USB",
        guid: Guid::new(0x36FC_9E60, 0xC465, 0x11CF, [0x80, 0x56, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00]),
    };
}
