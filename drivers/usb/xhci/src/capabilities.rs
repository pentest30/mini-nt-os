//! What the controller says of itself: its capability registers (xHCI 5.3) and
//! its list of extended capabilities (xHCI 7). Read-only, and not trusted: the
//! places they give must be in the BAR.

use crate::registers::Registers;
use crate::Failure;

/// CAPLENGTH (the low byte: where the operational registers begin) and
/// HCIVERSION (the high half, in BCD).
const CAPLENGTH: usize = 0x00;
const HCSPARAMS1: usize = 0x04;
const HCSPARAMS2: usize = 0x08;
const HCCPARAMS1: usize = 0x10;
const DBOFF: usize = 0x14;
const RTSOFF: usize = 0x18;

/// HCCPARAMS1: contexts of 64 bytes instead of 32.
const LARGE_CONTEXTS: u32 = 1 << 2;
/// HCCPARAMS1: the driver powers each port.
const PORT_POWER_CONTROL: u32 = 1 << 3;

/// Extended capabilities: the firmware's hold on the controller, and which USB
/// revision a range of ports speaks.
const LEGACY_SUPPORT: u32 = 1;
const SUPPORTED_PROTOCOL: u32 = 2;
/// How many extended capabilities are looked at: a list that loops ends there.
const MOST_EXTENDED: usize = 64;

/// The operational registers before the ports', and the registers of a port.
pub(crate) const PORTS: usize = 0x400;
pub(crate) const PORT_BYTES: usize = 0x10;
/// The registers of the first interrupter, in the runtime registers.
pub(crate) const INTERRUPTER: usize = 0x20;
const INTERRUPTER_BYTES: usize = 0x20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// The revision of the interface, in BCD: 0x0100 is 1.0.
    pub version: u16,
    /// The most devices it holds.
    pub slots: u8,
    /// Its ports, numbered from 1. A USB 3 connector counts twice: one port for
    /// USB 2, one for USB 3.
    pub ports: u8,
    /// The size of a context.
    pub(crate) context_bytes: usize,
    /// The pages the controller wants for itself.
    pub(crate) scratchpads: usize,
    pub(crate) port_power: bool,
    /// Where the other registers are in the BAR.
    pub(crate) operational: usize,
    pub(crate) runtime: usize,
    pub(crate) doorbells: usize,
    /// Where USBLEGSUP is, if the firmware may hold the controller.
    pub(crate) legacy: Option<usize>,
    /// The ports of USB 2, one bit each, port 0 unused.
    usb2: [u32; 8],
}

impl Capabilities {
    /// Reads them in a BAR of `bytes` bytes.
    ///
    /// # Errors
    /// The registers make no sense.
    ///
    /// # IRQL
    /// Any.
    pub fn read(registers: &impl Registers, bytes: usize) -> Result<Self, Failure> {
        if bytes < RTSOFF + 4 {
            return Err("its BAR is too small");
        }
        let first = registers.read(CAPLENGTH);
        if first == u32::MAX {
            return Err("it does not answer");
        }
        let [structure1, structure2, capability] =
            [HCSPARAMS1, HCSPARAMS2, HCCPARAMS1].map(|offset| registers.read(offset));
        let slots = structure1 as u8;
        let ports = (structure1 >> 24) as u8;
        let mut capabilities = Self {
            version: (first >> 16) as u16,
            slots,
            ports,
            context_bytes: if capability & LARGE_CONTEXTS != 0 { 64 } else { 32 },
            scratchpads: ((structure2 >> 21 & 0x1F) << 5 | structure2 >> 27) as usize,
            port_power: capability & PORT_POWER_CONTROL != 0,
            operational: (first & 0xFF) as usize,
            runtime: (registers.read(RTSOFF) & !0x1F) as usize,
            doorbells: (registers.read(DBOFF) & !0x3) as usize,
            legacy: None,
            usb2: [0; 8],
        };
        if slots == 0 || ports == 0 {
            return Err("it has no port or no slot");
        }
        let ends = [
            capabilities.operational + PORTS + usize::from(ports) * PORT_BYTES,
            capabilities.runtime + INTERRUPTER + INTERRUPTER_BYTES,
            capabilities.doorbells + 4 * (usize::from(slots) + 1),
        ];
        if !capabilities.operational.is_multiple_of(4) || ends.into_iter().any(|end| end > bytes) {
            return Err("its registers are outside its BAR");
        }
        capabilities.read_extended(registers, bytes, (capability >> 16) as usize * 4);
        Ok(capabilities)
    }

    /// Follows the list of extended capabilities from `offset` (0: none).
    fn read_extended(&mut self, registers: &impl Registers, bytes: usize, mut offset: usize) {
        let mut protocols = false;
        for _ in 0..MOST_EXTENDED {
            if offset == 0 || offset + 12 > bytes {
                break;
            }
            let header = registers.read(offset);
            match header & 0xFF {
                LEGACY_SUPPORT => self.legacy = Some(offset),
                SUPPORTED_PROTOCOL => {
                    protocols = true;
                    let range = registers.read(offset + 8);
                    let (first, count) = (range & 0xFF, range >> 8 & 0xFF);
                    // The major revision; USB 1.1 devices use the ports of USB 2.
                    if header >> 24 == 2 {
                        (first..first + count).for_each(|port| self.add_usb2(port));
                    }
                }
                _ => {}
            }
            let next = (header >> 8 & 0xFF) as usize * 4;
            if next == 0 {
                break;
            }
            offset += next;
        }
        // A controller that says nothing of its ports: any may be of USB 2.
        if !protocols {
            (1..=u32::from(self.ports)).for_each(|port| self.add_usb2(port));
        }
    }

    fn add_usb2(&mut self, port: u32) {
        if (1..=u32::from(self.ports)).contains(&port) {
            self.usb2[port as usize / 32] |= 1 << (port % 32);
        }
    }

    /// Whether `port` speaks USB 2, and so USB 1.1: the keyboards and mice.
    ///
    /// # IRQL
    /// Any.
    pub fn is_usb2(&self, port: u8) -> bool {
        self.usb2[usize::from(port) / 32] & 1 << (port % 32) != 0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct Fixed(BTreeMap<usize, u32>);

    impl Registers for Fixed {
        fn read(&self, offset: usize) -> u32 {
            self.0.get(&offset).copied().unwrap_or(0)
        }

        fn write(&self, _offset: usize, _value: u32) {
            panic!("the capabilities are read-only");
        }
    }

    /// QEMU's: 64 slots, 4 ports of USB 2 then 4 of USB 3, 32-byte contexts.
    fn qemu() -> BTreeMap<usize, u32> {
        BTreeMap::from([
            (CAPLENGTH, 0x0100_0040),
            (HCSPARAMS1, 0x0800_1040),
            (HCSPARAMS2, 0x0000_000F),
            (HCCPARAMS1, 0x0008_7001),
            (DBOFF, 0x2000),
            (RTSOFF, 0x1000),
            (0x20, 0x0200_0402),
            (0x28, 0x0000_0401),
            (0x30, 0x0300_0002),
            (0x38, 0x0000_0405),
        ])
    }

    fn read(registers: BTreeMap<usize, u32>) -> Result<Capabilities, Failure> {
        Capabilities::read(&Fixed(registers), 0x4000)
    }

    #[test]
    fn the_registers_of_qemu_make_sense() {
        let found = read(qemu()).expect("QEMU's");
        assert_eq!((found.version, found.slots, found.ports), (0x0100, 64, 8));
        assert_eq!((found.operational, found.runtime, found.doorbells), (0x40, 0x1000, 0x2000));
        assert_eq!((found.context_bytes, found.scratchpads, found.port_power), (32, 0, false));
        assert_eq!(found.legacy, None);
        let usb2: Vec<u8> = (0..=8).filter(|&port| found.is_usb2(port)).collect();
        assert_eq!(usb2, [1, 2, 3, 4]);
    }

    #[test]
    fn a_real_controller_has_larger_contexts_scratchpads_and_a_firmware() {
        let mut registers = qemu();
        // Port power, contexts of 64 bytes; 34 scratchpads, their high bits first.
        registers.insert(HCCPARAMS1, 0x0008_700D);
        registers.insert(HCSPARAMS2, 1 << 21 | 2 << 27);
        registers.insert(0x30, 0x0300_0402);
        registers.insert(0x40, 0x0001_0001);
        let found = read(registers).expect("a real one");
        assert_eq!((found.context_bytes, found.scratchpads, found.port_power), (64, 34, true));
        assert_eq!(found.legacy, Some(0x40));
    }

    #[test]
    fn a_controller_that_makes_no_sense_is_refused() {
        let with = |offset, value| {
            let mut registers = qemu();
            registers.insert(offset, value);
            read(registers)
        };
        assert!(with(CAPLENGTH, u32::MAX).is_err(), "a card gone from the bus");
        assert!(with(HCSPARAMS1, 0x0000_1040).is_err(), "no port");
        assert!(with(DBOFF, 0x3FFC).is_err(), "the doorbells end outside");
        assert!(with(RTSOFF, u32::MAX).is_err());
        assert!(with(CAPLENGTH, 0x0100_0041).is_err(), "misaligned registers");
        assert!(Capabilities::read(&Fixed(qemu()), 16).is_err());
    }

    #[test]
    fn a_list_that_loops_or_leaves_the_bar_ends() {
        let mut registers = qemu();
        // Each capability 0xFF * 4 bytes further: out of the BAR in the end.
        registers.insert(0x20, 0x0200_FF02);
        assert!(read(registers).expect("read").is_usb2(1));
        let mut registers = qemu();
        // Ports past the last one, a count that overflows a byte.
        registers.insert(0x28, 0x0000_FFFF);
        let found = read(registers).expect("read");
        assert!((0..=u8::MAX).all(|port| !found.is_usb2(port)));
    }

    #[test]
    fn without_a_protocol_any_port_may_be_of_usb_2() {
        let mut registers = qemu();
        registers.insert(HCCPARAMS1, 1);
        let found = read(registers).expect("read");
        assert!((1..=8).all(|port| found.is_usb2(port)) && !found.is_usb2(9) && !found.is_usb2(0));
    }
}
