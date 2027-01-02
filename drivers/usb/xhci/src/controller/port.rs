//! The register of a port, PORTSC (xHCI 5.4.8). Writing it back as it was read
//! would act: some of its bits are cleared by writing 1, the one that says the
//! port is enabled among them.

/// A device is there; the port carries its traffic; power.
const CONNECTED: u32 = 1 << 0;
const ENABLED: u32 = 1 << 1;
const RESET: u32 = 1 << 4;
/// On a port of USB 3: the link trains again from the beginning.
const WARM_RESET: u32 = 1 << 31;
const POWER: u32 = 1 << 9;
const SPEED_SHIFT: u32 = 10;
/// The bits that keep what is written there: power, the indicator, what wakes
/// the machine.
const KEPT: u32 = POWER | 0b11 << 14 | 0b111 << 25;
/// What changed, cleared by writing 1: the connection, the enabling, a warm
/// reset, an over-current, a reset, the link, its configuration.
const CHANGES: u32 = 0x7F << 17;
const CONNECTION_CHANGED: u32 = 1 << 17;

/// The speed of a device (xHCI 7.2.2.1.1, the default identifiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    /// 12 Mbit/s: most keyboards and mice.
    Full,
    /// 1.5 Mbit/s: the oldest and cheapest.
    Low,
    /// 480 Mbit/s.
    High,
    /// 5 Gbit/s, on a port of USB 3.
    Super,
    /// 10 Gbit/s and more.
    SuperPlus,
}

impl Speed {
    /// The number that stands for it in a port and in a slot.
    pub(super) fn identifier(self) -> u8 {
        match self {
            Speed::Full => 1,
            Speed::Low => 2,
            Speed::High => 3,
            Speed::Super => 4,
            Speed::SuperPlus => 5,
        }
    }

    /// # IRQL
    /// Any.
    pub fn name(self) -> &'static str {
        match self {
            Speed::Full => "full speed",
            Speed::Low => "low speed",
            Speed::High => "high speed",
            Speed::Super => "super speed",
            Speed::SuperPlus => "super speed plus",
        }
    }
}

/// The state of a port, as read.
///
/// # IRQL
/// Any, for every method: it is a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port(pub(super) u32);

impl Port {
    pub fn connected(self) -> bool {
        self.0 & CONNECTED != 0
    }

    pub fn enabled(self) -> bool {
        self.0 & ENABLED != 0
    }

    /// The speed of its device; `None` while the port does not know it: one of
    /// USB 2 finds it out by its reset.
    pub fn speed(self) -> Option<Speed> {
        match self.0 >> SPEED_SHIFT & 0xF {
            1 => Some(Speed::Full),
            2 => Some(Speed::Low),
            3 => Some(Speed::High),
            4 => Some(Speed::Super),
            5.. => Some(Speed::SuperPlus),
            0 => None,
        }
    }

    pub(super) fn resetting(self) -> bool {
        self.0 & RESET != 0
    }

    /// A device came or went since it was last acknowledged.
    pub(super) fn connection_changed(self) -> bool {
        self.0 & CONNECTION_CHANGED != 0
    }

    /// The value to write to reset the device.
    pub(super) fn reset(self) -> u32 {
        self.0 & KEPT | RESET
    }

    /// The value to write to train the link of a port of USB 3 again.
    pub(super) fn warm_reset(self) -> u32 {
        self.0 & KEPT | WARM_RESET
    }

    /// The value to write to clear what changed, and nothing else.
    pub(super) fn acknowledged(self) -> u32 {
        self.0 & (KEPT | CHANGES)
    }

    /// The value to write to power the port.
    pub(super) fn powered_on(self) -> u32 {
        self.0 & KEPT | POWER
    }
}

/// A set of ports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ports([u32; 8]);

impl Ports {
    pub fn insert(&mut self, port: u8) {
        self.0[usize::from(port) / 32] |= 1 << (port % 32);
    }

    pub fn remove(&mut self, port: u8) {
        self.0[usize::from(port) / 32] &= !(1 << (port % 32));
    }

    pub fn contains(self, port: u8) -> bool {
        self.0[usize::from(port) / 32] & 1 << (port % 32) != 0
    }

    pub fn first(self) -> Option<u8> {
        let word = self.0.iter().position(|&word| word != 0)?;
        Some((word as u32 * 32 + self.0[word].trailing_zeros()) as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_of_ports_holds_all_of_them() {
        let mut ports = Ports::default();
        assert_eq!(ports.first(), None);
        [255, 32, 31].into_iter().for_each(|port| ports.insert(port));
        assert!(ports.contains(255) && ports.contains(31) && !ports.contains(33));
        assert_eq!(ports.first(), Some(31));
        ports.remove(31);
        assert_eq!(ports.first(), Some(32));
    }

    #[test]
    fn a_port_is_written_back_without_disabling_it() {
        // Connected, enabled, powered, high speed; connection and reset changed.
        let port = Port(CONNECTED | ENABLED | POWER | 3 << SPEED_SHIFT | 1 << 17 | 1 << 21);
        assert_eq!((port.connected(), port.enabled(), port.speed()), (true, true, Some(Speed::High)));
        assert_eq!(port.acknowledged(), POWER | 1 << 17 | 1 << 21);
        assert_eq!(port.powered_on(), POWER, "it acknowledges nothing");
        assert_eq!((port.reset(), port.warm_reset()), (POWER | RESET, POWER | WARM_RESET));
        assert_eq!(Port(POWER).speed(), None);
    }
}
