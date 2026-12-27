//! The register of a port, PORTSC (xHCI 5.4.8). Writing it back as it was read
//! would act: some of its bits are cleared by writing 1, the one that says the
//! port is enabled among them.

/// A device is there; the port carries its traffic; power.
const CONNECTED: u32 = 1 << 0;
const ENABLED: u32 = 1 << 1;
const POWER: u32 = 1 << 9;
const SPEED_SHIFT: u32 = 10;
/// The bits that keep what is written there: power, the indicator, what wakes
/// the machine.
const KEPT: u32 = POWER | 0b11 << 14 | 0b111 << 25;
/// What changed, cleared by writing 1: the connection, the enabling, a warm
/// reset, an over-current, a reset, the link, its configuration.
const CHANGES: u32 = 0x7F << 17;

/// The speed of a device (xHCI 7.2.2.1.1, the default identifiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    /// 12 Mbit/s: most keyboards and mice.
    Full,
    /// 1.5 Mbit/s: the oldest and cheapest.
    Low,
    /// 480 Mbit/s.
    High,
    /// 5 Gbit/s and more, on a port of USB 3.
    Super,
}

impl Speed {
    /// # IRQL
    /// Any.
    pub fn name(self) -> &'static str {
        match self {
            Speed::Full => "full speed",
            Speed::Low => "low speed",
            Speed::High => "high speed",
            Speed::Super => "super speed",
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
            4.. => Some(Speed::Super),
            0 => None,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_is_written_back_without_disabling_it() {
        // Connected, enabled, powered, high speed; connection and reset changed.
        let port = Port(CONNECTED | ENABLED | POWER | 3 << SPEED_SHIFT | 1 << 17 | 1 << 21);
        assert_eq!((port.connected(), port.enabled(), port.speed()), (true, true, Some(Speed::High)));
        assert_eq!(port.acknowledged(), POWER | 1 << 17 | 1 << 21);
        assert_eq!(port.powered_on(), POWER, "it acknowledges nothing");
        assert_eq!(Port(POWER).speed(), None);
    }
}
