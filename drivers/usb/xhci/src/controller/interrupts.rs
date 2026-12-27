//! The interrupts of the controller, apart from it: the handler comes while the
//! thread drives the controller.

use super::{ENABLED, EVENT, IMAN, PENDING, USBSTS};
use crate::capabilities::{Capabilities, INTERRUPTER};
use crate::registers::Registers;

/// # IRQL
/// Any, for every method: accesses to the controller, no lock.
pub struct Interrupts<R: Registers> {
    registers: R,
    status: usize,
    management: usize,
}

impl<R: Registers> Interrupts<R> {
    /// The interrupts of the controller of `registers`, which said
    /// `capabilities` of itself. It has none before
    /// [`super::Controller::bring_up`].
    pub fn new(registers: R, capabilities: &Capabilities) -> Self {
        Self {
            registers,
            status: capabilities.operational + USBSTS,
            management: capabilities.runtime + INTERRUPTER + IMAN,
        }
    }

    /// In the interrupt handler: whether the controller has events to read. If
    /// so, it interrupts again only once the thread has read them
    /// ([`super::Controller::serve`]).
    pub fn claim(&self) -> bool {
        let status = self.registers.read(self.status);
        // All ones: its card is gone.
        if status == u32::MAX || status & EVENT == 0 {
            return false;
        }
        // The event bit first, then the interrupter's (xHCI 5.4.2).
        self.registers.write(self.status, EVENT);
        self.registers.write(self.management, PENDING | ENABLED);
        true
    }
}
