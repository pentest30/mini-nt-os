//! The interrupts of the card. Its line is level-triggered: the card holds it as
//! long as a cause that IMS opened stays in ICR.
//!
//! The interrupt handler takes the causes and closes them all
//! ([`Interrupts::claim`]); the thread that serves the card opens them again
//! once it has read every frame ([`Interrupts::open`]). In between, the card
//! interrupts nobody, however many frames come.

use core::sync::atomic::{AtomicBool, Ordering};

use super::{Card, Link, Registers, ICR, ICS, IMC, IMS};

/// The link went up or down.
pub(super) const LINK_CHANGED: u32 = 1 << 2;
/// A frame was received (its delay timer, 0 here, expired).
pub(super) const RECEIVED: u32 = 1 << 7;
/// The causes that interrupt. Not the end of a sending: the stack tries a full
/// card again by itself.
pub(super) const CAUSES: u32 = LINK_CHANGED | RECEIVED;

/// The interrupts of a [`Card`], apart from it: the handler comes while a thread
/// drives the card. It uses the interrupt registers alone, which the card's
/// other methods leave to it, and the status.
///
/// # IRQL
/// Any, for every method: accesses to the card, no lock.
pub struct Interrupts<R: Registers> {
    registers: R,
    /// The causes are open since the last interrupt.
    open: AtomicBool,
    link_changed: AtomicBool,
}

impl<R: Registers + Clone> Card<R> {
    /// The card's interrupts, closed.
    ///
    /// # IRQL
    /// Any.
    pub fn interrupts(&self) -> Interrupts<R> {
        Interrupts {
            registers: self.registers.clone(),
            open: AtomicBool::new(false),
            link_changed: AtomicBool::new(false),
        }
    }
}

impl<R: Registers> Interrupts<R> {
    /// In the interrupt handler: whether the card has a cause to interrupt. If
    /// so, it is taken, and the card closed until [`Interrupts::open`].
    ///
    /// A cause that came while the card was closed counts, whoever interrupted
    /// on a shared line: the caller has the card served, which costs a look.
    pub fn claim(&self) -> bool {
        // Reading the causes clears them.
        let causes = self.registers.read(ICR);
        if causes == 0 {
            return false;
        }
        self.close();
        if causes & LINK_CHANGED != 0 {
            self.link_changed.store(true, Ordering::Release);
        }
        true
    }

    /// Opens the causes. Whether they were closed: what came meanwhile may not
    /// interrupt, so the caller looks at the card once more before it waits.
    pub fn open(&self) -> bool {
        if self.open.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.registers.write(IMS, CAUSES);
        true
    }

    /// Closes every cause.
    pub fn close(&self) {
        self.registers.write(IMC, u32::MAX);
        self.open.store(false, Ordering::Release);
    }

    /// Makes the card interrupt as if a frame had come, once open: a driver
    /// finds out so whether its interrupts arrive.
    pub fn raise(&self) {
        self.registers.write(ICS, RECEIVED);
    }

    /// Whether the link changed since the last call.
    pub fn link_changed(&self) -> bool {
        self.link_changed.swap(false, Ordering::AcqRel)
    }

    /// As [`Card::link`].
    pub fn link(&self) -> Option<Link> {
        super::link_of(&self.registers)
    }
}
