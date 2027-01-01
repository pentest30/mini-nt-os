//! xHCI, the controller of the USB ports of a PC (M9, `docs/compat/m9-usb.md`),
//! written from two public specifications: "eXtensible Host Controller
//! Interface for Universal Serial Bus", revision 1.2 (cited as xHCI), and
//! "Universal Serial Bus Specification", revision 2.0.
//!
//! The driver and the controller talk by rings in memory ([`ring`]): the driver
//! pushes commands and transfers, the controller answers with events. A
//! doorbell register says that a ring has something new; an interrupt says that
//! the event ring has.
//!
//! [`controller::Controller`] is driven at PASSIVE_LEVEL by one thread, which
//! waits through [`System`]. [`controller::Interrupts`] is the part that the
//! interrupt handler uses.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use hal::dma::Dma;

pub mod capabilities;
pub mod controller;
pub mod descriptors;
pub mod registers;
mod ring;

/// What the driver asks of the kernel.
pub trait System {
    /// A zeroed block of 2^`order` pages, contiguous, aligned on its size, under
    /// 4 GiB, given for good. `None` without memory.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn memory(&mut self, order: usize) -> Option<Dma>;

    /// A clock, in milliseconds.
    ///
    /// # IRQL
    /// Any.
    fn now(&self) -> u64;

    /// Waits for the controller's interrupt, `milliseconds` at most. It may come
    /// back early: the caller looks again.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    fn wait(&mut self, milliseconds: u64);

    /// The endpoint `endpoint` of the device of `slot` gave `report`, by an
    /// interrupt ([`controller::Controller::listen`]). Comes while the controller
    /// serves its events, whatever it waits for.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn report(&mut self, slot: u8, endpoint: u8, report: &[u8]);

    /// The device of `slot` gave `transfer` in bulk
    /// ([`controller::Controller::open`]), [`controller::RECEIVE_BYTES`] at most.
    /// Comes as [`System::report`].
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn received(&mut self, slot: u8, transfer: &[u8]);

    /// What goes next in bulk to the device of `slot`, written at the beginning of
    /// `transfer`, of [`controller::SEND_BYTES`]: its length, or `None` if nothing
    /// does. Asked while the controller serves its events, when a buffer is free:
    /// who has something new wakes the thread out of [`System::wait`].
    ///
    /// A device sees the end of a transfer by a packet that is not full: one of
    /// whole packets has to be made longer, as its protocol allows.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn supply(&mut self, slot: u8, transfer: &mut [u8]) -> Option<usize>;
}

/// Why a controller, or a device on it, is left alone.
pub type Failure = &'static str;
