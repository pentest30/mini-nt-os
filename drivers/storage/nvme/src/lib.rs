//! NVMe, the controller and the disk of most recent PCs (M9,
//! `docs/compat/m9-disques.md`), written from a public specification: "NVM
//! Express Base Specification", revision 1.4c (cited as NVMe).
//!
//! [`Disk::bring_up`] resets the controller, gives it a queue for its own
//! commands (the admin queue) and one for the sectors, and takes its first
//! namespace that Mino can read, a [`hal::disk::Drive`]. One command at a time,
//! whose sectors pass through a buffer under 4 GiB; the driver waits for its end
//! by looking at the queue of the answers. No interrupt.
//!
//! The commands are a closed list ([`disk`]): Identify, Set Features (the number of
//! queues), Create I/O Completion Queue, Create I/O Submission Queue; Read, Write
//! and Flush. Nothing here formats, erases or configures a disk.
//!
//! Not yet: more than one namespace, sectors of 4096 bytes, metadata.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod controller;
pub mod disk;
mod identity;
mod queue;

#[cfg(test)]
mod fake;

pub use disk::Disk;
