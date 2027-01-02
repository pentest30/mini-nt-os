//! The disk of a USB stick (M9, `docs/compat/m9-journal.md`): which interface it is
//! ([`Function::find`]), and its commands ([`Disk`]), of the SCSI set, each wrapped
//! for the two endpoints that carry them ([`transport`]).
//!
//! Written from « Universal Serial Bus Mass Storage Class, Bulk-Only Transport »
//! (USB-IF, revision 1.0) and from the SCSI commands of SPC-4 and SBC-3.
//!
//! The crate touches no hardware: `ntoskrnl::usb` gives it the descriptors and passes
//! its transfers ([`Pipe`]). Nothing that a stick says is trusted. The list of its
//! commands is closed: say what it is, be ready, give its size, read, write, and make
//! its writes reach the medium. Where Mino may write is not decided here
//! (`io_manager::journal`).

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

mod commands;
#[cfg(test)]
mod fake;
pub mod transport;

pub use commands::{Disk, MOST_SECTORS, SECTOR_BYTES};

/// Why a stick is left alone.
pub type Failure = &'static str;

/// How a transfer ended that did not go to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The device refused it: its endpoint was halted, and runs again.
    Refused,
    /// The device did not answer, or its transfer failed: nobody knows where it is.
    Lost,
}

/// The two endpoints of a stick, and its requests.
pub trait Pipe {
    /// Gives `data` to the device, in one transfer.
    fn give(&mut self, data: &[u8]) -> Result<(), Stop>;

    /// Takes one transfer of the device, as long as `data` or shorter; how many bytes
    /// came.
    fn take(&mut self, data: &mut [u8]) -> Result<usize, Stop>;

    /// Makes the device forget the command it was at, and both its endpoints begin
    /// again (« reset recovery », 5.3.4).
    fn recover(&mut self) -> Result<(), Failure>;

    fn pause(&mut self, milliseconds: u64);
}

/// An endpoint of a device, as its descriptor says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Its number, 1 to 15.
    pub number: u8,
    pub packet: u16,
    /// How many packets it takes or gives in a row, on USB 3, less one.
    pub burst: u8,
}

/// The interface of a disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub interface: u8,
    pub input: Endpoint,
    pub output: Endpoint,
}

/// The types of descriptors: an interface, an endpoint, and what USB 3 adds after one.
const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
const COMPANION: u8 = 0x30;
/// Mass storage, the SCSI commands, « bulk only ».
const DISK: [u8; 3] = [0x08, 0x06, 0x50];

impl Function {
    /// The first disk among `descriptors`, those of a configuration, each with its
    /// type; `None` if the device plays none.
    pub fn find<'a>(descriptors: impl Iterator<Item = (u8, &'a [u8])>) -> Option<Self> {
        let mut interface = None;
        let (mut input, mut output): (Option<Endpoint>, Option<Endpoint>) = (None, None);
        // The endpoint that a companion would be about: whether it gives.
        let mut last = None;
        for (kind, body) in descriptors {
            match (kind, body) {
                (INTERFACE, &[_, _, number, setting, _, class, subclass, protocol, ..]) => {
                    if input.is_some() && output.is_some() {
                        break;
                    }
                    (input, output, last) = (None, None, None);
                    interface = (setting == 0 && [class, subclass, protocol] == DISK).then_some(number);
                }
                (ENDPOINT, &[_, _, address, attributes, low, high, ..]) if interface.is_some() => {
                    let (number, packet) = (address & 0xF, u16::from_le_bytes([low, high]) & 0x7FF);
                    last = None;
                    if attributes & 0b11 != 0b10 || number == 0 || packet == 0 {
                        continue;
                    }
                    let gives = address & 0x80 != 0;
                    let end = if gives { &mut input } else { &mut output };
                    if end.is_none() {
                        *end = Some(Endpoint { number, packet, burst: 0 });
                        last = Some(gives);
                    }
                }
                (COMPANION, &[_, _, burst, ..]) => {
                    let end = match last.take() {
                        Some(true) => &mut input,
                        Some(false) => &mut output,
                        None => continue,
                    };
                    if let Some(end) = end {
                        end.burst = burst.min(15);
                    }
                }
                _ => {}
            }
        }
        Some(Self { interface: interface?, input: input?, output: output? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
        let mut rest = bytes;
        core::iter::from_fn(move || {
            let (body, next) = rest.split_at_checked(usize::from(*rest.first()?))?;
            rest = next;
            Some((*body.get(1)?, body))
        })
    }

    #[test]
    fn a_stick_has_a_disk() {
        // A stick of USB 2: a configuration, an interface, two endpoints.
        let stick = [
            &[9, 2, 32, 0, 1, 1, 0, 0x80, 50][..],
            &[9, 4, 0, 0, 2, 8, 6, 0x50, 0],
            &[7, 5, 0x81, 2, 0, 2, 0],
            &[7, 5, 0x02, 2, 0, 2, 0],
        ]
        .concat();
        let end = |number, packet, burst| Endpoint { number, packet, burst };
        let found = Function { interface: 0, input: end(1, 512, 0), output: end(2, 512, 0) };
        assert_eq!(Function::find(list(&stick)), Some(found));
        // Without its second endpoint; and cut anywhere.
        assert_eq!(Function::find(list(&stick[..stick.len() - 7])), None);
        for end in 0..stick.len() {
            assert_eq!(Function::find(list(&stick[..end])), None);
        }
    }

    #[test]
    fn a_stick_of_usb_3_says_its_bursts_after_each_endpoint() {
        let stick = [
            // A keyboard first, whose endpoint is not the disk's.
            &[9, 4, 0, 0, 1, 3, 1, 1, 0][..],
            &[7, 5, 0x83, 3, 8, 0, 7, 6, 0x30, 9, 0, 0, 0],
            &[9, 4, 1, 0, 2, 8, 6, 0x50, 0],
            &[7, 5, 0x02, 2, 0, 4, 0, 6, 0x30, 15, 0, 0, 0],
            &[7, 5, 0x81, 2, 0, 4, 0, 6, 0x30, 3, 0, 0, 0],
            // Its other setting, for another transport.
            &[9, 4, 1, 1, 4, 8, 6, 0x62, 0, 7, 5, 0x84, 2, 0, 4, 0],
        ]
        .concat();
        let end = |number, burst| Endpoint { number, packet: 1024, burst };
        assert_eq!(Function::find(list(&stick)), Some(Function { interface: 1, input: end(1, 3), output: end(2, 15) }));
        // Another protocol than « bulk only ».
        assert_eq!(
            Function::find(list(&[9, 4, 0, 0, 2, 8, 6, 0x62, 0, 7, 5, 0x81, 2, 0, 2, 0, 7, 5, 2, 2, 0, 2, 0])),
            None
        );
    }
}
