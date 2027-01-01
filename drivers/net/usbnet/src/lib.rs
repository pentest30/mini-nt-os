//! The network card that a phone plays on USB when it shares its Internet (M9,
//! `docs/compat/m9-telephone.md`): which interfaces it has ([`Function::find`]), how
//! it is put in service ([`rndis::start`]), and how its transfers hold the Ethernet
//! frames ([`rndis`]).
//!
//! The crate reads and writes no hardware: `ntoskrnl::usb` gives it the descriptors,
//! passes its requests ([`Control`]) and its transfers. Nothing that a phone says is
//! trusted: a length or a place that does not fit is refused.
//!
//! The only protocol so far is RNDIS, that of most Android phones. Not yet:
//! CDC-NCM, that of some recent ones, and CDC-ECM, that of some adapters.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;

pub mod frames;
pub mod rndis;

/// Why a phone is left alone.
pub type Failure = &'static str;

/// The longest Ethernet frame, header included, without its check sequence; and the
/// header alone.
pub const MAXIMUM_FRAME: usize = 1514;
const ETHERNET_HEADER: usize = 14;

/// An endpoint of a device, as its descriptor says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Its number, 1 to 15.
    pub number: u8,
    pub packet: u16,
    pub interval: u8,
}

/// The two interfaces by which a device plays a network card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    /// The number of the interface that takes the requests.
    pub control: u8,
    /// Where it says, by interrupts, that an answer is ready.
    pub notices: Option<Endpoint>,
    /// The data, in bulk: what it gives, and what it takes.
    pub input: Endpoint,
    pub output: Endpoint,
}

/// The types of descriptors.
const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
/// The class, the subclass and the protocol of an interface that speaks RNDIS: as
/// its documentation says ("Remote NDIS to USB Mapping"), then as the USB-IF numbers
/// it among the wireless controllers, and among the miscellaneous ("RNDIS over
/// Ethernet").
const RNDIS: [[u8; 3]; 3] = [[0x02, 0x02, 0xFF], [0xE0, 0x01, 0x03], [0xEF, 0x04, 0x01]];
/// The class of an interface that carries the data of another.
const DATA: u8 = 0x0A;

/// An interface being read.
#[derive(Default)]
struct Interface {
    number: u8,
    kind: [u8; 3],
    notices: Option<Endpoint>,
    input: Option<Endpoint>,
    output: Option<Endpoint>,
}

impl Interface {
    /// The endpoint that the descriptor `body` describes: the first of each kind is
    /// the one.
    fn take(&mut self, body: &[u8]) {
        let &[_, _, address, attributes, low, high, interval, ..] = body else { return };
        let (number, packet) = (address & 0xF, u16::from_le_bytes([low, high]) & 0x7FF);
        if number == 0 || packet == 0 {
            return;
        }
        let place = match (attributes & 0b11, address & 0x80 != 0) {
            (0b11, true) => &mut self.notices,
            (0b10, true) => &mut self.input,
            (0b10, false) => &mut self.output,
            _ => return,
        };
        place.get_or_insert(Endpoint { number, packet, interval });
    }
}

impl Function {
    /// The network card among the `descriptors` of a configuration, each with its
    /// type; `None` if the device plays none that Mino knows. A phone may have other
    /// interfaces: its files, its modem.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (it allocates).
    pub fn find<'a>(descriptors: impl Iterator<Item = (u8, &'a [u8])>) -> Option<Self> {
        let mut interfaces: Vec<Interface> = Vec::new();
        // The other settings of an interface are not read.
        let mut is_read = false;
        for (kind, body) in descriptors {
            match (kind, body) {
                (INTERFACE, &[_, _, number, setting, _, class, subclass, protocol, ..]) => {
                    is_read = setting == 0;
                    if is_read {
                        interfaces.push(Interface { number, kind: [class, subclass, protocol], ..Default::default() });
                    }
                }
                (ENDPOINT, body) if is_read => interfaces.iter_mut().last()?.take(body),
                _ => {}
            }
        }
        let place = interfaces.iter().position(|interface| RNDIS.contains(&interface.kind))?;
        let data = interfaces[place..].iter().find(|interface| interface.kind[0] == DATA)?;
        Some(Self {
            control: interfaces[place].number,
            notices: interfaces[place].notices,
            input: data.input?,
            output: data.output?,
        })
    }
}

/// The requests to the device, which its driver passes.
///
/// # IRQL
/// PASSIVE_LEVEL, for every method; all wait.
pub trait Control {
    /// Sends the request `setup` (the kind, the request, the value, the index), which
    /// brings `length` bytes back at most: those that came, none if it is refused.
    fn ask(&mut self, setup: [u8; 6], length: usize) -> Result<Vec<u8>, Failure>;

    /// Sends the request `setup` with `data`.
    fn tell(&mut self, setup: [u8; 6], data: &[u8]) -> Result<(), Failure>;

    fn pause(&mut self, milliseconds: u64);
}

/// The word of 32 bits at `offset` of `bytes`.
fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let word = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(word.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The descriptors one after the other, as the USB driver gives them.
    fn list(bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
        let mut rest = bytes;
        core::iter::from_fn(move || {
            let (body, next) = rest.split_at_checked(usize::from(*rest.first()?))?;
            rest = next;
            Some((*body.get(1)?, body))
        })
    }

    /// A phone that shares its Internet and its files: an interface of its own, then
    /// the card (an association, its two interfaces), then a modem.
    fn phone(kind: [u8; 3]) -> Vec<u8> {
        let [class, subclass, protocol] = kind;
        [
            &[9, 2, 0, 0, 5, 1, 0, 0xC0, 250][..],
            &[9, 4, 0, 0, 3, 6, 1, 1, 0, 7, 5, 0x81, 2, 0, 2, 0, 7, 5, 0x01, 2, 0, 2, 0, 7, 5, 0x82, 3, 28, 0, 6],
            &[8, 11, 1, 2, class, subclass, protocol, 0],
            &[9, 4, 1, 0, 1, class, subclass, protocol, 0, 5, 0x24, 0, 0x10, 1, 5, 0x24, 6, 1, 2],
            &[7, 5, 0x83, 3, 8, 0, 9],
            &[9, 4, 2, 0, 2, 0x0A, 0, 0, 0, 7, 5, 0x84, 2, 0, 2, 0, 7, 5, 0x02, 2, 0, 2, 0],
            &[9, 4, 3, 0, 1, 2, 2, 1, 0, 7, 5, 0x85, 3, 10, 0, 9],
            &[9, 4, 4, 0, 2, 0x0A, 0, 0, 0, 7, 5, 0x86, 2, 0, 2, 0, 7, 5, 0x03, 2, 0, 2, 0],
        ]
        .concat()
    }

    #[test]
    fn the_card_of_a_phone_is_found_among_its_interfaces() {
        let bulk = |number| Endpoint { number, packet: 512, interval: 0 };
        let notices = Some(Endpoint { number: 3, packet: 8, interval: 9 });
        let card = Function { control: 1, notices, input: bulk(4), output: bulk(2) };
        for kind in RNDIS {
            assert_eq!(Function::find(list(&phone(kind))), Some(card), "{kind:x?}");
        }
        // Without sharing: a modem is not a card.
        assert_eq!(Function::find(list(&phone([2, 2, 1]))), None);
        assert_eq!(Function::find(list(&[])), None);
    }

    #[test]
    fn a_card_without_its_data_is_none() {
        let whole = phone(RNDIS[0]);
        // Its interface of data has no endpoint, or only one.
        let data = whole.windows(3).position(|bytes| bytes == [9, 4, 2]).expect("its interface");
        for endpoints in [0, 7] {
            let cut = [&whole[..data + 9 + endpoints], &whole[data + 23..data + 23 + 16]].concat();
            assert_eq!(Function::find(list(&cut)), None);
        }
        // Whatever is damaged, the reading ends.
        for at in 0..whole.len() {
            for value in [0, 1, 2, 4, 5, 0xFF] {
                let mut bytes = whole.clone();
                bytes[at] = value;
                let _ = Function::find(list(&bytes));
            }
            let _ = Function::find(list(&whole[..at]));
        }
    }
}
