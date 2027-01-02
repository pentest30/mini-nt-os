//! The events the kernel gives the EventLog service: what a user finds in the
//! Event Viewer, log « System », source « Mino » (docs/compat/m9-evenements.md). The message
//! is a datagram on the port the service creates; the layout is the one of
//! IO_ERROR_LOG_MESSAGE in ReactOS's NDK headers (`iotypes.h`, `iolog.h`),
//! which serve as its specification.
//!
//! The texts are in `MINOEVT.DLL`, which `xtask` makes from [`EVENTS`]: the
//! service keeps the number of an event and its strings, the viewer puts
//! them together.

use core::mem::size_of;

use crate::lpc::{PortMessage32, PORT_MAXIMUM_MESSAGE_LENGTH};

/// The port of the EventLog service.
pub const ERROR_LOG_PORT: &str = "\\ErrorLogPort";
/// The source of the kernel's events, a key of `Services\EventLog\System`.
pub const SOURCE: &str = "Mino";

/// An event: its number, whose two highest bits say how serious it is as in
/// an NTSTATUS, and its text, where `%1` is its first string.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub id: u32,
    pub text: &'static str,
}

/// Bit 29 is the one of the numbers that are not the system's own.
const INFORMATION: u32 = 0x6000_0000;
const ERROR: u32 = 0xE000_0000;

pub const STARTED: Event = Event { id: INFORMATION | 1, text: "Mino started. Processors: %1. Memory: %2 MB." };
pub const PROGRAM_FAILED: Event =
    Event { id: ERROR | 2, text: "The program %1 (process %2) ended because of an error: %3." };

/// Every event, by number.
pub const EVENTS: &[&Event] = &[&STARTED, &PROGRAM_FAILED];

/// IO_ERROR_LOG_MESSAGE.Type.
const IO_TYPE_ERROR_MESSAGE: u16 = 12;
/// What is before IO_ERROR_LOG_MESSAGE in the data of the datagram: two words the
/// service does not read.
const BEFORE: usize = 8;
/// IO_ERROR_LOG_MESSAGE up to its IO_ERROR_LOG_PACKET, and that packet up to
/// its dump data, of which there is none.
const PACKET: usize = 24;
const TEXTS: usize = PACKET + 40;
/// The strings of an event, and the characters kept of each: with the source, they
/// fit in a message.
pub const MAX_STRINGS: usize = 3;
pub const MAX_CHARACTERS: usize = 32;

const _: () = assert!(
    size_of::<PortMessage32>() + BEFORE + TEXTS + 2 * (SOURCE.len() + 1) + MAX_STRINGS * 2 * (MAX_CHARACTERS + 1)
        <= PORT_MAXIMUM_MESSAGE_LENGTH as usize
);

/// Writes the data of the datagram that says `event` with `strings` happened at
/// `time` (NT's system time), and gives its length. Strings past
/// [`MAX_STRINGS`], and characters past [`MAX_CHARACTERS`], are left out.
pub fn datagram(
    event: &Event,
    strings: &[&str],
    time: u64,
    out: &mut [u8; PORT_MAXIMUM_MESSAGE_LENGTH as usize],
) -> usize {
    out.fill(0);
    let strings = &strings[..strings.len().min(MAX_STRINGS)];
    let mut at = BEFORE + TEXTS;
    let mut text = |out: &mut [u8], text: &str| {
        let start = at - BEFORE;
        let mut units = 0;
        for unit in text.encode_utf16().take(MAX_CHARACTERS) {
            out[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            at += 2;
            units += 1;
        }
        at += 2;
        (start, 2 * (units + 1))
    };
    let (source, source_length) = text(out, SOURCE);
    let first = source + source_length;
    for string in strings {
        text(out, string);
    }
    let message = &mut out[BEFORE..];
    let mut put = |offset: usize, bytes: &[u8]| message[offset..offset + bytes.len()].copy_from_slice(bytes);
    put(0, &IO_TYPE_ERROR_MESSAGE.to_le_bytes());
    put(2, &((at - BEFORE) as u16).to_le_bytes());
    put(4, &(source_length as u16).to_le_bytes());
    put(8, &time.to_le_bytes());
    put(16, &(source as u32).to_le_bytes());
    put(PACKET + 4, &(strings.len() as u16).to_le_bytes());
    put(PACKET + 6, &(first as u16).to_le_bytes());
    put(PACKET + 12, &event.id.to_le_bytes());
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(bytes: &[u8], at: usize) -> usize {
        u16::from_le_bytes([bytes[at], bytes[at + 1]]).into()
    }

    /// The UTF-16 string at `at`, as ASCII, and where the next one is.
    fn string(bytes: &[u8], mut at: usize, out: &mut [u8; 40]) -> (usize, usize) {
        let mut length = 0;
        while word(bytes, at) != 0 {
            out[length] = bytes[at];
            (at, length) = (at + 2, length + 1);
        }
        (length, at + 2)
    }

    #[test]
    fn a_datagram_says_who_what_and_when() {
        let mut out = [0xFF; PORT_MAXIMUM_MESSAGE_LENGTH as usize];
        let length = datagram(&PROGRAM_FAILED, &["crash1.exe", "1234", "0xC0000005"], 0x01DC_0000_1234_5678, &mut out);
        let message = &out[BEFORE..length];
        assert_eq!((word(message, 0), word(message, 2)), (12, message.len()));
        assert_eq!(message[8..16], 0x01DC_0000_1234_5678u64.to_le_bytes());
        let mut text = [0; 40];
        let (count, _) = string(message, word(message, 16), &mut text);
        assert_eq!((&text[..count], word(message, 4)), (b"Mino".as_slice(), 10));
        assert_eq!(message[PACKET + 12..PACKET + 16], PROGRAM_FAILED.id.to_le_bytes());
        assert_eq!(word(message, PACKET + 2), 0, "no dump data");
        assert_eq!(word(message, PACKET + 4), 3);
        let mut at = word(message, PACKET + 6);
        for expected in [b"crash1.exe".as_slice(), b"1234", b"0xC0000005"] {
            let (count, next) = string(message, at, &mut text);
            assert_eq!(&text[..count], expected);
            at = next;
        }
        assert_eq!(at, message.len());
    }

    #[test]
    fn what_is_too_long_is_cut() {
        let mut out = [0; PORT_MAXIMUM_MESSAGE_LENGTH as usize];
        let long = "a name that goes on for more than thirty-two characters";
        let length = datagram(&STARTED, &[long; 5], 0, &mut out);
        assert!(length + size_of::<PortMessage32>() <= out.len());
        let message = &out[BEFORE..length];
        assert_eq!(word(message, PACKET + 4), MAX_STRINGS);
        let (count, _) = string(message, word(message, PACKET + 6), &mut [0; 40]);
        assert_eq!(count, MAX_CHARACTERS);
    }

    #[test]
    fn every_event_has_its_own_number() {
        assert!(EVENTS.windows(2).all(|pair| pair[0].id < pair[1].id));
    }
}
