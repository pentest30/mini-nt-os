//! RNDIS, written from Microsoft's public documentation ("Remote NDIS (RNDIS)", in
//! the Windows Driver Kit documentation: each page is named where it is used). It is
//! a dialogue of messages on top of the requests of a USB communication device: the
//! computer starts the card, asks its address, and opens its filter
//! ([`start`]); each frame then travels in a message of its own ([`wrap`],
//! [`unwrap`]).
//!
//! Not yet: what the card says by itself (its link goes and comes back), and
//! KEEPALIVE, which the computer may send and no phone needs.

use alloc::vec::Vec;

use crate::{word, Control, Failure, Function, ETHERNET_HEADER, MAXIMUM_FRAME};

/// The messages ("REMOTE_NDIS_PACKET_MSG", "…_INITIALIZE_MSG", "…_QUERY_MSG",
/// "…_SET_MSG"); the answer to one has the highest bit.
const PACKET: u32 = 1;
const INITIALIZE: u32 = 2;
const QUERY: u32 = 4;
const SET: u32 = 5;
const ANSWER: u32 = 1 << 31;

/// The requests that carry them ("Control Channel Characteristics"), to the
/// interface: a message goes, an answer comes.
const SEND_MESSAGE: [u8; 2] = [0x21, 0x00];
const GET_ANSWER: [u8; 2] = [0xA1, 0x01];
/// The length of an answer to be ready for.
const ANSWER_BYTES: usize = 0x400;

/// What is asked and set ("General Operational OIDs", "802.3 Operational OIDs").
const PERMANENT_ADDRESS: u32 = 0x0101_0101;
const PACKET_FILTER: u32 = 0x0001_010E;
/// The frames wanted: those for the card, for everyone, for any group.
const FILTER: u32 = 1 << 0 | 1 << 2 | 1 << 3;

/// What precedes a frame ("REMOTE_NDIS_PACKET_MSG"); the places count from the
/// third word.
const HEADER: usize = 44;
const PLACES_FROM: usize = 8;
/// What may separate the two: a place is a multiple of four bytes.
const PADDING: usize = 4;

/// How often an answer is asked for, and how many times.
const PAUSE_MS: u64 = 20;
const TRIES: usize = 100;
/// How many requests may fail in a row.
const FAILURES: usize = 3;

/// A card that started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    /// The Ethernet address that the computer has on the card's network.
    pub address: [u8; 6],
}

fn message(kind: u32, number: u32, rest: &[u32]) -> Vec<u8> {
    let length = 12 + rest.len() as u32 * 4;
    [kind, length, number].iter().chain(rest).flat_map(|word| word.to_le_bytes()).collect()
}

/// What an answer brings, the message being `number`: what is after its state.
/// `None` if it is not an answer to it.
fn answer(bytes: &[u8], kind: u32, number: u32) -> Option<Result<&[u8], Failure>> {
    let length = word(bytes, 4)? as usize;
    let bytes = bytes.get(..length)?;
    if (word(bytes, 0)?, word(bytes, 8)?) != (kind | ANSWER, number) {
        return None;
    }
    Some(if word(bytes, 12)? == 0 { Ok(bytes) } else { Err("its card refuses a message") })
}

/// Puts the card `function` of a device in service, whose transfers will have
/// `longest` bytes at most.
///
/// # Errors
/// It does not answer, refuses, or has no address; it may be tried again.
///
/// # IRQL
/// PASSIVE_LEVEL. Waits.
pub fn start(function: &Function, control: &mut impl Control, longest: usize) -> Result<Card, Failure> {
    let mut number = 0;
    let mut exchange = |kind, rest: &[u32]| {
        number += 1;
        let request = |[to, request]: [u8; 2]| [to, request, 0, 0, function.control, 0];
        control.tell(request(SEND_MESSAGE), &message(kind, number, rest))?;
        let mut failures = 0;
        for _ in 0..TRIES {
            // Its interrupt would say when the answer is there: asking is enough, for
            // until then it answers a zero, or refuses.
            match control.ask(request(GET_ANSWER), ANSWER_BYTES) {
                Ok(bytes) => {
                    failures = 0;
                    if let Some(answer) = answer(&bytes, kind, number) {
                        return answer.map(<[u8]>::to_vec);
                    }
                }
                Err(reason) => {
                    failures += 1;
                    if failures == FAILURES {
                        return Err(reason);
                    }
                }
            }
            control.pause(PAUSE_MS);
        }
        Err("its card does not answer")
    };

    // The version 1.0.
    let started = exchange(INITIALIZE, &[1, 0, longest as u32])?;
    // The medium 0 is Ethernet.
    if word(&started, 28) != Some(0) {
        return Err("its card is not one of Ethernet");
    }
    if word(&started, 36).is_none_or(|most| (most as usize) < HEADER + MAXIMUM_FRAME) {
        return Err("its card takes only short frames");
    }
    let asked = exchange(QUERY, &[PERMANENT_ADDRESS, 0, 0, 0])?;
    let address = information(&asked).and_then(|bytes| <[u8; 6]>::try_from(bytes).ok());
    let address = address.filter(is_a_station).ok_or("its card has no address")?;
    // The card gives nothing before.
    exchange(SET, &[PACKET_FILTER, 4, 20, 0, FILTER])?;
    Ok(Card { address })
}

/// What an answer to QUERY brings.
fn information(answer: &[u8]) -> Option<&[u8]> {
    let (length, place) = (word(answer, 16)? as usize, word(answer, 20)? as usize);
    let start = PLACES_FROM.checked_add(place)?;
    answer.get(start..start.checked_add(length)?)
}

/// Whether one machine can have this address: not a group's, nor none.
fn is_a_station(address: &[u8; 6]) -> bool {
    address[0] & 1 == 0 && *address != [0; 6]
}

/// Gives each frame of `transfer`, which may hold several, to `give`. The reading
/// ends at what makes no sense; a frame too short or too long is left.
///
/// # IRQL
/// As `give`.
pub fn unwrap(transfer: &[u8], mut give: impl FnMut(&[u8])) {
    let mut rest = transfer;
    while let (Some(PACKET), Some(length)) = (word(rest, 0), word(rest, 4)) {
        if (length as usize) < HEADER {
            return;
        }
        let Some((message, next)) = rest.split_at_checked(length as usize) else { return };
        rest = next;
        let (Some(place), Some(length)) = (word(message, 8), word(message, 12)) else { return };
        let start = PLACES_FROM.saturating_add(place as usize);
        let Some(frame) = message.get(start..start.saturating_add(length as usize)) else { return };
        if (ETHERNET_HEADER..=MAXIMUM_FRAME).contains(&frame.len()) {
            give(frame);
        }
    }
}

/// Writes `frame`, of [`MAXIMUM_FRAME`] bytes at most, as a transfer for a card that
/// takes packets of `packet` bytes, at the beginning of `transfer`; its length.
///
/// A transfer of whole packets would not end. The documentation ends it by a byte
/// after the message, which the message does not count ("USB Short Packets"); but
/// QEMU keeps this byte as the first of the next message, and reads none right any
/// more. So the frame begins four bytes further, in a message that counts them: the
/// transfer is never of whole packets, and nothing follows its message.
///
/// # IRQL
/// Any.
///
/// # Panics
/// If `transfer` is too short: [`MAXIMUM_TRANSFER`].
pub fn wrap(frame: &[u8], packet: u16, transfer: &mut [u8]) -> usize {
    let whole = (HEADER + frame.len()).is_multiple_of(usize::from(packet));
    let start = if whole { HEADER + PADDING } else { HEADER };
    let length = start + frame.len();
    transfer[..start].fill(0);
    let words = [PACKET, length as u32, (start - PLACES_FROM) as u32, frame.len() as u32];
    for (place, word) in transfer.chunks_exact_mut(4).zip(words) {
        place.copy_from_slice(&word.to_le_bytes());
    }
    transfer[start..length].copy_from_slice(frame);
    length
}

/// The longest transfer that [`wrap`] writes.
pub const MAXIMUM_TRANSFER: usize = HEADER + PADDING + MAXIMUM_FRAME;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::vec;

    use super::*;
    use crate::Endpoint;

    const ADDRESS: [u8; 6] = [0x02, 0x1A, 0x11, 0x3C, 0x5D, 0x07];

    fn function() -> Function {
        let bulk = |number| Endpoint { number, packet: 512, interval: 0 };
        Function { control: 4, notices: None, input: bulk(1), output: bulk(2) }
    }

    /// A phone in memory: what it was told, what it will answer.
    struct Phone {
        /// Its answer to INITIALIZE after the request's number, and its address.
        started: Vec<u32>,
        address: Vec<u8>,
        /// How many times it says that the answer is not there yet, and how.
        slow: usize,
        not_yet: Vec<u8>,
        /// The messages that it refuses.
        refuses: Vec<u32>,
        /// What it says by itself before each answer.
        chatter: Vec<Vec<u8>>,
        silent: bool,
        answers: VecDeque<Vec<u8>>,
        told: Vec<Vec<u8>>,
        waited: u64,
        filter: Option<u32>,
    }

    impl Phone {
        fn new() -> Self {
            Self {
                // State, version 1.0, without connection, Ethernet, 1 message of
                // 1 580 bytes at most.
                started: [0, 1, 0, 1, 0, 1, 1580, 0, 0, 0].into(),
                address: ADDRESS.into(),
                slow: 0,
                not_yet: [0].into(),
                refuses: Vec::new(),
                chatter: Vec::new(),
                silent: false,
                answers: VecDeque::new(),
                told: Vec::new(),
                waited: 0,
                filter: None,
            }
        }
    }

    impl Control for Phone {
        fn ask(&mut self, setup: [u8; 6], length: usize) -> Result<Vec<u8>, Failure> {
            assert_eq!((setup, length), ([0xA1, 1, 0, 0, 4, 0], 1024));
            if self.silent {
                self.waited += 1000;
                return Err("it does not answer");
            }
            Ok(self.answers.pop_front().unwrap_or_else(|| [0].into()))
        }

        fn tell(&mut self, setup: [u8; 6], data: &[u8]) -> Result<(), Failure> {
            assert_eq!(setup, [0x21, 0, 0, 0, 4, 0]);
            assert_eq!(word(data, 4), Some(data.len() as u32));
            let (kind, number) = (word(data, 0).expect("a type"), word(data, 8).expect("a number"));
            self.told.push(data.into());
            let mut reply = match kind {
                INITIALIZE => message(kind | ANSWER, number, &self.started),
                QUERY => {
                    assert_eq!((word(data, 12), word(data, 16)), (Some(PERMANENT_ADDRESS), Some(0)));
                    // Not right after the header: it is where it is said to be.
                    let length = self.address.len() as u32;
                    let mut reply = message(kind | ANSWER, number, &[0, length, 20, 0xAAAA_AAAA]);
                    reply.extend(&self.address);
                    let whole = (reply.len() as u32).to_le_bytes();
                    reply[4..8].copy_from_slice(&whole);
                    reply
                }
                SET => {
                    assert_eq!((word(data, 12), word(data, 16)), (Some(PACKET_FILTER), Some(4)));
                    self.filter = word(data, 8 + word(data, 20).expect("a place") as usize);
                    message(kind | ANSWER, number, &[0])
                }
                other => panic!("the message {other}"),
            };
            if self.refuses.contains(&kind) {
                reply[12] = 1;
            }
            self.answers.extend(vec![self.not_yet.clone(); self.slow]);
            self.answers.extend(self.chatter.iter().cloned());
            self.answers.push_back(reply);
            Ok(())
        }

        fn pause(&mut self, milliseconds: u64) {
            self.waited += milliseconds;
        }
    }

    #[test]
    fn a_card_starts_and_opens_its_filter_last() {
        let mut phone = Phone::new();
        assert_eq!(start(&function(), &mut phone, 8192), Ok(Card { address: ADDRESS }));
        let kinds: Vec<_> = phone.told.iter().map(|told| (word(told, 0), word(told, 8))).collect();
        assert_eq!(
            kinds,
            [INITIALIZE, QUERY, SET].iter().zip(1..).map(|(&k, n)| (Some(k), Some(n))).collect::<Vec<_>>()
        );
        assert_eq!(phone.told[0][12..], [1, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0], "version 1.0, 8 192 bytes");
        assert_eq!(phone.filter, Some(0b1101));
        assert_eq!(phone.waited, 0);
    }

    #[test]
    fn an_answer_may_be_late_or_come_after_others() {
        let mut phone = Phone::new();
        (phone.slow, phone.not_yet) = (FAILURES + 4, Vec::new());
        assert_eq!(start(&function(), &mut phone, 8192), Ok(Card { address: ADDRESS }), "it refuses until then");

        let mut phone = Phone::new();
        phone.slow = 7;
        // "The link is there" (INDICATE_STATUS), an old answer, and nonsense.
        let old = message(QUERY | ANSWER, 99, &[0, 0, 0]);
        phone.chatter = [message(7, 0x4001_000B, &[0, 0]), old, Vec::new(), [0xFF; 16].into()].into();
        assert_eq!(start(&function(), &mut phone, 8192), Ok(Card { address: ADDRESS }));
        assert_eq!(phone.waited, 3 * (7 + 4) * PAUSE_MS);
    }

    #[test]
    fn a_card_that_does_not_go_is_left() {
        let refused = |change: fn(&mut Phone)| {
            let mut phone = Phone::new();
            change(&mut phone);
            let reason = start(&function(), &mut phone, 8192).expect_err("a card");
            assert!(phone.waited <= 3100, "{reason}: {} ms", phone.waited);
            reason
        };
        assert_eq!(refused(|phone| phone.silent = true), "it does not answer");
        assert_eq!(refused(|phone| phone.slow = 1000), "its card does not answer");
        for kind in [INITIALIZE, QUERY, SET] {
            let mut phone = Phone::new();
            phone.refuses.push(kind);
            assert_eq!(start(&function(), &mut phone, 8192), Err("its card refuses a message"));
        }
        assert_eq!(refused(|phone| phone.started[4] = 1), "its card is not one of Ethernet");
        assert_eq!(refused(|phone| phone.started[6] = 1500), "its card takes only short frames");
        assert_eq!(refused(|phone| phone.started.truncate(3)), "its card is not one of Ethernet");
        for address in [&[][..], &ADDRESS[..5], &[0; 6], &[0xFF; 6], &[1, 0, 0x5E, 0, 0, 1], &[2; 7]] {
            let mut phone = Phone::new();
            phone.address = address.into();
            assert_eq!(start(&function(), &mut phone, 8192), Err("its card has no address"), "{address:x?}");
        }
    }

    #[test]
    fn what_an_address_lies_about_is_refused() {
        for (length, place) in [(6, 0xFFFF_FFF0), (6, 1000), (u32::MAX, 20), (0, 0), (6, 22)] {
            let mut reply = message(QUERY | ANSWER, 1, &[0, length, place, 0]);
            reply.extend(ADDRESS);
            assert_eq!(information(&reply).filter(|bytes| !bytes.is_empty()), None, "{length} at {place}");
        }
    }

    /// The frames of `transfer`.
    fn frames(transfer: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        unwrap(transfer, |frame| frames.push(frame.into()));
        frames
    }

    #[test]
    fn a_frame_travels_and_comes_back() {
        for packet in [64, 512] {
            for length in 14..=MAXIMUM_FRAME {
                let frame: Vec<u8> = (0..length).map(|at| at as u8 ^ 0x5A).collect();
                let mut transfer = [0xEE; MAXIMUM_TRANSFER];
                let written = wrap(&frame, packet, &mut transfer);
                assert!(!written.is_multiple_of(usize::from(packet)), "the device would wait for more");
                // Nothing after the message: QEMU would take it for the next one.
                assert_eq!(word(&transfer, 4), Some(written as u32), "{length} bytes, packets of {packet}");
                assert!(word(&transfer, 8).is_some_and(|place| place.is_multiple_of(4)));
                assert_eq!(frames(&transfer[..written]), [frame]);
            }
        }
    }

    #[test]
    fn a_transfer_may_hold_several_frames() {
        // Each message padded, as it must be between two.
        let sent: Vec<Vec<u8>> = [14, 60, 1514, 99].iter().map(|&length| vec![length as u8; length]).collect();
        let mut transfer = Vec::new();
        for frame in &sent {
            let mut message = [0; MAXIMUM_TRANSFER + 8];
            let length = (HEADER + frame.len()).next_multiple_of(8);
            wrap(frame, 512, &mut message);
            message[4..8].copy_from_slice(&(length as u32).to_le_bytes());
            transfer.extend(&message[..length]);
        }
        assert_eq!(frames(&transfer), sent);
        // A byte more, a whole packet more: what ends a transfer.
        transfer.push(0);
        assert_eq!(frames(&transfer), sent);
        transfer.extend([0; 64]);
        assert_eq!(frames(&transfer), sent);
    }

    #[test]
    fn a_transfer_that_lies_gives_nothing_it_does_not_hold() {
        let mut good = [0; MAXIMUM_TRANSFER];
        let length = wrap(&[7; 100], 512, &mut good);
        let good = &good[..length];
        for at in (0..HEADER).step_by(4) {
            for value in [0, 1, 7, 43, 44, 143, 145, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFF8, u32::MAX] {
                let mut transfer = good.to_vec();
                transfer[at..at + 4].copy_from_slice(&value.to_le_bytes());
                // Never more than one, never longer than what came.
                let frames = frames(&transfer);
                assert!(frames.len() <= 1 && frames.iter().all(|frame| frame.len() <= 136), "{value:#x} at {at}");
            }
        }
        (0..length).for_each(|cut| assert!(frames(&good[..cut]).is_empty()));
        // Too short, too long for Ethernet.
        let mut message = [0; 2048];
        for length in [0, 13, 1515, 2000] {
            wrap(&vec![1; length], 512, &mut message);
            assert!(frames(&message[..HEADER + length]).is_empty());
        }
    }
}
