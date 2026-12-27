//! What crossed the guest's network card: the `net.pcap` that QEMU's
//! `filter-dump` writes for a scenario with `net = e1000`, and the frames a
//! scenario expects in it (`frame = TEXT`).
//!
//! Each frame is described in one line, close to tcpdump's: `arp who-has
//! 10.0.2.2 tell 10.0.2.15`, `arp reply 10.0.2.2 is-at 52:55:0a:00:02:02`,
//! `icmp 10.0.2.15 > 10.0.2.2 echo request seq 0`, `udp 10.0.2.15:7100 >
//! 10.0.2.2:69 16 bytes`, or its type and its length for one this module does
//! not read. The expected lines must be there whole, in order; others may come
//! between them. The description of the whole file is written beside it
//! (`net.txt`).
//!
//! A capture is one more witness than the guest's own log: a guest that
//! believed it had sent a frame, or that answered itself, would not pass.

use std::path::Path;

use crate::Result;

/// The capture of a run, in its directory.
pub const FILE: &str = "net.pcap";
/// The file header, and the header of each frame.
const FILE_HEADER: usize = 24;
const FRAME_HEADER: usize = 16;
/// A capture in the byte order of the host, with microseconds: every host of
/// `xtask` is little-endian.
const MAGIC: u32 = 0xA1B2_C3D4;
const LINK_ETHERNET: u32 = 1;

/// Checks that the capture at `path` has the `expected` frames in order, and
/// describes it in `net.txt` beside it; gives the number of frames.
pub fn check_file(path: &Path, expected: &[String]) -> std::result::Result<usize, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let lines: Vec<String> =
        frames(&bytes).map_err(|why| format!("{}: {why}", path.display()))?.into_iter().map(describe).collect();
    let text = path.with_extension("txt");
    std::fs::write(&text, lines.join("\n") + "\n").map_err(|e| format!("{}: {e}", text.display()))?;
    match first_missing(&lines, expected) {
        None => Ok(lines.len()),
        Some(missing) => {
            Err(format!("frame `{missing}` not found in order among the {} of {}", lines.len(), text.display()))
        }
    }
}

/// The first of `expected` that `lines` lacks after the ones before it.
fn first_missing<'a>(lines: &[String], expected: &'a [String]) -> Option<&'a String> {
    let mut rest = lines.iter();
    expected.iter().find(|wanted| !rest.any(|line| line == *wanted))
}

/// The frames of a capture. The last one may be cut: QEMU was killed.
fn frames(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    let word = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")));
    if word(0) != Some(MAGIC) || word(20) != Some(LINK_ETHERNET) {
        return Err("not an Ethernet capture".into());
    }
    let mut frames = Vec::new();
    let mut at = FILE_HEADER;
    while let Some(length) = word(at + 8) {
        let start = at + FRAME_HEADER;
        let Some(frame) = bytes.get(start..).and_then(|rest| rest.get(..length as usize)) else { break };
        frames.push(frame);
        at = start + frame.len();
    }
    Ok(frames)
}

/// One line on `frame`.
fn describe(frame: &[u8]) -> String {
    let Some(header) = frame.get(..14) else { return format!("cut frame, {} bytes", frame.len()) };
    let kind = u16::from_be_bytes([header[12], header[13]]);
    let other = || format!("ethertype {kind:#06x}, {} bytes", frame.len());
    match (kind, &frame[14..]) {
        (0x0806, packet) if packet.len() >= 28 && packet[..6] == [0, 1, 8, 0, 6, 4] => arp(packet),
        (0x0800, packet) => ipv4(packet).unwrap_or_else(other),
        _ => other(),
    }
}

/// An echo or a datagram in an IPv4 packet, whole or the first of its
/// fragments; `None` for another packet.
fn ipv4(packet: &[u8]) -> Option<String> {
    let header = usize::from(*packet.first()? & 0x0F) * 4;
    let first_fragment = packet.get(6)? & 0x1F == 0 && *packet.get(7)? == 0;
    if packet[0] >> 4 != 4 || header < 20 || !first_fragment {
        return None;
    }
    let data = packet.get(header..)?;
    match *packet.get(9)? {
        1 => echo(packet, data),
        6 => tcp(packet, data),
        17 => udp(packet, data),
        _ => None,
    }
}

/// A datagram (RFC 768): its ends, and how much data it says it has.
fn udp(packet: &[u8], udp: &[u8]) -> Option<String> {
    let word = |at: usize| Some(u16::from_be_bytes([*udp.get(at)?, *udp.get(at + 1)?]));
    let bytes = word(4)?.checked_sub(8)?;
    Some(format!("udp {}:{} > {}:{} {bytes} bytes", ip(packet, 12), word(0)?, ip(packet, 16), word(2)?))
}

/// A segment (RFC 9293): its ends, its flags, and how much data it carries.
fn tcp(packet: &[u8], tcp: &[u8]) -> Option<String> {
    const FLAGS: [(u8, &str); 4] = [(0x02, " syn"), (0x01, " fin"), (0x04, " rst"), (0x10, " ack")];
    let word = |bytes: &[u8], at: usize| Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]));
    let headers = usize::from(packet[0] & 0x0F) * 4 + usize::from(*tcp.get(12)? >> 4) * 4;
    let bytes = usize::from(word(packet, 2)?).checked_sub(headers)?;
    let flags = *tcp.get(13)?;
    let flags: String = FLAGS.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| *name).collect();
    let (from, to) = (word(tcp, 0)?, word(tcp, 2)?);
    let data = if bytes == 0 { String::new() } else { format!(" {bytes} bytes") };
    Some(format!("tcp {}:{from} > {}:{to}{flags}{data}", ip(packet, 12), ip(packet, 16)))
}

/// An echo request or reply (RFC 792).
fn echo(packet: &[u8], icmp: &[u8]) -> Option<String> {
    let kind = match icmp.get(..2)? {
        [8, 0] => "request",
        [0, 0] => "reply",
        _ => return None,
    };
    let sequence = u16::from_be_bytes([*icmp.get(6)?, *icmp.get(7)?]);
    Some(format!("icmp {} > {} echo {kind} seq {sequence}", ip(packet, 12), ip(packet, 16)))
}

/// The IPv4 address at `at` in `packet`, which holds it.
fn ip(packet: &[u8], at: usize) -> String {
    packet[at..at + 4].iter().map(u8::to_string).collect::<Vec<_>>().join(".")
}

/// An ARP packet for IPv4 on Ethernet (RFC 826).
fn arp(packet: &[u8]) -> String {
    let mac = |at: usize| packet[at..at + 6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    match u16::from_be_bytes([packet[6], packet[7]]) {
        1 => format!("arp who-has {} tell {}", ip(packet, 24), ip(packet, 14)),
        2 => format!("arp reply {} is-at {}", ip(packet, 14), mac(8)),
        operation => format!("arp operation {operation}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = "arp who-has 10.0.2.2 tell 10.0.2.15";
    const REPLY: &str = "arp reply 10.0.2.2 is-at 52:55:0a:00:02:02";

    fn arp_frame(operation: u8, sender: ([u8; 6], [u8; 4]), target: ([u8; 6], [u8; 4])) -> Vec<u8> {
        let mut frame = vec![0xFF; 12];
        frame.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, operation]);
        frame.extend(sender.0);
        frame.extend(sender.1);
        frame.extend(target.0);
        frame.extend(target.1);
        frame
    }

    fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [MAGIC, 0x0004_0002, 0, 0, 65536, LINK_ETHERNET] {
            bytes.extend(word.to_le_bytes());
        }
        for frame in frames {
            for word in [0, 0, frame.len() as u32, frame.len() as u32] {
                bytes.extend(word.to_le_bytes());
            }
            bytes.extend(frame);
        }
        bytes
    }

    fn exchange() -> Vec<Vec<u8>> {
        let guest = ([0x52, 0x54, 0, 0x12, 0x34, 0x56], [10, 0, 2, 15]);
        let gateway = ([0x52, 0x55, 0x0A, 0, 2, 2], [10, 0, 2, 2]);
        vec![arp_frame(1, guest, ([0; 6], gateway.1)), arp_frame(2, gateway, guest)]
    }

    #[test]
    fn an_arp_exchange_reads_as_two_lines() {
        let bytes = capture(&exchange());
        let lines: Vec<_> = frames(&bytes).unwrap().into_iter().map(describe).collect();
        assert_eq!(lines, [REQUEST, REPLY]);
    }

    #[test]
    fn an_echo_reads_as_its_ends_and_its_sequence() {
        let mut frame = vec![0; 14];
        frame[12] = 8;
        frame.extend([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 2, 15, 10, 0, 2, 2]);
        frame.extend([8, 0, 0, 0, 0x4D, 0x4E, 1, 43]);
        assert_eq!(describe(&frame), "icmp 10.0.2.15 > 10.0.2.2 echo request seq 299");
        frame[34] = 0;
        assert_eq!(describe(&frame), "icmp 10.0.2.15 > 10.0.2.2 echo reply seq 299");
        frame[34] = 3;
        assert_eq!(describe(&frame), "ethertype 0x0800, 42 bytes", "another ICMP message");
        for cut in 15..42 {
            assert_eq!(describe(&frame[..cut]), format!("ethertype 0x0800, {cut} bytes"));
        }
    }

    #[test]
    fn a_datagram_reads_as_its_ends_and_its_length() {
        let mut frame = vec![0; 14];
        frame[12] = 8;
        frame.extend([0x45, 0, 0, 31, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 2, 15, 10, 0, 2, 2]);
        frame.extend([0x1B, 0xBC, 0, 69, 0, 11, 0, 0, 1, 2, 3]);
        assert_eq!(describe(&frame), "udp 10.0.2.15:7100 > 10.0.2.2:69 3 bytes");
        assert_eq!(describe(&frame[..39]), "ethertype 0x0800, 39 bytes", "its length is cut");
        frame[39] = 7;
        assert_eq!(describe(&frame), "ethertype 0x0800, 45 bytes", "a length that is not one");
        frame[21] = 1;
        assert_eq!(describe(&frame), "ethertype 0x0800, 45 bytes", "a fragment");
    }

    #[test]
    fn a_segment_reads_as_its_ends_its_flags_and_its_length() {
        let mut frame = vec![0; 14];
        frame[12] = 8;
        frame.extend([0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 2, 15, 10, 0, 2, 2]);
        frame.extend([0x1B, 0xBC, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0, 0, 0, 0, 0, 0, 2, 4, 5, 0xB4]);
        // The Ethernet frame is longer: it has a least length.
        frame.extend([0; 2]);
        assert_eq!(describe(&frame), "tcp 10.0.2.15:7100 > 10.0.2.2:80 syn");
        for (flags, text) in [(0x14, " rst ack"), (0x11, " fin ack"), (0x12, " syn ack"), (0x18, " ack"), (0x20, "")] {
            frame[47] = flags;
            assert_eq!(describe(&frame), format!("tcp 10.0.2.15:7100 > 10.0.2.2:80{text}"));
        }
        frame[17] = 47;
        assert_eq!(describe(&frame), "tcp 10.0.2.15:7100 > 10.0.2.2:80 3 bytes");
        frame[17] = 43;
        assert_eq!(describe(&frame), "ethertype 0x0800, 60 bytes", "a length that is not one");
        assert_eq!(describe(&frame[..47]), "ethertype 0x0800, 47 bytes", "its flags are cut");
    }

    #[test]
    fn a_cut_capture_gives_its_whole_frames() {
        let bytes = capture(&exchange());
        for cut in 1..30 {
            assert_eq!(frames(&bytes[..bytes.len() - cut]).unwrap().len(), 1);
        }
        assert!(frames(&bytes[..10]).is_err());
        assert!(frames(&[0; 40]).is_err());
    }

    #[test]
    fn frames_must_come_in_order() {
        let lines = [REQUEST, "ethertype 0x86dd, 90 bytes", REPLY].map(String::from);
        let expected = |wanted: &[&str]| wanted.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert_eq!(first_missing(&lines, &expected(&[REQUEST, REPLY])), None);
        assert_eq!(first_missing(&lines, &expected(&[REPLY, REQUEST])).unwrap(), REQUEST);
        assert_eq!(first_missing(&lines, &expected(&[REQUEST, REQUEST])).unwrap(), REQUEST, "one frame, one match");
        assert_eq!(first_missing(&[], &expected(&[REPLY])).unwrap(), REPLY);
    }

    #[test]
    fn other_frames_give_their_type() {
        let mut frame = vec![0; 60];
        frame[12..14].copy_from_slice(&[0x86, 0xDD]);
        assert_eq!(describe(&frame), "ethertype 0x86dd, 60 bytes");
        assert_eq!(describe(&frame[..5]), "cut frame, 5 bytes");
    }
}
