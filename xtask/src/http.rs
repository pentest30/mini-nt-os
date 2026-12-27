//! The HTTP server (RFC 9112) of a scenario's network (`http = ADDRESS:PORT`):
//! `GET /N` gives N bytes that anyone can work out, for the guest to download
//! and to check.
//!
//! QEMU calls the server once, when it starts, and puts there whatever the guest
//! sends to that address, one connection after the other: the server sees one
//! stream and never the end of a connection. So each answer says its length, and
//! the guest has one connection at a time.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use crate::Result;

/// The most that one answer has.
const MOST: u64 = 1 << 30;
/// The longest request, its headers included.
const REQUEST: usize = 0x1_0000;

/// Starts a server that runs until `xtask` ends, and gives its address, which
/// only the host reaches.
pub fn start() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("the HTTP server: {e}"))?;
    let address = listener.local_addr().map_err(|e| format!("the HTTP server: {e}"))?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || serve(stream));
        }
    });
    Ok(address)
}

/// The bytes of the word at `at`, a multiple of 4: each word gives its place back
/// (its number times an odd constant), so that a wrong one tells where it is from.
fn word(at: u64) -> [u8; 4] {
    ((at / 4) as u32).wrapping_mul(0x9E37_79B1).to_le_bytes()
}

/// The first `length` bytes that the server gives, by pieces.
fn pieces(length: u64) -> impl Iterator<Item = Vec<u8>> {
    const PIECE: u64 = 0x1_0000;
    (0..length.div_ceil(PIECE)).map(move |number| {
        let start = number * PIECE;
        let mut piece: Vec<u8> = (0..PIECE / 4).flat_map(|at| word(start + at * 4)).collect();
        piece.truncate((length - start).min(PIECE) as usize);
        piece
    })
}

/// Answers the requests of `stream`, in their order. It never stops reading:
/// QEMU does nothing else while it waits to write.
fn serve(mut stream: TcpStream) {
    let Ok(mut back) = stream.try_clone() else { return };
    let (sender, receiver) = mpsc::channel::<String>();
    let writer = thread::spawn(move || {
        while let Ok(request) = receiver.recv() {
            if answer(&mut back, &request).is_err() {
                return;
            }
        }
    });
    let (mut request, mut data) = (Vec::new(), [0; 0x1000]);
    while let Ok(length @ 1..) = stream.read(&mut data) {
        request.extend_from_slice(&data[..length]);
        while let Some(end) = request.windows(4).position(|four| four == b"\r\n\r\n") {
            let rest = request.split_off(end + 4);
            let whole = std::mem::replace(&mut request, rest);
            if sender.send(String::from_utf8_lossy(&whole).into_owned()).is_err() {
                return;
            }
        }
        if request.len() > REQUEST {
            break;
        }
    }
    drop(sender);
    let _ = writer.join();
}

/// Answers `request`, whose body, if it has one, is taken for the next request.
fn answer(back: &mut impl Write, request: &str) -> std::io::Result<()> {
    let mut line = request.lines().next().unwrap_or_default().split(' ');
    let (method, path) = (line.next().unwrap_or_default(), line.next().unwrap_or_default());
    let length = path.strip_prefix('/').and_then(|name| name.parse().ok()).filter(|&length| length <= MOST);
    let (status, length) = match (method, length) {
        ("GET" | "HEAD", Some(length)) => ("200 OK", length),
        ("GET" | "HEAD", None) => ("404 Not Found", 0),
        _ => ("501 Not Implemented", 0),
    };
    write!(back, "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n")?;
    if method == "GET" {
        for piece in pieces(length) {
            back.write_all(&piece)?;
        }
    }
    back.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::{hex, Sha256};

    /// What the scenario `http` expects (`tests/boot/http/scenario.txt`).
    #[test]
    fn the_scenario_expects_the_hash_of_what_is_served() {
        let mut hash = Sha256::new();
        pieces(100 << 20).for_each(|piece| hash.update(&piece));
        let scenario = include_str!("../../tests/boot/http/scenario.txt");
        let expected = format!("104857600 bytes, SHA-256 {}", hex(&hash.finish()));
        assert_eq!(scenario.matches(&expected).count(), 2, "by a socket, then by dwnl: {expected}");
    }

    #[test]
    fn a_piece_ends_where_the_length_does() {
        let all = pieces(0x2_0003).collect::<Vec<_>>().concat();
        assert_eq!(all.len(), 0x2_0003);
        assert_eq!(all[4..8], word(4));
        assert_eq!(all[0x1_0000..0x1_0004], word(0x1_0000));
        assert_eq!(all[0x2_0000..], word(0x2_0000)[..3]);
        assert_eq!(pieces(0).count(), 0);
    }

    #[test]
    fn requests_have_their_answers_in_order_on_one_stream() {
        let mut client = TcpStream::connect(start().unwrap()).unwrap();
        client
            .write_all(b"GET /5 HTTP/1.1\r\nHost: a\r\n\r\nHEAD /9 HTTP/1.0\r\n\r\nGET /no HTTP/1.1\r\n\r\nPOST ")
            .unwrap();
        client.write_all(b"/5 HTTP/1.1\r\n\r\nGET /70000 HTTP/1.1\r\n\r\n").unwrap();
        let head = |status: &str, length: u32| {
            format!("HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n")
                .into_bytes()
        };
        let expected = [
            head("200 OK", 5),
            pieces(5).collect::<Vec<_>>().concat(),
            head("200 OK", 9),
            head("404 Not Found", 0),
            head("501 Not Implemented", 0),
            head("200 OK", 70_000),
            pieces(70_000).collect::<Vec<_>>().concat(),
        ]
        .concat();
        let mut got = vec![0; expected.len()];
        client.read_exact(&mut got).unwrap();
        assert!(got == expected);
    }
}
