//! The TCP echo server (RFC 862) of a scenario's network (`echo = ADDRESS:PORT`):
//! a server of the host that the guest finds at an address of QEMU's network,
//! which stays cut off everything else.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use crate::Result;

/// Starts a server that runs until `xtask` ends, and gives its address, which
/// only the host reaches.
pub fn start() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("the echo server: {e}"))?;
    let address = listener.local_addr().map_err(|e| format!("the echo server: {e}"))?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || echo(stream));
        }
    });
    Ok(address)
}

/// Sends back what comes, until its end. It never stops reading: QEMU does
/// nothing else while it waits to write.
fn echo(mut stream: TcpStream) {
    let Ok(mut back) = stream.try_clone() else { return };
    let (sender, receiver) = mpsc::channel::<Vec<u8>>();
    let writer = thread::spawn(move || {
        while let Ok(data) = receiver.recv() {
            if back.write_all(&data).is_err() {
                return;
            }
        }
        // On Windows, a program that `xtask` starts meanwhile inherits the socket:
        // without this, the end would wait for that program's, and be a reset if
        // it is killed.
        let _ = back.shutdown(Shutdown::Write);
    });
    let mut data = vec![0; 0x1_0000];
    while let Ok(length @ 1..) = stream.read(&mut data) {
        if sender.send(data[..length].to_vec()).is_err() {
            break;
        }
    }
    drop(sender);
    let _ = writer.join();
}

/// `text` is where the guest finds the server: an address of QEMU's network
/// that is not one of its own (its gateway, its DNS server, the guest's).
pub fn parse(text: &str) -> std::result::Result<SocketAddrV4, String> {
    let end: SocketAddrV4 = text.parse().map_err(|_| format!("`{text}` is not ADDRESS:PORT"))?;
    match end.ip().octets() {
        [10, 0, 2, 16..=254] if end.port() != 0 => Ok(end),
        _ => Err(format!("`{text}` is not free in QEMU's network, 10.0.2.0/24")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_there_comes_back() {
        let address = start().unwrap();
        // More than the buffers of the host: nothing is read before the end.
        let data: Vec<u8> = (0..4_000_000u32).map(|at| ((at * 7) >> 3) as u8).collect();
        let mut clients = [TcpStream::connect(address).unwrap(), TcpStream::connect(address).unwrap()];
        for client in &mut clients {
            client.write_all(&data).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
        }
        for client in &mut clients {
            let mut back = Vec::new();
            client.read_to_end(&mut back).unwrap();
            assert!(back == data, "{} bytes", back.len());
        }
    }

    #[test]
    fn its_address_is_free_in_the_network() {
        assert_eq!(parse("10.0.2.100:7"), Ok(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 100), 7)));
        for wrong in ["10.0.2.2:7", "10.0.2.15:7", "10.0.2.255:7", "192.168.0.100:7", "10.0.2.100:0", "10.0.2.100", ""]
        {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }
}
