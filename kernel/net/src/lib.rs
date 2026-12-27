//! Le réseau de Mino (M9, ADR-035, `docs/compat/m9-reseau.md`) : la pile
//! TCP/IP `smoltcp`, que cette crate est la seule à nommer.
//!
//! - [`Link`] : une carte réseau, telle que la pile s'en sert.
//! - `wire` : ce que la pile prend pour sa carte. Les trames que Mino s'envoie
//!   (127.0.0.1, sa propre adresse) lui reviennent sans passer par la carte,
//!   et rien de la boucle locale n'entre ni ne sort par la carte.
//! - [`Stack`] : l'adresse, la passerelle (une carte sans adresse demande la sienne
//!   à tous, comme le veut DHCP), le passage des trames ([`Stack::poll`]),
//!   l'écho ICMP (`ping`), les ports UDP ([`UdpPort`], `udp`), les connexions et
//!   les écoutes de TCP ([`TcpConnection`], [`TcpListener`], `tcp`).
//! - [`Pace`] : quand le thread qui la fait avancer y revient.
//!
//! La crate ne connaît ni les threads, ni les verrous, ni l'horloge : son
//! appelant la fait avancer, un à la fois (`&mut self`), et lui donne l'heure.
//!
//! Pas encore : les fragments, plusieurs cartes. Une seule interface
//! porte l'adresse de la carte et celle de la boucle locale ; seule
//! 127.0.0.1 répond, pas le reste de 127.0.0.0/8.

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod pace;
mod stack;
mod tcp;
mod udp;
mod wire;

pub use core::net::{Ipv4Addr, SocketAddrV4};
pub use pace::{Pace, Step};
pub use stack::{AddressError, CardState, Echo, EchoError, Next, Stack, ECHO_DATA_BYTES};
pub use tcp::{ConnectError, TcpConnection, TcpListener, TcpState};
pub use udp::{Datagram, SendError, UdpPort, DATAGRAM_BYTES};
pub use wire::{Link, MacAddress, Traffic, MAXIMUM_FRAME};

#[cfg(test)]
mod tests;
