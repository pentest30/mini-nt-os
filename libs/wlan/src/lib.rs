//! Le protocole du Wi-Fi côté station (IEEE 802.11, M9,
//! `docs/compat/m9-wifi.md`) : trouver les réseaux, se joindre à un réseau ouvert
//! ou protégé par WPA2 avec une phrase, chiffrer et déchiffrer les données.
//!
//! La crate ne connaît ni la carte, ni l'horloge, ni le hasard : le noyau les
//! lui donne, et un faux point d'accès les remplace dans les tests.
//!
//! # IRQL
//! Tout ici alloue et calcule : `<= APC_LEVEL`. N'attend jamais.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod ccmp;
mod crypto;
mod frame;
mod handshake;
mod security;
mod station;
#[cfg(test)]
mod tests;

pub use frame::Address;
pub use security::Security;
pub use station::{Action, Failure, Network, Profile, Station, Status, Time};
