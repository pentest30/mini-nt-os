//! AFD : les sockets des programmes (M9, `docs/compat/m9-reseau.md`, étape 4),
//! servis par le noyau à la place des pilotes `afd.sys` et `tcpip.sys` de
//! ReactOS.
//!
//! - [`Sockets`] : les sockets de tous les programmes et la pile
//!   (`net::Stack`), sous un verrou. Un thread du noyau la fait avancer
//!   ([`Sockets::poll`]), et chaque envoi aussi.
//! - [`Afd`], `\Device\Afd` : `msafd` ouvre `\Device\Afd\Endpoint` avec un
//!   attribut étendu qui dit quel socket il veut
//!   ([`abi::afd::CreatePacket`]), puis lui parle par des contrôles
//!   (`endpoint`). Une ouverture sans attribut donne un fichier de contrôle :
//!   celui d'`AsyncSelectHlp`, par exemple.
//! - `datagram` : ce qu'un socket UDP fait de plus (`bind`, `sendto`,
//!   `recvfrom`, `connect`…).
//! - `select` : `select` et `WSAEventSelect`, pour tous les sockets.
//! - [`Tcp`], `\Device\Tcp` : ce que `wshtcpip` y demande à chaque `bind`.
//!
//! Tout transport s'ouvre, comme par l'AFD de ReactOS, qui ne le cherche
//! qu'au premier `bind`.
//!
//! **Les attentes.** Une réception sans datagramme, un envoi sans place, un
//! `select` où rien ne vient gardent leur demande (`endpoint::Waiting`). Ce qui la sert, un datagramme
//! qui arrive ou un départ, la retire sous le verrou, et elle finit une fois le
//! verrou rendu (`io_manager::request::Deferred`), depuis le thread du réseau
//! ou celui d'un autre programme. La fermeture du socket, NtCancelIoFile et la
//! fin de son thread la finissent annulée.
//!
//! Pas encore : TCP et l'IP brut, que refuse `STATUS_NOT_IMPLEMENTED`
//! (WSAEOPNOTSUPP), journalisé une fois ; WSAAsyncSelect, qui demande un port
//! de complétion sur son fichier de contrôle.

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod datagram;
mod endpoint;
mod select;
mod sockets;
mod tcp;

use alloc::sync::Arc;

use abi::ntstatus::NtStatus;
use io_manager::device_file::{DeviceControl, Driver};

use endpoint::EndpointFile;
pub use sockets::Sockets;
pub use tcp::Tcp;

/// The driver of `\Device\Afd`.
pub struct Afd(pub Arc<Sockets>);

impl Driver for Afd {
    /// A file of AFD, whatever its name under the device, which AFD does not
    /// look at: `\Endpoint`, `\AsyncSelectHlp`.
    fn create(&self, _remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        Ok(Arc::new(EndpointFile::open(&self.0)))
    }
}

#[cfg(test)]
mod tests;
