//! AFD : les sockets des programmes (M9, `docs/compat/m9-reseau.md`, étape 4),
//! servis par le noyau à la place des pilotes `afd.sys` et `tcpip.sys` de
//! ReactOS.
//!
//! `msafd` ouvre `\Device\Afd\Endpoint` avec un attribut étendu qui dit quel
//! socket il veut ([`abi::afd::CreatePacket`]), puis lui parle par des contrôles
//! ([`endpoint`]). Une ouverture sans attribut donne un fichier de contrôle :
//! celui d'`AsyncSelectHlp`, par exemple.
//!
//! Tout transport s'ouvre, comme par l'AFD de ReactOS, qui ne le cherche
//! qu'au premier `bind`.
//!
//! Pas encore : ce qui passe par la pile (`bind`, `connect`, `sendto`…), que
//! refuse `STATUS_NOT_IMPLEMENTED` (WSAEOPNOTSUPP), journalisé une fois.

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod endpoint;

use alloc::sync::Arc;

use abi::ntstatus::NtStatus;
use io_manager::device_file::{DeviceControl, Driver};

pub use endpoint::Endpoint;

/// The driver of `\Device\Afd`.
pub struct Afd;

impl Driver for Afd {
    /// A file of AFD, whatever its name under the device, which AFD does not
    /// look at: `\Endpoint`, `\AsyncSelectHlp`.
    fn create(&self, _remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        Ok(Arc::new(Endpoint::default()))
    }
}

#[cfg(test)]
mod tests;
