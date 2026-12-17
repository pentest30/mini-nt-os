//! Ks — le sous-ensemble de *kernel streaming* que le noyau sert à `mmixer`
//! (ADR-030, [`docs/compat/m8-son.md`]).
//!
//! Le `wdmaud.drv` épinglé (sa bibliothèque `mmixer`, en mode utilisateur)
//! parle directement aux filtres KS : il ouvre l'interface d'un filtre, puis
//! lui demande ses pins, sa topologie et ses contrôles par
//! IOCTL_KS_PROPERTY. Ce crate décrit un filtre ([`Filter`] : pins, nœuds,
//! connexions) et répond à ces propriétés ([`Filter::property`]), sans
//! dépendre d'Io : le pilote qui porte le filtre (`drivers/audio/hda`) le
//! branche sur ses fichiers.
//!
//! - [`filter`] : la description d'un filtre et ses réponses.
//! - [`audio`] : le filtre de rendu d'un pilote de son, dans la forme que
//!   `mmixer` sait lire sur un seul filtre.
//!
//! Le code noyau de ReactOS (`ks`, `portcls`) n'est pas porté : ses
//! comportements viennent des en-têtes du DDK et de ce que `mmixer` attend
//! (`sdk/lib/drivers/sound/mmixer`, lu comme spécification).
//!
//! La création d'un pin (KsCreatePin) passe par [`Filter::connect`]
//! (KsValidateConnectRequest) ; son flux (IOCTL_KS_WRITE_STREAM) et ses
//! états de connexion sont au pilote (`hda::stream`). Pas encore : les
//! événements (IOCTL_KS_ENABLE_EVENT), les allocateurs, les horloges.
//!
//! [`docs/compat/m8-son.md`]: ../../../docs/compat/m8-son.md

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

pub mod audio;
pub mod filter;

pub use filter::{Answer, Control, Filter, Node, Pin, Volume};

#[cfg(test)]
mod tests;
