//! Les interruptions par message (MSI, MSI-X) : une carte PCI écrit un mot à
//! l'adresse de l'APIC d'un processeur, qui prend le vecteur que dit ce mot.
//! Chaque carte a le sien : pas de ligne partagée, ni de 8259 (`hal::pic`), et
//! le TPR les masque comme celles de l'horloge et des IPI.
//!
//! Un pilote prend un vecteur ([`connect`]), puis donne le [`Message`] à sa
//! carte (`hal::pci::message`). Il le garde pour toujours. Tous vont au
//! processeur de démarrage, comme les lignes du 8259.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::sync::Once;

/// Le premier vecteur : la classe après celle du 8259, au niveau des
/// périphériques aussi.
pub(crate) const VECTOR_BASE: u8 = 0x40;
/// Combien de cartes ont le leur (`idt`, un stub chacune).
pub(crate) const VECTORS: usize = 4;

const _: () = {
    let level = crate::irql::Irql::from_u8(VECTOR_BASE >> 4).as_u8();
    assert!(level == crate::irql::Irql::Device.as_u8());
};

/// Ce qu'une carte écrit, et où.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub address: u32,
    pub data: u32,
}

/// Qui sert les interruptions d'une carte.
pub trait Handler: Sync {
    /// Dans l'interruption.
    ///
    /// # IRQL
    /// DEVICE_LEVEL : ni verrou, ni mémoire, ni attente.
    fn interrupt(&self);
}

static HANDLERS: [Once<&'static dyn Handler>; VECTORS] = [const { Once::new() }; VECTORS];
static TAKEN: AtomicUsize = AtomicUsize::new(0);

/// Donne un vecteur à `handler` ; le message que sa carte doit écrire pour
/// l'interrompre. `None` quand ils sont tous pris, ou si l'APIC de ce processeur
/// a un numéro qu'un message ne sait pas écrire.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage, l'APIC prêt (`timer::init`).
pub fn connect(handler: &'static dyn Handler) -> Option<Message> {
    let destination = u8::try_from(crate::timer::local_apic_id()).ok()?;
    let index = TAKEN.fetch_update(Ordering::AcqRel, Ordering::Acquire, |taken| (taken < VECTORS).then_some(taken + 1));
    let index = index.ok()?;
    HANDLERS[index].call_once(|| handler);
    Some(message(destination, VECTOR_BASE + index as u8))
}

/// Le message qui donne `vector` à l'APIC `destination` : livraison fixe, sur un
/// front.
fn message(destination: u8, vector: u8) -> Message {
    Message { address: 0xFEE0_0000 | u32::from(destination) << 12, data: u32::from(vector) }
}

/// Dans l'interruption du vecteur `index` de ceux d'ici.
pub(crate) fn interrupt(index: usize) {
    if let Some(handler) = HANDLERS[index].get() {
        handler.interrupt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_names_the_processor_and_the_vector() {
        assert_eq!(message(0, 0x40), Message { address: 0xFEE0_0000, data: 0x40 });
        assert_eq!(message(0x12, 0x43), Message { address: 0xFEE1_2000, data: 0x43 });
    }
}
