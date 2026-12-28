//! Les interruptions par message d'une fonction PCI : elle écrit un mot à une
//! adresse au lieu de tirer une ligne, que d'autres cartes partagent. D'après
//! « PCI Local Bus Specification », révision 3.0, §6.8. L'adresse et le mot
//! viennent de `hal::msi`.
//!
//! Une fonction a l'une des deux formes, ou les deux : MSI, son message dans
//! son espace de configuration ; MSI-X, une table de messages dans une de ses
//! barres. Mino ne lui en donne qu'un.

use super::{capability, memory_bar, read32, write32, Function, COMMAND, COMMAND_NO_INTERRUPT};
use crate::msi::Message;

const MSI: u8 = 0x05;
const MSI_X: u8 = 0x11;

/// Le premier mot de la capacité MSI : ouverte, combien de messages (0 : un
/// seul), l'adresse sur 64 bits, un masque par message.
const MSI_ENABLE: u32 = 1 << 16;
const MSI_COUNT: u32 = 0b111 << 20;
const MSI_WIDE: u32 = 1 << 23;
const MSI_MASKS: u32 = 1 << 24;

/// Le premier mot de la capacité MSI-X : la taille de la table moins un, tous
/// les messages masqués, ouverte.
const MSI_X_LAST: u32 = 0x7FF << 16;
const MSI_X_MASK_ALL: u32 = 1 << 30;
const MSI_X_ENABLE: u32 = 1 << 31;
/// Une entrée de la table : l'adresse (8 octets), le mot, puis son masque.
const ENTRY_BYTES: usize = 16;
const ENTRY_MASKED: u32 = 1 << 0;

/// Fait interrompre `f` par `message`, et taire sa ligne : rend le nom de la
/// forme prise, `None` si elle n'en a pas, ou si `map` ne projette pas la table
/// de MSI-X. `map` reçoit l'adresse physique et la taille de la table, et rend
/// l'adresse du noyau où elle reste.
///
/// `f` répond déjà à ses barres de mémoire ([`super::enable_bus_master`]).
///
/// # IRQL
/// Voir [`super`].
pub fn enable(f: Function, message: Message, map: impl FnOnce(u64, usize) -> Option<*mut u32>) -> Option<&'static str> {
    let form = if let Some(offset) = capability(f, MSI) {
        msi_writes(offset, read32(f, offset), |offset| read32(f, offset), message)
            .into_iter()
            .flatten()
            .for_each(|(offset, value)| write32(f, offset, value));
        "MSI"
    } else {
        let offset = capability(f, MSI_X)?;
        let control = read32(f, offset);
        let (index, place) = table_place(read32(f, offset + 4));
        let entries = ((control & MSI_X_LAST) >> 16) as usize + 1;
        let table = map(memory_bar(f, index)? + u64::from(place), entries * ENTRY_BYTES)?;
        // Ouverte mais muette, le temps d'écrire la table.
        write32(f, offset, control | MSI_X_ENABLE | MSI_X_MASK_ALL);
        for (word, value) in table_words(entries, message) {
            // SAFETY: a word of the table, inside the `entries` that `map` mapped;
            // the function interrupts nobody while it is written.
            unsafe { core::ptr::write_volatile(table.add(word), value) };
        }
        write32(f, offset, (control | MSI_X_ENABLE) & !MSI_X_MASK_ALL);
        "MSI-X"
    };
    write32(f, COMMAND, read32(f, COMMAND) & 0xFFFF | COMMAND_NO_INTERRUPT);
    Some(form)
}

/// Fait taire `f`, que son pilote regarde sans interruption : sa ligne, et les
/// messages que le firmware lui aurait donnés.
///
/// # IRQL
/// Voir [`super`].
pub fn silence(f: Function) {
    write32(f, COMMAND, read32(f, COMMAND) & 0xFFFF | COMMAND_NO_INTERRUPT);
    for (id, enabled) in [(MSI, MSI_ENABLE), (MSI_X, MSI_X_ENABLE)] {
        if let Some(offset) = capability(f, id) {
            write32(f, offset, read32(f, offset) & !enabled);
        }
    }
}

/// Les écritures qui donnent `message` à la capacité MSI en `offset`, dont le
/// premier mot est `control`, dans l'ordre : l'ouverture à la fin. `read` lit
/// l'espace de configuration.
fn msi_writes(offset: u8, control: u32, read: impl Fn(u8) -> u32, message: Message) -> [Option<(u8, u32)>; 6] {
    let closed = control & !(MSI_ENABLE | MSI_COUNT);
    let wide = control & MSI_WIDE != 0;
    let data = offset + if wide { 0xC } else { 0x8 };
    [
        Some((offset, closed)),
        Some((offset + 0x4, message.address)),
        wide.then_some((offset + 0x8, 0)),
        Some((data, read(data) & 0xFFFF_0000 | message.data)),
        (control & MSI_MASKS != 0).then(|| (data + 4, read(data + 4) & !1)),
        Some((offset, closed | MSI_ENABLE)),
    ]
}

/// La barre et la place dans cette barre d'une table MSI-X.
fn table_place(register: u32) -> (u8, u32) {
    ((register & 0b111) as u8, register & !0b111)
}

/// Les mots d'une table de `entries` messages, et leur place : le premier porte
/// `message`, les autres se taisent.
fn table_words(entries: usize, message: Message) -> impl Iterator<Item = (usize, u32)> {
    let words = ENTRY_BYTES / 4;
    [message.address, 0, message.data, 0]
        .into_iter()
        .enumerate()
        .chain((1..entries).map(move |entry| (entry * words + 3, ENTRY_MASKED)))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    const MESSAGE: Message = Message { address: 0xFEE0_0000, data: 0x41 };

    #[test]
    fn a_message_goes_to_a_capability_of_64_bits_with_masks() {
        // Intel's xHCI: 8 messages possible, 64 bits, no mask; here with one.
        let control = MSI_MASKS | MSI_WIDE | 0b011 << 17 | 0b010 << 20 | MSI_ENABLE | 0x9005;
        let writes: Vec<_> = msi_writes(0x80, control, |_| 0xABCD_00FF, MESSAGE).into_iter().flatten().collect();
        let closed = control & !(MSI_ENABLE | MSI_COUNT);
        assert_eq!(
            writes,
            [
                (0x80, closed),
                (0x84, 0xFEE0_0000),
                (0x88, 0),
                (0x8C, 0xABCD_0041),
                (0x90, 0xABCD_00FE),
                (0x80, closed | MSI_ENABLE)
            ]
        );
    }

    #[test]
    fn a_capability_of_32_bits_has_its_word_after_the_address() {
        let writes: Vec<_> = msi_writes(0x50, 0x0005, |_| 0, MESSAGE).into_iter().flatten().collect();
        assert_eq!(writes, [(0x50, 0x0005), (0x54, 0xFEE0_0000), (0x58, 0x41), (0x50, 0x0005 | MSI_ENABLE)]);
    }

    #[test]
    fn a_table_has_the_message_first_and_silence_after() {
        // QEMU's xHCI: its table in 0x3000 of BAR 0.
        assert_eq!(table_place(0x3000), (0, 0x3000));
        assert_eq!(table_place(0x2002), (2, 0x2000));
        let words: Vec<_> = table_words(3, MESSAGE).collect();
        assert_eq!(words, [(0, 0xFEE0_0000), (1, 0), (2, 0x41), (3, 0), (7, 1), (11, 1)]);
    }
}
