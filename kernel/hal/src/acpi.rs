//! L'ACPI, pour éteindre la machine (l'état S5, « soft off ») : de la RSDP
//! que donne le chargeur, la RSDT ou la XSDT, puis la FADT (signature
//! `FACP` : PM1a_CNT_BLK, PM1b_CNT_BLK, SMI_CMD, ACPI_ENABLE, la DSDT), et
//! dans le code AML de la DSDT l'objet `\_S5_`, un paquet dont les deux
//! premiers éléments sont SLP_TYPa et SLP_TYPb (spécification ACPI, 7.4.2 et
//! 4.8.3.2.1). Éteindre, c'est écrire SLP_TYP et SLP_EN dans PM1a_CNT (et
//! PM1b_CNT s'il y en a un) : [`crate::power::power_off`].
//!
//! Pas d'interpréteur AML : `\_S5_` doit être un nom défini par un paquet
//! de constantes (`Name (_S5, Package () {…})`), comme sous QEMU et
//! VirtualBox ; sinon la machine s'arrête sans s'éteindre. Toutes les tables
//! lues sont vérifiées (signature, longueur, somme de contrôle).
//!
//! La FADT dit aussi où écrire pour redémarrer la machine entière (RESET_REG
//! et RESET_VALUE, spécification ACPI 3.0, 4.7.3.6), que `\_S5_` existe ou non :
//! [`reset_register`], pour [`crate::power::reset`].
//!
//! La MADT (signature `APIC`) donne les processeurs (ADR-029) : l'identifiant
//! de l'APIC local de chacun, que [`processors`] rend pour `hal::smp`
//! (spécification ACPI, 5.2.12).
//!
//! Pas encore : le reste de l'ACPI (SCI, GPE, les I/O APIC de la MADT, les
//! autres états de veille).

use core::sync::atomic::Ordering;

use crate::pcr::MAX_PROCESSORS;
use crate::sync::Once;

/// Les registres d'un bloc d'événements généraux (GPE) qui permettent à ces
/// événements d'interrompre la machine, ou de la réveiller : `count` octets
/// depuis `port` ; aucun sans bloc.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventEnables {
    pub port: u16,
    pub count: u16,
}

/// Ce qu'il faut pour éteindre la machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftOff {
    /// Le port de PM1a_CNT.
    pub pm1a_control: u16,
    /// Le port de PM1b_CNT ; 0 sans lui.
    pub pm1b_control: u16,
    /// SLP_TYPa et SLP_TYPb de `\_S5_`.
    pub sleep_type_a: u16,
    pub sleep_type_b: u16,
    /// Le port de SMI_CMD, où écrire ACPI_ENABLE pour passer en mode ACPI ;
    /// 0 sans lui (la machine y est déjà).
    pub smi_command: u16,
    pub acpi_enable: u8,
    /// Les événements de GPE0_BLK et GPE1_BLK à désarmer avant S5 ; aucun si la
    /// machine dit s'éteindre pour de bon avec eux
    /// (REMOTE_POWER_ON_CAPABLE).
    pub events_to_disarm: [EventEnables; 2],
}

/// Le registre qui redémarre la machine entière (RESET_REG) : un octet, à un
/// port, et ce qu'il faut y écrire (RESET_VALUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetRegister {
    pub port: u16,
    pub value: u8,
}

/// De la mémoire physique, lue par adresse.
pub trait Physical {
    /// Les `length` octets à l'adresse physique `address`, s'ils sont lisibles.
    fn bytes(&self, address: u64, length: usize) -> Option<&[u8]>;
}

/// La mémoire physique par le HHDM, qui projette [0, 4 Gio).
struct Hhdm;

impl Physical for Hhdm {
    fn bytes(&self, address: u64, length: usize) -> Option<&[u8]> {
        let end = address.checked_add(length as u64)?;
        let offset = crate::HHDM_OFFSET.load(Ordering::Acquire);
        if address == 0 || end > crate::HHDM_SIZE || offset == 0 {
            return None;
        }
        // SAFETY: the HHDM maps [0, 4 GiB) for good (checked above), and the
        // ACPI tables are only read.
        Some(unsafe { core::slice::from_raw_parts((offset + address) as *const u8, length) })
    }
}

/// Ce que [`init`] a trouvé.
static SOFT_OFF: Once<Option<SoftOff>> = Once::new();
static RESET: Once<Option<ResetRegister>> = Once::new();

/// Lit les tables de la RSDP `rsdp` (une adresse physique, 0 sans elle) et
/// garde ce qu'il faut pour éteindre la machine ([`soft_off`]) et pour la
/// redémarrer ([`reset_register`]).
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, au démarrage, le HHDM en place.
pub fn init(rsdp: u64) {
    SOFT_OFF.call_once(|| find_soft_off(&Hhdm, rsdp));
    RESET.call_once(|| find_reset_register(&Hhdm, rsdp));
}

/// Ce que [`init`] a trouvé ; `None` avant lui, ou sans `\_S5_`.
///
/// # IRQL
/// Tout niveau.
pub fn soft_off() -> Option<SoftOff> {
    SOFT_OFF.get().copied().flatten()
}

/// Le registre de redémarrage qu'a trouvé [`init`] ; `None` avant lui, ou si la
/// machine n'en donne pas qu'on sache écrire ([`find_reset_register`]).
///
/// # IRQL
/// Tout niveau.
pub fn reset_register() -> Option<ResetRegister> {
    RESET.get().copied().flatten()
}

/// Les APIC locaux actifs des processeurs de la machine, d'après la MADT des
/// tables de la RSDP `rsdp` (une adresse physique, 0 sans elle) ; `None` sans
/// MADT.
///
/// # IRQL
/// PASSIVE_LEVEL, le HHDM en place.
pub fn processors(rsdp: u64) -> Option<LocalApics> {
    local_apics(&Hhdm, rsdp)
}

/// RESET_REG_SUP, un drapeau de la FADT : la machine redémarre par RESET_REG.
const RESET_REG_SUPPORTED: u32 = 1 << 10;

/// L'espace des ports, le premier octet d'une adresse générique (5.2.3.1).
const SYSTEM_IO: u8 = 1;

/// REMOTE_POWER_ON_CAPABLE, un drapeau de la FADT : la machine reste éteinte
/// même si des événements généraux sont armés. Sans lui, un faux réveil peut la
/// rallumer aussitôt (ACPI 3.0, 5.2.9).
const REMOTE_POWER_ON_CAPABLE: u32 = 1 << 17;

/// La taille de l'en-tête d'une table (System Description Table Header).
const HEADER: usize = 36;

/// Les APIC locaux actifs que donne la MADT, dans son ordre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalApics {
    ids: [u32; MAX_PROCESSORS],
    count: usize,
    /// Entrées actives au-delà de [`MAX_PROCESSORS`], ignorées.
    pub ignored: usize,
}

impl LocalApics {
    const fn new() -> Self {
        Self { ids: [0; MAX_PROCESSORS], count: 0, ignored: 0 }
    }

    /// Les identifiants d'APIC, dans l'ordre de la MADT.
    pub fn ids(&self) -> &[u32] {
        &self.ids[..self.count]
    }

    /// Les APIC des processeurs à démarrer depuis celui de `own` : ceux de
    /// la liste sauf `own`, [`MAX_PROCESSORS`] - 1 au plus. Le processeur
    /// `own` prend une place même quand la liste ne l'a pas gardé (plus de
    /// [`MAX_PROCESSORS`] entrées, et lui après elles). Sans `x2apic`, un
    /// identifiant au-dessus de [`MAX_XAPIC_ID`] est laissé : la destination
    /// d'une IPI n'a que 8 bits en mode xAPIC, et INIT irait à un autre APIC
    /// (0x100 à l'APIC 0).
    pub fn others(&self, own: u32, x2apic: bool) -> impl Iterator<Item = u32> + '_ {
        self.ids()
            .iter()
            .copied()
            .filter(move |&id| id != own && (x2apic || id <= MAX_XAPIC_ID))
            .take(MAX_PROCESSORS - 1)
    }

    /// Les identifiants que le mode xAPIC n'atteint pas, sans `x2apic`
    /// ([`others`](Self::others) les laisse).
    pub fn unreachable(&self, x2apic: bool) -> usize {
        if x2apic {
            0
        } else {
            self.ids().iter().filter(|&&id| id > MAX_XAPIC_ID).count()
        }
    }

    fn push(&mut self, id: u32) {
        if self.ids().contains(&id) {
            return;
        }
        match self.ids.get_mut(self.count) {
            Some(slot) => {
                *slot = id;
                self.count += 1;
            }
            None => self.ignored += 1,
        }
    }
}

/// Le plus grand identifiant d'APIC qu'une IPI atteint en mode xAPIC.
pub const MAX_XAPIC_ID: u32 = 0xFF;

/// Entrées Processor Local APIC et Processor Local x2APIC de la MADT.
const MADT_LOCAL_APIC: u8 = 0;
const MADT_LOCAL_X2APIC: u8 = 9;
/// Drapeau Enabled d'une entrée de processeur.
const MADT_ENABLED: u32 = 1;

/// Les APIC locaux actifs de la MADT (table `APIC`) des tables de la RSDP à
/// `rsdp` : les entrées Local APIC (l'identifiant sur un octet) et Local
/// x2APIC (sur quatre) dont le drapeau Enabled est mis, sans doublon,
/// [`MAX_PROCESSORS`] au plus. `None` sans MADT.
pub fn local_apics(memory: &impl Physical, rsdp: u64) -> Option<LocalApics> {
    let madt = find_table(memory, rsdp, b"APIC")?;
    // After the header: the local APIC's address (4 bytes) and the flags
    // (4), then the entries: type, length, contents.
    let mut entries = madt.get(HEADER + 8..)?;
    let mut apics = LocalApics::new();
    let word = |bytes: &[u8], at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    while let [kind, length, ..] = *entries {
        let length = usize::from(length);
        let Some(entry) = entries.get(..length).filter(|_| length >= 2) else { break };
        match kind {
            MADT_LOCAL_APIC if length >= 8 && word(entry, 4).is_some_and(|flags| flags & MADT_ENABLED != 0) => {
                apics.push(u32::from(entry[3]));
            }
            MADT_LOCAL_X2APIC if length >= 16 => {
                let enabled = word(entry, 8).is_some_and(|flags| flags & MADT_ENABLED != 0);
                if let Some(id) = word(entry, 4).filter(|_| enabled) {
                    apics.push(id);
                }
            }
            _ => {}
        }
        entries = &entries[length..];
    }
    Some(apics)
}

/// Ce qu'il faut pour éteindre la machine d'après les tables de la RSDP à
/// `rsdp` ; `None` s'il manque une table, si l'une est abîmée, ou sans
/// `\_S5_`.
pub fn find_soft_off(memory: &impl Physical, rsdp: u64) -> Option<SoftOff> {
    let fadt = find_table(memory, rsdp, b"FACP")?;
    let word = |at: usize| fadt.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let pm1a_control = u16::try_from(word(64)?).ok().filter(|&port| port != 0)?;
    let pm1b_control = u16::try_from(word(68)?).unwrap_or(0);
    // X_DSDT (ACPI 2.0, 64 bits), when the FADT has it, else DSDT.
    let x_dsdt = fadt.get(140..148).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
    let dsdt = x_dsdt.filter(|&address| address != 0).or(word(40).map(u64::from))?;
    let dsdt = table(memory, dsdt, b"DSDT")?;
    let (sleep_type_a, sleep_type_b) = s5(&dsdt[HEADER..])?;
    let stays_off_armed = word(112).is_some_and(|flags| flags & REMOTE_POWER_ON_CAPABLE != 0);
    // The enable registers are the second half of a block.
    let enables = |port: usize, length: usize| {
        let count = u16::from(fadt.get(length).map_or(0, |&length| length / 2));
        let port = word(port).and_then(|port| u16::try_from(port).ok()).filter(|&port| port != 0 && !stays_off_armed);
        match port.and_then(|port| port.checked_add(count)) {
            Some(port) if port.checked_add(count).is_some() => EventEnables { port, count },
            _ => EventEnables::default(),
        }
    };
    Some(SoftOff {
        pm1a_control,
        pm1b_control,
        sleep_type_a: u16::from(sleep_type_a),
        sleep_type_b: u16::from(sleep_type_b),
        smi_command: u16::try_from(word(48)?).unwrap_or(0),
        acpi_enable: *fadt.get(52)?,
        events_to_disarm: [enables(80, 92), enables(84, 93)],
    })
}

/// Le registre de redémarrage de la FADT des tables de la RSDP à `rsdp`.
/// `None` sans FADT, si elle n'en a pas (ACPI 1.0) ou ne dit pas qu'il marche ;
/// ou s'il n'est pas un port : la spécification permet aussi la mémoire et la
/// configuration PCI, que Mino n'écrit pas ici.
pub fn find_reset_register(memory: &impl Physical, rsdp: u64) -> Option<ResetRegister> {
    let fadt = find_table(memory, rsdp, b"FACP")?;
    let flags = u32::from_le_bytes(fadt.get(112..116)?.try_into().ok()?);
    let (register, value) = (fadt.get(116..128)?, *fadt.get(128)?);
    // Its space, its width and offset in bits, its access size, its address.
    let (&[space, width, offset, _], address) = register.split_first_chunk()?;
    let address = u64::from_le_bytes(address.try_into().ok()?);
    let port = u16::try_from(address).ok().filter(|&port| port != 0)?;
    let usable = flags & RESET_REG_SUPPORTED != 0 && (space, width, offset) == (SYSTEM_IO, 8, 0);
    usable.then_some(ResetRegister { port, value })
}

/// La somme des octets de `bytes` est nulle.
fn sums_to_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte)) == 0
}

/// La table à `address`, de signature `signature`, entière et vérifiée.
fn table<'a>(memory: &'a impl Physical, address: u64, signature: &[u8; 4]) -> Option<&'a [u8]> {
    let header = memory.bytes(address, HEADER)?;
    let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if &header[..4] != signature || length < HEADER {
        return None;
    }
    let whole = memory.bytes(address, length)?;
    sums_to_zero(whole).then_some(whole)
}

/// La table de signature `signature` que désigne la RSDT ou la XSDT de la
/// RSDP à `rsdp`.
fn find_table<'a>(memory: &'a impl Physical, rsdp: u64, signature: &[u8; 4]) -> Option<&'a [u8]> {
    let pointer = memory.bytes(rsdp, 20)?;
    if &pointer[..8] != b"RSD PTR " || !sums_to_zero(pointer) {
        return None;
    }
    // Revision 2 (ACPI 2.0): the XSDT, 64-bit entries, when there is one.
    if pointer[15] >= 2 {
        let extended = memory.bytes(rsdp, 36)?;
        let xsdt = u64::from_le_bytes(extended[24..32].try_into().ok()?);
        if sums_to_zero(extended) && xsdt != 0 {
            if let Some(found) = find_in(memory, table(memory, xsdt, b"XSDT"), 8, signature) {
                return Some(found);
            }
        }
    }
    let rsdt = u32::from_le_bytes(pointer[16..20].try_into().ok()?);
    find_in(memory, table(memory, u64::from(rsdt), b"RSDT"), 4, signature)
}

/// La table de signature `signature` parmi les entrées de `root` (des
/// adresses de `width` octets après son en-tête).
fn find_in<'a>(memory: &'a impl Physical, root: Option<&[u8]>, width: usize, signature: &[u8; 4]) -> Option<&'a [u8]> {
    root?[HEADER..].chunks_exact(width).find_map(|entry| {
        let mut address = [0u8; 8];
        address[..width].copy_from_slice(entry);
        table(memory, u64::from_le_bytes(address), signature)
    })
}

/// NameOp, PackageOp, BytePrefix, ZeroOp, OneOp de l'AML.
const NAME_OP: u8 = 0x08;
const PACKAGE_OP: u8 = 0x12;
const BYTE_PREFIX: u8 = 0x0A;
const ZERO_OP: u8 = 0x00;
const ONE_OP: u8 = 0x01;

/// SLP_TYPa et SLP_TYPb de `\_S5_` dans le code AML `aml` : un NameOp (le
/// nom avec ou sans `\`), un PackageOp, sa longueur (PkgLength, de 1 à 4
/// octets), son nombre d'éléments, puis deux constantes d'un octet (ZeroOp,
/// OneOp, BytePrefix et l'octet).
pub fn s5(aml: &[u8]) -> Option<(u8, u8)> {
    let mut from = 0;
    while let Some(found) = aml.get(from..)?.windows(4).position(|name| name == b"_S5_") {
        let at = from + found;
        from = at + 1;
        let named = (at >= 1 && aml[at - 1] == NAME_OP) || (at >= 2 && aml[at - 1] == b'\\' && aml[at - 2] == NAME_OP);
        if !named || aml.get(at + 4) != Some(&PACKAGE_OP) {
            continue;
        }
        // PkgLength: bits 6-7 of its first byte count the bytes after it.
        let length_bytes = 1 + usize::from(*aml.get(at + 5)? >> 6);
        let mut cursor = at + 5 + length_bytes + 1;
        let mut constant = || -> Option<u8> {
            let value = match *aml.get(cursor)? {
                BYTE_PREFIX => {
                    cursor += 1;
                    *aml.get(cursor)?
                }
                ZERO_OP => 0,
                ONE_OP => 1,
                _ => return None,
            };
            cursor += 1;
            Some(value)
        };
        return Some((constant()?, constant()?));
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// Physical memory made of tables at given addresses.
    struct Tables(Vec<(u64, Vec<u8>)>);

    impl Physical for Tables {
        fn bytes(&self, address: u64, length: usize) -> Option<&[u8]> {
            self.0.iter().find_map(|(at, bytes)| {
                let start = usize::try_from(address.checked_sub(*at)?).ok()?;
                bytes.get(start..start + length)
            })
        }
    }

    /// Sets the byte at `at` so that `bytes` sums to zero.
    fn fix_checksum(bytes: &mut [u8], at: usize) {
        bytes[at] = 0;
        bytes[at] = 0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, &b| sum.wrapping_add(b)));
    }

    /// A table: its header (signature, length, checksum), then `body`.
    fn sdt(signature: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut bytes = std::vec![0u8; HEADER];
        bytes[..4].copy_from_slice(signature);
        bytes.extend_from_slice(body);
        let length = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        fix_checksum(&mut bytes, 9);
        bytes
    }

    /// What QEMU's DSDT (PIIX4) says of S5: `Name (\_S5, Package (0x04) {Zero, Zero, Zero, Zero})`.
    const QEMU_S5: &[u8] = &[NAME_OP, b'\\', b'_', b'S', b'5', b'_', PACKAGE_OP, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00];

    /// RSDP (revision `revision`), RSDT and XSDT, FADT and DSDT, at fixed addresses.
    fn machine(revision: u8, aml: &[u8], x_dsdt: bool) -> Tables {
        let (rsdp, rsdt, xsdt, fadt, dsdt) =
            (0xE0000u64, 0x7FF0_0000u64, 0x7FF0_1000u64, 0x7FF0_2000u64, 0x7FF0_3000u64);
        let mut fadt_body = std::vec![0u8; 244 - HEADER];
        let field = |body: &mut Vec<u8>, at: usize, value: &[u8]| {
            body[at - HEADER..at - HEADER + value.len()].copy_from_slice(value)
        };
        field(&mut fadt_body, 40, &(if x_dsdt { 0 } else { dsdt as u32 }).to_le_bytes());
        field(&mut fadt_body, 48, &0xB2u32.to_le_bytes());
        field(&mut fadt_body, 52, &[0xF1]);
        field(&mut fadt_body, 64, &0x604u32.to_le_bytes());
        field(&mut fadt_body, 80, &0xAFE0u32.to_le_bytes());
        field(&mut fadt_body, 84, &0xFFFEu32.to_le_bytes());
        field(&mut fadt_body, 92, &[4, 8]);
        if x_dsdt {
            field(&mut fadt_body, 140, &dsdt.to_le_bytes());
        }
        let mut pointer = std::vec![0u8; 36];
        pointer[..8].copy_from_slice(b"RSD PTR ");
        pointer[15] = revision;
        pointer[16..20].copy_from_slice(&(rsdt as u32).to_le_bytes());
        pointer[20..24].copy_from_slice(&36u32.to_le_bytes());
        pointer[24..32].copy_from_slice(&xsdt.to_le_bytes());
        fix_checksum(&mut pointer[..20], 8);
        fix_checksum(&mut pointer, 32);
        let other = sdt(b"APIC", &[0; 8]);
        Tables(std::vec![
            (rsdp, pointer),
            (rsdt, sdt(b"RSDT", &[0x7FF0_4000u32.to_le_bytes(), (fadt as u32).to_le_bytes()].concat())),
            (xsdt, sdt(b"XSDT", &[0x7FF0_4000u64.to_le_bytes(), fadt.to_le_bytes()].concat())),
            (fadt, sdt(b"FACP", &fadt_body)),
            (dsdt, sdt(b"DSDT", &[&[0x10, 0x20][..], aml, &[0x5B, 0x80]].concat())),
            (0x7FF0_4000, other),
        ])
    }

    #[test]
    fn the_s5_package_of_qemu_and_virtualbox_is_found() {
        let expected = SoftOff {
            pm1a_control: 0x604,
            pm1b_control: 0,
            sleep_type_a: 0,
            sleep_type_b: 0,
            smi_command: 0xB2,
            acpi_enable: 0xF1,
            // The second block, whose end is past the last port, is left alone.
            events_to_disarm: [EventEnables { port: 0xAFE2, count: 2 }, EventEnables::default()],
        };
        assert_eq!(find_soft_off(&machine(0, QEMU_S5, false), 0xE0000), Some(expected), "ACPI 1.0: the RSDT");
        assert_eq!(find_soft_off(&machine(2, QEMU_S5, true), 0xE0000), Some(expected), "ACPI 2.0: the XSDT, X_DSDT");
        // A machine that stays off with its events armed keeps them.
        let mut capable = machine(2, QEMU_S5, true);
        capable.0[3].1[112..116].copy_from_slice(&REMOTE_POWER_ON_CAPABLE.to_le_bytes());
        fix_checksum(&mut capable.0[3].1, 9);
        let armed = find_soft_off(&capable, 0xE0000).unwrap();
        assert_eq!(armed, SoftOff { events_to_disarm: Default::default(), ..expected });
        // VirtualBox: `Name (_S5, Package (0x02) {0x05, 0x05})`, BytePrefix.
        let vbox = [NAME_OP, b'_', b'S', b'5', b'_', PACKAGE_OP, 0x07, 0x02, BYTE_PREFIX, 0x05, BYTE_PREFIX, 0x05];
        let found = find_soft_off(&machine(2, &vbox, false), 0xE0000).unwrap();
        assert_eq!((found.sleep_type_a, found.sleep_type_b), (5, 5));
        // A PkgLength of two bytes.
        let long = [NAME_OP, b'_', b'S', b'5', b'_', PACKAGE_OP, 0x47, 0x01, 0x02, ONE_OP, ZERO_OP];
        assert_eq!(s5(&long), Some((1, 0)));
    }

    /// The MADT body: the local APIC's address, the flags, then `entries`.
    fn madt(entries: &[&[u8]]) -> Vec<u8> {
        sdt(b"APIC", &[&0xFEE0_0000u32.to_le_bytes()[..], &1u32.to_le_bytes(), &entries.concat()].concat())
    }

    /// A Processor Local APIC entry.
    fn local_apic(uid: u8, id: u8, flags: u32) -> Vec<u8> {
        [&[MADT_LOCAL_APIC, 8, uid, id][..], &flags.to_le_bytes()].concat()
    }

    /// A Processor Local x2APIC entry.
    fn local_x2apic(id: u32, flags: u32, uid: u32) -> Vec<u8> {
        [&[MADT_LOCAL_X2APIC, 16, 0, 0][..], &id.to_le_bytes(), &flags.to_le_bytes(), &uid.to_le_bytes()].concat()
    }

    /// `machine` with its fifth table, the one at 0x7FF0_4000 that both roots
    /// list, replaced by `table`.
    fn with_table(table: Vec<u8>) -> Tables {
        let mut tables = machine(2, QEMU_S5, false);
        tables.0[5].1 = table;
        tables
    }

    #[test]
    fn the_madt_gives_the_enabled_processors_in_its_order() {
        // QEMU with `-smp 4`: four enabled local APICs, an I/O APIC (type 1)
        // and interrupt overrides (type 2) between them.
        let io_apic = [1u8, 12, 0, 0, 0, 0, 0xC0, 0xFE, 0, 0, 0, 0];
        let entries = [
            local_apic(0, 0, 1),
            local_apic(1, 1, 1),
            io_apic.to_vec(),
            local_apic(2, 2, 1),
            [2u8, 10, 0, 0, 2, 0, 0, 0, 0, 0].to_vec(),
            local_apic(3, 3, 1),
        ];
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let apics = local_apics(&with_table(madt(&refs)), 0xE0000).expect("a MADT");
        assert_eq!(apics.ids(), &[0, 1, 2, 3]);
        assert_eq!(apics.ignored, 0);
        // A disabled processor (a hot-plug slot), an x2APIC entry, a
        // duplicate of the same APIC: one each.
        let entries = [local_apic(0, 0, 1), local_apic(1, 5, 0), local_x2apic(0x100, 1, 2), local_x2apic(0, 1, 0)];
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let apics = local_apics(&with_table(madt(&refs)), 0xE0000).unwrap();
        assert_eq!(apics.ids(), &[0, 0x100]);
        // APIC 0x100 is reached in x2APIC mode only (Vortex on PR 248: in
        // xAPIC mode, its INIT went to APIC 0, the boot processor).
        assert_eq!(apics.others(0, true).collect::<Vec<_>>(), [0x100]);
        assert_eq!(apics.others(0, false).collect::<Vec<_>>(), Vec::<u32>::new());
        assert_eq!((apics.unreachable(false), apics.unreachable(true)), (1, 0));
    }

    #[test]
    fn the_madt_keeps_at_most_32_processors_and_stops_at_a_broken_entry() {
        let entries: Vec<Vec<u8>> = (0..40).map(|id| local_apic(id, id, 1)).collect();
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let apics = local_apics(&with_table(madt(&refs)), 0xE0000).unwrap();
        assert_eq!(apics.ids().len(), MAX_PROCESSORS);
        assert_eq!(apics.ignored, 8);
        // The boot processor among them, or after them: 31 others at most
        // either way (Codex on PR 248: the 33rd had no KPCR).
        assert_eq!(apics.others(5, false).collect::<Vec<_>>(), (0..32).filter(|&id| id != 5).collect::<Vec<_>>());
        assert_eq!(apics.others(39, false).collect::<Vec<_>>(), (0..31).collect::<Vec<_>>());
        // An entry of length 0 would loop for ever: the walk stops there.
        let entries = [local_apic(0, 0, 1), [0u8, 0, 0, 0].to_vec(), local_apic(1, 1, 1)];
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        assert_eq!(local_apics(&with_table(madt(&refs)), 0xE0000).unwrap().ids(), &[0]);
        // No MADT: no processors to start.
        assert_eq!(local_apics(&with_table(sdt(b"HPET", &[0; 8])), 0xE0000), None);
    }

    /// [`machine`], without `\_S5_`, whose FADT has these flags and, from
    /// RESET_REG, these bytes.
    fn with_reset(flags: u32, register: &[u8]) -> Tables {
        let mut tables = machine(2, b"no sleep state", true);
        let fadt = &mut tables.0[3].1;
        fadt[112..116].copy_from_slice(&flags.to_le_bytes());
        fadt[116..116 + register.len()].copy_from_slice(register);
        fix_checksum(fadt, 9);
        tables
    }

    #[test]
    fn the_reset_register_is_found_when_it_is_a_port_that_works() {
        let find = |flags, register: &[u8]| find_reset_register(&with_reset(flags, register), 0xE0000);
        // The maintainer's PC: SMI_CMD, whose firmware restarts the machine. It
        // counts without `\_S5_`.
        let port = [1, 8, 0, 1, 0xB2, 0, 0, 0, 0, 0, 0, 0, 0x73];
        assert_eq!(find(RESET_REG_SUPPORTED, &port), Some(ResetRegister { port: 0xB2, value: 0x73 }));
        assert_eq!(find(!RESET_REG_SUPPORTED, &port), None, "the FADT does not say that it works");
        for (at, value, why) in [
            (0, 0, "in memory"),
            (0, 2, "in a PCI function"),
            (1, 16, "of 16 bits"),
            (2, 1, "from the second bit"),
            (6, 1, "past the last port"),
            (4, 0, "port 0"),
        ] {
            let mut other = port;
            other[at] = value;
            assert_eq!(find(RESET_REG_SUPPORTED, &other), None, "{why}");
        }
        // The FADT of ACPI 1.0 stops at its flags.
        let mut old = with_reset(RESET_REG_SUPPORTED, &port);
        let fadt = &mut old.0[3].1;
        fadt.truncate(116);
        fadt[4..8].copy_from_slice(&116u32.to_le_bytes());
        fix_checksum(fadt, 9);
        assert_eq!(find_reset_register(&old, 0xE0000), None);
        assert_eq!(find_reset_register(&old, 0), None, "no RSDP");
    }

    #[test]
    fn what_cannot_power_off_is_none() {
        assert_eq!(find_soft_off(&machine(0, b"no sleep state", false), 0xE0000), None, "no \\_S5_");
        // `_S5_` used, not defined, before its definition: the definition counts.
        let used_first = [&b"\x70_S5_"[..], QEMU_S5].concat();
        assert_eq!(s5(&used_first), Some((0, 0)));
        // A computed _S5 (a method): not understood.
        assert_eq!(s5(&[0x14, 0x08, b'_', b'S', b'5', b'_', 0x00, 0xA4]), None);
        let mut broken = machine(0, QEMU_S5, false);
        broken.0[3].1[30] ^= 1;
        assert_eq!(find_soft_off(&broken, 0xE0000), None, "a FADT with a wrong checksum");
        assert_eq!(find_soft_off(&machine(0, QEMU_S5, false), 0xE0010), None, "no RSDP there");
        assert_eq!(find_soft_off(&machine(0, QEMU_S5, false), 0), None);
    }
}
