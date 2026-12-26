//! L'espace de configuration PCI, par le mécanisme n° 1 : l'adresse d'un
//! registre de 32 bits au port 0xCF8, sa valeur au port 0xCFC. Assez pour
//! trouver une fonction par son fabricant et son modèle, lire ses barres
//! d'adresse (BAR), d'entrées-sorties ou de mémoire, et lui permettre
//! l'accès à la mémoire (son registre de commande) ; et la ligne du 8259 où
//! le firmware a mené son interruption (`hal::pic`). Pas encore : la taille
//! d'une barre, PCIe (ECAM), les interruptions par message (MSI).
//!
//! # IRQL
//! Les deux ports forment une paire : un seul appelant à la fois. Le noyau
//! ne s'en sert qu'au démarrage, à PASSIVE_LEVEL, avant les autres
//! processeurs.

/// Une fonction PCI : bus, périphérique (0 à 31), fonction (0 à 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// Le fabricant d'un emplacement vide : tous les bits à 1.
const NO_VENDOR: u16 = 0xFFFF;
/// Le registre de l'en-tête qui porte le type d'en-tête (octet 0x0E), dont
/// le bit 7 dit la fonction multiple.
const HEADER_TYPE: u8 = 0x0C;
/// La première barre d'adresse d'un en-tête de type 0.
const BAR0: u8 = 0x10;
/// Le registre de commande (16 bits bas) et d'état (16 bits hauts).
const COMMAND: u8 = 0x04;
/// Le registre de la révision (octet 0x08), de l'interface de programmation,
/// de la sous-classe et de la classe (octets 0x09 à 0x0B).
const CLASS: u8 = 0x08;
/// Commande : la fonction répond à ses barres d'entrées-sorties.
const COMMAND_IO: u32 = 1 << 0;
/// Commande : la fonction répond à ses barres de mémoire.
const COMMAND_MEMORY: u32 = 1 << 1;
/// Commande : la fonction lit et écrit elle-même la mémoire (DMA).
const COMMAND_BUS_MASTER: u32 = 1 << 2;

/// Commande : la fonction ne lève pas sa ligne d'interruption.
const COMMAND_NO_INTERRUPT: u32 = 1 << 10;
/// Le registre de l'interruption : sa ligne, que le firmware y note (octet
/// 0x3C), et sa broche (octet 0x3D).
const INTERRUPT: u8 = 0x3C;

/// L'adresse de configuration (port 0xCF8) d'un registre de 32 bits.
pub fn config_address(f: Function, offset: u8) -> u32 {
    0x8000_0000
        | u32::from(f.bus) << 16
        | u32::from(f.device & 0x1F) << 11
        | u32::from(f.function & 0x07) << 8
        | u32::from(offset & 0xFC)
}

/// Le registre de 32 bits en `offset` de l'espace de configuration de `f` ;
/// `0xFFFF_FFFF` pour une fonction absente (et toujours sur l'hôte).
///
/// # IRQL
/// Voir le module.
pub fn read32(f: Function, offset: u8) -> u32 {
    #[cfg(target_os = "none")]
    {
        use x86_64::instructions::port::Port;
        // SAFETY: les ports 0xCF8 et 0xCFC du mécanisme n° 1 ; écrire une
        // adresse de configuration puis lire la donnée n'a d'effet sur aucun
        // périphérique. Un seul appelant à la fois (voir le module).
        unsafe {
            Port::<u32>::new(0xCF8).write(config_address(f, offset));
            Port::<u32>::new(0xCFC).read()
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (f, offset);
        u32::MAX
    }
}

/// Écrit `value` dans le registre de 32 bits en `offset` de l'espace de
/// configuration de `f` (rien sur l'hôte).
///
/// # IRQL
/// Voir le module.
pub fn write32(f: Function, offset: u8, value: u32) {
    #[cfg(target_os = "none")]
    {
        use x86_64::instructions::port::Port;
        // SAFETY: les ports 0xCF8 et 0xCFC du mécanisme n° 1 ; l'appelant
        // choisit le registre et sa valeur pour la fonction qu'il pilote. Un
        // seul appelant à la fois (voir le module).
        unsafe {
            Port::<u32>::new(0xCF8).write(config_address(f, offset));
            Port::<u32>::new(0xCFC).write(value);
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (f, offset, value);
    }
}

/// Le registre de commande d'une fonction qui lui permet de répondre à ses
/// barres (`bars` : [`COMMAND_MEMORY`] ou [`COMMAND_IO`]) et de faire du DMA,
/// son état laissé tel quel : ses bits s'effacent en y écrivant 1, et la
/// moitié haute écrite est à 0.
fn bus_master_command(register: u32, bars: u32) -> u32 {
    (register & 0xFFFF) | bars | COMMAND_BUS_MASTER
}

/// Permet à `f` de répondre à ses barres de mémoire et de lire et écrire la
/// mémoire elle-même (un contrôleur qui fait du DMA).
///
/// # IRQL
/// Voir le module.
pub fn enable_bus_master(f: Function) {
    write32(f, COMMAND, bus_master_command(read32(f, COMMAND), COMMAND_MEMORY));
}

/// Permet à `f` de répondre à ses barres d'entrées-sorties et de lire et
/// écrire la mémoire elle-même (le bus master d'un contrôleur IDE).
///
/// # IRQL
/// Voir le module.
pub fn enable_io_bus_master(f: Function) {
    write32(f, COMMAND, bus_master_command(read32(f, COMMAND), COMMAND_IO));
}

/// La ligne du 8259 (IRQ1 à IRQ15) où le firmware a mené l'interruption de
/// `f` ; `None` si elle n'a pas de broche, ou si le firmware n'a rien noté.
///
/// # IRQL
/// Voir le module.
pub fn interrupt_line(f: Function) -> Option<u8> {
    interrupt_line_of(read32(f, INTERRUPT))
}

/// [`interrupt_line`], d'après le registre de l'interruption.
fn interrupt_line_of(register: u32) -> Option<u8> {
    let [line, pin, ..] = register.to_le_bytes();
    ((1..=4).contains(&pin) && (1..=15).contains(&line)).then_some(line)
}

/// Permet à `f` de lever sa ligne d'interruption.
///
/// # IRQL
/// Voir le module.
pub fn enable_interrupt(f: Function) {
    write32(f, COMMAND, read32(f, COMMAND) & 0xFFFF & !COMMAND_NO_INTERRUPT);
}

/// La première fonction de fabricant `vendor` et de modèle `device`, en
/// parcourant les 256 bus.
///
/// # IRQL
/// Voir le module.
pub fn find(vendor: u16, device: u16) -> Option<Function> {
    find_in(read32, vendor, device)
}

/// [`find`], sur un espace de configuration lu par `read`.
fn find_in(read: impl Fn(Function, u8) -> u32, vendor: u16, device: u16) -> Option<Function> {
    let wanted = u32::from(device) << 16 | u32::from(vendor);
    scan(&read, |_, id| id == wanted)
}

/// La première fonction présente que `wanted` accepte, d'après elle et son
/// identité (le modèle et le fabricant).
fn scan(read: impl Fn(Function, u8) -> u32, wanted: impl Fn(Function, u32) -> bool) -> Option<Function> {
    for bus in 0..=255u8 {
        for slot in 0..32u8 {
            let first = Function { bus, device: slot, function: 0 };
            let id = read(first, 0);
            if id as u16 == NO_VENDOR {
                continue;
            }
            let functions = if read(first, HEADER_TYPE) & 0x0080_0000 != 0 { 8 } else { 1 };
            for function in 0..functions {
                let f = Function { bus, device: slot, function };
                let id = if function == 0 { id } else { read(f, 0) };
                if id as u16 != NO_VENDOR && wanted(f, id) {
                    return Some(f);
                }
            }
        }
    }
    None
}

/// La première fonction de classe `class` et de sous-classe `subclass`, et
/// son interface de programmation, en parcourant les 256 bus.
///
/// # IRQL
/// Voir le module.
pub fn find_class(class: u8, subclass: u8) -> Option<(Function, u8)> {
    find_class_in(read32, class, subclass)
}

/// [`find_class`], sur un espace de configuration lu par `read`.
fn find_class_in(read: impl Fn(Function, u8) -> u32, class: u8, subclass: u8) -> Option<(Function, u8)> {
    let wanted = u32::from(class) << 8 | u32::from(subclass);
    let found = scan(&read, |f, _| read(f, CLASS) >> 16 == wanted)?;
    Some((found, (read(found, CLASS) >> 8) as u8))
}

/// Le port de base de la barre `index` (0 à 5) de `f`, si c'est une barre
/// d'entrées-sorties.
///
/// # IRQL
/// Voir le module.
pub fn io_bar(f: Function, index: u8) -> Option<u16> {
    io_port_of(read32(f, BAR0 + 4 * index))
}

/// Le port d'une barre d'entrées-sorties (bit 0 à 1), ou `None` pour une
/// barre de mémoire.
fn io_port_of(bar: u32) -> Option<u16> {
    (bar & 1 == 1).then_some((bar & 0xFFFC) as u16)
}

/// L'adresse physique de base de la barre `index` (0 à 5) de `f`, si c'est
/// une barre de mémoire (de 32 ou de 64 bits ; une barre de 64 bits prend
/// aussi la suivante) ; `None` pour une barre d'entrées-sorties ou vide.
///
/// # IRQL
/// Voir le module.
pub fn memory_bar(f: Function, index: u8) -> Option<u64> {
    if index > 5 {
        return None;
    }
    let low = read32(f, BAR0 + 4 * index);
    memory_base_of(low, || if index < 5 { read32(f, BAR0 + 4 * (index + 1)) } else { 0 })
}

/// La base d'une barre de mémoire dont le premier mot est `low` ; `high`
/// donne le mot suivant, lu seulement pour une barre de 64 bits (type 2,
/// bits 1 et 2). Les 4 bits bas (type, préchargeable) ne sont pas de
/// l'adresse.
fn memory_base_of(low: u32, high: impl FnOnce() -> u32) -> Option<u64> {
    if low & 1 == 1 {
        return None;
    }
    let base = u64::from(low & !0xF);
    let base = match (low >> 1) & 0b11 {
        0b10 => base | u64::from(high()) << 32,
        _ => base,
    };
    (base != 0).then_some(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_register_address_has_the_enable_bit_and_a_dword_offset() {
        let f = Function { bus: 0, device: 4, function: 0 };
        assert_eq!(config_address(f, 0x10), 0x8000_2010);
        assert_eq!(config_address(Function { bus: 1, device: 31, function: 7 }, 0x3E), 0x8001_FF3C);
    }

    #[test]
    fn the_scan_finds_a_function_and_skips_empty_slots() {
        // VirtualBox : VMMDev en 00:04.0 ; une fonction multiple en 00:01.
        let space = |f: Function, offset: u8| match (f.bus, f.device, f.function, offset) {
            (0, 0, 0, 0) => 0x1237_8086,
            (0, 1, 0, 0) => 0x7000_8086,
            (0, 1, 0, HEADER_TYPE) => 0x0080_0000,
            (0, 1, 1, 0) => 0x7111_8086,
            (0, 4, 0, 0) => 0xCAFE_80EE,
            _ => u32::MAX,
        };
        assert_eq!(find_in(space, 0x80EE, 0xCAFE), Some(Function { bus: 0, device: 4, function: 0 }));
        assert_eq!(find_in(space, 0x8086, 0x7111), Some(Function { bus: 0, device: 1, function: 1 }));
        assert_eq!(find_in(space, 0x1234, 0x1111), None);
    }

    #[test]
    fn the_scan_finds_a_function_by_its_class() {
        // QEMU's PIIX3: its ISA bridge in 00:01.0, its IDE function in
        // 00:01.1 (programming interface 0x80, revision 0).
        let space = |f: Function, offset: u8| match (f.bus, f.device, f.function, offset) {
            (0, 0, 0, 0) => 0x1237_8086,
            (0, 0, 0, CLASS) => 0x0600_0002,
            (0, 1, 0, 0) => 0x7000_8086,
            (0, 1, 0, CLASS) => 0x0601_0000,
            (0, 1, 0, HEADER_TYPE) => 0x0080_0000,
            (0, 1, 1, 0) => 0x7010_8086,
            (0, 1, 1, CLASS) => 0x0101_8000,
            _ => u32::MAX,
        };
        let ide = Function { bus: 0, device: 1, function: 1 };
        assert_eq!(find_class_in(space, 0x01, 0x01), Some((ide, 0x80)));
        assert_eq!(find_class_in(space, 0x01, 0x06), None, "no SATA controller");
    }

    #[test]
    fn bus_mastering_keeps_the_command_and_clears_no_status() {
        // Interrupts disabled (bit 10) kept; a pending master abort in the
        // status half is not written back (writing 1 would clear it).
        assert_eq!(bus_master_command(0x2000_0400, COMMAND_MEMORY), 0x0000_0406);
        assert_eq!(bus_master_command(0x0000_0007, COMMAND_MEMORY), 0x0000_0007);
        assert_eq!(bus_master_command(0x2000_0400, COMMAND_IO), 0x0000_0405, "a function of I/O ports");
    }

    #[test]
    fn an_interrupt_has_a_pin_and_a_line() {
        // INTA#, IRQ11.
        assert_eq!(interrupt_line_of(0x0000_010B), Some(11));
        assert_eq!(interrupt_line_of(0x0000_000B), None, "no pin");
        assert_eq!(interrupt_line_of(0x0000_01FF), None, "the firmware routed it nowhere");
        assert_eq!(interrupt_line_of(0x0000_0100), None, "IRQ0 is the timer's: no line");
        assert_eq!(interrupt_line_of(u32::MAX), None, "no function there");
    }

    #[test]
    fn only_an_io_bar_gives_a_port() {
        assert_eq!(io_port_of(0xD021), Some(0xD020));
        assert_eq!(io_port_of(0xF040_0000), None);
    }

    #[test]
    fn a_memory_bar_gives_its_base() {
        // QEMU's standard VGA: a prefetchable 32-bit BAR 0 at 0x80000000.
        assert_eq!(memory_base_of(0x8000_0008, || panic!("a 32-bit BAR reads one word")), Some(0x8000_0000));
        // A 64-bit BAR takes the next word as its high half.
        assert_eq!(memory_base_of(0xFE00_000C, || 0x1), Some(0x1_FE00_0000));
        assert_eq!(memory_base_of(0xD021, || 0), None, "an I/O BAR");
        assert_eq!(memory_base_of(0, || 0), None, "an empty BAR");
    }
}
