//! L'alimentation : redémarrer la machine, l'arrêter, l'éteindre (ACPI,
//! [`crate::acpi`]).

use core::fmt::{self, Write};

use x86_64::instructions::port::Port;

use crate::acpi::SoftOff;

/// Les lectures de l'état du contrôleur qu'on attend au plus.
const SPINS: u32 = 10_000_000;

/// Redémarre la machine par le contrôleur du clavier (impulsion sur la ligne
/// RESET) ; sous QEMU avec `-no-reboot`, QEMU s'arrête.
///
/// # IRQL
/// Tout niveau ; ne revient pas.
pub fn reset() -> ! {
    // SAFETY: the keyboard controller's command port; pulsing the reset line
    // is the intent, nothing runs after it.
    unsafe {
        let mut status = Port::<u8>::new(0x64);
        for _ in 0..SPINS {
            if status.read() & 0x02 == 0 {
                break;
            }
        }
        Port::<u8>::new(0x64).write(0xFE);
    }
    halt()
}

/// SLP_EN, le bit de PM1x_CNT qui fait entrer la machine dans l'état de
/// veille de SLP_TYP (bits 10 à 12).
const SLEEP_ENABLE: u16 = 1 << 13;
/// SLP_TYP dans PM1x_CNT.
const SLEEP_TYPE_SHIFT: u16 = 10;
const SLEEP_TYPE_MASK: u16 = 0b111 << SLEEP_TYPE_SHIFT;
/// SCI_EN : la machine est en mode ACPI.
const SCI_ENABLE: u16 = 1;
/// Les tours d'attente laissés à la machine pour s'éteindre : une seconde
/// environ sur un PC.
const POWER_OFF_SPINS: u32 = 40_000_000;

/// Les ports d'entrée-sortie de la machine, ou ceux d'un test.
trait Ports {
    fn write8(&mut self, port: u16, value: u8);
    fn read16(&mut self, port: u16) -> u16;
    fn write16(&mut self, port: u16, value: u16);
}

/// Les ports de la machine.
struct Machine(());

impl Machine {
    /// # Safety
    /// Seuls les ports de la FADT sont lus et écrits, et la machine
    /// s'éteint : plus rien d'autre ne tourne.
    unsafe fn new() -> Self {
        Self(())
    }
}

impl Ports for Machine {
    fn write8(&mut self, port: u16, value: u8) {
        // SAFETY: a port of the FADT, the machine going off (`new`).
        unsafe { Port::new(port).write(value) }
    }

    fn read16(&mut self, port: u16) -> u16 {
        // SAFETY: as `write8`.
        unsafe { Port::new(port).read() }
    }

    fn write16(&mut self, port: u16, value: u16) {
        // SAFETY: as `write8`.
        unsafe { Port::new(port).write(value) }
    }
}

/// Demande l'état S5 (spécification ACPI 3.0, 15.1.7) : la machine passe en mode
/// ACPI (ACPI_ENABLE écrit dans SMI_CMD, si SCI_EN n'y est pas) ; les événements
/// qui pourraient la rallumer aussitôt sont désarmés, Mino n'en arme aucun
/// ([`SoftOff::events_to_disarm`] ; le bouton d'allumage n'en est pas) ; puis
/// SLP_TYP de `\_S5_` et SLP_EN vont dans PM1a_CNT et PM1b_CNT.
///
/// `\_PTS`, la méthode AML par laquelle le firmware se prépare, n'est pas
/// appelée : Mino n'a pas d'interpréteur AML. Le matériel ne doit pas compter
/// sur elle seule pour s'éteindre (15.3).
fn enter_soft_off(ports: &mut impl Ports, off: &SoftOff) {
    if ports.read16(off.pm1a_control) & SCI_ENABLE == 0 && off.smi_command != 0 && off.acpi_enable != 0 {
        ports.write8(off.smi_command, off.acpi_enable);
        for _ in 0..SPINS {
            if ports.read16(off.pm1a_control) & SCI_ENABLE != 0 {
                break;
            }
        }
    }
    for enables in &off.events_to_disarm {
        for port in enables.port..enables.port + enables.count {
            ports.write8(port, 0);
        }
    }
    let mut sleep = |control: u16, sleep_type: u16| {
        let kept = ports.read16(control) & !(SLEEP_TYPE_MASK | SLEEP_ENABLE);
        ports.write16(control, kept | ((sleep_type << SLEEP_TYPE_SHIFT) & SLEEP_TYPE_MASK) | SLEEP_ENABLE);
    };
    sleep(off.pm1a_control, off.sleep_type_a);
    if off.pm1b_control != 0 {
        sleep(off.pm1b_control, off.sleep_type_b);
    }
}

/// Éteint la machine (S5, HalPowerDownRoutine) par ce qu'a trouvé
/// [`crate::acpi::init`] ; sous QEMU, QEMU s'arrête. Sans ACPI, ou si la
/// machine reste allumée, l'écran dit qu'on peut l'éteindre, et pourquoi elle
/// ne l'a pas fait elle-même ([`turn_off_by_hand`]).
///
/// # IRQL
/// Tout niveau ; ne revient pas.
pub fn power_off() -> ! {
    x86_64::instructions::interrupts::disable();
    crate::ipi::freeze_others();
    let Some(off) = crate::acpi::soft_off() else {
        turn_off_by_hand(format_args!("This PC does not say how to power it off (no \\_S5_ in its ACPI tables)."))
    };
    // SAFETY: the ports of the FADT, whose checksum was verified; going to S5
    // is the intent, nothing runs after it.
    enter_soft_off(&mut unsafe { Machine::new() }, &off);
    for _ in 0..POWER_OFF_SPINS {
        core::hint::spin_loop();
    }
    turn_off_by_hand(format_args!(
        "This PC was asked to power off, and is still on (PM1a_CNT {:#x}, SLP_TYPa {}).",
        off.pm1a_control, off.sleep_type_a
    ))
}

/// La machine est arrêtée mais allumée : tous ses processeurs s'arrêtent, et
/// l'écran, effacé, dit qu'on peut l'éteindre, puis `why`. Ce qu'on a écrit
/// est déjà sur le disque.
///
/// # IRQL
/// Tout niveau ; ne revient pas.
pub fn turn_off_by_hand(why: fmt::Arguments<'_>) -> ! {
    x86_64::instructions::interrupts::disable();
    crate::ipi::freeze_others();
    // The others stop at their next instruction: none paints over the text.
    for _ in 0..SPINS / 100 {
        core::hint::spin_loop();
    }
    crate::fb::clear_fatal();
    let _ = write!(crate::bugcheck::Out, "\r\n\r\n  It is now safe to turn off your computer.\r\n\r\n  {why}\r\n");
    halt()
}

/// Arrête le processeur pour de bon (HalHaltSystem) : interruptions
/// masquées, `hlt` ; la machine reste sous tension, ce qu'on écrit est déjà
/// sur le disque.
///
/// # IRQL
/// Tout niveau ; ne revient pas.
pub fn halt() -> ! {
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::acpi::EventEnables;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    /// A machine whose firmware goes to ACPI mode when it is asked, and the
    /// writes that it gets: a byte or a word.
    #[derive(Default)]
    struct Fake {
        control: BTreeMap<u16, u16>,
        writes: Vec<(u16, u16)>,
    }

    /// The maintainer's PC, with a second control register.
    const OFF: SoftOff = SoftOff {
        pm1a_control: 0x1804,
        pm1b_control: 0x1904,
        sleep_type_a: 7,
        sleep_type_b: 5,
        smi_command: 0xB2,
        acpi_enable: 0xF0,
        events_to_disarm: [EventEnables { port: 0x1870, count: 3 }, EventEnables { port: 0, count: 0 }],
    };

    impl Ports for Fake {
        fn write8(&mut self, port: u16, value: u8) {
            self.writes.push((port, value.into()));
            if (port, value) == (OFF.smi_command, OFF.acpi_enable) {
                *self.control.entry(OFF.pm1a_control).or_default() |= SCI_ENABLE;
            }
        }

        fn read16(&mut self, port: u16) -> u16 {
            assert!([OFF.pm1a_control, OFF.pm1b_control].contains(&port), "a read of the port {port:#x}");
            self.control.get(&port).copied().unwrap_or(0)
        }

        fn write16(&mut self, port: u16, value: u16) {
            self.writes.push((port, value));
        }
    }

    #[test]
    fn a_machine_goes_off_once_nothing_can_wake_it() {
        let mut ports = Fake::default();
        // Another bit of PM1a_CNT (BM_RLD) stays as it is.
        ports.control.insert(OFF.pm1a_control, 0x02);
        enter_soft_off(&mut ports, &OFF);
        let (to_acpi, disarmed) = ((0xB2, 0xF0), [(0x1870, 0), (0x1871, 0), (0x1872, 0)]);
        let sleep_a = (0x1804, 7 << 10 | SLEEP_ENABLE | 0x02 | SCI_ENABLE);
        let sleep_b = (0x1904, 5 << 10 | SLEEP_ENABLE);
        assert_eq!(ports.writes, [&[to_acpi][..], &disarmed, &[sleep_a, sleep_b]].concat());
    }

    #[test]
    fn a_machine_already_in_acpi_mode_is_left_there() {
        let mut ports = Fake::default();
        // SCI_EN, and the sleep type of S3 left there.
        ports.control.insert(OFF.pm1a_control, SCI_ENABLE | 5 << 10);
        let off = SoftOff { pm1b_control: 0, events_to_disarm: Default::default(), ..OFF };
        enter_soft_off(&mut ports, &off);
        assert_eq!(ports.writes, [(0x1804, 7 << 10 | SLEEP_ENABLE | SCI_ENABLE)]);
    }
}
