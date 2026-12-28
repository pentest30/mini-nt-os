//! L'alimentation : redémarrer la machine, l'arrêter, l'éteindre (ACPI,
//! [`crate::acpi`]).

use core::fmt::{self, Write};

use x86_64::instructions::port::Port;

use crate::acpi::{ResetRegister, SoftOff};

/// Les lectures de l'état du contrôleur qu'on attend au plus.
const SPINS: u32 = 10_000_000;

/// Une façon de redémarrer la machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Restart {
    /// Le registre que donne la FADT : toute la machine redémarre
    /// (spécification ACPI 3.0, 4.7.3.6).
    Acpi(ResetRegister),
    /// Le contrôleur du clavier, qui tient la ligne RESET du processeur sur un
    /// PC qui en a un.
    Keyboard,
    /// Le registre RC du chipset, port 0xCF9 (Intel, fiche 290562 du PIIX4,
    /// 4.2.7.4) : pour les machines qui n'ont ni l'un ni l'autre.
    Chipset,
}

/// Les ports d'état et de commande du 8042 ; le bit de son état qui dit qu'il n'a
/// pas encore lu l'octet d'avant ; sa commande qui tire la ligne RESET.
const KEYBOARD_COMMAND: u16 = 0x64;
const KEYBOARD_INPUT_FULL: u8 = 0x02;
const KEYBOARD_PULSE_RESET: u8 = 0xFE;

/// RC, son bit SRST (toute la machine, pas le processeur seul) et son bit RCPU,
/// qui redémarre en passant de 0 à 1.
const CHIPSET_RESET: u16 = 0xCF9;
const CHIPSET_SYSTEM: u8 = 1 << 1;
const CHIPSET_GO: u8 = 1 << 2;

impl Restart {
    /// Demande à la machine de redémarrer.
    fn ask(self, ports: &mut impl Ports) {
        match self {
            Self::Acpi(register) => ports.write8(register.port, register.value),
            Self::Keyboard => {
                for _ in 0..SPINS {
                    if ports.read8(KEYBOARD_COMMAND) & KEYBOARD_INPUT_FULL == 0 {
                        break;
                    }
                }
                ports.write8(KEYBOARD_COMMAND, KEYBOARD_PULSE_RESET);
            }
            Self::Chipset => {
                ports.write8(CHIPSET_RESET, CHIPSET_SYSTEM);
                ports.write8(CHIPSET_RESET, CHIPSET_SYSTEM | CHIPSET_GO);
            }
        }
    }
}

impl fmt::Display for Restart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acpi(ResetRegister { port, value }) => {
                write!(f, "the ACPI reset register, port {port:#x}, value {value:#x}")
            }
            Self::Keyboard => f.write_str("the 8042 keyboard controller"),
            Self::Chipset => write!(f, "port {CHIPSET_RESET:#x} of the chipset"),
        }
    }
}

/// Les façons de redémarrer une machine, dans l'ordre où les essayer : ce
/// qu'elle dit elle-même d'abord, puis son contrôleur de clavier si elle en a
/// un (sans lui, écrire à ses ports ne ferait rien), puis son chipset.
fn restarts(register: Option<ResetRegister>, keyboard_controller: bool) -> impl Iterator<Item = Restart> {
    let keyboard = keyboard_controller.then_some(Restart::Keyboard);
    register.map(Restart::Acpi).into_iter().chain(keyboard).chain([Restart::Chipset])
}

/// Redémarre la machine (HalReturnToFirmware) : chaque façon qu'elle a
/// ([`restarts`]), l'une après l'autre, jusqu'à ce qu'elle redémarre ; sous QEMU
/// avec `-no-reboot`, QEMU s'arrête. Si elle tourne encore, l'écran dit de
/// l'éteindre à la main ([`turn_off_by_hand`]).
///
/// # IRQL
/// Tout niveau ; ne revient pas.
pub fn reset() -> ! {
    stop_the_others();
    for restart in restarts(crate::acpi::reset_register(), crate::ps2::controller_present()) {
        // Without the lock of the serial port: a processor may have stopped
        // with it.
        let _ = write!(SerialPort, "\r\n[INFO] [power] restart: {restart}\r\n");
        // SAFETY: a port of the FADT, whose checksum was verified, or those of
        // the 8042 or of the chipset; the restart is the intent, nothing runs
        // after it.
        restart.ask(&mut unsafe { Machine::new() });
        for _ in 0..GOING_SPINS {
            core::hint::spin_loop();
        }
    }
    turn_off_by_hand(format_args!("This PC was asked to restart, and is still running: turn it off, then on again."))
}

/// Le port série, sans son verrou.
struct SerialPort;

impl Write for SerialPort {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        crate::serial::write_str_unlocked(s);
        Ok(())
    }
}

/// Plus rien ne tourne que ce processeur : interruptions masquées, les autres
/// arrêtés, le temps qu'ils finissent leur instruction.
fn stop_the_others() {
    x86_64::instructions::interrupts::disable();
    crate::ipi::freeze_others();
    for _ in 0..SPINS / 100 {
        core::hint::spin_loop();
    }
}

/// SLP_EN, le bit de PM1x_CNT qui fait entrer la machine dans l'état de
/// veille de SLP_TYP (bits 10 à 12).
const SLEEP_ENABLE: u16 = 1 << 13;
/// SLP_TYP dans PM1x_CNT.
const SLEEP_TYPE_SHIFT: u16 = 10;
const SLEEP_TYPE_MASK: u16 = 0b111 << SLEEP_TYPE_SHIFT;
/// SCI_EN : la machine est en mode ACPI.
const SCI_ENABLE: u16 = 1;
/// Les tours d'attente laissés à la machine pour s'éteindre ou redémarrer :
/// une seconde environ sur un PC.
const GOING_SPINS: u32 = 40_000_000;

/// Les ports d'entrée-sortie de la machine, ou ceux d'un test.
trait Ports {
    fn read8(&mut self, port: u16) -> u8;
    fn write8(&mut self, port: u16, value: u8);
    fn read16(&mut self, port: u16) -> u16;
    fn write16(&mut self, port: u16, value: u16);
}

/// Les ports de la machine.
struct Machine(());

impl Machine {
    /// # Safety
    /// Seuls des ports de la FADT, du 8042 ou du chipset sont lus et écrits, et
    /// la machine s'éteint ou redémarre : plus rien d'autre ne tourne.
    unsafe fn new() -> Self {
        Self(())
    }
}

impl Ports for Machine {
    fn read8(&mut self, port: u16) -> u8 {
        // SAFETY: as `write8`.
        unsafe { Port::new(port).read() }
    }

    fn write8(&mut self, port: u16, value: u8) {
        // SAFETY: a port that `new` allows, the machine going away.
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
    stop_the_others();
    let Some(off) = crate::acpi::soft_off() else {
        turn_off_by_hand(format_args!("This PC does not say how to power it off (no \\_S5_ in its ACPI tables)."))
    };
    // SAFETY: the ports of the FADT, whose checksum was verified; going to S5
    // is the intent, nothing runs after it.
    enter_soft_off(&mut unsafe { Machine::new() }, &off);
    for _ in 0..GOING_SPINS {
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
    // None of the others paints over the text.
    stop_the_others();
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
        /// The reads of its status before the 8042 takes a command.
        keyboard_busy: u32,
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
        fn read8(&mut self, port: u16) -> u8 {
            assert_eq!(port, KEYBOARD_COMMAND);
            assert!(self.writes.is_empty(), "the status read after the command");
            let busy = self.keyboard_busy > 0;
            self.keyboard_busy = self.keyboard_busy.saturating_sub(1);
            if busy {
                KEYBOARD_INPUT_FULL | 0x04
            } else {
                0x04
            }
        }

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
    fn a_machine_restarts_as_it_says_then_by_what_it_has() {
        let register = ResetRegister { port: 0xB2, value: 0x73 };
        let ways = |register, keyboard| restarts(register, keyboard).collect::<Vec<_>>();
        assert_eq!(ways(Some(register), true), [Restart::Acpi(register), Restart::Keyboard, Restart::Chipset]);
        assert_eq!(ways(Some(register), false), [Restart::Acpi(register), Restart::Chipset]);
        assert_eq!(ways(None, true), [Restart::Keyboard, Restart::Chipset]);
        assert_eq!(ways(None, false), [Restart::Chipset], "never the ports of an 8042 that is not there");
    }

    #[test]
    fn each_restart_writes_its_own_ports() {
        let asked = |restart: Restart| {
            let mut ports = Fake { keyboard_busy: 3, ..Fake::default() };
            restart.ask(&mut ports);
            (ports.writes, ports.keyboard_busy)
        };
        assert_eq!(asked(Restart::Acpi(ResetRegister { port: 0xB2, value: 0x73 })), (std::vec![(0xB2, 0x73)], 3));
        // The command waits for the 8042 to have read the byte before it.
        assert_eq!(asked(Restart::Keyboard), (std::vec![(0x64, 0xFE)], 0));
        // RCPU must go from 0 to 1 with SRST already set.
        assert_eq!(asked(Restart::Chipset), (std::vec![(0xCF9, 0x02), (0xCF9, 0x06)], 3));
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
