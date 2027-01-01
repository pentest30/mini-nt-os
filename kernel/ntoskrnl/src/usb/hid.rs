//! Les claviers et les souris USB : ce qu'un périphérique de la classe HID
//! demande avant de servir ([`start`]), puis ses rapports, que `usbhid` traduit
//! et que le thread d'entrée brute reçoit (`crate::input::submit`).
//!
//! Un clavier passe par son protocole de démarrage. Il ne répète pas une touche
//! tenue : le thread du contrôleur le fait ([`Inputs::repeat`]), au rythme d'un
//! compte neuf d'XP, sans suivre SPI_SETKEYBOARDSPEED. Une souris ou une
//! tablette décrit elle-même ses rapports.
//!
//! Pas encore : un clavier sans protocole de démarrage, les voyants, les touches
//! multimédias, les manettes.

use alloc::vec::Vec;

use usbhid::keyboard::{self, Keyboard};
use usbhid::mouse::Mouse;
use usbhid::queue::Input;
use usbhid::report::Layout;
use xhci::controller::Controller;
use xhci::descriptors::{interfaces, Interface, InterruptIn};
use xhci::registers::Mmio;
use xhci::Failure;

use super::Kernel;
use crate::input::submit;

/// Les claviers et les souris d'un contrôleur.
#[derive(Default)]
pub struct Inputs(Vec<Device>);

struct Device {
    slot: u8,
    /// Le numéro du point de terminaison dont viennent ses rapports.
    endpoint: u8,
    kind: Kind,
}

enum Kind {
    Keyboard(Keyboard),
    Mouse(Mouse),
}

impl Kind {
    fn name(&self) -> &'static str {
        match self {
            Kind::Keyboard(_) => "keyboard",
            Kind::Mouse(mouse) if mouse.is_absolute() => "tablet",
            Kind::Mouse(_) => "mouse",
        }
    }
}

impl Inputs {
    /// Un rapport de `endpoint`, venu à `now` (en millisecondes).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, comme tout ce type : le thread du contrôleur.
    pub fn report(&mut self, slot: u8, endpoint: u8, report: &[u8], now: u64) {
        let Some(device) = self.0.iter_mut().find(|device| (device.slot, device.endpoint) == (slot, endpoint)) else {
            return;
        };
        match &mut device.kind {
            Kind::Keyboard(keyboard) => keyboard.report(report, now, &mut |key| submit(Input::Key(key))),
            Kind::Mouse(mouse) => {
                if let Some(data) = mouse.report(report) {
                    submit(Input::Mouse(data));
                }
            }
        }
    }

    /// Quand la prochaine touche tenue se répète.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn next_repeat(&self) -> Option<u64> {
        self.keyboards().filter_map(Keyboard::next_repeat).min()
    }

    /// Répète les touches tenues dont c'est l'heure.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn repeat(&mut self, now: u64) {
        for device in &mut self.0 {
            if let Kind::Keyboard(keyboard) = &mut device.kind {
                keyboard.repeat(now, &mut |key| submit(Input::Key(key)));
            }
        }
    }

    /// Oublie les claviers et les souris que `gone` désigne, leurs touches et
    /// leurs boutons relâchés.
    fn forget(&mut self, gone: impl Fn(&Device) -> bool) {
        self.0.retain_mut(|device| {
            if !gone(device) {
                return true;
            }
            match &mut device.kind {
                Kind::Keyboard(keyboard) => keyboard.unplugged(&mut |key| submit(Input::Key(key))),
                Kind::Mouse(mouse) => {
                    if let Some(data) = mouse.unplugged() {
                        submit(Input::Mouse(data));
                    }
                }
            }
            false
        });
    }

    /// Le périphérique de `slot` est parti.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn forget_device(&mut self, slot: u8) {
        self.forget(|device| device.slot == slot);
    }

    /// `endpoint` de ce périphérique ne donne plus rien.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn forget_endpoint(&mut self, slot: u8, endpoint: u8) {
        self.forget(|device| (device.slot, device.endpoint) == (slot, endpoint));
    }

    /// Le contrôleur s'est arrêté.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn forget_all(&mut self) {
        self.forget(|_| true);
    }

    fn keyboards(&self) -> impl Iterator<Item = &Keyboard> {
        self.0.iter().filter_map(|device| match &device.kind {
            Kind::Keyboard(keyboard) => Some(keyboard),
            Kind::Mouse(_) => None,
        })
    }
}

/// Met en service le périphérique de `slot`, s'il est un clavier ou une souris :
/// ce qu'il est, une fois pour chaque interface ; rien s'il n'en est pas un. Une
/// interface qui ne va pas est laissée, les autres servent.
///
/// # Errors
/// Il refuse sa configuration, ou ne répond pas.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend.
pub fn start(controller: &mut Controller<Mmio, Kernel>, slot: u8) -> Result<Vec<&'static str>, Failure> {
    let Some(device) = controller.device(slot) else { return Ok(Vec::new()) };
    let found: Vec<(Interface, InterruptIn)> = interfaces(&device.configuration)
        .filter(|interface| interface.class == usbhid::CLASS)
        .filter_map(|interface| Some((interface, interface.input?)))
        .collect();
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let inputs: Vec<InterruptIn> = found.iter().map(|&(_, input)| input).collect();
    controller.configure(slot, &inputs, None)?;
    let mut names = Vec::new();
    for (interface, input) in found {
        let Some((kind, longest)) = identify(controller, slot, &interface) else { continue };
        let name = kind.name();
        controller.system().inputs.0.push(Device { slot, endpoint: input.number, kind });
        match controller.listen(slot, input.number, longest) {
            Ok(()) => names.push(name),
            Err(reason) => {
                controller.system().inputs.forget_endpoint(slot, input.number);
                log::warn!("[usb] slot {slot}: its interface {}, a {name}: {reason}: left alone", interface.number);
            }
        }
    }
    Ok(names)
}

/// Ce qu'est l'interface, une fois réglée, et la longueur de son plus long
/// rapport.
fn identify(controller: &mut Controller<Mmio, Kernel>, slot: u8, interface: &Interface) -> Option<(Kind, usize)> {
    use usbhid::{BOOT, BOOT_KEYBOARD, BOOT_MOUSE, FROM_INTERFACE, REPORT_DESCRIPTOR, SET_IDLE, SET_PROTOCOL};
    const GET_DESCRIPTOR: u8 = 6;
    const BOOT_PROTOCOL: u8 = 0;
    const REPORT_PROTOCOL: u8 = 1;
    let mut set = |request, value: [u8; 2]| {
        // Un périphérique peut refuser : il n'a qu'un protocole, ou répète ses
        // rapports, que `usbhid` compare aux précédents.
        let _ = controller.request(slot, [usbhid::TO_INTERFACE, request, value[0], value[1], interface.number, 0], 0);
    };
    let boot = (interface.subclass == BOOT).then_some(interface.protocol);
    if boot == Some(BOOT_KEYBOARD) {
        set(SET_PROTOCOL, [BOOT_PROTOCOL, 0]);
        set(SET_IDLE, [0, 0]);
        return Some((Kind::Keyboard(Keyboard::default()), keyboard::REPORT_BYTES));
    }
    if boot.is_some() {
        set(SET_PROTOCOL, [REPORT_PROTOCOL, 0]);
    }
    set(SET_IDLE, [0, 0]);
    let asked = [FROM_INTERFACE, GET_DESCRIPTOR, 0, REPORT_DESCRIPTOR, interface.number, 0];
    let descriptor = controller.request(slot, asked, usize::from(interface.report_descriptor)).unwrap_or_default();
    let layout = match Layout::parse(&descriptor) {
        Some(layout) => layout,
        None if boot == Some(BOOT_MOUSE) => {
            let asked = [usbhid::TO_INTERFACE, SET_PROTOCOL, BOOT_PROTOCOL, 0, interface.number, 0];
            controller.request(slot, asked, 0).ok()?;
            Layout::BOOT
        }
        None => return None,
    };
    let longest = layout.longest;
    Some((Kind::Mouse(Mouse::new(layout)), longest))
}
