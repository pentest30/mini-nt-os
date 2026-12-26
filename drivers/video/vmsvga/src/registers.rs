//! Les registres de la carte et ce qu'elle offre : la version négociée, ses
//! capacités, ses tailles de mémoire, ses capacités 3D ([`Offer`]).
//!
//! Un registre se lit et s'écrit en deux accès aux ports, l'index puis la
//! valeur, dont chacun arrête le processeur virtuel. L'index reste posé : le
//! pilote le garde ([`Registers`]) et ne le réécrit pas pour le même registre.

use core::fmt;

use crate::vmware::*;

/// The card's two ports.
pub trait Ports {
    fn write_index(&mut self, index: u32);
    fn read_value(&mut self) -> u32;
    fn write_value(&mut self, value: u32);
}

/// The ports of a card, from the start of its I/O BAR.
pub struct IoPorts {
    base: u16,
}

impl IoPorts {
    /// # Safety
    /// `base` is the I/O BAR of an SVGA II card, whose ports only this value
    /// uses.
    pub unsafe fn new(base: u16) -> Self {
        Self { base }
    }
}

impl Ports for IoPorts {
    fn write_index(&mut self, index: u32) {
        // SAFETY: the card's index port (`new`'s contract); it only selects.
        unsafe { hal::svga::write_port(self.base + PORT_INDEX, index) }
    }
    fn read_value(&mut self) -> u32 {
        // SAFETY: the card's value port (`new`'s contract).
        unsafe { hal::svga::read_port(self.base + PORT_VALUE) }
    }
    fn write_value(&mut self, value: u32) {
        // SAFETY: the card's value port (`new`'s contract); the memory that a
        // submission names belongs to its command buffer
        // (`command_buffer::CommandBuffer::submit`).
        unsafe { hal::svga::write_port(self.base + PORT_VALUE, value) }
    }
}

/// The registers, the one the index port selects, and the high half of the
/// last submission's address, which the card keeps too.
pub struct Registers<P> {
    ports: P,
    selected: Option<u32>,
    command_high: Option<u32>,
}

impl<P: Ports> Registers<P> {
    pub fn new(ports: P) -> Self {
        Self { ports, selected: None, command_high: None }
    }

    fn select(&mut self, register: u32) {
        if self.selected != Some(register) {
            self.ports.write_index(register);
            self.selected = Some(register);
        }
    }

    /// # IRQL
    /// Any level, one caller at a time.
    pub fn read(&mut self, register: u32) -> u32 {
        self.select(register);
        self.ports.read_value()
    }

    /// # IRQL
    /// Any level, one caller at a time.
    pub fn write(&mut self, register: u32, value: u32) {
        self.select(register);
        self.ports.write_value(value);
    }

    /// Submits the command buffer whose header is at `header`, to `context`.
    /// The card keeps the selected register and the address's high half: from
    /// the second submission in a row on, it takes one access to a port.
    ///
    /// # IRQL
    /// Any level, one caller at a time.
    pub fn submit(&mut self, header: u64, context: u32) {
        let high = (header >> 32) as u32;
        if self.command_high != Some(high) {
            self.write(REG_COMMAND_HIGH, high);
            self.command_high = Some(high);
        }
        self.write(REG_COMMAND_LOW, header as u32 | context);
    }

    /// Forgets what the card keeps: the next submission writes everything
    /// again, for the measures.
    #[cfg(any(test, feature = "self-test"))]
    pub(crate) fn forget(&mut self) {
        (self.selected, self.command_high) = (None, None);
    }

    /// The 3D capability `index` (with [`CAP_GBOBJECTS`]).
    pub(crate) fn device_capability(&mut self, index: u32) -> u32 {
        self.write(REG_DEV_CAP, index);
        self.read(REG_DEV_CAP)
    }

    /// The ports, for the tests' fake card.
    #[cfg(test)]
    pub fn ports(&self) -> &P {
        &self.ports
    }
}

/// What the card offers in 3D.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offer3d {
    /// The host draws (SVGA3D_DEVCAP_3D is not 0).
    pub enabled: bool,
    /// DX contexts, Direct3D 10's way.
    pub dx_contexts: bool,
    pub shader_model_4_1: bool,
    pub shader_model_5: bool,
    pub render_targets: u32,
    pub texture_width: u32,
    /// What a B8G8R8A8_UNORM surface, the screen's format, can be used for.
    pub b8g8r8a8: u32,
    /// The memory the guest's objects should stay under, in KiB.
    pub object_memory_kib: u32,
    /// The largest memory object, in bytes.
    pub object_bytes: u32,
}

/// What the card offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The version both sides agreed on ([`ID_2`]).
    pub id: u32,
    pub capabilities: u32,
    pub capabilities2: u32,
    pub vram_bytes: u32,
    pub fifo_bytes: u32,
    /// How many registers the FIFO starts with.
    pub fifo_registers: u32,
    /// `None` without guest-backed objects.
    pub three_d: Option<Offer3d>,
}

/// The capabilities' names, for the boot log.
const CAPABILITY_NAMES: [(u32, &str); 16] = [
    (CAP_RECT_COPY, "rect-copy"),
    (CAP_CURSOR, "cursor"),
    (CAP_ALPHA_CURSOR, "alpha-cursor"),
    (CAP_EXTENDED_FIFO, "extended-fifo"),
    (CAP_PITCHLOCK, "pitchlock"),
    (CAP_IRQMASK, "irqmask"),
    (CAP_TRACES, "traces"),
    (CAP_GMR, "gmr"),
    (CAP_GMR2, "gmr2"),
    (CAP_SCREEN_OBJECT_2, "screen-object-2"),
    (CAP_COMMAND_BUFFERS, "command-buffers"),
    (CAP_COMMAND_BUFFERS_2, "command-buffers-2"),
    (CAP_3D, "3d"),
    (CAP_GBOBJECTS, "gb-objects"),
    (CAP_DX, "dx"),
    (CAP_CAP2_REGISTER, "cap2"),
];
const CAPABILITY2_NAMES: [(u32, &str); 4] = [
    (CAP2_GROW_OTABLE, "grow-otable"),
    (CAP2_INTRA_SURFACE_COPY, "intra-surface-copy"),
    (CAP2_DX2, "dx2"),
    (CAP2_DX3, "dx3"),
];

/// The names of the bits of a mask, then the bits without a name.
pub struct Names {
    mask: u32,
    names: &'static [(u32, &'static str)],
}

impl fmt::Display for Names {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut left = self.mask;
        let mut first = true;
        for &(bit, name) in self.names.iter().filter(|(bit, _)| self.mask & bit != 0) {
            write!(f, "{}{name}", if first { "" } else { " " })?;
            first = false;
            left &= !bit;
        }
        match (first, left) {
            (true, 0) => f.write_str("none"),
            (_, 0) => Ok(()),
            (true, left) => write!(f, "others {left:#x}"),
            (false, left) => write!(f, " others {left:#x}"),
        }
    }
}

impl Offer {
    /// Agrees on the version with the card, then reads what it offers; `None`
    /// if it doesn't take [`ID_2`]. It changes nothing but the agreed version
    /// and the selected 3D capability: the display stays as it is.
    ///
    /// # IRQL
    /// Any level, one caller at a time; at most 32 port accesses.
    pub fn negotiate<P: Ports>(registers: &mut Registers<P>) -> Option<Self> {
        registers.write(REG_ID, ID_2);
        let id = registers.read(REG_ID);
        if id != ID_2 {
            return None;
        }
        let capabilities = registers.read(REG_CAPABILITIES);
        let has = |bit| capabilities & bit != 0;
        Some(Self {
            id,
            capabilities,
            capabilities2: if has(CAP_CAP2_REGISTER) { registers.read(REG_CAP2) } else { 0 },
            vram_bytes: registers.read(REG_VRAM_SIZE),
            fifo_bytes: registers.read(REG_MEM_SIZE),
            fifo_registers: if has(CAP_EXTENDED_FIFO) { registers.read(REG_MEM_REGS) } else { 4 },
            three_d: has(CAP_GBOBJECTS).then(|| Offer3d {
                enabled: registers.device_capability(DEVCAP_3D) != 0,
                dx_contexts: registers.device_capability(DEVCAP_DXCONTEXT) != 0,
                shader_model_4_1: registers.device_capability(DEVCAP_SM41) != 0,
                shader_model_5: registers.device_capability(DEVCAP_SM5) != 0,
                render_targets: registers.device_capability(DEVCAP_MAX_RENDER_TARGETS),
                texture_width: registers.device_capability(DEVCAP_MAX_TEXTURE_WIDTH),
                b8g8r8a8: registers.device_capability(DEVCAP_DXFMT_B8G8R8A8_UNORM),
                object_memory_kib: registers.read(REG_SUGGESTED_GBOBJECT_MEM_SIZE_KB),
                object_bytes: registers.read(REG_MOB_MAX_SIZE),
            }),
        })
    }

    pub fn has(&self, capability: u32) -> bool {
        self.capabilities & capability != 0
    }

    /// The names of the capabilities.
    pub fn names(&self) -> Names {
        Names { mask: self.capabilities, names: &CAPABILITY_NAMES }
    }

    /// The names of the second set of capabilities.
    pub fn names2(&self) -> Names {
        Names { mask: self.capabilities2, names: &CAPABILITY2_NAMES }
    }

    /// Can the card draw for Mino: 3D on the host, DX contexts, guest-backed
    /// objects and command buffers?
    pub fn draws(&self) -> bool {
        self.has(CAP_COMMAND_BUFFERS)
            && self.has(CAP_DX)
            && self.three_d.is_some_and(|offer| offer.enabled && offer.dx_contexts)
    }
}

impl fmt::Display for Offer3d {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.enabled {
            return f.write_str("off on the host");
        }
        let model = match (self.dx_contexts, self.shader_model_4_1, self.shader_model_5) {
            (false, ..) => "no DX context",
            (true, _, true) => "DX contexts, shader model 5",
            (true, true, false) => "DX contexts, shader model 4.1",
            (true, false, false) => "DX contexts, shader model 4",
        };
        write!(
            f,
            "{model}, {} render targets, textures of {}, B8G8R8A8 {:#x}, objects of {} MiB, {} MiB in all",
            self.render_targets,
            self.texture_width,
            self.b8g8r8a8,
            self.object_bytes >> 20,
            self.object_memory_kib >> 10
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use std::string::ToString;
    use std::vec::Vec;

    use super::*;

    /// A card made of a table of registers, which counts the accesses.
    pub(crate) struct FakeCard {
        pub registers: [u32; 64],
        pub device_capabilities: Vec<(u32, u32)>,
        pub index: u32,
        pub accepts: u32,
        pub accesses: usize,
        pub written: Vec<(u32, u32)>,
        /// The width and the depth the driver gave; until it does, the card
        /// has the VGA's in its registers.
        pub mode: [u32; 2],
        /// The FIFO was laid out once: it stays so.
        pub fifo_laid_out: bool,
    }

    impl FakeCard {
        /// What VirtualBox 7.2.22's card answered with 3D on, on 2026-12-24
        /// (`docs/compat/m8-carte-3d.md`).
        pub(crate) fn virtualbox() -> Self {
            let mut registers = [0; 64];
            registers[REG_CAPABILITIES as usize] = 0x9DF6_C2E2;
            registers[REG_CAP2 as usize] = 0x4AF;
            registers[REG_VRAM_SIZE as usize] = 128 << 20;
            registers[REG_MEM_SIZE as usize] = 2 << 20;
            registers[REG_MEM_REGS as usize] = 291;
            registers[REG_SUGGESTED_GBOBJECT_MEM_SIZE_KB as usize] = 1024 << 10;
            registers[REG_MOB_MAX_SIZE as usize] = 1024 << 20;
            Self {
                registers,
                device_capabilities: std::vec![(0, 7), (8, 8), (19, 16384), (95, 1), (240, 0x3F7), (244, 1), (258, 1)],
                index: 0,
                accepts: ID_2,
                accesses: 0,
                written: Vec::new(),
                mode: [0; 2],
                fifo_laid_out: false,
            }
        }

        /// The size of a line, as VirtualBox 7.2.22 works it out when the
        /// width or the depth changes: the locked one if there is one. As long
        /// as the FIFO is not laid out, it locks the one it finds.
        fn update_line(&mut self) {
            let locked = self.registers[REG_PITCHLOCK as usize];
            let line = if locked != 0 { locked } else { self.mode[0] * self.mode[1].div_ceil(8) };
            self.registers[REG_BYTES_PER_LINE as usize] = line;
            if !self.fifo_laid_out {
                self.registers[REG_PITCHLOCK as usize] = line;
            }
        }

        /// A 2D card, as QEMU's.
        pub(crate) fn two_dimensional() -> Self {
            let mut card = Self::virtualbox();
            card.registers[REG_CAPABILITIES as usize] = CAP_RECT_COPY;
            card
        }
    }

    impl Ports for FakeCard {
        fn write_index(&mut self, index: u32) {
            self.accesses += 1;
            self.index = index;
        }
        fn read_value(&mut self) -> u32 {
            self.accesses += 1;
            match self.index {
                REG_DEV_CAP => {
                    let index = self.registers[REG_DEV_CAP as usize];
                    self.device_capabilities.iter().find(|c| c.0 == index).map_or(0, |c| c.1)
                }
                index => self.registers[index as usize],
            }
        }
        fn write_value(&mut self, value: u32) {
            self.accesses += 1;
            self.written.push((self.index, value));
            // The version register keeps only a version the card has.
            if self.index != REG_ID || value <= self.accepts {
                self.registers[self.index as usize] = value;
            }
            let part = match self.index {
                REG_WIDTH => 0,
                REG_BITS_PER_PIXEL => 1,
                REG_CONFIG_DONE => {
                    self.fifo_laid_out |= value != 0;
                    if value == 0 {
                        self.registers[REG_TRACES as usize] = 1;
                    }
                    return;
                }
                REG_ENABLE if value == 0 => return self.registers[REG_PITCHLOCK as usize] = 0,
                _ => return,
            };
            if core::mem::replace(&mut self.mode[part], value) != value {
                self.update_line();
            }
        }
    }

    #[test]
    fn negotiation_reads_what_the_card_offers() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        let offer = Offer::negotiate(&mut registers).expect("ID_2 is accepted");
        assert_eq!(offer.id, 0x9000_0002);
        assert_eq!((offer.vram_bytes, offer.fifo_bytes, offer.fifo_registers), (128 << 20, 2 << 20, 291));
        let three_d = offer.three_d.expect("guest-backed objects");
        assert!(three_d.enabled && three_d.dx_contexts && three_d.shader_model_4_1 && three_d.shader_model_5);
        assert_eq!((three_d.render_targets, three_d.texture_width, three_d.b8g8r8a8), (8, 16384, 0x3F7));
        assert!(offer.draws());
        // The names that the boot logged for this card.
        assert_eq!(
            offer.names().to_string(),
            "rect-copy cursor alpha-cursor extended-fifo pitchlock irqmask traces gmr gmr2 screen-object-2 \
             command-buffers command-buffers-2 3d gb-objects dx cap2 others 0xc0"
        );
        assert_eq!(offer.names2().to_string(), "grow-otable intra-surface-copy dx2 dx3 others 0xa8");
        // Nothing written but the version and the capabilities' index: a boot
        // that only looks at the card leaves the display alone.
        let card = registers.ports();
        assert!(card.written.iter().all(|&(register, _)| register == REG_ID || register == REG_DEV_CAP));
        assert!(card.accesses <= 32, "{} port accesses", card.accesses);
    }

    #[test]
    fn an_older_card_is_refused() {
        let mut card = FakeCard::virtualbox();
        card.accepts = ID_2 - 1;
        card.registers[REG_ID as usize] = ID_2 - 1;
        assert_eq!(Offer::negotiate(&mut Registers::new(card)), None);
    }

    #[test]
    fn a_2d_card_has_no_3d_offer() {
        let offer = Offer::negotiate(&mut Registers::new(FakeCard::two_dimensional())).unwrap();
        assert_eq!((offer.three_d, offer.capabilities2, offer.fifo_registers), (None, 0, 4));
        assert!(!offer.draws());
        assert_eq!(offer.names().to_string(), "rect-copy");
        assert_eq!(offer.names2().to_string(), "none");
    }

    #[test]
    fn a_host_that_does_not_draw_is_not_used() {
        let mut card = FakeCard::virtualbox();
        card.device_capabilities.retain(|c| c.0 != DEVCAP_3D);
        let offer = Offer::negotiate(&mut Registers::new(card)).unwrap();
        assert!(!offer.draws());
        assert_eq!(offer.three_d.unwrap().to_string(), "off on the host");
    }

    #[test]
    fn the_index_is_written_once_for_the_same_register() {
        let mut registers = Registers::new(FakeCard::virtualbox());
        registers.write(REG_COMMAND_LOW, 0);
        let first = registers.ports().accesses;
        registers.write(REG_COMMAND_LOW, 0);
        assert_eq!((first, registers.ports().accesses), (2, 3));
    }

    #[test]
    fn a_bit_without_a_name_is_shown() {
        let names = Names { mask: CAP_3D | 1 << 30, names: &CAPABILITY_NAMES };
        assert_eq!(names.to_string(), "3d others 0x40000000");
    }
}
