// SPDX-License-Identifier: BSD-3-Clause
//! Le pilote contre une carte en mémoire : elle lit les anneaux aux adresses
//! que le pilote lui donne, comme la vraie par DMA.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::vec::Vec;

use hal::dma::Dma;

use super::firmware::{choose, tests as file};
use super::io::{extract, prepare};
use super::receive::tests::{buffer, status};
use super::*;

/// Ce que seule la carte écrit : le téléchargement est en cours ; le canal des
/// commandes lit la mémoire.
const RTW89_FWDL_FWDL_ONGOING: u32 = 1;
const B_AX_CH12_BUSY: u32 = 1 << 18;

const ADDRESS: [u8; 6] = [0x00, 0xE0, 0x4C, 0x12, 0x34, 0x56];

struct Block(Vec<u128>);

impl Block {
    fn new(bytes: usize) -> Self {
        Self(std::vec![0; bytes.div_ceil(16)])
    }

    fn dma(&mut self) -> Dma {
        let address = self.0.as_mut_ptr().cast::<u8>();
        Dma { physical: address as u64, address, bytes: self.0.len() * 16 }
    }
}

struct Host([Block; 4]);

impl Host {
    fn new() -> Self {
        Self([RINGS_BYTES, COMMANDS_BYTES, RECEIVE_BYTES, RECEIVE_BYTES].map(Block::new))
    }

    fn memory(&mut self) -> Memory {
        let [rings, commands, first, second] = &mut self.0;
        Memory { rings: rings.dma(), commands: commands.dma(), receive: [first.dma(), second.dma()] }
    }
}

struct Fake {
    bytes: RefCell<Vec<u8>>,
    physical: [u8; 1216],
    /// Les commandes reçues : leur descripteur, ce qui le suit.
    commands: RefCell<Vec<(u32, Vec<u8>)>>,
    /// Ce que le firmware attend d'octets avant de démarrer.
    expected: usize,
    /// L'état où il finit.
    verdict: u32,
    /// Combien de fois il le manque avant d'y arriver.
    failures: Cell<u32>,
    analog: RefCell<BTreeMap<u32, u32>>,
    /// Combien de fois on l'a éteinte.
    offs: Cell<u32>,
    stuck: Option<(u32, u32)>,
    high: u64,
    /// Les registres de chaque voie radio.
    radio: RefCell<[[u32; 256]; 2]>,
    /// Ce qui passe sur les ondes : le canal, le tampon que la carte en fait.
    air: RefCell<VecDeque<(u32, Vec<u8>)>>,
}

impl Fake {
    fn new(memory: &Memory, expected: usize) -> Self {
        let mut address = [0xFF; 8];
        address[..6].copy_from_slice(&ADDRESS);
        let physical = efuse::tests::engraved(&[(0x400, address), (0x2C8, [0, 0, 1, b'F', b'R', 0, 0, 0])]);
        let fake = Self {
            bytes: RefCell::new(std::vec![0; REGISTER_BYTES]),
            physical,
            commands: RefCell::default(),
            expected,
            verdict: RTW89_FWDL_WCPU_FW_INIT_RDY,
            failures: Cell::new(0),
            analog: RefCell::default(),
            offs: Cell::new(0),
            stuck: None,
            high: memory.rings.physical & !0xFFFF_FFFF,
            radio: RefCell::new([[0; 256]; 2]),
            air: RefCell::default(),
        };
        // La coexistence est prête ; l'oscillateur de la radio, accroché.
        fake.put(R_AX_LTE_CTRL, 1 << 29);
        // Toutes les files d'émission sont ouvertes.
        fake.put(R_AX_CTN_TXEN, 0xFFFF);
        fake.radio.borrow_mut()[0][RR_SYNFB as usize] = RR_SYNFB_LK;
        fake.put(R_AX_SYS_CFG1, prepare(B_AX_CHIP_VER_MASK, 1));
        fake
    }

    fn get(&self, register: u32) -> u32 {
        let at = register as usize & !3;
        u32::from_le_bytes(self.bytes.borrow()[at..at + 4].try_into().unwrap())
    }

    fn put(&self, register: u32, value: u32) {
        let at = register as usize & !3;
        self.bytes.borrow_mut()[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Ce que la carte fait d'une écriture.
    fn react(&self, register: u32, value: u32) {
        let value = match register & !3 {
            R_AX_SYS_PW_CTRL => {
                self.offs.set(self.offs.get() + u32::from(value & B_AX_APFM_OFFMAC != 0));
                value & !(B_AX_APFN_ONMAC | B_AX_APFM_OFFMAC) | B_AX_RDY_SYSPWR
            }
            R_AX_WLAN_XTAL_SI_CTRL => {
                let offset = extract(B_AX_WL_XTAL_SI_ADDR_MASK, value);
                let mask = extract(B_AX_WL_XTAL_SI_BITMASK_MASK, value);
                let data = extract(B_AX_WL_XTAL_SI_DATA_MASK, value);
                let mut analog = self.analog.borrow_mut();
                let old = analog.entry(offset).or_default();
                *old = *old & !mask | data & mask;
                value & !B_AX_WL_XTAL_SI_CMD_POLL
            }
            R_AX_EFUSE_CTRL => {
                let at = extract(B_AX_EF_ADDR_MASK, value) as usize;
                // L'efuse n'est lisible qu'isolation levée.
                let open = self.get(R_AX_SYS_ISO_CTRL) & B_AX_ISO_EB2CORE == 0;
                value & !0xFF
                    | B_AX_EF_RDY
                    | if open { u32::from(self.physical.get(at).copied().unwrap_or(0xFF)) } else { 0xFF }
            }
            R_AX_MDIO_CFG => value & !(B_AX_MDIO_RFLAG | B_AX_MDIO_WFLAG),
            R_AX_DBI_FLAG if value & B_AX_DBI_RFLAG != 0 => {
                let answer = if value & B_AX_DBI_ADDR_MSK == 0x80 { 1 << 16 } else { 0 };
                self.put(R_AX_DBI_RDATA, answer);
                value & !B_AX_DBI_RFLAG
            }
            R_AX_DBI_FLAG => value & !B_AX_DBI_WFLAG,
            R_AX_PCIE_INIT_CFG1 => value & !B_AX_RST_BDRAM,
            R_AX_DMAC_FUNC_EN => {
                let ready = if value & B_AX_DLE_WDE_EN != 0 { 3 } else { 0 };
                self.put(R_AX_WDE_INI_STATUS, ready);
                self.put(R_AX_PLE_INI_STATUS, ready);
                value
            }
            R_AX_PLATFORM_ENABLE => {
                if value & B_AX_WCPU_EN != 0 {
                    self.commands.borrow_mut().clear();
                    self.put(R_AX_WCPU_FW_CTRL, self.get(R_AX_WCPU_FW_CTRL) | B_AX_H2C_PATH_RDY);
                }
                value
            }
            R_AX_CH12_TXBD_IDX => self.take(value),
            R_AX_LTE_CTRL => value | 1 << 29,
            R_AX_SS_CTRL => value | B_AX_SS_INIT_DONE_1,
            R_AX_ADDR_CAM_CTRL => value & !B_AX_ADDR_CAM_CLR,
            R_AX_RESPBA_CAM_CTRL => value & !B_AX_BACAM_RST_MASK,
            BUS_WRITE => {
                let mask = if value >> 31 != 0 { self.get(BUS_MASK) } else { 0xF_FFFF };
                let register = &mut self.radio.borrow_mut()[(value >> 28 & 1) as usize][(value >> 20 & 0xFF) as usize];
                *register = *register & !mask | value & mask;
                value
            }
            BUS_READ => {
                let register = self.radio.borrow()[(value >> 8 & 1) as usize][(value & 0xFF) as usize];
                self.put(BUS_ANSWER, 1 << 26 | register);
                value
            }
            _ => value,
        };
        self.put(register, value);
    }

    /// Lit l'anneau des commandes jusqu'à l'index de l'hôte.
    fn take(&self, index: u32) -> u32 {
        let (host, mut card) = (index & 0xFFF, extract(TXBD_HW_IDX_MASK, self.get(R_AX_CH12_TXBD_IDX)));
        let entries = self.get(R_AX_CH12_TXBD_NUM) & 0xFFFF;
        let ring = self.high | u64::from(self.get(R_AX_CH12_TXBD_DESA_L));
        while card != host {
            // SAFETY: the ring and the buffers that the driver gave, in the
            // test's own memory.
            let command = unsafe {
                let entry = (ring as *const u32).add(card as usize * 2);
                let (length, buffer) = (entry.read_volatile(), entry.add(1).read_volatile());
                assert_eq!(length >> 16, 1 << 14, "the last descriptor of its command");
                let buffer = (self.high | u64::from(buffer)) as *const u8;
                std::slice::from_raw_parts(buffer, (length & 0xFFFF) as usize).to_vec()
            };
            let word = |at: usize| u32::from_le_bytes(command[at..at + 4].try_into().unwrap());
            assert_eq!(word(0) >> 16 & 0xF, 12, "the command channel");
            assert_eq!(word(8) as usize, command.len() - 24, "the size told");
            self.commands.borrow_mut().push((word(0), command[24..].to_vec()));
            self.advance();
            card = (card + 1) % entries;
        }
        host | prepare(TXBD_HW_IDX_MASK, card)
    }

    fn advance(&self) {
        let commands = self.commands.borrow();
        let control = self.get(R_AX_WCPU_FW_CTRL) | B_AX_FWDL_PATH_RDY;
        let image: usize = commands[1..].iter().map(|(_, bytes)| bytes.len()).sum();
        let state = match (image == self.expected, self.failures.get()) {
            (false, _) => RTW89_FWDL_FWDL_ONGOING,
            (true, 0) => self.verdict,
            (true, left) => {
                self.failures.set(left - 1);
                RTW89_FWDL_CHECKSUM_FAIL
            }
        };
        self.put(R_AX_WCPU_FW_CTRL, io::replace(control, B_AX_WCPU_FWDL_STS_MASK, state));
    }
}

impl Registers for Fake {
    fn read8(&self, register: u32) -> u8 {
        (self.read32(register & !3) >> (8 * (register & 3))) as u8
    }

    fn read16(&self, register: u32) -> u16 {
        assert_eq!(register & 1, 0);
        (self.read32(register & !3) >> (8 * (register & 2))) as u16
    }

    fn read32(&self, register: u32) -> u32 {
        assert_eq!(register & 3, 0);
        match self.stuck {
            Some((stuck, value)) if stuck == register => value,
            _ => self.get(register),
        }
    }

    fn write8(&self, register: u32, value: u8) {
        let shift = 8 * (register & 3);
        self.react(register & !3, self.get(register) & !(0xFF << shift) | u32::from(value) << shift);
    }

    fn write16(&self, register: u32, value: u16) {
        assert_eq!(register & 1, 0);
        let shift = 8 * (register & 2);
        self.react(register & !3, self.get(register) & !(0xFFFF << shift) | u32::from(value) << shift);
    }

    fn write32(&self, register: u32, value: u32) {
        assert_eq!(register & 3, 0);
        self.react(register, value);
    }

    fn pause(&self, _microseconds: u32) {
        self.hear();
    }
}

/// Le bus de la radio, dans la bande de base.
const BUS_WRITE: u32 = phy::BASEBAND + R_SWSI_DATA_V1;
const BUS_MASK: u32 = phy::BASEBAND + R_SWSI_BIT_MASK_V1;
const BUS_READ: u32 = phy::BASEBAND + R_SWSI_READ_ADDR_V1;
const BUS_ANSWER: u32 = phy::BASEBAND + R_SWSI_V1;

impl Fake {
    /// Met dans l'anneau, tant qu'il a de la place, ce qui passe sur le canal
    /// accordé ; ce qui passe sur un autre est perdu.
    fn hear(&self) {
        let on = |register, bit| self.get(register) & bit != 0;
        // Pendant un accord, la détection des trames est fermée.
        let listening = !on(phy::BASEBAND + R_PD_CTRL, B_PD_HIT_DIS);
        if !listening || !on(R_AX_PCIE_INIT_CFG1, B_AX_RXHCI_EN) || !on(R_AX_CMAC_FUNC_EN, B_AX_CMAC_EN) {
            return;
        }
        let channel = self.radio.borrow()[0][RR_CFGCH as usize] & RR_CFGCH_CH;
        let entries = self.get(R_AX_RXQ_RXBD_NUM) & 0xFFFF;
        loop {
            let index = self.get(R_AX_RXQ_RXBD_IDX);
            let (host, card) = (index & 0xFFF, extract(TXBD_HW_IDX_MASK, index));
            let next = (card + 1) % entries;
            if next == host || self.air.borrow().front().is_none_or(|(on, _)| *on != channel) {
                return;
            }
            let (_, packet) = self.air.borrow_mut().pop_front().unwrap();
            // SAFETY: the ring and the buffers that the driver gave, in the
            // test's own memory.
            unsafe {
                let ring = (self.high | u64::from(self.get(R_AX_RXQ_RXBD_DESA_L))) as *const u32;
                let (length, buffer) = (ring.add(card as usize * 2), ring.add(card as usize * 2 + 1));
                assert!(packet.len() <= (length.read_volatile() & 0xFFFF) as usize);
                let buffer = (self.high | u64::from(buffer.read_volatile())) as *mut u8;
                std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            }
            self.put(R_AX_RXQ_RXBD_IDX, host | prepare(TXBD_HW_IDX_MASK, next));
        }
    }
}

/// Assez de parts pour faire deux fois le tour de l'anneau.
const SIZES: [usize; 2] = [firmware::PART_BYTES * 140 + 9, 300];

fn run(change: impl FnOnce(&mut Fake)) -> (Result<Findings, Failure>, Fake) {
    let (found, fake) = work(change, |_, _| Ok(()));
    (
        found.map(|(found, worked)| {
            assert_eq!(worked, Ok(()));
            found
        }),
        fake,
    )
}

fn work<T>(
    change: impl FnOnce(&mut Fake),
    work: impl FnOnce(&Findings, &mut Listener<Fake>) -> Result<T, Failure>,
) -> (Result<Examined<T>, Failure>, Fake) {
    let mut host = Host::new();
    let memory = host.memory();
    let bytes = file::image(&SIZES);
    let image = choose(&bytes, 1).unwrap();
    let mut fake = Fake::new(&memory, SIZES.iter().sum());
    change(&mut fake);
    (examine(&fake, &memory, &image, work), fake)
}

#[test]
fn the_firmware_arrives_whole_and_the_address_is_read() {
    let (found, fake) = run(|_| {});
    let efuse =
        Efuse { address: ADDRESS, rfe_type: 1, crystal: 0xFF, country: *b"FR", offsets: None, compensation: None };
    assert_eq!(found, Ok(Findings { revision: 1, efuse }));

    let commands = fake.commands.borrow();
    let (first, header) = &commands[0];
    assert_eq!(first & 1 << 20, 0, "the header is a command");
    // Catégorie MAC, classe du téléchargement ; l'en-tête de l'image derrière.
    assert_eq!(header[..8], [0x0D, 0, 0, 0, (header.len()) as u8, 0, 0, 0]);
    assert_eq!(header.len(), 8 + 32 + 2 * 16);
    let sent: Vec<u8> = commands[1..].iter().flat_map(|(_, bytes)| bytes.clone()).collect();
    assert!(commands[1..].iter().all(|(word, _)| word & 1 << 20 != 0), "the parts of the image");
    let wanted: Vec<u8> = std::iter::repeat_n(1, SIZES[0]).chain(std::iter::repeat_n(2, SIZES[1])).collect();
    assert!(sent == wanted);
}

#[test]
fn the_card_is_left_off() {
    for failing in [false, true] {
        let (found, fake) = run(|fake| {
            if failing {
                fake.verdict = RTW89_FWDL_SECURITY_FAIL;
            }
        });
        assert_eq!(found.is_err(), failing);
        assert_eq!(fake.get(R_AX_PCIE_INIT_CFG1) & (B_AX_TXHCI_EN | B_AX_RXHCI_EN), 0, "its DMA is stopped");
        assert_eq!(fake.get(R_AX_PLATFORM_ENABLE) & B_AX_WCPU_EN, 0);
        assert_eq!(fake.get(R_AX_SYS_PW_CTRL) & B_AX_APFM_SWLPS, B_AX_APFM_SWLPS);
        assert_eq!(fake.analog.borrow()[&XTAL_SI_ANAPAR_WL], XTAL_SI_SRAM2RFC | XTAL_SI_RFC2RF);
    }
}

type Heard = Vec<(Vec<u8>, Option<i8>)>;

/// Écoute chaque canal de `channels` 10 ms.
fn listen(air: Vec<(u32, Vec<u8>)>, channels: &[u8]) -> Vec<Heard> {
    let (found, _) = work(
        |fake| fake.air = RefCell::new(air.into()),
        |_, listener| {
            let mut all = Vec::new();
            for &channel in channels {
                let mut heard = Heard::new();
                listener.tune(channel)?;
                listener.listen(10_000, |frame, signal| heard.push((frame.to_vec(), signal)));
                all.push(heard);
            }
            Ok(all)
        },
    );
    found.unwrap().1.unwrap()
}

/// Une trame et son compte rendu, la trame finie par sa somme de contrôle.
fn sent(channel: u32, number: u32, body: &[u8], raw: u8) -> [(u32, Vec<u8>); 2] {
    let frame = [body, &[0xEE; 4]].concat();
    let status = status([raw, 10], 1, false);
    [
        (channel, buffer(0, number, true, 0, 0, &frame)),
        (channel, buffer(1, number, true, AX_RXD_MAC_INFO_VLD, 0, &status)),
    ]
}

#[test]
fn frames_are_heard_with_their_strength() {
    // Entendue avant le premier accord : les tables mettent la radio sur 1.
    // La seconde attend encore son compte rendu quand on change de canal.
    let mut air = sent(1, 7, b"before", 120).to_vec();
    air.push(sent(1, 6, b"before too", 0)[0].clone());
    air.extend(sent(2, 0, b"first", 120));
    // Une trame sans compte rendu, puis une avec.
    air.push(sent(6, 1, b"second", 0)[0].clone());
    air.extend(sent(6, 2, b"third", 60));
    // Un compte rendu qui n'est pas le sien ; une commande du firmware.
    air.push(sent(6, 3, b"fourth", 0)[0].clone());
    air.push(sent(6, 4, b"", 90)[1].clone());
    air.push((6, buffer(10, 0, true, 0, 0, &[0; 16])));
    let heard = listen(air, &[2, 6, 13]);
    let frame = |body: &[u8], signal| (body.to_vec(), signal);
    assert_eq!(heard[0], [frame(b"first", Some(-50))]);
    assert_eq!(heard[1], [frame(b"second", None), frame(b"third", Some(-80)), frame(b"fourth", None)]);
    assert_eq!(heard[2], []);
}

#[test]
fn the_ring_goes_round() {
    let count = pcie::RECEIVE_ENTRIES * 3 + 5;
    let air = (0..count).flat_map(|at| sent(3, at as u32 % 8, &(at as u32).to_le_bytes(), 100)).collect();
    let heard = &listen(air, &[3])[0];
    let wanted: Heard = (0..count).map(|at| ((at as u32).to_le_bytes().to_vec(), Some(-60))).collect();
    assert_eq!(*heard, wanted);
}

#[test]
fn the_card_only_listens() {
    let (found, _) = work(
        |_| {},
        |_, listener| {
            listener.tune(6)?;
            Ok(listener.io.read16(R_AX_CTN_TXEN))
        },
    );
    assert_eq!(found.unwrap().1, Ok(0), "no queue may send");
}

#[test]
fn a_frame_too_long_is_left() {
    let long = std::vec![1; FRAME_BYTES + 1];
    let air = [sent(2, 0, &long, 100), sent(2, 1, &long[1..], 100)].concat();
    assert_eq!(listen(air, &[2])[0], [(long[1..].to_vec(), Some(-60))]);
}

#[test]
fn a_silent_radio_or_an_unknown_channel_is_an_error() {
    for channel in [0, 14] {
        let (found, _) = work(|_| {}, |_, listener| listener.tune(channel));
        assert_eq!(found.unwrap().1.unwrap_err().step, "no such channel");
    }
    // La carte a démarré : on sait qui elle est, même si sa radio se tait.
    let (found, fake) = work(|fake| fake.stuck = Some((BUS_ANSWER, u32::MAX)), |_, _| Ok(()));
    let (found, worked) = found.unwrap();
    assert_eq!(found.efuse.address, ADDRESS);
    assert_eq!(worked.unwrap_err().step, "radio A is silent");
    assert_eq!(fake.get(R_AX_PLATFORM_ENABLE) & B_AX_WCPU_EN, 0, "and it is turned off");
}

#[test]
fn a_card_found_on_is_turned_off_first() {
    for (state, offs) in [(0, 1), (1, 2)] {
        let (found, fake) = run(|fake| fake.put(R_AX_IC_PWR_STATE, prepare(B_AX_WLMAC_PWR_STE_MASK, state)));
        assert!(found.is_ok());
        assert_eq!(fake.offs.get(), offs);
    }
}

#[test]
fn a_refused_image_is_sent_again() {
    assert!(run(|fake| fake.failures = Cell::new(4)).0.is_ok());
    let failure = run(|fake| fake.failures = Cell::new(5)).0.unwrap_err();
    assert_eq!(failure.step, "firmware: bad checksum");
}

#[test]
fn a_failure_names_its_step_and_register() {
    for (register, value, step) in [
        (R_AX_SYS_PW_CTRL, 0, "power on: system power"),
        (R_AX_WLAN_XTAL_SI_CTRL, B_AX_WL_XTAL_SI_CMD_POLL, "analog register"),
        (R_AX_PCIE_DMA_BUSY1, B_AX_CH12_BUSY, "PCIe: the DMA does not stop"),
        (R_AX_PLE_INI_STATUS, 1, "memory: packets"),
        (R_AX_DMAC_FUNC_EN, RTW89_R32_DEAD, "the MAC does not run"),
        (R_AX_EFUSE_CTRL, 0, "efuse"),
    ] {
        let failure = run(|fake| fake.stuck = Some((register, value))).0.unwrap_err();
        assert_eq!((failure.step, failure.register), (step, register));
    }
}

#[test]
fn a_card_that_answers_nothing_is_an_error() {
    struct Absent;
    impl Registers for Absent {
        fn read8(&self, _: u32) -> u8 {
            u8::MAX
        }
        fn read16(&self, _: u32) -> u16 {
            u16::MAX
        }
        fn read32(&self, _: u32) -> u32 {
            u32::MAX
        }
        fn write8(&self, _: u32, _: u8) {}
        fn write16(&self, _: u32, _: u16) {}
        fn write32(&self, _: u32, _: u32) {}
        fn pause(&self, _: u32) {}
    }
    let mut host = Host::new();
    let bytes = file::image(&[10]);
    assert!(examine(&Absent, &host.memory(), &choose(&bytes, 1).unwrap(), |_, _| Ok(())).is_err());
}

/// Le vrai fichier de linux-firmware, s'il est sur la machine
/// (`MINO_RTW8852B_FIRMWARE`).
#[test]
fn the_real_firmware_file_is_understood() {
    let Ok(path) = std::env::var("MINO_RTW8852B_FIRMWARE") else { return };
    let file = std::fs::read(path).unwrap();
    for revision in [1, 2] {
        let image = choose(&file, revision).unwrap();
        assert_eq!(image.version[..2], [0, 29]);
        assert!(image.parts().count() > 100);
    }
}
