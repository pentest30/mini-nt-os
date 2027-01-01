// SPDX-License-Identifier: BSD-3-Clause
//! Le pilote contre une carte en mémoire : elle lit les anneaux aux adresses
//! que le pilote lui donne, comme la vraie par DMA.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::vec::Vec;

use hal::dma::Dma;

use super::firmware::{choose, tests as file};
use super::io::prepare;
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
        };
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
                value & !0xFF | B_AX_EF_RDY | if open { u32::from(self.physical[at]) } else { 0xFF }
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

    fn pause(&self, _microseconds: u32) {}
}

/// Assez de parts pour faire deux fois le tour de l'anneau.
const SIZES: [usize; 2] = [firmware::PART_BYTES * 140 + 9, 300];

fn run(change: impl FnOnce(&mut Fake)) -> (Result<Findings, Failure>, Fake) {
    let mut host = Host::new();
    let memory = host.memory();
    let bytes = file::image(&SIZES);
    let image = choose(&bytes, 1).unwrap();
    let mut fake = Fake::new(&memory, SIZES.iter().sum());
    change(&mut fake);
    (examine(&fake, &memory, &image), fake)
}

#[test]
fn the_firmware_arrives_whole_and_the_address_is_read() {
    let (found, fake) = run(|_| {});
    let efuse = Efuse { address: ADDRESS, rfe_type: 1, crystal: 0xFF, country: *b"FR" };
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
    assert!(examine(&Absent, &host.memory(), &choose(&bytes, 1).unwrap()).is_err());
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
