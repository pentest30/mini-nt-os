// SPDX-License-Identifier: BSD-3-Clause
//! Le côté PCIe de la carte : ses réglages, ses anneaux, et le canal par
//! lequel elle reçoit des commandes (`pci.c`).

use hal::dma::Dma;

use crate::io::{extract, prepare, replace, Access, Failure, Result};
use crate::regs::*;

/// Ce que les anneaux d'émission ont de descripteurs, et un descripteur.
const SEND_ENTRIES: usize = 64;
/// Et ceux de réception.
pub const RECEIVE_ENTRIES: usize = 32;
const DESCRIPTOR_BYTES: usize = 8;
/// La place d'un anneau.
const RING_BYTES: usize = SEND_ENTRIES * DESCRIPTOR_BYTES;

/// Un canal d'émission : où vont la taille de son anneau, son index, son
/// adresse, et sa part de la mémoire des descripteurs de la carte.
struct Channel {
    count: u32,
    address: u32,
    share: u32,
    /// Premier, maximum, minimum.
    descriptors: [u32; 3],
}

/// Les canaux d'une RTL8852B ; le dernier est celui des commandes.
const CHANNELS: [Channel; 7] = [
    Channel {
        count: R_AX_ACH0_TXBD_NUM,
        address: R_AX_ACH0_TXBD_DESA_L,
        share: R_AX_ACH0_BDRAM_CTRL,
        descriptors: [0, 5, 2],
    },
    Channel {
        count: R_AX_ACH1_TXBD_NUM,
        address: R_AX_ACH1_TXBD_DESA_L,
        share: R_AX_ACH1_BDRAM_CTRL,
        descriptors: [5, 5, 2],
    },
    Channel {
        count: R_AX_ACH2_TXBD_NUM,
        address: R_AX_ACH2_TXBD_DESA_L,
        share: R_AX_ACH2_BDRAM_CTRL,
        descriptors: [10, 5, 2],
    },
    Channel {
        count: R_AX_ACH3_TXBD_NUM,
        address: R_AX_ACH3_TXBD_DESA_L,
        share: R_AX_ACH3_BDRAM_CTRL,
        descriptors: [15, 5, 2],
    },
    Channel {
        count: R_AX_CH8_TXBD_NUM,
        address: R_AX_CH8_TXBD_DESA_L,
        share: R_AX_CH8_BDRAM_CTRL,
        descriptors: [20, 4, 1],
    },
    Channel {
        count: R_AX_CH9_TXBD_NUM,
        address: R_AX_CH9_TXBD_DESA_L,
        share: R_AX_CH9_BDRAM_CTRL,
        descriptors: [24, 4, 1],
    },
    Channel {
        count: R_AX_CH12_TXBD_NUM,
        address: R_AX_CH12_TXBD_DESA_L,
        share: R_AX_CH12_BDRAM_CTRL,
        descriptors: [28, 4, 1],
    },
];
const COMMANDS: usize = CHANNELS.len() - 1;

/// Les deux anneaux de réception : les trames, et les comptes rendus
/// d'émission.
const RECEIVERS: [(u32, u32); 2] =
    [(R_AX_RXQ_RXBD_NUM, R_AX_RXQ_RXBD_DESA_L), (R_AX_RPQ_RXBD_NUM, R_AX_RPQ_RXBD_DESA_L)];

/// Un tampon de commande ; un tampon de réception (`RTW89_PCI_RX_BUF_SIZE`,
/// 11 494 octets, y tient).
const COMMAND_BYTES: usize = 4096;
const RECEIVE_STRIDE: usize = 16384;

/// La mémoire que la carte lit et écrit, sous 4 Gio, à zéro.
pub struct Memory {
    pub rings: Dma,
    pub commands: Dma,
    pub receive: [Dma; 2],
}

/// Ce que chaque bloc demande.
pub const RINGS_BYTES: usize = RING_BYTES * (CHANNELS.len() + RECEIVERS.len());
pub const COMMANDS_BYTES: usize = COMMAND_BYTES * SEND_ENTRIES;
pub const RECEIVE_BYTES: usize = RECEIVE_STRIDE * RECEIVE_ENTRIES;

/// Les dernières commandes que la carte a prises et peut lire encore
/// (`RTW89_PCI_MULTITAG`) : leurs tampons ne resservent pas.
const IN_FLIGHT: usize = 8;

/// Le dernier descripteur d'un paquet (`RTW89_PCI_TXBD_OPT_LS`).
const LAST: u32 = 1 << 14;

/// Ferme les interruptions de la carte : rien ne les lit encore.
pub fn silence(io: &impl Access) {
    for register in [R_AX_HIMR0, R_AX_PCIE_HIMR00, R_AX_PCIE_HIMR10] {
        io.write32(register, 0);
    }
}

/// Règle le lien et pose les anneaux ; seul le canal des commandes est ouvert
/// (`rtw89_pci_ops_mac_pre_init_ax`).
pub fn prepare_for_firmware(io: &impl Access, memory: &Memory) -> Result {
    io.clear32(R_AX_PCIE_PS_CTRL, B_AX_L1OFF_PWR_OFF_EN);
    io.clear32(R_AX_SYS_PW_CTRL, B_AX_PSUS_OFF_CAPC_EN);
    io.set32(R_AX_SYS_SDIO_CTRL, B_AX_PCIE_DIS_L2_CTRL_LDO_HCI);
    io.clear32(R_AX_SYS_SDIO_CTRL, B_AX_PCIE_DIS_WLSUS_AFT_PDN);
    phy_field(io, RAC_REG_REV2, BAC_CMU_EN_DLY_MASK, PCIE_DPHY_DLY_25US)?;
    phy_field(io, RAC_REG_FLD_0, BAC_AUTOK_N_MASK, PCIE_AUTOK_4)?;
    stop_clock_calibration(io)?;

    io.set32(R_AX_HCI_OPT_CTRL, BIT_WAKE_CTRL);
    io.clear32(R_AX_PCIE_EXP_CTRL, B_AX_SIC_EN_FORCE_CLKREQ);
    let watchdog = replace(io.read32(R_AX_LBC_WATCHDOG), B_AX_LBC_TIMER, MAC_AX_LBC_TMR_2MS);
    io.write32(R_AX_LBC_WATCHDOG, watchdog | B_AX_LBC_FLAG | B_AX_LBC_EN);
    io.set32(R_AX_PCIE_DBG_CTRL, B_AX_ASFF_FULL_NO_STK | B_AX_EN_STUCK_DBG);
    io.set32(R_AX_PCIE_INIT_CFG1, B_AX_PCIE_TXRST_KEEP_REG | B_AX_PCIE_RXRST_KEEP_REG);

    io.set32(R_AX_PCIE_DMA_STOP1, B_AX_STOP_WPDMA);
    stop(io)?;
    io.set32(
        R_AX_TXBD_RWPTR_CLR1,
        B_AX_CLR_ACH0_IDX
            | B_AX_CLR_ACH1_IDX
            | B_AX_CLR_ACH2_IDX
            | B_AX_CLR_ACH3_IDX
            | B_AX_CLR_CH8_IDX
            | B_AX_CLR_CH9_IDX
            | B_AX_CLR_CH12_IDX,
    );
    io.set32(R_AX_RXBD_RWPTR_CLR, B_AX_CLR_RXQ_IDX | B_AX_CLR_RPQ_IDX);
    set_mode(io);
    place_rings(io, memory);

    io.set32(R_AX_PCIE_INIT_CFG1, B_AX_RST_BDRAM);
    io.wait32("PCIe: descriptor memory", R_AX_PCIE_INIT_CFG1, (1, 1000), |v| v & B_AX_RST_BDRAM == 0)?;
    io.set32(R_AX_PCIE_DMA_STOP1, B_AX_TX_STOP1_MASK_V1);
    io.clear32(R_AX_PCIE_DMA_STOP1, B_AX_STOP_CH12);
    io.clear32(R_AX_PCIE_DMA_STOP1, B_AX_STOP_PCIEIO);
    io.set32(R_AX_PCIE_INIT_CFG1, B_AX_TXHCI_EN | B_AX_RXHCI_EN);
    Ok(())
}

/// Ouvre tous les canaux, une fois la MAC en service
/// (`rtw89_pci_ops_mac_post_init_ax`). Les interruptions restent fermées : le
/// pilote lit l'anneau de réception de lui-même.
pub fn open(io: &impl Access) -> Result {
    for register in [R_AX_LTR_CTRL_0, R_AX_LTR_CTRL_1, R_AX_LTR_IDLE_LATENCY, R_AX_LTR_ACTIVE_LATENCY] {
        let value = io.read32(register);
        if value == RTW89_R32_EA || value == RTW89_R32_DEAD {
            return Err(Failure { step: "PCIe: latency registers", register, value });
        }
    }
    io.set32(R_AX_LTR_CTRL_0, B_AX_LTR_HW_EN | B_AX_LTR_EN | B_AX_LTR_WD_NOEMP_CHK);
    io.field32(R_AX_LTR_CTRL_0, B_AX_LTR_SPACE_IDX_MASK, PCI_LTR_SPC_500US);
    io.field32(R_AX_LTR_CTRL_0, B_AX_LTR_IDLE_TIMER_IDX_MASK, PCI_LTR_IDLE_TIMER_3_2MS);
    io.field32(R_AX_LTR_CTRL_1, B_AX_LTR_RX0_TH_MASK, 0x28);
    io.field32(R_AX_LTR_CTRL_1, B_AX_LTR_RX1_TH_MASK, 0x28);
    io.write32(R_AX_LTR_IDLE_LATENCY, 0x9003_9003);
    io.write32(R_AX_LTR_ACTIVE_LATENCY, 0x880B_880B);
    io.set32(R_AX_TX_ADDRESS_INFO_MODE_SETTING, B_AX_HOST_ADDR_INFO_8B_SEL);
    io.clear32(R_AX_PKTIN_SETTING, B_AX_WD_ADDR_INFO_LENGTH);
    io.clear32(R_AX_PCIE_DMA_STOP1, B_AX_TX_STOP1_MASK_V1);
    io.clear32(R_AX_PCIE_DMA_STOP1, B_AX_STOP_WPDMA | B_AX_STOP_PCIEIO);
    Ok(())
}

/// Le tampon `entry` de l'anneau des trames reçues.
pub fn receive_buffer(memory: &Memory, entry: usize) -> Dma {
    memory.receive[0].slice(entry * RECEIVE_STRIDE, RECEIVE_STRIDE)
}

/// Arrête le DMA de la carte et attend qu'elle ne touche plus à la mémoire.
pub fn stop(io: &impl Access) -> Result {
    io.set32(R_AX_PCIE_DMA_STOP1, B_AX_STOP_PCIEIO);
    io.clear32(R_AX_PCIE_INIT_CFG1, B_AX_TXHCI_EN | B_AX_RXHCI_EN);
    let busy = DMA_BUSY1_CHECK_V1 | B_AX_RXQ_BUSY | B_AX_RPQ_BUSY;
    io.wait32("PCIe: the DMA does not stop", R_AX_PCIE_DMA_BUSY1, (10, 1000), |v| v & busy == 0)?;
    Ok(())
}

/// `rtw89_pci_mode_op`.
fn set_mode(io: &impl Access) {
    io.clear32(R_AX_PCIE_INIT_CFG1, B_AX_RXBD_MODE);
    io.field32(R_AX_PCIE_INIT_CFG1, B_AX_PCIE_MAX_TXDMA_MASK, MAC_AX_TX_BURST_2048B);
    io.field32(R_AX_PCIE_INIT_CFG1, B_AX_PCIE_MAX_RXDMA_MASK, MAC_AX_RX_BURST_128B);
    io.set32(R_AX_PCIE_INIT_CFG1, B_AX_LATENCY_CONTROL);
    io.field32(R_AX_PCIE_EXP_CTRL, B_AX_MAX_TAG_NUM, MAC_AX_TAG_NUM_8);
    io.field32(R_AX_PCIE_INIT_CFG2, B_AX_WD_ITVL_IDLE, MAC_AX_WD_DMA_INTVL_256NS);
    io.field32(R_AX_PCIE_INIT_CFG2, B_AX_WD_ITVL_ACT, MAC_AX_WD_DMA_INTVL_256NS);
    io.set32(R_AX_TX_ADDRESS_INFO_MODE_SETTING, B_AX_HOST_ADDR_INFO_8B_SEL);
    io.clear32(R_AX_PKTIN_SETTING, B_AX_WD_ADDR_INFO_LENGTH);
}

/// `rtw89_pci_reset_trx_rings`.
fn place_rings(io: &impl Access, memory: &Memory) {
    for (index, channel) in CHANNELS.iter().enumerate() {
        let [first, most, least] = channel.descriptors;
        io.write16(channel.count, SEND_ENTRIES as u16);
        let share = prepare(BDRAM_SIDX_MASK, first) | prepare(BDRAM_MAX_MASK, most) | prepare(BDRAM_MIN_MASK, least);
        io.write32(channel.share, share);
        place(io, channel.address, &ring(memory, index));
    }
    for (index, ((count, address), buffers)) in RECEIVERS.iter().zip(&memory.receive).enumerate() {
        let ring = ring(memory, CHANNELS.len() + index);
        for entry in 0..RECEIVE_ENTRIES {
            let buffer = buffers.slice(entry * RECEIVE_STRIDE, RECEIVE_STRIDE);
            ring.write32(entry * DESCRIPTOR_BYTES, RTW89_PCI_RX_BUF_SIZE);
            ring.write32(entry * DESCRIPTOR_BYTES + 4, buffer.physical as u32);
        }
        io.write16(*count, RECEIVE_ENTRIES as u16);
        place(io, *address, &ring);
    }
}

fn ring(memory: &Memory, index: usize) -> Dma {
    memory.rings.slice(index * RING_BYTES, RING_BYTES)
}

fn place(io: &impl Access, register: u32, block: &Dma) {
    io.write32(register, block.physical as u32);
    io.write32(register + 4, (block.physical >> 32) as u32);
}

/// Le canal des commandes, tel que [`prepare_for_firmware`] l'a posé.
pub struct Commands<'a> {
    memory: &'a Memory,
    next: usize,
}

impl<'a> Commands<'a> {
    pub fn new(memory: &'a Memory) -> Self {
        Self { memory, next: 0 }
    }

    /// Confie `pieces`, bout à bout, à la carte ; attend une place si l'anneau
    /// est plein.
    pub fn send(&mut self, io: &impl Access, pieces: &[&[u8]]) -> Result {
        // Un descripteur reste libre : un anneau plein se lirait vide.
        let room = |v| (self.next + SEND_ENTRIES - taken(v)) % SEND_ENTRIES < SEND_ENTRIES - 1 - IN_FLIGHT;
        io.wait32("PCIe: the command ring stays full", R_AX_CH12_TXBD_IDX, (1, 100_000), room)?;
        let buffer = self.memory.commands.slice(self.next * COMMAND_BYTES, COMMAND_BYTES);
        let mut bytes = 0;
        for piece in pieces {
            buffer.copy_in(bytes, piece);
            bytes += piece.len();
        }
        let ring = ring(self.memory, COMMANDS);
        ring.write32(self.next * DESCRIPTOR_BYTES + 4, buffer.physical as u32);
        ring.write32(self.next * DESCRIPTOR_BYTES, LAST << 16 | bytes as u32);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.next = (self.next + 1) % SEND_ENTRIES;
        io.write16(R_AX_CH12_TXBD_IDX, self.next as u16);
        Ok(())
    }

    /// Attend que la carte ait pris toutes les commandes.
    pub fn finish(&self, io: &impl Access) -> Result {
        io.wait32("PCIe: a command is not taken", R_AX_CH12_TXBD_IDX, (1, 100_000), |v| taken(v) == self.next)?;
        Ok(())
    }
}

/// Jusqu'où la carte a lu l'anneau.
fn taken(index: u32) -> usize {
    extract(TXBD_HW_IDX_MASK, index) as usize
}

/// Un champ d'un registre du PHY, à la vitesse de la première génération.
fn phy_field(io: &impl Access, register: u32, mask: u32, field: u32) -> Result {
    let value = phy_read(io, register, MDIO_PG0_G1)?;
    phy_write(io, register, replace(value, mask, field), MDIO_PG0_G1)
}

fn phy_read(io: &impl Access, register: u32, page: u32) -> Result<u32> {
    phy_access(io, register, page, B_AX_MDIO_RFLAG)?;
    Ok(u32::from(io.read16(R_AX_MDIO_RDATA)))
}

fn phy_write(io: &impl Access, register: u32, value: u32, page: u32) -> Result {
    io.write16(R_AX_MDIO_WDATA, value as u16);
    phy_access(io, register, page, B_AX_MDIO_WFLAG)
}

/// `page` est celle des registres sous 0x20 ; la suivante tient les autres.
fn phy_access(io: &impl Access, register: u32, page: u32, flag: u32) -> Result {
    io.write8(R_AX_MDIO_CFG, (register & 0x1F) as u8);
    io.field16(R_AX_MDIO_CFG, B_AX_MDIO_PHY_ADDR_MASK, page + u32::from(register >= 0x20));
    io.set16(R_AX_MDIO_CFG, flag);
    io.wait("PCIe: PHY", R_AX_MDIO_CFG, (10, 2000), || u32::from(io.read16(R_AX_MDIO_CFG)), |v| v & flag == 0)?;
    Ok(())
}

/// `rtw89_pci_auto_refclk_cal`, sans calibrage : il est arrêté, le lien tenu
/// hors de L1 pendant ce temps.
fn stop_clock_calibration(io: &impl Access) -> Result {
    let rate = config_read(io, RTW89_PCIE_PHY_RATE)?;
    // Une vitesse inconnue : comme rtw89, un échec.
    let page = match extract(RTW89_PCIE_PHY_RATE_MASK, u32::from(rate)) {
        1 => MDIO_PG0_G1,
        2 => MDIO_PG0_G2,
        _ => return Err(Failure { step: "PCIe: link speed", register: RTW89_PCIE_PHY_RATE, value: u32::from(rate) }),
    };
    let link = config_read(io, RTW89_PCIE_L1_CTRL)?;
    let low_power = u32::from(link) & RTW89_PCIE_BIT_L1 != 0;
    if low_power {
        config_write(io, RTW89_PCIE_L1_CTRL, link & !(RTW89_PCIE_BIT_L1 as u8))?;
    }
    let done = phy_read(io, RAC_CTRL_PPR_V1, page).and_then(|value| match value & B_AX_CALIB_EN {
        0 => Ok(()),
        _ => phy_write(io, RAC_CTRL_PPR_V1, value & !B_AX_CALIB_EN, page),
    });
    if low_power {
        config_write(io, RTW89_PCIE_L1_CTRL, link)?;
    }
    done
}

/// Un octet de l'espace de configuration étendu, par la carte elle-même
/// (`rtw89_dbi_read8`) : Mino n'atteint que ses 256 premiers octets.
fn config_read(io: &impl Access, address: u32) -> Result<u8> {
    io.write16(R_AX_DBI_FLAG, (address & B_AX_DBI_ADDR_MSK) as u16);
    config_access(io, B_AX_DBI_RFLAG)?;
    Ok(io.read8(R_AX_DBI_RDATA + (address & B_AX_DBI_2LSB)))
}

fn config_write(io: &impl Access, address: u32, value: u8) -> Result {
    let byte = address & B_AX_DBI_2LSB;
    io.write8(R_AX_DBI_WDATA + byte, value);
    io.write16(R_AX_DBI_FLAG, (address & B_AX_DBI_ADDR_MSK | prepare(B_AX_DBI_WREN_MSK, 1 << byte)) as u16);
    config_access(io, B_AX_DBI_WFLAG)
}

fn config_access(io: &impl Access, flag: u32) -> Result {
    let register = R_AX_DBI_FLAG + 2;
    io.write8(register, (flag >> 16) as u8);
    io.wait("PCIe: configuration", register, (10, 200), || u32::from(io.read8(register)), |v| v == 0)?;
    Ok(())
}
