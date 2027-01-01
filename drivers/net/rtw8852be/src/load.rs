// SPDX-License-Identifier: BSD-3-Clause
//! Envoyer le firmware à la carte et le faire démarrer : sa mémoire interne
//! d'abord (`rtw89_mac_dmac_pre_init`), puis l'image
//! (`rtw89_fw_download`).

use crate::firmware::Image;
use crate::io::{extract, prepare, replace, Access, Failure, Result};
use crate::pcie::{self, Commands, Memory};
use crate::regs::*;

/// Combien de fois essayer, comme rtw89.
const ATTEMPTS: usize = 5;
/// Le descripteur devant chaque commande (`struct rtw89_txwd_body`).
const DESCRIPTOR_BYTES: usize = 24;
/// L'en-tête d'une commande.
const COMMAND_HEADER_BYTES: usize = 8;

/// Met `image` en route dans une carte allumée.
pub fn load(io: &impl Access, memory: &Memory, image: &Image) -> Result {
    io.set32(R_AX_HCI_FUNC_EN, B_AX_HCI_TXDMA_EN | B_AX_HCI_RXDMA_EN);
    share_memory(io)?;
    pcie::prepare_for_firmware(io, memory)?;
    let mut commands = Commands::new(memory);
    let mut last = Ok(());
    for _ in 0..ATTEMPTS {
        last = attempt(io, &mut commands, image);
        if last.is_ok() {
            break;
        }
    }
    last
}

/// La mémoire interne, partagée comme le téléchargement le demande
/// (`RTW89_QTA_DLFW`).
fn share_memory(io: &impl Access) -> Result {
    io.write32(R_AX_DMAC_FUNC_EN, B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN | B_AX_DISPATCHER_EN | B_AX_PKT_BUF_EN);
    io.write32(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN);
    check_running(io)?;

    io.clear32(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN);
    io.set32(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN);

    // Descripteurs : 1 024 pages de 64 octets, aucune chaînée ; paquets : 64
    // pages chaînées de 128 octets, après elles.
    const WDE_PAGES: u32 = 1024;
    const PLE_PAGES: u32 = 64;
    let mut wde = replace(io.read32(R_AX_WDE_PKTBUF_CFG), B_AX_WDE_PAGE_SEL_MASK, S_AX_WDE_PAGE_SEL_64);
    wde = replace(wde, B_AX_WDE_START_BOUND_MASK, 0);
    io.write32(R_AX_WDE_PKTBUF_CFG, replace(wde, B_AX_WDE_FREE_PAGE_NUM_MASK, 0));
    let mut ple = replace(io.read32(R_AX_PLE_PKTBUF_CFG), B_AX_PLE_PAGE_SEL_MASK, S_AX_PLE_PAGE_SEL_128);
    ple = replace(ple, B_AX_PLE_START_BOUND_MASK, WDE_PAGES * 64 / DLE_BOUND_UNIT);
    io.write32(R_AX_PLE_PKTBUF_CFG, replace(ple, B_AX_PLE_FREE_PAGE_NUM_MASK, PLE_PAGES));

    // Les quotas (minimum, maximum). Le processeur de la carte a déjà ceux du
    // fonctionnement normal (48 pages).
    for (register, least, most) in
        [(R_AX_WDE_QTA0_CFG, 0, 0), (R_AX_WDE_QTA1_CFG, 48, 0), (R_AX_WDE_QTA3_CFG, 0, 0), (R_AX_WDE_QTA4_CFG, 0, 0)]
    {
        io.write32(register, prepare(B_AX_WDE_MIN_SIZE_MASK, least) | prepare(B_AX_WDE_MAX_SIZE_MASK, most));
    }
    for (register, pages) in [
        (R_AX_PLE_QTA0_CFG, 0),
        (R_AX_PLE_QTA1_CFG, 0),
        // Ce que dit la carte, et les commandes.
        (R_AX_PLE_QTA2_CFG, 16),
        (R_AX_PLE_QTA3_CFG, 48),
        (R_AX_PLE_QTA4_CFG, 0),
        (R_AX_PLE_QTA5_CFG, 0),
        (R_AX_PLE_QTA6_CFG, 0),
        (R_AX_PLE_QTA7_CFG, 0),
        (R_AX_PLE_QTA8_CFG, 0),
        (R_AX_PLE_QTA9_CFG, 0),
        (R_AX_PLE_QTA10_CFG, 0),
    ] {
        io.write32(register, prepare(B_AX_PLE_MIN_SIZE_MASK, pages) | prepare(B_AX_PLE_MAX_SIZE_MASK, pages));
    }
    io.set32(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN);
    io.wait32("memory: descriptors", R_AX_WDE_INI_STATUS, (1, 2000), |v| v & WDE_MGN_INI_RDY == WDE_MGN_INI_RDY)?;
    io.wait32("memory: packets", R_AX_PLE_INI_STATUS, (1, 2000), |v| v & PLE_MGN_INI_RDY == PLE_MGN_INI_RDY)?;

    // Le contrôle de flux : les commandes seules.
    check_running(io)?;
    io.clear32(R_AX_HCI_FC_CTRL, B_AX_HCI_FC_EN | B_AX_HCI_FC_CH12_EN);
    io.write32(R_AX_CH_PAGE_CTRL, prepare(B_AX_PREC_PAGE_CH12_MASK, 40));
    io.field32(R_AX_HCI_FC_CTRL, B_AX_HCI_FC_CH12_FULL_COND_MASK, 0);
    io.set32(R_AX_HCI_FC_CTRL, B_AX_HCI_FC_CH12_EN);
    Ok(())
}

fn check_running(io: &impl Access) -> Result {
    let value = io.read32(R_AX_DMAC_FUNC_EN);
    let wanted = B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN;
    if value == RTW89_R32_EA || value == RTW89_R32_DEAD || value & wanted != wanted {
        return Err(Failure { step: "the MAC does not run", register: R_AX_DMAC_FUNC_EN, value });
    }
    Ok(())
}

fn attempt(io: &impl Access, commands: &mut Commands, image: &Image) -> Result {
    stop_processor(io);
    start_processor(io)?;
    let ready = |step, bit| {
        let status = || u32::from(io.read8(R_AX_WCPU_FW_CTRL));
        io.wait(step, R_AX_WCPU_FW_CTRL, (10, FWDL_WAIT_CNT), status, |v| v & bit != 0)
    };
    ready("firmware: the card takes no command", B_AX_H2C_PATH_RDY)?;

    let (header, bytes) = image.header();
    let command = prepare(H2C_HDR_DEL_TYPE, FWCMD_TYPE_H2C)
        | prepare(H2C_HDR_CAT, H2C_CAT_MAC)
        | prepare(H2C_HDR_CLASS, H2C_CL_MAC_FWDL)
        | prepare(H2C_HDR_FUNC, H2C_FUNC_MAC_FWHDR_DL);
    let mut prefix = [0; COMMAND_HEADER_BYTES];
    prefix[..4].copy_from_slice(&command.to_le_bytes());
    let total = prepare(H2C_HDR_TOTAL_LEN, (bytes + COMMAND_HEADER_BYTES) as u32);
    prefix[4..].copy_from_slice(&total.to_le_bytes());
    commands.send(io, &[&descriptor(COMMAND_HEADER_BYTES + bytes, false), &prefix, &header[..bytes]])?;
    ready("firmware: its header is refused", B_AX_FWDL_PATH_RDY)?;
    io.write32(R_AX_HALT_H2C_CTRL, 0);
    io.write32(R_AX_HALT_C2H_CTRL, 0);

    for part in image.parts() {
        commands.send(io, &[&descriptor(part.len(), true), part])?;
    }
    commands.finish(io)?;
    io.pause(5000);
    let status = || u32::from(io.read8(R_AX_WCPU_FW_CTRL));
    let state = |value| extract(B_AX_WCPU_FWDL_STS_MASK, value);
    io.wait("firmware", R_AX_WCPU_FW_CTRL, (10, FWDL_WAIT_CNT), status, |v| state(v) == RTW89_FWDL_WCPU_FW_INIT_RDY)
        .map_err(|failure| Failure { step: refusal(state(failure.value)), ..failure })?;
    Ok(())
}

/// Ce que dit une image qui ne démarre pas.
fn refusal(state: u32) -> &'static str {
    match state {
        RTW89_FWDL_CHECKSUM_FAIL => "firmware: bad checksum",
        RTW89_FWDL_SECURITY_FAIL => "firmware: bad signature",
        RTW89_FWDL_CV_NOT_MATCH => "firmware: for another revision of the chip",
        _ => "firmware: it does not start",
    }
}

/// Le descripteur d'une commande de `bytes` octets ; `image` : une part de
/// l'image.
fn descriptor(bytes: usize, image: bool) -> [u8; DESCRIPTOR_BYTES] {
    let mut descriptor = [0; DESCRIPTOR_BYTES];
    let first =
        prepare(RTW89_TXWD_BODY0_CHANNEL_DMA, RTW89_DMA_H2C) | prepare(RTW89_TXWD_BODY0_FW_DL, u32::from(image));
    descriptor[..4].copy_from_slice(&first.to_le_bytes());
    descriptor[8..12].copy_from_slice(&prepare(RTW89_TXWD_BODY2_TXPKT_SIZE, bytes as u32).to_le_bytes());
    descriptor
}

/// `rtw89_mac_disable_cpu_ax`.
fn stop_processor(io: &impl Access) {
    io.clear32(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN);
    io.clear32(R_AX_WCPU_FW_CTRL, B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY);
    io.clear32(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN);
    // Le chien de garde de l'ancien firmware.
    io.clear32(R_AX_PLATFORM_ENABLE, B_AX_APB_WRAP_EN);
    io.set32(R_AX_PLATFORM_ENABLE, B_AX_APB_WRAP_EN);
    io.clear32(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN);
    io.set32(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN);
}

/// `rtw89_mac_enable_cpu_ax`, pour un téléchargement.
fn start_processor(io: &impl Access) -> Result {
    let value = io.read32(R_AX_PLATFORM_ENABLE);
    if value & B_AX_WCPU_EN != 0 {
        return Err(Failure { step: "the card's processor does not stop", register: R_AX_PLATFORM_ENABLE, value });
    }
    for register in [R_AX_UDM1, R_AX_UDM2, R_AX_HALT_H2C_CTRL, R_AX_HALT_C2H_CTRL, R_AX_HALT_H2C, R_AX_HALT_C2H] {
        io.write32(register, 0);
    }
    io.set32(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN);
    let value = io.read32(R_AX_WCPU_FW_CTRL) & !(B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY);
    io.write32(
        R_AX_WCPU_FW_CTRL,
        replace(value, B_AX_WCPU_FWDL_STS_MASK, RTW89_FWDL_INITIAL_STATE) | B_AX_WCPU_FWDL_EN,
    );
    io.field32(R_AX_SEC_CTRL, B_AX_SEC_IDMEM_SIZE_CONFIG_MASK, 2);
    io.field16(R_AX_BOOT_REASON, B_AX_BOOT_REASON_MASK, 0);
    io.set32(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN);
    Ok(())
}
