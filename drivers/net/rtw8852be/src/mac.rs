// SPDX-License-Identifier: BSD-3-Clause
//! La partie MAC de la carte, une fois le firmware en marche : sa mémoire
//! interne en fonctionnement normal, son contrôle de flux, ce qu'elle reçoit
//! et rend à l'hôte (`mac.c` : `sys_init_ax`, `trx_init_ax`).

use crate::io::{prepare, replace, Access, Failure, Result};
use crate::regs::*;

/// Allume la bande de base et la radio (`rtw8852b_mac_enable_bb_rf`).
pub fn radio_on(io: &impl Access) -> Result {
    io.set8(R_AX_SYS_FUNC_EN, B_AX_FEN_BBRSTB | B_AX_FEN_BB_GLB_RSTN);
    io.field32(R_AX_SPS_DIG_ON_CTRL0, B_AX_REG_ZCDC_H_MASK, 1);
    io.set32(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG);
    io.clear32(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG);
    io.set32(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG);
    io.write_analog(XTAL_SI_WL_RFC_S0, 0xC7, 0xFF)?;
    io.write_analog(XTAL_SI_WL_RFC_S1, 0xC7, 0xFF)?;
    io.write8(R_AX_PHYREG_SET, PHYREG_SET_XYN_CYCLE as u8);
    Ok(())
}

/// Les éteint (`rtw8852b_mac_disable_bb_rf`).
pub fn radio_off(io: &impl Access) -> Result {
    io.clear32(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG);
    io.clear8(R_AX_SYS_FUNC_EN, B_AX_FEN_BBRSTB | B_AX_FEN_BB_GLB_RSTN);
    for (offset, bit) in [(XTAL_SI_WL_RFC_S0, XTAL_SI_RF00S_EN), (XTAL_SI_WL_RFC_S1, XTAL_SI_RF10S_EN)] {
        let value = io.read_analog(offset)?;
        io.write_analog(offset, value & !bit, 0xFF)?;
    }
    Ok(())
}

/// Ce que la MAC reçoit : ce qui est diffusé, à un groupe, ou à la carte. Les
/// balises de tous les réseaux (`B_AX_A_BCN_CHK_EN` les limiterait à celui
/// auquel on est associé).
const RECEIVED: u32 = B_AX_A_A1_MATCH
    | B_AX_A_BC
    | B_AX_A_MC
    | B_AX_A_UC_CAM_MATCH
    | B_AX_A_BC_CAM_MATCH
    | B_AX_A_PWR_MGNT
    | B_AX_A_FTM_REQ
    | 3 << B_AX_UID_FILTER_MASK.trailing_zeros();

/// La met en service.
pub fn start(io: &impl Access) -> Result {
    power_blocks(io);
    share_memory(io)?;
    control_flow(io)?;
    schedule_stations(io)?;
    process_frames(io);
    start_channel_access(io)?;
    report_errors(io);
    report_to_host(io);
    Ok(())
}

/// `sys_init_ax`.
fn power_blocks(io: &impl Access) {
    io.write32(
        R_AX_DMAC_FUNC_EN,
        B_AX_MAC_FUNC_EN
            | B_AX_DMAC_FUNC_EN
            | B_AX_MAC_SEC_EN
            | B_AX_DISPATCHER_EN
            | B_AX_DLE_CPUIO_EN
            | B_AX_PKT_IN_EN
            | B_AX_DMAC_TBL_EN
            | B_AX_PKT_BUF_EN
            | B_AX_STA_SCH_EN
            | B_AX_TXPKT_CTRL_EN
            | B_AX_WD_RLS_EN
            | B_AX_MPDU_PROC_EN
            | B_AX_DMAC_CRPRT,
    );
    io.write32(
        R_AX_DMAC_CLK_EN,
        B_AX_MAC_SEC_CLK_EN
            | B_AX_DISPATCHER_CLK_EN
            | B_AX_DLE_CPUIO_CLK_EN
            | B_AX_PKT_IN_CLK_EN
            | B_AX_STA_SCH_CLK_EN
            | B_AX_TXPKT_CTRL_CLK_EN
            | B_AX_WD_RLS_CLK_EN
            | B_AX_BBRPT_CLK_EN,
    );
    io.set32(
        R_AX_CK_EN,
        B_AX_CMAC_CKEN
            | B_AX_PHYINTF_CKEN
            | B_AX_CMAC_DMA_CKEN
            | B_AX_PTCLTOP_CKEN
            | B_AX_SCHEDULER_CKEN
            | B_AX_TMAC_CKEN
            | B_AX_RMAC_CKEN,
    );
    io.set32(
        R_AX_CMAC_FUNC_EN,
        B_AX_CMAC_EN
            | B_AX_CMAC_TXEN
            | B_AX_CMAC_RXEN
            | B_AX_PHYINTF_EN
            | B_AX_CMAC_DMA_EN
            | B_AX_PTCLTOP_EN
            | B_AX_SCHEDULER_EN
            | B_AX_TMAC_EN
            | B_AX_RMAC_EN
            | B_AX_CMAC_CRPRT,
    );
    io.set32(R_AX_SPS_DIG_ON_CTRL0, B_AX_OCP_L1_MASK);
}

/// Les pages de la mémoire interne : 510 de 64 octets pour les descripteurs
/// et 2 hors chaîne, puis 496 de 128 octets pour les paquets
/// (`RTW89_QTA_SCC`).
const DESCRIPTOR_PAGES: u32 = 510;
const DESCRIPTOR_PAGES_UNLINKED: u32 = 2;
const PACKET_PAGES: u32 = 496;

/// `rtw89_mac_dle_init`.
fn share_memory(io: &impl Access) -> Result {
    io.clear32(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN);
    io.set32(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN);

    let mut wde = replace(io.read32(R_AX_WDE_PKTBUF_CFG), B_AX_WDE_PAGE_SEL_MASK, S_AX_WDE_PAGE_SEL_64);
    wde = replace(wde, B_AX_WDE_START_BOUND_MASK, 0);
    io.write32(R_AX_WDE_PKTBUF_CFG, replace(wde, B_AX_WDE_FREE_PAGE_NUM_MASK, DESCRIPTOR_PAGES));
    let mut ple = replace(io.read32(R_AX_PLE_PKTBUF_CFG), B_AX_PLE_PAGE_SEL_MASK, S_AX_PLE_PAGE_SEL_128);
    let bound = (DESCRIPTOR_PAGES + DESCRIPTOR_PAGES_UNLINKED) * 64 / DLE_BOUND_UNIT;
    ple = replace(ple, B_AX_PLE_START_BOUND_MASK, bound);
    io.write32(R_AX_PLE_PKTBUF_CFG, replace(ple, B_AX_PLE_FREE_PAGE_NUM_MASK, PACKET_PAGES));

    for (register, pages) in
        [(R_AX_WDE_QTA0_CFG, 446), (R_AX_WDE_QTA1_CFG, 48), (R_AX_WDE_QTA3_CFG, 0), (R_AX_WDE_QTA4_CFG, 16)]
    {
        io.write32(register, prepare(B_AX_WDE_MIN_SIZE_MASK, pages) | prepare(B_AX_WDE_MAX_SIZE_MASK, pages));
    }
    for (register, least, most) in [
        (R_AX_PLE_QTA0_CFG, 147, 147),
        (R_AX_PLE_QTA1_CFG, 0, 0),
        (R_AX_PLE_QTA2_CFG, 16, 16),
        (R_AX_PLE_QTA3_CFG, 20, 20),
        (R_AX_PLE_QTA4_CFG, 17, 157),
        (R_AX_PLE_QTA5_CFG, 13, 13),
        // Ce qu'elle reçoit.
        (R_AX_PLE_QTA6_CFG, RECEIVE_PAGES, 229),
        (R_AX_PLE_QTA7_CFG, 0, 0),
        (R_AX_PLE_QTA8_CFG, 32, 172),
        (R_AX_PLE_QTA9_CFG, 14, 14),
        (R_AX_PLE_QTA10_CFG, 8, 24),
    ] {
        io.write32(register, prepare(B_AX_PLE_MIN_SIZE_MASK, least) | prepare(B_AX_PLE_MAX_SIZE_MASK, most));
    }
    io.set32(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN);
    memory_ready(io)
}

const RECEIVE_PAGES: u32 = 89;

/// La mémoire interne a pris son partage.
pub fn memory_ready(io: &impl Access) -> Result {
    io.wait32("memory: descriptors", R_AX_WDE_INI_STATUS, (1, 2000), |v| v & WDE_MGN_INI_RDY == WDE_MGN_INI_RDY)?;
    io.wait32("memory: packets", R_AX_PLE_INI_STATUS, (1, 2000), |v| v & PLE_MGN_INI_RDY == PLE_MGN_INI_RDY)?;
    Ok(())
}

/// Combien de pages un canal d'émission peut prendre : ce qui lui est réservé,
/// son maximum (`rtw8852b_hfc_chcfg_pcie`).
const DATA: (u32, u32) = (5, 341);
const LESS: (u32, u32) = (4, 342);
/// Ce qu'ils se partagent.
const SHARED_PAGES: u32 = 446;

/// `rtw89_mac_hfc_init`.
fn control_flow(io: &impl Access) -> Result {
    io.clear32(R_AX_HCI_FC_CTRL, B_AX_HCI_FC_EN | B_AX_HCI_FC_CH12_EN);
    // Les canaux 4 à 7, 10 et 11 ne sont pas sur cette puce.
    let channels = [(0, DATA), (1, DATA), (2, LESS), (3, LESS), (8, LESS), (9, LESS)];
    for (channel, (least, most)) in channels {
        let pages = prepare(B_AX_MIN_PG_MASK, least) | prepare(B_AX_MAX_PG_MASK, most);
        io.write32(R_AX_ACH0_PAGE_CTRL + channel * 4, pages);
    }
    io.write32(R_AX_PUB_PAGE_CTRL1, prepare(B_AX_PUBPG_G0_MASK, SHARED_PAGES));
    io.write32(R_AX_WP_PAGE_CTRL2, 0);

    io.write32(R_AX_CH_PAGE_CTRL, prepare(B_AX_PREC_PAGE_CH011_MASK, 2) | prepare(B_AX_PREC_PAGE_CH12_MASK, 40));
    io.write32(R_AX_PUB_PAGE_CTRL2, prepare(B_AX_PUBPG_ALL_MASK, SHARED_PAGES));
    io.write32(R_AX_WP_PAGE_CTRL1, 0);
    let mut control = io.read32(R_AX_HCI_FC_CTRL);
    for (mask, field) in [
        (B_AX_HCI_FC_MODE_MASK, RTW89_HCIFC_POH),
        (B_AX_HCI_FC_WD_FULL_COND_MASK, 1),
        (B_AX_HCI_FC_CH12_FULL_COND_MASK, 0),
        (B_AX_HCI_FC_WP_CH07_FULL_COND_MASK, 0),
        (B_AX_HCI_FC_WP_CH811_FULL_COND_MASK, 0),
    ] {
        control = replace(control, mask, field);
    }
    io.write32(R_AX_HCI_FC_CTRL, control);
    io.set32(R_AX_HCI_FC_CTRL, B_AX_HCI_FC_EN | B_AX_HCI_FC_CH12_EN);
    io.pause(10);
    Ok(())
}

/// `sta_sch_init_ax`.
fn schedule_stations(io: &impl Access) -> Result {
    io.set8(R_AX_SS_CTRL, B_AX_SS_EN);
    io.wait32("MAC: station scheduler", R_AX_SS_CTRL, (1, TRXCFG_WAIT_CNT), |v| v & B_AX_SS_INIT_DONE_1 != 0)?;
    io.set32(R_AX_SS_CTRL, B_AX_SS_WARM_INIT_FLG);
    io.clear32(R_AX_SS_CTRL, B_AX_SS_NONEMPTY_SS2FINFO_EN);
    Ok(())
}

/// `mpdu_proc_init_ax`, `sec_eng_init_ax`.
fn process_frames(io: &impl Access) {
    io.write32(R_AX_ACTION_FWD0, TRXCFG_MPDU_PROC_ACT_FRWD);
    io.write32(R_AX_TF_FWD, TRXCFG_MPDU_PROC_TF_FRWD);
    io.set32(R_AX_MPDU_PROC, B_AX_APPEND_FCS | B_AX_A_ICV_ERR);
    io.write32(R_AX_CUT_AMSDU_CTRL, TRXCFG_MPDU_PROC_CUT_CTRL);

    let security = io.read32(R_AX_SEC_ENG_CTRL)
        | B_AX_CLK_EN_CGCMP
        | B_AX_CLK_EN_WAPI
        | B_AX_CLK_EN_WEP_TKIP
        | B_AX_SEC_TX_ENC
        | B_AX_SEC_RX_DEC
        | B_AX_MC_DEC
        | B_AX_BC_DEC;
    io.write32(R_AX_SEC_ENG_CTRL, security & !B_AX_TX_PARTIAL_MODE);
    io.set32(R_AX_SEC_MPDU_PROC, B_AX_APPEND_ICV | B_AX_APPEND_MIC);
}

/// `cmac_init_ax`.
fn start_channel_access(io: &impl Access) -> Result {
    // Le planificateur.
    io.field32(R_AX_PREBKF_CFG_1, B_AX_SIFS_MACTXEN_T1_MASK, SIFS_MACTXEN_T1);
    io.set32(R_AX_SCH_EXT_CTRL, B_AX_PORT_RST_TSF_ADV);
    io.clear32(R_AX_CCA_CFG_0, B_AX_BTCCA_EN);
    io.field32(R_AX_PREBKF_CFG_0, B_AX_PREBKF_TIME_MASK, SCH_PREBKF_24US);

    // La table des adresses, vide.
    let table =
        io.read32(R_AX_ADDR_CAM_CTRL) | prepare(B_AX_ADDR_CAM_RANGE_MASK, 0x7F) | B_AX_ADDR_CAM_CLR | B_AX_ADDR_CAM_EN;
    io.write32(R_AX_ADDR_CAM_CTRL, table);
    io.wait32("MAC: address table", R_AX_ADDR_CAM_CTRL, (1, TRXCFG_WAIT_CNT), |v| v & B_AX_ADDR_CAM_CLR == 0)?;

    // Les trames de chaque type vont à l'hôte ; celles qu'on reçoit.
    for register in [R_AX_MGNT_FLTR, R_AX_CTRL_FLTR, R_AX_DATA_FLTR] {
        io.write32(register, RX_FLTR_FRAME_TO_HOST);
    }
    io.write32(R_AX_RX_FLTR_OPT, RECEIVED);
    io.write16(
        R_AX_PLCP_HDR_FLTR,
        (B_AX_CCK_CRC_CHK
            | B_AX_CCK_SIG_CHK
            | B_AX_LSIG_PARITY_CHK_EN
            | B_AX_SIGA_CRC_CHK
            | B_AX_VHT_SU_SIGB_CRC_CHK
            | B_AX_VHT_MU_SIGB_CRC_CHK
            | B_AX_HE_SIGB_CRC_CHK) as u16,
    );

    // Quand le canal est libre.
    let busy = io.read32(R_AX_CCA_CONTROL)
        | B_AX_TB_CHK_BASIC_NAV
        | B_AX_TB_CHK_BTCCA
        | B_AX_TB_CHK_EDCCA
        | B_AX_TB_CHK_CCA_P20
        | B_AX_SIFS_CHK_BTCCA
        | B_AX_SIFS_CHK_CCA_P20
        | B_AX_CTN_CHK_INTRA_NAV
        | B_AX_CTN_CHK_BASIC_NAV
        | B_AX_CTN_CHK_BTCCA
        | B_AX_CTN_CHK_EDCCA
        | B_AX_CTN_CHK_CCA_S80
        | B_AX_CTN_CHK_CCA_S40
        | B_AX_CTN_CHK_CCA_S20
        | B_AX_CTN_CHK_CCA_P20;
    let unchecked = B_AX_TB_CHK_TX_NAV
        | B_AX_TB_CHK_CCA_S80
        | B_AX_TB_CHK_CCA_S40
        | B_AX_TB_CHK_CCA_S20
        | B_AX_SIFS_CHK_CCA_S80
        | B_AX_SIFS_CHK_CCA_S40
        | B_AX_SIFS_CHK_CCA_S20
        | B_AX_CTN_CHK_TXNAV
        | B_AX_SIFS_CHK_EDCCA;
    io.write32(R_AX_CCA_CONTROL, busy & !unchecked);
    io.clear32(R_AX_RSP_CHK_SIG, B_AX_RSP_CHK_TXNAV | B_AX_RSP_CHK_INTRA_NAV | B_AX_RSP_CHK_BASIC_NAV);
    io.clear32(
        R_AX_TRXPTCL_RESP_0,
        B_AX_RSP_CHK_SEC_CCA_80
            | B_AX_RSP_CHK_SEC_CCA_40
            | B_AX_RSP_CHK_SEC_CCA_20
            | B_AX_RSP_CHK_BTCCA
            | B_AX_RSP_CHK_EDCCA
            | B_AX_RSP_CHK_CCA,
    );
    io.set32(R_AX_WMAC_NAV_CTL, B_AX_WMAC_PLCP_UP_NAV_EN | B_AX_WMAC_TF_UP_NAV_EN | B_AX_WMAC_NAV_UPPER_EN);
    io.field32(R_AX_WMAC_NAV_CTL, B_AX_WMAC_NAV_UPPER_MASK, NAV_25MS);
    io.clear8(R_AX_RX_SR_CTRL, B_AX_SR_EN);
    io.set8(R_AX_BSSID_SRC_CTRL, B_AX_PLCP_SRC_EN);

    // L'émission et les réponses.
    io.clear32(R_AX_MAC_LOOPBACK, B_AX_MACLBK_EN);
    io.field32(R_AX_TCR0, B_AX_TCR_UDF_THSD_MASK, TCR_UDF_THSD);
    io.field32(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_HIGH_MCS_THRE_MASK, TXDFIFO_HIGH_MCS_THRE);
    io.field32(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_LOW_MCS_THRE_MASK, TXDFIFO_LOW_MCS_THRE);
    let spacing = replace(io.read32(R_AX_TRXPTCL_RESP_0), B_AX_WMAC_SPEC_SIFS_CCK_MASK, WMAC_SPEC_SIFS_CCK);
    io.write32(R_AX_TRXPTCL_RESP_0, replace(spacing, B_AX_WMAC_SPEC_SIFS_OFDM_MASK, WMAC_SPEC_SIFS_OFDM_52B));
    io.set32(R_AX_RXTRIG_TEST_USER_2, B_AX_RXTRIG_FCSCHK_EN);
    io.field32(R_AX_TRXPTCL_RRSR_CTL_0, B_AX_WMAC_RESP_REF_RATE_SEL, 0);
    io.field32(R_AX_TRXPTCL_RRSR_CTL_0, B_AX_WMAC_RESP_RSC_MASK, 2);

    receive(io)?;

    let subcarriers = io.read32(R_AX_TX_SUB_CARRIER_VALUE);
    io.write32(
        R_AX_TX_SUB_CARRIER_VALUE,
        subcarriers & !(B_AX_TXSC_20M_MASK | B_AX_TXSC_40M_MASK | B_AX_TXSC_80M_MASK),
    );
    io.field32(R_AX_PTCL_RRSR1, B_AX_RRSR_RATE_EN_MASK, RRSR_OFDM_CCK_EN);

    // `ptcl_init_ax`.
    let protection = replace(io.read32(R_AX_SIFS_SETTING), B_AX_HW_CTS2SELF_PKT_LEN_TH_MASK, S_AX_CTS2S_TH_1K);
    let protection = replace(protection, B_AX_HW_CTS2SELF_PKT_LEN_TH_TWW_MASK, S_AX_CTS2S_TH_SEC_256B);
    io.write32(R_AX_SIFS_SETTING, protection | B_AX_HW_CTS2SELF_EN);
    let monitor = replace(io.read32(R_AX_PTCL_FSM_MON), B_AX_PTCL_TX_ARB_TO_THR_MASK, S_AX_PTCL_TO_2MS);
    io.write32(R_AX_PTCL_FSM_MON, monitor & !B_AX_PTCL_TX_ARB_TO_MODE);
    io.set8(R_AX_PTCL_COMMON_SETTING_0, B_AX_CMAC_TX_MODE_0 | B_AX_CMAC_TX_MODE_1);
    io.clear8(
        R_AX_PTCL_COMMON_SETTING_0,
        B_AX_PTCL_TRIGGER_SS_EN_0 | B_AX_PTCL_TRIGGER_SS_EN_1 | B_AX_PTCL_TRIGGER_SS_EN_UL,
    );
    io.field8(R_AX_PTCLRPT_FULL_HDL, B_AX_SPE_RPT_PATH_MASK, FWD_TO_WLCPU);
    io.field32(R_AX_AGG_LEN_VHT_0, B_AX_AMPDU_MAX_LEN_VHT_MASK, 0x3FF80);
    io.clear8(R_AX_RXDMA_CTRL_0, RX_FULL_MODE);
    Ok(())
}

/// `rmac_init_ax`.
fn receive(io: &impl Access) -> Result {
    io.field32(R_AX_RESPBA_CAM_CTRL, B_AX_BACAM_RST_MASK, S_AX_BACAM_RST_ALL);
    io.wait32("MAC: block acks", R_AX_RESPBA_CAM_CTRL, (1, 1000), |v| v & B_AX_BACAM_RST_MASK == 0)?;
    io.set8(R_AX_RESPBA_CAM_CTRL, B_AX_SSN_SEL);
    let timeouts = replace(u32::from(io.read16(R_AX_DLK_PROTECT_CTL)), B_AX_RX_DLK_DATA_TIME_MASK, TRXCFG_RMAC_DATA_TO);
    io.write16(R_AX_DLK_PROTECT_CTL, replace(timeouts, B_AX_RX_DLK_CCA_TIME_MASK, TRXCFG_RMAC_CCA_TO) as u16);
    io.field8(R_AX_RCR, B_AX_CH_EN_MASK, 1);
    // La plus longue trame tient dans les pages réservées à la réception.
    let longest = (RECEIVE_PAGES * 128).min(LONGEST_FRAME) / FRAME_UNIT;
    io.field32(R_AX_RX_FLTR_OPT, B_AX_RX_MPDU_MAX_LEN_MASK, longest);
    io.clear8(R_AX_PLCP_HDR_FLTR, B_AX_VHT_SU_SIGB_CRC_CHK);
    Ok(())
}

const FRAME_UNIT: u32 = 512;
const LONGEST_FRAME: u32 = 11_454 + FRAME_UNIT;

/// Les erreurs que la carte relève (`rtw89_mac_enable_imr_ax`) ; son firmware
/// les lit, aucune ne fait d'interruption chez l'hôte.
fn report_errors(io: &impl Access) {
    io.clear32(R_AX_WDRLS_ERR_IMR, B_AX_WDRLS_IMR_EN_CLR);
    io.set32(R_AX_WDRLS_ERR_IMR, B_AX_WDRLS_IMR_SET);
    io.set32(R_AX_SEC_DEBUG, B_AX_IMR_ERROR);
    let sent = B_AX_TX_GET_ERRPKTID_INT_EN
        | B_AX_TX_NXT_ERRPKTID_INT_EN
        | B_AX_TX_MPDU_SIZE_ZERO_INT_EN
        | B_AX_TX_OFFSET_ERR_INT_EN
        | B_AX_TX_HDR3_SIZE_ERR_INT_EN;
    let received = B_AX_GETPKTID_ERR_INT_EN | B_AX_MHDRLEN_ERR_INT_EN | B_AX_RPT_ERR_INT_EN;
    let stations = B_AX_SEARCH_HANG_TIMEOUT_INT_EN | B_AX_RPT_HANG_TIMEOUT_INT_EN | B_AX_PLE_B_PKTID_ERR_INT_EN;
    // Registre, bits à fermer, bits à ouvrir.
    for (register, off, on) in [
        (R_AX_MPDU_TX_ERR_IMR, sent, 0),
        (R_AX_MPDU_RX_ERR_IMR, received, 0),
        (R_AX_STA_SCHEDULER_ERR_IMR, stations, B_AX_STA_SCHEDULER_IMR_SET),
        (R_AX_TXPKTCTL_ERR_IMR_ISR, B_AX_TXPKTCTL_IMR_B0_CLR, B_AX_TXPKTCTL_IMR_B0_SET),
        (R_AX_TXPKTCTL_ERR_IMR_ISR_B1, B_AX_TXPKTCTL_IMR_B1_CLR, B_AX_TXPKTCTL_IMR_B1_SET),
        (R_AX_WDE_ERR_IMR, B_AX_WDE_IMR_CLR, B_AX_WDE_IMR_SET),
        (R_AX_PLE_ERR_IMR, B_AX_PLE_IMR_CLR, B_AX_PLE_IMR_SET),
    ] {
        io.clear32(register, off);
        io.set32(register, on);
    }
    io.set32(R_AX_PKTIN_ERR_IMR, B_AX_PKTIN_GETPKTID_ERR_INT_EN);
    for (register, off, on) in [
        (R_AX_HOST_DISPATCHER_ERR_IMR, B_AX_HOST_DISP_IMR_CLR, B_AX_HOST_DISP_IMR_SET),
        (R_AX_CPU_DISPATCHER_ERR_IMR, B_AX_CPU_DISP_IMR_CLR, B_AX_CPU_DISP_IMR_SET),
        (R_AX_OTHER_DISPATCHER_ERR_IMR, B_AX_OTHER_DISP_IMR_CLR, 0),
        (R_AX_CPUIO_ERR_IMR, B_AX_CPUIO_IMR_CLR, B_AX_CPUIO_IMR_SET),
    ] {
        io.clear32(register, off);
        io.set32(register, on);
    }
    io.set32(R_AX_BBRPT_COM_ERR_IMR_ISR, B_AX_BBRPT_COM_NULL_PLPKTID_ERR_INT_EN);
    io.clear32(R_AX_BBRPT_CHINFO_ERR_IMR_ISR, B_AX_BBRPT_CHINFO_IMR_CLR);
    io.set32(R_AX_BBRPT_CHINFO_ERR_IMR_ISR, 0);
    io.set32(R_AX_BBRPT_DFS_ERR_IMR_ISR, B_AX_BBRPT_DFS_TO_ERR_INT_EN);
    io.set32(R_AX_LA_ERRFLAG, B_AX_LA_IMR_DATA_LOSS_ERR);
    for (register, off, on) in [
        (
            R_AX_SCHEDULE_ERR_IMR,
            B_AX_SORT_NON_IDLE_ERR_INT_EN | B_AX_FSM_TIMEOUT_ERR_INT_EN,
            B_AX_FSM_TIMEOUT_ERR_INT_EN,
        ),
        (R_AX_PTCL_IMR0, B_AX_PTCL_IMR_CLR_ALL, B_AX_PTCL_IMR_SET),
        (R_AX_DLE_CTRL, B_AX_DLE_IMR_CLR, B_AX_DLE_IMR_SET),
        (R_AX_PHYINFO_ERR_IMR, 0, 0),
        (R_AX_RMAC_ERR_ISR, B_AX_RMAC_IMR_CLR, B_AX_RMAC_IMR_SET),
        (R_AX_TMAC_ERR_IMR_ISR, B_AX_TMAC_IMR_CLR, B_AX_TMAC_IMR_SET),
    ] {
        io.clear32(register, off);
        io.set32(register, on);
    }
    io.write32(R_AX_DMAC_ERR_IMR, DMAC_ERR_IMR_EN);
    io.write32(R_AX_CMAC_ERR_IMR, CMAC0_ERR_IMR_EN);
}

/// Les comptes rendus d'émission (`set_host_rpr_ax`).
fn report_to_host(io: &impl Access) {
    io.field32(R_AX_WDRLS_CFG, B_AX_WDRLS_MODE_MASK, RTW89_RPR_MODE_POH);
    io.set32(R_AX_RLSRPT0_CFG0, B_AX_RLSRPT0_FLTR_MAP_MASK);
    io.field32(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_AGGNUM_MASK, 30);
    io.field32(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_TO_MASK, 255);
}

/// Demande, avec chaque trame, la force à laquelle on l'a reçue
/// (`rtw89_mac_cfg_ppdu_status_ax`).
pub fn report_signal(io: &impl Access, on: bool) {
    if !on {
        io.clear32(R_AX_PPDU_STAT, B_AX_PPDU_STAT_RPT_EN);
        return;
    }
    io.write32(
        R_AX_PPDU_STAT,
        B_AX_PPDU_STAT_RPT_EN
            | B_AX_APP_MAC_INFO_RPT
            | B_AX_APP_RX_CNT_RPT
            | B_AX_APP_PLCP_HDR_RPT
            | B_AX_PPDU_STAT_RPT_CRC32,
    );
    io.field32(R_AX_HW_RPT_FWD, B_AX_FWD_PPDU_STAT_MASK, RTW89_PRPT_DEST_HOST);
}

/// Arrête toute émission : le pilote ne fait qu'écouter.
pub fn stay_silent(io: &impl Access) {
    io.write16(R_AX_CTN_TXEN, 0);
}

/// Le partage de l'antenne avec le Bluetooth de la même puce
/// (`rtw89_mac_coex_init`).
pub fn share_antenna(io: &impl Access) -> Result {
    io.set8(R_AX_GPIO_MUXCFG, B_AX_ENBT);
    io.set8(R_AX_BTC_FUNC_EN, B_AX_PTA_WL_TX_EN);
    io.set8(R_AX_BT_COEX_CFG_2 + 1, B_AX_GNT_BT_POLARITY >> 8);
    io.set8(R_AX_CSR_MODE, B_AX_STATIS_BT_EN | B_AX_WL_ACT_MSK);
    io.set8(R_AX_CSR_MODE + 2, B_AX_BT_CNT_RST >> 16);
    io.clear8(R_AX_TRXPTCL_RESP_0 + 3, B_AX_RSP_CHK_BTCCA >> 24);
    let clear = (u32::from(io.read16(R_AX_CCA_CFG_0)) | B_AX_BTCCA_EN) & !B_AX_BTCCA_BRK_TXOP_EN;
    io.write16(R_AX_CCA_CFG_0, clear as u16);
    let control = read_lte(io, R_AX_LTE_SW_CFG_2)?;
    write_lte(io, R_AX_LTE_SW_CFG_2, control & B_AX_WL_RX_CTRL)?;
    io.field8(R_AX_GPIO_MUXCFG, B_AX_BTMODE_MASK, MAC_AX_BT_MODE_0_3);
    io.set8(R_AX_TDMA_MODE, B_AX_RTK_BT_ENABLE);
    io.field8(R_AX_BT_COEX_CFG_5, B_AX_BT_RPT_SAMPLE_RATE_MASK, MAC_AX_RTK_RATE);
    // Le Bluetooth est dans la puce (`RTW89_MAC_AX_COEX_INNER`).
    let pins = io.read8(R_AX_GPIO_MUXCFG + 1);
    io.write8(R_AX_GPIO_MUXCFG + 1, pins & !(1 << 2) | 1 << 1);
    Ok(())
}

/// Donne l'antenne au Wi-Fi, et rien au Bluetooth (`rtw89_mac_cfg_gnt`).
/// rtw89 la partage selon ce que fait le Bluetooth ; Mino n'en a pas.
pub fn take_antenna(io: &impl Access) -> Result {
    let granted =
        B_AX_GNT_WL_RFC_S0_SW_VAL | B_AX_GNT_WL_BB_S0_SW_VAL | B_AX_GNT_WL_RFC_S1_SW_VAL | B_AX_GNT_WL_BB_S1_SW_VAL;
    let by_software = B_AX_GNT_WL_RFC_S0_SW_CTRL
        | B_AX_GNT_WL_BB_S0_SW_CTRL
        | B_AX_GNT_WL_RFC_S1_SW_CTRL
        | B_AX_GNT_WL_BB_S1_SW_CTRL
        | B_AX_GNT_BT_RFC_S0_SW_CTRL
        | B_AX_GNT_BT_BB_S0_SW_CTRL
        | B_AX_GNT_BT_RFC_S1_SW_CTRL
        | B_AX_GNT_BT_BB_S1_SW_CTRL;
    write_lte(io, R_AX_LTE_SW_CFG_1, granted | by_software)?;
    io.set8(R_AX_SYS_SDIO_CTRL + 3, B_AX_LTE_MUX_CTRL_PATH >> 24);
    Ok(())
}

const LTE_WRITE: u32 = 0xC00F_0000;
const LTE_READ: u32 = 0x800F_0000;
const LTE_READY: u32 = 1 << 5;

fn lte_ready(io: &impl Access) -> Result {
    let register = R_AX_LTE_CTRL + 3;
    io.wait("antenna sharing", register, (50, 50_000), || u32::from(io.read8(register)), |v| v & LTE_READY != 0)?;
    Ok(())
}

fn read_lte(io: &impl Access, register: u32) -> Result<u32> {
    lte_ready(io)?;
    io.write32(R_AX_LTE_CTRL, LTE_READ | register);
    Ok(io.read32(R_AX_LTE_RDATA))
}

fn write_lte(io: &impl Access, register: u32, value: u32) -> Result {
    lte_ready(io)?;
    io.write32(R_AX_LTE_WDATA, value);
    io.write32(R_AX_LTE_CTRL, LTE_WRITE | register);
    Ok(())
}

/// Le canal de 20 MHz d'une bande 2,4 GHz (`rtw8852bx_set_channel_mac`).
pub fn set_channel(io: &impl Access) {
    io.clear8(R_AX_WMAC_RFMOD, B_AX_WMAC_RFMOD_MASK);
    io.write32(R_AX_TX_SUB_CARRIER_VALUE, 0);
    io.set8(R_AX_TXRATE_CHK, B_AX_BAND_MODE);
    io.clear8(R_AX_TXRATE_CHK, B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6);
}

/// Le firmware s'est arrêté sur une erreur.
pub fn check_firmware(io: &impl Access) -> Result {
    match io.read32(R_AX_HALT_C2H_CTRL) {
        0 => Ok(()),
        _ => Err(Failure {
            step: "the firmware stopped on an error",
            register: R_AX_HALT_C2H,
            value: io.read32(R_AX_HALT_C2H),
        }),
    }
}
