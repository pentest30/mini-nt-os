// SPDX-License-Identifier: BSD-3-Clause
//! Allumer et éteindre la carte (`rtw8852b_pwr_on_func`,
//! `rtw8852b_pwr_off_func`, `rtw89_mac_power_switch`).

use crate::io::{extract, Access, Result};
use crate::regs::*;

/// La partie Wi-Fi est allumée (`PWR_ACT`).
const ACTIVE: u32 = 1;

/// Allume la carte ; si elle l'était déjà (le firmware du PC, un démarrage
/// d'avant), l'éteint d'abord.
pub fn on(io: &impl Access) -> Result {
    if extract(B_AX_WLMAC_PWR_STE_MASK, io.read32(R_AX_IC_PWR_STATE)) == ACTIVE || sequence(io).is_err() {
        // Comme rtw89 : qu'elle s'éteigne mal n'empêche pas d'essayer.
        let _ = off(io);
        sequence(io)?;
    }
    io.write8(R_AX_SCOREBOARD + 3, MAC_AX_NOTIFY_TP_MAJOR as u8);
    Ok(())
}

fn sequence(io: &impl Access) -> Result {
    io.clear32(R_AX_SYS_PW_CTRL, B_AX_AFSM_WLSUS_EN | B_AX_AFSM_PCIE_SUS_EN);
    io.set32(R_AX_SYS_PW_CTRL, B_AX_DIS_WLBT_PDNSUSEN_SOPC);
    io.set32(R_AX_WLLPS_CTRL, B_AX_DIS_WLBT_LPSEN_LOPC);
    io.clear32(R_AX_SYS_PW_CTRL, B_AX_APDM_HPDN);
    io.clear32(R_AX_SYS_PW_CTRL, B_AX_APFM_SWLPS);
    io.wait32("power on: system power", R_AX_SYS_PW_CTRL, (1000, 20_000), |v| v & B_AX_RDY_SYSPWR != 0)?;

    io.set32(R_AX_AFE_LDO_CTRL, B_AX_AON_OFF_PC_EN);
    io.wait32("power on: LDO", R_AX_AFE_LDO_CTRL, (1000, 20_000), |v| v & B_AX_AON_OFF_PC_EN != 0)?;

    io.field32(R_AX_SPS_DIG_OFF_CTRL0, B_AX_C1_L1_MASK, 1);
    io.field32(R_AX_SPS_DIG_OFF_CTRL0, B_AX_C3_L1_MASK, 3);
    io.set32(R_AX_SYS_PW_CTRL, B_AX_EN_WLON);
    io.set32(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC);
    io.wait32("power on: MAC", R_AX_SYS_PW_CTRL, (1000, 20_000), |v| v & B_AX_APFN_ONMAC == 0)?;

    for _ in 0..2 {
        io.set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN);
        io.clear8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN);
    }
    io.set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN);
    io.clear32(R_AX_SYS_SDIO_CTRL, B_AX_PCIE_CALIB_EN_V1);

    io.set32(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_PTA_1P3);
    io.write_analog(XTAL_SI_ANAPAR_WL, XTAL_SI_GND_SHDN_WL, XTAL_SI_GND_SHDN_WL)?;
    io.set32(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_RFC_1P3);
    for (offset, value, mask) in [
        (XTAL_SI_ANAPAR_WL, XTAL_SI_SHDN_WL, XTAL_SI_SHDN_WL),
        (XTAL_SI_ANAPAR_WL, XTAL_SI_OFF_WEI, XTAL_SI_OFF_WEI),
        (XTAL_SI_ANAPAR_WL, XTAL_SI_OFF_EI, XTAL_SI_OFF_EI),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_RFC2RF),
        (XTAL_SI_ANAPAR_WL, XTAL_SI_PON_WEI, XTAL_SI_PON_WEI),
        (XTAL_SI_ANAPAR_WL, XTAL_SI_PON_EI, XTAL_SI_PON_EI),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_SRAM2RFC),
        (XTAL_SI_SRAM_CTRL, 0, XTAL_SI_SRAM_DIS),
        (XTAL_SI_XTAL_XMD_2, 0, XTAL_SI_LDO_LPS),
        (XTAL_SI_XTAL_XMD_4, 0, XTAL_SI_LPS_CAP),
    ] {
        io.write_analog(offset, value, mask)?;
    }

    io.set32(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK);
    io.set32(R_AX_SYS_ISO_CTRL, B_AX_ISO_EB2CORE);
    io.clear32(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B15);
    io.pause(1000);
    io.clear32(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B14);
    io.clear32(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK);

    // Les tensions de l'efuse (`power_k_valid`) se règlent au second
    // allumage, une fois l'efuse lu : pas encore.
    io.set32(
        R_AX_DMAC_FUNC_EN,
        B_AX_MAC_FUNC_EN
            | B_AX_DMAC_FUNC_EN
            | B_AX_MPDU_PROC_EN
            | B_AX_WD_RLS_EN
            | B_AX_DLE_WDE_EN
            | B_AX_TXPKT_CTRL_EN
            | B_AX_STA_SCH_EN
            | B_AX_DLE_PLE_EN
            | B_AX_PKT_BUF_EN
            | B_AX_DMAC_TBL_EN
            | B_AX_PKT_IN_EN
            | B_AX_DLE_CPUIO_EN
            | B_AX_DISPATCHER_EN
            | B_AX_BBRPT_EN
            | B_AX_MAC_SEC_EN
            | B_AX_DMACREG_GCKEN,
    );
    io.set32(
        R_AX_CMAC_FUNC_EN,
        B_AX_CMAC_EN
            | B_AX_CMAC_TXEN
            | B_AX_CMAC_RXEN
            | B_AX_FORCE_CMACREG_GCKEN
            | B_AX_PHYINTF_EN
            | B_AX_CMAC_DMA_EN
            | B_AX_PTCLTOP_EN
            | B_AX_SCHEDULER_EN
            | B_AX_TMAC_EN
            | B_AX_RMAC_EN,
    );
    io.field32(R_AX_EECS_EESK_FUNC_SEL, B_AX_PINMUX_EESK_FUNC_SEL_MASK, PINMUX_EESK_FUNC_SEL_BT_LOG);
    Ok(())
}

/// Ce que demande, avant de s'allumer ou de s'éteindre, une carte dont l'efuse
/// dit le type `rfe_type` (`rtw8852b_pwr_sps_ana`).
pub fn prepare(io: &impl Access, rfe_type: u8) {
    if rfe_type == 5 {
        io.write16(R_AX_SPS_ANA_ON_CTRL2, RTL8852B_RFE_05_SPS_ANA as u16);
    }
}

/// Éteint la carte.
pub fn off(io: &impl Access) -> Result {
    for (offset, value, mask) in [
        (XTAL_SI_ANAPAR_WL, XTAL_SI_RFC2RF, XTAL_SI_RFC2RF),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_OFF_EI),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_OFF_WEI),
        (XTAL_SI_WL_RFC_S0, 0, XTAL_SI_RF00),
        (XTAL_SI_WL_RFC_S1, 0, XTAL_SI_RF10),
        (XTAL_SI_ANAPAR_WL, XTAL_SI_SRAM2RFC, XTAL_SI_SRAM2RFC),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_PON_EI),
        (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_PON_WEI),
    ] {
        io.write_analog(offset, value, mask)?;
    }
    io.set32(R_AX_SYS_PW_CTRL, B_AX_EN_WLON);
    io.clear32(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG);
    io.clear8(R_AX_SYS_FUNC_EN, B_AX_FEN_BB_GLB_RSTN | B_AX_FEN_BBRSTB);
    io.clear32(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_RFC_1P3);
    io.write_analog(XTAL_SI_ANAPAR_WL, 0, XTAL_SI_SHDN_WL)?;
    io.clear32(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_PTA_1P3);
    io.write_analog(XTAL_SI_ANAPAR_WL, 0, XTAL_SI_GND_SHDN_WL)?;

    io.set32(R_AX_SYS_PW_CTRL, B_AX_APFM_OFFMAC);
    io.wait32("power off: MAC", R_AX_SYS_PW_CTRL, (1000, 20_000), |v| v & B_AX_APFM_OFFMAC == 0)?;
    io.write32(R_AX_WLLPS_CTRL, SW_LPS_OPTION);
    io.set32(R_AX_SYS_SWR_CTRL1, B_AX_SYM_CTRL_SPS_PWMFREQ);
    io.field32(R_AX_SPS_DIG_ON_CTRL0, B_AX_REG_ZCDC_H_MASK, 3);
    io.set32(R_AX_SYS_PW_CTRL, B_AX_APFM_SWLPS);
    io.write8(R_AX_SCOREBOARD + 3, MAC_AX_NOTIFY_PWR_MAJOR as u8);
    Ok(())
}
