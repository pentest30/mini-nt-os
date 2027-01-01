// SPDX-License-Identifier: BSD-3-Clause
//! Mettre la bande de base et la radio en réception, et les accorder sur un
//! canal (`rtw8852b.c`, `rtw8852b_common.c`, `rtw8852b_rfk.c`, `phy.c`).
//!
//! Seulement la bande 2,4 GHz, des canaux de 20 MHz, les deux antennes. Le
//! calibrage de l'émission (IQK, DPK, TSSI) n'est pas fait.

use crate::efuse::Efuse;
use crate::io::{prepare, Result};
use crate::phy::{self, Chip, Phy, PATHS};
use crate::regs::*;
use crate::tables;

/// Les canaux : ceux de 20 MHz de la bande 2,4 GHz que l'Europe permet.
pub const CHANNELS: core::ops::RangeInclusive<u8> = 1..=13;

/// Les gains de réception que dit la table, pour la bande 2,4 GHz.
#[derive(Clone, Copy, Default)]
struct Gains {
    lna: [[u32; 7]; 2],
    tia: [[u32; 2]; 2],
    /// Les corrections de la force mesurée, par largeur de canal, puis par
    /// voie et sous-canal.
    offset20: [i8; 2],
    offset40: [[i8; 3]; 2],
    offset80: [[i8; 11]; 2],
}

impl Gains {
    /// `rtw89_phy_config_bb_gain_ax`.
    fn read(chip: Chip) -> Option<Self> {
        let mut gains = Self::default();
        for (word, value) in phy::select(&tables::GAINS, chip)? {
            let [kind, path, band, sort] = word.to_le_bytes();
            let Some(path) = (band == 0 && path < 2).then_some(usize::from(path)) else { continue };
            let bytes = value.to_le_bytes();
            match (sort, kind) {
                (0, 0) => gains.lna[path][..4].copy_from_slice(&bytes.map(u32::from)),
                (0, 1) => gains.lna[path][4..].copy_from_slice(&bytes.map(u32::from)[..3]),
                (0, 2) => gains.tia[path].copy_from_slice(&bytes.map(u32::from)[..2]),
                (1, _) => {
                    let signed = bytes.map(|byte| byte as i8);
                    // La largeur, puis le premier sous-canal (`RTW89_BB_RXSC_START_IDX_*`).
                    match (kind >> 4, usize::from(kind & 0xF)) {
                        (0, _) => gains.offset20[path] = signed[0],
                        (1, 0) => gains.offset40[path][0] = signed[0],
                        (1, 1) => gains.offset40[path][1..].copy_from_slice(&signed[..2]),
                        (2, 0) => gains.offset80[path][0] = signed[0],
                        (2, 1) => gains.offset80[path][1..5].copy_from_slice(&signed),
                        (2, 9) => gains.offset80[path][9..].copy_from_slice(&signed[..2]),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Some(gains)
    }
}

/// La radio en marche, et ce que l'accorder demande.
pub struct Radio {
    efuse: Efuse,
    gains: Gains,
    /// Ce que la table a mis là avant que le pilote n'y touche.
    offset_base: i32,
    signal_base: i32,
}

/// Charge les tables de la bande de base et des deux voies.
pub fn load(io: &impl Phy, chip: Chip) -> Result {
    phy::load_baseband(io, &tables::BASEBAND, chip)?;
    reset(io);
    phy::load_radio(io, 0, &tables::RADIO_A, chip)?;
    phy::load_radio(io, 1, &tables::RADIO_B, chip)
}

/// La part de la radio dans le partage de l'antenne
/// (`rtw8852bx_btc_init_cfg`) : ce que le Wi-Fi peut faire pendant que le
/// Bluetooth a l'antenne. Il ne l'a jamais (`mac::take_antenna`).
pub fn share_antenna(io: &impl Phy, chip: Chip) {
    io.set32(R_BTC_BT_COEX_MSK_TABLE, B_BTC_PRI_MASK_TX_RESP_V1);
    io.set32(R_AX_WL_PRI_MSK, B_AX_PTA_WL_PRI_MASK_BCNQ);
    for path in PATHS {
        io.radio_write(path, RR_WLSEL, RFREG_MASK, 0);
    }
    // Un type pair a une troisième antenne, pour le Bluetooth seul.
    let shared = chip.rfe_type == 0 || chip.rfe_type % 2 == 1;
    let masks = if shared { [0x5FF, 0x5FF, 0x5FF, 0x55F] } else { [0x5DF, 0x5DF, 0x5FF, 0x5FF] };
    let groups = [(0, BTC_BT_SS_GROUP), (1, BTC_BT_SS_GROUP), (0, BTC_BT_TX_GROUP), (1, BTC_BT_TX_GROUP)];
    for ((path, group), mask) in groups.into_iter().zip(masks) {
        io.radio_write(path, RR_LUTWE, RFREG_MASK, 0x20000);
        io.radio_write(path, RR_LUTWA, RFREG_MASK, group);
        io.radio_write(path, RR_LUTWD0, RFREG_MASK, mask);
        io.radio_write(path, RR_LUTWE, RFREG_MASK, 0);
    }
    io.write32(R_BTC_BREAK_TABLE, BTC_BREAK_PARAM);
    io.set32(R_AX_CSR_MODE, B_AX_BT_CNT_RST | B_AX_STATIS_BT_EN);
}

impl Radio {
    /// Met la bande de base en réception et calibre ce que recevoir demande ;
    /// les tables sont chargées ([`load`]).
    pub fn start(io: &impl Phy, chip: Chip, efuse: &Efuse) -> Result<Self> {
        let gains = Gains::read(chip).ok_or(phy::unknown(chip))?;
        // `rtw8852bx_bb_sethw`.
        io.bb_clear(R_P0_EN_SOUND_WO_NDP, B_P0_EN_SOUND_WO_NDP);
        io.bb_clear(R_P1_EN_SOUND_WO_NDP, B_P1_EN_SOUND_WO_NDP);
        for register in (R_AX_PWR_MACID_LMT_TABLE0..=R_AX_PWR_MACID_LMT_TABLE127).step_by(4) {
            io.write32(register, 0);
        }
        let offset_base = io.bb_read(R_P0_RPL1, B_P0_RPL1_BIAS_MASK) as i32;
        let signal_base = io.bb_read(R_P1_RPL1, B_P0_RPL1_BIAS_MASK) as i32;
        let radio = Self { efuse: *efuse, gains, offset_base, signal_base };
        report_status(io);
        // Aucun seuil sous lequel un signal est ignoré.
        io.bb_field(R_SEG0R_PD_V1, B_SEG0R_PD_LOWER_BOUND_MSK, 0);
        io.bb_field(R_SEG0R_PD_V1, B_SEG0R_PD_SPATIAL_REUSE_EN_MSK_V1, 0);
        io.bb_field(R_BMODE_PDTH_EN_V1, B_BMODE_PDTH_LIMIT_EN_MSK_V1, 0);
        io.bb_field(R_BMODE_PDTH_V1, B_BMODE_PDTH_LOWER_BOUND_MSK_V1, CCK_FLOOR);
        for (register, mask) in [
            (R_PATH0_P20_FOLLOW_BY_PAGCUGC_V2, B_PATH0_P20_FOLLOW_BY_PAGCUGC_EN_MSK),
            (R_PATH0_S20_FOLLOW_BY_PAGCUGC_V2, B_PATH0_S20_FOLLOW_BY_PAGCUGC_EN_MSK),
            (R_PATH1_P20_FOLLOW_BY_PAGCUGC_V2, B_PATH1_P20_FOLLOW_BY_PAGCUGC_EN_MSK),
            (R_PATH1_S20_FOLLOW_BY_PAGCUGC_V2, B_PATH1_S20_FOLLOW_BY_PAGCUGC_EN_MSK),
        ] {
            io.bb_field(register, mask, 0);
        }
        tune_crystal(io, efuse.crystal)?;
        load_calibrator(io, chip)?;
        calibrate(io);
        radio.open_antennas(io);
        Ok(radio)
    }

    /// Accorde la radio sur `channel` ([`CHANNELS`]) ; rien n'est reçu pendant
    /// ce temps (`rtw8852b_set_channel`).
    pub fn tune(&self, io: &impl Phy, channel: u8) {
        crate::mac::report_signal(io, false);
        for (reset, track) in [(R_P0_TXPW_RSTB, R_P0_TSSI_TRK), (R_P1_TXPW_RSTB, R_P1_TSSI_TRK)] {
            io.bb_field(reset, B_P0_TXPW_RSTB_MANON, 1);
            io.bb_field(track, B_P0_TSSI_TRK_EN, 1);
        }
        io.bb_field(R_ADC_FIFO, B_ADC_FIFO_RST, 0xF);
        io.pause(40);
        io.bb_field(R_RXCCA, B_RXCCA_DIS, 1);
        io.bb_field(R_PD_CTRL, B_PD_HIT_DIS, 1);
        io.bb_field(R_S0_HW_SI_DIS, B_S0_HW_SI_DIS_W_R_TRIG, 7);
        io.bb_field(R_S1_HW_SI_DIS, B_S1_HW_SI_DIS_W_R_TRIG, 7);
        io.pause(1);
        io.bb_field(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0);

        crate::mac::set_channel(io);
        self.tune_baseband(io, channel);
        tune_radio(io, channel);

        crate::mac::report_signal(io, true);
        io.bb_field(R_ADC_FIFO, B_ADC_FIFO_RST, 0);
        for (reset, track) in [(R_P0_TXPW_RSTB, R_P0_TSSI_TRK), (R_P1_TXPW_RSTB, R_P1_TSSI_TRK)] {
            io.bb_field(reset, B_P0_TXPW_RSTB_MANON, 0);
            io.bb_field(track, B_P0_TSSI_TRK_EN, 0);
        }
        io.bb_field(R_S0_HW_SI_DIS, B_S0_HW_SI_DIS_W_R_TRIG, 0);
        io.bb_field(R_S1_HW_SI_DIS, B_S1_HW_SI_DIS_W_R_TRIG, 0);
        io.bb_field(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1);
        io.bb_field(R_RXCCA, B_RXCCA_DIS, 0);
        io.bb_field(R_PD_CTRL, B_PD_HIT_DIS, 0);
    }

    /// `rtw8852bx_set_channel_bb`.
    fn tune_baseband(&self, io: &impl Phy, channel: u8) {
        let index = usize::from(channel - 1);
        io.bb_field(R_RXSCOBC, B_RXSCOBC_TH, BARKER_THRESHOLDS[index]);
        io.bb_field(R_RXSCOCCK, B_RXSCOCCK_TH, CCK_THRESHOLDS[index]);

        io.bb_field(R_PATH0_BAND_SEL_V1, B_PATH0_BAND_SEL_MSK_V1, 1);
        io.bb_field(R_PATH1_BAND_SEL_V1, B_PATH1_BAND_SEL_MSK_V1, 1);
        io.bb_field(R_FC0_BW_V1, B_FC0_BW_INV, clock_offset(channel));
        for (register, mask, value) in CCK_FILTER {
            io.bb_field(register, mask, value);
        }
        self.set_gains(io);
        self.set_signal_offset(io);
        self.set_subchannel_offsets(io);

        // 20 MHz.
        io.bb_read(R_CHBW_MOD_V1, B_ANT_RX_SEG0);
        io.bb_field(R_FC0_BW_V1, B_FC0_BW_SET, 0);
        io.bb_field(R_CHBW_MOD_V1, B_CHBW_MOD_SBW, 0);
        io.bb_field(R_CHBW_MOD_V1, B_CHBW_MOD_PRICH, 0);
        io.bb_field(R_P0_RFMODE_ORI_RX, B_P0_RFMODE_ORI_RX_ALL, 0x333);
        io.bb_field(R_P1_RFMODE_ORI_RX, B_P1_RFMODE_ORI_RX_ALL, 0x333);
        for (converter, wide) in CONVERTERS {
            io.bb_field(converter, 0x6000, 0);
            io.bb_field(wide, 0x30, 2);
        }
        io.bb_field(R_UPD_CLK_ADC, B_ENABLE_CCK, 1);
        io.bb_field(R_RXCCA, B_RXCCA_DIS, 0);
        io.bb_field(R_MAC_PIN_SEL, B_CH_IDX_SEG0, u32::from(channel));
        io.bb_field(R_PATH0_5MDET_V1, B_PATH0_5MDET_EN, 0);
        io.bb_field(R_PATH1_5MDET_V1, B_PATH1_5MDET_EN, 0);
        io.bb_field(R_ASSIGN_SBD_OPT_V1, B_ASSIGN_SBD_OPT_EN_V1, 0);
        pulse_reset(io);
    }

    /// `rtw8852bx_set_gain_error`.
    fn set_gains(&self, io: &impl Phy) {
        for path in 0..2 {
            for ((register, mask), gain) in LNA_GAINS.into_iter().zip(self.gains.lna[path]) {
                io.bb_field(register[path], mask, gain);
            }
            for ((register, mask), gain) in TIA_GAINS.into_iter().zip(self.gains.tia[path]) {
                io.bb_field(register[path], mask, gain);
            }
        }
    }

    /// Ce que l'usine a mesuré de cette carte (`rtw8852bx_set_gain_offset`).
    fn set_signal_offset(&self, io: &impl Phy) {
        if let Some(compensation) = self.efuse.compensation {
            for (register, value) in GAIN_ERRORS.into_iter().zip(compensation) {
                io.bb_field(register, 0xFF, clamp(i32::from(value) << 2));
            }
        }
        let Some(offsets) = self.efuse.offsets else { return };
        for (register, path) in SIGNAL_OFFSETS.into_iter().zip(offsets) {
            let value = (i32::from(path.ofdm) << 2) - (self.offset_base >> 2);
            io.bb_field(register, B_PATH0_R_G_OFST_MASK, clamp(value));
        }
        let ofdm = -i32::from(offsets[0].ofdm) << 4;
        io.bb_field(R_P0_RPL1, B_P0_RPL1_BIAS_MASK, clamp(ofdm + self.offset_base));
        io.bb_field(R_P1_RPL1, B_P0_RPL1_BIAS_MASK, clamp(ofdm + self.signal_base));
        let cck = (-i32::from(offsets[0].cck) << 3) + (self.offset_base >> 1);
        io.bb_field(R_RX_RPL_OFST, B_RX_RPL_OFST_CCK_MASK, cck.clamp(-64, 63) as u32);
    }

    /// `rtw8852bx_set_rxsc_rpl_comp`.
    fn set_subchannel_offsets(&self, io: &impl Phy) {
        let gains = &self.gains;
        let mean = |[a, b]: [i8; 2]| ((i32::from(a) + i32::from(b)) >> 1) as u32;
        let mean40 = |at: usize| mean(gains.offset40.map(|path| path[at]));
        let mean80 = |at: usize| mean(gains.offset80.map(|path| path[at]));
        let first = prepare(B_P0_RPL1_20_MASK, mean(gains.offset20))
            | prepare(B_P0_RPL1_40_MASK, mean40(0))
            | prepare(B_P0_RPL1_41_MASK, mean40(1));
        for register in [R_P0_RPL1, R_P1_RPL1] {
            io.bb_field(register, B_P0_RPL1_MASK, first >> B_P0_RPL1_SHIFT);
        }
        let second = prepare(B_P0_RTL2_42_MASK, mean40(2))
            | prepare(B_P0_RTL2_80_MASK, mean80(0))
            | prepare(B_P0_RTL2_81_MASK, mean80(1))
            | prepare(B_P0_RTL2_8A_MASK, mean80(10));
        let third = prepare(B_P0_RTL3_82_MASK, mean80(2))
            | prepare(B_P0_RTL3_83_MASK, mean80(3))
            | prepare(B_P0_RTL3_84_MASK, mean80(4))
            | prepare(B_P0_RTL3_89_MASK, mean80(9));
        for (registers, value) in [([R_P0_RPL2, R_P1_RPL2], second), ([R_P0_RPL3, R_P1_RPL3], third)] {
            for register in registers {
                io.bb_write(register, value);
            }
        }
    }

    /// Reçoit par les deux antennes (`rtw8852bx_bb_cfg_txrx_path`).
    fn open_antennas(&self, io: &impl Phy) {
        io.bb_field(R_CHBW_MOD_V1, B_ANT_RX_SEG0, 3);
        io.bb_field(R_FC0_BW_V1, B_ANT_RX_1RCCA_SEG0, 3);
        io.bb_field(R_FC0_BW_V1, B_ANT_RX_1RCCA_SEG1, 3);
        io.bb_field(R_RXHT_MCS_LIMIT, B_RXHT_MCS_LIMIT, 1);
        io.bb_field(R_RXVHT_MCS_LIMIT, B_RXVHT_MCS_LIMIT, 1);
        io.bb_field(R_RXHE, B_RXHE_USER_MAX, 4);
        io.bb_field(R_RXHE, B_RXHE_MAX_NSS, 1);
        io.bb_field(R_RXHE, B_RXHETB_MAX_NSS, 1);
        self.set_signal_offset(io);
        // La voie B partage son antenne avec le Bluetooth
        // (`rtw8852bx_ctrl_btg_bt_rx`).
        for (register, mask, value) in [
            (R_PATH0_BT_SHARE_V1, B_PATH0_BT_SHARE_V1, 1),
            (R_PATH0_BTG_PATH_V1, B_PATH0_BTG_PATH_V1, 0),
            (R_PATH1_G_LNA6_OP1DB_V1, B_PATH1_G_LNA6_OP1DB_V1, 0x20),
            (R_PATH1_G_TIA0_LNA6_OP1DB_V1, B_PATH1_G_TIA0_LNA6_OP1DB_V1, 0x30),
            (R_PATH1_BT_SHARE_V1, B_PATH1_BT_SHARE_V1, 1),
            (R_PATH1_BTG_PATH_V1, B_PATH1_BTG_PATH_V1, 1),
            (R_PMAC_GNT, B_PMAC_GNT_P1, 0),
            (R_CHBW_MOD_V1, B_BT_SHARE, 1),
            (R_FC0_BW_V1, B_ANT_RX_BT_SEG0, 2),
            (R_BT_DYN_DC_EST_EN_V1, B_BT_DYN_DC_EST_EN_MSK, 1),
            (R_GNT_BT_WGT_EN, B_GNT_BT_WGT_EN, 1),
        ] {
            io.bb_field(register, mask, value);
        }
        for value in [1, 3] {
            io.bb_field(R_P1_TXPW_RSTB, B_P1_TXPW_RSTB_MANON | B_P1_TXPW_RSTB_TSSI, value);
        }
        io.bb_field(R_P0_RFMODE, B_P0_RFMODE_ORI_TXRX_FTM_TX, 0x123_3312);
        io.bb_field(R_P0_RFMODE_FTM_RX, B_P0_RFMODE_FTM_RX, 0x333);
        io.bb_field(R_P1_RFMODE, B_P1_RFMODE_ORI_TXRX_FTM_TX, 0x123_3312);
        io.bb_field(R_P1_RFMODE_FTM_RX, B_P1_RFMODE_FTM_RX, 0x333);
        io.bb_field(R_RXHT_MCS_LIMIT, B_RXHT_MCS_LIMIT, 1);
        io.bb_field(R_RXVHT_MCS_LIMIT, B_RXVHT_MCS_LIMIT, 1);
        io.bb_field(R_RXHE, B_RXHE_MAX_NSS, 1);
        io.bb_field(R_RXHE, B_RXHETB_MAX_NSS, 1);
        io.bb_field(R_MAC_SEL, B_MAC_SEL_MOD, 0);
    }
}

/// Dans un octet signé, tel qu'un champ le prend.
fn clamp(value: i32) -> u32 {
    value.clamp(i32::from(i8::MIN), i32::from(i8::MAX)) as u32
}

/// Les registres de chaque gain, par voie, et son champ
/// (`bb_gain_lna`, `bb_gain_tia`).
const LNA_GAINS: [([u32; 2], u32); 7] = [
    ([0x4678, 0x475C], 0x00FF_0000),
    ([0x4678, 0x475C], 0xFF00_0000),
    ([0x467C, 0x4760], 0x0000_00FF),
    ([0x467C, 0x4760], 0x0000_FF00),
    ([0x467C, 0x4760], 0x00FF_0000),
    ([0x467C, 0x4760], 0xFF00_0000),
    ([0x4680, 0x4764], 0x0000_00FF),
];
const TIA_GAINS: [([u32; 2], u32); 2] = [([0x4680, 0x4764], 0x00FF_0000), ([0x4680, 0x4764], 0xFF00_0000)];
/// `gain_err_addr`, `rssi_ofst_addr`.
const GAIN_ERRORS: [u32; 2] = [R_P0_AGC_RSVD, R_P1_AGC_RSVD];
const SIGNAL_OFFSETS: [u32; 2] = [R_PATH0_G_TIA1_LNA6_OP1DB_V1, R_PATH1_G_TIA1_LNA6_OP1DB_V1];
/// Les convertisseurs de chaque voie (`rtw8852b_bw_setting`).
const CONVERTERS: [(u32, u32); 2] = [(0xC0EC, 0xC0E4), (0xC1EC, 0xC1E4)];

/// `rtw8852bx_sco_barker_threshold`, `rtw8852bx_sco_cck_threshold`.
const BARKER_THRESHOLDS: [u32; 13] = [
    0x1CFEA, 0x1D0E1, 0x1D1D7, 0x1D2CD, 0x1D3C3, 0x1D4B9, 0x1D5B0, 0x1D6A6, 0x1D79C, 0x1D892, 0x1D988, 0x1DA7F, 0x1DB75,
];
const CCK_THRESHOLDS: [u32; 13] = [
    0x27DE3, 0x27F35, 0x28088, 0x281DA, 0x2832D, 0x2847F, 0x285D2, 0x28724, 0x28877, 0x289C9, 0x28B1C, 0x28C6E, 0x28DC1,
];
const CCK_FILTER: [(u32, u32, u32); 8] = [
    (R_TXFIR0, B_TXFIR_C01, 0x3D_23FF),
    (R_TXFIR2, B_TXFIR_C23, 0x29_B354),
    (R_TXFIR4, B_TXFIR_C45, 0x0F_C1C8),
    (R_TXFIR6, B_TXFIR_C67, 0xFD_B053),
    (R_TXFIR8, B_TXFIR_C89, 0xF8_6F9A),
    (R_TXFIRA, B_TXFIR_CAB, 0xFA_EF92),
    (R_TXFIRC, B_TXFIR_CCD, 0xFE_5FCC),
    (R_TXFIRE, B_TXFIR_CEF, 0xFF_DFF5),
];
/// Le seuil de détection de la modulation CCK quand aucun réseau n'est rejoint
/// (`rtw89_phy_dig_dyn_pd_th`) ; fermé, il ne compte pas.
const CCK_FLOOR: u32 = (-18i32 - 110) as u32;

/// `rtw8852bx_sco_mapping`.
fn clock_offset(channel: u8) -> u32 {
    match channel {
        1 => 109,
        2..=6 => 108,
        7..=10 => 107,
        _ => 106,
    }
}

/// `rtw8852b_bb_reset`.
fn reset(io: &impl Phy) {
    let held = [
        (R_P0_TXPW_RSTB, B_P0_TXPW_RSTB_MANON),
        (R_P0_TSSI_TRK, B_P0_TSSI_TRK_EN),
        (R_P1_TXPW_RSTB, B_P1_TXPW_RSTB_MANON),
        (R_P1_TSSI_TRK, B_P1_TSSI_TRK_EN),
    ];
    for (register, bit) in held {
        io.bb_set(register, bit);
    }
    pulse_reset(io);
    for (register, bit) in held {
        io.bb_clear(register, bit);
    }
}

/// `rtw8852bx_bb_reset_all`.
fn pulse_reset(io: &impl Phy) {
    io.bb_field(R_S0_HW_SI_DIS, B_S0_HW_SI_DIS_W_R_TRIG, 7);
    io.bb_field(R_S1_HW_SI_DIS, B_S1_HW_SI_DIS_W_R_TRIG, 7);
    io.pause(1);
    io.bb_field(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1);
    io.bb_field(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0);
    io.bb_field(R_S0_HW_SI_DIS, B_S0_HW_SI_DIS_W_R_TRIG, 0);
    io.bb_field(R_S1_HW_SI_DIS, B_S1_HW_SI_DIS_W_R_TRIG, 0);
    io.bb_field(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1);
}

/// Ce que dit le compte rendu de chaque genre de trame
/// (`rtw89_physts_parsing_init`) ; rien des trames manquées.
fn report_status(io: &impl Phy) {
    const RESERVED: u32 = 9;
    const CCK: u32 = 11;
    const VHT: u32 = 14;
    const HE: u32 = 15;
    io.bb_set(R_PLCP_HISTOGRAM, B_STS_DIS_TRIG_BY_FAIL);
    io.bb_set(R_PLCP_HISTOGRAM, B_STS_DIS_TRIG_BY_BRK);
    let add = |kind: u32, element: u32| {
        // Le genre 9 n'a pas de registre.
        let register = R_PHY_STS_BITMAP_ADDR_START + (kind - u32::from(kind > RESERVED)) * 4;
        io.bb_set(register, 1 << element);
    };
    for kind in 0..=HE {
        if kind >= CCK {
            add(kind, 9);
        }
        if !matches!(kind, 4..=7 | RESERVED..=CCK) {
            add(kind, 24);
        }
    }
    add(VHT, 13);
    add(HE, 13);
    add(CCK, 1);
}

/// Règle l'oscillateur comme l'usine l'a mesuré (`rtw89_phy_cfo_init`).
fn tune_crystal(io: &impl Phy, crystal: u8) -> Result {
    let capacity = u32::from(crystal) & B_AX_XTAL_SC_MASK;
    io.write_analog(XTAL_SI_XTAL_SC_XO, capacity, XTAL_SC_XO_MASK)?;
    io.write_analog(XTAL_SI_XTAL_SC_XI, capacity, XTAL_SC_XI_MASK)?;
    io.read_analog(XTAL_SI_XTAL_SC_XO)?;
    io.read_analog(XTAL_SI_XTAL_SC_XI)?;
    io.bb_field(R_DCFO_OPT, B_DCFO_OPT_EN, 1);
    io.bb_field(R_DCFO_WEIGHT, B_DCFO_WEIGHT_MSK, 8);
    io.field32(R_AX_PWR_UL_CTRL2, B_AX_PWR_UL_CFO_MASK, 6);
    Ok(())
}

/// Un registre du moteur de calibrage, qui se relit une fois prêt
/// (`rtw89_phy_nctl_poll`).
const CALIBRATOR_STATE: u32 = 0x8080;

/// Le moteur de calibrage et sa table (`rtw89_phy_init_rf_nctl`).
fn load_calibrator(io: &impl Phy, chip: Chip) -> Result {
    io.bb_set(R_IOQ_IQK_DPK, 3);
    io.bb_set(R_GNT_BT_WGT_EN, 1);
    io.bb_set(R_P0_PATH_RST, 0x0800_0000);
    io.bb_set(R_P1_PATH_RST, 0x0800_0000);
    io.bb_set(R_IOQ_IQK_DPK, 2);
    let poll = || {
        io.bb_write(CALIBRATOR_STATE, 4);
        io.pause(1);
        io.bb_read(CALIBRATOR_STATE, u32::MAX)
    };
    io.bb_write(R_NCTL_CFG, 8);
    io.wait("radio: calibration engine", CALIBRATOR_STATE, (10, 1000), poll, |v| v == 4)?;
    phy::load_baseband(io, &tables::CALIBRATOR, chip)
}

/// Ce que la réception demande de calibrage (`rtw8852b_rfk_init`). Comme
/// rtw89, une mesure qui ne finit pas laisse la radio moins juste, pas muette.
fn calibrate(io: &impl Phy) {
    if io.bb_read(R_DPD_BF, B_DPD_BF_OFDM) + io.bb_read(R_DPD_BF, B_DPD_BF_SCA) >= 44 {
        for path in PATHS {
            io.bb_field(R_DPD_CH0A + (path << 8), B_DPD_CFG, 0x7F_7F7F);
        }
    }
    for path in PATHS {
        calibrate_filter(io, path);
    }
    calibrate_converters(io);
    for path in PATHS {
        // Cinq millisecondes au plus que la voie cesse d'émettre.
        let sending = || io.radio_read(path, RR_MOD, RR_MOD_MASK).unwrap_or(u32::MAX);
        let _ = io.wait("radio: still sending", RR_MOD, (2, 5000), sending, |mode| mode != 2);
    }
    for path in PATHS {
        remove_receive_offset(io, path);
    }
}

fn save(io: &impl Phy, path: u32, register: u32) -> u32 {
    io.radio_read(path, register, RFREG_MASK).unwrap_or(0)
}

/// Le filtre de la voie (`_rck`).
fn calibrate_filter(io: &impl Phy, path: u32) {
    let saved = save(io, path, RR_RSV1);
    io.radio_write(path, RR_RSV1, RR_RSV1_RST, 0);
    io.radio_write(path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX);
    io.radio_write(path, RR_RCKC, RFREG_MASK, 0x00240);
    let done = || io.radio_read(path, RR_RCKS, 1 << 3).unwrap_or(0);
    let _ = io.wait("radio: filter", RR_RCKS, (2, 30), done, |v| v != 0);
    let measured = io.radio_read(path, RR_RCKC, RR_RCKC_CA).unwrap_or(0);
    io.radio_write(path, RR_RCKC, RFREG_MASK, measured);
    io.radio_write(path, RR_RSV1, RFREG_MASK, saved);
}

/// Le décalage continu de la réception (`_rx_dck`).
fn remove_receive_offset(io: &impl Phy, path: u32) {
    let saved = save(io, path, RR_RSV1);
    let fine = io.radio_read(path, RR_DCK, RR_DCK_FINE).unwrap_or(0);
    io.radio_write(path, RR_RSV1, RR_RSV1_RST, 0);
    io.radio_write(path, RR_DCK, RR_DCK_FINE, 0);
    io.radio_write(path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX);
    io.radio_write(path, RR_DCK1, RR_DCK1_CLR, 0);
    io.radio_write(path, RR_DCK, RR_DCK_LV, 0);
    io.radio_write(path, RR_DCK, RR_DCK_LV, 1);
    io.pause(1000);
    io.radio_write(path, RR_DCK, RR_DCK_FINE, fine);
    io.radio_write(path, RR_RSV1, RFREG_MASK, saved);
}

/// Les convertisseurs des deux voies (`_dac_cal`).
fn calibrate_converters(io: &impl Phy) {
    let modes = PATHS.map(|path| save(io, path, RR_MOD));
    io.write32(R_AX_PHYREG_SET, 0xF);
    io.run(&tables::AFE_INIT);

    // La référence (`_drck`).
    io.bb_field(R_DRCK_V1, B_DRCK_V1_KICK, 1);
    let _ = io.bb_wait("radio: reference", R_DRCK_RS, B_DRCK_RS_DONE, MEASURE);
    io.bb_field(R_DRCK_V1, B_DRCK_V1_KICK, 0);
    io.bb_field(R_DRCK_FH, B_DRCK_LAT, 1);
    io.pause(1);
    io.bb_field(R_DRCK_FH, B_DRCK_LAT, 0);
    let reference = io.bb_read(R_DRCK_RS, B_DRCK_RS_LPS);
    io.bb_field(R_DRCK_V1, B_DRCK_V1_SEL, 0);
    io.bb_field(R_DRCK_V1, B_DRCK_V1_CV, reference);

    for path in PATHS {
        io.radio_write(path, RR_RSV1, RR_RSV1_RST, 0);
    }
    for path in PATHS {
        io.radio_write(path, RR_MOD, RFREG_MASK, 0x337E1);
    }
    for converter in &ANALOG_TO_DIGITAL {
        converter.calibrate(io);
    }
    let measured = ANALOG_TO_DIGITAL.each_ref().map(|converter| converter.measured(io));
    for (converter, measured) in ANALOG_TO_DIGITAL.iter().zip(measured) {
        converter.apply(io, measured);
    }
    for path in PATHS {
        io.radio_write(path, RR_MODOPT, RFREG_MASK, 0);
    }
    calibrate_digital_to_analog(io);
    for (path, mode) in PATHS.into_iter().zip(modes) {
        io.radio_write(path, RR_MOD, RFREG_MASK, mode);
    }
    for path in PATHS {
        io.radio_write(path, RR_RSV1, RR_RSV1_RST, 1);
    }
}

/// Toutes les microsecondes, dix millisecondes au plus.
const MEASURE: (u32, u32) = (1, 10_000);

/// Le convertisseur de réception d'une voie, et ses registres (`_addck`).
struct Converter {
    debug: (u32, u32),
    sample: u32,
    control: u32,
    trigger: u32,
    start: u32,
    manual: u32,
    result: u32,
    values: u32,
}

const ANALOG_TO_DIGITAL: [Converter; 2] = [
    Converter {
        debug: (R_P0_NRBW, B_P0_NRBW_DBG),
        sample: R_PATH0_SAMPL_DLY_T_V1,
        control: R_ADDCK0,
        trigger: B_ADDCK0_TRG,
        start: B_ADDCK0,
        manual: B_ADDCK0_MAN,
        result: R_ADDCKR0,
        values: R_ADDCK0D,
    },
    Converter {
        debug: (R_P1_DBGMOD, B_P1_DBGMOD_ON),
        sample: R_PATH1_SAMPL_DLY_T_V1,
        control: R_ADDCK1,
        trigger: B_ADDCK1_TRG,
        start: B_ADDCK1,
        manual: B_ADDCK1_MAN,
        result: R_ADDCKR1,
        values: R_ADDCK1D,
    },
];

impl Converter {
    fn calibrate(&self, io: &impl Phy) {
        if self.control == R_ADDCK0 {
            io.bb_field(R_ADDCK0, B_ADDCK0_MAN, 0);
            io.bb_field(R_PATH1_SAMPL_DLY_T_V1, 0x30, 0);
        }
        io.bb_field(self.debug.0, self.debug.1, 1);
        io.bb_field(R_ANAPAR, B_ANAPAR_ADCCLK, 0);
        io.bb_field(R_ANAPAR, B_ANAPAR_FLTRST, 0);
        io.bb_field(R_ANAPAR, B_ANAPAR_FLTRST, 1);
        io.bb_field(R_ANAPAR_PW15, B_ANAPAR_PW15_H, 0xF);
        io.bb_field(R_ANAPAR, B_ANAPAR_EN, 0);
        io.bb_field(self.sample, 1 << 1, 1);
        io.bb_field(R_ANAPAR_PW15, B_ANAPAR_PW15_H, 3);
        io.bb_field(self.control, self.trigger, 1);
        io.bb_field(self.control, self.trigger, 0);
        io.pause(1);
        io.bb_field(self.control, self.start, 1);
        let _ = io.bb_wait("radio: receive converter", self.result, 1, MEASURE);
        io.bb_field(self.sample, 1 << 1, 0);
        io.bb_field(R_ANAPAR, B_ANAPAR_EN, 1);
        io.bb_field(R_ANAPAR_PW15, B_ANAPAR_PW15_H, 0xC);
        io.bb_field(R_ANAPAR, B_ANAPAR_ADCCLK, 1);
        io.bb_field(self.debug.0, self.debug.1, 0);
    }

    /// `_addck_backup`.
    fn measured(&self, io: &impl Phy) -> [u32; 2] {
        io.bb_field(self.control, self.start, 0);
        [io.bb_read(self.result, B_ADDCKR0_A0), io.bb_read(self.result, B_ADDCKR0_A1)]
    }

    /// `_addck_reload`.
    fn apply(&self, io: &impl Phy, [first, second]: [u32; 2]) {
        io.bb_field(self.values, B_ADDCK0D_VAL, first);
        io.bb_field(self.control, B_ADDCK0_VAL, second >> 6);
        io.bb_field(self.values, B_ADDCK0D_VAL2, second & 0x3F);
        io.bb_field(self.control, self.manual, 3);
    }
}

/// Les convertisseurs d'émission (`_dack_s0`, `_dack_s1`), dont dépend aussi
/// l'horloge de la réception.
fn calibrate_digital_to_analog(io: &impl Phy) {
    let both = |first: (u32, u32), second: (u32, u32)| {
        u32::from(io.bb_read(first.0, first.1) != 0 && io.bb_read(second.0, second.1) != 0)
    };
    // rtw89 se contente, pour la voie B, de l'une des deux mesures.
    let either = |first: (u32, u32), second: (u32, u32)| {
        u32::from(io.bb_read(first.0, first.1) != 0 || io.bb_read(second.0, second.1) != 0)
    };
    let finish = |register, done: &dyn Fn() -> u32| {
        let _ = io.wait("radio: send converter", register, MEASURE, done, |v| v != 0);
    };
    // rtw89 relit les seize mesures, pour les rendre après une veille : elles
    // se choisissent une à une, et la dernière reste choisie.
    let last_measure = |selectors: [(u32, u32); 2]| {
        for measure in 0..16 {
            for (register, mask) in selectors {
                io.bb_field(register, mask, measure);
            }
        }
    };
    io.run(&tables::DACK_S0_1);
    finish(R_DACK_S0P0, &|| both((R_DACK_S0P0, B_DACK_S0P0_OK), (R_DACK_S0P1, B_DACK_S0P1_OK)));
    io.run(&tables::DACK_S0_2);
    finish(R_DACK_S0P2, &|| both((R_DACK_S0P2, B_DACK_S0P2_OK), (R_DACK_S0P3, B_DACK_S0P3_OK)));
    io.run(&tables::DACK_S0_3);
    io.bb_field(R_P0_NRBW, B_P0_NRBW_DBG, 1);
    last_measure([(R_DCOF0, B_DCOF0_V), (R_DCOF8, B_DCOF8_V)]);
    io.bb_field(R_P0_NRBW, B_P0_NRBW_DBG, 0);

    io.run(&tables::DACK_S1_1);
    finish(R_DACK_S1P0, &|| either((R_DACK_S1P0, B_DACK_S1P0_OK), (R_DACK_S1P1, B_DACK_S1P1_OK)));
    io.run(&tables::DACK_S1_2);
    finish(R_DACK10S, &|| either((R_DACK10S, B_DACK_S1P2_OK), (R_DACK11S, B_DACK_S1P3_OK)));
    io.run(&tables::DACK_S1_3);
    io.bb_field(R_P1_DBGMOD, B_P1_DBGMOD_ON, 1);
    last_measure([(R_DACK10, B_DACK10), (R_DACK11, B_DACK11)]);
    io.bb_field(R_P1_DBGMOD, B_P1_DBGMOD_ON, 0);
}

/// Le registre du canal, et le même sans le bus (`RR_CFGCH`, `RR_CFGCH_V1`).
const CHANNEL_REGISTERS: [u32; 2] = [RR_CFGCH, RR_CFGCH_V1];

/// `rtw8852b_set_channel_rf` : 2,4 GHz, 20 MHz.
fn tune_radio(io: &impl Phy, channel: u8) {
    let unused = RR_CFGCH_POW_LCK | RR_CFGCH_TRX_AH | RR_CFGCH_BCN;
    for register in CHANNEL_REGISTERS {
        for path in PATHS {
            let kept = save(io, path, register) & !(RR_CFGCH_BAND1 | RR_CFGCH_BAND0 | RR_CFGCH_CH | unused);
            let value = kept | prepare(RR_CFGCH_CH, u32::from(channel)) | RR_CFGCH_BW2;
            // La voie A tient l'oscillateur des deux.
            if path == 0 && register == RR_CFGCH {
                lock(io, value);
            } else {
                io.radio_write(path, register, RFREG_MASK, value);
            }
            io.radio_write(path, RR_LCKST, RR_LCKST_BIN, 0);
            io.radio_write(path, RR_LCKST, RR_LCKST_BIN, 1);
        }
    }
    for register in CHANNEL_REGISTERS {
        for path in PATHS {
            let kept = save(io, path, register) & !(RR_CFGCH_BW | unused);
            let value = kept | prepare(RR_CFGCH_BW, CFGCH_BW_20M) | RR_CFGCH_BW2;
            io.radio_write(path, register, RFREG_MASK, value);
        }
    }
    for path in PATHS {
        io.radio_write(path, RR_LUTWE2, RR_LUTWE2_RTXBW, 1);
        io.radio_write(path, RR_LUTWA, RR_LUTWA_M2, 0x12);
        io.radio_write(path, RR_LUTWD0, RR_LUTWD0_LB, 0x1B);
        io.radio_write(path, RR_LUTWE2, RR_LUTWE2_RTXBW, 0);
    }
}

/// Accorde l'oscillateur, et vérifie qu'il s'est accroché (`_set_ch`,
/// `_lck_check`).
fn lock(io: &impl Phy, channel: u32) {
    if !settle(io, channel) {
        return;
    }
    let locked = || io.radio_read(0, RR_SYNFB, RR_SYNFB_LK) != Some(0);
    if !locked() {
        io.radio_write(0, RR_MMD, RR_MMD_RST_EN, 1);
        io.radio_write(0, RR_MMD, RR_MMD_RST_SYN, 0);
        io.radio_write(0, RR_MMD, RR_MMD_RST_SYN, 1);
        io.radio_write(0, RR_MMD, RR_MMD_RST_EN, 0);
    }
    io.pause(10);
    if !locked() {
        retry(io);
    }
    if !locked() {
        for register in [RR_POW, RR_SX] {
            let value = save(io, 0, register);
            io.radio_write(0, register, RFREG_MASK, value);
        }
        io.radio_write(0, RR_SYNLUT, RR_SYNLUT_MOD, 1);
        io.radio_write(0, RR_POW, RR_POW_SYN, 0);
        io.radio_write(0, RR_POW, RR_POW_SYN, 3);
        io.radio_write(0, RR_SYNLUT, RR_SYNLUT_MOD, 0);
        retry(io);
    }
}

fn retry(io: &impl Phy) {
    io.radio_write(0, RR_LCK_TRG, RR_LCK_TRGSEL, 1);
    let channel = save(io, 0, RR_CFGCH);
    settle(io, channel);
    io.radio_write(0, RR_LCK_TRG, RR_LCK_TRGSEL, 0);
}

/// `_set_s0_arfc18` : vrai si l'oscillateur a fini à temps.
fn settle(io: &impl Phy, channel: u32) -> bool {
    let saved = save(io, 0, RR_LDO);
    io.radio_write(0, RR_LDO, RR_LDO_SEL, 1);
    io.radio_write(0, RR_CFGCH, RFREG_MASK, channel);
    let busy = || io.radio_read(0, RR_LPF, RR_LPF_BUSY).unwrap_or(1);
    let settled = io.wait("radio: oscillator", RR_LPF, (1, 1000), busy, |v| v == 0).is_ok();
    io.radio_write(0, RR_LDO, RFREG_MASK, saved);
    settled
}
