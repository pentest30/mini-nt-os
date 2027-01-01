// SPDX-License-Identifier: BSD-3-Clause
//! Les registres de la carte, et l'attente de l'un d'eux.

use core::ptr::{read_volatile, write_volatile};

use hal::timer::precise_time;

use crate::regs::*;

/// Ce que le pilote demande à la carte : ses registres, et du temps.
pub trait Registers {
    fn read8(&self, register: u32) -> u8;
    fn read16(&self, register: u32) -> u16;
    fn read32(&self, register: u32) -> u32;
    fn write8(&self, register: u32, value: u8);
    fn write16(&self, register: u32, value: u16);
    fn write32(&self, register: u32, value: u32);
    /// Laisse passer `microseconds` au moins.
    fn pause(&self, microseconds: u32);
}

/// Les registres de la vraie carte : sa barre 2, projetée.
pub struct Mmio(usize);

/// Ce que le pilote atteint de la barre 2 : la MAC, puis la bande de base.
pub const REGISTER_BYTES: usize = 0x2_0000;

impl Mmio {
    /// # Safety
    /// `base` est l'adresse où les [`REGISTER_BYTES`] premiers octets de la
    /// barre 2 de la carte sont projetés, pour toujours, sans autre pilote.
    pub unsafe fn new(base: usize) -> Self {
        Self(base)
    }

    fn at<T>(&self, register: u32) -> *mut T {
        let offset = register as usize;
        assert!(offset + size_of::<T>() <= REGISTER_BYTES && offset.is_multiple_of(align_of::<T>()));
        (self.0 + offset) as *mut T
    }
}

/// Un registre de l'accès au canal (`ACCESS_CMAC`).
pub(crate) fn is_cmac(register: u32) -> bool {
    (R_AX_CMAC_REG_START..=R_AX_CMAC_REG_END).contains(&register)
}

/// Lit un registre de l'accès au canal, dont l'horloge peut dormir : il dit
/// alors `RTW89_R32_DEAD`, et `wake` la réveille
/// (`rtw89_pci_ops_read32_cmac`).
pub(crate) fn read_cmac(read: impl Fn() -> u32, wake: impl Fn()) -> u32 {
    for _ in 0..MAC_REG_POOL_COUNT {
        let value = read();
        if value != RTW89_R32_DEAD {
            return value;
        }
        wake();
    }
    read()
}

impl Mmio {
    fn read<T>(&self, register: u32) -> T {
        // SAFETY: inside the card's registers (`at`), mapped for good (`new`).
        unsafe { read_volatile(self.at(register)) }
    }
}

impl Registers for Mmio {
    fn read8(&self, register: u32) -> u8 {
        match is_cmac(register) {
            // Ceux-là ne se lisent que par 32 bits.
            true => (self.read32(register & !3) >> (8 * (register & 3))) as u8,
            false => self.read(register),
        }
    }

    fn read16(&self, register: u32) -> u16 {
        match is_cmac(register) {
            true => (self.read32(register & !3) >> (8 * (register & 2))) as u16,
            false => self.read(register),
        }
    }

    fn read32(&self, register: u32) -> u32 {
        match is_cmac(register) {
            true => read_cmac(|| self.read(register), || self.write32(R_AX_CK_EN, B_AX_CMAC_ALLCKEN)),
            false => self.read(register),
        }
    }

    fn write8(&self, register: u32, value: u8) {
        // SAFETY: see `read`.
        unsafe { write_volatile(self.at(register), value) }
    }

    fn write16(&self, register: u32, value: u16) {
        // SAFETY: see `read`.
        unsafe { write_volatile(self.at(register), value) }
    }

    fn write32(&self, register: u32, value: u32) {
        // SAFETY: see `read`.
        unsafe { write_volatile(self.at(register), value) }
    }

    fn pause(&self, microseconds: u32) {
        let end = precise_time() + u64::from(microseconds) * 10;
        while precise_time() < end {
            core::hint::spin_loop();
        }
    }
}

/// Où la carte n'a pas fait ce qu'on attendait : l'étape, le registre, et ce
/// qu'il disait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub step: &'static str,
    pub register: u32,
    pub value: u32,
}

impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} (register {:#06x} = {:#010x})", self.step, self.register, self.value)
    }
}

pub type Result<T = ()> = core::result::Result<T, Failure>;

/// `value`, son champ `mask` remplacé par `field`.
pub fn replace(value: u32, mask: u32, field: u32) -> u32 {
    value & !mask | prepare(mask, field)
}

/// `field` à la place du champ `mask`.
pub fn prepare(mask: u32, field: u32) -> u32 {
    (field << mask.trailing_zeros()) & mask
}

/// Le champ `mask` de `value`.
pub fn extract(mask: u32, value: u32) -> u32 {
    (value & mask) >> mask.trailing_zeros()
}

/// Les écritures et les attentes que toute la séquence répète.
pub trait Access: Registers {
    fn set8(&self, register: u32, bits: u32) {
        self.write8(register, self.read8(register) | bits as u8);
    }

    fn clear8(&self, register: u32, bits: u32) {
        self.write8(register, self.read8(register) & !(bits as u8));
    }

    fn set16(&self, register: u32, bits: u32) {
        self.write16(register, self.read16(register) | bits as u16);
    }

    fn clear16(&self, register: u32, bits: u32) {
        self.write16(register, self.read16(register) & !(bits as u16));
    }

    fn set32(&self, register: u32, bits: u32) {
        self.write32(register, self.read32(register) | bits);
    }

    fn clear32(&self, register: u32, bits: u32) {
        self.write32(register, self.read32(register) & !bits);
    }

    fn field8(&self, register: u32, mask: u32, field: u32) {
        self.write8(register, replace(u32::from(self.read8(register)), mask, field) as u8);
    }

    fn field16(&self, register: u32, mask: u32, field: u32) {
        self.write16(register, replace(u32::from(self.read16(register)), mask, field) as u16);
    }

    fn field32(&self, register: u32, mask: u32, field: u32) {
        self.write32(register, replace(self.read32(register), mask, field));
    }

    /// Relit `register` toutes les `every` microsecondes, `for_us` au plus,
    /// jusqu'à ce que `done` l'accepte.
    fn wait32(
        &self,
        step: &'static str,
        register: u32,
        (every, for_us): (u32, u32),
        done: impl Fn(u32) -> bool,
    ) -> Result<u32> {
        self.wait(step, register, (every, for_us), || self.read32(register), done)
    }

    fn wait(
        &self,
        step: &'static str,
        register: u32,
        (every, for_us): (u32, u32),
        read: impl Fn() -> u32,
        done: impl Fn(u32) -> bool,
    ) -> Result<u32> {
        let mut left = for_us / every.max(1);
        loop {
            let value = read();
            if done(value) {
                return Ok(value);
            }
            if left == 0 {
                return Err(Failure { step, register, value });
            }
            left -= 1;
            self.pause(every);
        }
    }

    /// Écrit les bits `mask` du registre `offset` de la partie analogique.
    fn write_analog(&self, offset: u32, value: u32, mask: u32) -> Result {
        let command = prepare(B_AX_WL_XTAL_SI_ADDR_MASK, offset)
            | prepare(B_AX_WL_XTAL_SI_DATA_MASK, value)
            | prepare(B_AX_WL_XTAL_SI_BITMASK_MASK, mask)
            | prepare(B_AX_WL_XTAL_SI_MODE_MASK, XTAL_SI_NORMAL_WRITE)
            | B_AX_WL_XTAL_SI_CMD_POLL;
        self.command_analog(command)
    }

    /// Lit le registre `offset` de la partie analogique.
    fn read_analog(&self, offset: u32) -> Result<u32> {
        let command = prepare(B_AX_WL_XTAL_SI_ADDR_MASK, offset)
            | prepare(B_AX_WL_XTAL_SI_MODE_MASK, XTAL_SI_NORMAL_READ)
            | B_AX_WL_XTAL_SI_CMD_POLL;
        self.command_analog(command)?;
        Ok(u32::from(self.read8(R_AX_WLAN_XTAL_SI_CTRL + 1)))
    }

    fn command_analog(&self, command: u32) -> Result {
        self.write32(R_AX_WLAN_XTAL_SI_CTRL, command);
        self.wait32("analog register", R_AX_WLAN_XTAL_SI_CTRL, (50, 50_000), |v| v & B_AX_WL_XTAL_SI_CMD_POLL == 0)?;
        Ok(())
    }
}

impl<R: Registers> Access for R {}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_sleeping_register_is_woken() {
        let woken = Cell::new(0);
        let value = |after| move |woken: &Cell<u32>| if woken.get() < after { RTW89_R32_DEAD } else { 7 };
        for (after, expected, times) in [(0, 7, 0), (3, 7, 3), (1000, RTW89_R32_DEAD, MAC_REG_POOL_COUNT)] {
            woken.set(0);
            let read = value(after);
            assert_eq!(read_cmac(|| read(&woken), || woken.set(woken.get() + 1)), expected);
            assert_eq!(woken.get(), times);
        }
        assert!(is_cmac(0xC000) && is_cmac(0xFFFF) && !is_cmac(0xBFFF) && !is_cmac(0x1_0000));
    }
}
