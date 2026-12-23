//! La FPU dans le noyau (ADR-009). Le noyau est compilé sans SSE : un code
//! noyau qui calcule en flottant (en assembleur) s'encadre de
//! [`with_floating_point`], la paire KeSaveFloatingPointState /
//! KeRestoreFloatingPointState.

use abi::fpu::FxSaveArea;
use abi::ntstatus::{
    NtStatus, STATUS_FLOAT_DIVIDE_BY_ZERO, STATUS_FLOAT_INEXACT_RESULT, STATUS_FLOAT_INVALID_OPERATION,
    STATUS_FLOAT_MULTIPLE_TRAPS, STATUS_FLOAT_OVERFLOW, STATUS_FLOAT_STACK_CHECK, STATUS_FLOAT_UNDERFLOW,
};

pub mod workload;

/// Les bits d'exception de FSW, de FCW (masquée à 1) et de MXCSR (Intel SDM
/// vol. 1, §8.1.3) : opération invalide, opérande dénormalisé, division par
/// zéro, débordement, soupassement, résultat inexact.
const INVALID: u16 = 0x01;
const DENORMAL: u16 = 0x02;
const ZERO_DIVIDE: u16 = 0x04;
const OVERFLOW: u16 = 0x08;
const UNDERFLOW: u16 = 0x10;
const PRECISION: u16 = 0x20;
const EXCEPTIONS: u16 = 0x3F;
/// FSW : l'opération invalide vient de la pile des registres (SF).
const STACK_FAULT: u16 = 0x40;

/// Le code de chaque exception x87, dans l'ordre où KiNpxHandler de ReactOS
/// les cherche.
const X87_CODES: [(u16, NtStatus); 6] = [
    (INVALID, STATUS_FLOAT_INVALID_OPERATION),
    (ZERO_DIVIDE, STATUS_FLOAT_DIVIDE_BY_ZERO),
    (DENORMAL, STATUS_FLOAT_INVALID_OPERATION),
    (OVERFLOW, STATUS_FLOAT_OVERFLOW),
    (UNDERFLOW, STATUS_FLOAT_UNDERFLOW),
    (PRECISION, STATUS_FLOAT_INEXACT_RESULT),
];

/// L'exception que reçoit le mode utilisateur pour une faute flottante.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloatingPointException {
    pub code: NtStatus,
    /// L'instruction qui a calculé.
    pub address: u32,
    parameters: [u32; 2],
    count: usize,
}

impl FloatingPointException {
    /// Les paramètres de son `EXCEPTION_RECORD`.
    pub fn parameters(&self) -> &[u32] {
        &self.parameters[..self.count]
    }
}

/// L'exception d'une faute x87 (#MF), d'après l'état `area` du thread : la
/// première, dans l'ordre de KiNpxHandler de ReactOS, que FSW signale et que
/// FCW ne masque pas ; un opérande dénormalisé y est une opération invalide.
///
/// Le processeur ne la lève qu'à l'instruction x87 suivante, en `trapped_at` :
/// son adresse est celle de l'instruction qui a calculé (FIP), ou
/// `trapped_at` si le processeur ne la donne pas (le FXSAVE de QEMU sous TCG
/// écrit 0).
///
/// # IRQL
/// Tout niveau (calcul pur).
pub fn x87_exception(area: &FxSaveArea, trapped_at: u32) -> FloatingPointException {
    let raised = area.fsw & !area.fcw & EXCEPTIONS;
    let stack_check = raised & INVALID != 0 && area.fsw & STACK_FAULT != 0;
    let code = if stack_check {
        STATUS_FLOAT_STACK_CHECK
    } else {
        // #MF needs an unmasked exception in FSW; but the state is user
        // mode's: whatever it holds must not stop the system.
        let first = X87_CODES.iter().find(|(flag, _)| raised & flag != 0);
        first.map_or(STATUS_FLOAT_INVALID_OPERATION, |&(_, code)| code)
    };
    FloatingPointException {
        code,
        address: if area.fip as u32 != 0 { area.fip as u32 } else { trapped_at },
        parameters: [0, if stack_check { area.fdp as u32 } else { 0 }],
        count: if stack_check { 2 } else { 1 },
    }
}

/// L'exception d'une faute SSE (#XM), levée par l'instruction en
/// `trapped_at` elle-même : `STATUS_FLOAT_MULTIPLE_TRAPS` pour toutes, comme
/// KiTrap13Handler de ReactOS ; MXCSR dit laquelle.
///
/// # IRQL
/// Tout niveau (calcul pur).
pub fn simd_exception(trapped_at: u32) -> FloatingPointException {
    FloatingPointException { code: STATUS_FLOAT_MULTIPLE_TRAPS, address: trapped_at, parameters: [0, 0], count: 1 }
}

/// Exécute `f` avec un état x87/SSE propre (pile x87 vide, FCW et MXCSR
/// initiaux), puis rend à l'appelant l'état qu'il avait : par exemple celui du
/// thread utilisateur dont un appel système s'exécute. Préempté pendant `f`, le
/// thread garde son état FPU, comme tout thread (`ke::sched`).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn with_floating_point<R>(f: impl FnOnce() -> R) -> R {
    let mut saved = FxSaveArea::initial();
    // SAFETY: zone locale, valide en écriture.
    unsafe { hal::fpu::save(&mut saved) };
    hal::fpu::load_initial_state();
    let result = f();
    // SAFETY: image écrite par `save` ci-dessus.
    unsafe { hal::fpu::restore(&saved) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fpu::{INITIAL_FCW, INITIAL_MXCSR};

    /// Un état x87 : exceptions `unmasked` démasquées, `fsw` ; l'instruction
    /// qui a calculé en 0x401000, son opérande en 0x402000.
    fn x87(unmasked: u16, fsw: u16) -> FxSaveArea {
        let mut area = FxSaveArea::initial();
        (area.fcw, area.fsw) = (INITIAL_FCW & !unmasked, fsw);
        (area.fip, area.fdp) = (0x40_1000, 0x40_2000);
        area
    }

    #[test]
    fn each_unmasked_x87_exception_has_its_code() {
        for (flag, code) in [
            (INVALID, 0xC000_0090),
            (DENORMAL, 0xC000_0090),
            (ZERO_DIVIDE, 0xC000_008E),
            (OVERFLOW, 0xC000_0091),
            (UNDERFLOW, 0xC000_0093),
            (PRECISION, 0xC000_008F),
        ] {
            let exception = x87_exception(&x87(flag, flag), 0x40_1010);
            assert_eq!((exception.code, exception.address), (NtStatus(code), 0x40_1000), "{flag:#x}");
            assert_eq!(exception.parameters(), [0], "{flag:#x}");
        }
    }

    #[test]
    fn a_masked_x87_exception_is_not_the_one_reported() {
        // 1/3 after a masked 0/0: FSW keeps both.
        let exception = x87_exception(&x87(PRECISION, INVALID | STACK_FAULT | PRECISION), 0);
        assert_eq!(exception.code, NtStatus(0xC000_008F));
        // An overflow is inexact too: the overflow comes first.
        let exception = x87_exception(&x87(EXCEPTIONS, OVERFLOW | PRECISION), 0);
        assert_eq!(exception.code, NtStatus(0xC000_0091));
        let exception = x87_exception(&x87(EXCEPTIONS, DENORMAL | ZERO_DIVIDE), 0);
        assert_eq!(exception.code, NtStatus(0xC000_008E));
    }

    #[test]
    fn a_stack_fault_gives_its_operand() {
        let exception = x87_exception(&x87(INVALID, INVALID | STACK_FAULT), 0x40_1010);
        assert_eq!(exception.code, NtStatus(0xC000_0092));
        assert_eq!(exception.parameters(), [0, 0x40_2000]);
    }

    #[test]
    fn without_the_address_of_the_computation_the_trap_has_it() {
        let mut area = x87(ZERO_DIVIDE, ZERO_DIVIDE);
        area.fip = 0;
        assert_eq!(x87_exception(&area, 0x40_1010).address, 0x40_1010);
    }

    #[test]
    fn a_simd_exception_is_at_its_instruction() {
        let exception = simd_exception(0x40_1010);
        assert_eq!((exception.code, exception.address), (NtStatus(0xC000_02B5), 0x40_1010));
        assert_eq!(exception.parameters(), [0]);
    }

    #[test]
    fn the_caller_gets_its_state_back_and_the_bracket_starts_clean() {
        let mut host = FxSaveArea::initial();
        // SAFETY: zone locale.
        unsafe { hal::fpu::save(&mut host) };
        hal::fpu::set_control_words(0x0F7F, 0x7F80);
        let inside = with_floating_point(|| {
            let clean = hal::fpu::control_words();
            hal::fpu::set_control_words(0x0B7F, 0x5F80);
            clean
        });
        assert_eq!(inside, (INITIAL_FCW, INITIAL_MXCSR));
        assert_eq!(hal::fpu::control_words(), (0x0F7F, 0x7F80), "the caller's state is back");
        // SAFETY: image écrite par `save`.
        unsafe { hal::fpu::restore(&host) };
    }
}
