//! Le démarrage des autres processeurs (les AP, ADR-029).
//!
//! Le processeur de démarrage (BSP) réveille chaque AP de la MADT
//! (`acpi::processors`), un à la fois, par la séquence INIT, puis deux
//! startup IPI (Intel SDM vol. 3A, 9.4.4.1). Une startup IPI fait exécuter à
//! l'AP, en mode réel, la page dont elle donne le numéro : elle doit être sous
//! 1 Mio. Mm y réserve [`TRAMPOLINE_PAGES`] pages contiguës
//! (`mm::trampoline_pages`) : le trampoline, puis la PML4, la PDPT et le PD
//! sur lesquels il passe en mode long.
//!
//! Le trampoline passe du mode réel au mode long d'un coup : sa GDT de trois
//! entrées (nulle, code 64 bits, données), PAE, CR3, EFER (LME et NXE, comme
//! le BSP), puis PE et PG ensemble, et un saut lointain dans le segment de
//! code 64 bits. Ses tables projettent à l'identité les 2 premiers Mio, où il
//! s'exécute, et reprennent la moitié haute du système : le noyau, le HHDM,
//! les piles. Il appelle alors [`ap_entry`], dans la moitié haute, sur la
//! pile de l'AP.
//!
//! [`ap_entry`] charge la GDT, le TSS et l'IDT de l'AP, les tables du
//! système, CR0 et CR4 du BSP, son état FPU, ses MSR de SYSENTER, son IRQL
//! et son APIC local (son horloge), puis le dit au BSP, qui peut alors
//! démarrer le suivant, et appelle le noyau ([`ProcessorMain`]).
//!
//! Les paramètres du trampoline sont à [`BLOCK`] dans sa page, écrits par le
//! BSP ; ceux d'[`ap_entry`] dans [`PENDING`]. Un seul AP démarre à la fois :
//! un AP qui ne répond pas arrête les démarrages (il pourrait encore lire ces
//! paramètres).

#![cfg_attr(
    all(not(target_os = "none"), not(test)),
    expect(dead_code, reason = "the startup runs on the target alone; the host tests its tables and block")
)]

#[cfg(target_os = "none")]
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Les pages du démarrage sous 1 Mio : le trampoline, la PML4, la PDPT, le PD.
pub const TRAMPOLINE_PAGES: u64 = 4;

/// Où sont les paramètres du trampoline dans sa page : après son code.
pub const BLOCK: u64 = 0xF00;

/// Les champs du bloc, en octets depuis [`BLOCK`].
mod field {
    /// La GDT du trampoline : nulle, code 64 bits, données.
    pub const GDT: u64 = 0x00;
    /// Le pseudo-descripteur de LGDT : limite (2 octets), base (4).
    pub const GDTR: u64 = 0x18;
    /// Le pointeur lointain du saut en mode long : décalage (4), sélecteur (2).
    pub const FAR_JUMP: u64 = 0x20;
    /// CR3 (la PML4 du trampoline, sous 4 Gio), CR4, EFER, CR0.
    pub const CR3: u64 = 0x28;
    pub const CR4: u64 = 0x30;
    pub const EFER: u64 = 0x38;
    pub const CR0: u64 = 0x40;
    /// Le haut de la pile de l'AP.
    pub const STACK: u64 = 0x48;
    /// L'adresse d'`ap_entry`.
    pub const ENTRY: u64 = 0x50;
    /// La fin du bloc.
    pub const END: u64 = 0x58;
}

const _: () = assert!(BLOCK + field::END <= 4096);

/// Le segment de code 64 bits (L) et le segment de données de la GDT du
/// trampoline : présents, DPL 0, base 0, limite 4 Gio.
const TRAMPOLINE_GDT: [u64; 3] = [0, 0x00AF_9A00_0000_FFFF, 0x00CF_9200_0000_FFFF];
/// Le sélecteur du segment de code 64 bits du trampoline.
const TRAMPOLINE_CODE: u64 = 0x08;

/// Une entrée de table de pages présente et modifiable ; une page de 2 Mio.
const PRESENT_WRITABLE: u64 = 0b11;
const HUGE_PAGE: u64 = 1 << 7;
/// EFER.LMA : le mode long est actif (en lecture seule).
const EFER_LMA: u64 = 1 << 10;
/// CR4.PAE, seul bit de CR4 que le trampoline met ; `ap_entry` met ceux du BSP.
const CR4_PAE: u64 = 1 << 5;
/// CR0 du trampoline : PE, ET, PG.
const TRAMPOLINE_CR0: u64 = 0x8000_0011;

/// Les commandes de l'ICR : INIT (assert, déclenchement par niveau), puis la
/// startup IPI, son vecteur étant le numéro de la page du trampoline.
#[cfg(target_os = "none")]
const ICR_INIT: u32 = 0x0000_C500;
#[cfg(target_os = "none")]
const ICR_STARTUP: u32 = 0x0000_0600;

/// Ce qu'un processeur reçoit pour démarrer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// Son numéro : celui de son KPCR, le nombre de processeurs déjà démarrés.
    pub number: u32,
    /// L'identifiant de son APIC local (MADT).
    pub apic_id: u32,
    /// Le haut de sa première pile, 16 octets alignés : celle de son thread
    /// inactif ensuite.
    pub stack_top: u64,
    /// Le haut de sa pile de double faute (IST[0] de son TSS).
    pub double_fault_top: u64,
}

/// L'entrée du noyau sur un processeur démarré : son numéro, sur sa première
/// pile, interruptions masquées, sa HAL prête (KPCR, GDT, TSS, IDT, FPU,
/// SYSENTER, IRQL à PASSIVE_LEVEL, horloge). Ne revient pas.
pub type ProcessorMain = fn(u32) -> !;

/// Les paramètres d'[`ap_entry`], pour l'AP qui démarre.
#[cfg(target_os = "none")]
struct Pending {
    number: AtomicU32,
    stack_top: AtomicU64,
    double_fault_top: AtomicU64,
    /// La PML4 du système, CR0 et CR4 du BSP.
    cr3: AtomicU64,
    cr0: AtomicU64,
    cr4: AtomicU64,
    /// Le [`ProcessorMain`] du noyau.
    main: AtomicUsize,
    /// Le numéro du dernier AP qui a lu ses paramètres ; `u32::MAX` avant.
    started: AtomicU32,
}

#[cfg(target_os = "none")]
static PENDING: Pending = Pending {
    number: AtomicU32::new(0),
    stack_top: AtomicU64::new(0),
    double_fault_top: AtomicU64::new(0),
    cr3: AtomicU64::new(0),
    cr0: AtomicU64::new(0),
    cr4: AtomicU64::new(0),
    main: AtomicUsize::new(0),
    started: AtomicU32::new(u32::MAX),
};

/// Les tables du trampoline : la PML4 (`pml4`) projette les 2 premiers Mio
/// à l'identité par la PDPT et le PD des deux pages suivantes, et reprend la
/// moitié haute de la PML4 du système (`system`, ses entrées 256 à 511).
/// `base` est l'adresse physique de la première page du démarrage.
fn fill_tables(base: u64, system: &[u64; 512], pml4: &mut [u64; 512], pdpt: &mut [u64; 512], pd: &mut [u64; 512]) {
    pml4.fill(0);
    pdpt.fill(0);
    pd.fill(0);
    pml4[0] = (base + 2 * 4096) | PRESENT_WRITABLE;
    pml4[256..].copy_from_slice(&system[256..]);
    pdpt[0] = (base + 3 * 4096) | PRESENT_WRITABLE;
    pd[0] = PRESENT_WRITABLE | HUGE_PAGE;
}

/// Le bloc des paramètres du trampoline à `base` (son adresse physique),
/// dont le code 64 bits est à `long_mode` octets du début, pour un AP qui
/// démarre sur la pile `stack_top` et appelle `entry`, `efer` étant celui du
/// BSP.
fn block(base: u64, long_mode: u64, efer: u64, stack_top: u64, entry: u64) -> [u64; (field::END / 8) as usize] {
    let mut block = [0u64; (field::END / 8) as usize];
    let mut set = |at: u64, value: u64| block[(at / 8) as usize] = value;
    for (i, &descriptor) in TRAMPOLINE_GDT.iter().enumerate() {
        set(field::GDT + 8 * i as u64, descriptor);
    }
    let limit = (TRAMPOLINE_GDT.len() * 8 - 1) as u64;
    set(field::GDTR, limit | (base + BLOCK + field::GDT) << 16);
    set(field::FAR_JUMP, (base + long_mode) | TRAMPOLINE_CODE << 32);
    set(field::CR3, base + 4096);
    set(field::CR4, CR4_PAE);
    set(field::EFER, efer & !EFER_LMA);
    set(field::CR0, TRAMPOLINE_CR0);
    set(field::STACK, stack_top);
    set(field::ENTRY, entry);
    block
}

#[cfg(target_os = "none")]
core::arch::global_asm!(
    // Real mode: CS is the page of the trampoline, IP 0. DS follows CS, so
    // the block's fields are at their offsets in the page.
    ".code16",
    ".global mino_ap_trampoline_start",
    "mino_ap_trampoline_start:",
    "cli",
    "cld",
    "mov ax, cs",
    "mov ds, ax",
    "lgdt [{gdtr}]",
    "mov eax, dword ptr [{cr4}]",
    "mov cr4, eax",
    "mov eax, dword ptr [{cr3}]",
    "mov cr3, eax",
    "mov ecx, 0xC0000080",
    "mov eax, dword ptr [{efer}]",
    "mov edx, dword ptr [{efer} + 4]",
    "wrmsr",
    "mov eax, dword ptr [{cr0}]",
    "mov cr0, eax",
    // jmp far dword ptr [far_jump]: o32, FF /5, its 16-bit address.
    ".byte 0x66, 0xFF, 0x2E",
    ".word {far_jump}",
    // Long mode, at the identity address of the page.
    ".code64",
    ".global mino_ap_trampoline_long",
    "mino_ap_trampoline_long:",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov rsp, qword ptr [rip + mino_ap_trampoline_start + {stack}]",
    "mov rax, qword ptr [rip + mino_ap_trampoline_start + {entry}]",
    "xor ebp, ebp",
    "call rax",
    "ud2",
    ".global mino_ap_trampoline_end",
    "mino_ap_trampoline_end:",
    gdtr = const BLOCK + field::GDTR,
    cr4 = const BLOCK + field::CR4,
    cr3 = const BLOCK + field::CR3,
    efer = const BLOCK + field::EFER,
    cr0 = const BLOCK + field::CR0,
    far_jump = const BLOCK + field::FAR_JUMP,
    stack = const BLOCK + field::STACK,
    entry = const BLOCK + field::ENTRY,
);

#[cfg(target_os = "none")]
unsafe extern "C" {
    static mino_ap_trampoline_start: u8;
    static mino_ap_trampoline_long: u8;
    static mino_ap_trampoline_end: u8;
}

/// Démarre le processeur `start` : écrit le trampoline et ses tables dans les
/// pages du démarrage (`base`, leur adresse physique), envoie INIT et les
/// startup IPI, et attend au plus une seconde que l'AP ait lu ses
/// paramètres. Rend `true` s'il a démarré : il exécute alors `main`. Sinon,
/// aucun autre ne doit démarrer (il pourrait encore lire les paramètres).
///
/// # Safety
/// `base` est l'adresse physique, alignée sur une page et sous 1 Mio, de
/// [`TRAMPOLINE_PAGES`] pages réservées au démarrage, que le HHDM projette ;
/// `start.number` est le nombre de processeurs démarrés ; ses piles sont
/// projetées, à lui pour toujours ; l'APIC `start.apic_id` est celui d'un
/// processeur en attente d'INIT, qui n'est pas le BSP. Le BSP appelle, sur
/// la PML4 du système.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend (sans bloquer) 10 ms au moins.
#[cfg(target_os = "none")]
pub unsafe fn start_processor(base: u64, start: &Start, main: ProcessorMain) -> bool {
    use x86_64::registers::control::{Cr0, Cr3, Cr4};
    use x86_64::registers::model_specific::Efer;

    assert!(base.is_multiple_of(4096) && base + TRAMPOLINE_PAGES * 4096 <= 0x10_0000, "trampoline at {base:#x}");
    assert_eq!(start.number, crate::pcr::active_count(), "processors start in order");
    let hhdm = crate::HHDM_OFFSET.load(Ordering::Acquire);
    let page = |index: u64| (hhdm + base + index * 4096) as *mut u8;
    let (system, _) = Cr3::read_raw();
    let system_pml4 = system.start_address().as_u64();

    // SAFETY: the trampoline's symbols are in the kernel's text, readable;
    // the four pages are the startup's, reached through the HHDM (contract),
    // and no processor runs on them (one start at a time); the system PML4 is
    // a page the HHDM reaches.
    unsafe {
        let code_start = core::ptr::addr_of!(mino_ap_trampoline_start) as u64;
        let long_mode = core::ptr::addr_of!(mino_ap_trampoline_long) as u64 - code_start;
        let length = core::ptr::addr_of!(mino_ap_trampoline_end) as u64 - code_start;
        assert!(length <= BLOCK, "the trampoline's code overlaps its block");
        core::ptr::copy_nonoverlapping(code_start as *const u8, page(0), length as usize);
        let system = &*((hhdm + system_pml4) as *const [u64; 512]);
        fill_tables(
            base,
            system,
            &mut *page(1).cast::<[u64; 512]>(),
            &mut *page(2).cast::<[u64; 512]>(),
            &mut *page(3).cast::<[u64; 512]>(),
        );
        let entry = ap_entry as *const () as u64;
        let values = block(base, long_mode, Efer::read_raw(), start.stack_top, entry);
        core::ptr::copy_nonoverlapping(values.as_ptr(), page(0).add(BLOCK as usize).cast::<u64>(), values.len());
    }
    PENDING.number.store(start.number, Ordering::Relaxed);
    PENDING.stack_top.store(start.stack_top, Ordering::Relaxed);
    PENDING.double_fault_top.store(start.double_fault_top, Ordering::Relaxed);
    PENDING.cr3.store(system_pml4, Ordering::Relaxed);
    PENDING.cr0.store(Cr0::read_raw(), Ordering::Relaxed);
    PENDING.cr4.store(Cr4::read_raw(), Ordering::Relaxed);
    PENDING.main.store(main as usize, Ordering::Release);

    let started = || PENDING.started.load(Ordering::Acquire) == start.number;
    // No TLB shootdown from its first instruction in the system's tables to
    // its announcement, which makes it one of their targets (`tlb`).
    crate::tlb::exclusive(|| {
        // SAFETY: INIT, then startup IPIs at the trampoline's page, to a
        // processor that waits for them (contract).
        unsafe {
            crate::timer::send_ipi(start.apic_id, ICR_INIT);
            crate::timer::delay_microseconds(10_000);
            for _ in 0..2 {
                crate::timer::send_ipi(start.apic_id, ICR_STARTUP | (base >> 12) as u32);
                crate::timer::delay_microseconds(200);
                if started() {
                    break;
                }
            }
        }
        for _ in 0..1000 {
            if started() {
                return true;
            }
            crate::timer::delay_microseconds(1000);
        }
        started()
    })
}

/// Host build (tests, `cargo check`): no other processor to start.
///
/// # Safety
/// None: does nothing.
#[cfg(not(target_os = "none"))]
pub unsafe fn start_processor(_base: u64, _start: &Start, _main: ProcessorMain) -> bool {
    false
}

/// Retire pour toujours le processeur courant, le numéro `number`, le dernier
/// démarré : son horloge arrêtée, il quitte les processeurs démarrés
/// ([`crate::pcr::active_count`] en compte un de moins), puis s'arrête,
/// interruptions masquées. Plus rien ne lui est demandé : ni thread, ni TLB
/// shootdown. Les traductions que garde son TLB ne servent plus qu'à son code
/// et à sa pile, qui restent projetés.
///
/// # Panics
/// Si le processeur n'est pas le dernier démarré, ou s'il est celui de
/// démarrage.
///
/// # IRQL
/// PASSIVE_LEVEL, avant que le processeur entre dans l'ordonnancement de Ke.
#[cfg(target_os = "none")]
pub fn retire(number: u32) -> ! {
    assert_eq!(crate::pcr::current_number(), number, "a processor retires itself");
    x86_64::instructions::interrupts::disable();
    crate::timer::stop_processor_clock();
    // Under the shootdown lock: those in progress get their answer (the lock
    // polls the requests), the next ones do not count this processor.
    crate::tlb::exclusive(|| crate::pcr::withdraw(number));
    crate::ipi::freeze()
}

/// Host build (tests, `cargo check`): no processor to retire.
#[cfg(not(target_os = "none"))]
pub fn retire(number: u32) -> ! {
    unreachable!("processor {number} never started")
}

/// L'entrée d'un AP dans la moitié haute, appelée par le trampoline sur sa
/// pile, interruptions masquées, sur les tables du trampoline.
#[cfg(target_os = "none")]
extern "C" fn ap_entry() -> ! {
    // `main` first: its Acquire pairs with the boot processor's Release,
    // stored after the other parameters, which the loads below then see.
    let main = PENDING.main.load(Ordering::Acquire);
    let number = PENDING.number.load(Ordering::Relaxed);
    let stack_top = PENDING.stack_top.load(Ordering::Relaxed);
    let double_fault_top = PENDING.double_fault_top.load(Ordering::Relaxed);
    let (cr3, cr0, cr4) =
        (PENDING.cr3.load(Ordering::Relaxed), PENDING.cr0.load(Ordering::Relaxed), PENDING.cr4.load(Ordering::Relaxed));
    // SAFETY: once, on this processor, which `start_processor` gave this
    // number, these stacks, the system PML4 and the boot processor's control
    // registers. The GDT, then the IDT, are loaded before the system tables,
    // which do not map the trampoline's GDT; the rest needs GS.
    unsafe {
        crate::pcr::init_processor(number);
        crate::gdt::init_processor(number, stack_top, double_fault_top);
        crate::idt::load_processor();
        crate::tlb::load_directory(cr3);
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        crate::fpu::init();
        crate::pat::init_processor();
        crate::sysenter::init_processor(stack_top);
        crate::irql::init();
        crate::timer::init_processor();
    }
    crate::pcr::set_current_apic_id(crate::timer::local_apic_id());
    crate::pcr::announce(number);
    PENDING.started.store(number, Ordering::Release);
    // SAFETY: `main` was stored by `start_processor` from a `ProcessorMain`.
    let main: ProcessorMain = unsafe { core::mem::transmute::<usize, ProcessorMain>(main) };
    main(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trampoline_tables_map_its_page_and_the_system_half() {
        let base = 0x8_0000;
        let mut system = [0u64; 512];
        system[0] = 0xDEAD_0003; // a user mapping: not copied
        system[256] = 0x1234_5003;
        system[511] = 0x5678_9003;
        let (mut pml4, mut pdpt, mut pd) = ([7u64; 512], [7u64; 512], [7u64; 512]);
        fill_tables(base, &system, &mut pml4, &mut pdpt, &mut pd);
        assert_eq!(pml4[0], 0x8_2003, "the PDPT, the third page");
        assert!(pml4[1..256].iter().all(|&e| e == 0));
        assert_eq!(&pml4[256..], &system[256..], "the kernel half");
        assert_eq!(pdpt[0], 0x8_3003, "the PD, the fourth page");
        assert!(pdpt[1..].iter().all(|&e| e == 0));
        assert_eq!(pd[0], 0x83, "2 MiB at 0, where the trampoline runs");
        assert!(pd[1..].iter().all(|&e| e == 0));
    }

    #[test]
    fn the_block_holds_what_the_trampoline_reads() {
        let base = 0x8_0000;
        let at = |block: &[u64], offset: u64| block[(offset / 8) as usize];
        let efer = 0xD01; // SCE, LME, LMA, NXE
        let b = block(base, 0x40, efer, 0xFFFF_8000_1234_0000, 0xFFFF_FFFF_8010_0000);
        assert_eq!(&b[..3], &TRAMPOLINE_GDT);
        let gdtr = at(&b, field::GDTR);
        assert_eq!((gdtr & 0xFFFF, gdtr >> 16), (23, base + BLOCK), "limit and base of the GDT");
        let far = at(&b, field::FAR_JUMP);
        assert_eq!((far & 0xFFFF_FFFF, far >> 32), (base + 0x40, 0x08), "the 64-bit code, by its selector");
        assert_eq!(at(&b, field::CR3), base + 4096, "the PML4, the second page");
        assert_eq!(at(&b, field::EFER), 0x901, "the boot processor's EFER, LMA cleared");
        assert_eq!(at(&b, field::CR4), 0x20);
        assert_eq!(at(&b, field::CR0) & 0x8000_0001, 0x8000_0001, "paging and protection at once");
        assert_eq!((at(&b, field::STACK), at(&b, field::ENTRY)), (0xFFFF_8000_1234_0000, 0xFFFF_FFFF_8010_0000));
        // The 64-bit code descriptor: present, DPL 0, code, L set, D clear.
        let code = TRAMPOLINE_GDT[1];
        assert_eq!((code >> 47 & 1, code >> 45 & 3, code >> 43 & 1, code >> 53 & 1, code >> 54 & 1), (1, 0, 1, 1, 0));
    }
}
