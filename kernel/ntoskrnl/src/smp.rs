//! Les autres processeurs (ADR-029). Au bout de la phase 1, le processeur
//! de démarrage démarre ceux de la MADT (`hal::smp`), un à la fois, chacun
//! avec deux piles de `mm::kstack` (sa première pile et celle de ses doubles
//! fautes), puis vérifie que l'horloge de chacun interrompt.
//!
//! Pour l'instant, un AP démarré reste inactif (`sti; hlt`) : son horloge
//! compte ses interruptions (KPCR), sans le travail de Ke, qui n'ordonnance
//! encore que sur le processeur de démarrage. Il ne touche qu'à ses piles,
//! son KPCR, sa GDT, son TSS et son APIC : ni pool, ni espace d'adresses.

use hal::smp::Start;

/// Les interruptions d'horloge que [`start`] attend de chaque processeur.
const CLOCK_CHECK_MINIMUM: u64 = 10;

/// Le pas de cette attente, en microsecondes.
const CLOCK_CHECK_STEP_MICROSECONDS: u64 = 10_000;

/// Le temps qu'a chaque horloge pour en compter [`CLOCK_CHECK_MINIMUM`], en
/// pas de [`CLOCK_CHECK_STEP_MICROSECONDS`] : deux secondes. Il en faut dix
/// millisecondes à 1 ms, mais QEMU sans accélérateur, sur un hôte chargé,
/// fond les interruptions d'un vCPU qui attend l'hôte : 4 en 100 ms, sur les
/// trois processeurs à la fois, quand deux noyaux se compilaient à côté.
const CLOCK_CHECK_STEPS: u64 = 200;

/// Démarre les processeurs de la MADT des tables ACPI de `rsdp`, puis
/// vérifie leurs horloges. Sans MADT, sans pages sous 1 Mio pour le
/// trampoline, ou avec un seul processeur, ne fait rien. Un processeur qui
/// ne démarre pas arrête les démarrages (le dit le journal) : les autres
/// restent arrêtés.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage, une fois.
pub fn start(rsdp: u64) {
    let Some(apics) = hal::acpi::processors(rsdp) else {
        log::info!("[smp] no MADT: one processor");
        return;
    };
    let ids = apics.ids();
    let plural = if ids.len() == 1 { "" } else { "s" };
    log::info!("[smp] {} processor{plural} in the MADT", ids.len());
    if apics.ignored > 0 {
        log::warn!("[smp] {} more processors ignored: {} at most", apics.ignored, hal::pcr::MAX_PROCESSORS);
    }
    let own = hal::pcr::current().apic_id();
    if ids.iter().all(|&id| id == own) {
        return;
    }
    let Some(trampoline) = mm::trampoline_pages() else {
        log::warn!("[smp] no memory below 1 MiB for the startup trampoline: one processor");
        return;
    };
    let x2apic = hal::timer::x2apic();
    if apics.unreachable(x2apic) > 0 {
        log::warn!(
            "[smp] {} processors with an APIC ID above {:#x}, which xAPIC mode does not reach: not started",
            apics.unreachable(x2apic),
            hal::acpi::MAX_XAPIC_ID
        );
    }
    for apic_id in apics.others(own, x2apic) {
        let number = hal::pcr::active_count();
        let Some(stack) = mm::kstack::allocate() else {
            log::error!("[smp] no kernel stacks for processor {number}: the others stay stopped");
            break;
        };
        let Some(double_fault) = mm::kstack::allocate() else {
            // SAFETY: allocated just above; nothing runs on it.
            unsafe { mm::kstack::free(stack) };
            log::error!("[smp] no kernel stacks for processor {number}: the others stay stopped");
            break;
        };
        let start = Start { number, apic_id, stack_top: stack.top, double_fault_top: double_fault.top };
        // SAFETY: the trampoline pages are Mm's, below 1 MiB, for the startup
        // alone; `number` is the count of processors started; both stacks
        // are fresh and the new processor's for good; `apic_id` is a
        // processor of the MADT other than this one, waiting for INIT.
        if !unsafe { hal::smp::start_processor(trampoline, &start, processor_main) } {
            // Its stacks stay allocated: it may still start and use them.
            log::error!("[smp] processor {number} (APIC {apic_id}) did not start: the others stay stopped");
            break;
        }
    }
    check_clocks();
}

/// Vérifie que l'horloge de chaque processeur démarré interrompt : chacun en
/// reçoit au moins [`CLOCK_CHECK_MINIMUM`] en [`CLOCK_CHECK_STEPS`] pas.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions permises.
fn check_clocks() {
    let count = hal::pcr::active_count();
    let interrupts = |number| hal::pcr::processor(number).map_or(0, hal::pcr::Kpcr::clock_interrupts);
    let mut before = [0u64; hal::pcr::MAX_PROCESSORS];
    for number in 0..count {
        before[number as usize] = interrupts(number);
    }
    let counted = |before: &[u64]| {
        (0..count)
            .map(|number| interrupts(number) - before[number as usize])
            .fold((u64::MAX, 0), |(least, most), n| (least.min(n), most.max(n)))
    };
    let mut steps = 0;
    let (least, most) = loop {
        hal::timer::delay_microseconds(CLOCK_CHECK_STEP_MICROSECONDS);
        steps += 1;
        let (least, most) = counted(&before);
        if least >= CLOCK_CHECK_MINIMUM || steps == CLOCK_CHECK_STEPS {
            break (least, most);
        }
    };
    let elapsed = steps * CLOCK_CHECK_STEP_MICROSECONDS / 1000;
    if least >= CLOCK_CHECK_MINIMUM {
        log::info!(
            "[smp] {count} processors running, their clocks interrupting ({least} to {most} interrupts in {elapsed} ms)"
        );
    } else {
        log::error!("[smp] {count} processors, but a clock stopped: {least} to {most} interrupts in {elapsed} ms");
    }
}

/// L'entrée du noyau sur un processeur démarré (`hal::smp::ProcessorMain`) :
/// il le dit, puis reste inactif, son horloge interrompant.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions masquées à l'entrée.
fn processor_main(number: u32) -> ! {
    log::info!("[smp] processor {number} (APIC {}) running", hal::pcr::current().apic_id());
    loop {
        // `sti; hlt`: an interrupt between them still wakes the `hlt`.
        x86_64::instructions::interrupts::enable_and_hlt();
    }
}
