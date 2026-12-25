//! C3 — APIC timer: detect, calibrate via PIT, then one interrupt at a time.
//!
//! Calibration procedure:
//!   1. Software-enable local APIC (SVR bit 8 + spurious vector 0xFF).
//!   2. Set APIC timer divisor = 16, and let it count down from its maximum.
//!   3. Measure the APIC timer's and the time-stamp counter's rates against
//!      the PIT's channel 2 ([`calibrate`]): windows of 25 ms, each between
//!      two readings of the three clocks at once.
//!   4. Set the APIC timer to one-shot mode and arm the first interrupt.
//!   5. Enable interrupts — ISR at vector [`CLOCK_VECTOR`] calls `tick()`,
//!      arms the next interrupt ([`arm_clock`]), then EOI.
//!
//! The rates come from the readings alone, not from the moment the PIT's
//! count runs out: the host of a virtual machine may stop its processor
//! for milliseconds at any time, while every clock of the machine keeps
//! counting the host's time. Ending a 10 ms window when the processor saw
//! the PIT's terminal count measured such a stop too: under TCG on a
//! Windows host, the APIC timer came out up to 64 % fast and the TSC 63 %,
//! even with the host at rest (docs/compat/m8-timers.md); GetTickCount ran
//! that much slower.
//!
//! Timers have a resolution of 1 ms from the start (ADR-028), as on XP once a
//! program has called `timeBeginPeriod(1)`. The pinned ReactOS's winmm
//! (Wine's) never asks the kernel: its timeBeginPeriod returns without a
//! system call, and no DLL of the pinned userland calls NtSetTimerResolution.
//! The clock does not interrupt 1,000 times per second for that: the boot
//! processor's timer is armed for the earlier of the next scheduler tick and
//! the first timer due before it (`clock`), so 100 times per second at rest.
//! Ke charges the quantum by 10 ms ticks ([`TICK_INTERVAL_MS`]), which `tick`
//! counts from the time.
//!
//! The same 10 ms of PIT also calibrate the time-stamp counter, which gives
//! the performance counter ([`performance_counter`],
//! KeQueryPerformanceCounter).
//!
//! Each clock interrupt sets the interrupt time ([`interrupt_time`], in
//! 100 ns) to the time the time-stamp counter has counted since the
//! calibration (ADR-026): an interrupt that the IRQL masked for a while, or
//! that the host of a virtual machine delivered late, costs no time. A
//! Windows 11 host that throttles QEMU's timer resolution delivers one every
//! 15.6 ms instead of 10: counted by interrupts, the clock ran at 51 to 64 %
//! of the time-stamp counter's in `smoke` (docs/compat/m8-direct3d.md).
//!
//! The interrupt time is that of the last interrupt: up to 10 ms old when no
//! timer comes due. `get_tick_count()`, KUSER_SHARED_DATA and the system time
//! show it, as on XP, whose clock advances by 10 to 15.6 ms: they feed
//! `kernel32!GetTickCount` and `winmm!timeGetTime` (before a
//! `timeBeginPeriod`, after which Wine's winmm reads the performance counter).
//! A deadline is computed from [`precise_time`], the time-stamp counter's.
//!
//! Without a rate for the time-stamp counter (neither the PIT nor CPUID gave
//! one), the clock stays periodic, at 1 ms, and each interrupt adds 1 ms.
//!
//! The other processors' APIC timers interrupt at each scheduler tick
//! ([`init_processor`], ADR-029), for the quantum. Only the boot processor's
//! interrupt advances the interrupt time and runs Ke's timers: another
//! processor that inserts a timer due before its target asks it to arm its
//! clock again ([`timer_due`], `ipi`).
//!
//! Real machines differ from QEMU in two ways handled here. Recent chipsets
//! may clock-gate the PIT, which then never counts: the rates then come from
//! the core crystal clock that CPUID leaf 0x15 gives ([`crystal_rates`]).
//! And the firmware may leave the local APIC in x2APIC mode, where its
//! registers are MSRs ([`x2apic_msr`]) and the MMIO page answers nothing.
//!
//! WI7e Ch.3 "Clock Intervals and Timer Resolution"

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use x86_64::instructions::port::Port;

use crate::clock::{self, NextInterrupt};

// ── Tick interval ─────────────────────────────────────────────────────────────

/// The scheduler's tick, in milliseconds (XP's default clock interval): Ke
/// charges the quantum and counts starvation in these, whatever the timers
/// that interrupt between two of them, as NT counts the quantum in
/// KeMaximumIncrement periods. [`tick`] says how many of them an interrupt
/// completes.
pub const TICK_INTERVAL_MS: u64 = 10;

/// The resolution of timers and waits, in milliseconds (ADR-028): one expires
/// at most this long after its deadline (`clock::SPACING`), the processor
/// and the host permitting.
pub const CLOCK_RESOLUTION_MS: u64 = 1;

/// [`CLOCK_RESOLUTION_MS`] in 100 ns units: the current resolution that
/// NtQueryTimerResolution and NtSetTimerResolution give.
pub const CLOCK_RESOLUTION: u32 = CLOCK_RESOLUTION_MS as u32 * 10_000;

/// The longest clock interval, in 100 ns units (NT's KeMaximumIncrement,
/// which `NtQuerySystemInformation` gives as the timer resolution, and
/// NtQueryTimerResolution as the coarsest).
pub const MAXIMUM_INCREMENT: u32 = 150_000;
/// The shortest clock interval, in 100 ns units (NT's KeMinimumIncrement,
/// which NtQueryTimerResolution gives as the finest): 1 ms.
pub const MINIMUM_INCREMENT: u32 = 10_000;

// ── APIC MMIO ─────────────────────────────────────────────────────────────────

/// xAPIC MMIO physical base — architectural default.
const APIC_PHYS: u64 = 0xFEE0_0000;

/// Virtual address of APIC register `offset`: through the HHDM once the
/// kernel has set it, through the identity map before (early `init`).
#[inline]
pub(crate) fn apic_reg(offset: u64) -> u64 {
    crate::HHDM_OFFSET.load(core::sync::atomic::Ordering::Relaxed) + APIC_PHYS + offset
}

/// IA32_APIC_BASE: the local APIC's base and mode.
const IA32_APIC_BASE: u32 = 0x1B;
/// IA32_APIC_BASE bit 10 (EXTD): the local APIC is in x2APIC mode.
const APIC_BASE_X2APIC: u64 = 1 << 10;
/// IA32_APIC_BASE bit 11 (EN): the local APIC is enabled.
const APIC_BASE_ENABLE: u64 = 1 << 11;

/// Whether the firmware left the local APIC in x2APIC mode: its registers are
/// then MSRs. Set once by [`init`], before the first access.
static X2APIC: AtomicBool = AtomicBool::new(false);

/// The MSR of x2APIC register `offset`: 0x800 plus the xAPIC MMIO offset
/// divided by 16 (Intel SDM vol. 3A, 11.12.1.2).
const fn x2apic_msr(offset: u64) -> u32 {
    0x800 + (offset >> 4) as u32
}

const APIC_ID: u64 = 0x020; // Local APIC ID
pub(crate) const APIC_EOI: u64 = 0x0B0; // End Of Interrupt
#[cfg_attr(
    all(not(target_os = "none"), not(test)),
    expect(dead_code, reason = "the IPIs are sent on the target alone; the host tests its MSR")
)]
const APIC_ICR_LOW: u64 = 0x300; // Interrupt Command Register, bits 0-31
#[cfg(target_os = "none")]
const APIC_ICR_HIGH: u64 = 0x310; // Interrupt Command Register, bits 32-63 (xAPIC)
/// ICR bit 12 (xAPIC): the last IPI is still being sent.
#[cfg(target_os = "none")]
const ICR_SEND_PENDING: u32 = 1 << 12;
const APIC_SVR: u64 = 0x0F0; // Spurious Interrupt Vector Register
const APIC_LVT_LINT0: u64 = 0x350; // LINT0 Local Vector Table entry
const APIC_LVT_LINT1: u64 = 0x360; // LINT1 Local Vector Table entry
const APIC_TIMER_LVT: u64 = 0x320; // Timer Local Vector Table entry
const APIC_TIMER_INIT: u64 = 0x380; // Initial count register
const APIC_TIMER_CURRENT: u64 = 0x390; // Current count register (read-only)
const APIC_TIMER_DIVIDE: u64 = 0x3E0; // Divide configuration register
const APIC_ISR: u64 = 0x100; // In-Service Registers (8 of 32 bits)
const APIC_IRR: u64 = 0x200; // Interrupt Request Registers (8 of 32 bits)

/// Vector of the clock interrupt (APIC timer). Its priority class, 13, is
/// CLOCK_LEVEL (`hal::irql`): the clock still interrupts at DISPATCH_LEVEL.
pub const CLOCK_VECTOR: u8 = 0xD0;
const _: () = assert!(CLOCK_VECTOR >> 4 == crate::irql::Irql::Clock.as_u8());

/// First vector of the legacy 8259 PIC (IRQ0); IRQ n arrives at `PIC_VECTOR_BASE
/// + n`. Class 3: DEVICE_LEVEL.
pub const PIC_VECTOR_BASE: u8 = 0x30;
const _: () = assert!(PIC_VECTOR_BASE >> 4 == crate::irql::Irql::Device.as_u8());

/// Timer LVT vector.
const TIMER_VECTOR: u32 = CLOCK_VECTOR as u32;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;
const LVT_MASKED: u32 = 1 << 16;
/// LVT delivery mode ExtINT: the 8259's interrupts arrive through this pin.
const LVT_EXTINT: u32 = 0b111 << 8;
/// LVT delivery mode NMI.
const LVT_NMI: u32 = 0b100 << 8;

/// Readings of the PIT before giving up on it (about 10 s on real hardware,
/// where a reading, three port accesses, takes about 3 microseconds).
const PIT_POLL_LIMIT: u32 = 3_000_000;

/// The rates of the core crystal clock, from CPUID leaf 0x15
/// (`denominator` EAX, `numerator` EBX, `crystal_hz` ECX): APIC timer ticks
/// per millisecond at divide-by-16, then the TSC frequency in Hz. When the
/// leaf enumerates the crystal, the APIC timer counts at its frequency (Intel
/// SDM vol. 3A, 11.5.4) and the TSC at `crystal × numerator / denominator`.
/// `None` when the leaf leaves one of them out.
pub fn crystal_rates(denominator: u32, numerator: u32, crystal_hz: u32) -> Option<(u64, u64)> {
    if denominator == 0 || numerator == 0 || crystal_hz == 0 {
        return None;
    }
    let ticks_per_ms = crystal_hz as u64 / 16 / 1000;
    let tsc_hz = crystal_hz as u64 * numerator as u64 / denominator as u64;
    Some((ticks_per_ms, tsc_hz))
}

/// [`crystal_rates`] of this CPU, `None` without leaf 0x15.
fn cpu_crystal_rates() -> Option<(u64, u64)> {
    // Leaf 0x15 is read only when the maximum basic leaf reaches it.
    if core::arch::x86_64::__cpuid(0).eax < 0x15 {
        return None;
    }
    let leaf = core::arch::x86_64::__cpuid(0x15);
    crystal_rates(leaf.eax, leaf.ebx, leaf.ecx)
}

// ── PIT I/O ports and constants ───────────────────────────────────────────────

const PIT_CMD: u16 = 0x43; // PIT mode/command register
const PIT_CH2: u16 = 0x42; // PIT channel 2 data port
const PCSPKR: u16 = 0x61; // PC speaker / system control port

/// The PIT's input clock, in Hz.
const PIT_HZ: u64 = 1_193_182;
/// A calibration window in PIT ticks: 25 ms, ⌊1_193_182 × 25 / 1000⌋. The
/// count, 16 bits, runs out after 54.9 ms.
const WINDOW_PIT_TICKS: u16 = 29_829;
/// The calibration windows whose median rates are kept.
const WINDOWS: usize = 3;
/// Windows tried at most: one whose count ran out is tried again.
const WINDOW_ATTEMPTS: usize = 12;
/// Readings of the clocks at each end of a window; the narrowest is kept.
const READINGS: usize = 5;

// ── Counters ──────────────────────────────────────────────────────────────────

/// Interrupt time: 100 ns units since the calibration (NT's InterruptTime,
/// KUSER_SHARED_DATA). Set by the APIC timer ISR ([`CLOCK_VECTOR`]).
static INTERRUPT_TIME: AtomicU64 = AtomicU64::new(0);

/// The APIC timers run in one-shot mode, armed for one interrupt at a time:
/// the time-stamp counter's rate is known. Set once by [`init`]; `false`
/// before it, on the host, and with a periodic clock.
static ONE_SHOT: AtomicBool = AtomicBool::new(false);

/// The boot processor's next clock interrupt.
static NEXT_INTERRUPT: NextInterrupt = NextInterrupt::new();

/// APIC timer ticks per millisecond, stored after calibration.
/// Zero means the timer has not been calibrated yet.
static APIC_TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);

/// Time-stamp counter ticks per second, stored after calibration; zero
/// before.
static TSC_FREQUENCY: AtomicU64 = AtomicU64::new(0);
/// The time-stamp counter at the end of the calibration: the performance
/// counter's 0.
static TSC_BASE: AtomicU64 = AtomicU64::new(0);

/// The legacy loader's KUSER_SHARED_DATA, by a kernel address valid in every
/// address space (its HHDM alias); 0 without it.
static SHARED_USER_DATA_VA: AtomicU64 = AtomicU64::new(0);
/// The kernel alias of KUSER_SHARED_DATA (`mm::shared_data`), which every Ps
/// process maps; 0 until set.
static SHARED_DATA_ALIAS: AtomicU64 = AtomicU64::new(0);

/// Ke's clock interrupt handler: `fn()` stored as `usize`, 0 until registered.
static CLOCK_HOOK: AtomicUsize = AtomicUsize::new(0);
/// [`set_processor_clock_hook`].
static PROCESSOR_CLOCK_HOOK: AtomicUsize = AtomicUsize::new(0);
/// [`set_next_timer_hook`].
static NEXT_TIMER_HOOK: AtomicUsize = AtomicUsize::new(0);

/// The clock interrupts that completed at least one scheduler tick
/// ([`tick`]): Ke charged the quantum after each.
static TICK_INTERRUPTS: AtomicU64 = AtomicU64::new(0);

/// Milliseconds [`watch_clock_interrupt`] waits for the clock interrupt to be
/// raised before it gives up: 5 s.
const RAISE_LIMIT_MS: u32 = 5_000;

// ── Public API ────────────────────────────────────────────────────────────────

/// Initialise the APIC timer and enable hardware interrupts.
///
/// Calibrates the APIC timer frequency using PIT channel 2 as a reference.
/// After this call the clock interrupts at each scheduler tick, and for Ke's
/// timers once they are there ([`arm_clock`]); the ISR registered in `idt.rs`
/// advances the interrupt time.
///
/// # Safety
/// - Must run after `idt::init()` (IDT loaded; timer ISR at [`CLOCK_VECTOR`] reachable).
/// - The APIC MMIO region at `0xFEE0_0000` must be mapped: identity map at
///   boot, HHDM once `set_hhdm_offset` has run (see `apic_reg`).
/// - Interrupts must be disabled on entry; this function enables them.
pub unsafe fn init() {
    // The APIC's mode, before its first register access.
    // SAFETY: IA32_APIC_BASE exists on every x86-64 CPU; reading it changes nothing.
    let x2apic = unsafe { crate::msr::rdmsr(IA32_APIC_BASE) } & APIC_BASE_X2APIC != 0;
    X2APIC.store(x2apic, Ordering::Relaxed);
    log::info!("HAL APIC: {}", if x2apic { "x2APIC mode, registers as MSRs" } else { "xAPIC mode, MMIO registers" });

    // ── 0. Remap legacy 8259 PIC (IRQ0→0x30, IRQ8→0x38) ─────────────────────
    // Remap master PIC to vectors 0x30–0x37 and slave to 0x38–0x3F (class 3,
    // DEVICE_LEVEL) so they
    // don't overlap CPU exceptions (0x00–0x1F).  Then unmask only IRQ1
    // (PS/2 keyboard) on the master; all other legacy IRQs stay masked.
    // SAFETY: I/O ports 0x20/0x21/0xA0/0xA1 are always accessible at CPL 0.
    unsafe {
        let mut master_cmd = Port::<u8>::new(0x20);
        let mut master_dat = Port::<u8>::new(0x21);
        let mut slave_cmd = Port::<u8>::new(0xA0);
        let mut slave_dat = Port::<u8>::new(0xA1);
        // ICW1: begin init sequence (IC4 needed)
        master_cmd.write(0x11);
        slave_cmd.write(0x11);
        // ICW2: vector offset
        // Master: IRQ0 → vector 0x30; slave: IRQ8 → vector 0x38.
        master_dat.write(PIC_VECTOR_BASE);
        slave_dat.write(PIC_VECTOR_BASE + 8);
        // ICW3: master/slave wiring
        master_dat.write(0x04);
        slave_dat.write(0x02);
        // ICW4: 8086 mode
        master_dat.write(0x01);
        slave_dat.write(0x01);
        // OCW1: on the master, IRQ1 (keyboard) and IRQ2 (the slave's
        // cascade); on the slave, IRQ12 (the mouse). All others masked.
        master_dat.write(0xF9); // 1111_1001
        slave_dat.write(0xEF); // 1110_1111
                               // Le contrôleur 8042 doit avoir son clavier activé avant que IRQ1
                               // ne produise quoi que ce soit (les émulateurs stricts — VirtualBox
                               // — et le matériel réel l'exigent ; QEMU tolère l'oubli) ; de même
                               // la souris de son port auxiliaire pour IRQ12.
        crate::ps2::controller_enable_keyboard();
    }
    // SAFETY: interrupts are still disabled (init), after the keyboard.
    match unsafe { crate::ps2::controller_enable_mouse() } {
        Some(size) => log::info!("HAL PS/2: keyboard IRQ1 and mouse IRQ12 enabled ({size}-byte packets)"),
        None => log::info!("HAL PS/2: keyboard IRQ1 enabled; no mouse on the 8042's auxiliary port"),
    }

    // ── 1. Software-enable local APIC ────────────────────────────────────────
    // Spurious Interrupt Vector Register (SVR):
    //   bit 8  = APIC software enable
    //   bits 7:0 = spurious vector (must be >= 0xF0 on some firmwares; 0xFF safe)
    // SAFETY: APIC MMIO is mapped at apic_reg(0) (identity map at this point).
    unsafe {
        let svr = apic_read(APIC_SVR);
        apic_write(APIC_SVR, svr | 0x100 | 0xFF);
    }

    // ── 1b. Virtual wire: the 8259 reaches the CPU through LINT0 ─────────────
    // The keyboard and mouse IRQs come from the 8259, as ExtINT on LINT0;
    // LINT1 carries NMIs. QEMU's firmware leaves them so; a real machine's
    // firmware may mask LINT0 once it routes through the I/O APIC.
    // SAFETY: the APIC registers are reachable (mode chosen above).
    unsafe {
        apic_write(APIC_LVT_LINT0, LVT_EXTINT);
        apic_write(APIC_LVT_LINT1, LVT_NMI);
    }

    // ── 2. Set timer divisor = 16 ────────────────────────────────────────────
    // APIC divide config: 0x3 = divide by 16.
    unsafe {
        apic_write(APIC_TIMER_DIVIDE, 0x3);
    }

    // ── 3. Mask the timer LVT and start APIC timer at max count ──────────────
    unsafe {
        apic_write(APIC_TIMER_LVT, LVT_MASKED | TIMER_VECTOR);
        apic_write(APIC_TIMER_INIT, 0xFFFF_FFFF);
    }

    // ── 4. Calibration against the PIT's channel 2 ───────────────────────────
    // SAFETY: I/O ports 0x42, 0x43, 0x61 are always accessible at CPL 0, and
    // channel 2 is the calibration's; the APIC registers are reachable (mode
    // chosen above) and its timer counts down from its maximum (step 3);
    // interrupts are still disabled.
    let ticks_per_ms = unsafe {
        let mut pcspkr = Port::<u8>::new(PCSPKR);
        // Enable channel 2 gate (bit 0), disable speaker (clear bit 1).
        let ctrl = pcspkr.read();
        pcspkr.write((ctrl & !0x02) | 0x01);
        // A clock-gated PIT never counts: give up after PIT_POLL_LIMIT
        // readings, or after a second when CPUID gives the TSC's frequency.
        let tsc_limit = cpu_crystal_rates().map_or(u64::MAX, |(_, tsc_hz)| tsc_hz);
        let measured = calibrate(tsc_limit);
        TSC_BASE.store(core::arch::x86_64::_rdtsc(), Ordering::Relaxed);
        // Restore PC speaker control register.
        pcspkr.write(ctrl);

        match measured {
            Ok(rates) => {
                TSC_FREQUENCY.store(rates.tsc_hz, Ordering::Relaxed);
                rates.apic_ticks_per_ms
            }
            Err(waited) => {
                if let Some((ticks_per_ms, tsc_hz)) = cpu_crystal_rates() {
                    log::warn!("HAL timer: no rate from the PIT (clock-gated?): rates of the CPUID 0x15 crystal");
                    TSC_FREQUENCY.store(tsc_hz, Ordering::Relaxed);
                    ticks_per_ms
                } else {
                    // Without the TSC's rate, the clock is periodic and the
                    // interrupt time counts the interrupts
                    // (`next_interrupt_time`).
                    log::warn!("HAL timer: no rate from the PIT and CPUID gives no crystal: the clock rate is wrong");
                    (waited + 5) / 10
                }
            }
        }
    };

    // Guard against degenerate calibration (APIC not present or misconfigured).
    let ticks_per_ms = ticks_per_ms.max(100); // absolute floor: 100 ticks/ms
    APIC_TICKS_PER_MS.store(ticks_per_ms, Ordering::Relaxed);

    let tsc_hz = TSC_FREQUENCY.load(Ordering::Relaxed);
    let one_shot = tsc_hz != 0;
    log::info!(
        "HAL timer: calibrated — {ticks_per_ms} ticks/ms; TSC at {tsc_hz} Hz; {}",
        if one_shot { "one interrupt armed at a time" } else { "an interrupt every millisecond" },
    );

    // ── 5. Program APIC timer: one-shot mode ─────────────────────────────────
    // SAFETY: the APIC registers are reachable; the handler of the clock's
    // vector is in the IDT (caller's contract).
    unsafe { start_timer(one_shot, CLOCK_RESOLUTION_MS) };
    ONE_SHOT.store(one_shot, Ordering::Relaxed);
    arm_clock();

    // ── 6. Enable hardware interrupts ────────────────────────────────────────
    x86_64::instructions::interrupts::enable();
    log::info!("HAL timer: interrupts enabled — APIC timer running");
}

/// Programs this processor's APIC timer: in one-shot mode, stopped until a
/// count is written; otherwise periodic, every `period_ms` milliseconds.
///
/// # Safety
/// The APIC registers are reachable, their divider set, and the handler of
/// [`CLOCK_VECTOR`] is in the processor's IDT.
unsafe fn start_timer(one_shot: bool, period_ms: u64) {
    let mode = if one_shot { 0 } else { LVT_TIMER_PERIODIC };
    // SAFETY: the caller's contract. Stopped first: no stray interrupt
    // between the two writes.
    unsafe {
        apic_write(APIC_TIMER_INIT, 0);
        apic_write(APIC_TIMER_LVT, mode | TIMER_VECTOR);
        if !one_shot {
            apic_write(APIC_TIMER_INIT, (APIC_TICKS_PER_MS.load(Ordering::Relaxed) * period_ms) as u32);
        }
    }
}

/// Arms this processor's APIC timer for the interrupt time `target`.
///
/// # IRQL
/// Interrupts masked, in one-shot mode ([`ONE_SHOT`]).
fn arm(target: u64) {
    let delay = target.saturating_sub(precise_time());
    let count = clock::countdown(delay, APIC_TICKS_PER_MS.load(Ordering::Relaxed));
    // SAFETY: the APIC is mapped, or in x2APIC mode, once `init` has run;
    // writing the initial count starts the countdown again.
    unsafe { apic_write(APIC_TIMER_INIT, count) };
}

/// Arms the boot processor's next clock interrupt: the next scheduler tick,
/// or Ke's first timer due before it (`clock`). At every clock interrupt,
/// once Ke has looked at its timers: a clock not armed again stops.
/// Does nothing with a periodic clock.
///
/// # IRQL
/// Interrupts masked, on the boot processor. Takes no lock: it runs in the
/// timer ISR, and in `ipi::poll` while the processor waits for one.
pub(crate) fn arm_clock() {
    if ONE_SHOT.load(Ordering::Relaxed) {
        arm(NEXT_INTERRUPT.choose(interrupt_time(), next_timer));
    }
}

/// Arms the next clock interrupt of a processor other than the boot one: the
/// scheduler tick after `now`. Does nothing with a periodic clock.
///
/// # IRQL
/// Interrupts masked, on that processor.
fn arm_processor_clock(now: u64) {
    if ONE_SHOT.load(Ordering::Relaxed) {
        arm(clock::next_tick(now));
    }
}

/// Ke has inserted a timer due at `deadline` (interrupt time): the boot
/// processor's clock is armed again if it would interrupt too late for it.
/// On another processor, by an interprocessor interrupt.
///
/// # IRQL
/// DISPATCH_LEVEL or above: the processor does not change.
pub fn timer_due(deadline: u64) {
    if !ONE_SHOT.load(Ordering::Relaxed) || !NEXT_INTERRUPT.is_late_for(deadline) {
        return;
    }
    if crate::pcr::current_number() == 0 {
        x86_64::instructions::interrupts::without_interrupts(arm_clock);
    } else {
        crate::ipi::request_clock();
    }
}

/// Sets up the local APIC of a processor other than the boot one, which
/// runs this (ADR-029): the x2APIC mode if the boot processor's APIC is in
/// it, the APIC enabled, LINT0 masked (the 8259's ExtINT interrupts go to the
/// boot processor alone: QEMU would hand them to every APIC that accepts
/// them), LINT1 for NMIs, and its timer at each scheduler tick, from the
/// boot processor's calibration. Leaves interrupts disabled.
///
/// # Safety
/// After [`init`] on the boot processor, on the processor being started,
/// with interrupts disabled; its IDT is loaded.
///
/// # IRQL
/// HIGH_LEVEL (the processor's startup).
pub unsafe fn init_processor() {
    // Its first ticks count from now (`processor_clock`).
    let now = precise_time();
    crate::pcr::current().last_interrupt_time.store(now, Ordering::Relaxed);
    // SAFETY: IA32_APIC_BASE exists on every x86-64 CPU; going from xAPIC to
    // x2APIC mode with the APIC enabled is the architectural way (Intel SDM
    // vol. 3A, 11.12.5), and the boot processor proved the mode supported.
    unsafe {
        let base = crate::msr::rdmsr(IA32_APIC_BASE);
        if X2APIC.load(Ordering::Relaxed) && base & APIC_BASE_X2APIC == 0 {
            crate::msr::wrmsr(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
        }
    }
    // SAFETY: the APIC registers are reachable in the mode chosen above
    // (MMIO through the HHDM, set before any processor starts); the IDT is
    // loaded (caller's contract).
    unsafe {
        let svr = apic_read(APIC_SVR);
        apic_write(APIC_SVR, svr | 0x100 | 0xFF);
        apic_write(APIC_LVT_LINT0, LVT_MASKED);
        apic_write(APIC_LVT_LINT1, LVT_NMI);
        apic_write(APIC_TIMER_DIVIDE, 0x3);
        start_timer(ONE_SHOT.load(Ordering::Relaxed), TICK_INTERVAL_MS);
    }
    arm_processor_clock(now);
}

/// Stops for good the clock of a processor other than the boot one, which
/// runs this (`smp::retire`).
///
/// # IRQL
/// Interrupts masked, on that processor.
#[cfg(target_os = "none")]
pub(crate) fn stop_processor_clock() {
    // SAFETY: the processor's APIC is set up (`init_processor`); a masked
    // timer raises nothing.
    unsafe { apic_write(APIC_TIMER_LVT, LVT_MASKED | TIMER_VECTOR) };
}

/// The identifier of the local APIC of the processor that runs this: the
/// destination of its IPIs.
///
/// # IRQL
/// Any level, once [`init`] has run.
pub fn local_apic_id() -> u32 {
    // SAFETY: the ID register is readable in both modes.
    let id = unsafe { apic_read(APIC_ID) };
    if X2APIC.load(Ordering::Relaxed) {
        id
    } else {
        id >> 24
    }
}

/// The local APICs run in x2APIC mode: an IPI reaches any 32-bit APIC ID.
/// In xAPIC mode, the destination of the ICR has 8 bits: IDs up to 255.
///
/// # IRQL
/// Any level, once [`init`] has run.
pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

/// Sends an interprocessor interrupt: `command` is the low half of the ICR
/// (vector, delivery mode, level, trigger), to the APIC `apic_id`. Returns
/// once the APIC has sent it.
///
/// # Safety
/// The command is one the destination expects (an INIT or a startup IPI of
/// `hal::smp`, a vector with its handler).
///
/// # IRQL
/// Any level; interrupts disabled around the two writes of the xAPIC.
#[cfg(target_os = "none")]
pub(crate) unsafe fn send_ipi(apic_id: u32, command: u32) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        if X2APIC.load(Ordering::Relaxed) {
            // SAFETY: x2APIC mode: the ICR is one 64-bit MSR, the
            // destination in its high half.
            unsafe { crate::msr::wrmsr(x2apic_msr(APIC_ICR_LOW), u64::from(apic_id) << 32 | u64::from(command)) };
            return;
        }
        // SAFETY: xAPIC mode: the high half first, the write of the low half
        // sends; then wait for the APIC to have sent it.
        unsafe {
            apic_write(APIC_ICR_HIGH, apic_id << 24);
            apic_write(APIC_ICR_LOW, command);
            while apic_read(APIC_ICR_LOW) & ICR_SEND_PENDING != 0 {
                core::hint::spin_loop();
            }
        }
    });
}

/// Waits `microseconds` by the time-stamp counter, without interrupts:
/// the delays of the startup IPIs. Before the calibration (or on the host),
/// returns at once.
///
/// # IRQL
/// Any level.
pub fn delay_microseconds(microseconds: u64) {
    let frequency = TSC_FREQUENCY.load(Ordering::Relaxed);
    if frequency == 0 || cfg!(not(target_os = "none")) {
        return;
    }
    let cycles = frequency.saturating_mul(microseconds) / 1_000_000;
    // SAFETY: RDTSC has no effect beyond reading the counter.
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    // SAFETY: as above.
    while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}

/// The time-stamp counter `milliseconds` from now, for [`passed`]; `None`
/// before the calibration, or on the host.
///
/// # IRQL
/// Any level.
pub fn deadline_ms(milliseconds: u64) -> Option<u64> {
    let frequency = TSC_FREQUENCY.load(Ordering::Relaxed);
    if frequency == 0 || cfg!(not(target_os = "none")) {
        return None;
    }
    // SAFETY: RDTSC has no effect beyond reading the counter.
    let now = unsafe { core::arch::x86_64::_rdtsc() };
    Some(now.saturating_add(frequency.saturating_mul(milliseconds) / 1000))
}

/// The time-stamp counter has reached `deadline` ([`deadline_ms`]).
///
/// # IRQL
/// Any level.
pub fn passed(deadline: u64) -> bool {
    // SAFETY: RDTSC has no effect beyond reading the counter.
    unsafe { core::arch::x86_64::_rdtsc() >= deadline }
}

/// Called by the boot processor's timer ISR on every APIC interrupt.
/// Async-signal-safe.
///
/// The interrupt time becomes the time-stamp counter's time
/// ([`next_interrupt_time`]), which KUSER_SHARED_DATA then gives. Returns the
/// number of scheduler ticks ([`TICK_INTERVAL_MS`]) the interrupt completes:
/// 0 for one that a timer asked for, 1 at a tick, more after an interrupt the
/// host delivered late ([`ticks_completed`]).
///
/// # IRQL: CLOCK_LEVEL (hardware interrupt context)
#[inline]
pub fn tick() -> u32 {
    let previous = INTERRUPT_TIME.load(Ordering::Relaxed);
    let interrupt_time_100ns = next_interrupt_time(previous, counter_time());
    // Before Ke reads its timers: a processor that inserts one marks it, then
    // reads the time (`ke::timer::TimerTable`).
    INTERRUPT_TIME.store(interrupt_time_100ns, Ordering::SeqCst);
    NEXT_INTERRUPT.taken(interrupt_time_100ns);
    for target in [&SHARED_USER_DATA_VA, &SHARED_DATA_ALIAS] {
        let sud = target.load(Ordering::Relaxed);
        if sud != 0 {
            // SAFETY: each target is a mapped, writable KUSER_SHARED_DATA
            // page (its setter's contract).
            unsafe { write_times(sud, interrupt_time_100ns) };
        }
    }
    let ticks = ticks_completed(previous, interrupt_time_100ns);
    if ticks > 0 {
        TICK_INTERRUPTS.fetch_add(1, Ordering::Relaxed);
        // The splash screen's beat stays the scheduler's tick.
        crate::splash::tick();
    }
    ticks
}

/// The scheduler ticks ([`TICK_INTERVAL_MS`]) completed when the interrupt
/// time goes from `previous` to `now` (in 100 ns, `now >= previous`): the
/// multiples of the tick passed. Ke charges them to the quantum, and counts
/// them to find starved threads: from one time to another, the scheduler's
/// clock advances by this many ticks.
///
/// # IRQL
/// Any level (pure computation).
pub fn ticks_completed(previous: u64, now: u64) -> u32 {
    const TICK: u64 = TICK_INTERVAL_MS * 10_000;
    u32::try_from(now / TICK - previous / TICK).unwrap_or(u32::MAX)
}

/// The interrupt time at a clock interrupt (ADR-026): the time-stamp
/// counter's time (`counter`, in 100 ns since the calibration), whatever
/// number of interrupts it took to get there; without the counter, one more
/// millisecond, the period of the clock then. Never less than `previous`.
fn next_interrupt_time(previous: u64, counter: Option<u64>) -> u64 {
    match counter {
        Some(time) => time.max(previous),
        None => previous.wrapping_add(u64::from(CLOCK_RESOLUTION)),
    }
}

/// The time the time-stamp counter has counted since the calibration, in
/// 100 ns units; `None` before it (and on the host).
fn counter_time() -> Option<u64> {
    if TSC_FREQUENCY.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let (count, frequency) = performance_counter();
    Some(to_100ns(count, frequency))
}

/// `count` ticks of a counter at `frequency` Hz (not 0), in 100 ns units.
/// Split in seconds and their remainder: no overflow for a counter of up to
/// 2^64 ticks at up to 1.8 THz.
fn to_100ns(count: u64, frequency: u64) -> u64 {
    count / frequency * 10_000_000 + count % frequency * 10_000_000 / frequency
}

/// Writes the times of the KUSER_SHARED_DATA page at `sud`: InterruptTime
/// (0x008), SystemTime (0x014, the boot time of the real-time clock plus the
/// interrupt time, `rtc::system_time`), TickCount in milliseconds (0x320, `TickCountMultiplier`
/// 1 << 24) and its deprecated low part (0x000). Each KSYSTEM_TIME is
/// written High2Time, LowPart, then High1Time: a lock-free reader retries
/// until High1Time equals High2Time.
///
/// # Safety
/// `sud` is a mapped, writable KUSER_SHARED_DATA page.
unsafe fn write_times(sud: u64, interrupt_time_100ns: u64) {
    let tick_ms = interrupt_time_100ns / 10_000;
    let write_time = |offset: u64, value: u64| {
        // SAFETY: `offset` + 12 lies in the page (guaranteed by the caller).
        unsafe {
            core::ptr::write_volatile((sud + offset + 8) as *mut u32, (value >> 32) as u32);
            core::ptr::write_volatile((sud + offset) as *mut u32, value as u32);
            core::ptr::write_volatile((sud + offset + 4) as *mut u32, (value >> 32) as u32);
        }
    };
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile(sud as *mut u32, tick_ms as u32) };
    write_time(0x008, interrupt_time_100ns);
    write_time(0x014, crate::rtc::boot_time() + interrupt_time_100ns);
    write_time(0x320, tick_ms);
}

/// Return elapsed milliseconds since `init()` was called.
///
/// Feeds `kernel32!GetTickCount` and `winmm!timeGetTime`.
///
/// # IRQL: Any level (single atomic read)
#[inline]
pub fn get_tick_count() -> u64 {
    interrupt_time() / 10_000
}

/// Interrupt time: 100 ns units since the calibration, at the last clock
/// interrupt: up to 10 ms ago at rest, more on a late host. A deadline is
/// computed from [`precise_time`].
///
/// # IRQL
/// Any level (single atomic read).
#[inline]
pub fn interrupt_time() -> u64 {
    INTERRUPT_TIME.load(Ordering::SeqCst)
}

/// The interrupt time now, from the time-stamp counter, never before
/// [`interrupt_time`]: what a deadline is computed from, and how far away it
/// is. Without the counter's rate (and on the host), the interrupt time.
///
/// # IRQL
/// Any level.
pub fn precise_time() -> u64 {
    let last = interrupt_time();
    counter_time().map_or(last, |time| time.max(last))
}

/// KeQueryPerformanceCounter: the performance counter and its frequency
/// (ticks per second): the time-stamp counter since the calibration; before
/// it (or without it, on the host), the interrupt time at 10 MHz.
///
/// # IRQL
/// Any level.
pub fn performance_counter() -> (u64, u64) {
    match TSC_FREQUENCY.load(Ordering::Relaxed) {
        0 => (interrupt_time(), 10_000_000),
        frequency => {
            // SAFETY: RDTSC has no effect beyond reading the counter.
            let now = unsafe { core::arch::x86_64::_rdtsc() };
            (now.wrapping_sub(TSC_BASE.load(Ordering::Relaxed)), frequency)
        }
    }
}

/// Whether the clock is armed for one interrupt at a time (ADR-028): the
/// time-stamp counter's rate is known. Otherwise, it interrupts every
/// millisecond.
///
/// # IRQL
/// Any level.
pub fn one_shot() -> bool {
    ONE_SHOT.load(Ordering::Relaxed)
}

/// The clock interrupts since the start that completed at least one
/// scheduler tick ([`TICK_INTERVAL_MS`]): Ke charged the quantum after each
/// (ADR-028). One of them completes several ticks when it came late: the
/// host of a virtual machine stopped the processor, or raised the
/// interrupt late.
///
/// # IRQL
/// Any level.
pub fn tick_interrupts() -> u64 {
    TICK_INTERRUPTS.load(Ordering::Relaxed)
}

/// Whether the local APIC holds the clock interrupt pending: raised by its
/// timer, not yet taken by the processor (its bit in the IRR).
///
/// # IRQL
/// Any level, once the timer is running (`init`).
pub fn clock_interrupt_pending() -> bool {
    let register = APIC_IRR + 0x10 * u64::from(CLOCK_VECTOR / 32);
    // SAFETY: the APIC is mapped, or in x2APIC mode, once `init` has run;
    // the IRR is read-only.
    let bits = unsafe { apic_read(register) };
    bits & (1 << (CLOCK_VECTOR % 32)) != 0
}

/// The highest interrupt that this processor's local APIC holds pending (its
/// IRR), for `nmi`.
///
/// # IRQL
/// Any level, once [`init`] has run.
pub(crate) fn highest_pending_vector() -> Option<u8> {
    // SAFETY: the APIC is mapped, or in x2APIC mode, once `init` has run;
    // the IRR is read-only.
    highest_vector(|index| unsafe { apic_read(APIC_IRR + 0x10 * index) })
}

/// The highest interrupt in service on this processor (its local APIC's ISR:
/// taken, its EOI not sent yet), for `nmi`.
///
/// # IRQL
/// Any level, once [`init`] has run.
pub(crate) fn highest_vector_in_service() -> Option<u8> {
    // SAFETY: as above; the ISR is read-only.
    highest_vector(|index| unsafe { apic_read(APIC_ISR + 0x10 * index) })
}

/// The highest bit set in the eight 32-bit registers that `register` reads,
/// the lowest vectors first.
fn highest_vector(register: impl Fn(u64) -> u32) -> Option<u8> {
    (0..8).rev().find_map(|index| {
        let bits = register(index);
        (bits != 0).then(|| (index * 32 + u64::from(bits.ilog2())) as u8)
    })
}

/// The clock of the processor of `pcr`, which runs this, for `nmi`: the
/// clock interrupts it took, the interrupt time and the time now, what its
/// timer still counts, and the time the boot processor's is armed for.
///
/// # IRQL
/// Any level, once [`init`] has run.
pub(crate) fn write_clock(pcr: &crate::pcr::Kpcr, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    // SAFETY: as in `highest_pending_vector`; the current count is read-only.
    let count = unsafe { apic_read(APIC_TIMER_CURRENT) };
    write!(
        out,
        "clock: {} interrupts, interrupt time {} us, now {} us, timer count {count}",
        pcr.clock_interrupts(),
        interrupt_time() / 10,
        precise_time() / 10,
    )?;
    if pcr.number() == 0 && one_shot() {
        write!(out, ", armed for {} us", NEXT_INTERRUPT.target() / 10)?;
    }
    Ok(())
}

/// What [`watch_clock_interrupt`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockWatch {
    /// The processor took the clock interrupt: the interrupt time moved.
    Taken,
    /// The clock interrupt stayed pending over the time watched.
    Masked,
    /// The timer did not raise it in [`RAISE_LIMIT_MS`] milliseconds.
    NotRaised,
}

/// Watches the clock interrupt at the current IRQL: until the processor
/// takes it, or until it has stayed pending at the APIC for `milliseconds`.
/// The self-tests check with it what the IRQL masks.
///
/// Only the milliseconds where the APIC holds the interrupt pending count.
/// Under TCG, the timer's count follows the host's clock, but QEMU raises its
/// interrupt from another thread, which a loaded host can leave waiting:
/// with 16 busy processes on 12 cores, `smoke` saw one interrupt raised in
/// 37 ms of counting, none in the next 38 (docs/compat/m8-timers.md).
///
/// The milliseconds are the time-stamp counter's: a one-shot APIC timer stays
/// at 0 once it has interrupted. A stop of the host counts for one. With a
/// periodic clock, whose counter has no known rate, they are the timer's
/// periods: its count goes down to 0, then is loaded again.
///
/// # IRQL
/// Any level, once the timer is running (`init`).
pub fn watch_clock_interrupt(milliseconds: u32) -> ClockWatch {
    let one_shot = ONE_SHOT.load(Ordering::Relaxed);
    let millisecond = TSC_FREQUENCY.load(Ordering::Relaxed) / 1_000;
    let read = || {
        if one_shot {
            // SAFETY: RDTSC has no effect beyond reading the counter.
            unsafe { core::arch::x86_64::_rdtsc() }
        } else {
            // SAFETY: the APIC is mapped, or in x2APIC mode, once `init` has
            // run; the current-count register is read-only.
            u64::from(unsafe { apic_read(APIC_TIMER_CURRENT) })
        }
    };
    let mut last = read();
    let millisecond_ended = move || {
        let now = read();
        let ended = if one_shot { now.wrapping_sub(last) >= millisecond } else { now > last };
        if ended || !one_shot {
            last = now;
        }
        ended
    };
    let start = interrupt_time();
    watch(milliseconds, RAISE_LIMIT_MS, millisecond_ended, clock_interrupt_pending, || interrupt_time() != start)
}

/// Whether the processor takes the clock interrupt again once the IRQL that
/// masked it has dropped: the interrupt time has moved past `masked_at`, read
/// under the mask, or moves before the interrupt has stayed pending for
/// `milliseconds`.
///
/// A processor, or QEMU, takes the pending interrupt at the drop itself. A
/// hypervisor can learn of the drop later: writing CR8 leaves no trace for
/// VirtualBox on Hyper-V, which emulates the APIC itself and delivers the
/// interrupt when the processor next comes back to it (1 to 14 ms later over
/// 200 drops, docs/compat/vbox.md). Reading the APIC, as the watch does,
/// brings it back.
///
/// # IRQL
/// Below CLOCK_LEVEL, interrupts enabled, once the timer is running (`init`).
pub fn clock_interrupt_unmasked(masked_at: u64, milliseconds: u32) -> bool {
    interrupt_time() > masked_at || watch_clock_interrupt(milliseconds) == ClockWatch::Taken
}

/// [`watch_clock_interrupt`] on its clocks: `period_ended` says whether a
/// millisecond ended since its last call, `pending` whether the APIC holds
/// the interrupt, `taken` whether the processor took it. Gives up after
/// `limit` of these periods without the interrupt.
fn watch(
    periods: u32,
    limit: u32,
    mut period_ended: impl FnMut() -> bool,
    mut pending: impl FnMut() -> bool,
    mut taken: impl FnMut() -> bool,
) -> ClockWatch {
    let (mut held, mut quiet) = (0, 0);
    loop {
        if taken() {
            return ClockWatch::Taken;
        }
        let is_pending = pending();
        if period_ended() {
            if is_pending {
                held += 1;
                if held >= periods {
                    return ClockWatch::Masked;
                }
            } else {
                quiet += 1;
                if quiet >= limit {
                    return ClockWatch::NotRaised;
                }
            }
        }
        core::hint::spin_loop();
    }
}

/// Registers Ke's clock interrupt handler, run by the timer ISR at each
/// interrupt once the interrupt time has advanced, interrupts disabled, with
/// the scheduler ticks the interrupt completes ([`tick`]).
///
/// # IRQL
/// Any level.
pub fn set_clock_hook(hook: Option<fn(u32)>) {
    CLOCK_HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

/// Registers Ke's search for its first timer due between two interrupt times,
/// both excluded: what the boot processor arms its clock for
/// ([`arm_clock`]). It runs with interrupts masked, in the timer ISR
/// or for an interprocessor interrupt: it takes no lock.
///
/// # IRQL
/// Any level.
pub fn set_next_timer_hook(hook: Option<fn(u64, u64) -> Option<u64>>) {
    NEXT_TIMER_HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

/// Ke's first timer due between `after` and `before`
/// ([`set_next_timer_hook`]); `None` before Ke is there.
fn next_timer(after: u64, before: u64) -> Option<u64> {
    let hook = NEXT_TIMER_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return None;
    }
    // SAFETY: stored by `set_next_timer_hook` from a valid function of this
    // type.
    let next: fn(u64, u64) -> Option<u64> = unsafe { core::mem::transmute(hook) };
    next(after, before)
}

/// The clock work of a processor other than the boot one: the scheduler ticks
/// ([`TICK_INTERVAL_MS`]) that its interrupt completes since the previous one,
/// then its next interrupt armed. The ticks come from the time, by the
/// time-stamp counter: counting its own interrupts would be wrong (QEMU
/// without an accelerator merges those of a vCPU that waits for the host),
/// and the boot processor's interrupt time moves at the same instants as this
/// interrupt comes, sometimes just after: 0 ticks, then 2.
///
/// # IRQL
/// CLOCK_LEVEL, in the timer ISR of that processor.
pub(crate) fn processor_clock(pcr: &crate::pcr::Kpcr) -> u32 {
    let now = precise_time();
    let previous = pcr.last_interrupt_time.swap(now, Ordering::Relaxed);
    arm_processor_clock(now);
    ticks_completed(previous.min(now), now)
}

/// Registers Ke's handler of the clock interrupts of the processors other
/// than the boot one: the scheduler ticks each one completes
/// ([`processor_clock`]), for the quantum of the thread that runs there.
///
/// # IRQL
/// Any level.
pub fn set_processor_clock_hook(hook: Option<fn(u32)>) {
    PROCESSOR_CLOCK_HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

/// Runs the hook of [`set_processor_clock_hook`], if registered.
///
/// # IRQL
/// In the timer ISR of a processor other than the boot one.
pub(crate) fn call_processor_clock_hook(ticks: u32) {
    let hook = PROCESSOR_CLOCK_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: stored by `set_processor_clock_hook` from a valid `fn(u32)`.
        let clock: fn(u32) = unsafe { core::mem::transmute(hook) };
        clock(ticks);
    }
}

/// Runs Ke's clock interrupt handler, if registered, with the scheduler ticks
/// the interrupt completes.
///
/// # IRQL
/// In the timer ISR.
pub(crate) fn call_clock_hook(ticks: u32) {
    let hook = CLOCK_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: `hook` was stored by `set_clock_hook` from a valid `fn(u32)`.
        let clock: fn(u32) = unsafe { core::mem::transmute(hook) };
        clock(ticks);
    }
}

pub fn set_shared_user_data_addr(addr: Option<u64>) {
    SHARED_USER_DATA_VA.store(addr.unwrap_or(0), Ordering::Release);
}

/// Sets the kernel alias of KUSER_SHARED_DATA, whose times every tick
/// updates.
///
/// # Safety
/// `alias` is a mapped, writable KUSER_SHARED_DATA page, for good.
///
/// # IRQL
/// Any level.
pub unsafe fn set_shared_data_alias(alias: u64) {
    SHARED_DATA_ALIAS.store(alias, Ordering::Release);
}

// ── Calibration ───────────────────────────────────────────────────────────────

/// One reading of the clocks the calibration compares: the count of the
/// PIT's channel 2 and the APIC timer's current count, which both count
/// down, between two reads of the time-stamp counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClockReading {
    pit: u16,
    apic: u32,
    tsc_before: u64,
    tsc_after: u64,
}

impl ClockReading {
    /// How long the reading took, in TSC ticks: long when the host (or a
    /// system management interrupt) stopped the processor in the middle.
    fn width(&self) -> u64 {
        self.tsc_after.wrapping_sub(self.tsc_before)
    }

    /// The TSC at the reading: the middle of its two reads.
    fn tsc(&self) -> u64 {
        self.tsc_before.wrapping_add(self.width() / 2)
    }
}

/// The rates of the APIC timer (ticks per millisecond at divide-by-16) and of
/// the time-stamp counter (ticks per second).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Rates {
    apic_ticks_per_ms: u64,
    tsc_hz: u64,
}

/// The narrowest of `readings`: the one least likely to have been stopped.
fn narrowest(readings: &[ClockReading]) -> Option<ClockReading> {
    readings.iter().copied().min_by_key(ClockReading::width)
}

/// The rates of one window, from the readings at its ends, against the PIT
/// ticks between them. Whatever happened between the two readings costs
/// nothing: each clock counted the same time. `None` when the PIT did not
/// count, or when the last count is not below the first: the count wrapped,
/// or the first reading came before the PIT loaded its count (an 8254 loads
/// it at the clock pulse after the write, and is read until then as it was).
/// A count that ran out and went round once more is seen by the PIT's output.
fn window_rates(first: ClockReading, last: ClockReading) -> Option<Rates> {
    let pit = u64::from(first.pit.checked_sub(last.pit).filter(|&ticks| ticks > 0)?);
    let apic = u64::from(first.apic.wrapping_sub(last.apic));
    let tsc = u128::from(last.tsc().wrapping_sub(first.tsc()));
    Some(Rates {
        apic_ticks_per_ms: (apic * PIT_HZ + pit * 500) / (pit * 1000),
        tsc_hz: u64::try_from(tsc * u128::from(PIT_HZ) / u128::from(pit)).unwrap_or(u64::MAX),
    })
}

/// The median of `values` (not empty), which it sorts.
fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

/// The medians of the windows' rates (not empty), each rate on its own: a
/// window measured wrong is left out when the others agree.
fn median_rates(windows: &[Rates]) -> Rates {
    let mut apic = [0; WINDOWS];
    let mut tsc = [0; WINDOWS];
    let count = windows.len().min(WINDOWS);
    for (i, window) in windows.iter().take(count).enumerate() {
        apic[i] = window.apic_ticks_per_ms;
        tsc[i] = window.tsc_hz;
    }
    Rates { apic_ticks_per_ms: median(&mut apic[..count]), tsc_hz: median(&mut tsc[..count]) }
}

/// Reads the clocks once.
///
/// # Safety
/// I/O ports 0x42 and 0x43 at CPL 0, channel 2 the calibration's; the APIC
/// registers reachable.
unsafe fn read_clocks() -> ClockReading {
    let mut command = Port::<u8>::new(PIT_CMD);
    let mut channel2 = Port::<u8>::new(PIT_CH2);
    // SAFETY: RDTSC only reads the counter.
    let tsc_before = unsafe { core::arch::x86_64::_rdtsc() };
    // SAFETY: the caller's ports: the counter latch command of channel 2
    // (0b10_00_0000), then the latched count, low byte first.
    let (low, high) = unsafe {
        command.write(0x80);
        (channel2.read(), channel2.read())
    };
    // SAFETY: the caller's APIC registers.
    let apic = unsafe { apic_read(APIC_TIMER_CURRENT) };
    // SAFETY: as above.
    let tsc_after = unsafe { core::arch::x86_64::_rdtsc() };
    ClockReading { pit: u16::from_le_bytes([low, high]), apic, tsc_before, tsc_after }
}

/// The narrowest of [`READINGS`] readings.
///
/// # Safety
/// See [`read_clocks`].
unsafe fn best_reading() -> ClockReading {
    // SAFETY: the caller's contract.
    let readings: [ClockReading; READINGS] = core::array::from_fn(|_| unsafe { read_clocks() });
    narrowest(&readings).expect("READINGS is not 0")
}

/// What became of one calibration window.
enum Window {
    Measured(Rates),
    /// The count ran out before the last reading: the PIT wrapped, and the
    /// window may be 54.9 ms longer than its ticks say.
    RanOut,
    /// The PIT did not count (`tsc_limit`, [`PIT_POLL_LIMIT`]): the APIC timer
    /// ticks counted while waiting.
    Stalled(u64),
}

/// One window: channel 2 counts down from 0xFFFF, read at the start and
/// once it has counted [`WINDOW_PIT_TICKS`].
///
/// # Safety
/// See [`calibrate`].
unsafe fn measure_window(tsc_limit: u64) -> Window {
    let mut command = Port::<u8>::new(PIT_CMD);
    let mut channel2 = Port::<u8>::new(PIT_CH2);
    let mut pcspkr = Port::<u8>::new(PCSPKR);
    // SAFETY: the caller's ports. Channel 2, low byte then high byte, mode 0
    // (its output goes high when the count runs out, and stays so), binary;
    // writing the count sets the output low.
    unsafe {
        command.write(0xB0);
        channel2.write(0xFF);
        channel2.write(0xFF);
    }
    // SAFETY: the caller's contract.
    let first = unsafe { best_reading() };
    let mut polls = 0u32;
    loop {
        // SAFETY: as above.
        let now = unsafe { read_clocks() };
        if first.pit.wrapping_sub(now.pit) >= WINDOW_PIT_TICKS {
            break;
        }
        polls += 1;
        if polls >= PIT_POLL_LIMIT || now.tsc_after.wrapping_sub(first.tsc_before) >= tsc_limit {
            return Window::Stalled(u64::from(first.apic.wrapping_sub(now.apic)));
        }
    }
    // SAFETY: as above.
    let last = unsafe { best_reading() };
    // SAFETY: the caller's port 0x61; bit 5 is channel 2's output.
    if unsafe { pcspkr.read() } & 0x20 != 0 {
        return Window::RanOut;
    }
    window_rates(first, last).map_or(Window::RanOut, Window::Measured)
}

/// The APIC timer's and the time-stamp counter's rates, against the PIT's
/// channel 2: the medians of [`WINDOWS`] windows of 25 ms, each between the
/// narrowest of [`READINGS`] readings at its ends. A window whose count ran
/// out is tried again, [`WINDOW_ATTEMPTS`] windows at most. `Err` with the
/// APIC timer ticks counted while waiting when the PIT does not count, or
/// when no window could be measured.
///
/// # Safety
/// I/O ports 0x42, 0x43 and 0x61 at CPL 0, channel 2 the calibration's and
/// its gate open; the APIC registers reachable, its timer counting down from
/// its maximum; interrupts disabled.
unsafe fn calibrate(tsc_limit: u64) -> Result<Rates, u64> {
    let mut windows = [Rates::default(); WINDOWS];
    let (mut measured, mut attempts) = (0, 0);
    while measured < WINDOWS && attempts < WINDOW_ATTEMPTS {
        attempts += 1;
        // SAFETY: the caller's contract.
        match unsafe { measure_window(tsc_limit) } {
            Window::Measured(rates) => {
                windows[measured] = rates;
                measured += 1;
            }
            Window::RanOut => {}
            Window::Stalled(waited) => return Err(waited),
        }
    }
    let windows = &windows[..measured];
    let spread = |rate: fn(&Rates) -> u64| {
        let values = windows.iter().map(rate);
        (values.clone().min().unwrap_or(0), values.max().unwrap_or(0))
    };
    let (apic, tsc) = (spread(|r| r.apic_ticks_per_ms), spread(|r| r.tsc_hz));
    log::info!(
        "HAL timer: {measured} PIT windows of 25 ms in {attempts}: APIC {}..{} ticks/ms, TSC {}..{} Hz",
        apic.0,
        apic.1,
        tsc.0,
        tsc.1
    );
    if measured == 0 {
        return Err(0);
    }
    Ok(median_rates(windows))
}

// ── APIC MMIO helpers ─────────────────────────────────────────────────────────

/// Read a 32-bit APIC register at `offset`: its MSR in x2APIC mode, its
/// MMIO word otherwise.
///
/// # Safety
/// In xAPIC mode, APIC MMIO must be mapped at `apic_reg(0)`; `offset` must
/// be a valid APIC register offset aligned to 16 bytes, readable in the
/// current mode.
#[inline]
unsafe fn apic_read(offset: u64) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        // SAFETY: x2APIC mode: every APIC register is an MSR (caller's offset).
        return unsafe { crate::msr::rdmsr(x2apic_msr(offset)) } as u32;
    }
    // SAFETY: caller guarantees mapping and valid offset.
    unsafe { core::ptr::read_volatile(apic_reg(offset) as *const u32) }
}

/// Write a 32-bit APIC register at `offset` (see [`apic_read`]).
///
/// # Safety
/// Same as `apic_read`.
#[inline]
pub(crate) unsafe fn apic_write(offset: u64, value: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        // SAFETY: x2APIC mode: every APIC register is an MSR (caller's offset).
        unsafe { crate::msr::wrmsr(x2apic_msr(offset), value as u64) };
        return;
    }
    // SAFETY: caller guarantees mapping and valid offset.
    unsafe { core::ptr::write_volatile(apic_reg(offset) as *mut u32, value) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The x2APIC MSRs of the registers this module drives (Intel SDM vol. 3A,
    /// table 11-6): a real machine's firmware may leave the APIC in x2APIC
    /// mode, where the MMIO page answers nothing.
    #[test]
    fn each_apic_register_has_its_x2apic_msr() {
        assert_eq!(x2apic_msr(APIC_ID), 0x802);
        assert_eq!(x2apic_msr(APIC_ICR_LOW), 0x830, "the whole ICR in x2APIC mode");
        assert_eq!(x2apic_msr(APIC_EOI), 0x80B);
        assert_eq!(x2apic_msr(APIC_SVR), 0x80F);
        assert_eq!(x2apic_msr(APIC_TIMER_LVT), 0x832);
        assert_eq!(x2apic_msr(APIC_LVT_LINT0), 0x835);
        assert_eq!(x2apic_msr(APIC_LVT_LINT1), 0x836);
        assert_eq!(x2apic_msr(APIC_TIMER_INIT), 0x838);
        assert_eq!(x2apic_msr(APIC_TIMER_CURRENT), 0x839);
        assert_eq!(x2apic_msr(APIC_TIMER_DIVIDE), 0x83E);
        assert_eq!(x2apic_msr(APIC_IRR + 0x10 * u64::from(CLOCK_VECTOR / 32)), 0x826);
        assert_eq!(x2apic_msr(APIC_ISR + 0x10 * 7), 0x817);
    }

    #[test]
    fn the_highest_vector_is_that_of_the_last_register_with_a_bit() {
        let registers = |set: &'static [u8]| {
            move |index: u64| {
                set.iter().filter(|v| u64::from(**v) / 32 == index).fold(0, |bits, v| bits | 1u32 << (v % 32))
            }
        };
        assert_eq!(highest_vector(registers(&[])), None);
        assert_eq!(highest_vector(registers(&[0x30])), Some(0x30));
        assert_eq!(highest_vector(registers(&[0x30, CLOCK_VECTOR, 0xC1])), Some(CLOCK_VECTOR));
        assert_eq!(highest_vector(registers(&[0, 0xFF])), Some(0xFF));
    }

    /// A Raptor Lake laptop (i7-1355U: 38.4 MHz crystal, TSC ratio 136/2),
    /// whose chipset may gate the PIT: 2400 APIC ticks per millisecond at
    /// divide-by-16, a 2.6112 GHz TSC. A leaf without the crystal gives none.
    #[test]
    fn the_crystal_gives_the_apic_and_tsc_rates() {
        assert_eq!(crystal_rates(2, 136, 38_400_000), Some((2400, 2_611_200_000)));
        assert_eq!(crystal_rates(2, 136, 0), None);
        assert_eq!(crystal_rates(0, 0, 0), None);
    }

    /// Without the time-stamp counter's rate (on the host), the clock is
    /// periodic: each interrupt adds 1 ms, ten of them make one scheduler
    /// tick, and the precise time is the interrupt time.
    #[test]
    fn without_the_counter_each_interrupt_adds_a_millisecond() {
        assert_eq!(CLOCK_RESOLUTION, 10_000, "what NtQueryTimerResolution gives");
        let start = interrupt_time();
        let ticks: u32 = (0..TICK_INTERVAL_MS).map(|_| tick()).sum();
        assert_eq!(interrupt_time() - start, TICK_INTERVAL_MS * 10_000);
        assert_eq!(ticks, 1, "ten interrupts of 1 ms, one tick of 10 ms");
        assert_eq!(precise_time(), interrupt_time());
        assert_eq!(get_tick_count(), interrupt_time() / 10_000);
    }

    /// The scheduler ticks an interrupt completes: none between two
    /// multiples of 10 ms, one when it passes one, several when the host
    /// delivered the interrupt late. Counted by interrupts, the quantum would
    /// be ten times shorter at 1 ms (ADR-028).
    #[test]
    fn an_interrupt_completes_the_ticks_it_passes() {
        let tick = TICK_INTERVAL_MS * 10_000;
        assert_eq!(ticks_completed(10_000, 20_000), 0, "1 to 2 ms");
        assert_eq!(ticks_completed(90_000, 100_000), 1, "9 to 10 ms");
        assert_eq!(ticks_completed(99_999, 100_037), 1, "a TSC time just past 10 ms");
        assert_eq!(ticks_completed(100_037, 110_041), 0, "10 to 11 ms");
        assert_eq!(ticks_completed(5 * tick + 3, 8 * tick + 1), 3, "three ticks late");
        assert_eq!(ticks_completed(7 * tick, 7 * tick), 0, "the time did not move");
    }

    /// An APIC whose timer raises the clock interrupt `raised_at` periods
    /// after the watch starts, and a processor that takes it unless
    /// `masked`, watched over `periods`: what the watch saw, after how many
    /// periods.
    fn watched(periods: u32, raised_at: u32, masked: bool) -> (ClockWatch, u32) {
        use core::cell::Cell;
        let elapsed = Cell::new(0);
        let raised = || elapsed.get() >= raised_at;
        let period_ended = || {
            elapsed.set(elapsed.get() + 1);
            true
        };
        let seen = watch(periods, 100, period_ended, raised, || raised() && !masked);
        (seen, elapsed.get())
    }

    /// The clock interrupt raised late by a loaded host (`smoke` under TCG:
    /// none raised in 38 ms of the timer's count). Spinning 30 periods and
    /// looking, as `tpr_self_test` did, saw no interrupt at DISPATCH_LEVEL
    /// and none pending at HIGH_LEVEL. Counting only the periods where it
    /// is pending, the watch sees it taken, or masked over 30 periods.
    #[test]
    fn a_clock_interrupt_raised_late_is_still_watched() {
        assert_eq!(watched(30, 0, false), (ClockWatch::Taken, 0));
        assert_eq!(watched(30, 38, false), (ClockWatch::Taken, 38), "raised late, taken");
        assert_eq!(watched(30, 0, true), (ClockWatch::Masked, 30));
        assert_eq!(watched(30, 38, true), (ClockWatch::Masked, 68), "30 periods pending, after 38 without");
        assert_eq!(watched(30, 500, false), (ClockWatch::NotRaised, 100), "never raised");
    }

    /// A hypervisor that learns late that the IRQL dropped (VirtualBox on
    /// Hyper-V: 1 to 14 ms): the pending interrupt taken after a few periods
    /// was not masked; still pending after all of them, it is.
    #[test]
    fn a_pending_clock_interrupt_delivered_late_is_taken() {
        use core::cell::Cell;
        let delivered_after = |periods: u32| {
            let elapsed = Cell::new(0);
            let period_ended = || {
                elapsed.set(elapsed.get() + 1);
                true
            };
            watch(30, 100, period_ended, || true, || elapsed.get() >= periods)
        };
        assert_eq!(delivered_after(0), ClockWatch::Taken, "at the drop");
        assert_eq!(delivered_after(14), ClockWatch::Taken, "14 periods after the drop");
        assert_eq!(delivered_after(31), ClockWatch::Masked, "still masked");
    }

    /// Three clock interrupts lost (merged by the APIC while masked, or late
    /// from a virtual machine's host): the next one catches up with the
    /// time-stamp counter. Counted by interrupts, the clock lost them
    /// (GetTickCount at 64 % of the performance counter under TCG on a
    /// throttled Windows host, ADR-026).
    #[test]
    fn a_tick_catches_up_with_the_counter() {
        let ms = u64::from(CLOCK_RESOLUTION);
        assert_eq!(next_interrupt_time(10 * ms, Some(11 * ms + 37)), 11 * ms + 37);
        assert_eq!(next_interrupt_time(10 * ms, Some(14 * ms)), 14 * ms);
        // Never back, never stuck without the counter.
        assert_eq!(next_interrupt_time(10 * ms, Some(9 * ms)), 10 * ms);
        assert_eq!(next_interrupt_time(10 * ms, None), 11 * ms);
    }

    /// The clocks of a virtual machine, which all count the host's time: the
    /// PIT at 1.193182 MHz from 0xFFFF, the APIC timer at 62.5 MHz (QEMU's
    /// 1 GHz divided by 16) from its maximum, the TSC at 2.6 GHz. A reading
    /// at `ns` lasting `width_ns`, the PIT and APIC read in its middle.
    fn reading_at(ns: u64, width_ns: u64) -> ClockReading {
        let middle = ns + width_ns / 2;
        ClockReading {
            pit: 0xFFFF - (middle * PIT_HZ / 1_000_000_000) as u16,
            apic: u32::MAX - (middle / 16) as u32,
            tsc_before: ns * 26 / 10,
            tsc_after: (ns + width_ns) * 26 / 10,
        }
    }

    const MS: u64 = 1_000_000;

    /// A window of 25 ms gives the rates of the clocks: 62 500 APIC ticks
    /// per millisecond, a 2.6 GHz TSC (to the PIT's tick: 0.004 %, 2 APIC
    /// ticks).
    #[test]
    fn a_window_gives_the_rates_of_its_clocks() {
        let rates = window_rates(reading_at(MS, 2_000), reading_at(26 * MS, 2_000)).unwrap();
        assert!(rates.apic_ticks_per_ms.abs_diff(62_500) <= 2, "{rates:?}");
        assert!(rates.tsc_hz.abs_diff(2_600_000_000) < 2_600_000_000 / 20_000, "{rates:?}");
        assert_eq!(window_rates(reading_at(MS, 0), reading_at(MS, 0)), None, "the PIT did not count");
        // The first reading before the count was loaded: the end of the
        // previous window, 35 706. Read against it, the count loaded from
        // 0xFFFF seems to have counted a window already: the last reading
        // comes at once, above the first.
        let stale = ClockReading { pit: 0xFFFF - WINDOW_PIT_TICKS, ..reading_at(MS, 2_000) };
        let next = reading_at(MS + 20_000, 2_000);
        assert!(stale.pit.wrapping_sub(next.pit) >= WINDOW_PIT_TICKS, "the poll ends at once");
        assert_eq!(window_rates(stale, next), None, "a count from before the load");
    }

    /// The host stops the processor for 1 ms just as the count runs out:
    /// the last reading comes 1 ms late, and the rates do not change. Ending
    /// the window when the processor saw the count run out, as before,
    /// counted the stop: 10 % fast over 10 ms (up to 64 % seen under TCG).
    #[test]
    fn a_stop_of_the_host_costs_nothing() {
        let first = reading_at(MS, 2_000);
        let on_time = window_rates(first, reading_at(26 * MS, 2_000)).unwrap();
        let late = window_rates(first, reading_at(27 * MS, 2_000)).unwrap();
        assert!(late.apic_ticks_per_ms.abs_diff(on_time.apic_ticks_per_ms) <= 2, "{late:?} {on_time:?}");
        assert!(late.tsc_hz.abs_diff(on_time.tsc_hz) < on_time.tsc_hz / 20_000, "{late:?} {on_time:?}");
        // The terminal count of a 10 ms one-shot, seen 1 ms late.
        let seen = reading_at(11 * MS, 0);
        let counted_until_seen = u64::from(u32::MAX - seen.apic);
        assert_eq!((counted_until_seen + 5) / 10, 68_750, "the old calibration, 10 % fast");
    }

    /// The narrowest reading is kept: the host stopped the processor in the
    /// middle of the wide one.
    #[test]
    fn the_narrowest_reading_is_kept() {
        let readings = [reading_at(MS, 3_000), reading_at(MS + 5_000, 800), reading_at(MS + 9_000, 4 * MS)];
        assert_eq!(narrowest(&readings), Some(readings[1]));
        assert_eq!(narrowest(&[]), None);
    }

    /// The medians leave out a window measured wrong, each rate on its own.
    #[test]
    fn the_medians_leave_out_an_odd_window() {
        let windows = [
            Rates { apic_ticks_per_ms: 62_501, tsc_hz: 2_600_100_000 },
            Rates { apic_ticks_per_ms: 70_489, tsc_hz: 2_886_901_600 },
            Rates { apic_ticks_per_ms: 62_499, tsc_hz: 2_599_900_000 },
        ];
        assert_eq!(median_rates(&windows), Rates { apic_ticks_per_ms: 62_501, tsc_hz: 2_600_100_000 });
        assert_eq!(median_rates(&windows[..1]), windows[0]);
    }

    /// The counter's time in 100 ns, exact and without overflow: a 2.6112 GHz
    /// TSC after one second, after a year, and near the end of its 64 bits.
    #[test]
    fn counter_ticks_become_100ns_units() {
        const TSC_HZ: u64 = 2_611_200_000;
        assert_eq!(to_100ns(TSC_HZ, TSC_HZ), 10_000_000);
        assert_eq!(to_100ns(TSC_HZ / 1000 * 15 + TSC_HZ / 2000, TSC_HZ), 155_000);
        let year = 365 * 24 * 3600;
        assert_eq!(to_100ns(TSC_HZ * year, TSC_HZ), year * 10_000_000);
        assert_eq!(
            to_100ns(u64::MAX, TSC_HZ),
            u64::MAX / TSC_HZ * 10_000_000 + u64::MAX % TSC_HZ * 10_000_000 / TSC_HZ
        );
    }
}
