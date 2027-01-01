//! Kernel entry point — called by the bootloader after ExitBootServices().
//!
//! Initialisation order (mirrors NT startup sequence):
//!   1. HAL        — GDT, IDT, serial, IRQL, APIC timer (enables interrupts)
//!   2. Mm         — PFN database from the BootInfo memory map (`mm::pfn`)
//!   3. Pools      — nonpaged and paged pools (`mm::pool`), which grow on
//!      demand; the nonpaged pool is Rust's global allocator
//!   4. Executive  — Ke, Ob, Ps, Io stubs (Phase 2)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
mod clock_check;
mod disk;
mod dma;
mod hardware;
mod input;
mod lazy_writer;
mod net;
mod pnp;
mod shared_data;
mod smp;
mod sound;
mod srm;
mod storage;
mod svga;
mod sys;
mod syscall;
mod usb;
mod userland;

use abi::BootInfo;
use core::arch::asm;
use x86_64::{
    instructions::segmentation::{Segment, DS, ES, SS},
    structures::gdt::SegmentSelector,
    structures::paging::PageTableFlags,
    PhysAddr, VirtAddr,
};

/// Kernel heap — the nonpaged pool (`mm::pool`): size classes for small
/// blocks, merged page runs for large ones, growing on demand and giving
/// pages back. `heap_self_test` and `pool_self_test` check it at every boot.
#[global_allocator]
static ALLOCATOR: mm::pool::GlobalPool = mm::pool::GlobalPool;

/// The pool behind the global allocator.
const HEAP: &mm::pool::Pool<mm::pool::KernelBacking> = &mm::pool::NONPAGED_POOL;

// ── KernelPageMapper ─────────────────────────────────────────────────────────
//
// Implements `mm::PageMapper` using the buddy allocator + the kernel's
// active page tables (OffsetPageTable).  Passed to `mm::virtual_alloc::allocate`
// and `free` so user-mode allocations get real physical backing.
//
// # IRQL: PASSIVE_LEVEL only.
// Both the buddy lock and OffsetPageTable::map_to are spinlock-protected.

/// Gives the clock the legacy loader's KUSER_SHARED_DATA page to update, by
/// its kernel alias (HHDM): its user address (`SHARED_USER_DATA32_VA`) is
/// that page only in the system address space, where the legacy processes
/// run. A Ps process's thread may be current at a tick, and there the same
/// address is its read-only shared page: written at CLOCK_LEVEL, it stopped
/// the system (STOP 0x0A) once `services.exe` and `lsass.exe` outlived the
/// `smss` probe.
fn set_legacy_shared_data(pt: &mm::MmPageTables, hhdm_offset: u64) {
    let va = x86_64::VirtAddr::new(u64::from(ps::loader::SHARED_USER_DATA32_VA));
    let phys = pt.translate(va).expect("setup_process maps the legacy KUSER_SHARED_DATA");
    hal::timer::set_shared_user_data_addr(Some(phys.as_u64() + hhdm_offset));
}

struct KernelPageMapper {
    pt: mm::MmPageTables,
}

impl mm::virtual_alloc::PageMapper for KernelPageMapper {
    fn commit_page(
        &mut self,
        virt_addr: u64,
        writable: bool,
        executable: bool,
        user: bool,
    ) -> Result<(), abi::ntstatus::NtStatus> {
        // Idempotent: skip if the VA is already mapped as a USER_ACCESSIBLE 4 KiB page.
        // DO NOT zero — the page may contain live data (e.g., game stack being reused).
        // Fresh pages are zeroed below instead.
        if let Some((_p, f)) = self.pt.translate_flags(VirtAddr::new(virt_addr)) {
            use x86_64::structures::paging::PageTableFlags as F;
            if f.contains(F::USER_ACCESSIBLE) && !f.contains(F::HUGE_PAGE) {
                return Ok(());
            }
        }

        let pfn = mm::pfn::allocate_page(mm::pfn::PageUsage::UserPrivate).ok_or(abi::ntstatus::STATUS_NO_MEMORY)?;

        let phys = PhysAddr::new(pfn.to_phys());
        let virt = VirtAddr::new(virt_addr);

        let mut flags = PageTableFlags::PRESENT;
        if writable {
            flags |= PageTableFlags::WRITABLE;
        }
        if !executable {
            flags |= PageTableFlags::NO_EXECUTE;
        }
        if user {
            flags |= PageTableFlags::USER_ACCESSIBLE;
        }

        // SAFETY: virt is a freshly claimed user-mode address; phys is a
        //         fresh page-aligned frame.
        unsafe { self.pt.map_page(virt, phys, flags) };

        // Zero the page — Windows guarantees MEM_COMMIT pages are zeroed.
        // Without this, .bss sections contain stale data from recycled frames.
        // SAFETY: the page was just mapped at `virt`; writing 4096 zeros is valid.
        unsafe {
            core::ptr::write_bytes(virt_addr as *mut u8, 0, 4096);
        }
        Ok(())
    }

    fn decommit_page(&mut self, virt_addr: u64) {
        let virt = VirtAddr::new(virt_addr);
        // SAFETY: virt_addr was previously mapped by commit_page; single-CPU
        //         Phase 2 — no concurrent unmap possible.
        let frame = unsafe { self.pt.unmap_page(virt) }; // also flushes TLB
        mm::pfn::free_page(mm::Pfn(frame.start_address().as_u64() / 4096));
    }

    fn protect_page(&mut self, virt_addr: u64, protect: mm::vad::PageProtect) {
        let flags = mm::MmPageTables::leaf_flags(protect.writable(), protect.executable(), true);
        // SAFETY: virt_addr was previously mapped by commit_page; the VAD has
        //         just given the page these rights.
        unsafe { self.pt.update_flags(VirtAddr::new(virt_addr), flags) };
    }
}

/// Kernel entry point.
///
/// # Safety
/// - Called exactly once by the bootloader.
/// - CPU is in 64-bit long mode, interrupts disabled on entry.
/// - `boot_info_ptr` points to a valid, static `BootInfo` in the HHDM, and
///   the stack is in the HHDM too.
/// - The bootloader's identity map [0, 4 GiB) and HHDM are active; the
///   identity map is removed at the start of phase 1.
///
/// # IRQL: HIGH on entry; drops to PASSIVE after `hal::init()`.
///
/// Placed in `.text.entry`, first in the text segment. The bootloader jumps
/// here through the ELF entry point, at the kernel's link address.
#[no_mangle]
#[link_section = ".text.entry"]
pub unsafe extern "C" fn kernel_main(boot_info_ptr: *const BootInfo) -> ! {
    extern "C" {
        static __bss_start: u8;
        static __bss_end: u8;
    }
    unsafe {
        let start = core::ptr::addr_of!(__bss_start) as usize;
        let end = core::ptr::addr_of!(__bss_end) as usize;
        if end > start {
            core::ptr::write_bytes(start as *mut u8, 0, end - start);
        }
    }

    // ── 1. HAL: GDT, IDT, serial, IRQL, APIC timer ──────────────────────────
    // SAFETY: first call; CPU in clean state with interrupts disabled.
    // hal::init() registers the serial logger, then enables interrupts.
    unsafe { hal::init() };
    set_kernel_segments();

    // ── Validate BootInfo ────────────────────────────────────────────────────
    // SAFETY: boot_info_ptr provided by the bootloader, in the HHDM.
    let boot_info: &'static BootInfo = unsafe {
        assert!(!boot_info_ptr.is_null(), "null BootInfo pointer");
        let bi = &*boot_info_ptr;
        assert!(bi.is_valid(), "invalid BootInfo magic: {:#x}", bi.magic);
        bi
    };

    // Store HHDM offset for the page-fault handler's page-table walk and for
    // APIC MMIO, which stops using the identity map from here on.
    hal::set_hhdm_offset(boot_info.hhdm_offset);

    // ── 1.5. Framebuffer console ─────────────────────────────────────────────
    // Init before the first log::info! so kernel messages appear on screen.
    // The GOP framebuffer is reachable at hhdm_offset + framebuffer.base:
    // inside the HHDM on QEMU/VBox, mapped there by the bootloader on a PC
    // whose graphics aperture lies above 4 GiB. The boot splash takes the
    // screen at once: the journal keeps going to COM1 alone until win32k or a
    // fatal screen takes over, or the end of phase 1 without win32k.
    hal::fb::init(&boot_info.framebuffer, boot_info.hhdm_offset);
    hal::splash::show();

    log::info!("micro-nt-os kernel_main — Phase 1");
    log::info!(
        "BootInfo: kernel={:#x}+{}B  HHDM={:#x}  regions={}",
        boot_info.kernel_phys_base,
        boot_info.kernel_size,
        boot_info.hhdm_offset,
        boot_info.memory_map_len,
    );
    // Before anything that can stop the system, so the STOP screen names the
    // functions on the stack.
    register_symbols(boot_info);

    // ── 2. Mm: feed buddy allocator from BootInfo memory map ─────────────────
    // Pass the true kernel physical end (including BSS) so the buddy never
    // hands out BSS frames as page-table pages, which would alias statics.
    // The bootloader laid the whole ELF image, BSS included, out in one block.
    let kernel_end_phys = boot_info.kernel_phys_base + boot_info.kernel_size;
    mm::init(boot_info, kernel_end_phys);
    check_kernel_wx(boot_info.hhdm_offset);

    // ── 3. Pools: their address ranges, and a first chunk mapped ─────────────
    // SAFETY: once, right after mm::init, before the first allocation.
    unsafe { mm::pool::init() };
    log::info!(
        "pools: nonpaged at {:#x} ({} KiB mapped), paged at {:#x} ({} KiB mapped), growing on demand",
        mm::pool::NONPAGED_POOL_START,
        mm::pool::NONPAGED_POOL.capacity() / 1024,
        mm::pool::PAGED_POOL_START,
        mm::pool::PAGED_POOL.capacity() / 1024,
    );

    // Smoke-test: Box allocation forces a real heap use.
    {
        let _probe = alloc::boxed::Box::new(0xDEAD_BEEF_u64);
        log::info!("heap: Box allocation probe OK");
    }

    // ── 3b. Guarded kernel stacks (M0, 02 §4.2) ──────────────────────────────
    // From here on every kernel stack comes from mm::kstack, with an unmapped
    // guard page below it: an overflow faults, and the #DF/#PF handlers print
    // a STOP screen naming it instead of corrupting memory or triple-faulting.
    hal::idt::set_stack_guard_hook(Some(kstack_guard_hit));
    // Faults on user addresses go to Mm first: demand-zero and guard pages of
    // the address spaces (mm::fault).
    hal::idt::set_page_fault_hook(Some(mm::fault::page_fault_hook));

    // Ring-3 → ring-0 entry: RSP0 until a user thread installs its own, and
    // SYSENTER_ESP (shared by all threads until the trap rework of M3).
    let entry_stack = mm::kstack::allocate().expect("no kernel stack for syscall entry");
    // SAFETY: entry_stack is reserved for ring-3 entry for the life of the system.
    unsafe {
        hal::gdt::set_kernel_stack_top(entry_stack.top);
        hal::sysenter::set_entry_stack(entry_stack.top);
    }

    // The boot thread leaves the bootloader's unguarded stack for good.
    let boot_stack = mm::kstack::allocate().expect("no kernel stack for the boot thread");
    log::info!(
        "kstack: boot thread on guarded stack {:#x}..{:#x}, syscall entry {:#x}..{:#x}",
        boot_stack.bottom,
        boot_stack.top,
        entry_stack.bottom,
        entry_stack.top,
    );
    // SAFETY: boot_stack is a fresh 16-byte aligned stack owned by the boot
    // thread for the life of the system. kernel_main_phase1 never returns, so
    // nothing on the bootloader stack is used again.
    unsafe {
        asm!(
            "mov rsp, {top}",
            "xor ebp, ebp",
            "call {phase1}",
            "ud2",
            top = in(reg) boot_stack.top,
            phase1 = sym kernel_main_phase1,
            in("rdi") boot_info_ptr,
            options(noreturn),
        );
    }
}

/// Rest of the boot sequence, on the boot thread's guarded kernel stack.
///
/// # IRQL
/// PASSIVE_LEVEL.
extern "C" fn kernel_main_phase1(boot_info_ptr: *const BootInfo) -> ! {
    // SAFETY: kernel_main validated this pointer before switching stacks.
    let boot_info: &'static BootInfo = unsafe { &*boot_info_ptr };

    remove_identity_map(boot_info.hhdm_offset);

    if cfg!(feature = "test-stack-overflow") {
        provoke_stack_overflow();
    }

    heap_self_test();
    pfn_self_test();
    pool_self_test();
    symbols_self_test();

    // ── 4. Executive initialisation ───────────────────────────────────────────
    x86_64::instructions::interrupts::disable();
    set_kernel_segments();
    let idle_stack = mm::kstack::allocate().expect("no kernel stack for the idle thread");
    // SAFETY: idle_stack is reserved for the idle thread for the life of the system.
    unsafe { ke::init(idle_stack.top) };
    ob::init();
    for ty in [
        &mm::section::SECTION_TYPE,
        &ps::eprocess::PROCESS_TYPE,
        &ps::ethread::THREAD_TYPE,
        &io_manager::FILE_TYPE,
        &io_manager::DEVICE_TYPE,
        &io_manager::IO_COMPLETION_TYPE,
        &cm::KEY_TYPE,
        &ex::EVENT_TYPE,
        &ex::KEYED_EVENT_TYPE,
        &ex::SEMAPHORE_TYPE,
        &ex::TIMER_TYPE,
        &lpc::PORT_TYPE,
        &se::TOKEN_OBJECT_TYPE,
        &win32k::winsta::WINDOW_STATION_TYPE,
        &win32k::desktop::DESKTOP_TYPE,
    ] {
        ob::namespace().register_type(ty).expect("an object type registered twice");
    }
    // The keyed event a null handle stands for (ntdll's critical sections).
    let global: ob::ObjectRef = ex::keyed_event::global();
    ob::namespace()
        .insert(&global, ex::keyed_event::GLOBAL_NAME, None, abi::object::OBJ_PERMANENT)
        .expect("the keyed event of critical sections");
    cm::init();
    match hardware::mount_hardware_hive() {
        Ok(identifier) => log::info!(
            "[boot] HARDWARE hive mounted at \\REGISTRY\\MACHINE\\HARDWARE: CentralProcessor\\0 = {identifier}, {}",
            core::str::from_utf8(&hal::cpuid::vendor()).unwrap_or("?")
        ),
        Err(status) => log::error!("[boot] HARDWARE hive refused: {status}"),
    }
    ps::init();
    io_manager::init(boot_info.ramdisk_phys_base, boot_info.ramdisk_size, boot_info.hhdm_offset);
    disk::start();
    mount_boot_volumes(storage::start());
    fat_smoke_probe();

    // Wire preemptive round-robin: each clock tick ends the quantum, and the
    // DISPATCH interrupt (timer ISR below DISPATCH_LEVEL, or IRQL drop) drains
    // the DPC queue, then runs schedule(); the APC interrupt delivers the
    // current thread's kernel APCs. Registered after ke::init() (scheduler
    // table ready) and before interrupts re-enable.
    hal::irql::set_dispatch_hook(Some(ke::dpc::ki_dispatch_interrupt));
    hal::irql::set_apc_hook(Some(ke::apc::ki_apc_interrupt));
    hal::timer::set_clock_hook(Some(ke::clock::ki_clock_interrupt));
    sys::gates::install();
    sys::exceptions::install();
    // From here on (a current thread for Ke), in a critical region: the page
    // of a file's section is read at its fault (ADR-024).
    hal::idt::set_page_fault_hook(Some(sys::exceptions::page_fault_hook));
    sys::apc::install();
    shared_data::init();
    win32k::init().expect("the USER shared section");
    // What win32k gives back at the end of a GUI thread, then of its process.
    ps::set_win32_callouts(win32k::destroy::thread_exit, win32k::destroy::process_exit);
    // The display driver: Bochs DISPI (QEMU's and VirtualBox's VGA), which
    // changes modes; else the UEFI framebuffer, if the loader found one.
    // SAFETY: the HHDM maps [0, 4 GiB) for good, and `bochs_dispi` checks
    // that its framebuffer lies below 4 GiB; only the driver and the boot
    // console write to it.
    if let Some(driver) = unsafe { bochs_dispi::BochsDispi::probe(boot_info.hhdm_offset) } {
        log::info!(
            "[boot] display: {}, {} MiB, {} modes",
            win32k::display::DisplayDriver::description(&driver),
            driver.memory() >> 20,
            win32k::display::DisplayDriver::modes(&driver).len()
        );
        win32k::display::install(alloc::boxed::Box::new(driver));
    } else {
        // SAFETY: the HHDM maps the GOP framebuffer for good (inside
        // [0, 4 GiB), or added by the bootloader above it: a PC's graphics
        // aperture); only gopfb and the boot console write to it.
        match unsafe { gopfb::GopFramebuffer::new(&boot_info.framebuffer, boot_info.hhdm_offset) } {
            Some(driver) => win32k::display::install(alloc::boxed::Box::new(driver)),
            None => log::info!("[boot] no display: no GOP framebuffer of a known format"),
        }
    }
    // What the SVGA II card offers (VirtualBox's, 3D included), if there is one.
    svga::start();
    // The network card (M9) and the thread of its TCP/IP stack.
    net::start();
    // The controllers of the USB ports (M9), and the thread of each.
    usb::start();
    hal::idt::set_user_fault_hook(Some(user_fault));
    // What NtShutdownSystem needs to power the machine off, and to restart it.
    hal::acpi::init(boot_info.rsdp_phys);
    match hal::acpi::soft_off() {
        Some(off) => log::info!(
            "[boot] ACPI: power off through PM1a_CNT {:#x}, SLP_TYPa {} of \\_S5_",
            off.pm1a_control,
            off.sleep_type_a
        ),
        None => log::info!("[boot] ACPI: no \\_S5_ found: power off halts the processor"),
    }
    match hal::acpi::reset_register() {
        Some(hal::acpi::ResetRegister { port, value }) => {
            log::info!("[boot] ACPI: restart through the port {port:#x}, value {value:#x}")
        }
        None => log::info!("[boot] ACPI: no reset register: restart through the 8042 or the chipset"),
    }

    x86_64::instructions::interrupts::enable();
    // The keyboard to win32k (once it has the screen).
    input::start();
    // The hives and the volumes written back every second.
    lazy_writer::start();
    match srm::start() {
        Ok(()) => log::info!(
            "[boot] Se: {}, {} and {}, waiting for lsass",
            srm::LSA_AUTHENTICATION_INITIALIZED,
            srm::COMMAND_PORT,
            srm::LSA_INIT_EVENT
        ),
        Err(status) => log::error!("[boot] Se: the reference monitor's command server refused: {status}"),
    }
    // Raises starved threads every second (ke::sched).
    spawn_kernel_thread(
        ke::balance::BALANCE_SET_MANAGER_PRIORITY,
        ke::balance::ke_balance_set_manager,
        core::ptr::null_mut(),
    );
    tpr_self_test();
    spurious_interrupt_self_test();
    clock_self_test();
    deferred_preemption_self_test();
    quantum_self_test();
    dpc_self_test();
    ke_self_test();
    clock_check::at_rest("smoke", 1);
    clock_check::check_short_waits("smoke", 0, clock_check::measure_short_waits());
    clock_check::check_periodic_timer("smoke");
    boost_self_test();
    apc_self_test();
    address_space_self_test();
    vad_self_test();
    demand_paging_self_test();
    copy_race_self_test();
    kernel_stack_self_test();
    out_of_page_tables_self_test();
    section_self_test();
    system_view_self_test();
    object_manager_self_test();
    process_self_test();
    system_service_self_test();
    early_exit_self_test();
    suspend_self_test();
    loader_services_self_test();
    registry_self_test();
    registry_write_self_test();
    object_directory_self_test();
    file_self_test();
    file_write_self_test();
    install_lock_self_test();
    #[cfg(feature = "test-install")]
    install_prepare_self_test();
    section_service_self_test();
    event_service_self_test();
    keyed_event_self_test();
    process_settings_self_test();
    win32k_self_test();
    window_station_self_test();
    desktop_self_test();
    #[cfg(feature = "test-resolution")]
    resolution_self_test();
    message_queue_self_test();
    lpc_connection_self_test();
    process_memory_self_test();
    shared_section_self_test();
    process_creation_self_test();
    port_self_test();
    security_self_test();
    information_services_self_test();
    duplicate_object_self_test();
    thread_information_self_test();
    impersonation_self_test();
    trap_gate_self_test();
    user_callback_self_test();
    exception_self_test();
    user_apc_self_test();
    system_dll_self_test();
    x87_exception_self_test();
    fpu_self_test();
    if cfg!(feature = "test-ke-events") {
        event_ping_pong_test(ke::sched::NORMAL_PRIORITY, "equal priorities");
        event_ping_pong_test(ke::sched::NORMAL_PRIORITY + 1, "pinger above ponger");
    }
    if cfg!(feature = "test-fpu") {
        fpu_parallel_test();
    }
    if cfg!(feature = "test-clock-rtc") {
        clock_rtc_test();
    }
    if cfg!(feature = "test-ke-starvation") {
        starvation_test();
    }
    #[cfg(feature = "test-vmsvga")]
    svga::self_test();
    #[cfg(feature = "test-net")]
    net::self_test();
    if cfg!(feature = "test-bugcheck") {
        bugcheck_test_outer();
    }
    if cfg!(feature = "test-page-fault-irql") {
        page_fault_irql_test();
    }
    if cfg!(feature = "test-page-fault-access-violation") {
        page_fault_access_violation_test();
    }
    if cfg!(feature = "test-critical-process") {
        critical_object_test(false);
    }
    if cfg!(feature = "test-critical-thread") {
        critical_object_test(true);
    }
    if cfg!(feature = "test-hard-error") {
        hard_error_test();
    }

    // The other processors of the MADT (ADR-029), once the self-tests, tuned
    // for one processor, have run: they schedule threads from then on.
    smp::start(boot_info.rsdp_phys);
    let processors = hal::pcr::active_count();
    if processors > 1 {
        match hardware::add_processors(processors) {
            Ok(()) => log::info!("[boot] HARDWARE hive: {processors} processors"),
            Err(status) => log::error!("[boot] HARDWARE hive: the processors refused: {status}"),
        }
    }

    // ReactOS's ntdll, if the boot disk has it: the system DLL from now on,
    // and a native program under it (spike S1).
    userland::install_system_dll();
    userland::install_nls_tables();
    userland::mount_system_hive();
    userland::mount_machine_hives();
    // The display mode the registry keeps, before win32k draws.
    sys::display::apply_registry_mode();
    // The sound card, its filter and its interfaces (ADR-030), once the
    // SYSTEM hive is there.
    sound::start();
    // What draws through the SVGA II card, if it does (ADR-033).
    svga::register();
    // What opens the sockets of the programs (M9).
    net::register();
    userland::install_fonts();
    if cfg!(feature = "test-persistence") {
        persistence_test();
    }
    userland::run_native_probe();
    userland::run_boot_programs();
    if cfg!(feature = "test-smss") {
        userland::run_smss_probe();
    }

    // ── 5a. Phase 3: auto-run HELLO.EXE from FAT if present ──────────────────
    // Silently skipped if HELLO.EXE is not on the ramdisk.
    // Emits "[smoke] HELLO.EXE ran ok" on success (not required by tests/boot/).
    try_run_hello_exe(boot_info.hhdm_offset);

    // ── 5a2. Phase 3: DXVK DLL chain load test ────────────────────────────────
    // Attempts to load D3D8.DLL from the FAT ramdisk (triggers d3d9.dll dep).
    // Both resolve imports against vulkan-1.dll / kernel32.dll stub modules.
    try_load_dxvk_chain();

    // ── 5b. Phase 2: PE loader smoke test + process setup ─────────────────────
    log::info!("heap before loader_demo: used={} free={}", HEAP.used(), HEAP.free(),);
    let ring3_ctx = loader_demo(boot_info.hhdm_offset);

    // ── Ready ─────────────────────────────────────────────────────────────────
    // Every page allocated and freed so far, by the loader and the ring-3
    // programs too, went through the PFN database.
    if let Err(why) = mm::pfn::check() {
        panic!("PFN database out of step with the free lists: {why}");
    }
    let pages = mm::pfn::stats();
    log::info!("[smoke] Mm: PFN database consistent at the end of phase 1: {pages}");

    // End of phase 1: the boot scenarios (tests/boot/) wait for this line.
    log::info!("kernel: phase 1 done — ticks: {}, free_pages: {}", hal::timer::get_tick_count(), pages.free);
    // ── Phase 2.5: scheduler-based ring-3 launch ─────────────────────────────
    //
    // Register the initial user-mode process as a scheduler thread.  The timer
    // ISR will switch to it the next time schedule() runs pick_next() and finds
    // this thread in the Ready queue.
    //
    // We no longer call jump_to_ring3_32() directly here; instead the scheduler
    // handles the ring-0→ring-3 transition via ring3_iretq_trampoline when it
    // first context-switches to this thread, and the boot thread stays idle.
    let (entry_point, stack_top) = ring3_ctx;

    log::info!("kernel_main: spawning user thread  entry={:#010x}  usp={:#010x}", entry_point, stack_top,);

    let user_tid = spawn_user_thread(entry_point, stack_top)
        .expect("kernel_main: scheduler full — cannot spawn initial user thread");

    log::info!("kernel_main: user thread TID={} spawned", user_tid);

    // win32k owns the screen once it has drawn on it (an input desktop).
    // Without the user land nothing draws: the splash gives the screen to the
    // journal. Either way the boot thread idles.
    if win32k::display::acquired() {
        log::info!("kernel_main: win32k owns the display");
    } else {
        hal::fb::show_console();
        log::info!("kernel_main: win32k has not drawn: the journal takes the screen");
    }
    loop {
        x86_64::instructions::hlt();
    }
}

/// A user-mode exception that has no trap frame (`hal::idt`, interrupts
/// masked: #NM, which nothing raises since CR0.TS is never set): the process
/// of a Ps thread ends with the code, as an unhandled exception would end it,
/// and the thread at once: there is no frame to go back with; a thread of the
/// legacy loader just ends.
///
/// # IRQL
/// PASSIVE_LEVEL, from user mode. Does not return.
fn user_fault(exception: abi::ntstatus::NtStatus) {
    // Ps runs the process down with interrupts enabled, as from a system call.
    x86_64::instructions::interrupts::enable();
    ps::terminate_current_process(exception);
    // Its end is requested, or being requested by another processor.
    while !ke::sched::current_thread_end_requested() {
        core::hint::spin_loop();
    }
    ps::end_current_thread();
}

/// Spawns a ring-3 thread on a fresh guarded kernel stack (`mm::kstack`).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub(crate) fn spawn_user_thread(entry32: u32, stack32: u32) -> Option<usize> {
    let kstack = mm::kstack::allocate()?;
    let start = ke::sched::UserThreadStart {
        directory_table_base: mm::address_space::system_directory_table_base(),
        kernel_stack_top: kstack.top,
        entry: entry32,
        stack: stack32,
        teb: ps::loader::TEB32_VA,
        owner: core::ptr::null(),
        tid: core::ptr::null(),
        ready: true,
    };
    // SAFETY: kstack was just allocated for this thread alone and is never
    // freed; the system address space lives forever.
    unsafe { ke::sched::create_user_thread(&start) }
}

/// Churns the pool with the pattern blamed for the old heap "corruption"
/// (B-tree nodes mixed with ~12 KiB blocks, audit §4.2), checking every value
/// and every block, then checks that freeing gave all the memory back.
/// Prints `[smoke] heap self-test ok`, which the smoke test requires.
///
/// # IRQL
/// PASSIVE_LEVEL, before any other thread exists (exact `used()` accounting).
fn heap_self_test() {
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    const ROUNDS: u32 = 2000;
    let used_before = HEAP.used();
    let mut peak = used_before;
    {
        let mut map: BTreeMap<u32, u64> = BTreeMap::new();
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for round in 0..ROUNDS {
            map.insert(round, u64::from(round) * 3);
            if round % 4 == 3 {
                map.remove(&(round - 2));
            }
            if round % 50 == 0 {
                blocks.push(alloc::vec![round as u8; 12 * 1024]);
                if blocks.len() > 8 {
                    let old = blocks.remove(0);
                    assert!(old.iter().all(|&b| b == old[0]), "heap self-test: 12 KiB block overwritten");
                }
            }
            peak = peak.max(HEAP.used());
        }
        for (key, value) in &map {
            assert_eq!(*value, u64::from(*key) * 3, "heap self-test: BTreeMap value overwritten");
        }
        for block in &blocks {
            assert!(block.iter().all(|&b| b == block[0]), "heap self-test: 12 KiB block overwritten");
        }
    }
    assert_eq!(HEAP.used(), used_before, "heap self-test: memory not given back");
    log::info!(
        "[smoke] heap self-test ok: {} rounds, peak {} KiB, back to {} bytes used",
        ROUNDS,
        (peak - used_before) / 1024,
        used_before,
    );
}

/// Checks that the kernel image is W^X as the bootloader mapped it (ADR-014):
/// every page of .text is RX, of .rodata R, of .data/.bss RW + NX, and the CPU
/// enforces it (CR0.WP, EFER.NXE). Prints `[smoke] kernel W^X ok`, which the
/// smoke test requires.
///
/// # IRQL
/// PASSIVE_LEVEL.
fn check_kernel_wx(hhdm_offset: u64) {
    use x86_64::registers::control::{Cr0, Cr0Flags};
    use x86_64::registers::model_specific::{Efer, EferFlags};
    use x86_64::structures::paging::PageTableFlags as F;

    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __data_end: u8;
    }

    assert!(Cr0::read().contains(Cr0Flags::WRITE_PROTECT), "W^X: CR0.WP is off");
    assert!(Efer::read().contains(EferFlags::NO_EXECUTE_ENABLE), "W^X: EFER.NXE is off");

    // SAFETY: hhdm_offset is the bootloader's HHDM; CR3 holds the kernel tables.
    let pt = unsafe { mm::MmPageTables::new(hhdm_offset) };
    let check = |name: &str, start: *const u8, end: *const u8, writable: bool, executable: bool| {
        let (start, end) = (start as u64, end as u64);
        for va in (start..end).step_by(4096) {
            let (_, flags) = pt
                .translate_flags(VirtAddr::new(va))
                .unwrap_or_else(|| panic!("W^X: {} page {:#x} is not mapped", name, va));
            assert_eq!(flags.contains(F::WRITABLE), writable, "W^X: {} page {:#x} writable", name, va);
            assert_eq!(!flags.contains(F::NO_EXECUTE), executable, "W^X: {} page {:#x} executable", name, va);
        }
        (end - start) / 4096
    };
    // Only the addresses of the linker symbols are taken, never their contents.
    let text = check(".text", core::ptr::addr_of!(__text_start), core::ptr::addr_of!(__text_end), false, true);
    let rodata = check(".rodata", core::ptr::addr_of!(__rodata_start), core::ptr::addr_of!(__rodata_end), false, false);
    let data = check(".data/.bss", core::ptr::addr_of!(__data_start), core::ptr::addr_of!(__data_end), true, false);
    log::info!(
        "[smoke] kernel W^X ok: .text {} pages RX, .rodata {} pages R, .data/.bss {} pages RW+NX at {:#x}",
        text,
        rodata,
        data,
        kernel_main as *const () as u64,
    );
}

/// Ends the bootloader's identity map (ADR-014, 02 §4.1) and checks that the
/// user half is empty while the HHDM still reaches the same memory.
///
/// # IRQL
/// PASSIVE_LEVEL. Called once, at the start of phase 1.
fn remove_identity_map(hhdm_offset: u64) {
    // SAFETY: from phase 1 on, the kernel runs on its image, a guarded kernel
    // stack and HHDM addresses only (BootInfo, frames, APIC); no process has
    // been created, so PML4[0] holds nothing but the identity map.
    let mut pt = unsafe { mm::MmPageTables::new(hhdm_offset) };
    // SAFETY: as above.
    unsafe { pt.remove_identity_map() };

    const APIC_PHYS: u64 = 0xFEE0_0000;
    for va in [0x1000, 0x10_0000, APIC_PHYS] {
        assert!(pt.translate(VirtAddr::new(va)).is_none(), "identity map still maps {:#x}", va);
    }
    assert_eq!(
        pt.translate(VirtAddr::new(hhdm_offset + APIC_PHYS)),
        Some(PhysAddr::new(APIC_PHYS)),
        "HHDM no longer maps the APIC",
    );
    log::info!("[smoke] identity map removed: user half empty, APIC at {:#x}", hhdm_offset + APIC_PHYS);
}

/// Checks the DPC queue (M1, `ke::dpc`): a DPC queued below DISPATCH_LEVEL runs
/// at once, at DISPATCH_LEVEL with interrupts enabled; one queued under a
/// KSpinLock runs on release, once however often it was queued; one removed
/// before that never runs.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled, DISPATCH interrupt hook registered.
fn dpc_self_test() {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use ke::dpc::{ke_insert_queue_dpc, ke_remove_queue_dpc, KDpc};

    static RUNS: AtomicUsize = AtomicUsize::new(0);
    static WRONG_CONTEXT: AtomicBool = AtomicBool::new(false);
    fn count(_: *const KDpc, _: *mut c_void, arg1: *mut c_void, _: *mut c_void) {
        let at_dispatch = hal::irql::current() == hal::irql::Irql::Dispatch;
        if !at_dispatch || !x86_64::instructions::interrupts::are_enabled() {
            WRONG_CONTEXT.store(true, Ordering::Relaxed);
        }
        RUNS.fetch_add(arg1 as usize, Ordering::Relaxed);
    }
    static DPC: KDpc = KDpc::new(count, core::ptr::null_mut());
    static LOCK: hal::sync::KSpinLock<()> = hal::sync::KSpinLock::new(());
    let one = core::ptr::without_provenance_mut::<c_void>(1);
    let null = core::ptr::null_mut();

    // SAFETY: `DPC` is a static: valid, at a fixed address.
    unsafe {
        assert!(ke_insert_queue_dpc(&DPC, one, null));
        assert_eq!(RUNS.load(Ordering::Relaxed), 1, "DPC queued at PASSIVE_LEVEL did not run at once");
        {
            let _guard = LOCK.lock();
            assert!(ke_insert_queue_dpc(&DPC, one, null));
            assert!(!ke_insert_queue_dpc(&DPC, one, null), "DPC queued twice");
            assert_eq!(RUNS.load(Ordering::Relaxed), 1, "DPC ran at DISPATCH_LEVEL");
        }
        assert_eq!(RUNS.load(Ordering::Relaxed), 2, "pending DPC not run on IRQL drop");
        {
            let _guard = LOCK.lock();
            assert!(ke_insert_queue_dpc(&DPC, one, null));
            assert!(ke_remove_queue_dpc(&DPC));
        }
    }
    assert_eq!(RUNS.load(Ordering::Relaxed), 2, "removed DPC ran");
    assert!(!WRONG_CONTEXT.load(Ordering::Relaxed), "DPC routine not at DISPATCH_LEVEL with interrupts enabled");
    log::info!("[smoke] DPC: run at once, deferred under a KSpinLock, removable");
}

/// Checks that the IRQL is the APIC task priority (M1, `hal::irql`): with
/// interrupts enabled, the clock (CLOCK_LEVEL) keeps ticking at
/// DISPATCH_LEVEL, is masked by the APIC alone at HIGH_LEVEL, and is
/// delivered as soon as the IRQL drops.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled, timer running.
/// Registers the kernel's ELF symbol table, which the bootloader copied below
/// 4 GiB (`BootInfo::symbols`), so inside the HHDM.
///
/// # IRQL
/// HIGH_LEVEL, once, during phase 0.
fn register_symbols(boot_info: &BootInfo) {
    let symbols = boot_info.symbols;
    if !symbols.is_present() {
        log::warn!("no kernel symbol table: the STOP screen will show bare addresses");
        return;
    }
    let end = symbols.phys.checked_add(symbols.symtab_size).and_then(|e| e.checked_add(symbols.strtab_size));
    assert!(end.is_some_and(|end| end <= hal::HHDM_SIZE), "kernel symbol table outside the HHDM");
    let base = (boot_info.hhdm_offset + symbols.phys) as *const u8;
    // SAFETY: the bootloader copied both tables to [phys, end), a LOADER_DATA
    // block that the buddy never receives (`BootloaderReclaimable`) and the
    // HHDM maps (checked above); nothing writes to it after the handoff.
    let (symtab, strtab) = unsafe {
        (
            core::slice::from_raw_parts(base, symbols.symtab_size as usize),
            core::slice::from_raw_parts(base.add(symbols.symtab_size as usize), symbols.strtab_size as usize),
        )
    };
    let table = hal::symbols::SymbolTable::new(symtab, strtab);
    hal::symbols::init(table);
    log::info!("kernel symbols: {} functions", table.function_count());
}

/// Checks the PFN database (M2, `mm::pfn`): it agrees with the free lists
/// after the boot's allocations (heap, page tables, kernel stacks), and a
/// block allocated then freed leaves every count as it was.
///
/// # IRQL
/// PASSIVE_LEVEL.
fn pfn_self_test() {
    use mm::pfn::{self, PageState, PageUsage};

    if let Err(why) = pfn::check() {
        panic!("PFN database out of step with the free lists: {why}");
    }
    let before = pfn::stats();
    assert!(before.active(PageUsage::PageTable) > 0 && before.active(PageUsage::KernelStack) > 0);
    let block = pfn::allocate_pages(2, PageUsage::Buffer).expect("no 4 free pages");
    let during = pfn::stats();
    assert_eq!(
        (during.free, during.active(PageUsage::Buffer)),
        (before.free - 4, before.active(PageUsage::Buffer) + 4)
    );
    let state = pfn::PAGE_FRAMES.lock().entry(block).map(|e| e.state);
    assert_eq!(state, Some(PageState::Active));
    pfn::free_pages(block, 2);
    assert_eq!(pfn::stats(), before, "a block allocated then freed changed the counts");
    log::info!("[smoke] Mm: PFN round trip ok, {before}");
}

/// Checks the kernel pools (M2, `mm::pool`): the nonpaged pool grows past what
/// it has mapped, and gives the pages back to the PFN database once the
/// blocks are freed; tagged blocks of both pools are counted until freed; the
/// PFN database's pool pages follow exactly what the nonpaged pool maps.
///
/// # IRQL
/// PASSIVE_LEVEL.
fn pool_self_test() {
    use mm::pfn::{self, PageUsage};
    use mm::pool::{self, PoolType, TagStats, NONPAGED_POOL, PAGED_POOL};

    const TAG: pool::PoolTag = pool::tag(b"Test");
    const BLOCK: usize = 256 * 1024;
    const BLOCKS: usize = 8;
    const PAGED: usize = 64 * 1024;
    let pool_pages = |pool: &pool::Pool<pool::KernelBacking>| pool.capacity() as u64 / 4096;
    let (mapped_before, pages_before) = (pool_pages(&NONPAGED_POOL), pfn::stats().active(PageUsage::NonPagedPool));
    assert_eq!(pages_before, mapped_before, "nonpaged pool pages outside the pool");

    let mut blocks = [core::ptr::null_mut(); BLOCKS];
    for block in &mut blocks {
        *block = pool::ex_allocate_pool_with_tag(PoolType::NonPaged, BLOCK, TAG);
        assert!(!block.is_null(), "nonpaged pool exhausted");
        // SAFETY: a live block of BLOCK bytes.
        unsafe { core::ptr::write_bytes(*block, 0x5A, BLOCK) };
    }
    let paged = pool::ex_allocate_pool_with_tag(PoolType::Paged, PAGED, TAG);
    assert!(!paged.is_null(), "paged pool exhausted");
    let peak = pool_pages(&NONPAGED_POOL);
    assert!(peak >= mapped_before + (BLOCKS * BLOCK / 4096 / 2) as u64, "the nonpaged pool did not grow");
    assert_eq!(pfn::stats().active(PageUsage::NonPagedPool), peak, "the PFN database does not follow the pool");
    assert_eq!(NONPAGED_POOL.tag_stats(TAG), TagStats { allocations: BLOCKS, bytes: BLOCKS * BLOCK });
    assert_eq!(PAGED_POOL.tag_stats(TAG), TagStats { allocations: 1, bytes: PAGED });

    for block in blocks {
        // SAFETY: a live block of the nonpaged pool, with its tag.
        unsafe { pool::ex_free_pool_with_tag(PoolType::NonPaged, block, TAG) };
    }
    // SAFETY: a live block of the paged pool, with its tag.
    unsafe { pool::ex_free_pool_with_tag(PoolType::Paged, paged, TAG) };
    assert_eq!(NONPAGED_POOL.tag_stats(TAG), TagStats::default());
    assert_eq!(PAGED_POOL.tag_stats(TAG), TagStats::default());
    let after = pool_pages(&NONPAGED_POOL);
    assert!(
        after <= mapped_before + pool::GROW_PAGES as u64,
        "the nonpaged pool kept {after} pages, {mapped_before} before"
    );
    assert_eq!(pfn::stats().active(PageUsage::NonPagedPool), after);
    log::info!(
        "[smoke] Mm: pools grow ({} KiB mapped at the peak) and give pages back ({} KiB after), tags counted",
        peak * 4,
        after * 4
    );
}

/// Finds this very function, and a code address inside it, through the
/// registered symbol table.
fn symbols_self_test() {
    let here = symbols_self_test as fn() as usize as u64;
    fn demangled(addr: u64, buf: &mut [u8]) -> Option<(&str, u64)> {
        let (name, offset) = hal::symbols::lookup(addr)?;
        let mut out = hal::symbols::FixedBuf::new(buf);
        hal::symbols::write_demangled(name, &mut out).ok()?;
        Some((out.into_str(), offset))
    }
    let (mut a, mut b) = ([0u8; 128], [0u8; 128]);
    assert_eq!(demangled(here, &mut a), Some(("ntoskrnl::symbols_self_test", 0)), "kernel symbol lookup");
    assert_eq!(demangled(here + 1, &mut b), Some(("ntoskrnl::symbols_self_test", 1)));
    assert_eq!(hal::symbols::lookup(0x1000), None, "a user address has no kernel symbol");
    log::info!("[smoke] symbols: kernel functions found by address");
}

/// The IRQL is the APIC's TPR (`hal::irql`): the clock interrupt is taken at
/// DISPATCH_LEVEL, held pending at HIGH_LEVEL, and taken when the IRQL
/// drops. Each watch counts only the milliseconds where the APIC holds the
/// interrupt pending (`hal::timer::watch_clock_interrupt`). Under TCG, a
/// loaded host can leave the timer's interrupt unraised for more than 30 ms:
/// spinning 30 ms and looking failed, or would have failed, seven `smoke`
/// runs of twelve under 16 busy processes on 12 cores
/// (docs/compat/m8-timers.md), and `minmax` on Intel on 2026-12-10, with 3
/// periods of 10 ms.
fn tpr_self_test() {
    use hal::irql::{Irql, IrqlGuard};
    use hal::timer::ClockWatch;

    const WATCHED_MS: u32 = 30;
    assert!(x86_64::instructions::interrupts::are_enabled());
    {
        let _dispatch = IrqlGuard::raise(Irql::Dispatch);
        let seen = hal::timer::watch_clock_interrupt(WATCHED_MS);
        assert_eq!(seen, ClockWatch::Taken, "no clock interrupt at DISPATCH_LEVEL");
    }
    let masked_at;
    {
        let _high = IrqlGuard::raise(Irql::High);
        masked_at = hal::timer::interrupt_time();
        let seen = hal::timer::watch_clock_interrupt(WATCHED_MS);
        assert_eq!(seen, ClockWatch::Masked, "clock interrupt not held pending at HIGH_LEVEL");
        assert_eq!(hal::timer::interrupt_time(), masked_at, "clock interrupt delivered at HIGH_LEVEL");
    }
    assert!(
        hal::timer::clock_interrupt_unmasked(masked_at, WATCHED_MS),
        "pending clock interrupt not delivered on IRQL drop"
    );
    log::info!("[smoke] TPR: clock ticks at DISPATCH_LEVEL, masked at HIGH_LEVEL, delivered on drop");
}

/// The spurious interrupts of the APIC and of both 8259s come back: a level
/// line that falls before the processor asks for its vector brings IRQ7 or
/// IRQ15, whichever lines are open (`hal::pic`). Without a handler, IRQ15 was a
/// STOP.
fn spurious_interrupt_self_test() {
    const _: () = assert!(hal::pic::VECTOR_BASE == 0x30);
    // SAFETY: interrupt gates of the kernel's IDT, whose handlers return; the
    // end of interrupt that IRQ15's sends to the master 8259 finds none in
    // service, interrupts being masked.
    unsafe {
        core::arch::asm!("pushfq", "cli", "int 0xFF", "int 0x37", "int 0x3F", "popfq");
    }
    log::info!("[smoke] spurious interrupts: IRQ7, IRQ15 and the APIC's come back");
}

/// The clock (ADR-026): the time masked at HIGH_LEVEL is not lost. The APIC
/// keeps one interrupt pending, and the interrupt time catches up with the
/// TSC when it runs; counted by interrupts, the clock lost all the others
/// (here, 51 to 64 % of the TSC under TCG on a Windows host that throttled
/// QEMU's timers, docs/compat/m8-direct3d.md). The interrupt is pending when
/// the IRQL drops: a loaded host can raise it late (`tpr_self_test`).
///
/// The time masked is the TSC's, not the APIC timer's: VirtualBox can count
/// this one faster for a while (100 ms of it in 93, docs/compat/vbox.md).
fn clock_self_test() {
    use hal::irql::{Irql, IrqlGuard};
    use hal::timer::ClockWatch;

    const MASKED_MS: u32 = 100;
    let before;
    {
        let _high = IrqlGuard::raise(Irql::High);
        before = hal::timer::interrupt_time();
        hal::timer::delay_microseconds(u64::from(MASKED_MS) * 1_000);
        let seen = hal::timer::watch_clock_interrupt(1);
        assert_eq!(seen, ClockWatch::Masked, "clock interrupt not held pending at HIGH_LEVEL");
    }
    // A hypervisor can deliver it after the drop.
    assert!(hal::timer::clock_interrupt_unmasked(before, MASKED_MS), "clock interrupt not delivered on IRQL drop");
    // From the last tick before the masking to the first one after it.
    let advance = hal::timer::interrupt_time() - before;
    assert!(
        advance >= u64::from(MASKED_MS) * 10_000,
        "{MASKED_MS} ms masked advanced the interrupt time by {advance} x 100 ns"
    );
    log::info!("[smoke] clock: {MASKED_MS} ms masked at HIGH_LEVEL cost no time");
}

/// Starts a kernel thread on a fresh guarded kernel stack (`mm::kstack`);
/// returns its TID.
///
/// # IRQL
/// PASSIVE_LEVEL.
fn spawn_kernel_thread(priority: u8, routine: ke::sched::ThreadRoutine, context: *mut core::ffi::c_void) -> usize {
    // SAFETY: the system address space lives for good.
    unsafe { spawn_kernel_thread_in(mm::address_space::system_directory_table_base(), priority, routine, context) }
}

/// Like [`spawn_kernel_thread`], in the address space of directory table base
/// `directory_table_base`.
///
/// # Safety
/// The address space stays live while the thread runs.
///
/// # IRQL
/// PASSIVE_LEVEL.
unsafe fn spawn_kernel_thread_in(
    directory_table_base: u64,
    priority: u8,
    routine: ke::sched::ThreadRoutine,
    context: *mut core::ffi::c_void,
) -> usize {
    let stack = mm::kstack::allocate().expect("no kernel stack for a kernel thread");
    // SAFETY: the stack was just allocated for this thread alone and is never
    // freed; callers keep `context` valid for the thread's life, and the
    // address space live (contract).
    unsafe { ke::sched::create_kernel_thread_in(directory_table_base, stack.top, priority, routine, context) }
        .expect("thread table full")
}

/// Checks that DISPATCH_LEVEL defers preemption (M1, `hal::irql`): with a
/// kernel thread of the same priority ready, the boot thread holds a KSpinLock
/// for more than a quantum without being switched out, then the switch asked
/// for by the quantum end runs on release.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled, scheduler and dispatch hook ready.
fn deferred_preemption_self_test() {
    use core::sync::atomic::{AtomicBool, Ordering};

    const TICKS: u64 = 5;
    static LOCK: hal::sync::KSpinLock<()> = hal::sync::KSpinLock::new(());
    static RELEASED: AtomicBool = AtomicBool::new(false);
    fn peer(_: *mut core::ffi::c_void) {
        while !RELEASED.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    spawn_kernel_thread(ke::sched::NORMAL_PRIORITY, peer, core::ptr::null_mut());

    let tick_ms = hal::timer::TICK_INTERVAL_MS;
    let switches;
    {
        let _guard = LOCK.lock();
        // Counted once the lock is held: a tick just before may switch freely
        // (the peer then spins until its own quantum ends).
        switches = ke::sched::context_switches();
        let start = hal::timer::get_tick_count();
        while hal::timer::get_tick_count() < start + TICKS * tick_ms {
            core::hint::spin_loop();
        }
        assert_eq!(ke::sched::context_switches(), switches, "preempted while holding a KSpinLock");
        RELEASED.store(true, Ordering::Release);
    }
    // The dispatch requested by those ticks ran when the guard lowered the IRQL.
    assert!(ke::sched::context_switches() > switches, "pending dispatch not run on IRQL drop");
    log::info!("[smoke] dispatch deferred: {} ticks under a KSpinLock without preemption, run on release", TICKS);
}

/// Checks the quantum's length (ADR-028, `ke::clock`): two ticks of 10 ms,
/// however often the clock interrupts. A timer of 1 ms has it interrupt every
/// millisecond meanwhile. The boot thread and a kernel thread of its priority
/// both spin and take turns at each quantum end: ten in 200 ms. Charged at
/// each clock interrupt, the quantum would last 2 ms: a hundred.
///
/// Four checks, between two readings taken with interrupts masked
/// (`ke::sched::quantum_account`):
/// - Ke charged exactly the ticks of 10 ms that the clock completed;
/// - the two threads' quantum ends are those of a quantum of two ticks: one
///   per pass that charged two or more, and one every two passes that charged
///   a single one (`ke::sched::spinning_quantum_ends`);
/// - each end gave the processor away;
/// - the processor never went from one to the other without an end.
///
/// The ends are judged on the passes of the DISPATCH interrupt, where the
/// quantum is charged, not on the time, nor on the clock interrupts. A loaded
/// host makes one interrupt complete several ticks, and several interrupts
/// come before one pass: up to twelve, traced in VirtualBox. That pass charges
/// them all and ends one quantum; counting interrupts stopped two boots there
/// (2026-12-30). Other threads that run meanwhile change none of this.
/// The test spins until 20 such passes, 200 ms at least and 2 s at most.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled, scheduler and dispatch hook ready.
fn quantum_self_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
    use ke::sched::{KePlatform, NORMAL_PRIORITY};

    const MIN_MS: u64 = 200;
    const MAX_MS: u64 = 2_000;
    const CHARGES: u64 = 20;
    const MS: i64 = 10_000;
    static STOP: AtomicBool = AtomicBool::new(false);
    /// Which of the two spun last, and how often that changed.
    static PEER_SPUN: AtomicBool = AtomicBool::new(false);
    static HANDOVERS: AtomicU64 = AtomicU64::new(0);
    fn spin(peer: bool) {
        if PEER_SPUN.swap(peer, Ordering::Relaxed) != peer {
            HANDOVERS.fetch_add(1, Ordering::Relaxed);
        }
        core::hint::spin_loop();
    }
    fn peer(_: *mut core::ffi::c_void) {
        while !STOP.load(Ordering::Acquire) {
            spin(true);
        }
    }
    let boot = ke::sched::try_current_tid().expect("current thread");
    let tid = spawn_kernel_thread(NORMAL_PRIORITY, peer, core::ptr::null_mut());
    let read = || {
        x86_64::instructions::interrupts::without_interrupts(|| {
            spin(false);
            let interrupts = hal::pcr::current().clock_interrupts();
            (ke::sched::quantum_account(&[boot, tid]), HANDOVERS.load(Ordering::Relaxed), interrupts)
        })
    };

    // A boosted thread ends one quantum per level before it is the peer's equal.
    let boost = u64::from(ke::sched::current_priority().saturating_sub(NORMAL_PRIORITY));
    let (start, handovers_before, interrupts_before) = read();
    let (finish, handovers, interrupts) = clock_check::with_periodic_timer(|_| {
        let mut seen = start.time;
        loop {
            spin(false);
            // One reading at most per clock interrupt.
            let now = hal::timer::interrupt_time();
            if now == seen || now - start.time < MIN_MS * MS as u64 {
                continue;
            }
            seen = now;
            let last = read();
            if last.0.used.since(start.used).charges >= CHARGES || now - start.time >= MAX_MS * MS as u64 {
                break last;
            }
        }
    });
    STOP.store(true, Ordering::Release);
    let run_ms = (finish.time - start.time) / MS as u64;
    let ticks = u64::from(hal::timer::ticks_completed(start.time, finish.time));
    let charged_ticks = finish.ticks - start.ticks;
    let used = finish.used.since(start.used);
    let (charges, whole, ends) = (used.charges, used.whole, used.ends);
    let switches = finish.switches - start.switches;
    let handovers = handovers - handovers_before;
    let interrupts = interrupts - interrupts_before;
    let thread = ke::sched::thread_object(tid).expect("thread object");
    // SAFETY: on the boot thread; the thread object is never freed.
    let end =
        unsafe { ke_wait_for_single_object::<KePlatform>(thread, ProcessorMode::Kernel, false, Some(-1000 * MS)) };
    assert_eq!(end, STATUS_WAIT_0, "the spinning peer did not end");
    assert_eq!(
        charged_ticks, ticks,
        "ticks of 10 ms charged to the quantum, and completed by the clock in {run_ms} ms"
    );
    let expected = ke::sched::spinning_quantum_ends(used);
    assert!(
        expected.contains(&ends),
        "{ends} quantum ends in {run_ms} ms ({ticks} ticks charged in {charges} passes, {whole} of them of 20 ms or \
         more: {expected:?} expected) of two spinning threads of one priority: the quantum is not 20 ms"
    );
    assert!(
        switches + boost >= ends,
        "{switches} switches for {ends} quantum ends: a thread kept the processor after its quantum"
    );
    assert!(
        handovers <= ends,
        "the processor went {handovers} times from one spinning thread to the other for {ends} quantum ends"
    );
    log::info!(
        "[smoke] Ke: quantum of 20 ms with a timer of 1 ms: {ends} quantum ends in {run_ms} ms, {ticks} ticks \
         charged in {charges} passes; {handovers} handovers, {switches} switches, {interrupts} clock interrupts"
    );
}

/// Checks the scheduler and the dispatcher on real threads (M1, `ke::sched`): a
/// kernel thread of higher priority runs before its creation returns; after a
/// 20 ms delay it wakes the boot thread through an event, then ends, which
/// signals its thread object; a wait on an event nobody sets times out.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn ke_self_test() {
    use abi::ntstatus::{STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_WAIT_0};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};
    use ke::dispatcher::{
        ke_delay_execution_thread, ke_initialize_event, ke_set_event, ke_wait_for_single_object, DispatcherHeader,
        KEvent, ObjectType, ProcessorMode, EVENT_INCREMENT,
    };
    use ke::sched::KePlatform;

    const MS: i64 = 10_000;
    static STARTED: AtomicBool = AtomicBool::new(false);
    fn signaler(event: *mut c_void) {
        STARTED.store(true, Ordering::Relaxed);
        // SAFETY: on a scheduler thread; the event is never freed.
        unsafe {
            let delay = ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -20 * MS);
            assert_eq!(delay, STATUS_SUCCESS);
            ke_set_event::<KePlatform>(event.cast(), EVENT_INCREMENT);
        }
    }
    let wait = |object: *mut DispatcherHeader, timeout_ms: i64| {
        // SAFETY: on the boot thread; the objects waited on are never freed.
        unsafe { ke_wait_for_single_object::<KePlatform>(object, ProcessorMode::Kernel, false, Some(-timeout_ms * MS)) }
    };

    let event = alloc::boxed::Box::into_raw(alloc::boxed::Box::<KEvent>::new_uninit()).cast::<KEvent>();
    // SAFETY: fresh memory at a fixed address, never freed.
    let header = unsafe {
        ke_initialize_event(event, ObjectType::SynchronizationEvent, false);
        core::ptr::addr_of_mut!((*event).header)
    };
    let start = hal::timer::interrupt_time();
    // Above the boot thread, boost included.
    let tid = spawn_kernel_thread(ke::sched::current_priority() + 1, signaler, event.cast());
    assert!(STARTED.load(Ordering::Relaxed), "a higher-priority thread did not preempt its creator");
    assert_eq!(wait(header, 1000), STATUS_WAIT_0, "event not set");
    let waited = hal::timer::interrupt_time() - start;
    assert!(waited >= 20 * MS as u64, "20 ms delay over after {waited} x 100 ns");
    let thread = ke::sched::thread_object(tid).expect("thread object");
    assert_eq!(wait(thread, 1000), STATUS_WAIT_0, "thread end not signaled");

    let start = hal::timer::interrupt_time();
    assert_eq!(wait(header, 30), STATUS_TIMEOUT);
    assert!(hal::timer::interrupt_time() - start >= 30 * MS as u64, "timed out too early");
    log::info!("[smoke] Ke: priority preemption, event wait, delay, thread end and timeout ok");
}

/// Checks wait boosts (M1, `ke::sched`): a thread of base priority 7, woken
/// through an event by the boot thread, at 8, with an increment of 2, is
/// raised to 9 and preempts its waker once the IRQL allows it; one quantum
/// later, its boost has decayed by one level, to the boot thread's priority,
/// and the boot thread gets the processor back while the woken thread still
/// spins.
///
/// Nothing here counts on a duration: the host can stop the processor, or
/// raise the clock interrupt late, at any instruction.
/// - The boot thread first loses the boosts of its earlier waits: at its base,
///   its priority stays the same until it waits.
/// - The sleeper starts above it, so it waits before its creation returns;
///   only then does its base go down to 7.
/// - The raised priority is read at DISPATCH_LEVEL, before the sleeper runs.
/// - The decayed one is judged on the clock interrupts that charged the quantum
///   since the wake (`ke::sched::decayed_boost`). A single tick between the
///   boot thread's return and the read can end its quantum: the sleeper then
///   runs a second one and goes down to 7, as it should. Asserting 8 there
///   stopped about one boot in forty in VirtualBox (2026-12-25).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled, before the other processors start.
fn boost_self_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};
    use hal::irql::{Irql, IrqlGuard};
    use hal::timer::tick_interrupts;
    use ke::dispatcher::{
        ke_initialize_event, ke_set_event, ke_wait_for_single_object, KEvent, ObjectType, ProcessorMode,
    };
    use ke::sched::{KePlatform, NORMAL_PRIORITY};

    const MS: i64 = 10_000;
    const INCREMENT: u8 = 2;
    /// Clock interrupts that charge a quantum, far more than any boost lasts:
    /// seven levels at most, two each.
    const LONGEST_BOOST: u64 = 100;
    static RELEASE: AtomicBool = AtomicBool::new(false);
    fn sleeper(event: *mut c_void) {
        let event = event.cast::<KEvent>();
        // SAFETY: on a scheduler thread; the event is never freed.
        let status = unsafe {
            ke_wait_for_single_object::<KePlatform>(
                core::ptr::addr_of_mut!((*event).header),
                ProcessorMode::Kernel,
                false,
                None,
            )
        };
        assert_eq!(status, STATUS_WAIT_0);
        while !RELEASE.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }

    let start = tick_interrupts();
    while ke::sched::current_priority() > NORMAL_PRIORITY {
        assert!(tick_interrupts() - start < LONGEST_BOOST, "the boot thread's own boost does not decay");
        core::hint::spin_loop();
    }
    let event = alloc::boxed::Box::into_raw(alloc::boxed::Box::<KEvent>::new_uninit()).cast::<KEvent>();
    // SAFETY: fresh memory at a fixed address, never freed.
    unsafe { ke_initialize_event(event, ObjectType::SynchronizationEvent, false) };
    let tid = spawn_kernel_thread(NORMAL_PRIORITY + 1, sleeper, event.cast());
    ke::sched::set_base_priority(tid, NORMAL_PRIORITY - 1);
    let (raised, woken) = {
        let _dispatch = IrqlGuard::raise(Irql::Dispatch);
        // SAFETY: the event is initialised and never freed.
        unsafe { ke_set_event::<KePlatform>(event, INCREMENT) };
        (ke::sched::thread_priority(tid), tick_interrupts())
    };
    // The woken thread ran as the IRQL dropped; the boot thread is back. The
    // interrupts are counted after the priority is read: at least those that
    // made it.
    let decayed = ke::sched::thread_priority(tid);
    let charged = tick_interrupts() - woken;
    assert_eq!(raised, Some(NORMAL_PRIORITY + 1), "the wake did not raise the thread by its increment");
    let expected = ke::sched::decayed_boost(NORMAL_PRIORITY, charged);
    assert!(
        decayed.is_some_and(|priority| expected.contains(&priority)),
        "the boost did not decay by one level at the end of the quantum: {decayed:?} when the waker runs again, \
         {charged} clock interrupts after the wake, {expected:?} expected"
    );
    RELEASE.store(true, Ordering::Release);
    let thread = ke::sched::thread_object(tid).expect("thread object");
    // SAFETY: on the boot thread; the thread object is never freed.
    let end =
        unsafe { ke_wait_for_single_object::<KePlatform>(thread, ProcessorMode::Kernel, false, Some(-1000 * MS)) };
    assert_eq!(end, STATUS_WAIT_0, "the woken thread did not end");
    log::info!(
        "[smoke] Ke: wait boost preempts the waker, then decays one level per quantum ({charged} clock interrupts)"
    );
}

/// Checks kernel APCs on real threads (M1, `ke::apc`): a special APC queued to
/// the running thread runs at APC_LEVEL before the call returns; one queued
/// by a DPC runs as soon as the DPC has; a normal APC queued to a thread
/// waiting at PASSIVE_LEVEL runs in that thread, its kernel routine at
/// APC_LEVEL and its normal routine at PASSIVE_LEVEL, and the wait goes on
/// after it.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn apc_self_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};
    use hal::irql::Irql;
    use ke::apc::{ke_insert_queue_apc, KApc, NormalRoutine};
    use ke::dispatcher::{
        ke_initialize_event, ke_set_event, ke_wait_for_single_object, KEvent, KThread, ObjectType, Platform,
        ProcessorMode, EVENT_INCREMENT, IO_NO_INCREMENT,
    };
    use ke::dpc::{ke_insert_queue_dpc, KDpc};
    use ke::sched::KePlatform;

    const NOT_RUN: u8 = u8::MAX;
    static SELF_APC: AtomicU8 = AtomicU8::new(NOT_RUN);
    static DPC_APC: AtomicU8 = AtomicU8::new(NOT_RUN);
    static KERNEL_ROUTINE: AtomicU8 = AtomicU8::new(NOT_RUN);
    static NORMAL_ROUTINE: AtomicU8 = AtomicU8::new(NOT_RUN);
    static NORMAL_IN: AtomicPtr<KThread> = AtomicPtr::new(core::ptr::null_mut());
    static WOKEN: AtomicBool = AtomicBool::new(false);

    /// Records the IRQL in the `AtomicU8` that `argument1` points to.
    fn record(
        _: *mut KApc,
        _: &mut Option<NormalRoutine>,
        _: &mut *mut c_void,
        at: &mut *mut c_void,
        _: &mut *mut c_void,
    ) {
        // SAFETY: every APC of this test passes one of the statics above.
        unsafe { (*at.cast::<AtomicU8>()).store(hal::irql::current() as u8, Ordering::Relaxed) };
    }
    /// Records the IRQL in the `AtomicU8` that `argument2` points to.
    fn normal(_: *mut c_void, _: *mut c_void, at: *mut c_void) {
        // SAFETY: as above.
        unsafe { (*at.cast::<AtomicU8>()).store(hal::irql::current() as u8, Ordering::Relaxed) };
        NORMAL_IN.store(KePlatform::current_thread(), Ordering::Relaxed);
    }
    fn queue_from_dpc(_: *const KDpc, apc: *mut c_void, _: *mut c_void, _: *mut c_void) {
        // SAFETY: the APC is leaked, initialised for the boot thread.
        let queued = unsafe {
            ke_insert_queue_apc::<KePlatform>(
                apc.cast(),
                (&raw const DPC_APC).cast_mut().cast(),
                core::ptr::null_mut(),
                0,
            )
        };
        assert!(queued && DPC_APC.load(Ordering::Relaxed) == NOT_RUN, "an APC ran at DISPATCH_LEVEL");
    }
    fn sleeper(event: *mut c_void) {
        let event = event.cast::<KEvent>();
        // SAFETY: on a scheduler thread; the event is never freed.
        let status = unsafe {
            ke_wait_for_single_object::<KePlatform>(&raw mut (*event).header, ProcessorMode::Kernel, false, None)
        };
        assert_eq!(status, STATUS_WAIT_0);
        WOKEN.store(true, Ordering::Release);
    }
    let leak = |apc: KApc| alloc::boxed::Box::leak(alloc::boxed::Box::new(apc)) as *mut KApc;
    let arg = |at: &'static AtomicU8| core::ptr::from_ref(at).cast_mut().cast::<c_void>();
    let me = KePlatform::current_thread();

    // SAFETY: each APC is leaked: valid, at a fixed address, for good.
    let queued = unsafe {
        ke_insert_queue_apc::<KePlatform>(
            leak(KApc::new(me, record, None, None, ProcessorMode::Kernel, core::ptr::null_mut())),
            arg(&SELF_APC),
            core::ptr::null_mut(),
            IO_NO_INCREMENT,
        )
    };
    assert!(queued);
    assert_eq!(SELF_APC.load(Ordering::Relaxed), Irql::Apc as u8, "special APC to the running thread");

    let from_dpc = leak(KApc::new(me, record, None, None, ProcessorMode::Kernel, core::ptr::null_mut()));
    let dpc = alloc::boxed::Box::leak(alloc::boxed::Box::new(KDpc::new(queue_from_dpc, from_dpc.cast())));
    // SAFETY: the DPC is leaked: valid, at a fixed address, for good.
    assert!(unsafe { ke_insert_queue_dpc(dpc, core::ptr::null_mut(), core::ptr::null_mut()) });
    assert_eq!(DPC_APC.load(Ordering::Relaxed), Irql::Apc as u8, "APC queued by a DPC, run after it");

    let event = alloc::boxed::Box::into_raw(alloc::boxed::Box::<KEvent>::new_uninit()).cast::<KEvent>();
    // SAFETY: fresh memory at a fixed address, never freed.
    unsafe { ke_initialize_event(event, ObjectType::SynchronizationEvent, false) };
    // Above the boot thread: it runs, and starts waiting, before this returns.
    let tid = spawn_kernel_thread(ke::sched::current_priority() + 1, sleeper, event.cast());
    let waiter = ke::sched::thread_object(tid).expect("thread object").cast::<KThread>();
    let to_waiter = leak(KApc::new(
        waiter,
        record,
        None,
        Some(NormalRoutine::Kernel(normal)),
        ProcessorMode::Kernel,
        core::ptr::null_mut(),
    ));
    // SAFETY: as above; the waiter is a registered thread, never freed.
    unsafe {
        ke_insert_queue_apc::<KePlatform>(to_waiter, arg(&KERNEL_ROUTINE), arg(&NORMAL_ROUTINE), IO_NO_INCREMENT)
    };
    assert_eq!(KERNEL_ROUTINE.load(Ordering::Relaxed), Irql::Apc as u8, "kernel routine");
    assert_eq!(NORMAL_ROUTINE.load(Ordering::Relaxed), Irql::Passive as u8, "normal routine");
    assert_eq!(NORMAL_IN.load(Ordering::Relaxed), waiter, "the APC ran in another thread's context");
    assert!(!WOKEN.load(Ordering::Acquire), "the wait did not resume after the APC");
    // SAFETY: the event is initialised and never freed.
    unsafe { ke_set_event::<KePlatform>(event, EVENT_INCREMENT) };
    // SAFETY: on the boot thread; the thread object is never freed.
    let end = unsafe {
        ke_wait_for_single_object::<KePlatform>(waiter.cast(), ProcessorMode::Kernel, false, Some(-1000 * 10_000))
    };
    assert_eq!(end, STATUS_WAIT_0);
    assert!(WOKEN.load(Ordering::Acquire));
    log::info!("[smoke] Ke: kernel APCs run at APC_LEVEL, normal routines at PASSIVE_LEVEL, a wait resumes after them");
}

/// Checks per-process address spaces (M2, `mm::address_space`): the same user
/// address holds a different page in each of two address spaces, seen by the
/// boot thread through an attach, and by two kernel threads, one in each
/// space, that preempt each other; the system address space sees neither.
/// Destroying the spaces gives back every page they took.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn address_space_self_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU64, Ordering};
    use ke::dispatcher::{ke_wait_for_multiple_objects, ProcessorMode, WaitBlock, WaitType};
    use ke::sched::KePlatform;
    use mm::address_space::AddressSpace;
    use mm::pfn::{self, PageUsage};
    use x86_64::structures::paging::PageTableFlags as F;

    const VA: u64 = 0x40_0000;
    const MARKERS: [u64; 2] = [0x5350_4143_4500_0001, 0x5350_4143_4500_0002];
    const SPIN_MS: u64 = 60;
    static READS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static WRONG: AtomicU64 = AtomicU64::new(0);

    fn read_va() -> u64 {
        // SAFETY: VA holds a page in the address space this is called in (the
        // callers make sure), mapped for the kernel.
        unsafe { core::ptr::read_volatile(VA as *const u64) }
    }
    /// Reads VA for SPIN_MS, preempted by the other reader on quantum ends.
    fn reader(index: *mut c_void) {
        let i = index.addr();
        let end = hal::timer::interrupt_time() + SPIN_MS * 10_000;
        while hal::timer::interrupt_time() < end {
            if read_va() != MARKERS[i] {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            READS[i].fetch_add(1, Ordering::Relaxed);
        }
    }
    let counts = || {
        let s = pfn::stats();
        (s.active(PageUsage::PageTable), s.active(PageUsage::UserPrivate))
    };
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);

    let before = counts();
    let spaces = [AddressSpace::new().expect("no PML4"), AddressSpace::new().expect("no PML4")];
    for (space, marker) in spaces.iter().zip(MARKERS) {
        let page = pfn::allocate_page(PageUsage::UserPrivate).expect("no page");
        // SAFETY: a page just allocated, reached through the HHDM.
        unsafe { ((hhdm + page.to_phys()) as *mut u64).write(marker) };
        // SAFETY: VA is free in this new space; the page belongs to the space
        // from now on.
        unsafe { space.map_page(VA, page.to_phys(), F::PRESENT | F::NO_EXECUTE) };
    }
    let created = counts();
    // SAFETY: CR3 holds the system's tables.
    let system = unsafe { mm::MmPageTables::new(hhdm) };
    assert!(system.translate(x86_64::VirtAddr::new(VA)).is_none(), "the system address space sees a process page");
    for (space, marker) in spaces.iter().zip(MARKERS) {
        // SAFETY: the space lives until the end of this test.
        let attached = unsafe { ke::sched::ke_stack_attach(space.directory_table_base()) };
        assert_eq!(read_va(), marker, "attached to a space, the boot thread does not see its page");
        ke::sched::ke_unstack_detach(attached);
    }

    let switches = ke::sched::context_switches();
    let threads = [0usize, 1].map(|i| {
        // SAFETY: the spaces live until both threads have ended (waited for below).
        let tid = unsafe {
            spawn_kernel_thread_in(
                spaces[i].directory_table_base(),
                ke::sched::NORMAL_PRIORITY,
                reader,
                core::ptr::without_provenance_mut(i),
            )
        };
        ke::sched::thread_object(tid).expect("thread object")
    });
    let mut blocks = [const { WaitBlock::new() }; 2];
    // SAFETY: on the boot thread; the thread objects are never freed.
    let status = unsafe {
        ke_wait_for_multiple_objects::<KePlatform>(
            &threads,
            WaitType::WaitAll,
            ProcessorMode::Kernel,
            false,
            Some(-2000 * 10_000),
            Some(&mut blocks),
        )
    };
    assert_eq!(status, STATUS_WAIT_0, "the readers did not end");
    let reads = READS.each_ref().map(|r| r.load(Ordering::Relaxed));
    assert_eq!(WRONG.load(Ordering::Relaxed), 0, "a thread saw another address space's page");
    assert!(reads.iter().all(|&r| r > 0));
    let switched = ke::sched::context_switches() - switches;
    assert!(switched >= 4, "the readers did not take turns ({switched} switches)");

    let in_use = counts();
    for space in spaces {
        space.destroy();
    }
    let after = counts();
    assert_eq!(
        (in_use.0 - after.0, in_use.1 - after.1),
        (created.0 - before.0, created.1 - before.1),
        "destroying the spaces did not give back every page they took"
    );
    log::info!(
        "[smoke] Mm: address spaces: the same address holds its own page in each, across {switched} switches; \
         destroyed without a leak ({} page tables, {} pages)",
        created.0 - before.0,
        created.1 - before.1
    );
}

/// The VAD with the real mapper (`mm::virtual_alloc`): in a new address space,
/// reserve 16 pages, commit two inside the reservation, protect one, decommit
/// it, then release everything; the page tables and the PFN database follow.
fn vad_self_test() {
    use core::sync::atomic::Ordering;
    use mm::address_space::AddressSpace;
    use mm::pfn::{self, PageUsage};
    use mm::vad::{PageProtect, VadTree};
    use mm::virtual_alloc::{self, AllocType, FreeType, MemState, PAGE_SIZE};
    use x86_64::structures::paging::PageTableFlags as F;

    const BASE: u64 = 0x40_0000;
    const COMMIT: u64 = BASE + 4 * PAGE_SIZE;
    const MARKER: u64 = 0x5641_4400_0000_0001;
    let rw = PageProtect::READWRITE;
    let user_pages = || pfn::stats().active(PageUsage::UserPrivate);
    let flags = |mapper: &KernelPageMapper, va| mapper.pt.translate_flags(VirtAddr::new(va)).map(|(_, f)| f);

    let space = AddressSpace::new().expect("no PML4");
    // SAFETY: the space lives until the end of this test, detached before it
    // is destroyed.
    let attached = unsafe { ke::sched::ke_stack_attach(space.directory_table_base()) };
    // SAFETY: CR3 holds the attached space's tables.
    let mut mapper =
        KernelPageMapper { pt: unsafe { mm::MmPageTables::new(hal::HHDM_OFFSET.load(Ordering::Acquire)) } };
    let mut vad = VadTree::new();
    let before = user_pages();

    let reserved =
        virtual_alloc::allocate(&mut vad, Some(&mut mapper), BASE, 16 * PAGE_SIZE, AllocType::MEM_RESERVE, rw);
    assert_eq!(reserved, Ok(BASE));
    assert_eq!(user_pages(), before, "a reservation took physical pages");
    let committed =
        virtual_alloc::allocate(&mut vad, Some(&mut mapper), COMMIT, 2 * PAGE_SIZE, AllocType::MEM_COMMIT, rw);
    assert_eq!(committed, Ok(COMMIT), "commit inside the reservation");
    assert_eq!(user_pages(), before + 2);
    let f = flags(&mapper, COMMIT).expect("a committed page is not mapped");
    assert!(f.contains(F::WRITABLE | F::USER_ACCESSIBLE | F::NO_EXECUTE), "{f:?}");
    assert!(flags(&mapper, BASE).is_none(), "a reserved page is mapped");
    // SAFETY: the page was just committed read-write in the attached space.
    unsafe { core::ptr::write_volatile(COMMIT as *mut u64, MARKER) };

    let old = virtual_alloc::protect(&mut vad, Some(&mut mapper), COMMIT, PAGE_SIZE, PageProtect::EXECUTE_READ);
    assert_eq!(old, Ok(rw));
    let f = flags(&mapper, COMMIT).unwrap();
    assert!(!f.intersects(F::WRITABLE | F::NO_EXECUTE), "the protection did not reach the page tables: {f:?}");
    // SAFETY: still mapped, now read-only.
    assert_eq!(unsafe { core::ptr::read_volatile(COMMIT as *const u64) }, MARKER, "protecting lost the data");

    let decommitted = virtual_alloc::free(&mut vad, Some(&mut mapper), COMMIT, PAGE_SIZE, FreeType::MEM_DECOMMIT);
    assert_eq!(decommitted, Ok((COMMIT, PAGE_SIZE)));
    assert!(flags(&mapper, COMMIT).is_none(), "a decommitted page is still mapped");
    assert_eq!(user_pages(), before + 1);
    assert_eq!(virtual_alloc::query(&vad, COMMIT).map(|r| r.state), Ok(MemState::Reserve));
    let released = virtual_alloc::free(&mut vad, Some(&mut mapper), BASE, 0, FreeType::MEM_RELEASE);
    assert_eq!(released, Ok((BASE, 16 * PAGE_SIZE)));
    assert_eq!(user_pages(), before, "releasing did not give back the committed page");
    assert!(vad.is_empty());
    ke::sched::ke_unstack_detach(attached);
    space.destroy();
    log::info!(
        "[smoke] Mm: VAD reserve, commit, protect, decommit and release reach the page tables and the PFN database"
    );
}

/// Demand paging (`mm::fault`): in a new address space, reserve 256 MiB,
/// commit 64 pages one by one and touch every other one: only those take a
/// page, one fault each. A `PAGE_NOACCESS` page keeps its data out of reach, a
/// guard page fires once, and releasing then destroying the space gives back
/// every page.
fn demand_paging_self_test() {
    use abi::ntstatus::{STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION};
    use core::sync::atomic::Ordering;
    use mm::address_space::AddressSpace;
    use mm::fault::{self, Access};
    use mm::pfn::{self, PageUsage};
    use mm::vad::PageProtect;
    use mm::virtual_alloc::{AllocType, FreeType, MemState, PAGE_SIZE};
    use x86_64::structures::paging::PageTableFlags as F;

    const RESERVED: u64 = 256 << 20;
    const COMMITTED: u64 = 64;
    const MARKER: u64 = 0x4445_4D41_4E44_0000;
    let (rw, ro, guard) = (PageProtect::READWRITE, PageProtect::READONLY, PageProtect::READWRITE | PageProtect::GUARD);
    let counts = || {
        let s = pfn::stats();
        (s.active(PageUsage::PageTable), s.active(PageUsage::UserPrivate))
    };
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    // SAFETY (the three closures): called while attached to the space below,
    // whose page tables CR3 holds; the addresses are committed pages of it.
    let flags = |va| unsafe { mm::MmPageTables::new(hhdm) }.translate_flags(VirtAddr::new(va)).map(|(_, f)| f);
    let read = |va: u64| unsafe { core::ptr::read_volatile(va as *const u64) };
    let write = |va: u64, value: u64| unsafe { core::ptr::write_volatile(va as *mut u64, value) };

    let before = counts();
    let space = AddressSpace::new().expect("no PML4");
    // SAFETY: the space lives until the end of this test, detached before it
    // is destroyed.
    let attached = unsafe { ke::sched::ke_stack_attach(space.directory_table_base()) };
    let base = space.allocate(0, RESERVED, AllocType::MEM_RESERVE, PageProtect::NOACCESS).expect("reserve 256 MiB");
    let page = |i: u64| base + i * PAGE_SIZE;
    for i in 0..COMMITTED {
        assert_eq!(space.allocate(page(i), PAGE_SIZE, AllocType::MEM_COMMIT, rw), Ok(page(i)));
    }
    assert_eq!(counts().1, before.1, "committing took physical pages");
    let faults = fault::demand_zero_faults();
    for i in (0..COMMITTED).step_by(2) {
        assert_eq!(read(page(i)), 0, "a demand-zero page is not zeroed");
        write(page(i), MARKER + i);
    }
    let touched = counts();
    assert_eq!(touched.1 - before.1, COMMITTED / 2, "untouched pages took physical memory");
    assert_eq!(fault::demand_zero_faults() - faults, COMMITTED / 2, "not one fault per touched page");
    assert!(flags(page(1)).is_none(), "an untouched page is mapped");
    let f = flags(page(0)).expect("a touched page is not mapped");
    assert!(f.contains(F::WRITABLE | F::USER_ACCESSIBLE | F::NO_EXECUTE), "{f:?}");

    // PAGE_NOACCESS: out of reach, its data kept for a later protection.
    assert_eq!(space.protect(page(2), PAGE_SIZE, PageProtect::NOACCESS), Ok(rw));
    assert!(flags(page(2)).is_none(), "a PAGE_NOACCESS page is mapped");
    assert_eq!(space.access_fault(page(2), Access::Read), STATUS_ACCESS_VIOLATION);
    assert_eq!(counts().1, touched.1, "PAGE_NOACCESS gave its page away");
    assert_eq!(space.protect(page(2), PAGE_SIZE, ro), Ok(PageProtect::NOACCESS));
    assert_eq!(read(page(2)), MARKER + 2, "the data did not survive PAGE_NOACCESS");
    assert!(!flags(page(2)).unwrap().contains(F::WRITABLE));
    assert_eq!(space.access_fault(page(2), Access::Write), STATUS_ACCESS_VIOLATION, "write to a read-only page");

    // Guard pages fire once, untouched or touched before, then work as committed.
    let fresh = page(COMMITTED);
    assert_eq!(space.allocate(fresh, PAGE_SIZE, AllocType::MEM_COMMIT, guard), Ok(fresh));
    assert_eq!(space.protect(page(4), PAGE_SIZE, guard), Ok(rw));
    for va in [fresh, page(4)] {
        assert_eq!(space.access_fault(va, Access::Write), STATUS_GUARD_PAGE_VIOLATION);
        assert_eq!(space.query(va).map(|r| r.protect), Ok(rw), "the guard is still up");
    }
    write(fresh, MARKER);
    assert_eq!(read(page(4)), MARKER + 4, "the data did not survive the guard");

    // Copies from outside the space, as the process would read and write.
    let straddle = page(9) - 8;
    let mut back = [0u8; 16];
    space.read_bytes(straddle, &mut back).expect("read across two pages");
    assert_eq!(back, [0; 16], "untouched committed pages read as zeros");
    space.write_bytes(straddle, b"across two pages").expect("write across two pages");
    space.read_bytes(straddle, &mut back).expect("read back");
    assert_eq!(&back, b"across two pages");
    assert_eq!(read(straddle).to_le_bytes(), *b"across t", "the first half at the end of one page");
    assert_eq!(read(page(9)).to_le_bytes(), *b"wo pages", "the second half at the start of the next");
    let mut byte = [0u8];
    assert_eq!(space.read_bytes(page(COMMITTED + 1), &mut byte), Err(STATUS_ACCESS_VIOLATION), "reserved page");
    assert_eq!(space.access_fault(page(COMMITTED + 1), Access::Read), STATUS_ACCESS_VIOLATION, "reserved page");
    assert_eq!(space.access_fault(base + RESERVED, Access::Read), STATUS_ACCESS_VIOLATION, "free page");

    let mapped = counts().1;
    assert_eq!(space.free(page(0), PAGE_SIZE, FreeType::MEM_DECOMMIT), Ok((page(0), PAGE_SIZE)));
    assert_eq!(counts().1, mapped - 1, "decommitting kept the page");
    assert!(flags(page(0)).is_none(), "a decommitted page is still mapped");
    assert_eq!(space.query(page(0)).map(|r| r.state), Ok(MemState::Reserve));
    assert_eq!(space.free(base, 0, FreeType::MEM_RELEASE), Ok((base, RESERVED)));
    assert_eq!(counts().1, before.1, "releasing did not give back every touched page");

    // A page kept out of reach goes with the space.
    let last = space.allocate(0, PAGE_SIZE, AllocType::MEM_RESERVE | AllocType::MEM_COMMIT, rw).expect("commit");
    write(last, MARKER);
    assert_eq!(space.protect(last, PAGE_SIZE, PageProtect::NOACCESS), Ok(rw));
    let tables = counts().0 - before.0;
    ke::sched::ke_unstack_detach(attached);
    space.destroy();
    assert_eq!(counts(), before, "destroying the space did not give back every page");
    log::info!(
        "[smoke] Mm: demand paging: 256 MiB reserved, {COMMITTED} pages committed, {} touched for as many \
         pages and faults; PAGE_NOACCESS and guard pages; all back on release and destroy ({tables} page tables)",
        COMMITTED / 2
    );
}

/// A copy from outside a space (`AddressSpace::read_bytes`, MmCopyVirtualMemory)
/// against another thread that resolves the same page: the boot thread reads
/// committed pages never touched, one after the other, while a thread above it,
/// woken every millisecond by the clock interrupt its wait asks for, writes the
/// page being read. An interrupt that lands as the copy finds its page absent
/// switches to that thread, which maps the page; the copy must then read it,
/// not take the page now present for an access violation (the STOP 0x1E once
/// seen in `process_round`).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn copy_race_self_test() {
    use abi::ntstatus::{STATUS_SUCCESS, STATUS_WAIT_0};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::address_space::AddressSpace;
    use mm::pfn::{self, PageUsage};
    use mm::vad::PageProtect;
    use mm::virtual_alloc::{AllocType, FreeType, PAGE_SIZE};

    const MS: i64 = 10_000;
    const PAGES: u64 = 64;
    const RUN_MS: u64 = 100;
    /// The page the boot thread is reading, 0 between two reads.
    static TARGET: AtomicU64 = AtomicU64::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    /// The other thread's writes to a page while the boot thread read it.
    static WRITES: AtomicU32 = AtomicU32::new(0);
    fn competitor(space: *mut c_void) {
        // SAFETY: the boot thread keeps the space until this thread has ended.
        let space = unsafe { &*space.cast::<AddressSpace>() };
        while !STOP.load(Ordering::Acquire) {
            let target = TARGET.load(Ordering::Acquire);
            if target != 0 {
                space.write_bytes(target, &[1]).expect("write the page being read");
                WRITES.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: a kernel thread at PASSIVE_LEVEL.
            let delay = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -MS) };
            assert_eq!(delay, STATUS_SUCCESS);
        }
    }

    let counts = || {
        let s = pfn::stats();
        (s.active(PageUsage::PageTable), s.active(PageUsage::UserPrivate))
    };
    let before = counts();
    let space = AddressSpace::new().expect("no PML4");
    let rw = PageProtect::READWRITE;
    let size = PAGES * PAGE_SIZE;
    let base = space.allocate(0, size, AllocType::MEM_RESERVE, rw).expect("reserve");
    // Above the boot thread, boost included.
    let tid = spawn_kernel_thread(
        ke::sched::current_priority() + 1,
        competitor,
        alloc::sync::Arc::as_ptr(&space).cast_mut().cast(),
    );
    let start = hal::timer::interrupt_time();
    let mut reads = 0u64;
    while hal::timer::interrupt_time() - start < RUN_MS * MS as u64 {
        assert_eq!(space.allocate(base, size, AllocType::MEM_COMMIT, rw), Ok(base), "commit");
        for page in (base..base + size).step_by(PAGE_SIZE as usize) {
            TARGET.store(page, Ordering::Release);
            let mut byte = [0xFFu8];
            let read = space.read_bytes(page, &mut byte);
            TARGET.store(0, Ordering::Release);
            assert_eq!(read, Ok(()), "a page mapped by another thread during the copy, read at {page:#x}");
            assert!(byte[0] <= 1, "neither zero nor the other thread's byte: {:#x}", byte[0]);
            reads += 1;
        }
        assert_eq!(space.free(base, size, FreeType::MEM_DECOMMIT), Ok((base, size)), "decommit");
    }
    STOP.store(true, Ordering::Release);
    let thread = ke::sched::thread_object(tid).expect("thread object");
    // SAFETY: the object of a thread of the scheduler, never freed.
    let ended =
        unsafe { ke_wait_for_single_object::<KePlatform>(thread, ProcessorMode::Kernel, false, Some(-1000 * MS)) };
    assert_eq!(ended, STATUS_WAIT_0, "the other thread did not end");
    assert_eq!(space.free(base, 0, FreeType::MEM_RELEASE), Ok((base, size)), "release");
    space.destroy();
    assert_eq!(counts(), before, "the pages read did not all go back");
    let writes = WRITES.load(Ordering::Relaxed);
    assert!(writes > 0, "the other thread never ran during a copy");
    log::info!(
        "[smoke] Mm: copies against faults: {reads} fresh pages read while a thread above, at each tick, wrote \
         the page being read ({writes} times)"
    );
}

/// Kernel stacks go back (`mm::kstack::free`): their pages to the PFN database,
/// their slots to the next allocation.
fn kernel_stack_self_test() {
    use mm::pfn::{self, PageUsage};
    let stack_pages = || pfn::stats().active(PageUsage::KernelStack);
    let before = stack_pages();
    let stacks = [(); 3].map(|_| mm::kstack::allocate().expect("a kernel stack"));
    let per_stack = (stack_pages() - before) / 3;
    for stack in stacks {
        // SAFETY: allocated just above, never used.
        unsafe { mm::kstack::free(stack) };
    }
    assert_eq!(stack_pages(), before, "freed stacks kept their pages");
    let mut again = mm::kstack::allocate().expect("a kernel stack");
    assert_eq!(again, stacks[2], "the last slot freed comes back first");
    // MmGrowKernelStack: in place, zeroed, down to its limit and no further.
    let top = again.top;
    let low = again.bottom - 2 * 4096 + 100;
    mm::kstack::grow(&mut again, low).expect("two more pages");
    assert_eq!((again.bottom, again.top), (low & !0xFFF, top), "grown in place, by whole pages");
    assert_eq!(stack_pages() - before, per_stack + 2);
    // SAFETY: the two pages were just mapped, writable, for this stack, which
    // nothing runs on.
    unsafe {
        let word = again.bottom as *mut u64;
        assert_eq!(word.read_volatile(), 0, "a grown page is zeroed");
        word.write_volatile(0x5A5A);
    }
    let limit = again.limit();
    assert_eq!(mm::kstack::grow(&mut again, limit - 1), Err(abi::ntstatus::STATUS_STACK_OVERFLOW));
    mm::kstack::grow(&mut again, limit).expect("down to the limit");
    let large = stack_pages() - before;
    // Dirty, then freed: the frames come back to the next stack, which must
    // find them zeroed, grown pages included.
    let length = (again.top - again.bottom) as usize;
    // SAFETY: the whole stack is mapped, writable, and nothing runs on it.
    unsafe { core::ptr::write_bytes(again.bottom as *mut u8, 0xA5, length) };
    // SAFETY: allocated just above, never run on.
    unsafe { mm::kstack::free(again) };
    assert_eq!(stack_pages(), before, "a grown stack gave all its pages back");
    let mut clean = mm::kstack::allocate().expect("a kernel stack");
    mm::kstack::grow(&mut clean, limit).expect("down to the limit");
    // SAFETY: as above.
    let bytes = unsafe { core::slice::from_raw_parts(clean.bottom as *const u8, length) };
    assert!(bytes.iter().all(|&b| b == 0), "a kernel stack holds what a previous one left");
    // SAFETY: allocated just above, never run on.
    unsafe { mm::kstack::free(clean) };
    log::info!(
        "[smoke] Mm: kernel stacks freed and their slots reused ({per_stack} pages each); grown in place up to \
         {large} pages"
    );
}

/// A demand-zero fault that gets its page but no page table returns
/// `STATUS_NO_MEMORY` and gives the page back, instead of stopping the system:
/// every free page but one is taken, and the first page of a new address
/// space needs three tables.
fn out_of_page_tables_self_test() {
    use abi::ntstatus::{STATUS_NO_MEMORY, STATUS_SUCCESS};
    use core::sync::atomic::Ordering;
    use mm::address_space::AddressSpace;
    use mm::buddy::MAX_ORDER;
    use mm::fault::Access;
    use mm::pfn::{self, PageUsage};
    use mm::vad::PageProtect;
    use mm::virtual_alloc::{AllocType, PAGE_SIZE};

    let space = AddressSpace::new().expect("no PML4");
    let commit = AllocType::MEM_RESERVE | AllocType::MEM_COMMIT;
    let va = space.allocate(0, PAGE_SIZE, commit, PageProtect::READWRITE).expect("commit");
    let user_pages = || pfn::stats().active(PageUsage::UserPrivate);
    let before = user_pages();
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    // The first page of each block taken holds the previous block and its
    // order (the PFN plus one, 0 at the end): no pool, no stack.
    let link = |block: mm::Pfn| (hhdm + block.to_phys()) as *mut [u64; 2];
    // At DISPATCH_LEVEL, no thread allocates while the pages are taken (ISRs
    // and DPCs never do).
    let irql = hal::irql::raise(hal::irql::Irql::Dispatch);
    let (mut last, mut count) = ([0u64; 2], 0);
    loop {
        let free = pfn::stats().free;
        let largest = (0..MAX_ORDER).rev().filter(|&order| 1 << order < free);
        let Some((block, order)) =
            largest.into_iter().find_map(|order| pfn::allocate_pages(order, PageUsage::Buffer).map(|b| (b, order)))
        else {
            break;
        };
        // SAFETY: the first page of a block just allocated, through the HHDM.
        unsafe { link(block).write(last) };
        last = [block.0 + 1, order as u64];
        count += 1;
    }
    let left = pfn::stats().free;
    let status = space.access_fault(va, Access::Write);
    while last[0] != 0 {
        let block = mm::Pfn(last[0] - 1);
        // SAFETY: a block taken above, still allocated.
        let previous = unsafe { link(block).read() };
        pfn::free_pages(block, last[1] as usize);
        last = previous;
    }
    hal::irql::lower(irql);
    assert_eq!(left, 1, "not one free page left");
    assert_eq!(status, STATUS_NO_MEMORY);
    assert_eq!(user_pages(), before, "the fault kept its page");
    assert_eq!(space.access_fault(va, Access::Write), STATUS_SUCCESS, "memory back, the fault works");
    space.destroy();
    log::info!("[smoke] Mm: a fault without a page table returns STATUS_NO_MEMORY ({count} blocks taken)");
}

/// Sections (`mm::section`): a shared-memory section mapped in two address
/// spaces shares its pages; each space maps a different image at 0x400000,
/// with its protections and copy-on-write; a data file reads back. Unmapping,
/// destroying the spaces and dropping the sections give back every page.
fn section_self_test() {
    use abi::ntstatus::{
        STATUS_ACCESS_VIOLATION, STATUS_IMAGE_NOT_AT_BASE, STATUS_NOT_MAPPED_VIEW, STATUS_SECTION_PROTECTION,
        STATUS_SUCCESS,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use mm::address_space::AddressSpace;
    use mm::fault::Access;
    use mm::pfn::{self, PageUsage};
    use mm::section::Section;
    use mm::vad::PageProtect;
    use mm::virtual_alloc::{MemType, PAGE_SIZE as P};
    use pe::builder::Pe32Builder;
    use x86_64::structures::paging::PageTableFlags as F;

    const IMAGE_BASE: u64 = 0x40_0000;
    const MARKER: u64 = 0x5345_4354_494F_4E00;
    let (ro, rw) = (PageProtect::READONLY, PageProtect::READWRITE);
    let counts = || {
        let s = pfn::stats();
        (s.active(PageUsage::PageTable), s.active(PageUsage::UserPrivate), s.active(PageUsage::Section))
    };
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    // SAFETY (the three closures): called through `in_space`, attached to a
    // space whose page tables CR3 holds; the addresses are pages of its views.
    let flags = |va| unsafe { mm::MmPageTables::new(hhdm) }.translate_flags(VirtAddr::new(va)).map(|(_, f)| f);
    let read = |va: u64| unsafe { core::ptr::read_volatile(va as *const u64) };
    let write = |va: u64, value: u64| unsafe { core::ptr::write_volatile(va as *mut u64, value) };
    let before = counts();
    let (a, b) = (AddressSpace::new().expect("no PML4"), AddressSpace::new().expect("no PML4"));

    // Shared memory: one page, whoever writes it.
    let shared = Section::create_pagefile(4 * P, rw).expect("pagefile section");
    let (va, vb) = (a.map_view(&shared, 0, 0, 0, rw).expect("map"), b.map_view(&shared, 0, 0, 0, rw).expect("map"));
    assert_eq!((va.size, va.status), (4 * P, STATUS_SUCCESS));
    in_space(&a, || write(va.base + P, MARKER));
    in_space(&b, || {
        assert_eq!(read(vb.base + P), MARKER, "a view does not see the other's write");
        write(vb.base + 2 * P, MARKER + 1);
    });
    assert_eq!(in_space(&a, || read(va.base + 2 * P)), MARKER + 1);
    assert_eq!((shared.resident_pages(), counts().2 - before.2), (2, 2), "not one section page per page touched");
    assert_eq!(counts().1, before.1, "a shared write took a private page");
    // Protected copy-on-write, a shared page is no longer written in place.
    assert_eq!(a.protect(va.base + P, P, PageProtect::WRITECOPY), Ok(rw));
    in_space(&a, || {
        assert!(!flags(va.base + P).unwrap().contains(F::WRITABLE), "a copy-on-write page mapped writable");
        write(va.base + P, MARKER + 2);
    });
    assert_eq!(in_space(&b, || read(vb.base + P)), MARKER, "a copy went to the other space");
    assert_eq!(counts().1 - before.1, 1, "copy-on-write did not take one private page");

    // Two images at 0x400000, one per space.
    let image = |code: u8, data: &[u8]| {
        let file = Pe32Builder::new(IMAGE_BASE as u32)
            .entry_point(0x1000)
            .section(".text", 0x1000, 0x100, &[code; 0x100], pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
            .section(".data", 0x2000, 0x100, data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
            .build();
        Section::create_image(Arc::from(file)).expect("image section")
    };
    let (one, two) = (image(0x90, b"data one"), image(0xCC, b"data two"));
    for (space, section) in [(&a, &one), (&b, &two)] {
        let view = space.map_view(section, 0, 0, 0, ro).expect("map an image");
        assert_eq!((view.base, view.size, view.status), (IMAGE_BASE, 3 * P, STATUS_SUCCESS));
    }
    in_space(&a, || {
        assert_eq!(read(IMAGE_BASE) as u16, 0x5A4D, "no MZ at the image base");
        assert_eq!(read(IMAGE_BASE + 0x1000), 0x9090_9090_9090_9090);
        let code = flags(IMAGE_BASE + 0x1000).unwrap();
        assert!(!code.intersects(F::WRITABLE | F::NO_EXECUTE), "code page: {code:?}");
        assert_eq!(read(IMAGE_BASE + 0x2000).to_le_bytes(), *b"data one");
        assert!(!flags(IMAGE_BASE + 0x2000).unwrap().contains(F::WRITABLE), "copy-on-write page mapped writable");
        write(IMAGE_BASE + 0x2000, MARKER);
        assert_eq!(read(IMAGE_BASE + 0x2000), MARKER);
    });
    assert_eq!(counts().1 - before.1, 2, "copy-on-write did not take one private page");
    assert_eq!(a.query(IMAGE_BASE + 0x2000).map(|r| r.protect), Ok(rw), "a copied page is read-write");
    assert_eq!(a.query(IMAGE_BASE).map(|r| r.kind), Ok(Some(MemType::Image)));
    in_space(&b, || {
        assert_eq!(read(IMAGE_BASE + 0x1000), 0xCCCC_CCCC_CCCC_CCCC, "each space has its own image at 0x400000");
        assert_eq!(read(IMAGE_BASE + 0x2000).to_le_bytes(), *b"data two");
    });
    let again = b.map_view(&one, 0, 0, 0, ro).expect("map an image twice");
    assert_eq!(again.status, STATUS_IMAGE_NOT_AT_BASE);
    assert_eq!(in_space(&b, || read(again.base + 0x2000)).to_le_bytes(), *b"data one", "a copy went to the section");
    assert_eq!(one.resident_pages(), 3, "headers, code, data");

    // A data file, read-only.
    let bytes: alloc::vec::Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let file = Section::create_data_file(Arc::from(bytes.clone()), 0, ro).expect("data file section");
    assert_eq!(a.map_view(&file, 0, 0, 0, rw).err(), Some(STATUS_SECTION_PROTECTION));
    let view = a.map_view(&file, 0, 0, 0, ro).expect("map a data file");
    assert_eq!(view.size, 2 * P);
    in_space(&a, || {
        // SAFETY: two readable pages of a view in the attached space.
        let mapped = unsafe { core::slice::from_raw_parts(view.base as *const u8, 2 * P as usize) };
        assert_eq!(&mapped[..5000], &bytes[..], "the view does not hold the file");
        assert!(mapped[5000..].iter().all(|&b| b == 0), "past the end of the file");
    });
    assert_eq!(a.access_fault(view.base, Access::Write), STATUS_ACCESS_VIOLATION, "write to a read-only view");

    let mapped = counts();
    assert_eq!(a.unmap_view(IMAGE_BASE + 0x1234), Ok(()));
    assert_eq!((counts().1, counts().2), (mapped.1 - 1, mapped.2), "unmapping: the copy goes, the section's stay");
    assert_eq!(a.unmap_view(va.base), Ok(()));
    assert_eq!(counts().1, before.1, "unmapping kept a copy");
    assert_eq!(a.unmap_view(IMAGE_BASE), Err(STATUS_NOT_MAPPED_VIEW));
    let resident = [&shared, &one, &two, &file].iter().map(|s| s.resident_pages() as u64).sum::<u64>();
    assert_eq!(counts().2 - before.2, resident);
    // Views still mapped in both spaces: their pages stay the sections'.
    a.destroy();
    b.destroy();
    assert_eq!(counts().2 - before.2, resident, "destroying a space freed section pages");
    drop((shared, one, two, file));
    assert_eq!(counts(), before, "the sections or the spaces kept pages");
    log::info!(
        "[smoke] Mm: sections: shared memory seen by two spaces, a different image at 0x400000 in each, \
         copy-on-write, a data file; {resident} section pages, all back"
    );
}

/// Mm: system views (`mm::system_view`). A section mapped in the kernel half
/// is the same memory as its views in a process, reached from any space; its
/// guard page stays unmapped, its addresses come back for the next view, and
/// its pages stay the section's.
fn system_view_self_test() {
    use abi::ntstatus::STATUS_INVALID_PARAMETER;
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use mm::address_space::AddressSpace;
    use mm::pfn::{self, PageUsage};
    use mm::section::Section;
    use mm::system_view;
    use mm::vad::PageProtect;
    use mm::virtual_alloc::PAGE_SIZE as P;

    const MARK: u64 = 0x5359_5354_454D_0001;
    let rw = PageProtect::READWRITE;
    let counts = || {
        let s = pfn::stats();
        (s.active(PageUsage::Section), s.active(PageUsage::UserPrivate))
    };
    let before = counts();
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    // SAFETY (the three closures): the addresses are pages of a system view,
    // mapped while they are used, or of a view in the attached space.
    let mapped = |va| unsafe { mm::MmPageTables::new(hhdm) }.translate(VirtAddr::new(va)).is_some();
    let read = |va: u64| unsafe { core::ptr::read_volatile(va as *const u64) };
    let write = |va: u64, value: u64| unsafe { core::ptr::write_volatile(va as *mut u64, value) };

    let section = Section::create_pagefile(3 * P, rw).expect("pagefile section");
    section.write_kernel(P, &MARK.to_le_bytes()).expect("write_kernel");
    let view = system_view::map(&section, 0, 3 * P).expect("a system view");
    assert!(view.base() >= system_view::REGION_BASE && view.size() == 3 * P, "{:x} {:x}", view.base(), view.size());
    assert_eq!(section.resident_pages(), 3, "the view creates the section's pages");
    assert_eq!(read(view.base() + P), MARK, "the view does not see the section");
    write(view.base() + 2 * P, MARK + 1);
    let mut bytes = [0u8; 8];
    section.read_kernel(2 * P, &mut bytes).expect("read_kernel");
    assert_eq!(u64::from_le_bytes(bytes), MARK + 1, "the section does not see the view");
    assert!(!mapped(view.base() + 3 * P), "the guard page is mapped");

    // A process's view and the kernel's: one memory, from any space.
    let space = AddressSpace::new().expect("no PML4");
    let user = space.map_view(&section, 0, 0, 0, rw).expect("map");
    in_space(&space, || {
        assert_eq!(read(user.base + 2 * P), MARK + 1, "the process does not see the kernel's write");
        write(user.base, MARK + 2);
        assert_eq!(read(view.base()), MARK + 2, "the system view, attached");
    });
    assert_eq!(read(view.base()), MARK + 2, "the system view, from the system's space");
    assert_eq!(counts().1, before.1, "a shared write took a private page");

    // Refusals; a second view after the guard page; addresses reused.
    let file = Section::create_data_file(Arc::from(alloc::vec![0u8; 100]), 0, PageProtect::READONLY).expect("file");
    let reserved = Section::create_shared(P, rw, true, false).expect("reserved section");
    for (refused, offset, size) in [(&section, 1, P), (&section, 0, 4 * P), (&section, P, 0), (&file, 0, P)] {
        assert_eq!(system_view::map(refused, offset, size).err(), Some(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(system_view::map(&reserved, 0, P).err(), Some(STATUS_INVALID_PARAMETER), "SEC_RESERVE");
    let second = system_view::map(&section, P, P).expect("a second view");
    assert_eq!(second.base(), view.base() + 4 * P, "not after the first view and its guard page");
    assert_eq!(read(second.base()), MARK, "the second view's offset");
    let first_base = view.base();
    drop(view);
    assert!(!mapped(first_base), "a dropped view stays mapped");
    let third = system_view::map(&section, 0, 2 * P).expect("a third view");
    assert_eq!(third.base(), first_base, "the first view's addresses not reused");
    assert_eq!(read(third.base()), MARK + 2, "the pages left with the view");
    drop((second, third));
    space.destroy();
    drop((section, file, reserved));
    assert_eq!(counts(), before, "the views or the section kept pages");
    log::info!(
        "[smoke] Mm: system views: a section in the kernel half, the same memory as a process's view from any \
         space, a guard page after it, its addresses reused, its pages the section's"
    );
}

/// Runs `f` attached to `space`.
fn in_space<R>(space: &mm::address_space::AddressSpace, f: impl FnOnce() -> R) -> R {
    // SAFETY: the space outlives the attachment, which ends here.
    let attached = unsafe { ke::sched::ke_stack_attach(space.directory_table_base()) };
    let result = f();
    ke::sched::ke_unstack_detach(attached);
    result
}

/// i386 machine code for the self-tests, one instruction at a time.
struct Code(alloc::vec::Vec<u8>);

impl Code {
    fn new() -> Self {
        Self(alloc::vec::Vec::new())
    }

    fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn word(&mut self, opcode: &[u8], value: u32) -> &mut Self {
        self.bytes(opcode).bytes(&value.to_le_bytes())
    }

    /// `int 2Eh` with EAX = `number` and EDX = `arguments`.
    fn int2e_at(&mut self, number: u32, arguments: u32) -> &mut Self {
        self.word(&[0xBA], arguments).word(&[0xB8], number).bytes(&[0xCD, 0x2E])
    }

    /// Pushes `arguments` (stdcall: the first lowest), then `int 2Eh` with
    /// EAX = `number` and EDX = ESP, then pops them.
    fn call(&mut self, number: u32, arguments: &[u32]) -> &mut Self {
        for &argument in arguments.iter().rev() {
            self.word(&[0x68], argument);
        }
        self.bytes(&[0x89, 0xE2]).word(&[0xB8], number).bytes(&[0xCD, 0x2E]);
        if !arguments.is_empty() {
            self.bytes(&[0x83, 0xC4, (arguments.len() * 4) as u8]);
        }
        self
    }

    /// `mov [addr], eax`.
    fn store_eax(&mut self, addr: u32) -> &mut Self {
        self.word(&[0xA3], addr)
    }

    /// Like [`call`](Self::call), with arguments that are values or words
    /// read from memory at run time (a handle returned earlier).
    fn call_args(&mut self, number: u32, arguments: &[Arg]) -> &mut Self {
        for argument in arguments.iter().rev() {
            match *argument {
                Arg::Value(value) => self.word(&[0x68], value),      // push value
                Arg::Memory(addr) => self.word(&[0xFF, 0x35], addr), // push dword [addr]
            };
        }
        self.bytes(&[0x89, 0xE2]).word(&[0xB8], number).bytes(&[0xCD, 0x2E]);
        if !arguments.is_empty() {
            self.bytes(&[0x83, 0xC4, (arguments.len() * 4) as u8]);
        }
        self
    }
}

/// An argument of [`Code::call_args`].
#[derive(Clone, Copy)]
enum Arg {
    Value(u32),
    Memory(u32),
}

/// KiSystemService (`sys`, M3): a Ps process calls system services through
/// `int 2Eh`, each number taken from the generated tables (`abi::services`):
/// memory allocated, written, read back and freed; a bad handle, an invalid
/// number, a service without a handler; arguments at an unmapped address or
/// in the kernel half, an out pointer that faults, and one in the guard page
/// of the stack, which the kernel grows; the other thread ended by
/// NtTerminateProcess(NULL), then the process by NtTerminateProcess on
/// itself.
fn system_service_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_INVALID_HANDLE, STATUS_INVALID_SYSTEM_SERVICE,
        STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services::{self, NTOSKRNL};
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    // In and out values.
    const BASE: u32 = DATA;
    const SIZE: u32 = DATA + 0x04;
    const FREE_BASE: u32 = DATA + 0x08;
    const FREE_SIZE: u32 = DATA + 0x0C;
    // Statuses and results.
    const ALLOCATED: u32 = DATA + 0x10;
    const READ_BACK: u32 = DATA + 0x14;
    const FREED: u32 = DATA + 0x18;
    const CLOSED: u32 = DATA + 0x1C;
    const INVALID: u32 = DATA + 0x20;
    const UNIMPLEMENTED: u32 = DATA + 0x24;
    const UNMAPPED_ARGUMENTS: u32 = DATA + 0x28;
    const KERNEL_ARGUMENTS: u32 = DATA + 0x2C;
    const UNMAPPED_OUT: u32 = DATA + 0x30;
    const GUARD_OUT: u32 = DATA + 0x34;
    const OTHERS: u32 = DATA + 0x38;
    const AFTER_EXIT: u32 = DATA + 0x3C;
    // Handshake with the kernel.
    const DONE: u32 = DATA + 0x40;
    const GO: u32 = DATA + 0x44;
    const COMMIT_RESERVE: u32 = 0x3000;
    const READWRITE: u32 = 0x04;
    const RELEASE: u32 = 0x8000;
    const GUARD_OFFSET: u32 = 0x1F00;

    // A service without a handler and without arguments, so that EDX = ESP
    // at the top of the stack is enough.
    let unimplemented = (0..NTOSKRNL.len() as u32)
        .find(|&n| NTOSKRNL[n as usize].argument_bytes == 0 && !sys::is_implemented(n))
        .expect("every service without arguments is implemented");
    let mut code = Code::new();
    code.bytes(&[0x89, 0xE3]) // mov ebx, esp: the top of the stack
        .call(services::NtAllocateVirtualMemory, &[NT_CURRENT_PROCESS, BASE, 0, SIZE, COMMIT_RESERVE, READWRITE])
        .store_eax(ALLOCATED)
        .word(&[0x8B, 0x0D], BASE) // mov ecx, [BASE]
        .word(&[0xC7, 0x01], 0x1234_5678) // mov dword [ecx], 0x12345678
        .bytes(&[0x8B, 0x01]) // mov eax, [ecx]
        .store_eax(READ_BACK)
        .word(&[0xA1], BASE) // mov eax, [BASE]
        .store_eax(FREE_BASE)
        .call(services::NtFreeVirtualMemory, &[NT_CURRENT_PROCESS, FREE_BASE, FREE_SIZE, RELEASE])
        .store_eax(FREED)
        .call(services::NtClose, &[0x1234])
        .store_eax(CLOSED)
        .bytes(&[0x89, 0xE2]) // mov edx, esp
        .word(&[0xB8], NTOSKRNL.len() as u32)
        .bytes(&[0xCD, 0x2E])
        .store_eax(INVALID)
        .bytes(&[0x89, 0xE2])
        .word(&[0xB8], unimplemented)
        .bytes(&[0xCD, 0x2E])
        .store_eax(UNIMPLEMENTED)
        .int2e_at(services::NtClose, 0x10)
        .store_eax(UNMAPPED_ARGUMENTS)
        .int2e_at(services::NtClose, 0x8000_0000)
        .store_eax(KERNEL_ARGUMENTS)
        .call(services::NtAllocateVirtualMemory, &[NT_CURRENT_PROCESS, 0x20, 0, SIZE, COMMIT_RESERVE, READWRITE])
        .store_eax(UNMAPPED_OUT)
        // NtAllocateVirtualMemory(-1, ebx - GUARD_OFFSET, 0, SIZE, ...): the
        // base pointer is in the guard page under the committed top.
        .word(&[0x68], READWRITE)
        .word(&[0x68], COMMIT_RESERVE)
        .word(&[0x68], SIZE)
        .word(&[0x68], 0)
        .word(&[0x8D, 0x83], GUARD_OFFSET.wrapping_neg()) // lea eax, [ebx - GUARD_OFFSET]
        .bytes(&[0x50]) // push eax
        .word(&[0x68], NT_CURRENT_PROCESS)
        .bytes(&[0x89, 0xE2])
        .word(&[0xB8], services::NtAllocateVirtualMemory)
        .bytes(&[0xCD, 0x2E, 0x83, 0xC4, 24])
        .store_eax(GUARD_OUT)
        .call(services::NtTerminateProcess, &[0, 0xB0B])
        .store_eax(OTHERS)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .word(&[0x83, 0x3D], GO) // cmp dword [GO], 0
        .bytes(&[0x00, 0x74, 0xF7]) // je back to the cmp
        .call(services::NtTerminateProcess, &[NT_CURRENT_PROCESS, 0x600D])
        .store_eax(AFTER_EXIT)
        .bytes(&[0xEB, 0xFE]);
    let main = code.0;
    assert!(main.len() <= 0x200, "the test program outgrew its slot");
    let mut text = [0xCC; 0x210];
    text[..main.len()].copy_from_slice(&main);
    text[0x200..0x202].copy_from_slice(&[0xEB, 0xFE]); // the other thread: jmp $
    let mut data = [0u8; 0x48];
    data[0x04..0x08].copy_from_slice(&0x2000u32.to_le_bytes());
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x210, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x48, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "services.exe", false).expect("a process");
    let thread = |start: u32| {
        let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
        (ps::create_thread(&process, start, &stack).expect("a thread"), stack)
    };
    let (other, _) = thread(IMAGE_BASE + 0x1200);
    let (main, stack) = thread(IMAGE_BASE + 0x1000);

    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let status = |addr: u32| NtStatus(read(addr));
    let mut waited = 0;
    while read(DONE) == 0 {
        assert!(waited < 300, "the test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        waited += 1;
    }
    let base = read(BASE);
    assert_eq!(status(ALLOCATED), STATUS_SUCCESS, "NtAllocateVirtualMemory");
    assert!(base != 0 && base % 0x1_0000 == 0, "base {base:#x}");
    assert_eq!((read(SIZE), read(READ_BACK)), (0x2000, 0x1234_5678));
    assert_eq!(
        (status(FREED), read(FREE_BASE), read(FREE_SIZE)),
        (STATUS_SUCCESS, base, 0x2000),
        "NtFreeVirtualMemory"
    );
    assert_eq!(status(CLOSED), STATUS_INVALID_HANDLE, "NtClose of a bad handle");
    assert_eq!(status(INVALID), STATUS_INVALID_SYSTEM_SERVICE, "a number past the table");
    assert_eq!(status(UNIMPLEMENTED), STATUS_NOT_IMPLEMENTED, "{}", NTOSKRNL[unimplemented as usize].name);
    assert_eq!(status(UNMAPPED_ARGUMENTS), STATUS_ACCESS_VIOLATION, "arguments at an unmapped address");
    assert_eq!(status(KERNEL_ARGUMENTS), STATUS_ACCESS_VIOLATION, "arguments in the kernel half");
    assert_eq!(status(UNMAPPED_OUT), STATUS_ACCESS_VIOLATION, "an out pointer at an unmapped address");
    assert_eq!(status(GUARD_OUT), STATUS_SUCCESS, "an out pointer in the stack guard page");
    // The lowest free range: the one released above, so it is free again.
    assert_eq!(read(stack.stack_base - GUARD_OFFSET), base, "the freed range was not reused");
    let limit = read(main.teb() + 8);
    assert_eq!(limit, stack.stack_base - 0x2000, "the kernel's fault did not grow the stack");
    assert_eq!(status(OTHERS), STATUS_SUCCESS, "NtTerminateProcess(NULL)");
    let object = other.dispatcher_object().expect("a started thread");
    // SAFETY: the object of a thread held here.
    let ended =
        unsafe { ke_wait_for_single_object::<KePlatform>(object, ProcessorMode::Kernel, false, Some(-3000 * MS)) };
    assert_eq!((ended, other.exit_status()), (STATUS_WAIT_0, NtStatus(0xB0B)), "the other thread did not end");
    assert_eq!(process.active_threads(), 1, "NtTerminateProcess(NULL) ended the caller");

    process.write_memory(u64::from(GO), &1u32.to_le_bytes()).expect("let the program go on");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, NtStatus(0x600D)), "NtTerminateProcess on itself");
    assert_eq!(main.exit_status(), NtStatus(0x600D));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] sys: system services from user mode: {} of {} ntoskrnl services, the rest STATUS_NOT_IMPLEMENTED",
        sys::IMPLEMENTED.len(),
        NTOSKRNL.len()
    );
}

/// Ps: suspended threads (`EThread::suspend`, M5). A thread created
/// suspended runs none of its user code until resumed, then counts in a
/// loop; a suspension stops the count where it is, two take two resumes, the
/// count stops at `MAXIMUM_SUSPEND_COUNT`; a suspended thread still ends when
/// its process is terminated, and then refuses a suspension.
fn suspend_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_SUSPEND_COUNT_EXCEEDED, STATUS_THREAD_IS_TERMINATING, STATUS_WAIT_0};
    use alloc::sync::Arc;
    use ke::context::{initial_user_context, UserSelectors};
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;
    use ps::ethread::MAXIMUM_SUSPEND_COUNT;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const STARTED: u32 = IMAGE_BASE + 0x2000;
    const COUNTER: u32 = IMAGE_BASE + 0x2004;
    let sleep = |ms: i64| {
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -ms * MS) };
    };
    // mov dword [STARTED], 1; loop: inc dword [COUNTER]; jmp loop
    let mut code = Code::new();
    code.word(&[0xC7, 0x05], STARTED).bytes(&1u32.to_le_bytes());
    code.word(&[0xFF, 0x05], COUNTER).bytes(&[0xEB, 0xF8]);
    let mut text = [0xCC; 0x100];
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x100, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x10, &[0; 0x10], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "suspend.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let context = initial_user_context(IMAGE_BASE + 0x1000, stack.stack_base, UserSelectors::current());
    let thread = ps::create_thread_with_context(&process, &context, &stack, true).expect("a suspended thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    sleep(50);
    assert_eq!((read(STARTED), thread.suspend_count()), (0, 1), "created suspended: no user code ran");
    assert_eq!(thread.resume(), 1, "resumed");
    sleep(30);
    assert_eq!(read(STARTED), 1, "it runs once resumed");
    let stopped = |what: &str| {
        sleep(20);
        let before = read(COUNTER);
        sleep(30);
        assert_eq!(read(COUNTER), before, "{what}: the count goes on");
    };
    let runs = |what: &str| {
        let before = read(COUNTER);
        sleep(30);
        assert!(read(COUNTER) > before, "{what}: the count does not go on");
    };
    runs("resumed");
    assert_eq!(thread.suspend(), Ok(0));
    stopped("suspended");
    assert_eq!((thread.suspend(), thread.suspend_count()), (Ok(1), 2), "suspended twice");
    assert_eq!(thread.resume(), 2);
    stopped("one resume of two");
    assert_eq!(thread.resume(), 1);
    runs("resumed twice");
    assert_eq!(thread.resume(), 0, "not suspended");
    for count in 0..MAXIMUM_SUSPEND_COUNT {
        assert_eq!(thread.suspend(), Ok(count));
    }
    assert_eq!(thread.suspend(), Err(STATUS_SUSPEND_COUNT_EXCEEDED));
    stopped("suspended to the limit");
    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the process");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "a suspended thread did not end with its process");
    assert_eq!(thread.suspend(), Err(STATUS_THREAD_IS_TERMINATING));
    drop((thread, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Ps: suspended threads: created suspended, suspended and resumed, up to the limit, ended while \
         suspended"
    );
}

/// Ps: a thread that runs, and ends, before `create_thread` returns to its
/// creator. A kernel thread below `NORMAL_PRIORITY` creates a process whose
/// thread, at `NORMAL_PRIORITY`, preempts it as soon as it is ready and ends
/// its process at once (NtTerminateProcess on itself); the reaper then takes
/// a thread whose creator has not resumed. Its Ke thread must be known by
/// then (it once was published only after `create_user_thread` returned).
fn early_exit_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_WAIT_0};
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
    use ke::sched::{KePlatform, NORMAL_PRIORITY};
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;

    /// What the creator gets and gives back.
    struct Creation {
        section: Arc<Section>,
        process: Option<Arc<ob::Object<ps::EProcess>>>,
        /// The creator's priority while it creates the thread.
        priority: u8,
    }

    fn creator(context: *mut core::ffi::c_void) {
        // SAFETY: the boot thread keeps the `Creation` until this thread ends.
        let creation = unsafe { &mut *context.cast::<Creation>() };
        creation.priority = ke::sched::current_priority();
        let info = creation.section.image().expect("an image").info;
        let process =
            ps::create_process(&ps::system_process(), &creation.section, "early.exe", false).expect("a process");
        let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
        ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
        creation.process = Some(process);
    }

    let mut code = Code::new();
    code.call(services::NtTerminateProcess, &[NT_CURRENT_PROCESS, 0x600D]).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x40];
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x40, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let mut creation = Creation { section, process: None, priority: 0 };
    let context = core::ptr::addr_of_mut!(creation).cast();
    // `creation` outlives the thread, which this thread waits for.
    let tid = spawn_kernel_thread(NORMAL_PRIORITY - 1, creator, context);
    let object = ke::sched::thread_object(tid).expect("the creator's object");
    // SAFETY: a thread object lives as long as its thread's slot.
    let ended =
        unsafe { ke_wait_for_single_object::<KePlatform>(object, ProcessorMode::Kernel, false, Some(-3000 * MS)) };
    assert_eq!(ended, STATUS_WAIT_0, "the creator did not finish");
    assert!(creation.priority < NORMAL_PRIORITY, "the creator does not run below its thread");
    let process = creation.process.take().expect("the creator made a process");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, NtStatus(0x600D)), "the process did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!("[smoke] Ps: a thread that ends before its creator resumes is reaped");
}

/// The services ntdll's loader calls (spike S1, `sys`): from a Ps process,
/// NtQuerySystemInformation(SystemBasicInformation) with its exact size,
/// then with a size one byte short and one too large
/// (`STATUS_INFO_LENGTH_MISMATCH`, the size still returned), an unmapped and
/// a misaligned buffer, and a class without a handler;
/// NtQuerySystemInformation(SystemProcessorInformation), exact size only, with
/// what CPUID and EFER say; NtProtectVirtualMemory
/// on part of a page (the whole page changes, the range comes back rounded,
/// with the old protection), on two pages, on a reserved page
/// (`STATUS_NOT_COMMITTED`) and with an invalid protection;
/// NtQueryVirtualMemory on those pages, the reserved page, the image, a free
/// range, with a short buffer and on a kernel address.
fn loader_services_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_DATATYPE_MISALIGNMENT, STATUS_INFO_LENGTH_MISMATCH,
        STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_NOT_COMMITTED,
        STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services;
    use abi::system_information::{
        SYSTEM_BASIC_INFORMATION, SYSTEM_FIRMWARE_TABLE_INFORMATION, SYSTEM_PROCESSOR_INFORMATION,
    };
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    // SYSTEM_BASIC_INFORMATION, and the length returned with it.
    const BASIC: u32 = DATA;
    const BASIC_LENGTH: u32 = DATA + 0x30;
    // Statuses, and the length returned on a mismatch.
    const QUERIED: u32 = DATA + 0x40;
    const SHORT: u32 = DATA + 0x44;
    const SHORT_LENGTH: u32 = DATA + 0x48;
    const UNMAPPED: u32 = DATA + 0x4C;
    const MISALIGNED: u32 = DATA + 0x50;
    const UNKNOWN_CLASS: u32 = DATA + 0x54;
    const LONG: u32 = DATA + 0x58;
    const FIRMWARE_CLASS: u32 = DATA + 0x5C;
    // NtProtectVirtualMemory: two committed pages and a reserved one, the
    // ranges passed and returned, the old protections and the statuses.
    const PAGES: u32 = DATA + 0x60;
    const PAGES_SIZE: u32 = DATA + 0x64;
    const RESERVED: u32 = DATA + 0x68;
    const RESERVED_SIZE: u32 = DATA + 0x6C;
    const PART: u32 = DATA + 0x70;
    const PART_SIZE: u32 = DATA + 0x74;
    const PART_OLD: u32 = DATA + 0x78;
    const PART_STATUS: u32 = DATA + 0x7C;
    const BOTH: u32 = DATA + 0x80;
    const BOTH_SIZE: u32 = DATA + 0x84;
    const BOTH_OLD: u32 = DATA + 0x88;
    const BOTH_STATUS: u32 = DATA + 0x8C;
    const RESERVED_STATUS: u32 = DATA + 0x90;
    const INVALID_STATUS: u32 = DATA + 0x94;
    const OLD: u32 = DATA + 0x98;
    const DONE: u32 = DATA + 0x9C;
    // NtQueryVirtualMemory: statuses, the length returned, and four
    // MEMORY_BASIC_INFORMATION.
    const QUERIES: u32 = DATA + 0xA0; // committed, reserved, image, free
    const SHORT_QUERY: u32 = DATA + 0xB0;
    const KERNEL_QUERY: u32 = DATA + 0xB4;
    const QUERY_LENGTH: u32 = DATA + 0xB8;
    const MBI: [u32; 4] = [DATA + 0x120, DATA + 0x140, DATA + 0x160, DATA + 0x180];
    const COMMIT_RESERVE: u32 = 0x3000;
    const RESERVE: u32 = 0x2000;
    const READONLY: u32 = 0x02;
    const READWRITE: u32 = 0x04;
    // SystemProcessorInformation, the length returned, two statuses.
    const PROCESSOR: u32 = DATA + 0x1A0;
    const PROCESSOR_LENGTH: u32 = DATA + 0x1B0;
    const PROCESSOR_STATUS: u32 = DATA + 0x1B4;
    const PROCESSOR_SHORT: u32 = DATA + 0x1B8;
    // A class the noyau does not implement, for the NOT_IMPLEMENTED status:
    // SystemProcessInformation (5) is implemented since the applications
    // wave, the task managers read it.
    const UNKNOWN_CLASS_VALUE: u32 = 0xFFFF;
    const SCRATCH: u32 = DATA + 0x100;

    let query = services::NtQuerySystemInformation;
    let mut code = Code::new();
    code.call(query, &[SYSTEM_BASIC_INFORMATION, BASIC, 0x2C, BASIC_LENGTH])
        .store_eax(QUERIED)
        .call(query, &[SYSTEM_BASIC_INFORMATION, SCRATCH, 0x2B, SHORT_LENGTH])
        .store_eax(SHORT)
        .call(query, &[SYSTEM_BASIC_INFORMATION, SCRATCH, 0x30, 0])
        .store_eax(LONG)
        .call(query, &[SYSTEM_BASIC_INFORMATION, 0x10, 0x2C, 0])
        .store_eax(UNMAPPED)
        .call(query, &[SYSTEM_BASIC_INFORMATION, SCRATCH + 2, 0x2C, 0])
        .store_eax(MISALIGNED)
        .call(query, &[UNKNOWN_CLASS_VALUE, SCRATCH, 0x100, 0])
        .store_eax(UNKNOWN_CLASS)
        .call(query, &[SYSTEM_FIRMWARE_TABLE_INFORMATION, SCRATCH, 0x100, 0])
        .store_eax(FIRMWARE_CLASS)
        .call(query, &[SYSTEM_PROCESSOR_INFORMATION, PROCESSOR, 12, PROCESSOR_LENGTH])
        .store_eax(PROCESSOR_STATUS)
        .call(query, &[SYSTEM_PROCESSOR_INFORMATION, SCRATCH, 11, 0])
        .store_eax(PROCESSOR_SHORT);
    let set = |code: &mut Code, at: u32, value: u32| {
        code.word(&[0xC7, 0x05], at).bytes(&value.to_le_bytes());
    };
    let allocate = services::NtAllocateVirtualMemory;
    let protect = services::NtProtectVirtualMemory;
    set(&mut code, PAGES_SIZE, 0x2000);
    set(&mut code, RESERVED_SIZE, 0x1000);
    code.call(allocate, &[NT_CURRENT_PROCESS, PAGES, 0, PAGES_SIZE, COMMIT_RESERVE, READWRITE])
        .call(allocate, &[NT_CURRENT_PROCESS, RESERVED, 0, RESERVED_SIZE, RESERVE, READWRITE])
        // 16 bytes in the first page, then both pages.
        .word(&[0xA1], PAGES) // mov eax, [PAGES]
        .store_eax(BOTH)
        .bytes(&[0x83, 0xC0, 0x10]) // add eax, 0x10
        .store_eax(PART);
    set(&mut code, PART_SIZE, 0x10);
    set(&mut code, BOTH_SIZE, 0x2000);
    code.call(protect, &[NT_CURRENT_PROCESS, PART, PART_SIZE, READONLY, PART_OLD])
        .store_eax(PART_STATUS)
        .call(protect, &[NT_CURRENT_PROCESS, BOTH, BOTH_SIZE, READWRITE, BOTH_OLD])
        .store_eax(BOTH_STATUS)
        .call(protect, &[NT_CURRENT_PROCESS, RESERVED, RESERVED_SIZE, READONLY, OLD])
        .store_eax(RESERVED_STATUS)
        .call(protect, &[NT_CURRENT_PROCESS, BOTH, BOTH_SIZE, 0x03, OLD])
        .store_eax(INVALID_STATUS);
    let query_vm = services::NtQueryVirtualMemory;
    // The committed pages and the reserved one: their address from memory.
    for (i, at) in [PAGES, RESERVED].into_iter().enumerate() {
        code.word(&[0x68], QUERY_LENGTH)
            .word(&[0x68], 0x1C)
            .word(&[0x68], MBI[i])
            .word(&[0x68], 0)
            .word(&[0xFF, 0x35], at) // push dword [at]
            .word(&[0x68], NT_CURRENT_PROCESS)
            .bytes(&[0x89, 0xE2]) // mov edx, esp
            .word(&[0xB8], query_vm)
            .bytes(&[0xCD, 0x2E, 0x83, 0xC4, 24])
            .store_eax(QUERIES + 4 * i as u32);
    }
    code.call(query_vm, &[NT_CURRENT_PROCESS, IMAGE_BASE + 0x10, 0, MBI[2], 0x1C, 0])
        .store_eax(QUERIES + 8)
        .call(query_vm, &[NT_CURRENT_PROCESS, 0x7000_0000, 0, MBI[3], 0x1C, 0])
        .store_eax(QUERIES + 12)
        .call(query_vm, &[NT_CURRENT_PROCESS, IMAGE_BASE, 0, SCRATCH, 0x1B, 0])
        .store_eax(SHORT_QUERY)
        .call(query_vm, &[NT_CURRENT_PROCESS, 0x8000_0000, 0, SCRATCH, 0x1C, 0])
        .store_eax(KERNEL_QUERY)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .bytes(&[0xEB, 0xFE]); // jmp $
    let mut text = [0xCC; 0x400];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x400, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &[], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "loader.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let status = |addr: u32| NtStatus(read(addr));
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    assert_eq!((status(QUERIED), read(BASIC_LENGTH)), (STATUS_SUCCESS, 0x2C), "SystemBasicInformation");
    let basic: [u32; 11] = core::array::from_fn(|i| read(BASIC + 4 * i as u32));
    assert_eq!(basic[1], hal::timer::MAXIMUM_INCREMENT, "TimerResolution");
    assert_eq!((basic[2], basic[6]), (0x1000, 0x1_0000), "PageSize, AllocationGranularity");
    let pages = mm::pfn::stats();
    assert!(basic[3] > 0 && u64::from(basic[3]) <= pages.tracked, "NumberOfPhysicalPages {}", basic[3]);
    assert_eq!((basic[4], u64::from(basic[5])), (1, pages.tracked - 1), "lowest and highest physical pages");
    assert_eq!((basic[7], basic[8]), (0x1_0000, 0x7FFE_FFFF), "the user-mode address range");
    assert_eq!(
        (basic[9], basic[10] & 0xFF),
        (hal::pcr::active_mask(), hal::pcr::active_count()),
        "the processors that started"
    );
    assert_eq!(
        (status(SHORT), read(SHORT_LENGTH), read(SCRATCH)),
        (STATUS_INFO_LENGTH_MISMATCH, 0x2C, 0),
        "a short buffer gets nothing but the size"
    );
    assert_eq!((status(LONG), read(SCRATCH)), (STATUS_INFO_LENGTH_MISMATCH, 0), "the size must be exact");
    assert_eq!(status(UNMAPPED), STATUS_ACCESS_VIOLATION, "an unmapped buffer");
    assert_eq!(status(MISALIGNED), STATUS_DATATYPE_MISALIGNMENT, "a misaligned buffer");
    assert_eq!((status(PROCESSOR_STATUS), read(PROCESSOR_LENGTH)), (STATUS_SUCCESS, 12), "SystemProcessorInformation");
    assert_eq!(status(PROCESSOR_SHORT), STATUS_INFO_LENGTH_MISMATCH, "its size must be exact");
    {
        use abi::system_information::*;
        use x86_64::registers::model_specific::{Efer, EferFlags};

        let (signature, leaf1, extended) = hal::cpuid::signature_and_features();
        let intel = hal::cpuid::is_intel();
        let (level, revision) = hal::cpuid::level_and_revision(signature, intel);
        let nx = Efer::read().contains(EferFlags::NO_EXECUTE_ENABLE);
        let (word0, word1, bits) = (read(PROCESSOR), read(PROCESSOR + 4), read(PROCESSOR + 8));
        assert_eq!(word0 & 0xFFFF, u32::from(PROCESSOR_ARCHITECTURE_INTEL), "x86");
        assert_eq!((word0 >> 16, word1 & 0xFFFF), (u32::from(level), u32::from(revision)), "level and revision");
        assert_eq!(bits, hal::cpuid::feature_bits(leaf1, extended, intel, nx), "KeFeatureBits");
        let x86_64 = KF_CMPXCHG8B | KF_FXSR | KF_XMMI | KF_XMMI64 | KF_RDTSC | KF_CMOV;
        assert_eq!(bits & x86_64, x86_64, "what every x86-64 processor has: {bits:#x}");
        assert_eq!(bits & KF_FAST_SYSCALL != 0, intel, "SYSENTER on Intel only (ADR-004)");
        assert_eq!(bits & KF_NX_ENABLED != 0, nx, "NX as EFER has it");
    }
    assert_eq!(status(UNKNOWN_CLASS), STATUS_INVALID_INFO_CLASS, "a class without implementation");
    assert_eq!(status(FIRMWARE_CLASS), STATUS_NOT_IMPLEMENTED, "a class ReactOS knows without implementing it");
    let pages = read(PAGES);
    assert_ne!(pages, 0, "NtAllocateVirtualMemory");
    assert_eq!(
        (status(PART_STATUS), read(PART), read(PART_SIZE), read(PART_OLD)),
        (STATUS_SUCCESS, pages, 0x1000, READWRITE),
        "NtProtectVirtualMemory on 16 bytes: the whole page, rounded"
    );
    assert_eq!(
        (status(BOTH_STATUS), read(BOTH), read(BOTH_SIZE), read(BOTH_OLD)),
        (STATUS_SUCCESS, pages, 0x2000, READONLY),
        "NtProtectVirtualMemory on both pages: the first one's old protection"
    );
    assert_eq!(status(RESERVED_STATUS), STATUS_NOT_COMMITTED, "a reserved page");
    assert_eq!(status(INVALID_STATUS), STATUS_INVALID_PAGE_PROTECTION, "PAGE_READONLY | PAGE_NOACCESS");
    let protection = process.with_space(|space| space.query(u64::from(pages))).expect("the space").expect("a range");
    assert_eq!((protection.protect.bits(), protection.region_size), (READWRITE, 0x2000), "the VAD after both");
    let statuses: [NtStatus; 4] = core::array::from_fn(|i| status(QUERIES + 4 * i as u32));
    assert_eq!(statuses, [STATUS_SUCCESS; 4], "NtQueryVirtualMemory");
    assert_eq!(read(QUERY_LENGTH), 0x1C, "the length returned");
    // BaseAddress, AllocationBase, AllocationProtect, RegionSize, State,
    // Protect, Type.
    let mbi = |i: usize| -> [u32; 7] { core::array::from_fn(|f| read(MBI[i] + 4 * f as u32)) };
    let reserved = read(RESERVED);
    assert_eq!(mbi(0), [pages, pages, READWRITE, 0x2000, 0x1000, READWRITE, 0x2_0000], "two committed pages");
    assert_eq!(mbi(1), [reserved, reserved, READWRITE, 0x1000, 0x2000, 0, 0x2_0000], "a reserved page");
    let image = mbi(2);
    assert_eq!((image[0], image[1], image[6]), (IMAGE_BASE, IMAGE_BASE, 0x100_0000), "the image's headers");
    let free = mbi(3);
    assert_eq!((free[0], free[1], free[4], free[5], free[6]), (0x7000_0000, 0, 0x1_0000, 0x01, 0), "a free range");
    assert_eq!(status(SHORT_QUERY), STATUS_INFO_LENGTH_MISMATCH, "a short buffer");
    assert_eq!(status(KERNEL_QUERY), STATUS_INVALID_PARAMETER, "a kernel address");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] sys: the loader's services: NtQuerySystemInformation(SystemBasicInformation, \
         SystemProcessorInformation), NtProtectVirtualMemory, NtQueryVirtualMemory"
    );
}

/// The registry services (`cm`, `sys::registry`, M4): a hive built here is
/// mounted at `\REGISTRY\MACHINE\MinoTest`; from a Ps process, NtOpenKey by
/// absolute name, relative to an open key, and on a missing key (its handle
/// zeroed); NtQueryValueKey in its partial and full classes, with a buffer
/// that only holds the fixed part (`STATUS_BUFFER_OVERFLOW`) and one that
/// does not (`STATUS_BUFFER_TOO_SMALL`), on a missing value, a bad handle and
/// a handle without `KEY_QUERY_VALUE`; NtEnumerateKey, NtQueryKey and
/// NtEnumerateValueKey, to their end.
fn registry_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
        STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::registry::{
        KEY_BASIC_INFORMATION, KEY_FULL_INFORMATION, KEY_SET_VALUE, KEY_VALUE_BASIC_INFORMATION,
        KEY_VALUE_FULL_INFORMATION, KEY_VALUE_PARTIAL_INFORMATION, REG_DWORD, REG_SZ,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;
    use regf::builder::{build, KeyNode};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const KEY_READ: u32 = 0x0002_0019;
    // Statuses, handles, result lengths.
    const STATUS: u32 = DATA;
    const H1: u32 = DATA + 0x40;
    const H2: u32 = DATA + 0x44;
    const H3: u32 = DATA + 0x48;
    const H4: u32 = DATA + 0x4C;
    const LENGTH: u32 = DATA + 0x50;
    // OBJECT_ATTRIBUTES, UNICODE_STRING, buffers, the strings.
    const OA_SUB: u32 = DATA + 0x80;
    const OA_DEEP: u32 = DATA + 0x98;
    const OA_MISSING: u32 = DATA + 0xB0;
    const US_SUB: usize = 0xC8;
    const US_TEXT: usize = 0xD0;
    const US_DWORD: usize = 0xD8;
    const US_MISSING: usize = 0xE0;
    const US_DEEP: usize = 0xE8;
    const US_NOPE: usize = 0xF0;
    const BUFFER: u32 = DATA + 0x100; // nine of 0x40 bytes
    const DONE: u32 = DATA + 0x3FC;
    const TEXT: &str = "hello registry";

    // The hive.
    let mut root = KeyNode::new("MINOTEST");
    let sub = root.key_mut("Sub");
    let text: alloc::vec::Vec<u8> = TEXT.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    sub.set_value("Text", REG_SZ, text.clone());
    sub.set_value("Dword", REG_DWORD, 0x1234_5678u32.to_le_bytes().to_vec());
    sub.set_value("", REG_SZ, "def\0".encode_utf16().flat_map(u16::to_le_bytes).collect());
    sub.key_mut("Deep");
    let registry = cm::registry().expect("Cm initialised");
    let hive = cm::HiveFile::new(Arc::from(build(&root, "MINOTEST"))).expect("a hive");
    cm::mount(&registry, "MACHINE", "MinoTest", hive).expect("mount the test hive");

    // The program's data: strings and their UNICODE_STRING, the attributes.
    let mut data = alloc::vec![0u8; 0x600];
    let mut strings = 0x400usize;
    let mut unicode = |data: &mut alloc::vec::Vec<u8>, at: usize, text: &str| {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
    };
    unicode(&mut data, US_SUB, "\\Registry\\Machine\\MinoTest\\Sub");
    unicode(&mut data, US_TEXT, "Text");
    unicode(&mut data, US_DWORD, "dword");
    unicode(&mut data, US_MISSING, "Missing");
    unicode(&mut data, US_DEEP, "deep");
    unicode(&mut data, US_NOPE, "\\Registry\\Machine\\MinoTest\\Nope");
    for (oa, name) in [(OA_SUB, US_SUB), (OA_DEEP, US_DEEP), (OA_MISSING, US_NOPE)] {
        let at = (oa - DATA) as usize;
        data[at..at + 4].copy_from_slice(&24u32.to_le_bytes());
        data[at + 8..at + 12].copy_from_slice(&(DATA + name as u32).to_le_bytes());
    }
    // H3 starts non-zero: a failed open must zero it.
    data[0x48..0x4C].copy_from_slice(&u32::MAX.to_le_bytes());
    let us = |at: usize| Arg::Value(DATA + at as u32);
    let buffer = |i: u32| Arg::Value(BUFFER + 0x40 * i);
    let length = |i: u32| Arg::Value(LENGTH + 4 * i);
    let status = |i: u32| STATUS + 4 * i;
    let (open, query_value) = (services::NtOpenKey, services::NtQueryValueKey);
    let v = Arg::Value;

    let mut code = Code::new();
    code.call_args(open, &[v(H1), v(KEY_READ), v(OA_SUB)])
        .store_eax(status(0))
        .call_args(
            query_value,
            &[Arg::Memory(H1), us(US_TEXT), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(0), v(0x40), length(0)],
        )
        .store_eax(status(1))
        .call_args(
            query_value,
            &[Arg::Memory(H1), us(US_DWORD), v(KEY_VALUE_FULL_INFORMATION), buffer(1), v(0x40), length(1)],
        )
        .store_eax(status(2))
        .call_args(
            query_value,
            &[Arg::Memory(H1), us(US_TEXT), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(2), v(16), length(2)],
        )
        .store_eax(status(3))
        .call_args(
            query_value,
            &[Arg::Memory(H1), us(US_TEXT), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(3), v(8), length(3)],
        )
        .store_eax(status(4))
        .call_args(
            query_value,
            &[Arg::Memory(H1), us(US_MISSING), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(8), v(0x40), length(4)],
        )
        .store_eax(status(5))
        // OA_DEEP.RootDirectory = H1, then "deep" relative to it.
        .word(&[0xA1], H1)
        .store_eax(OA_DEEP + 4)
        .call_args(open, &[v(H2), v(KEY_READ), v(OA_DEEP)])
        .store_eax(status(6))
        .call_args(
            services::NtEnumerateKey,
            &[Arg::Memory(H1), v(0), v(KEY_BASIC_INFORMATION), buffer(4), v(0x40), length(5)],
        )
        .store_eax(status(7))
        .call_args(
            services::NtEnumerateKey,
            &[Arg::Memory(H1), v(1), v(KEY_BASIC_INFORMATION), buffer(8), v(0x40), length(6)],
        )
        .store_eax(status(8))
        .call_args(services::NtQueryKey, &[Arg::Memory(H1), v(KEY_FULL_INFORMATION), buffer(5), v(0x40), length(7)])
        .store_eax(status(9))
        .call_args(
            services::NtEnumerateValueKey,
            &[Arg::Memory(H1), v(0), v(KEY_VALUE_BASIC_INFORMATION), buffer(6), v(0x40), length(8)],
        )
        .store_eax(status(10))
        .call_args(
            services::NtEnumerateValueKey,
            &[Arg::Memory(H1), v(3), v(KEY_VALUE_BASIC_INFORMATION), buffer(8), v(0x40), length(9)],
        )
        .store_eax(status(11))
        .call_args(open, &[v(H3), v(KEY_READ), v(OA_MISSING)])
        .store_eax(status(12))
        .call_args(
            query_value,
            &[v(0x1234), us(US_TEXT), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(8), v(0x40), length(10)],
        )
        .store_eax(status(13))
        .call_args(open, &[v(H4), v(KEY_SET_VALUE), v(OA_SUB)])
        .store_eax(status(14))
        .call_args(
            query_value,
            &[Arg::Memory(H4), us(US_TEXT), v(KEY_VALUE_PARTIAL_INFORMATION), buffer(8), v(0x40), length(11)],
        )
        .store_eax(status(15))
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .bytes(&[0xEB, 0xFE]); // jmp $
    let mut image_text = [0xCC; 0x800];
    assert!(code.0.len() <= image_text.len(), "the test program outgrew its slot");
    image_text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &image_text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x600, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "registry.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let bytes = |addr: u32, n: usize| {
        let mut bytes = alloc::vec![0u8; n];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the registry test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..16).map(|i| NtStatus(read(status(i)))).collect();
    let buf = |i: u32| BUFFER + 0x40 * i;
    let len = |i: u32| read(LENGTH + 4 * i);
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtOpenKey by absolute name");
    assert_ne!(read(H1), 0);
    assert_eq!(statuses[1], STATUS_SUCCESS, "NtQueryValueKey, partial");
    assert_eq!((read(buf(0) + 4), read(buf(0) + 8), len(0)), (REG_SZ, 30, 42), "type, data length, result length");
    assert_eq!(bytes(buf(0) + 12, 30), text, "the string");
    assert_eq!(statuses[2], STATUS_SUCCESS, "NtQueryValueKey, full, without case");
    // Full: title, type, data offset, data length, name length; the name
    // "Dword" (10 bytes) after 20, the data aligned at 32.
    let full: [u32; 5] = core::array::from_fn(|i| read(buf(1) + 4 * i as u32));
    assert_eq!(full, [0, REG_DWORD, 32, 4, 10]);
    assert_eq!((read(buf(1) + 32), len(1)), (0x1234_5678, 36));
    assert_eq!((statuses[3], len(2), read(buf(2) + 8)), (STATUS_BUFFER_OVERFLOW, 42, 30), "the fixed part only fits");
    assert_eq!(read(buf(2) + 16), 0, "nothing past the 16 bytes asked for");
    assert_eq!((statuses[4], len(3), read(buf(3))), (STATUS_BUFFER_TOO_SMALL, 42, 0), "under the fixed part");
    assert_eq!(statuses[5], STATUS_OBJECT_NAME_NOT_FOUND, "a missing value");
    assert_eq!(statuses[6], STATUS_SUCCESS, "NtOpenKey relative to an open key");
    assert_ne!(read(H2), 0);
    assert_eq!((statuses[7], read(buf(4) + 12)), (STATUS_SUCCESS, 8), "NtEnumerateKey 0: Deep");
    assert_eq!(
        bytes(buf(4) + 16, 8),
        "Deep".encode_utf16().flat_map(u16::to_le_bytes).collect::<alloc::vec::Vec<u8>>()
    );
    assert_eq!(statuses[8], STATUS_NO_MORE_ENTRIES, "NtEnumerateKey past the end");
    assert_eq!(
        (statuses[9], read(buf(5) + 20), read(buf(5) + 32)),
        (STATUS_SUCCESS, 1, 3),
        "NtQueryKey: 1 subkey, 3 values"
    );
    assert_eq!(statuses[10], STATUS_SUCCESS, "NtEnumerateValueKey 0");
    assert_eq!(statuses[11], STATUS_NO_MORE_ENTRIES, "NtEnumerateValueKey past the end");
    assert_eq!((statuses[12], read(H3)), (STATUS_OBJECT_NAME_NOT_FOUND, 0), "a missing key, its handle zeroed");
    assert_eq!(statuses[13], STATUS_INVALID_HANDLE, "a bad handle");
    assert_eq!((statuses[14], statuses[15]), (STATUS_SUCCESS, STATUS_ACCESS_DENIED), "KEY_SET_VALUE does not read");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    cm::unmount(&registry, "MACHINE", "MinoTest").expect("unmount the test hive");
    log::info!(
        "[smoke] Cm: a mounted hive read from user mode: NtOpenKey, NtQueryValueKey, NtEnumerateKey, NtQueryKey, \
         NtEnumerateValueKey"
    );
}

/// The object directory services (`sys::object`, M4): from a Ps process,
/// NtCreateDirectoryObject (then `OBJ_OPENIF`: `STATUS_OBJECT_NAME_EXISTS`;
/// without it: `STATUS_OBJECT_NAME_COLLISION`), NtCreateSymbolicLinkObject
/// relative to the directory, NtOpenSymbolicLinkObject (the link itself),
/// NtOpenDirectoryObject through the link, on a missing name (its handle
/// zeroed) and on a key (`STATUS_OBJECT_TYPE_MISMATCH`); NtQuerySymbolicLinkObject
/// (M5) with and without its returned length, in a buffer too small with it,
/// and on a directory. The directory's name goes with its last handle.
fn object_directory_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_EXISTS,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::object::OBJ_OPENIF;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 8 statuses
    const HANDLE: u32 = DATA + 0x20; // 8 handles
    const OA: u32 = DATA + 0x40; // 6 OBJECT_ATTRIBUTES of 24 bytes
    const US: usize = 0xD0; // 6 UNICODE_STRING
    const MORE: u32 = DATA + 0x170; // 4 statuses more
    const TARGET: u32 = DATA + 0x180; // a UNICODE_STRING, its buffer of 0x40 bytes after
    const RETURNED: u32 = DATA + 0x1D0;
    const SHORT: u32 = DATA + 0x1D4; // a UNICODE_STRING, its buffer of 16 bytes at SHORT_BUFFER
    const SHORT_BUFFER: u32 = DATA + 0x1DC;
    const SHORT_RETURNED: u32 = DATA + 0x1EC;
    const DONE: u32 = DATA + 0x1FC;
    const ALL_DIRECTORY: u32 = 0x000F_000F;
    const ALL_LINK: u32 = 0x000F_0001;
    const QUERY: u32 = 0x0001;

    let mut data = alloc::vec![0u8; 0x400];
    let mut strings = 0x200usize;
    let names = ["\\MinoDir", "Link", "\\MinoDir\\Link", "\\MinoDir\\Missing", "\\REGISTRY"];
    for (i, text) in names.iter().enumerate() {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let at = US + 8 * i;
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
    }
    let us = |i: usize| DATA + (US + 8 * i) as u32;
    // OA 0: \MinoDir; 1: \MinoDir with OBJ_OPENIF; 2: Link (root set at run
    // time); 3: \MinoDir\Link; 4: \MinoDir\Missing; 5: \REGISTRY.
    for (i, (name, attributes)) in [(0, 0), (0, OBJ_OPENIF), (1, 0), (2, 0), (3, 0), (4, 0)].into_iter().enumerate() {
        let at = (OA - DATA) as usize + 24 * i;
        data[at..at + 4].copy_from_slice(&24u32.to_le_bytes());
        data[at + 8..at + 12].copy_from_slice(&us(name).to_le_bytes());
        data[at + 12..at + 16].copy_from_slice(&attributes.to_le_bytes());
    }
    // Handle 6 starts non-zero: a failed open must zero it.
    data[0x38..0x3C].copy_from_slice(&u32::MAX.to_le_bytes());
    for (at, maximum, buffer) in [(TARGET, 0x40u16, TARGET + 0x10), (SHORT, 16, SHORT_BUFFER)] {
        let at = (at - DATA) as usize;
        data[at + 2..at + 4].copy_from_slice(&maximum.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&buffer.to_le_bytes());
    }
    let oa = |i: u32| Arg::Value(OA + 24 * i);
    let handle = |i: u32| Arg::Value(HANDLE + 4 * i);
    let status = |i: u32| STATUS + 4 * i;
    let v = Arg::Value;
    let (create_dir, open_dir) = (services::NtCreateDirectoryObject, services::NtOpenDirectoryObject);
    let mut code = Code::new();
    code.call_args(create_dir, &[handle(0), v(ALL_DIRECTORY), oa(0)])
        .store_eax(status(0))
        .call_args(create_dir, &[handle(1), v(ALL_DIRECTORY), oa(1)])
        .store_eax(status(1))
        .call_args(create_dir, &[handle(2), v(ALL_DIRECTORY), oa(0)])
        .store_eax(status(2))
        .word(&[0xA1], HANDLE) // mov eax, [handle 0]
        .store_eax(OA + 24 * 2 + 4) // OA 2's RootDirectory
        .call_args(services::NtCreateSymbolicLinkObject, &[handle(3), v(ALL_LINK), oa(2), v(us(0))])
        .store_eax(status(3))
        .call_args(services::NtOpenSymbolicLinkObject, &[handle(4), v(ALL_LINK), oa(3)])
        .store_eax(status(4))
        .call_args(open_dir, &[handle(5), v(QUERY), oa(3)])
        .store_eax(status(5))
        .call_args(open_dir, &[handle(6), v(QUERY), oa(4)])
        .store_eax(status(6))
        .call_args(open_dir, &[handle(7), v(QUERY), oa(5)])
        .store_eax(status(7));
    let query = services::NtQuerySymbolicLinkObject;
    let link = Arg::Memory(HANDLE + 16);
    code.call_args(query, &[link, v(TARGET), v(RETURNED)])
        .store_eax(MORE)
        .call_args(query, &[link, v(SHORT), v(SHORT_RETURNED)])
        .store_eax(MORE + 4)
        .call_args(query, &[link, v(SHORT), v(0)])
        .store_eax(MORE + 8)
        .call_args(query, &[Arg::Memory(HANDLE), v(TARGET), v(0)])
        .store_eax(MORE + 12)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x400];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x400, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "obdir.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the object directory test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..8).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(
        &statuses[..3],
        &[STATUS_SUCCESS, STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_COLLISION],
        "NtCreateDirectoryObject, again with OBJ_OPENIF, again without"
    );
    assert_eq!(statuses[3], STATUS_SUCCESS, "NtCreateSymbolicLinkObject relative to the directory");
    assert_eq!(statuses[4], STATUS_SUCCESS, "NtOpenSymbolicLinkObject");
    assert_eq!(statuses[5], STATUS_SUCCESS, "NtOpenDirectoryObject through the link");
    assert_eq!(
        (statuses[6], read(HANDLE + 24)),
        (STATUS_OBJECT_NAME_NOT_FOUND, 0),
        "a missing name, its handle zeroed"
    );
    assert_eq!(statuses[7], STATUS_OBJECT_TYPE_MISMATCH, "a key is not a directory");
    let more: alloc::vec::Vec<NtStatus> = (0..4).map(|i| NtStatus(read(MORE + 4 * i))).collect();
    let mut target = [0u8; 18];
    process.read_memory(u64::from(TARGET + 0x10), &mut target).expect("read the target");
    let expected: alloc::vec::Vec<u8> = "\\MinoDir\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!((more[0], read(TARGET) & 0xFFFF, read(RETURNED)), (STATUS_SUCCESS, 16, 18), "NtQuerySymbolicLinkObject");
    assert_eq!(&target[..], &expected[..], "the target, with its final zero");
    assert_eq!((more[1], read(SHORT_RETURNED)), (STATUS_BUFFER_TOO_SMALL, 18), "no room for the zero");
    assert_eq!((more[2], read(SHORT) & 0xFFFF), (STATUS_SUCCESS, 16), "without the returned length, it fits");
    assert_eq!(more[3], STATUS_OBJECT_TYPE_MISMATCH, "a directory is not a link");
    let ns = ob::namespace();
    let link =
        ns.open("\\MinoDir\\Link", None, Some(&ob::SYMBOLIC_LINK_TYPE), abi::object::OBJ_OPENLINK).expect("the link");
    assert_eq!(ob::downcast::<ob::SymbolicLink>(&link).expect("a link").target(), "\\MinoDir");
    drop(link);

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert!(ns.open("\\MinoDir", None, None, 0).is_err(), "a temporary directory's name goes with its last handle");
    log::info!(
        "[smoke] Ob: object directories and links from user mode: NtCreateDirectoryObject, NtOpenDirectoryObject, \
         NtCreateSymbolicLinkObject, NtOpenSymbolicLinkObject, NtQuerySymbolicLinkObject"
    );
}

/// The file services from user mode (`sys::file`, Io, M4), on the boot
/// volume through `\??\C:`: the root opened as a directory, `KERNEL.BIN`
/// opened relative to it, then described (FileStandardInformation through a
/// handle with a tag bit, as `smss` does), its attributes read without a
/// handle; then what must fail: a right the handle lacks, a short buffer, a
/// file opened as a directory, a missing name and path, a directory created
/// over itself, an unknown class; the device under the root (as ntdll asks
/// for its current directory). Every file object goes with the process.
fn file_self_test() {
    use abi::file::*;
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS, STATUS_NOT_A_DIRECTORY,
        STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS,
        STATUS_WAIT_0,
    };
    use abi::object::OBJ_CASE_INSENSITIVE;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const HANDLE: u32 = DATA + 0x40; // 16 handles
    const IOSB: u32 = DATA + 0x80; // 16 IO_STATUS_BLOCKs
    const STANDARD: u32 = DATA + 0x100; // 24 bytes
    const BASIC: u32 = DATA + 0x118; // 40 bytes
    const ATTRIBUTES: u32 = DATA + 0x140; // 40 bytes
    const FULL: u32 = DATA + 0x168; // 56 bytes
    const NETWORK: u32 = DATA + 0x1A0; // 56 bytes
    const TAGGED: u32 = DATA + 0x1D8; // handle 1 | 1
    const OA: u32 = DATA + 0x1E0; // 5 OBJECT_ATTRIBUTES of 24 bytes
    const US: usize = 0x258; // 5 UNICODE_STRING
    const DEVICE: u32 = DATA + 0x3F0; // 8 bytes
    const DONE: u32 = DATA + 0x3FC;
    const KERNEL_BIN: &[u8] = b"ABCD";

    let mut data = alloc::vec![0u8; 0x400];
    let mut strings = 0x280usize;
    // Le volume de test est le RAMDISK (le loader y charge l'arborescence à
    // chaque boot) : sur un boot installé, C: est le volume installé, qui ne
    // porte pas les fichiers de test.
    let names = [
        "\\Device\\Ramdisk0\\",
        "KERNEL.BIN",
        "\\Device\\Ramdisk0\\kernel.bin",
        "\\Device\\Ramdisk0\\NOPE.BIN",
        "\\Device\\Ramdisk0\\NoDir\\x.bin",
    ];
    for (i, text) in names.iter().enumerate() {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let at = US + 8 * i;
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
    }
    assert!(strings <= 0x3F0, "the strings outgrew the data");
    for i in 0..names.len() {
        let at = (OA - DATA) as usize + 24 * i;
        data[at..at + 4].copy_from_slice(&24u32.to_le_bytes());
        data[at + 8..at + 12].copy_from_slice(&(DATA + (US + 8 * i) as u32).to_le_bytes());
        data[at + 12..at + 16].copy_from_slice(&OBJ_CASE_INSENSITIVE.to_le_bytes());
    }
    // Handle 7 starts non-zero: a failed open must zero it.
    data[(HANDLE - DATA) as usize + 28..(HANDLE - DATA) as usize + 32].copy_from_slice(&u32::MAX.to_le_bytes());
    let oa = |i: u32| Arg::Value(OA + 24 * i);
    let handle = |i: u32| Arg::Value(HANDLE + 4 * i);
    let iosb = |i: u32| Arg::Value(IOSB + 8 * i);
    let status = |i: u32| STATUS + 4 * i;
    let (v, m) = (Arg::Value, Arg::Memory);
    let (open, create, query) = (services::NtOpenFile, services::NtCreateFile, services::NtQueryInformationFile);
    let sync = FILE_SYNCHRONOUS_IO_NONALERT;
    let mut code = Code::new();
    code.call_args(
        open,
        &[handle(0), v(FILE_LIST_DIRECTORY | 0x0010_0000), oa(0), iosb(0), v(3), v(FILE_DIRECTORY_FILE | sync)],
    )
    .store_eax(status(0))
    .word(&[0xA1], HANDLE) // mov eax, [handle 0]
    .store_eax(OA + 24 + 4) // OA 1's RootDirectory
    .call_args(
        open,
        &[handle(1), v(FILE_EXECUTE | 0x0010_0000), oa(1), iosb(1), v(5), v(FILE_NON_DIRECTORY_FILE | sync)],
    )
    .store_eax(status(1))
    .word(&[0xA1], HANDLE + 4) // mov eax, [handle 1]
    .bytes(&[0x83, 0xC8, 0x01]) // or eax, 1: a tag bit
    .store_eax(TAGGED)
    .call_args(query, &[m(TAGGED), iosb(2), v(STANDARD), v(24), v(FILE_STANDARD_INFORMATION)])
    .store_eax(status(2))
    .call_args(query, &[m(HANDLE + 4), iosb(3), v(BASIC), v(40), v(FILE_BASIC_INFORMATION)])
    .store_eax(status(3))
    .call_args(query, &[m(HANDLE + 4), iosb(4), v(BASIC), v(39), v(FILE_BASIC_INFORMATION)])
    .store_eax(status(4))
    .call_args(services::NtQueryAttributesFile, &[oa(2), v(ATTRIBUTES)])
    .store_eax(status(5))
    .call_args(services::NtQueryFullAttributesFile, &[oa(2), v(FULL)])
    .store_eax(status(6))
    .call_args(open, &[handle(7), v(FILE_READ_ATTRIBUTES), oa(2), iosb(7), v(0), v(FILE_DIRECTORY_FILE)])
    .store_eax(status(7))
    .call_args(open, &[handle(8), v(FILE_READ_ATTRIBUTES), oa(3), iosb(8), v(0), v(0)])
    .store_eax(status(8))
    .call_args(open, &[handle(9), v(FILE_READ_ATTRIBUTES), oa(4), iosb(9), v(0), v(0)])
    .store_eax(status(9))
    .call_args(
        create,
        &[
            handle(10),
            v(FILE_LIST_DIRECTORY),
            oa(0),
            iosb(10),
            v(0),
            v(0),
            v(3),
            v(FILE_CREATE),
            v(FILE_DIRECTORY_FILE),
            v(0),
            v(0),
        ],
    )
    .store_eax(status(10))
    .call_args(
        create,
        &[
            handle(11),
            v(abi::object::AccessMask::GENERIC_READ.0),
            oa(2),
            iosb(11),
            v(0),
            v(FILE_ATTRIBUTE_NORMAL),
            v(FILE_SHARE_READ),
            v(FILE_OPEN_IF),
            v(FILE_NON_DIRECTORY_FILE),
            v(0),
            v(0),
        ],
    )
    .store_eax(status(11))
    .call_args(query, &[m(HANDLE + 44), iosb(12), v(NETWORK), v(56), v(FILE_NETWORK_OPEN_INFORMATION)])
    .store_eax(status(12))
    .call_args(query, &[m(HANDLE + 44), iosb(13), v(NETWORK), v(56), v(0)])
    .store_eax(status(13))
    .call_args(services::NtClose, &[m(HANDLE + 4)])
    .store_eax(status(14))
    .call_args(
        services::NtQueryVolumeInformationFile,
        &[m(HANDLE), iosb(15), v(DEVICE), v(8), v(FILE_FS_DEVICE_INFORMATION)],
    )
    .store_eax(status(15))
    .word(&[0xC7, 0x05], DONE)
    .bytes(&1u32.to_le_bytes())
    .bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let files_before = io_manager::FILE_TYPE.object_count();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "files.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let read64 = |addr: u32| u64::from(read(addr)) | u64::from(read(addr + 4)) << 32;
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the file test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..16).map(|i| NtStatus(read(status(i)))).collect();
    let iosb_at = |i: u32| (read(IOSB + 8 * i), read(IOSB + 8 * i + 4));
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtOpenFile of \\??\\C:\\ as a directory");
    assert_eq!(iosb_at(0), (0, FILE_OPENED));
    assert_eq!(statuses[1], STATUS_SUCCESS, "NtOpenFile of KERNEL.BIN relative to it");
    assert_eq!(statuses[2], STATUS_SUCCESS, "FileStandardInformation through a tagged handle");
    assert_eq!(iosb_at(2), (0, 24));
    let size = KERNEL_BIN.len() as u64;
    assert_eq!((read64(STANDARD), read64(STANDARD + 8), read(STANDARD + 16)), (512, size, 1));
    assert_eq!(read(STANDARD + 20) & 0xFFFF, 0, "neither delete pending nor a directory");
    assert_eq!(statuses[3], STATUS_ACCESS_DENIED, "FileBasicInformation without FILE_READ_ATTRIBUTES");
    assert_eq!(statuses[4], STATUS_INFO_LENGTH_MISMATCH, "a buffer one byte short");
    assert_eq!(statuses[5], STATUS_SUCCESS, "NtQueryAttributesFile");
    assert_eq!(read(ATTRIBUTES + 32), FILE_ATTRIBUTE_ARCHIVE);
    assert_eq!(statuses[6], STATUS_SUCCESS, "NtQueryFullAttributesFile");
    assert_eq!((read64(FULL + 32), read64(FULL + 40), read(FULL + 48)), (512, size, FILE_ATTRIBUTE_ARCHIVE));
    assert_eq!((statuses[7], read(HANDLE + 28)), (STATUS_NOT_A_DIRECTORY, 0), "a file as a directory, handle zeroed");
    assert_eq!(statuses[8], STATUS_OBJECT_NAME_NOT_FOUND);
    assert_eq!(statuses[9], STATUS_OBJECT_PATH_NOT_FOUND);
    assert_eq!(statuses[10], STATUS_OBJECT_NAME_COLLISION, "FILE_CREATE over the root");
    assert_eq!(statuses[11], STATUS_SUCCESS, "NtCreateFile with FILE_OPEN_IF");
    assert_eq!(iosb_at(11), (0, FILE_OPENED));
    assert_eq!(statuses[12], STATUS_SUCCESS, "FileNetworkOpenInformation");
    assert_eq!((read64(NETWORK + 40), read(NETWORK + 48)), (size, FILE_ATTRIBUTE_ARCHIVE));
    assert_eq!(statuses[13], STATUS_INVALID_INFO_CLASS);
    assert_eq!(statuses[14], STATUS_SUCCESS, "NtClose of a file handle");
    assert_eq!(statuses[15], STATUS_SUCCESS, "NtQueryVolumeInformationFile(FileFsDeviceInformation)");
    assert_eq!((read(DEVICE), read(DEVICE + 4), iosb_at(15)), (FILE_DEVICE_DISK, FILE_DEVICE_IS_MOUNTED, (0, 8)));
    assert_eq!(read(TAGGED), read(HANDLE + 4) | 1, "the tag bit was set");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert_eq!(io_manager::FILE_TYPE.object_count(), files_before, "every file object went with the process");
    log::info!(
        "[smoke] Io: files from user mode through \\??\\C:: NtOpenFile, NtCreateFile, NtQueryInformationFile, \
         NtQueryAttributesFile, NtQueryFullAttributesFile, NtQueryVolumeInformationFile"
    );
}

/// M4, exit criteria 3 and 2 (scenarios `persistence` and
/// `registry-persistence`, feature `test-persistence`): a file created on
/// `C:`, the ATA system disk, and a value written in the registry are still
/// there after a reboot. It runs once the SYSTEM hive is mounted (from
/// `C:`). The first boot (no `C:\PERSIST`) writes, in the SYSTEM hive if
/// there is one, the key `MinoPersist` with a value and the digest of the
/// rest of the hive, and flushes it to its file (NtFlushKey); then
/// `C:\PERSIST\DATA.TXT`, several clusters long, and twenty more files, so
/// that the directory grows past a cluster; flushes the disk's cache and
/// resets the machine. The next boot reads them back and compares them (the
/// hive by its digest: every key and value, read from the file the first
/// boot wrote), then writes again, so that `fsck.vfat` also checks what it
/// wrote.
fn persistence_test() {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use io_manager::File;

    const MORE: usize = 20;
    let content: Vec<u8> =
        (0..120).flat_map(|line| format!("Mino persistence test, line {line:04}\r\n").into_bytes()).collect();
    let more = |i: usize| format!("file {i:02}, written by the first boot\r\n").into_bytes();
    let fail = |why: String| log::error!("[m4] persistence: failed: {why}");
    let ns = ob::namespace();
    if ns.open(io_manager::DISK_VOLUME, None, Some(&io_manager::DEVICE_TYPE), 0).is_err() {
        return fail(format!("no ATA system disk ({})", io_manager::DISK_VOLUME));
    }
    let open = |name: &str| -> Option<alloc::sync::Arc<ob::Object<File>>> {
        let object = ns.open(name, None, Some(&io_manager::FILE_TYPE), abi::object::OBJ_CASE_INSENSITIVE).ok()?;
        ob::downcast::<File>(&object)
    };
    let system = ns
        .open("\\REGISTRY\\MACHINE\\SYSTEM", None, Some(&cm::KEY_TYPE), 0)
        .ok()
        .and_then(|object| ob::downcast::<cm::Key>(&object));
    let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
    let sz = |text: &str| text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    const REG_QWORD: u32 = 11;
    let Some(file) = open("\\??\\C:\\PERSIST\\DATA.TXT") else {
        if let Some(system) = &system {
            let digest = system.digest(&["MinoPersist"]);
            let written = system.create_subkey("MinoPersist", &[], false).and_then(|(key, _)| {
                key.set_value(&units("Boot"), abi::registry::REG_SZ, sz("written by the first boot"))?;
                key.set_value(&units("Digest"), REG_QWORD, digest.to_le_bytes().to_vec())?;
                system.flush()
            });
            if let Err(status) = written {
                return fail(format!("first boot: the SYSTEM hive: {status}"));
            }
            log::info!(
                "[m4] persistence: first boot: \\Registry\\Machine\\System\\MinoPersist written, the SYSTEM \
                 hive flushed to {} (digest {digest:#018x})",
                system.hive_file().and_then(|hive| hive.file().map(String::from)).unwrap_or_default()
            );
        } else {
            log::info!("[m4] persistence: no SYSTEM hive (cargo xtask fetch-userland): the registry is not checked");
        }
        let written = (|| {
            let root = open("\\??\\C:\\").ok_or(abi::ntstatus::STATUS_OBJECT_PATH_NOT_FOUND)?;
            let directory = root.create_child("PERSIST", true, 0)?;
            directory.create_child("DATA.TXT", false, 0)?.write(0, &content)?;
            for i in 0..MORE {
                directory.create_child(&format!("F{i:02}.TXT"), false, 0)?.write(0, &more(i))?;
            }
            root.flush()
        })();
        if let Err(status) = written {
            return fail(format!("first boot: {status}"));
        }
        log::info!(
            "[m4] persistence: first boot: C:\\PERSIST\\DATA.TXT written, {} bytes, and {MORE} more files; resetting",
            content.len()
        );
        storage::shut_down();
        hal::power::reset();
    };
    let read = |name: &str| open(name).ok_or(abi::ntstatus::STATUS_OBJECT_NAME_NOT_FOUND).and_then(|f| f.read_all());
    match file.read_all() {
        Ok(back) if back == content => {}
        Ok(back) => {
            return fail(format!("second boot: DATA.TXT differs ({} bytes, {} written)", back.len(), content.len()))
        }
        Err(status) => return fail(format!("second boot: DATA.TXT: {status}")),
    }
    for i in 0..MORE {
        match read(&format!("\\??\\C:\\PERSIST\\F{i:02}.TXT")) {
            Ok(back) if back == more(i) => {}
            Ok(_) => return fail(format!("second boot: F{i:02}.TXT differs")),
            Err(status) => return fail(format!("second boot: F{i:02}.TXT: {status}")),
        }
    }
    if let Some(system) = &system {
        let Some(key) = ns
            .open("\\REGISTRY\\MACHINE\\SYSTEM\\MinoPersist", None, Some(&cm::KEY_TYPE), 0)
            .ok()
            .and_then(|object| ob::downcast::<cm::Key>(&object))
        else {
            return fail(String::from("second boot: no MinoPersist key in the SYSTEM hive"));
        };
        let value = |name: &str| key.value(&units(name)).ok().flatten().map(|v| v.data);
        if value("Boot") != Some(sz("written by the first boot")) {
            return fail(format!("second boot: MinoPersist\\Boot is {:?}", value("Boot")));
        }
        let digest = system.digest(&["MinoPersist"]);
        if value("Digest") != Some(digest.to_le_bytes().to_vec()) {
            return fail(format!(
                "second boot: the SYSTEM hive changed (digest {digest:#018x}, {:x?} written)",
                value("Digest")
            ));
        }
        let rewritten = key
            .set_value(&units("Boot"), abi::registry::REG_SZ, sz("written again by the second boot"))
            .and_then(|()| system.flush());
        if let Err(status) = rewritten {
            return fail(format!("second boot: the SYSTEM hive: {status}"));
        }
        log::info!(
            "[m4] persistence: second boot: \\Registry\\Machine\\System\\MinoPersist read back, the rest of the \
             SYSTEM hive as it was (digest {digest:#018x}); written again"
        );
    }
    let appended = file.write(content.len() as u64, b"appended by the second boot\r\n").and_then(|()| file.flush());
    if let Err(status) = appended {
        return fail(format!("second boot: append: {status}"));
    }
    log::info!(
        "[m4] persistence: second boot: C:\\PERSIST\\DATA.TXT read back, {} bytes, as written, and {MORE} more \
         files; a line appended",
        content.len()
    );
}

/// Writing files from user mode (`sys::file`, `io_manager`, M4), on the boot
/// RAM disk, which every boot starts afresh (`C:` may be a disk that keeps
/// what boots write): NtCreateFile makes `\Device\Ramdisk0\MINOTEST.TXT`; NtWriteFile writes at
/// the current position, then past the end (the gap reads as zeros);
/// NtSetInformationFile moves the position back; NtReadFile reads it all,
/// then meets the end; a second open overwrites it, which the first handle
/// sees. A directory, and a file created in it by FILE_OPEN_IF. Then what
/// must fail: a name taken, a missing directory, a write through a
/// read-only handle; and a long name, which now persists (its VFAT entries
/// and its 8.3 alias) and opens again, case aside.
fn file_write_self_test() {
    use abi::file::*;
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_END_OF_FILE, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_PATH_NOT_FOUND,
        STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::object::OBJ_CASE_INSENSITIVE;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const HANDLE: u32 = DATA + 0x40; // 16 handles
    const IOSB: u32 = DATA + 0x80; // 16 IO_STATUS_BLOCKs
    const OFFSET: u32 = DATA + 0x100; // a LARGE_INTEGER: 20; then one at 0
    const STANDARD: u32 = DATA + 0x110; // 24 bytes
    const STANDARD_AFTER: u32 = DATA + 0x3D0; // 24 bytes, after the overwrite
    const READ: u32 = DATA + 0x130; // 64 bytes
    const OA: u32 = DATA + 0x170; // 6 OBJECT_ATTRIBUTES of 24 bytes
    const US: usize = 0x200; // 6 UNICODE_STRING
    const TEXT: u32 = DATA + 0x230; // "hello, disk!"
    const DONE: u32 = DATA + 0x3FC;
    const READ_WRITE: u32 = 0xC000_0000 | 0x0010_0000; // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE

    let mut data = alloc::vec![0u8; 0x400];
    let mut strings = 0x240usize;
    let names = [
        "\\Device\\Ramdisk0\\MINOTEST.TXT",
        "\\Device\\Ramdisk0\\MINODIR",
        "\\Device\\Ramdisk0\\MINODIR\\INNER.TXT",
        "\\Device\\Ramdisk0\\NODIR\\X.TXT",
        "\\Device\\Ramdisk0\\A long name.txt",
        "\\Device\\Ramdisk0\\KERNEL.BIN",
    ];
    for (i, text) in names.iter().enumerate() {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let at = US + 8 * i;
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
        let oa = (OA - DATA) as usize + 24 * i;
        data[oa..oa + 4].copy_from_slice(&24u32.to_le_bytes());
        data[oa + 8..oa + 12].copy_from_slice(&(DATA + at as u32).to_le_bytes());
        data[oa + 12..oa + 16].copy_from_slice(&OBJ_CASE_INSENSITIVE.to_le_bytes());
    }
    assert!(strings <= 0x3D0, "the strings outgrew the data");
    data[(OFFSET - DATA) as usize..][..8].copy_from_slice(&20u64.to_le_bytes());
    data[(TEXT - DATA) as usize..][..12].copy_from_slice(b"hello, disk!");
    let oa = |i: u32| Arg::Value(OA + 24 * i);
    let handle = |i: u32| Arg::Value(HANDLE + 4 * i);
    let iosb = |i: u32| Arg::Value(IOSB + 8 * i);
    let status = |i: u32| STATUS + 4 * i;
    let (v, m) = (Arg::Value, Arg::Memory);
    let (create, write, read) = (services::NtCreateFile, services::NtWriteFile, services::NtReadFile);
    let file_options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
    let new_file = |h: u32, access: u32, name: u32, disposition: u32, options: u32| {
        [handle(h), v(access), oa(name), iosb(h), v(0), v(FILE_ATTRIBUTE_NORMAL), v(0), v(disposition), v(options)]
            .into_iter()
            .chain([v(0), v(0)])
            .collect::<alloc::vec::Vec<_>>()
    };
    let h0 = m(HANDLE);
    let mut code = Code::new();
    code.call_args(create, &new_file(0, READ_WRITE, 0, FILE_CREATE, file_options)).store_eax(status(0));
    code.call_args(write, &[h0, v(0), v(0), v(0), iosb(1), v(TEXT), v(11), v(0), v(0)]).store_eax(status(1));
    code.call_args(write, &[h0, v(0), v(0), v(0), iosb(2), v(TEXT + 11), v(1), v(OFFSET), v(0)]).store_eax(status(2));
    let query = services::NtQueryInformationFile;
    code.call_args(query, &[h0, iosb(3), v(STANDARD), v(24), v(FILE_STANDARD_INFORMATION)]).store_eax(status(3));
    let set = services::NtSetInformationFile;
    code.call_args(set, &[h0, iosb(4), v(OFFSET + 8), v(8), v(FILE_POSITION_INFORMATION)]).store_eax(status(4));
    code.call_args(read, &[h0, v(0), v(0), v(0), iosb(5), v(READ), v(64), v(0), v(0)]).store_eax(status(5));
    code.call_args(read, &[h0, v(0), v(0), v(0), iosb(6), v(READ), v(64), v(0), v(0)]).store_eax(status(6));
    code.call_args(create, &new_file(7, READ_WRITE, 0, FILE_CREATE, file_options)).store_eax(status(7));
    code.call_args(create, &new_file(8, READ_WRITE, 0, FILE_OVERWRITE_IF, file_options)).store_eax(status(8));
    code.call_args(query, &[h0, iosb(9), v(STANDARD_AFTER), v(24), v(FILE_STANDARD_INFORMATION)]).store_eax(status(9));
    let directory_options = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
    code.call_args(create, &new_file(10, FILE_LIST_DIRECTORY | 0x0010_0000, 1, FILE_CREATE, directory_options))
        .store_eax(status(10));
    code.call_args(create, &new_file(11, READ_WRITE, 2, FILE_OPEN_IF, file_options)).store_eax(status(11));
    code.call_args(create, &new_file(12, READ_WRITE, 3, FILE_CREATE, file_options)).store_eax(status(12));
    code.call_args(create, &new_file(13, READ_WRITE, 4, FILE_CREATE, file_options)).store_eax(status(13));
    code.call_args(
        services::NtOpenFile,
        &[handle(14), v(FILE_READ_DATA | 0x0010_0000), oa(5), iosb(14), v(1), v(file_options)],
    )
    .store_eax(status(14));
    code.call_args(write, &[m(HANDLE + 56), v(0), v(0), v(0), iosb(15), v(TEXT), v(4), v(OFFSET), v(0)])
        .store_eax(status(15));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "writes.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_u32 = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read_u32(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the file write test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..16).map(|i| NtStatus(read_u32(status(i)))).collect();
    let iosb_at = |i: u32| (read_u32(IOSB + 8 * i), read_u32(IOSB + 8 * i + 4));
    assert_eq!((statuses[0], iosb_at(0)), (STATUS_SUCCESS, (0, FILE_CREATED)), "NtCreateFile makes MINOTEST.TXT");
    assert_eq!((statuses[1], iosb_at(1)), (STATUS_SUCCESS, (0, 11)), "NtWriteFile at the position");
    assert_eq!((statuses[2], iosb_at(2)), (STATUS_SUCCESS, (0, 1)), "NtWriteFile past the end");
    assert_eq!((statuses[3], read_u32(STANDARD + 8)), (STATUS_SUCCESS, 21), "21 bytes now");
    assert_eq!(statuses[4], STATUS_SUCCESS, "NtSetInformationFile(FilePositionInformation)");
    assert_eq!((statuses[5], iosb_at(5)), (STATUS_SUCCESS, (0, 21)), "NtReadFile from the start");
    let mut back = [0u8; 21];
    process.read_memory(u64::from(READ), &mut back).expect("read the process");
    assert_eq!(&back, b"hello, disk\0\0\0\0\0\0\0\0\0!", "written, a gap of zeros, then the last byte");
    assert_eq!((statuses[6], iosb_at(6).0), (STATUS_END_OF_FILE, STATUS_END_OF_FILE.0), "then the end");
    assert_eq!(statuses[7], STATUS_OBJECT_NAME_COLLISION, "FILE_CREATE on a name taken");
    assert_eq!((statuses[8], iosb_at(8)), (STATUS_SUCCESS, (0, FILE_OVERWRITTEN)), "FILE_OVERWRITE_IF");
    assert_eq!((statuses[9], read_u32(STANDARD_AFTER + 8)), (STATUS_SUCCESS, 0), "the first handle sees it empty");
    assert_eq!((statuses[10], iosb_at(10)), (STATUS_SUCCESS, (0, FILE_CREATED)), "a directory");
    assert_eq!((statuses[11], iosb_at(11)), (STATUS_SUCCESS, (0, FILE_CREATED)), "a file in it, by FILE_OPEN_IF");
    assert_eq!(statuses[12], STATUS_OBJECT_PATH_NOT_FOUND, "a missing directory");
    // A long name persists: its VFAT entries and the 8.3 alias of its name.
    assert_eq!((statuses[13], iosb_at(13)), (STATUS_SUCCESS, (0, FILE_CREATED)), "a long name is kept");
    assert_eq!((statuses[14], statuses[15]), (STATUS_SUCCESS, STATUS_ACCESS_DENIED), "a read-only handle");

    let ns = ob::namespace();
    let size = |name: &str| {
        let object = ns.open(name, None, Some(&io_manager::FILE_TYPE), 0).expect(name);
        ob::downcast::<io_manager::File>(&object).expect("a file").node().expect("its entry").size
    };
    assert_eq!((size("\\Device\\Ramdisk0\\minotest.txt"), size("\\Device\\Ramdisk0\\MinoDir\\Inner.txt")), (0, 0));
    assert_eq!(size("\\Device\\Ramdisk0\\A LONG name.txt"), 0, "the long name opens again, case aside");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Io: files written from user mode on the boot RAM disk: NtCreateFile (create, overwrite, directory), \
         NtWriteFile, NtReadFile, NtSetInformationFile"
    );
}

/// A process made from user mode (`sys::process`, M5), as
/// `RtlCreateUserProcess` makes one: NtCreateProcess from an image section,
/// its basic information, its session set and read back, a stack allocated
/// in it, then NtCreateThread with a context and an INITIAL_TEB, suspended;
/// the child does not run until resumed (one suspension more takes one
/// resume more), then ends with its own status, which the parent waits for
/// and reads. What must fail: no parent, no section, no context, the only
/// thread ending itself through a null handle, a short buffer.
fn process_creation_self_test() {
    use abi::context::{Context32, CONTEXT_CONTROL, CONTEXT_INTEGER, CONTEXT_SEGMENTS};
    use abi::ntstatus::{
        NtStatus, STATUS_CANT_TERMINATE_SELF, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER,
        STATUS_NOT_IMPLEMENTED, STATUS_PENDING, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use core::mem::offset_of;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::{create_section_object, Section, SECTION_MAP_EXECUTE, SECTION_QUERY};
    use ob::{AccessMask, HandleAttributes};
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 20 statuses
    const PROCESS: u32 = DATA + 0x60;
    const THREAD: u32 = DATA + 0x64;
    const SECTION: u32 = DATA + 0x68; // given by the kernel
    const SCRATCH: u32 = DATA + 0x6C;
    const CLIENT_ID: u32 = DATA + 0x70;
    const BASIC: u32 = DATA + 0x80; // PROCESS_BASIC_INFORMATION
    const BASIC_LENGTH: u32 = DATA + 0x98;
    const ENDED: u32 = DATA + 0xA0; // PROCESS_BASIC_INFORMATION, after
    const SESSION: u32 = DATA + 0xB8; // 1
    const SESSION_READ: u32 = DATA + 0xBC;
    const STACK: u32 = DATA + 0xC0;
    const STACK_SIZE: u32 = DATA + 0xC4; // 64 KiB
    const PREVIOUS: u32 = DATA + 0xC8; // 3 counts
    const SHORT: u32 = DATA + 0xD8; // -50 ms
    const LONG: u32 = DATA + 0xE0; // -3 s
    const INITIAL_TEB: u32 = DATA + 0xF0;
    const CONTEXT: u32 = DATA + 0x110;
    const DONE: u32 = DATA + 0x3FC;
    const CHILD_STATUS: u32 = 0x77;
    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let previous = |i: u32| Arg::Value(PREVIOUS + 4 * i);
    let (query, wait) = (services::NtQueryInformationProcess, services::NtWaitForSingleObject);
    let (create_process, create_thread) = (services::NtCreateProcess, services::NtCreateThread);

    // The child: ends its process with its own status.
    let mut child = Code::new();
    child.call(services::NtTerminateProcess, &[u32::MAX, CHILD_STATUS]).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x100];
    text[..child.0.len()].copy_from_slice(&child.0);
    let child_file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x100, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .build();
    let child_section = Section::create_image_of(Arc::from(child_file), "\\WINDOWS\\CHILD.EXE").expect("the child");

    let mut data = alloc::vec![0u8; 0x400];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    put(SESSION, &1u32.to_le_bytes());
    put(STACK_SIZE, &0x1_0000u32.to_le_bytes());
    put(SHORT, &(-50 * MS).to_le_bytes());
    put(LONG, &(-3000 * MS).to_le_bytes());
    let mut context = Context32::zeroed();
    context.context_flags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS;
    (context.eip, context.eflags) = (IMAGE_BASE + 0x1000, 0x202);
    put(CONTEXT, context.as_bytes());
    let esp_at = CONTEXT + offset_of!(Context32, esp) as u32;

    let mut code = Code::new();
    code.call_args(create_process, &[v(PROCESS), v(0x001F_0FFF), v(0), v(u32::MAX), v(0), m(SECTION), v(0), v(0)])
        .store_eax(status(0));
    code.call_args(query, &[m(PROCESS), v(0), v(BASIC), v(24), v(BASIC_LENGTH)]).store_eax(status(1));
    code.call_args(services::NtSetInformationProcess, &[m(PROCESS), v(24), v(SESSION), v(4)]).store_eax(status(2));
    code.call_args(query, &[m(PROCESS), v(24), v(SESSION_READ), v(4), v(0)]).store_eax(status(3));
    code.call_args(services::NtAllocateVirtualMemory, &[m(PROCESS), v(STACK), v(0), v(STACK_SIZE), v(0x3000), v(4)])
        .store_eax(status(4));
    // INITIAL_TEB: the 64 KiB allocated, all committed; ESP 8 bytes under
    // its top, as RtlInitializeContext leaves it.
    code.word(&[0xA1], STACK).store_eax(INITIAL_TEB + 0x10).store_eax(INITIAL_TEB + 0x0C);
    code.bytes(&[0x05]).bytes(&0x1_0000u32.to_le_bytes()).store_eax(INITIAL_TEB + 0x08); // add eax, 64 KiB
    code.bytes(&[0x83, 0xE8, 0x08]).store_eax(esp_at); // sub eax, 8
    code.call_args(
        create_thread,
        &[v(THREAD), v(0x001F_03FF), v(0), m(PROCESS), v(CLIENT_ID), v(CONTEXT), v(INITIAL_TEB), v(1)],
    )
    .store_eax(status(5));
    code.call_args(wait, &[m(PROCESS), v(0), v(SHORT)]).store_eax(status(6));
    code.call_args(services::NtSuspendThread, &[m(THREAD), previous(0)]).store_eax(status(7));
    code.call_args(services::NtResumeThread, &[m(THREAD), previous(1)]).store_eax(status(8));
    code.call_args(wait, &[m(PROCESS), v(0), v(SHORT)]).store_eax(status(9));
    code.call_args(services::NtResumeThread, &[m(THREAD), previous(2)]).store_eax(status(10));
    code.call_args(wait, &[m(PROCESS), v(0), v(LONG)]).store_eax(status(11));
    code.call_args(query, &[m(PROCESS), v(0), v(ENDED), v(24), v(0)]).store_eax(status(12));
    code.call_args(create_process, &[v(SCRATCH), v(0x001F_0FFF), v(0), v(0), v(0), m(SECTION), v(0), v(0)])
        .store_eax(status(13));
    code.call_args(create_process, &[v(SCRATCH), v(0x001F_0FFF), v(0), v(u32::MAX), v(0), v(0), v(0), v(0)])
        .store_eax(status(14));
    code.call_args(create_thread, &[v(SCRATCH), v(0x001F_03FF), v(0), m(PROCESS), v(0), v(0), v(INITIAL_TEB), v(1)])
        .store_eax(status(15));
    code.call_args(services::NtTerminateThread, &[v(0), v(1)]).store_eax(status(16));
    code.call_args(query, &[m(PROCESS), v(0), v(ENDED), v(20), v(0)]).store_eax(status(17));
    code.call_args(wait, &[m(THREAD), v(0), v(SHORT)]).store_eax(status(18));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "parent.exe", false).expect("a process");
    let access = AccessMask(SECTION_MAP_EXECUTE.0 | SECTION_QUERY.0);
    let handle = process
        .handle_table
        .insert(create_section_object(child_section), access, HandleAttributes::default())
        .expect("a section handle");
    process.write_memory(u64::from(SECTION), &handle.0.to_le_bytes()).expect("write the handle");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 500, "the process creation test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..19).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtCreateProcess");
    let child_pid = read(BASIC + 0x10);
    assert_eq!((statuses[1], read(BASIC_LENGTH)), (STATUS_SUCCESS, 24), "ProcessBasicInformation");
    assert_eq!(
        (NtStatus(read(BASIC)), read(BASIC + 4), read(BASIC + 0x14)),
        (STATUS_PENDING, 0x7FFD_F000, process.pid())
    );
    let child = ps::lookup_process(child_pid).expect("the child, held by its handle");
    assert_eq!((child.image_file_name(), child.parent_pid()), ("CHILD.EXE", process.pid()), "named after its image");
    assert_eq!((statuses[2], statuses[3], read(SESSION_READ)), (STATUS_SUCCESS, STATUS_SUCCESS, 1), "its session");
    assert_eq!(child.session_id(), 1);
    assert_eq!(statuses[4], STATUS_SUCCESS, "a stack in the child");
    assert_eq!(statuses[5], STATUS_SUCCESS, "NtCreateThread, suspended");
    assert_eq!((read(CLIENT_ID), read(CLIENT_ID + 4) != 0), (child_pid, true), "its CLIENT_ID");
    assert_eq!(statuses[6], STATUS_TIMEOUT, "a suspended child does not run");
    assert_eq!((statuses[7], read(PREVIOUS)), (STATUS_SUCCESS, 1), "suspended once more");
    assert_eq!((statuses[8], read(PREVIOUS + 4), statuses[9]), (STATUS_SUCCESS, 2, STATUS_TIMEOUT), "one resume");
    assert_eq!((statuses[10], read(PREVIOUS + 8)), (STATUS_SUCCESS, 1), "the last resume");
    assert_eq!(statuses[11], STATUS_WAIT_0, "the child ran and ended");
    assert_eq!((statuses[12], read(ENDED)), (STATUS_SUCCESS, CHILD_STATUS), "with its own status");
    assert_eq!(child.exit_status(), NtStatus(CHILD_STATUS));
    assert_eq!(
        (statuses[13], statuses[14]),
        (STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED),
        "no parent, no section"
    );
    assert_eq!(statuses[15], STATUS_INVALID_PARAMETER, "no context");
    assert_eq!(statuses[16], STATUS_CANT_TERMINATE_SELF, "the only thread, through a null handle");
    assert_eq!(statuses[17], STATUS_INFO_LENGTH_MISMATCH, "a short buffer");
    assert_eq!(statuses[18], STATUS_WAIT_0, "the child's thread, ended");
    drop(child);

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert!(ps::lookup_process(child_pid).is_err(), "the child goes with the parent's handle");
    log::info!(
        "[smoke] Ps: a process made from user mode: NtCreateProcess, NtQueryInformationProcess, \
         NtSetInformationProcess, NtCreateThread (suspended), NtSuspendThread, NtResumeThread, its end awaited"
    );
}

/// The ports of Lpc from user mode (`sys::port`, M5), as `smss` uses its API
/// port before any client: NtCreatePort (named), then NtReplyWaitReceivePort
/// blocks until a message comes; the kernel sends one (LpcRequestPort, a
/// datagram), which arrives whole. What must fail: a message length past
/// the limit, a reply too short for its header, a bad handle, an event.
fn port_self_test() {
    use abi::lpc::{LPC_DATAGRAM, LPC_KERNELMODE_MESSAGE};
    use abi::ntstatus::{
        NtStatus, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_4,
        STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 8 statuses
    const PORT: u32 = DATA + 0x20;
    const OTHER: u32 = DATA + 0x24;
    const EVENT: u32 = DATA + 0x28;
    const CONTEXT: u32 = DATA + 0x2C;
    const OA: u32 = DATA + 0x30;
    const US: u32 = DATA + 0x48;
    const NAME: u32 = DATA + 0x50;
    const MESSAGE: u32 = DATA + 0x100; // 0x130 bytes
    const READY: u32 = DATA + 0x3F4;
    const RECEIVED: u32 = DATA + 0x3F8;
    const DONE: u32 = DATA + 0x3FC;
    const PORT_NAME: &str = "\\MinoPort";
    const TEXT: &[u8] = b"hello, port";

    let mut data = alloc::vec![0u8; 0x400];
    let units: alloc::vec::Vec<u8> = PORT_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data[(NAME - DATA) as usize..][..units.len()].copy_from_slice(&units);
    let us = (US - DATA) as usize;
    data[us..us + 2].copy_from_slice(&(units.len() as u16).to_le_bytes());
    data[us + 2..us + 4].copy_from_slice(&(units.len() as u16).to_le_bytes());
    data[us + 4..us + 8].copy_from_slice(&NAME.to_le_bytes());
    let oa = (OA - DATA) as usize;
    data[oa..oa + 4].copy_from_slice(&24u32.to_le_bytes());
    data[oa + 8..oa + 12].copy_from_slice(&US.to_le_bytes());
    data[(CONTEXT - DATA) as usize..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let receive = services::NtReplyWaitReceivePort;
    let mut code = Code::new();
    code.call_args(services::NtCreatePort, &[v(PORT), v(OA), v(0x28), v(0x130), v(0)]).store_eax(status(0));
    code.call_args(services::NtCreatePort, &[v(OTHER), v(0), v(0x28), v(0x149), v(0)]).store_eax(status(1));
    code.call_args(receive, &[m(PORT), v(0), v(MESSAGE), v(MESSAGE)]).store_eax(status(2));
    code.call_args(receive, &[v(0x1234), v(0), v(0), v(MESSAGE)]).store_eax(status(3));
    code.call_args(services::NtCreateEvent, &[v(EVENT), v(0x001F_0003), v(0), v(0), v(0)]);
    code.call_args(receive, &[m(EVENT), v(0), v(0), v(MESSAGE)]).store_eax(status(4));
    code.word(&[0xC7, 0x05], READY).bytes(&1u32.to_le_bytes());
    code.call_args(receive, &[m(PORT), v(CONTEXT), v(0), v(MESSAGE)]).store_eax(RECEIVED);
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x400];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x400, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "port.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let wait_for = |addr: u32, what: &str| {
        for waited in 0.. {
            if read(addr) != 0 {
                break;
            }
            assert!(waited < 300, "the port test program did not {what}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    wait_for(READY, "reach its wait");
    // SAFETY: as above. The program has time to block in its wait.
    unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -50 * MS) };
    assert_eq!(read(DONE), 0, "NtReplyWaitReceivePort returned before any message");
    let object = ob::namespace().open(PORT_NAME, None, Some(&lpc::PORT_TYPE), 0).expect("the named port");
    let port = ob::downcast::<lpc::Port>(&object).expect("a port");
    let id = port.request(TEXT).expect("a datagram from the kernel");
    wait_for(DONE, "receive the datagram");
    drop((port, object));

    let statuses: alloc::vec::Vec<NtStatus> = (0..5).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtCreatePort");
    assert_eq!(statuses[1], STATUS_INVALID_PARAMETER_4, "messages past the limit");
    assert_eq!(statuses[2], STATUS_INVALID_PARAMETER, "a reply of no length, not even its header's");
    assert_eq!(statuses[3], STATUS_INVALID_HANDLE, "a bad handle");
    assert_eq!(statuses[4], STATUS_OBJECT_TYPE_MISMATCH, "an event is not a port");
    assert_eq!(NtStatus(read(RECEIVED)), STATUS_SUCCESS, "NtReplyWaitReceivePort");
    let header = (read(MESSAGE), read(MESSAGE + 4), read(MESSAGE + 0x10));
    let length = (0x18 + TEXT.len() as u32) << 16 | TEXT.len() as u32;
    assert_eq!(header, (length, u32::from(LPC_DATAGRAM | LPC_KERNELMODE_MESSAGE), id), "its header");
    let mut received = [0u8; TEXT.len()];
    process.read_memory(u64::from(MESSAGE + 0x18), &mut received).expect("read the data");
    assert_eq!(&received, TEXT, "its data");
    assert_eq!(read(CONTEXT), 0, "no client, no context");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert!(ob::namespace().open(PORT_NAME, None, None, 0).is_err(), "the port goes with its handle");
    log::info!(
        "[smoke] Lpc: ports from user mode: NtCreatePort, NtReplyWaitReceivePort waits until the kernel sends a \
         datagram (LpcRequestPort)"
    );
}

/// Se from user mode (`sys::security`, M5), as csrss and smss use it: in a
/// process the kernel creates, the token is a copy of System's, with its own
/// id. NtOpenProcessToken, then NtQueryInformationToken for its size, then
/// TokenUser and TokenStatistics; a TOKEN_QUERY handle neither reads the
/// source nor adjusts privileges; an unknown class. As RtlAdjustPrivilege:
/// NtOpenProcessTokenEx for TOKEN_ADJUST_PRIVILEGES and TOKEN_QUERY,
/// SeLoadDriverPrivilege enabled with its previous state, then again (no
/// change); a privilege the token lacks (STATUS_NOT_ALL_ASSIGNED) after a
/// previous state too small to take the change (nothing changes); no new
/// state. No thread token (STATUS_NO_TOKEN). As CsrSetProcessSecurity: a
/// DACL set on the process (NtSetSecurityObject on NtCurrentProcess()),
/// read back by NtQuerySecurityObject, its size first; the owner, which it
/// does not have; what must fail: another revision, an owner missing, a
/// token handle without WRITE_DAC, a SACL. The classes of
/// NtSetSystemInformation smss calls under SeLoadDriverPrivilege: refused
/// before the privilege is enabled; then the size checked, no session to
/// leave (the test program is not the session leader, which smss must be: it
/// creates none), win32k "loaded", and only win32k.
fn security_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
        STATUS_INVALID_INFO_CLASS, STATUS_INVALID_OWNER, STATUS_INVALID_PARAMETER, STATUS_NOT_ALL_ASSIGNED,
        STATUS_NO_TOKEN, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS, STATUS_UNABLE_TO_FREE_VM, STATUS_UNKNOWN_REVISION,
        STATUS_WAIT_0,
    };
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD};
    use abi::security::{
        SecurityDescriptor32, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION,
        SE_BACKUP_PRIVILEGE, SE_DACL_PRESENT, SE_LOAD_DRIVER_PRIVILEGE, SE_PRIVILEGE_ENABLED, SE_SELF_RELATIVE,
        SE_SYNC_AGENT_PRIVILEGE, TOKEN_SOURCE, TOKEN_STATISTICS, TOKEN_USER,
    };
    use abi::services;
    use abi::system_information::{
        SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION, SYSTEM_SESSION_CREATE, SYSTEM_SESSION_DETACH,
    };
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;
    use se::{Acl, Luid, SecurityDescriptor, Sid};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 32 statuses
    const HANDLE: u32 = DATA + 0x80; // 4 handles
    const LENGTH: u32 = DATA + 0x90; // 12 lengths
    const QUERY: u32 = DATA + 0x100; // 0x100 bytes
    const STATS: u32 = DATA + 0x200; // TOKEN_STATISTICS
    const NEW_STATE: u32 = DATA + 0x240; // 1 privilege
    const NEW_STATE2: u32 = DATA + 0x250; // 2 privileges
    const PREVIOUS: u32 = DATA + 0x270;
    const PREVIOUS2: u32 = DATA + 0x280;
    const PREVIOUS3: u32 = DATA + 0x290;
    const SD: u32 = DATA + 0x300; // absolute, its DACL at ACL
    const ACL: u32 = DATA + 0x320;
    const BAD_SD: u32 = DATA + 0x360;
    const SD_OUT: u32 = DATA + 0x400; // 0x80 bytes
    const SD_OUT2: u32 = DATA + 0x480; // 0x40 bytes
    const WIN32K_US: u32 = DATA + 0x500; // UNICODE_STRING
    const OTHER_US: u32 = DATA + 0x508; // UNICODE_STRING
    const WIN32K_NAME: u32 = DATA + 0x510;
    const OTHER_NAME: u32 = DATA + 0x580;
    const SESSION: u32 = DATA + 0x5F0;
    const LUIDS: u32 = DATA + 0x600; // 2 LUIDs
    const DONE: u32 = DATA + 0x7FC;
    // As CsrSetProcessSecurity: what its user may do to it.
    const CSRSS_ACCESS: u32 = 0x0002_0C79;
    const TOKEN_QUERY: u32 = 0x8;
    const ADJUST_AND_QUERY: u32 = 0x28;

    let dacl = Acl::allowing(&[(CSRSS_ACCESS, Sid::LOCAL_SYSTEM)]);
    let mut data = alloc::vec![0u8; 0x800];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    let privileges = |entries: &[(u32, u32)]| {
        let mut bytes = (entries.len() as u32).to_le_bytes().to_vec();
        for &(luid, attributes) in entries {
            bytes.extend_from_slice(&u64::from(luid).to_le_bytes());
            bytes.extend_from_slice(&attributes.to_le_bytes());
        }
        bytes
    };
    put(NEW_STATE, &privileges(&[(SE_LOAD_DRIVER_PRIVILEGE, SE_PRIVILEGE_ENABLED)]));
    put(
        NEW_STATE2,
        &privileges(&[(SE_BACKUP_PRIVILEGE, SE_PRIVILEGE_ENABLED), (SE_SYNC_AGENT_PRIVILEGE, SE_PRIVILEGE_ENABLED)]),
    );
    let header = SecurityDescriptor32 { revision: 1, control: SE_DACL_PRESENT, dacl: ACL, ..Default::default() };
    put(SD, header.as_bytes());
    put(ACL, dacl.bytes());
    put(BAD_SD, SecurityDescriptor32 { revision: 2, ..header }.as_bytes());
    for (us, at, name) in [
        (WIN32K_US, WIN32K_NAME, "\\SystemRoot\\System32\\win32k.sys"),
        (OTHER_US, OTHER_NAME, "\\SystemRoot\\System32\\WIN32K.SYS"),
    ] {
        let units: alloc::vec::Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        put(at, &units);
        let length = (units.len() as u16).to_le_bytes();
        put(us, &[length[0], length[1], length[0], length[1]]);
        put(us + 4, &at.to_le_bytes());
    }

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let handle = |i: u32| HANDLE + 4 * i;
    let length = |i: u32| LENGTH + 4 * i;
    let (query, adjust) = (services::NtQueryInformationToken, services::NtAdjustPrivilegesToken);
    let (set_security, query_security) = (services::NtSetSecurityObject, services::NtQuerySecurityObject);
    let me = NT_CURRENT_PROCESS;
    let mut code = Code::new();
    code.call_args(services::NtOpenProcessToken, &[v(me), v(TOKEN_QUERY), v(handle(0))]).store_eax(status(0));
    code.call_args(query, &[m(handle(0)), v(TOKEN_USER), v(0), v(0), v(length(0))]).store_eax(status(1));
    code.call_args(query, &[m(handle(0)), v(TOKEN_USER), v(QUERY), v(0x100), v(length(1))]).store_eax(status(2));
    code.call_args(query, &[m(handle(0)), v(TOKEN_STATISTICS), v(STATS), v(0x38), v(length(2))]).store_eax(status(3));
    code.call_args(query, &[m(handle(0)), v(TOKEN_SOURCE), v(QUERY), v(0x100), v(length(3))]).store_eax(status(4));
    code.call_args(query, &[m(handle(0)), v(99), v(QUERY), v(0x100), v(length(3))]).store_eax(status(5));
    code.call_args(adjust, &[m(handle(0)), v(0), v(NEW_STATE), v(16), v(PREVIOUS), v(length(4))]).store_eax(status(6));
    code.call_args(services::NtOpenProcessTokenEx, &[v(me), v(ADJUST_AND_QUERY), v(0), v(handle(1))])
        .store_eax(status(7));
    let set_system = services::NtSetSystemInformation;
    code.call_args(set_system, &[v(SYSTEM_SESSION_CREATE), v(SESSION), v(4)]).store_eax(status(25));
    code.call_args(adjust, &[m(handle(1)), v(0), v(NEW_STATE), v(16), v(PREVIOUS), v(length(5))]).store_eax(status(8));
    code.call_args(adjust, &[m(handle(1)), v(0), v(NEW_STATE), v(16), v(PREVIOUS2), v(length(6))]).store_eax(status(9));
    code.call_args(adjust, &[m(handle(1)), v(0), v(NEW_STATE2), v(4), v(PREVIOUS3), v(length(7))])
        .store_eax(status(10));
    code.call_args(adjust, &[m(handle(1)), v(0), v(NEW_STATE2), v(16), v(PREVIOUS3), v(length(8))])
        .store_eax(status(11));
    code.call_args(adjust, &[m(handle(1)), v(0), v(0), v(0), v(0), v(0)]).store_eax(status(12));
    code.call_args(services::NtOpenThreadToken, &[v(NT_CURRENT_THREAD), v(TOKEN_QUERY), v(0), v(handle(2))])
        .store_eax(status(13));
    code.call_args(services::NtOpenThreadTokenEx, &[v(0x1234), v(TOKEN_QUERY), v(0), v(0), v(handle(2))])
        .store_eax(status(14));
    code.call_args(set_security, &[v(me), v(DACL_SECURITY_INFORMATION), v(SD)]).store_eax(status(15));
    code.call_args(query_security, &[v(me), v(DACL_SECURITY_INFORMATION), v(0), v(0), v(length(9))])
        .store_eax(status(16));
    code.call_args(query_security, &[v(me), v(DACL_SECURITY_INFORMATION), v(SD_OUT), v(0x80), v(length(10))])
        .store_eax(status(17));
    code.call_args(query_security, &[v(me), v(OWNER_SECURITY_INFORMATION), v(SD_OUT2), v(0x40), v(length(11))])
        .store_eax(status(18));
    code.call_args(set_security, &[v(me), v(DACL_SECURITY_INFORMATION), v(BAD_SD)]).store_eax(status(19));
    code.call_args(set_security, &[v(me), v(OWNER_SECURITY_INFORMATION), v(SD)]).store_eax(status(20));
    code.call_args(set_security, &[m(handle(0)), v(DACL_SECURITY_INFORMATION), v(SD)]).store_eax(status(21));
    code.call_args(set_security, &[v(me), v(SACL_SECURITY_INFORMATION), v(SD)]).store_eax(status(22));
    code.call_args(set_system, &[v(SYSTEM_SESSION_CREATE), v(SESSION), v(3)]).store_eax(status(26));
    code.call_args(set_system, &[v(SYSTEM_SESSION_DETACH), v(SESSION), v(4)]).store_eax(status(27));
    let extend = SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION;
    code.call_args(set_system, &[v(extend), v(WIN32K_US), v(8)]).store_eax(status(28));
    code.call_args(set_system, &[v(extend), v(OTHER_US), v(8)]).store_eax(status(29));
    code.call_args(services::NtClose, &[m(handle(0))]).store_eax(status(23));
    code.call_args(services::NtClose, &[m(handle(1))]).store_eax(status(24));
    // Two locally unique identifiers, as lsasrv takes one per logon.
    code.call_args(services::NtAllocateLocallyUniqueId, &[v(LUIDS)]).store_eax(status(30));
    code.call_args(services::NtAllocateLocallyUniqueId, &[v(LUIDS + 8)]).store_eax(status(31));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x800, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let system = ps::system_process();
    let process = ps::create_process(&system, &section, "security.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| {
        let bytes = read_bytes(addr, 4);
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the security test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    let statuses: alloc::vec::Vec<NtStatus> = (0..32).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!((statuses[30], statuses[31]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtAllocateLocallyUniqueId");
    let (first, second) = ((read(LUIDS), read(LUIDS + 4)), (read(LUIDS + 8), read(LUIDS + 12)));
    assert!(first != second && first.0 > 0x3E7 && second.0 > 0x3E7, "two new LUIDs: {first:?} {second:?}");
    // The token: a copy of System's.
    let token = process.primary_token();
    let system_token = system.primary_token();
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtOpenProcessToken");
    assert_eq!((statuses[1], read(length(0))), (STATUS_BUFFER_TOO_SMALL, 20), "TokenUser: its size first");
    assert_eq!((statuses[2], read(length(1))), (STATUS_SUCCESS, 20), "TokenUser");
    assert_eq!((read(QUERY), read(QUERY + 4)), (QUERY + 8, 0), "TOKEN_USER: the SID after it");
    assert_eq!(Sid::parse(&read_bytes(QUERY + 8, 12)), Ok(Sid::LOCAL_SYSTEM), "LocalSystem");
    assert_eq!((statuses[3], read(length(2))), (STATUS_SUCCESS, 0x38), "TokenStatistics");
    assert_eq!(read(STATS), token.token_id().0 as u32, "the process's own token");
    assert_ne!(token.token_id(), system_token.token_id(), "a copy of System's, with its own id");
    assert_eq!((read(STATS + 8), read(STATS + 0x18)), (0x3E7, 1), "SYSTEM_LUID, a primary token");
    assert_eq!((read(STATS + 0x28), read(STATS + 0x2C)), (3, 24), "its groups and privileges");
    assert_eq!(statuses[4], STATUS_ACCESS_DENIED, "TokenSource needs TOKEN_QUERY_SOURCE");
    assert_eq!(statuses[5], STATUS_INVALID_INFO_CLASS, "an unknown class");
    assert_eq!(statuses[6], STATUS_ACCESS_DENIED, "no TOKEN_ADJUST_PRIVILEGES");
    assert_eq!(statuses[7], STATUS_SUCCESS, "NtOpenProcessTokenEx");
    let load = Luid(SE_LOAD_DRIVER_PRIVILEGE.into());
    assert_eq!((statuses[8], read(length(5))), (STATUS_SUCCESS, 16), "SeLoadDriverPrivilege enabled");
    assert_eq!(
        (read(PREVIOUS), read(PREVIOUS + 4), read(PREVIOUS + 8), read(PREVIOUS + 12)),
        (1, SE_LOAD_DRIVER_PRIVILEGE, 0, 0),
        "its previous state: disabled"
    );
    assert_eq!((statuses[9], read(length(6)), read(PREVIOUS2)), (STATUS_SUCCESS, 4, 0), "enabled already");
    assert_eq!((statuses[10], read(length(7))), (STATUS_BUFFER_TOO_SMALL, 16), "no room for the change");
    assert_eq!((statuses[11], read(length(8))), (STATUS_NOT_ALL_ASSIGNED, 16), "SeSyncAgentPrivilege is not held");
    assert_eq!((read(PREVIOUS3), read(PREVIOUS3 + 4)), (1, SE_BACKUP_PRIVILEGE), "SeBackupPrivilege changed");
    assert!(token.is_privilege_enabled(load) && token.is_privilege_enabled(Luid(SE_BACKUP_PRIVILEGE.into())));
    assert!(!system_token.is_privilege_enabled(load), "System's own token is not the process's");
    assert_eq!(statuses[12], STATUS_INVALID_PARAMETER, "no new state");
    assert_eq!(statuses[13], STATUS_NO_TOKEN, "no thread token");
    assert_eq!(statuses[14], STATUS_INVALID_HANDLE, "a bad thread handle");
    // The descriptor of the process.
    let expected = SecurityDescriptor { dacl: Some(Some(dacl)), ..Default::default() }.to_self_relative();
    assert_eq!(statuses[15], STATUS_SUCCESS, "NtSetSecurityObject: a DACL on the process");
    assert_eq!(process.security_descriptor().as_deref(), Some(&expected[..]), "kept by the process");
    assert_eq!((statuses[16], read(length(9))), (STATUS_BUFFER_TOO_SMALL, 48), "NtQuerySecurityObject: its size");
    assert_eq!((statuses[17], read(length(10))), (STATUS_SUCCESS, 48), "NtQuerySecurityObject");
    assert_eq!(read_bytes(SD_OUT, expected.len()), expected, "the DACL read back, self-relative");
    let empty = SecurityDescriptor32 { revision: 1, control: SE_SELF_RELATIVE, ..Default::default() };
    assert_eq!((statuses[18], read(length(11))), (STATUS_SUCCESS, 20), "no owner");
    assert_eq!(read_bytes(SD_OUT2, 20), empty.as_bytes(), "an empty descriptor");
    assert_eq!(statuses[19], STATUS_UNKNOWN_REVISION, "another revision");
    assert_eq!(statuses[20], STATUS_INVALID_OWNER, "an owner the descriptor lacks");
    assert_eq!(statuses[21], STATUS_ACCESS_DENIED, "a token handle without WRITE_DAC");
    assert_eq!(statuses[22], STATUS_ACCESS_DENIED, "no ACCESS_SYSTEM_SECURITY");
    assert_eq!((statuses[23], statuses[24]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtClose");
    assert_eq!(process.security_descriptor().as_deref(), Some(&expected[..]), "unchanged by the failures");
    assert_eq!(statuses[25], STATUS_PRIVILEGE_NOT_HELD, "SystemSessionCreate before SeLoadDriverPrivilege");
    assert_eq!(statuses[26], STATUS_INFO_LENGTH_MISMATCH, "SystemSessionCreate: a ULONG");
    assert_eq!(statuses[27], STATUS_UNABLE_TO_FREE_VM, "SystemSessionDetach: in no session");
    assert_eq!(statuses[28], STATUS_SUCCESS, "SystemExtendServiceTableInformation: win32k");
    assert_eq!(statuses[29], STATUS_PRIVILEGE_NOT_HELD, "only win32k, by its exact name");
    drop((token, system_token));

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Se: tokens from user mode: NtOpenProcessToken(Ex), NtQueryInformationToken, \
         NtAdjustPrivilegesToken, NtOpenThreadToken(Ex) (no token); NtSetSecurityObject and NtQuerySecurityObject \
         on a process; NtSetSystemInformation under SeLoadDriverPrivilege"
    );
}

/// A shared section like csrss's (`sys::section`, `mm::section`, M5): a
/// named pagefile section, `SEC_BASED | SEC_RESERVE`; NtQuerySection gives
/// its address and attributes; its view goes to that address (even asked
/// `MEM_TOP_DOWN`), its pages reserved (NtQueryVirtualMemory); a page
/// committed in the view (NtAllocateVirtualMemory) is written; a second view
/// in the same process cannot have the address; a `SEC_RESERVE` section
/// without a base maps anywhere. From another process, the kernel maps the
/// section at the same address and reads what the first wrote, while the
/// page not committed stays out of reach. Once nothing holds the section,
/// its address is free for the next based section.
fn shared_section_self_test() {
    use abi::memory::{
        MemoryBasicInformation32, SectionBasicInformation32, SEC_BASED, SEC_NO_CHANGE, SEC_RESERVE, VIEW_UNMAP,
    };
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_CONFLICTING_ADDRESSES, STATUS_INVALID_PAGE_PROTECTION,
        STATUS_INVALID_PARAMETER_9, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::{Section, SECTION_TYPE};
    use mm::vad::PageProtect;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const HANDLE: u32 = DATA + 0x40; // 2 handles
    const BASE: u32 = DATA + 0x48; // the based view
    const SIZE: u32 = DATA + 0x4C;
    const OTHER_BASE: u32 = DATA + 0x50; // the second view, refused
    const OTHER_SIZE: u32 = DATA + 0x54;
    const PLAIN_BASE: u32 = DATA + 0x58; // the view of the section without a base
    const PLAIN_SIZE: u32 = DATA + 0x5C;
    const COMMIT_SIZE: u32 = DATA + 0x60;
    const SECTION_SIZE: u32 = DATA + 0x68; // a LARGE_INTEGER
    const PLAIN_SECTION_SIZE: u32 = DATA + 0x70;
    const INFO: u32 = DATA + 0x80; // SECTION_BASIC_INFORMATION
    const PLAIN_INFO: u32 = DATA + 0x90;
    const RESERVED: u32 = DATA + 0xA0; // MEMORY_BASIC_INFORMATION
    const COMMITTED: u32 = DATA + 0xC0;
    const OA: u32 = DATA + 0xE0;
    const US: u32 = DATA + 0xF8;
    const NAME: u32 = DATA + 0x100;
    const FIXED_BASE: u32 = DATA + 0x140; // a SEC_NO_CHANGE view of the plain section
    const FIXED_SIZE: u32 = DATA + 0x144;
    const PROTECT_SIZE: u32 = DATA + 0x148;
    const OLD_PROTECT: u32 = DATA + 0x14C;
    const REFUSED_BASE: u32 = DATA + 0x150;
    const REFUSED_SIZE: u32 = DATA + 0x154;
    const DONE: u32 = DATA + 0x1FC;
    const SECTION_NAME: &str = "\\BaseNamedObjects\\MinoShared";
    const SECTION_BYTES: u32 = 0x2_0000;
    const MARK: u32 = 0x5EC7_E5ED;
    const ALL_ACCESS: u32 = 0x000F_001F;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_TOP_DOWN: u32 = 0x10_0000;
    const MEM_MAPPED: u32 = 0x4_0000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    let mut data = alloc::vec![0u8; 0x200];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    let units: alloc::vec::Vec<u8> = SECTION_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());
    put(SECTION_SIZE, &u64::from(SECTION_BYTES).to_le_bytes());
    put(PLAIN_SECTION_SIZE, &0x3000u64.to_le_bytes());
    put(COMMIT_SIZE, &0x1000u32.to_le_bytes());
    put(PROTECT_SIZE, &0x1000u32.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let me = abi::process::NT_CURRENT_PROCESS;
    let (create, map) = (services::NtCreateSection, services::NtMapViewOfSection);
    let based = SEC_BASED | SEC_RESERVE;
    let mut code = Code::new();
    code.call_args(
        create,
        &[v(HANDLE), v(ALL_ACCESS), v(OA), v(SECTION_SIZE), v(PAGE_EXECUTE_READWRITE), v(based), v(0)],
    )
    .store_eax(status(0));
    code.call_args(services::NtQuerySection, &[m(HANDLE), v(0), v(INFO), v(16), v(0)]).store_eax(status(1));
    let erw = PAGE_EXECUTE_READWRITE;
    code.call_args(
        map,
        &[m(HANDLE), v(me), v(BASE), v(0), v(0), v(0), v(SIZE), v(VIEW_UNMAP), v(MEM_TOP_DOWN), v(erw)],
    )
    .store_eax(status(2));
    code.call_args(services::NtQueryVirtualMemory, &[v(me), m(BASE), v(0), v(RESERVED), v(28), v(0)])
        .store_eax(status(3));
    code.call_args(
        services::NtAllocateVirtualMemory,
        &[v(me), v(BASE), v(0), v(COMMIT_SIZE), v(MEM_COMMIT), v(PAGE_READWRITE)],
    )
    .store_eax(status(4));
    // mov eax, [BASE]; mov dword [eax + 0x10], MARK
    code.word(&[0xA1], BASE).bytes(&[0xC7, 0x40, 0x10]).bytes(&MARK.to_le_bytes());
    code.call_args(services::NtQueryVirtualMemory, &[v(me), m(BASE), v(0), v(COMMITTED), v(28), v(0)])
        .store_eax(status(5));
    code.call_args(
        map,
        &[m(HANDLE), v(me), v(OTHER_BASE), v(0), v(0), v(0), v(OTHER_SIZE), v(VIEW_UNMAP), v(0), v(erw)],
    )
    .store_eax(status(6));
    code.call_args(
        create,
        &[v(HANDLE + 4), v(ALL_ACCESS), v(0), v(PLAIN_SECTION_SIZE), v(PAGE_READWRITE), v(SEC_RESERVE), v(0)],
    )
    .store_eax(status(7));
    let rw = PAGE_READWRITE;
    code.call_args(
        map,
        &[m(HANDLE + 4), v(me), v(PLAIN_BASE), v(0), v(0), v(0), v(PLAIN_SIZE), v(VIEW_UNMAP), v(0), v(rw)],
    )
    .store_eax(status(8));
    code.call_args(services::NtQuerySection, &[m(HANDLE + 4), v(0), v(PLAIN_INFO), v(16), v(0)]).store_eax(status(9));
    // As csrsrv maps its shared section in each client
    // (CsrSrvAttachSharedSection): SEC_NO_CHANGE, read only; at the top.
    let (ro, fixed_type) = (0x02, SEC_NO_CHANGE | MEM_TOP_DOWN);
    code.call_args(
        map,
        &[m(HANDLE + 4), v(me), v(FIXED_BASE), v(0), v(0), v(0), v(FIXED_SIZE), v(VIEW_UNMAP), v(fixed_type), v(ro)],
    )
    .store_eax(status(10));
    code.call_args(
        services::NtProtectVirtualMemory,
        &[v(me), v(FIXED_BASE), v(PROTECT_SIZE), v(PAGE_READWRITE), v(OLD_PROTECT)],
    )
    .store_eax(status(11));
    code.call_args(services::NtUnmapViewOfSection, &[v(me), m(FIXED_BASE)]).store_eax(status(12));
    code.call_args(
        map,
        &[
            m(HANDLE + 4),
            v(me),
            v(REFUSED_BASE),
            v(0),
            v(0),
            v(0),
            v(REFUSED_SIZE),
            v(VIEW_UNMAP),
            v(MEM_COMMIT),
            v(ro),
        ],
    )
    .store_eax(status(13));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x400];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x400, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let image = Section::create_image(Arc::from(file)).expect("image section");
    let info = image.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &image, "shared.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_from = |process: &ps::EProcess, addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).map(|()| u32::from_le_bytes(bytes))
    };
    let read = |addr: u32| read_from(&process, addr).expect("read the process");
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the shared section test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let words = |at: u32, count: u32| (0..count).map(|i| read(at + 4 * i)).collect::<alloc::vec::Vec<u32>>();

    let statuses: alloc::vec::Vec<NtStatus> = (0..14).map(|i| NtStatus(read(status(i)))).collect();
    let object = ob::namespace().open(SECTION_NAME, None, Some(&SECTION_TYPE), 0).expect("the named section");
    let section: Arc<Section> = Arc::clone(&ob::downcast::<Arc<Section>>(&object).expect("a section"));
    drop(object);
    let address = section.based_address().expect("a based section") as u32;
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtCreateSection, SEC_BASED | SEC_RESERVE");
    let basic = SectionBasicInformation32 { base_address: address, attributes: based, size: i64::from(SECTION_BYTES) };
    assert_eq!((statuses[1], words(INFO, 4)), (STATUS_SUCCESS, words_of(basic.as_bytes())), "NtQuerySection");
    assert_eq!((statuses[2], read(BASE), read(SIZE)), (STATUS_SUCCESS, address, SECTION_BYTES), "at its address");
    let reserved = MemoryBasicInformation32 {
        base_address: address,
        allocation_base: address,
        allocation_protect: PAGE_EXECUTE_READWRITE,
        region_size: SECTION_BYTES,
        state: MEM_RESERVE,
        protect: 0,
        kind: MEM_MAPPED,
    };
    assert_eq!((statuses[3], words(RESERVED, 7)), (STATUS_SUCCESS, words_of(reserved.as_bytes())), "reserved");
    assert_eq!((statuses[4], read(BASE), read(COMMIT_SIZE)), (STATUS_SUCCESS, address, 0x1000), "one page committed");
    let committed = MemoryBasicInformation32 {
        region_size: 0x1000,
        state: MEM_COMMIT,
        protect: PAGE_EXECUTE_READWRITE,
        ..reserved
    };
    assert_eq!((statuses[5], words(COMMITTED, 7)), (STATUS_SUCCESS, words_of(committed.as_bytes())), "committed");
    assert_eq!(statuses[6], STATUS_CONFLICTING_ADDRESSES, "its address is taken in this process");
    assert_eq!((statuses[7], statuses[8], statuses[9]), (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS));
    assert_ne!(read(PLAIN_BASE), 0, "a section without a base maps anywhere");
    assert_eq!(words(PLAIN_INFO, 2), [0, SEC_RESERVE], "NtQuerySection: no address, SEC_RESERVE");
    let fixed = read(FIXED_BASE);
    assert_eq!((statuses[10], read(FIXED_SIZE)), (STATUS_SUCCESS, 0x3000), "a SEC_NO_CHANGE view");
    assert!(fixed > 0x7000_0000 && fixed > read(PLAIN_BASE), "MEM_TOP_DOWN: at the top, {fixed:#x}");
    assert_eq!(statuses[11], STATUS_INVALID_PAGE_PROTECTION, "its protection does not change");
    assert_eq!(read(OLD_PROTECT), 0, "nothing returned");
    assert_eq!(statuses[12], STATUS_SUCCESS, "it is unmapped all the same");
    assert!(read_from(&process, fixed).is_err(), "no view left there");
    assert_eq!(statuses[13], STATUS_INVALID_PARAMETER_9, "MEM_COMMIT is no allocation type of a view");

    // Another process sees the page committed, and only that one.
    let other = ps::create_process(&ps::system_process(), &image, "shared2.exe", false).expect("a second process");
    let view = other
        .with_space(|space| space.map_view(&section, 0, 0, 0, PageProtect::READONLY))
        .expect("its address space")
        .expect("a view in the second process");
    assert_eq!(view.base, u64::from(address), "the same address in every process");
    assert_eq!(read_from(&other, address + 0x10), Ok(MARK), "what the first process wrote");
    assert_eq!(read_from(&other, address + 0x1000), Err(STATUS_ACCESS_VIOLATION), "a page not committed");
    drop(section);

    for process in [process, other] {
        ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test process");
        // SAFETY: the object of a process held here.
        let ended = unsafe {
            ke_wait_for_single_object::<KePlatform>(
                process.dispatcher_object(),
                ProcessorMode::Kernel,
                false,
                Some(-3000 * MS),
            )
        };
        assert_eq!(ended, STATUS_WAIT_0, "a test process did not end");
    }
    ps::wait_for_reaper();
    let again =
        Section::create_shared(u64::from(SECTION_BYTES), PageProtect::READWRITE, true, true).expect("a section");
    assert_eq!(again.based_address(), Some(u64::from(address)), "its address is free once the section is gone");
    drop(again);
    log::info!(
        "[smoke] Mm: a shared section from user mode: SEC_BASED | SEC_RESERVE, NtQuerySection, its view at its \
         address, a page committed by NtAllocateVirtualMemory and seen from another process; a SEC_NO_CHANGE view \
         at the top, whose protection does not change"
    );
}

/// The little-endian words of `bytes`.
fn words_of(bytes: &[u8]) -> alloc::vec::Vec<u32> {
    bytes.chunks_exact(4).map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]])).collect()
}

/// The small services csrss and basesrv ask for (`sys::time`, `sys::system`,
/// `sys::object`, `sys::process`, M5), from user mode: the system time,
/// between two readings of the kernel's; the performance counter twice, its
/// frequency once, a counter address that faults; SystemTimeOfDayInformation
/// whole and in part, too long; SystemRangeStartInformation;
/// NtQueryDebugFilterState; NtSetInformationObject on a handle's flags (a
/// handle protected from NtClose, then not), with a bad size, on a directory
/// for the caller's session, on an event (not a directory), with an unknown
/// class; ProcessLUIDDeviceMapsEnabled; ProcessCookie twice, the same, and
/// refused for another handle; NtFlushInstructionCache; a session directory
/// refused once the token's privileges are all disabled.
fn information_services_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_HANDLE_NOT_CLOSABLE, STATUS_INFO_LENGTH_MISMATCH,
        STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_OBJECT_TYPE_MISMATCH,
        STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 32 statuses
    const TIME: u32 = DATA + 0x80;
    const COUNTER: u32 = DATA + 0x88;
    const FREQUENCY: u32 = DATA + 0x90;
    const COUNTER2: u32 = DATA + 0x98;
    const TIME_OF_DAY: u32 = DATA + 0xA0; // 48 bytes
    const TIME_OF_DAY_LENGTH: u32 = DATA + 0xD0;
    const PART: u32 = DATA + 0xD8; // 32 bytes, then a word left alone
    const PART_LENGTH: u32 = DATA + 0x124;
    const RANGE: u32 = DATA + 0xFC;
    const RANGE_LENGTH: u32 = DATA + 0x100;
    const EVENT: u32 = DATA + 0x104;
    const DIRECTORY: u32 = DATA + 0x108;
    const OTHER_EVENT: u32 = DATA + 0x10C;
    const FLAGS_ON: u32 = DATA + 0x110; // inherit, protect from close
    const FLAGS_OFF: u32 = DATA + 0x114;
    const LUID_MAPS: u32 = DATA + 0x118;
    const COOKIE: u32 = DATA + 0x11C;
    const COOKIE2: u32 = DATA + 0x120;
    const TOKEN: u32 = DATA + 0x1F0;
    const OA: u32 = DATA + 0x128;
    const US: u32 = DATA + 0x140;
    const NAME: u32 = DATA + 0x148;
    const DONE: u32 = DATA + 0x1FC;
    const DIRECTORY_NAME: &str = "\\MinoSessionDirectory";

    let mut data = alloc::vec![0u8; 0x200];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    put(FLAGS_ON, &[1, 1]);
    put(PART + 32, &0xAAAA_AAAAu32.to_le_bytes());
    let units: alloc::vec::Vec<u8> = DIRECTORY_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let me = NT_CURRENT_PROCESS;
    let (query_system, set_object) = (services::NtQuerySystemInformation, services::NtSetInformationObject);
    let (counter, query_process) = (services::NtQueryPerformanceCounter, services::NtQueryInformationProcess);
    let mut code = Code::new();
    code.call_args(services::NtQuerySystemTime, &[v(TIME)]).store_eax(status(0));
    code.call_args(counter, &[v(COUNTER), v(FREQUENCY)]).store_eax(status(1));
    code.call_args(counter, &[v(COUNTER2), v(0)]).store_eax(status(2));
    code.call_args(query_system, &[v(3), v(TIME_OF_DAY), v(48), v(TIME_OF_DAY_LENGTH)]).store_eax(status(3));
    code.call_args(query_system, &[v(3), v(PART), v(32), v(PART_LENGTH)]).store_eax(status(4));
    code.call_args(query_system, &[v(3), v(TIME_OF_DAY), v(49), v(0)]).store_eax(status(5));
    code.call_args(query_system, &[v(50), v(RANGE), v(4), v(RANGE_LENGTH)]).store_eax(status(6));
    code.call_args(services::NtQueryDebugFilterState, &[v(0xC8), v(0)]).store_eax(status(7));
    code.call_args(services::NtQueryDebugFilterState, &[v(0xC8), v(2)]).store_eax(status(28));
    code.call_args(services::NtCreateEvent, &[v(EVENT), v(0x001F_0003), v(0), v(0), v(0)]).store_eax(status(8));
    code.call_args(set_object, &[m(EVENT), v(4), v(FLAGS_ON), v(2)]).store_eax(status(9));
    code.call_args(services::NtClose, &[m(EVENT)]).store_eax(status(10));
    code.call_args(set_object, &[m(EVENT), v(4), v(FLAGS_ON), v(3)]).store_eax(status(11));
    code.call_args(set_object, &[m(EVENT), v(4), v(FLAGS_OFF), v(2)]).store_eax(status(12));
    code.call_args(services::NtClose, &[m(EVENT)]).store_eax(status(13));
    code.call_args(services::NtCreateDirectoryObject, &[v(DIRECTORY), v(0x000F_000F), v(OA)]).store_eax(status(14));
    code.call_args(set_object, &[m(DIRECTORY), v(5), v(0), v(0)]).store_eax(status(15));
    code.call_args(set_object, &[m(DIRECTORY), v(99), v(0), v(0)]).store_eax(status(16));
    code.call_args(services::NtCreateEvent, &[v(OTHER_EVENT), v(0x001F_0003), v(0), v(0), v(0)]);
    code.call_args(set_object, &[m(OTHER_EVENT), v(5), v(0), v(0)]).store_eax(status(17));
    code.call_args(query_process, &[v(me), v(0x1C), v(LUID_MAPS), v(4), v(0)]).store_eax(status(18));
    code.call_args(query_process, &[v(me), v(0x24), v(COOKIE), v(4), v(0)]).store_eax(status(19));
    code.call_args(query_process, &[v(me), v(0x24), v(COOKIE2), v(4), v(0)]).store_eax(status(20));
    code.call_args(query_process, &[v(0x1234), v(0x24), v(COOKIE2), v(4), v(0)]).store_eax(status(21));
    code.call_args(services::NtFlushInstructionCache, &[v(me), v(IMAGE_BASE), v(0x1000)]).store_eax(status(22));
    code.call_args(services::NtFlushInstructionCache, &[v(0x1234), v(0), v(0)]).store_eax(status(23));
    code.call_args(counter, &[v(0), v(FREQUENCY)]).store_eax(status(24));
    // Without SeTcbPrivilege: every privilege disabled first.
    code.call_args(services::NtOpenProcessToken, &[v(me), v(0x28), v(TOKEN)]).store_eax(status(25));
    code.call_args(services::NtAdjustPrivilegesToken, &[m(TOKEN), v(1), v(0), v(0), v(0), v(0)]).store_eax(status(26));
    code.call_args(set_object, &[m(DIRECTORY), v(5), v(0), v(0)]).store_eax(status(27));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "services.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let before = hal::rtc::system_time();
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).try_into().unwrap());
    let read64 = |addr: u32| u64::from_le_bytes(read_bytes(addr, 8).try_into().unwrap());
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the services test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let after = hal::rtc::system_time();

    let statuses: alloc::vec::Vec<NtStatus> = (0..29).map(|i| NtStatus(read(status(i)))).collect();
    // 2020-01-01: the real-time clock gives a date, not 1601.
    const YEAR_2020: u64 = 132_223_104_000_000_000;
    assert!(hal::rtc::boot_time() > YEAR_2020, "the boot time comes from the real-time clock");
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtQuerySystemTime");
    assert!((before..=after).contains(&read64(TIME)), "the system time, between the kernel's two readings");
    assert_eq!((statuses[1], statuses[2]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtQueryPerformanceCounter");
    assert!(read64(COUNTER2) >= read64(COUNTER), "the counter does not go back");
    assert_eq!(read64(FREQUENCY), hal::timer::performance_counter().1, "its frequency");
    assert_eq!((statuses[3], read(TIME_OF_DAY_LENGTH)), (STATUS_SUCCESS, 48), "SystemTimeOfDayInformation");
    assert_eq!(read64(TIME_OF_DAY), hal::rtc::boot_time(), "BootTime");
    assert!((before..=after).contains(&read64(TIME_OF_DAY + 8)), "CurrentTime");
    assert_eq!((read64(TIME_OF_DAY + 16), read(TIME_OF_DAY + 24)), (0, 0), "no time zone bias yet");
    assert_eq!((statuses[4], read(PART_LENGTH), read64(PART)), (STATUS_SUCCESS, 32, hal::rtc::boot_time()), "a part");
    assert_eq!(read(PART + 32), 0xAAAA_AAAA, "no more than the part asked for");
    assert_eq!(statuses[5], STATUS_INFO_LENGTH_MISMATCH, "more than the information");
    assert_eq!((statuses[6], read(RANGE), read(RANGE_LENGTH)), (STATUS_SUCCESS, 0x8000_0000, 4), "range start");
    assert_eq!(
        (statuses[7], statuses[28]),
        (NtStatus(1), NtStatus(0)),
        "NtQueryDebugFilterState: the ERROR level passes, the INFO level is filtered (the broken TRACE of LCMapStringW stays out)"
    );
    assert_eq!((statuses[8], statuses[9]), (STATUS_SUCCESS, STATUS_SUCCESS), "a handle protected from close");
    assert_eq!(statuses[10], STATUS_HANDLE_NOT_CLOSABLE, "NtClose refuses it");
    assert_eq!(statuses[11], STATUS_INFO_LENGTH_MISMATCH, "two BOOLEANs, no more");
    assert_eq!((statuses[12], statuses[13]), (STATUS_SUCCESS, STATUS_SUCCESS), "unprotected, then closed");
    assert_eq!((statuses[14], statuses[15]), (STATUS_SUCCESS, STATUS_SUCCESS), "a directory for the session");
    let object = ob::namespace().open(DIRECTORY_NAME, None, Some(&ob::DIRECTORY_TYPE), 0).expect("the directory");
    let directory = ob::downcast::<ob::Directory>(&object).expect("a directory");
    assert_eq!(directory.session_id(), Some(process.session_id()), "the caller's session");
    drop((directory, object));
    assert_eq!(statuses[16], STATUS_INVALID_INFO_CLASS, "an unknown class");
    assert_eq!(statuses[17], STATUS_OBJECT_TYPE_MISMATCH, "an event is no directory");
    assert_eq!((statuses[18], read(LUID_MAPS)), (STATUS_SUCCESS, 0), "ProcessLUIDDeviceMapsEnabled");
    let cookie = process.cookie(|| panic!("the cookie was drawn by the program"));
    assert_eq!((statuses[19], statuses[20]), (STATUS_SUCCESS, STATUS_SUCCESS), "ProcessCookie");
    assert_eq!((read(COOKIE), read(COOKIE2)), (cookie, cookie), "drawn once, then the same");
    assert_eq!(statuses[21], STATUS_INVALID_PARAMETER, "the caller's own cookie only");
    assert_eq!((statuses[22], statuses[23]), (STATUS_SUCCESS, STATUS_INVALID_HANDLE), "NtFlushInstructionCache");
    assert_eq!(statuses[24], STATUS_ACCESS_VIOLATION, "a counter at address 0");
    assert_eq!((statuses[25], statuses[26]), (STATUS_SUCCESS, STATUS_SUCCESS), "every privilege disabled");
    assert_eq!(statuses[27], abi::ntstatus::STATUS_PRIVILEGE_NOT_HELD, "a session directory needs SeTcbPrivilege");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] sys: time and information from user mode: NtQuerySystemTime, NtQueryPerformanceCounter, \
         SystemTimeOfDayInformation, SystemRangeStartInformation, NtQueryDebugFilterState, NtSetInformationObject, \
         ProcessLUIDDeviceMapsEnabled, ProcessCookie, NtFlushInstructionCache"
    );
}

/// NtDuplicateObject from user mode (`sys::object`, Ob, M5): an event's
/// handle copied with its access and attributes, then with less access and
/// new attributes; `NtCurrentProcess()` and `NtCurrentThread()` turned into
/// handles with the access asked for or all of their type's; a source
/// process opened without `PROCESS_DUP_HANDLE` refused, and `*TargetHandle`
/// zeroed first; no target: refused without `DUPLICATE_CLOSE_SOURCE`, else the
/// source closed; a bad source process; `*TargetHandle` at a bad address
/// (nothing created); a handle copied into another process; a bad target
/// process, the source closed all the same; a protected source handle kept
/// by `DUPLICATE_CLOSE_SOURCE`.
fn duplicate_object_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
        STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::object::{DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES};
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD};
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use ob::{AccessMask, Handle, HandleAttributes};
    use pe::builder::Pe32Builder;
    use ps::eprocess::{PROCESS_ALL_ACCESS, PROCESS_DUP_HANDLE};
    use ps::ethread::THREAD_ALL_ACCESS;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const EVENT: u32 = DATA + 0x40;
    const SAME: u32 = DATA + 0x44;
    const NARROW: u32 = DATA + 0x48;
    const SELF: u32 = DATA + 0x4C;
    const THREAD: u32 = DATA + 0x50;
    const OTHER: u32 = DATA + 0x54;
    const REMOTE: u32 = DATA + 0x58;
    const MOVED: u32 = DATA + 0x5C;
    const ALL: u32 = DATA + 0x60;
    const REFUSED: u32 = DATA + 0x64;
    const COPY: u32 = DATA + 0x68;
    const DONE: u32 = DATA + 0x7C;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const BOTH: HandleAttributes = HandleAttributes { inherit: true, protect_from_close: true };

    let mut data = alloc::vec![0u8; 0x80];
    data[(REFUSED - DATA) as usize..][..4].copy_from_slice(&0xAAAA_AAAAu32.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (me, dup) = (NT_CURRENT_PROCESS, services::NtDuplicateObject);
    let (same, close) = (DUPLICATE_SAME_ACCESS, DUPLICATE_CLOSE_SOURCE);
    let mut code = Code::new();
    code.call_args(services::NtCreateEvent, &[v(EVENT), v(0x001F_0003), v(0), v(0), v(0)]).store_eax(status(0));
    code.call_args(dup, &[v(me), m(EVENT), v(me), v(SAME), v(0), v(0), v(same | DUPLICATE_SAME_ATTRIBUTES)]);
    code.store_eax(status(1));
    code.call_args(dup, &[v(me), m(EVENT), v(me), v(NARROW), v(SYNCHRONIZE), v(3), v(0)]).store_eax(status(2));
    code.call_args(dup, &[v(me), v(me), v(me), v(SELF), v(0x400), v(0), v(0)]).store_eax(status(3));
    code.call_args(dup, &[v(me), v(NT_CURRENT_THREAD), v(me), v(THREAD), v(0), v(0), v(same)]).store_eax(status(4));
    code.call_args(dup, &[m(SELF), m(EVENT), v(me), v(REFUSED), v(0), v(0), v(same)]).store_eax(status(5));
    code.call_args(dup, &[v(me), m(EVENT), v(0), v(0), v(0), v(0), v(0)]).store_eax(status(6));
    code.call_args(dup, &[v(me), m(SAME), v(0), v(0), v(0), v(0), v(close)]).store_eax(status(7));
    code.call_args(dup, &[v(0x1234), m(EVENT), v(me), v(MOVED), v(0), v(0), v(same)]).store_eax(status(8));
    code.call_args(dup, &[v(me), m(EVENT), v(me), v(0x10), v(0), v(0), v(same)]).store_eax(status(9));
    code.call_args(dup, &[v(me), m(EVENT), m(OTHER), v(REMOTE), v(0), v(0), v(same)]).store_eax(status(10));
    code.call_args(dup, &[v(me), m(THREAD), v(me), v(COPY), v(0), v(0), v(same)]).store_eax(status(11));
    code.call_args(dup, &[v(me), m(COPY), v(0x1234), v(MOVED), v(0), v(0), v(same | close)]).store_eax(status(12));
    code.call_args(dup, &[v(me), v(me), v(me), v(ALL), v(0), v(0), v(same)]).store_eax(status(13));
    let options = same | DUPLICATE_SAME_ATTRIBUTES | close;
    code.call_args(dup, &[v(me), m(NARROW), v(me), v(MOVED), v(0), v(0), v(options)]).store_eax(status(14));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x400];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x400, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x80, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let system = ps::system_process();
    let process = ps::create_process(&system, &section, "duplicate.exe", false).expect("a process");
    let other = ps::create_process(&system, &section, "dupother.exe", false).expect("the other process");
    let handle = process.handle_table.insert(other.clone(), PROCESS_DUP_HANDLE, HandleAttributes::default());
    let handle = handle.expect("a handle on the other process");
    process.write_memory(u64::from(OTHER), &handle.0.to_le_bytes()).expect("write the handle");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the duplication test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    let statuses: alloc::vec::Vec<NtStatus> = (0..15).map(|i| NtStatus(read(status(i)))).collect();
    let table = &process.handle_table;
    let object = |handle: u32| table.reference(Handle(handle), None, AccessMask::NONE).expect("a handle");
    let event = object(read(EVENT));
    assert_eq!((statuses[0], statuses[1]), (STATUS_SUCCESS, STATUS_SUCCESS), "an event, its handle copied");
    assert_eq!(statuses[2], STATUS_SUCCESS, "less access, other attributes");
    assert_eq!(table.query(Handle(read(NARROW))), Ok((AccessMask(SYNCHRONIZE), BOTH)), "SYNCHRONIZE, both attributes");
    assert!(Arc::ptr_eq(&object(read(NARROW)), &event), "the same event");
    assert_eq!(statuses[3], STATUS_SUCCESS, "NtCurrentProcess() as a handle");
    assert_eq!(table.query(Handle(read(SELF))), Ok((AccessMask(0x400), HandleAttributes::default())));
    let me_object: ob::ObjectRef = process.clone();
    assert!(Arc::ptr_eq(&object(read(SELF)), &me_object), "the process itself");
    assert_eq!(statuses[4], STATUS_SUCCESS, "NtCurrentThread() as a handle");
    let thread_object: ob::ObjectRef = thread.clone();
    assert!(Arc::ptr_eq(&object(read(THREAD)), &thread_object), "the thread itself");
    assert_eq!(table.query(Handle(read(THREAD))).map(|(access, _)| access), Ok(THREAD_ALL_ACCESS), "all its access");
    assert_eq!((statuses[5], read(REFUSED)), (STATUS_ACCESS_DENIED, 0), "PROCESS_DUP_HANDLE; *TargetHandle zeroed");
    assert_eq!(statuses[6], STATUS_INVALID_PARAMETER, "no target, no DUPLICATE_CLOSE_SOURCE");
    assert_eq!(statuses[7], STATUS_SUCCESS, "no target: the source closed");
    assert_eq!(statuses[8], STATUS_INVALID_HANDLE, "a bad source process");
    assert_eq!(statuses[9], STATUS_ACCESS_VIOLATION, "*TargetHandle at a bad address");
    assert_eq!(statuses[10], STATUS_SUCCESS, "into the other process");
    let remote = other.handle_table.reference(Handle(read(REMOTE)), None, AccessMask::NONE).expect("its handle");
    assert!(Arc::ptr_eq(&remote, &event), "the same event in the other process");
    let access = |table: &ob::HandleTable, at: u32| table.query(Handle(read(at))).map(|(access, _)| access);
    assert_eq!(access(&other.handle_table, REMOTE), access(table, EVENT), "with the same access");
    drop(remote);
    assert_eq!((statuses[11], statuses[12]), (STATUS_SUCCESS, STATUS_INVALID_HANDLE), "a bad target process");
    assert_eq!(statuses[13], STATUS_SUCCESS, "NtCurrentProcess() with the same access");
    assert_eq!(access(table, ALL), Ok(PROCESS_ALL_ACCESS));
    assert_eq!(statuses[14], STATUS_SUCCESS, "a protected source");
    assert_eq!(table.query(Handle(read(MOVED))), Ok((AccessMask(SYNCHRONIZE), BOTH)), "its access and attributes");
    assert!(table.query(Handle(read(NARROW))).is_ok(), "a protected source stays");
    // A closed handle's entry is the next one taken: the closed copies are
    // seen in their objects' handle counts.
    assert_eq!(event.handle_count(), 4, "EVENT, NARROW, MOVED and REMOTE: the copy closed without a target is gone");
    assert_eq!(thread_object.handle_count(), 1, "THREAD: the source closed in spite of the bad target is gone");
    // EVENT, NARROW, SELF, THREAD, ALL, MOVED and the other process.
    assert_eq!(table.count(), 7, "no handle left behind by a failure");
    drop((event, me_object, thread_object));

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((process, other, thread));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Ob: NtDuplicateObject from user mode: same or less access, attributes, pseudo-handles, no target, \
         into another process, DUPLICATE_CLOSE_SOURCE whatever the outcome"
    );
}

/// NtQueryInformationThread from user mode (`sys::process`, Ps, M5): a
/// thread waits for a second one, which ended with 0x55, then reads its own
/// THREAD_BASIC_INFORMATION (TEB, CLIENT_ID, one processor, its priority
/// and its base relative to its process's) and KERNEL_USER_TIMES (created
/// between the kernel's two readings, not ended), then the second thread's
/// (its exit status, an end after its creation); ThreadIsTerminated, 0 for
/// itself and 1 for the second thread; a short buffer, a bad handle and a
/// handle without THREAD_QUERY_INFORMATION are refused.
fn thread_information_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_SUCCESS,
        STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_THREAD;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use ob::{AccessMask, HandleAttributes};
    use pe::builder::Pe32Builder;
    use ps::ethread::THREAD_QUERY_INFORMATION;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const ENDING: u32 = IMAGE_BASE + 0x1800;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 10 statuses
    const BASIC: u32 = DATA + 0x30; // 28 bytes
    const TIMES: u32 = DATA + 0x50; // 32 bytes
    const OTHER_BASIC: u32 = DATA + 0x70;
    const OTHER_TIMES: u32 = DATA + 0x90;
    const OTHER: u32 = DATA + 0xB0;
    const WEAK: u32 = DATA + 0xB4;
    const RETURNED: u32 = DATA + 0xB8;
    const TERMINATED: u32 = DATA + 0xBC;
    const OTHER_TERMINATED: u32 = DATA + 0xC0;
    const DONE: u32 = DATA + 0xFC;
    const SYNCHRONIZE: AccessMask = AccessMask(0x0010_0000);

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (me, query) = (NT_CURRENT_THREAD, services::NtQueryInformationThread);
    let mut code = Code::new();
    // cmp dword [OTHER], 0; je back: the kernel writes the handle once the
    // second thread exists (an ending thread alone would end the process).
    code.word(&[0x83, 0x3D], OTHER).bytes(&[0x00, 0x74, 0xF7]);
    code.call_args(services::NtWaitForSingleObject, &[m(OTHER), v(0), v(0)]).store_eax(status(0));
    code.call_args(query, &[v(me), v(0), v(BASIC), v(28), v(RETURNED)]).store_eax(status(1));
    code.call_args(query, &[v(me), v(1), v(TIMES), v(32), v(0)]).store_eax(status(2));
    code.call_args(query, &[m(OTHER), v(0), v(OTHER_BASIC), v(28), v(0)]).store_eax(status(3));
    code.call_args(query, &[m(OTHER), v(1), v(OTHER_TIMES), v(32), v(0)]).store_eax(status(4));
    code.call_args(query, &[v(me), v(0), v(BASIC), v(27), v(0)]).store_eax(status(5));
    code.call_args(query, &[v(0x1234), v(1), v(TIMES), v(32), v(0)]).store_eax(status(6));
    code.call_args(query, &[m(WEAK), v(1), v(TIMES), v(32), v(0)]).store_eax(status(7));
    let is_terminated = abi::process::THREAD_IS_TERMINATED;
    code.call_args(query, &[v(me), v(is_terminated), v(TERMINATED), v(4), v(0)]).store_eax(status(8));
    code.call_args(query, &[m(OTHER), v(is_terminated), v(OTHER_TERMINATED), v(4), v(0)]).store_eax(status(9));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut ending = Code::new();
    ending.call(services::NtTerminateThread, &[NT_CURRENT_THREAD, 0x55]).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x1000];
    assert!(code.0.len() <= 0x800, "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    text[0x800..0x800 + ending.0.len()].copy_from_slice(&ending.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x1000, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x100, &[0u8; 0x100], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "threadinfo.exe", false).expect("a process");
    let new_stack = || ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let before = hal::rtc::system_time();
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &new_stack()).expect("a thread");
    let other = ps::create_thread(&process, ENDING, &new_stack()).expect("the thread that ends");
    let none = HandleAttributes::default();
    // WEAK first: the program starts once OTHER is written.
    for (at, access) in [(WEAK, SYNCHRONIZE), (OTHER, THREAD_QUERY_INFORMATION | SYNCHRONIZE)] {
        let handle = process.handle_table.insert(other.clone(), access, none).expect("a handle on the thread");
        process.write_memory(u64::from(at), &handle.0.to_le_bytes()).expect("write the handle");
    }
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).try_into().unwrap());
    let read64 = |addr: u32| u64::from_le_bytes(read_bytes(addr, 8).try_into().unwrap());
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the thread information test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let after = hal::rtc::system_time();

    let statuses: alloc::vec::Vec<NtStatus> = (0..10).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(statuses[0], STATUS_WAIT_0, "the second thread ended");
    assert_eq!((statuses[1], read(RETURNED)), (STATUS_SUCCESS, 28), "THREAD_BASIC_INFORMATION");
    assert_eq!(read(BASIC), abi::ntstatus::STATUS_PENDING.0, "alive");
    assert_eq!((read(BASIC + 4), read(BASIC + 8), read(BASIC + 12)), (thread.teb(), process.pid(), thread.tid()));
    assert_eq!(read(BASIC + 16), hal::pcr::active_mask(), "its affinity: every processor");
    let base = u32::from(process.base_priority());
    assert!(read(BASIC + 20) >= base, "its priority, at least its process's");
    assert_eq!(read(BASIC + 24), 0, "its base, its process's");
    assert_eq!(statuses[2], STATUS_SUCCESS, "KERNEL_USER_TIMES");
    assert!((before..=after).contains(&read64(TIMES)), "created between the kernel's readings");
    assert_eq!(read64(TIMES), thread.create_time());
    assert_eq!((read64(TIMES + 8), read64(TIMES + 16), read64(TIMES + 24)), (0, 0, 0), "not ended; no times counted");
    assert_eq!((statuses[3], read(OTHER_BASIC)), (STATUS_SUCCESS, 0x55), "the second thread's exit status");
    assert_eq!(read(OTHER_BASIC + 12), other.tid());
    assert_eq!(statuses[4], STATUS_SUCCESS);
    let (created, ended) = (read64(OTHER_TIMES), read64(OTHER_TIMES + 8));
    assert!(created != 0 && ended >= created, "ended after its creation");
    assert_eq!(Some(ended), other.exit_time());
    assert_eq!(statuses[5], STATUS_INFO_LENGTH_MISMATCH, "28 bytes exactly");
    assert_eq!(statuses[6], STATUS_INVALID_HANDLE);
    assert_eq!(statuses[7], STATUS_ACCESS_DENIED, "THREAD_QUERY_INFORMATION");
    assert_eq!((statuses[8], read(TERMINATED)), (STATUS_SUCCESS, 0), "ThreadIsTerminated: not itself");
    assert_eq!((statuses[9], read(OTHER_TERMINATED)), (STATUS_SUCCESS, 1), "the second thread");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((thread, other, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Ps: NtQueryInformationThread from user mode: ThreadBasicInformation, ThreadTimes (creation and end), \
         ThreadIsTerminated"
    );
}

/// Impersonation from user mode (`sys::security`, Se, M5), as csrsrv does
/// it (CsrImpersonateClient, CsrRevertToSelf): a thread impersonates itself
/// (NtImpersonateThread, SecurityImpersonation, static tracking), and
/// NtOpenThreadToken gives it a copy of type impersonation, at that level
/// (copy on open), which it then impersonates; NtSetInformationThread
/// (ThreadImpersonationToken, NULL) reverts it, after which it has no token.
/// A primary token, a handle without TOKEN_IMPERSONATE and an unknown level
/// are refused.
fn impersonation_self_test() {
    use abi::lpc::SecurityQualityOfService32;
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_BAD_TOKEN_TYPE, STATUS_INVALID_PARAMETER, STATUS_NO_TOKEN,
        STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD, THREAD_IMPERSONATION_TOKEN};
    use abi::security::{
        SECURITY_IMPERSONATION, SECURITY_STATIC_TRACKING, TOKEN_IMPERSONATION_LEVEL, TOKEN_TYPE,
        TOKEN_TYPE_IMPERSONATION,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_IMPERSONATE: u32 = 0x0004;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 10 statuses
    const QOS: u32 = DATA + 0x30;
    const BAD_QOS: u32 = DATA + 0x40;
    const TOKEN: u32 = DATA + 0x50;
    const AFTER: u32 = DATA + 0x54;
    const PRIMARY: u32 = DATA + 0x58;
    const NULL_HANDLE: u32 = DATA + 0x5C;
    const KIND: u32 = DATA + 0x60;
    const LEVEL: u32 = DATA + 0x64;
    const RETURNED: u32 = DATA + 0x68;
    const DONE: u32 = DATA + 0xFC;

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (me, set) = (NT_CURRENT_THREAD, services::NtSetInformationThread);
    let class = THREAD_IMPERSONATION_TOKEN;
    let mut code = Code::new();
    code.call_args(services::NtImpersonateThread, &[v(me), v(me), v(QOS)]).store_eax(status(0));
    code.call_args(services::NtOpenThreadToken, &[v(me), v(TOKEN_QUERY), v(0), v(TOKEN)]).store_eax(status(1));
    let query = services::NtQueryInformationToken;
    code.call_args(query, &[m(TOKEN), v(TOKEN_TYPE), v(KIND), v(4), v(RETURNED)]).store_eax(status(2));
    code.call_args(query, &[m(TOKEN), v(TOKEN_IMPERSONATION_LEVEL), v(LEVEL), v(4), v(RETURNED)]).store_eax(status(3));
    code.call_args(set, &[v(me), v(class), v(NULL_HANDLE), v(4)]).store_eax(status(4));
    code.call_args(services::NtOpenThreadToken, &[v(me), v(TOKEN_QUERY), v(0), v(AFTER)]).store_eax(status(5));
    let process_token = services::NtOpenProcessToken;
    code.call_args(process_token, &[v(NT_CURRENT_PROCESS), v(TOKEN_IMPERSONATE), v(PRIMARY)]).store_eax(status(6));
    code.call_args(set, &[v(me), v(class), v(PRIMARY), v(4)]).store_eax(status(7));
    code.call_args(set, &[v(me), v(class), v(TOKEN), v(4)]).store_eax(status(8));
    code.call_args(services::NtImpersonateThread, &[v(me), v(me), v(BAD_QOS)]).store_eax(status(9));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x1000];
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x1000, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x100, &[0u8; 0x100], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "impersonate.exe", false).expect("a process");
    // SECURITY_QUALITY_OF_SERVICE: Length, ImpersonationLevel,
    // ContextTrackingMode, EffectiveOnly.
    for (at, level) in [(QOS, SECURITY_IMPERSONATION), (BAD_QOS, 4)] {
        let mut qos = [0u8; core::mem::size_of::<SecurityQualityOfService32>()];
        qos[..4].copy_from_slice(&12u32.to_le_bytes());
        qos[4..8].copy_from_slice(&level.to_le_bytes());
        qos[8] = SECURITY_STATIC_TRACKING;
        process.write_memory(u64::from(at), &qos).expect("write a QoS");
    }
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the impersonation test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    let statuses: alloc::vec::Vec<NtStatus> = (0..10).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtImpersonateThread");
    assert_eq!(statuses[1], STATUS_SUCCESS, "NtOpenThreadToken while impersonating");
    assert_eq!((statuses[2], read(KIND)), (STATUS_SUCCESS, TOKEN_TYPE_IMPERSONATION), "an impersonation token");
    assert_eq!((statuses[3], read(LEVEL)), (STATUS_SUCCESS, SECURITY_IMPERSONATION), "at the level asked");
    assert_eq!(statuses[4], STATUS_SUCCESS, "reverted");
    assert_eq!(statuses[5], STATUS_NO_TOKEN, "no token once reverted");
    assert_eq!(statuses[6], STATUS_SUCCESS, "the process token");
    assert_eq!(statuses[7], STATUS_BAD_TOKEN_TYPE, "a primary token");
    assert_eq!(statuses[8], STATUS_ACCESS_DENIED, "a handle without TOKEN_IMPERSONATE");
    assert_eq!(statuses[9], STATUS_INVALID_PARAMETER, "an unknown level");
    assert!(thread.impersonation().is_none(), "the thread impersonates nothing");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((thread, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Se: impersonation from user mode: NtImpersonateThread, a copy from NtOpenThreadToken, \
         ThreadImpersonationToken reverts; primary tokens and unknown levels refused"
    );
}

/// A process connects to USER (`win32k`, `sys::user`, M5) and uses the Ex
/// objects consrv needs, from user mode. Its thread's first win32k call
/// (NtGdiInit, TRUE) makes it a GUI thread: its TEB gets its THREADINFO and
/// its CLIENTINFO (the PROCESSINFO, csrss's flags while csrss has not
/// started USER, the version its image expects), its PEB the GDI batch
/// limit. NtUserProcessConnect refuses a buffer of another size, none, a
/// bad handle and a misaligned buffer, then gives the SERVERINFO and the
/// handle table in the process's read-only view of the USER shared section,
/// twice the same, and the delta that the program applies to the handle
/// table's server pointer, reading the view. A semaphore is created (counts
/// checked), opened by its name, released up to its limit, waited on and
/// queried; NtQueryObject reads its handle's flags from an odd address,
/// before and after NtSetInformationObject.
fn win32k_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_DATATYPE_MISALIGNMENT, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER, STATUS_SEMAPHORE_LIMIT_EXCEEDED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services;
    use abi::user::{ClientInfo32, UserConnect32, TIF_CSRSSTHREAD, TIF_DONTATTACHQUEUE};
    use alloc::sync::Arc;
    use core::mem::{offset_of, size_of};
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use mm::vad::PageProtect;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 28 statuses
    const BEFORE: u32 = DATA + 0x70;
    const AFTER: u32 = DATA + 0x74;
    const HANDLES: u32 = DATA + 0x78; // the handle table's handles, less the delta
    const ALLOCATED: u32 = DATA + 0x7C;
    const SEMAPHORE: u32 = DATA + 0x80;
    const OPENED: u32 = DATA + 0x84;
    const PREVIOUS: u32 = DATA + 0x88;
    const BASIC: u32 = DATA + 0x8C; // 8 bytes
    const FLAGS: u32 = DATA + 0x95; // 2 bytes, at an odd address
    const SET_FLAGS: u32 = DATA + 0x98; // protect, not inherit
    const CLEAR_FLAGS: u32 = DATA + 0x9C;
    const FLAGS_AFTER: u32 = DATA + 0xA1; // 2 bytes
    const ZERO: u32 = DATA + 0xA4; // a zero timeout
    const OA: u32 = DATA + 0xB0;
    const US: u32 = DATA + 0xC8;
    const NAME: u32 = DATA + 0xD0;
    const CONNECT: u32 = DATA + 0x100; // a USERCONNECT
    const CONNECT2: u32 = DATA + 0x300;
    const LOGON: u32 = DATA + 0x4C0; // 7 results of RegisterLogonProcess and NtUserSetInformationThread
    const MY_PID: u32 = DATA + 0x4E0;
    const BAD_PID_ERROR: u32 = DATA + 0x4E4;
    const ROUTINE_ERROR: u32 = DATA + 0x4E8;
    const PORT_HANDLE: u32 = DATA + 0x4EC;
    const VALUE_ERROR: u32 = DATA + 0x4F0; // the last error after a service that returns a value
    const STATUS_ERROR: u32 = DATA + 0x4F4; // and after one that returns an NTSTATUS
    const DONE: u32 = DATA + 0x4FC;
    const SEMAPHORE_NAME: &str = "\\MinoSemaphore";
    const SENTINEL: u32 = 0xAAAA_AAAA;

    let mut data = alloc::vec![0u8; 0x500];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    put(BEFORE, &SENTINEL.to_le_bytes());
    put(SET_FLAGS, &[0, 1]);
    for connect in [CONNECT, CONNECT2] {
        put(connect, &abi::user::USER_VERSION.to_le_bytes());
        put(connect + 4, &SENTINEL.to_le_bytes());
    }
    let units: alloc::vec::Vec<u8> = SEMAPHORE_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let me = NT_CURRENT_PROCESS;
    let connect = services::NtUserProcessConnect;
    let mut code = Code::new();
    code.bytes(&[0x64, 0xA1, 0x40, 0, 0, 0]).store_eax(BEFORE); // mov eax, fs:[0x40]
    code.call_args(services::NtGdiInit, &[]).store_eax(status(0));
    code.bytes(&[0x64, 0xA1, 0x40, 0, 0, 0]).store_eax(AFTER);
    code.call_args(connect, &[v(me), v(CONNECT), v(0x120)]).store_eax(status(1));
    code.call_args(connect, &[v(me), v(0), v(0x124)]).store_eax(status(2));
    code.call_args(connect, &[v(0x1234), v(CONNECT), v(0x124)]).store_eax(status(3));
    code.call_args(connect, &[v(me), v(CONNECT + 2), v(0x124)]).store_eax(status(4));
    code.call_args(connect, &[v(me), v(CONNECT), v(0x124)]).store_eax(status(5));
    code.call_args(connect, &[v(me), v(CONNECT2), v(0x124)]).store_eax(status(6));
    // The handle table, read in the view: handles less the delta, and the
    // entries it has room for.
    let si = offset_of!(UserConnect32, si_client) as u32;
    code.word(&[0xA1], CONNECT + si + 4); // mov eax, [aheList]
    code.bytes(&[0x8B, 0x08]); // mov ecx, [eax]
    code.word(&[0x2B, 0x0D], CONNECT + si + 12); // sub ecx, [ulSharedDelta]
    code.word(&[0x89, 0x0D], HANDLES); // mov [HANDLES], ecx
    code.bytes(&[0x8B, 0x50, 0x0C]); // mov edx, [eax + 12]
    code.word(&[0x89, 0x15], ALLOCATED); // mov [ALLOCATED], edx
                                         // Semaphores.
    let create = services::NtCreateSemaphore;
    code.call_args(create, &[v(SEMAPHORE), v(0x001F_0003), v(0), v(0), v(0)]).store_eax(status(7));
    code.call_args(create, &[v(SEMAPHORE), v(0x001F_0003), v(0), v(3), v(2)]).store_eax(status(8));
    code.call_args(create, &[v(SEMAPHORE), v(0x001F_0003), v(OA), v(1), v(2)]).store_eax(status(9));
    code.call_args(services::NtOpenSemaphore, &[v(OPENED), v(0x001F_0003), v(OA)]).store_eax(status(10));
    let release = services::NtReleaseSemaphore;
    code.call_args(release, &[m(OPENED), v(1), v(PREVIOUS)]).store_eax(status(11));
    code.call_args(release, &[m(SEMAPHORE), v(1), v(0)]).store_eax(status(12));
    code.call_args(release, &[m(SEMAPHORE), v(0), v(0)]).store_eax(status(13));
    code.call_args(services::NtWaitForSingleObject, &[m(SEMAPHORE), v(0), v(ZERO)]).store_eax(status(14));
    let query = services::NtQuerySemaphore;
    code.call_args(query, &[m(SEMAPHORE), v(0), v(BASIC), v(8), v(0)]).store_eax(status(15));
    // Its handle's flags.
    let (query_object, set_object) = (services::NtQueryObject, services::NtSetInformationObject);
    code.call_args(query_object, &[m(SEMAPHORE), v(4), v(FLAGS), v(2), v(0)]).store_eax(status(16));
    code.call_args(set_object, &[m(SEMAPHORE), v(4), v(SET_FLAGS), v(2)]).store_eax(status(17));
    code.call_args(query_object, &[m(SEMAPHORE), v(4), v(FLAGS_AFTER), v(2), v(0)]).store_eax(status(18));
    code.call_args(query_object, &[m(SEMAPHORE), v(4), v(FLAGS), v(4), v(0)]).store_eax(status(19));
    code.call_args(set_object, &[m(SEMAPHORE), v(4), v(CLEAR_FLAGS), v(2)]).store_eax(status(20));
    code.call_args(services::NtClose, &[m(SEMAPHORE)]).store_eax(status(21));
    code.call_args(services::NtClose, &[m(OPENED)]).store_eax(status(22));
    // Services without a handler: one returns a BOOL, one an NTSTATUS. The
    // last error (TEB.LastErrorValue, fs:[0x34]) is set to SENTINEL first.
    let set_last_error = [0x64, 0xC7, 0x05, 0x34, 0, 0, 0];
    let read_last_error = [0x64, 0xA1, 0x34, 0, 0, 0];
    code.bytes(&set_last_error).bytes(&SENTINEL.to_le_bytes());
    code.call_args(services::NtGdiAbortDoc, &[v(0)]).store_eax(status(23));
    code.bytes(&read_last_error).store_eax(VALUE_ERROR);
    code.bytes(&set_last_error).bytes(&SENTINEL.to_le_bytes());
    code.call_args(services::NtGdiGetStats, &[v(0), v(0), v(0), v(0), v(0)]).store_eax(status(24));
    code.bytes(&read_last_error).store_eax(STATUS_ERROR);
    // RegisterLogonProcess (NtUserCallTwoParam): itself, twice; System
    // leaving; itself leaving; a PID of no process; another routine.
    let logon = |i: u32| LOGON + 4 * i;
    let (two, register) = (services::NtUserCallTwoParam, abi::user::TWOPARAM_ROUTINE_REGISTERLOGONPROCESS);
    code.bytes(&[0x64, 0xA1, 0x20, 0, 0, 0]).store_eax(MY_PID); // mov eax, fs:[0x20]: ClientId.UniqueProcess
    code.call_args(two, &[m(MY_PID), v(1), v(register)]).store_eax(logon(0));
    code.call_args(two, &[m(MY_PID), v(1), v(register)]).store_eax(logon(1));
    code.call_args(two, &[v(4), v(0), v(register)]).store_eax(logon(2));
    code.call_args(two, &[m(MY_PID), v(0), v(register)]).store_eax(logon(3));
    code.call_args(two, &[v(0x7FF0), v(1), v(register)]).store_eax(logon(4));
    code.bytes(&read_last_error).store_eax(BAD_PID_ERROR);
    code.bytes(&set_last_error).bytes(&SENTINEL.to_le_bytes());
    code.call_args(two, &[v(0), v(0), v(0x7F)]).store_eax(logon(5));
    code.bytes(&read_last_error).store_eax(ROUTINE_ERROR);
    // NtUserSetInformationThread(UserThreadCsrApiPort): csrss only.
    let csr_port = abi::user::USER_THREAD_CSR_API_PORT;
    let set_thread = services::NtUserSetInformationThread;
    code.call_args(set_thread, &[v(0xFFFF_FFFE), v(csr_port), v(PORT_HANDLE), v(4)]).store_eax(logon(6));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x500, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "gui.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).try_into().unwrap());
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the win32k test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    let statuses: alloc::vec::Vec<NtStatus> = (0..25).map(|i| NtStatus(read(status(i)))).collect();
    // A GUI thread, of a GUI process.
    assert_eq!(statuses[0], NtStatus(1), "NtGdiInit: TRUE");
    let (pti, ppi) =
        (win32k::gui::thread_server_address(thread.tid()), win32k::gui::process_server_address(process.pid()));
    assert_eq!((read(BEFORE), read(AFTER)), (0, pti), "TEB.Win32ThreadInfo, before and after the first call");
    let client = read_bytes(thread.teb() + offset_of!(abi::teb32::Teb32, win32_client_info) as u32, 0xF8);
    let field = |at: usize| u32::from_le_bytes(client[at..at + 4].try_into().unwrap());
    assert_eq!(field(offset_of!(ClientInfo32, ppi)), ppi, "CLIENTINFO.ppi");
    assert_eq!(field(offset_of!(ClientInfo32, ti_flags)), TIF_CSRSSTHREAD | TIF_DONTATTACHQUEUE, "before csrss");
    assert_eq!(field(offset_of!(ClientInfo32, exp_win_ver)), 0x0400, "a subsystem 4.0 image");
    let peb_limit = process.peb() + offset_of!(abi::peb32::Peb32, gdi_dc_attribute_list) as u32;
    assert_eq!(read(peb_limit), win32k::gui::GDI_BATCH_LIMIT, "PEB.GdiDCAttributeList");
    let gui = win32k::process_info(&process).expect("a GUI process");
    assert_eq!(gui.server, ppi);
    let view = gui.shared_view;
    let protect = process.with_space(|space| space.query(u64::from(view)).map(|region| region.protect));
    assert_eq!(protect, Ok(Ok(PageProtect::READONLY)), "the USER shared section, read only");
    // The GDI handle table, read only, in the PEB; the stock WHITE_BRUSH and
    // the brush of COLOR_WINDOW (SERVERINFO.ahbrSystem) public in it, as
    // gdi32 checks them (GdiValidateHandle).
    let gdi = read(process.peb() + offset_of!(abi::peb32::Peb32, gdi_shared_handle_table) as u32);
    assert_eq!(gdi, gui.gdi_view, "PEB.GdiSharedHandleTable");
    let protect = process.with_space(|space| space.query(u64::from(gdi)).map(|region| region.protect));
    assert_eq!(protect, Ok(Ok(PageProtect::READONLY)), "the GDI handle table, read only");
    let window_brush =
        read(view + (offset_of!(abi::user::ServerInfo32, ahbr_system) + 4 * abi::user::color::WINDOW) as u32);
    for brush in [win32k::gdi::brush::stock_object(abi::gdi::stock::WHITE_BRUSH), window_brush] {
        let entry = read_bytes(gdi + abi::gdi::gdi_entry_offset(brush & abi::gdi::GDI_HANDLE_INDEX_MASK), 16);
        let word = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
        assert_eq!(brush >> 16, 0x0090, "a stock brush: {brush:#x}");
        assert_eq!((word(4), word(8)), (0, 0x0010_0090), "public, FullUnique and Objt of {brush:#x}");
    }
    // NtUserProcessConnect.
    assert_eq!((statuses[1], statuses[2]), (STATUS_UNSUCCESSFUL, STATUS_UNSUCCESSFUL), "the size, no buffer");
    assert_eq!((statuses[3], statuses[4]), (STATUS_INVALID_HANDLE, STATUS_DATATYPE_MISALIGNMENT));
    assert_eq!((statuses[5], statuses[6]), (STATUS_SUCCESS, STATUS_SUCCESS), "connected twice");
    let connected = read_bytes(CONNECT, size_of::<UserConnect32>());
    assert_eq!(connected, read_bytes(CONNECT2, size_of::<UserConnect32>()), "the same each time");
    let word = |at: usize| u32::from_le_bytes(connected[at..at + 4].try_into().unwrap());
    let si = offset_of!(UserConnect32, si_client);
    assert_eq!((word(0), word(4)), (abi::user::USER_VERSION, SENTINEL), "the client's fields left alone");
    assert_eq!((word(si), word(si + 4), word(si + 8)), (view, view + 0x1000, 0), "psi, aheList, pDispInfo");
    assert_eq!(word(si + 12), 0xBC00_0000u32.wrapping_sub(view), "ulSharedDelta");
    assert!(connected[si + 16..].iter().all(|&byte| byte == 0), "no class messages yet");
    assert_eq!((read(HANDLES), read(ALLOCATED)), (view + 0x1010, 4096), "the handle table, read in the view");
    // Semaphores.
    assert_eq!((statuses[7], statuses[8]), (STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER), "bad counts");
    assert_eq!((statuses[9], statuses[10]), (STATUS_SUCCESS, STATUS_SUCCESS), "created, then opened by its name");
    assert_eq!((statuses[11], read(PREVIOUS)), (STATUS_SUCCESS, 1), "released through the other handle");
    assert_eq!(statuses[12], STATUS_SEMAPHORE_LIMIT_EXCEEDED, "3 is past 2");
    assert_eq!(statuses[13], STATUS_INVALID_PARAMETER, "a release of 0");
    assert_eq!(statuses[14], STATUS_WAIT_0, "a wait takes one");
    assert_eq!((statuses[15], read(BASIC), read(BASIC + 4)), (STATUS_SUCCESS, 1, 2), "SemaphoreBasicInformation");
    // Handle flags.
    assert_eq!(
        (statuses[16], read_bytes(FLAGS, 2)),
        (STATUS_SUCCESS, alloc::vec![0, 0]),
        "ObjectHandleFlagInformation"
    );
    assert_eq!((statuses[17], statuses[18]), (STATUS_SUCCESS, STATUS_SUCCESS));
    assert_eq!(read_bytes(FLAGS_AFTER, 2), [0, 1], "protected, not inherited");
    assert_eq!(statuses[19], STATUS_INFO_LENGTH_MISMATCH, "two BOOLEANs");
    assert_eq!((statuses[20], statuses[21], statuses[22]), (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS));
    assert!(ob::namespace().open(SEMAPHORE_NAME, None, None, 0).is_err(), "its name gone with its last handle");
    // Services without a handler.
    let not_implemented = abi::winerror::ERROR_CALL_NOT_IMPLEMENTED;
    assert_eq!((statuses[23], read(VALUE_ERROR)), (NtStatus(0), not_implemented), "NtGdiAbortDoc: FALSE");
    let status_error = (statuses[24], read(STATUS_ERROR));
    assert_eq!(status_error, (abi::ntstatus::STATUS_NOT_IMPLEMENTED, SENTINEL), "NtGdiGetStats: an NTSTATUS");
    // RegisterLogonProcess.
    let logon = |i: u32| read(LOGON + 4 * i);
    assert_eq!(read(MY_PID), process.pid());
    assert_eq!((logon(0), logon(1)), (1, 0), "registered once, not twice");
    assert_eq!((logon(2), logon(3)), (0, 1), "only the logon process leaves");
    assert_eq!(win32k::logon::logon_process(), 0, "none left for winlogon");
    let invalid = abi::winerror::ERROR_INVALID_PARAMETER;
    assert_eq!((logon(4), read(BAD_PID_ERROR)), (0, invalid), "a PID of no process");
    let routine = (logon(5), read(ROUTINE_ERROR));
    assert_eq!(routine, (0, abi::winerror::ERROR_CALL_NOT_IMPLEMENTED), "another routine");
    assert_eq!(NtStatus(logon(6)), abi::ntstatus::STATUS_ACCESS_DENIED, "NtUserSetInformationThread: csrss only");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((gui, thread, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] win32k: a GUI thread and process, NtGdiInit, NtUserProcessConnect (the USER shared section, read \
         only), the GDI handle table (read only, stock and system brushes public), services without a handler (0 and ERROR_CALL_NOT_IMPLEMENTED, or STATUS_NOT_IMPLEMENTED), \
         RegisterLogonProcess, NtUserSetInformationThread for csrss only; Ex: semaphores from user mode; Ob: \
         NtQueryObject"
    );
}

/// Window stations from user mode (`win32k::winsta`, `sys::winsta`, M5): a
/// GUI process creates a station by its name, creates it again (opened, the
/// same object) and opens it; it is no interactive station, its creator
/// not being the logon process. The process takes it as its station
/// (NtUserGetProcessWindowStation before and after), cannot close that
/// handle (ERROR_BUSY), closes another one, then not again
/// (ERROR_INVALID_HANDLE). NtUserSetWindowStationUser is refused to it
/// (ERROR_ACCESS_DENIED), then, the process registered as the logon
/// process, gives the station a LUID and a SID, and refuses a SID too long
/// (ERROR_INVALID_PARAMETER). The process leaves its station and
/// unregisters; registered again, it creates the station again, which
/// stays no interactive station (it existed).
fn window_station_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_WAIT_0};
    use abi::services;
    use abi::winerror::{ERROR_ACCESS_DENIED, ERROR_BUSY, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;
    use win32k::winsta::{WindowStation, WINDOW_STATION_TYPE};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const RESULT: u32 = DATA; // 20 results
    const ERROR: u32 = DATA + 0x50; // 20 last errors
    const PID: u32 = DATA + 0xA0;
    const LUID: u32 = DATA + 0xA8;
    const SID: u32 = DATA + 0xB0; // S-1-5-18, 12 bytes
    const OA: u32 = DATA + 0xC0;
    const US: u32 = DATA + 0xD8;
    const NAME: u32 = DATA + 0xE0;
    const DONE: u32 = DATA + 0x1FC;
    const STATION_NAME: &str = "\\BaseNamedObjects\\MinoWinSta";
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

    let mut data = alloc::vec![0u8; 0x200];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    let units: alloc::vec::Vec<u8> = STATION_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());
    put(LUID, &0x3E7u64.to_le_bytes());
    put(SID, &SYSTEM_SID);

    let (v, m) = (Arg::Value, Arg::Memory);
    let result = |i: u32| RESULT + 4 * i;
    let error = |i: u32| ERROR + 4 * i;
    let set_last_error = [0x64, 0xC7, 0x05, 0x34, 0, 0, 0, 0, 0, 0, 0];
    let read_last_error = [0x64, 0xA1, 0x34, 0, 0, 0];
    let mut code = Code::new();
    let mut step = 0;
    let mut call = |code: &mut Code, number: u32, arguments: &[Arg]| {
        code.bytes(&set_last_error);
        code.call_args(number, arguments).store_eax(result(step));
        code.bytes(&read_last_error).store_eax(error(step));
        step += 1;
    };
    let (create, open, close) =
        (services::NtUserCreateWindowStation, services::NtUserOpenWindowStation, services::NtUserCloseWindowStation);
    let (get, set) = (services::NtUserGetProcessWindowStation, services::NtUserSetProcessWindowStation);
    let (user, two) = (services::NtUserSetWindowStationUser, services::NtUserCallTwoParam);
    let register = abi::user::TWOPARAM_ROUTINE_REGISTERLOGONPROCESS;
    let any = MAXIMUM_ALLOWED;
    call(&mut code, create, &[v(OA), v(any), v(0), v(0), v(0), v(0), v(0)]); // 0
    call(&mut code, create, &[v(OA), v(any), v(0), v(0), v(0), v(0), v(0)]); // 1
    call(&mut code, open, &[v(OA), v(any)]); // 2
    call(&mut code, get, &[]); // 3
    call(&mut code, set, &[m(result(0))]); // 4
    call(&mut code, get, &[]); // 5
    call(&mut code, close, &[m(result(0))]); // 6
    call(&mut code, close, &[m(result(1))]); // 7
    call(&mut code, close, &[m(result(1))]); // 8
    call(&mut code, user, &[m(result(0)), v(LUID), v(SID), v(12)]); // 9
    code.bytes(&[0x64, 0xA1, 0x20, 0, 0, 0]).store_eax(PID); // mov eax, fs:[0x20]
    call(&mut code, two, &[m(PID), v(1), v(register)]); // 10
    call(&mut code, user, &[m(result(0)), v(LUID), v(SID), v(12)]); // 11
    call(&mut code, user, &[m(result(2)), v(LUID), v(SID), v(100)]); // 12
    call(&mut code, two, &[m(PID), v(0), v(register)]); // 13
    call(&mut code, set, &[v(0)]); // 14
    call(&mut code, get, &[]); // 15
    call(&mut code, two, &[m(PID), v(1), v(register)]); // 16
    call(&mut code, create, &[v(OA), v(any), v(0), v(0), v(0), v(0), v(0)]); // 17
    call(&mut code, two, &[m(PID), v(0), v(register)]); // 18
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "winsta.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the window station test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let (r, e) = (|i: u32| read(result(i)), |i: u32| read(error(i)));

    let (first, again, opened) = (r(0), r(1), r(2));
    assert!(
        first != 0 && again != 0 && opened != 0,
        "created, created again, opened: {first:#x} {again:#x} {opened:#x}"
    );
    assert!(first != again && again != opened, "three handles");
    let station = |handle: u32| {
        process
            .handle_table
            .reference_as::<WindowStation>(ob::Handle(handle), &WINDOW_STATION_TYPE, ob::AccessMask::NONE)
            .expect("a window station")
    };
    let object = station(first);
    assert!(Arc::ptr_eq(&object, &station(opened)), "the same station");
    assert!(object.no_io(), "not the interactive station: its creator is not the logon process");
    assert_eq!((r(3), r(4), r(5)), (0, 1, first), "the process's station, before and after");
    assert_eq!((r(6), e(6)), (0, ERROR_BUSY), "the process's station is not closed");
    assert_eq!((r(7), r(8), e(8)), (1, 0, ERROR_INVALID_HANDLE), "another handle closed once");
    assert_eq!((r(9), e(9)), (0, ERROR_ACCESS_DENIED), "NtUserSetWindowStationUser: the logon process only");
    assert_eq!((r(10), r(11), r(12), e(12)), (1, 1, 0, ERROR_INVALID_PARAMETER), "as the logon process");
    let user = object.user();
    assert_eq!((user.luid.low_part, user.sid.as_deref()), (0x3E7, Some(&SYSTEM_SID[..])), "the station's user");
    assert_eq!((r(13), r(14), r(15)), (1, 1, 0), "unregistered; no station left");
    assert_eq!((r(16), r(18)), (1, 1), "registered again, then not");
    assert!(Arc::ptr_eq(&object, &station(r(17))), "the logon process opens the station");
    assert!(object.no_io(), "an existing station does not become the interactive one");
    assert_eq!(win32k::logon::logon_process(), 0);
    drop(object);

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert!(ob::namespace().open(STATION_NAME, None, None, 0).is_err(), "the station gone with its handles");
    log::info!(
        "[smoke] win32k: window stations from user mode: created, created again and opened (one object, not \
         interactive), the process's station (kept from NtUserCloseWindowStation), NtUserSetWindowStationUser for \
         the logon process only"
    );
}

/// Desktops from user mode (`win32k::desktop`, `sys::desktop`, M5): a GUI
/// process creates a window station, then its `Default` desktop (again:
/// opened, the same object; without OBJ_OPENIF: ERROR_ALREADY_EXISTS) and a
/// `Second` one, opened by its full name; the namespace finds a desktop
/// through its station (its parse procedure). Each has its window: user32
/// finds it through `spwnd` (its WND, its class `#32769`, its handle's
/// entry in the shared section). The thread goes on `Default`:
/// its CLIENTINFO gives the DESKTOPINFO (the heap's server addresses, the
/// name, empty hook lists) and the CLIENTTHREADINFO in the process's read
/// only view of the heap. On `Second`, the old view is gone. The thread's
/// desktop does not close (ERROR_BUSY), other handles do (no startup
/// desktop: until csrss starts, a GUI thread is a csrss thread); SwitchDesktop is refused off the interactive station, and
/// NtUserSetThreadDesktop refuses no desktop (csrss only) and a station's
/// handle. NtUserLoadKeyboardLayoutEx refuses an unknown flag and loads
/// nothing off the interactive station; NtUserGetKeyboardLayoutList counts
/// the loaded layouts.
fn desktop_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_INVALID, STATUS_WAIT_0};
    use abi::services;
    use abi::teb32::Teb32;
    use abi::user::{ClientInfo32, DeskInfoHead32};
    use abi::winerror::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BUSY, ERROR_INVALID_HANDLE};
    use alloc::sync::Arc;
    use core::mem::{offset_of, size_of};
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use mm::vad::PageProtect;
    use pe::builder::Pe32Builder;
    use win32k::desktop::{Desktop, DESKTOP_TYPE};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const RESULT: u32 = DATA; // 24 results
    const ERROR: u32 = DATA + 0x60; // 24 last errors
    const STATION_OA: u32 = DATA + 0xC0;
    const DEFAULT_OA: u32 = DATA + 0xD8; // relative to the station
    const SECOND_OA: u32 = DATA + 0xF0;
    const FULL_OA: u32 = DATA + 0x108; // the full name of `Second`
    const STATION_US: u32 = DATA + 0x120;
    const DEFAULT_US: u32 = DATA + 0x128;
    const SECOND_US: u32 = DATA + 0x130;
    const FULL_US: u32 = DATA + 0x138;
    const STATION_NAME_AT: u32 = DATA + 0x140;
    const DEFAULT_NAME_AT: u32 = DATA + 0x180;
    const SECOND_NAME_AT: u32 = DATA + 0x190;
    const FULL_NAME_AT: u32 = DATA + 0x1A0;
    const KLID_US: u32 = DATA + 0x200; // "00000409"
    const KLID_AT: u32 = DATA + 0x208;
    const LIST: u32 = DATA + 0x220; // 4 HKLs
    const OWN_TID: u32 = DATA + 0x240;
    const MSG_BUFFER: u32 = DATA + 0x260; // a MSG
    const CTI_FIRST: u32 = DATA + 0x2F0; // pClientThreadInfo after the first NtUserSetThreadDesktop
    const CTI_AGAIN: u32 = DATA + 0x2F4; // and after the same desktop again
    const DONE: u32 = DATA + 0x2FC;
    const STATION_NAME: &str = "\\BaseNamedObjects\\MinoDeskSta";
    const FULL_NAME: &str = "\\BaseNamedObjects\\MinoDeskSta\\Second";
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const OPENIF: u32 = 0x80 | 0x40; // OBJ_OPENIF | OBJ_CASE_INSENSITIVE

    let mut data = alloc::vec![0u8; 0x300];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    let mut name = |oa: u32, us: u32, at: u32, text: &str, root_field: u32, attributes: u32| {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        put(at, &units);
        let length = (units.len() as u16).to_le_bytes();
        put(us, &[length[0], length[1], length[0], length[1]]);
        put(us + 4, &at.to_le_bytes());
        put(oa, &24u32.to_le_bytes());
        put(oa + 4, &root_field.to_le_bytes()); // RootDirectory: patched by the program
        put(oa + 8, &us.to_le_bytes());
        put(oa + 12, &attributes.to_le_bytes());
    };
    name(STATION_OA, STATION_US, STATION_NAME_AT, STATION_NAME, 0, 0);
    name(DEFAULT_OA, DEFAULT_US, DEFAULT_NAME_AT, "Default", 0, OPENIF);
    name(SECOND_OA, SECOND_US, SECOND_NAME_AT, "Second", 0, OPENIF);
    name(FULL_OA, FULL_US, FULL_NAME_AT, FULL_NAME, 0, 0x40);
    let klid: alloc::vec::Vec<u8> = "00000409".encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(KLID_AT, &klid);
    put(KLID_US, &[16, 0, 18, 0]);
    put(KLID_US + 4, &KLID_AT.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let result = |i: u32| RESULT + 4 * i;
    let error = |i: u32| ERROR + 4 * i;
    let set_last_error = [0x64, 0xC7, 0x05, 0x34, 0, 0, 0, 0, 0, 0, 0];
    let read_last_error = [0x64, 0xA1, 0x34, 0, 0, 0];
    let mut code = Code::new();
    let mut step = 0;
    let mut call = |code: &mut Code, number: u32, arguments: &[Arg]| {
        code.bytes(&set_last_error);
        code.call_args(number, arguments).store_eax(result(step));
        code.bytes(&read_last_error).store_eax(error(step));
        step += 1;
    };
    let any = MAXIMUM_ALLOWED;
    let create = services::NtUserCreateDesktop;
    call(&mut code, services::NtUserCreateWindowStation, &[v(STATION_OA), v(any), v(0), v(0), v(0), v(0), v(0)]); // 0
                                                                                                                  // The station is the root of the desktops' names.
    for oa in [DEFAULT_OA, SECOND_OA] {
        code.word(&[0xA1], result(0)).word(&[0xA3], oa + 4); // mov eax, [station]; mov [oa + 4], eax
    }
    call(&mut code, create, &[v(DEFAULT_OA), v(0), v(0), v(0), v(any)]); // 1
    call(&mut code, create, &[v(DEFAULT_OA), v(0), v(0), v(0), v(any)]); // 2
    code.word(&[0xC7, 0x05], DEFAULT_OA + 12).bytes(&0x40u32.to_le_bytes()); // no OBJ_OPENIF
    call(&mut code, create, &[v(DEFAULT_OA), v(0), v(0), v(0), v(any)]); // 3
    call(&mut code, create, &[v(SECOND_OA), v(0), v(0), v(0), v(any)]); // 4
    call(&mut code, services::NtUserOpenDesktop, &[v(FULL_OA), v(0), v(any)]); // 5
    let (set, close, switch) =
        (services::NtUserSetThreadDesktop, services::NtUserCloseDesktop, services::NtUserSwitchDesktop);
    // A message in the queue before the thread has a desktop: its bits go to
    // each CLIENTTHREADINFO the thread gets.
    code.bytes(&[0x64, 0xA1, 0x24, 0, 0, 0]).store_eax(OWN_TID); // mov eax, fs:[0x24]: ClientId.UniqueThread
    code.call_args(services::NtUserPostThreadMessage, &[m(OWN_TID), v(0x401), v(0), v(0)]);
    call(&mut code, set, &[m(result(1))]); // 6
    code.bytes(&[0x64, 0xA1, 0x08, 0x07, 0, 0]).store_eax(CTI_FIRST); // mov eax, fs:[0x6CC + 0x3C]
    call(&mut code, set, &[m(result(1))]); // 7: the same desktop again
    code.bytes(&[0x64, 0xA1, 0x08, 0x07, 0, 0]).store_eax(CTI_AGAIN);
    // Wait for the kernel to read the CLIENTINFO: DONE = 1, then 2.
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes());
    code.word(&[0x83, 0x3D], DONE).bytes(&[0x01, 0x74, 0xF7]); // cmp dword [DONE], 1; je back
    call(&mut code, set, &[m(result(4))]); // 8
    call(&mut code, close, &[m(result(4))]); // 9: the thread's
    call(&mut code, close, &[m(result(1))]); // 10: no startup desktop (a csrss thread until csrss starts)
    call(&mut code, close, &[m(result(2))]); // 11
    call(&mut code, switch, &[m(result(5))]); // 12
    call(&mut code, set, &[v(0)]); // 13
    call(&mut code, set, &[m(result(0))]); // 14
                                           // Keyboard layouts: an unknown flag; no window station, so no input.
    let (load, list) = (services::NtUserLoadKeyboardLayoutEx, services::NtUserGetKeyboardLayoutList);
    let us = 0x0409_0409;
    call(&mut code, load, &[v(0), v(0), v(0), v(0), v(KLID_US), v(us), v(0x8000_0000)]); // 15
    call(&mut code, load, &[v(0), v(0), v(0), v(0), v(KLID_US), v(us), v(abi::user::KLF_ACTIVATE)]); // 16
    call(&mut code, list, &[v(0), v(0)]); // 17
    call(&mut code, list, &[v(4), v(LIST)]); // 18
                                             // The message out: the CLIENTTHREADINFO of `Second` is cleared (DONE =
                                             // 3); once the kernel has seen it (4), another one in (5).
    code.call_args(services::NtUserPeekMessage, &[v(MSG_BUFFER), v(0), v(0), v(0), v(1)]);
    code.word(&[0xC7, 0x05], DONE).bytes(&3u32.to_le_bytes());
    code.word(&[0x83, 0x3D], DONE).bytes(&[0x03, 0x74, 0xF7]); // cmp dword [DONE], 3; je back
    code.call_args(services::NtUserPostThreadMessage, &[m(OWN_TID), v(0x402), v(0), v(0)]);
    code.word(&[0xC7, 0x05], DONE).bytes(&5u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x300, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "desktop.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).map(|()| bytes)
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).expect("read the process").try_into().unwrap());
    let wait_for = |value: u32| {
        for waited in 0.. {
            if read(DONE) == value {
                break;
            }
            assert!(waited < 300, "the desktop test program did not reach {value}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    let (r, e) = (|i: u32| read(result(i)), |i: u32| read(error(i)));
    let desktop = |handle: u32| {
        process
            .handle_table
            .reference_as::<Desktop>(ob::Handle(handle), &DESKTOP_TYPE, ob::AccessMask::NONE)
            .expect("a desktop")
    };

    // On `Default`.
    wait_for(1);
    assert!(r(0) != 0 && r(1) != 0 && r(2) != 0 && r(4) != 0 && r(5) != 0, "a station and four desktop handles");
    let (default, second) = (desktop(r(1)), desktop(r(4)));
    assert!(Arc::ptr_eq(&default, &desktop(r(2))), "created again: the same desktop");
    assert_eq!((r(3), e(3)), (0, ERROR_ALREADY_EXISTS), "without OBJ_OPENIF");
    assert!(Arc::ptr_eq(&second, &desktop(r(5))), "opened by its full name");
    assert_eq!((default.name.as_str(), second.name.as_str()), ("Default", "Second"));
    let ns = ob::namespace();
    let found = ns.open(FULL_NAME, None, Some(&DESKTOP_TYPE), 0).expect("the desktop through its station");
    assert!(Arc::ptr_eq(&ob::downcast::<Desktop>(&found).expect("a desktop"), &second));
    let under = alloc::format!("{FULL_NAME}\\Below");
    assert_eq!(ns.open(&under, None, None, 0).err(), Some(STATUS_OBJECT_PATH_INVALID), "nothing under a desktop");
    let missing = alloc::format!("{STATION_NAME}\\Missing");
    assert_eq!(ns.open(&missing, None, None, 0).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!((r(6), r(7)), (1, 1), "NtUserSetThreadDesktop(Default), twice");
    let gui = win32k::process_info(&process).expect("a GUI process");
    let view = gui.desktop_view(&default).expect("a view of the heap");
    let protect = process.with_space(|space| space.query(u64::from(view)).map(|region| region.protect));
    assert_eq!(protect, Ok(Ok(PageProtect::READONLY)), "the desktop heap, read only");
    let client_info = thread.teb() + offset_of!(Teb32, win32_client_info) as u32;
    let field = |at: usize| read(client_info + at as u32);
    let heap = &default.heap;
    assert_eq!(heap.size, win32k::desktop::SMALL_DESKTOP_HEAP_SIZE, "no interactive station");
    assert_eq!(field(offset_of!(ClientInfo32, client_delta)), heap.server_base.wrapping_sub(view), "ulClientDelta");
    let desk_info = field(offset_of!(ClientInfo32, desk_info));
    assert_eq!(desk_info, view + default.desk_info, "pDeskInfo, in the view");
    let cti = field(offset_of!(ClientInfo32, client_thread_info));
    assert!(cti >= view && cti < view + heap.size && cti != desk_info, "pClientThreadInfo, in the view");
    assert_eq!((read(CTI_FIRST), read(CTI_AGAIN)), (cti, cti), "the same desktop again changes nothing");
    let posted = 0x0108; // QS_POSTMESSAGE | QS_ALLPOSTMESSAGE
    assert_eq!(read(cti + 4), posted | posted << 16, "fsChangeBits, fsWakeBits: the message in the queue");
    let info_bytes = read_bytes(desk_info, size_of::<DeskInfoHead32>() + 16).expect("the DESKTOPINFO");
    let word = |at: usize| u32::from_le_bytes(info_bytes[at..at + 4].try_into().unwrap());
    assert_eq!((word(0), word(4)), (heap.server_base, heap.server_base + heap.size), "pvDesktopBase, pvDesktopLimit");
    // The desktop window, as user32 sees it: spwnd, its WND in the view,
    // its class, its handle's entry in the USER shared section.
    let spwnd = word(8);
    assert_eq!(spwnd, heap.server_address(default.window.wnd), "spwnd: the desktop window, a server address");
    let delta = field(offset_of!(ClientInfo32, client_delta));
    let wnd = read_bytes(spwnd.wrapping_sub(delta), size_of::<abi::user::Wnd32>()).expect("the WND, in the view");
    let wnd_word = |at: usize| u32::from_le_bytes(wnd[at..at + 4].try_into().unwrap());
    let handle = wnd_word(0);
    assert_eq!((handle, wnd_word(0x10)), (default.window.handle, spwnd), "head.h, head.pSelf");
    let not_shown = abi::user::WS_POPUP | abi::user::WS_CLIPCHILDREN;
    assert_eq!((wnd_word(0x20), wnd_word(0x28)), (not_shown, abi::user::FNID_DESKTOP), "style (hidden), fnid");
    assert_ne!(wnd_word(0x14) & abi::user::WNDS_SERVERSIDEWINDOWPROC, 0, "a window procedure in win32k");
    let class = read_bytes(wnd_word(0x64).wrapping_sub(delta), 8).expect("the CLS, in the view");
    assert_eq!(u16::from_le_bytes([class[4], class[5]]), abi::user::WC_DESKTOP, "the class #32769");
    let index = win32k::handles::index(handle).expect("a USER handle");
    let entry_at = gui.shared_view + win32k::shared::HANDLE_ENTRIES + 12 * index;
    let entry = read_bytes(entry_at, 12).expect("the handle's entry, in the shared view");
    assert_eq!(u32::from_le_bytes(entry[0..4].try_into().unwrap()), spwnd, "the entry points to the WND");
    assert_eq!((entry[8], u16::from_le_bytes([entry[10], entry[11]])), (abi::user::TYPE_WINDOW, (handle >> 16) as u16));
    // Shown, then hidden (no size: nothing to paint).
    let style = |desktop: &Desktop| {
        let at = (heap.server_address(desktop.window.wnd).wrapping_sub(delta)) + 0x20;
        read(at)
    };
    {
        let _user = win32k::user_lock::enter();
        win32k::window::show_desktop_window(&default, 0, 0);
        assert_eq!(style(&default), not_shown | abi::user::WS_VISIBLE, "shown");
        win32k::window::hide_desktop_window(&default);
        assert_eq!(style(&default), not_shown, "hidden");
    }
    let head = gui.shared_view + win32k::shared::HANDLE_TABLE;
    assert!(read(head + 8) > index, "nb_handles covers the entry (user32 checks it)");
    let window_entry = win32k::shared::HANDLE_ENTRIES + 12 * index;
    let first_hook = heap.server_base + default.desk_info + 0x10;
    assert_eq!((word(0x10), word(0x14)), (first_hook, first_hook), "an empty hook list");
    let units: alloc::vec::Vec<u16> =
        info_bytes[0xAC..0xBC].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    assert_eq!(&units[..8], &[68, 101, 102, 97, 117, 108, 116, 0], "szDesktopName: Default");
    process.write_memory(u64::from(DONE), &2u32.to_le_bytes()).expect("let the program go on");

    // On `Second`, and the refusals.
    wait_for(3);
    assert_eq!(r(8), 1, "NtUserSetThreadDesktop(Second)");
    assert!(gui.desktop_view(&default).is_none() && gui.desktop_view(&second).is_some(), "one view, of Second");
    let second_cti = field(offset_of!(ClientInfo32, client_thread_info));
    assert_eq!(read(second_cti + 4), 0, "the message out: no bits left in the new CLIENTTHREADINFO");
    process.write_memory(u64::from(DONE), &4u32.to_le_bytes()).expect("let the program post again");
    wait_for(5);
    assert_eq!(read(second_cti + 4), posted | posted << 16, "posted on a desktop: the bits in its CLIENTTHREADINFO");
    assert_eq!((r(9), e(9)), (0, ERROR_BUSY), "the thread's desktop");
    assert!(gui.startup_desktop().is_none(), "a csrss thread, csrss not started: no startup desktop");
    assert_eq!((r(10), r(11)), (1, 1), "other handles close");
    assert_eq!((r(12), e(12)), (0, ERROR_ACCESS_DENIED), "SwitchDesktop off the interactive station");
    assert_eq!((r(13), e(13)), (0, ERROR_ACCESS_DENIED), "no desktop: csrss only");
    assert_eq!((r(14), e(14)), (0, ERROR_INVALID_HANDLE), "a station is no desktop");
    assert_eq!((r(15), e(15)), (0, abi::winerror::ERROR_INVALID_FLAGS), "NtUserLoadKeyboardLayoutEx: a bad flag");
    assert_eq!((r(16), e(16)), (0, 0), "no layout off the interactive station, and nothing read");
    let loaded = win32k::keyboard::layouts();
    assert!(!loaded.contains(&0x0409_0409), "nothing loaded");
    assert_eq!((r(17), r(18)), (loaded.len() as u32, loaded.len().min(4) as u32), "NtUserGetKeyboardLayoutList");
    drop((default, second, found, gui));

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((thread, process));
    ps::wait_for_reaper();
    assert!(ns.open(STATION_NAME, None, None, 0).is_err(), "the station gone with its handles");
    let mut entry = [0u8; 12];
    let section = win32k::shared::section().expect("the USER shared section");
    section.read_kernel(u64::from(window_entry), &mut entry).expect("read the shared section");
    assert_eq!(entry[8], 0, "the desktop window's handle freed with its desktop");
    log::info!(
        "[smoke] win32k: desktops from user mode: created on their station (again: opened), found through it, \
         NtUserSetThreadDesktop (DESKTOPINFO and CLIENTTHREADINFO in a read-only view of the heap), the thread's \
         desktop kept from NtUserCloseDesktop, SwitchDesktop off the interactive station refused; no keyboard \
         layout off it"
    );
}

/// Message queues from user mode (`win32k::queue`, `sys::message`, M5): a
/// GUI thread finds its queue empty, posts to itself (by its TID and
/// without a window), sees the queue's status (changed, then not), is
/// refused a message with a pointer (ERROR_MESSAGE_SYNC_ONLY), a TID of no
/// thread and a window (not yet); it peeks at the second message (left),
/// gets both in order, then WM_QUIT (FALSE) after PostQuitMessage, once;
/// PeekMessage refuses a bad flag, GetMessage a range past WM_MAXIMUM.
/// Then it waits in GetMessage until a second thread posts to it.
fn message_queue_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_WAIT_0};
    use abi::services;
    use abi::user::{ONEPARAM_ROUTINE_GETQUEUESTATUS, ONEPARAM_ROUTINE_POSTQUITMESSAGE};
    use abi::winerror::{
        ERROR_INVALID_FLAGS, ERROR_INVALID_PARAMETER, ERROR_INVALID_WINDOW_HANDLE, ERROR_MESSAGE_SYNC_ONLY,
    };
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const POSTER: u32 = IMAGE_BASE + 0x1800;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const RESULT: u32 = DATA; // 24 results
    const ERROR: u32 = DATA + 0x60; // 24 last errors
    const MSGS: u32 = DATA + 0xC0; // 7 MSG of 28 bytes, 0x20 apart
    const DELAY: u32 = DATA + 0x1E0; // -100 ms
    const MAIN_TID: u32 = DATA + 0x1F0;
    const OWN_TID: u32 = DATA + 0x1F4;
    const DONE: u32 = DATA + 0x1FC;
    const WM_USER: u32 = 0x400;

    let mut data = alloc::vec![0u8; 0x200];
    data[(DELAY - DATA) as usize..][..8].copy_from_slice(&(-100 * MS).to_le_bytes());
    let (v, m) = (Arg::Value, Arg::Memory);
    let result = |i: u32| RESULT + 4 * i;
    let error = |i: u32| ERROR + 4 * i;
    let msg = |i: u32| MSGS + 0x20 * i;
    let set_last_error = [0x64, 0xC7, 0x05, 0x34, 0, 0, 0, 0, 0, 0, 0];
    let read_last_error = [0x64, 0xA1, 0x34, 0, 0, 0];
    let mut code = Code::new();
    let mut step = 0;
    let mut call = |code: &mut Code, number: u32, arguments: &[Arg]| {
        code.bytes(&set_last_error);
        code.call_args(number, arguments).store_eax(result(step));
        code.bytes(&read_last_error).store_eax(error(step));
        step += 1;
    };
    let (peek, get, post, post_thread, one) = (
        services::NtUserPeekMessage,
        services::NtUserGetMessage,
        services::NtUserPostMessage,
        services::NtUserPostThreadMessage,
        services::NtUserCallOneParam,
    );
    let (status, quit) = (ONEPARAM_ROUTINE_GETQUEUESTATUS, ONEPARAM_ROUTINE_POSTQUITMESSAGE);
    code.bytes(&[0x64, 0xA1, 0x24, 0, 0, 0]).store_eax(OWN_TID); // mov eax, fs:[0x24]: ClientId.UniqueThread
    call(&mut code, peek, &[v(msg(0)), v(0), v(0), v(0), v(1)]); // 0
    call(&mut code, one, &[v(0x04FF), v(status)]); // 1
    call(&mut code, post_thread, &[m(OWN_TID), v(WM_USER + 1), v(11), v(22)]); // 2
    call(&mut code, one, &[v(0x04FF), v(status)]); // 3
    call(&mut code, one, &[v(0x04FF), v(status)]); // 4
    call(&mut code, post, &[v(0), v(WM_USER + 2), v(33), v(44)]); // 5
    call(&mut code, post_thread, &[m(OWN_TID), v(0x0001), v(0), v(0)]); // 6: WM_CREATE
    call(&mut code, post_thread, &[v(0x7FF0), v(WM_USER + 1), v(0), v(0)]); // 7
    call(&mut code, post, &[v(0x0002_0020), v(WM_USER + 1), v(0), v(0)]); // 8
    call(&mut code, peek, &[v(msg(0)), v(0), v(WM_USER + 2), v(WM_USER + 2), v(0)]); // 9
    call(&mut code, get, &[v(msg(1)), v(0), v(0), v(0)]); // 10
    call(&mut code, get, &[v(msg(2)), v(0), v(0), v(0)]); // 11
    call(&mut code, one, &[v(7), v(quit)]); // 12
    call(&mut code, get, &[v(msg(3)), v(0), v(0), v(0)]); // 13
    call(&mut code, peek, &[v(msg(4)), v(0), v(0), v(0), v(1)]); // 14
    call(&mut code, peek, &[v(msg(4)), v(0), v(0), v(0), v(4)]); // 15
    call(&mut code, get, &[v(msg(4)), v(0), v(0), v(0x2_0000)]); // 16
    call(&mut code, get, &[v(msg(5)), v(0), v(0), v(0)]); // 17: waits for the poster
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    // The poster: waits 100 ms, then posts to the main thread.
    let mut poster = Code::new();
    poster.call_args(services::NtDelayExecution, &[v(0), v(DELAY)]);
    poster.call_args(post_thread, &[m(MAIN_TID), v(WM_USER + 3), v(55), v(66)]);
    poster.bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x1000];
    assert!(code.0.len() <= 0x800, "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    text[0x800..0x800 + poster.0.len()].copy_from_slice(&poster.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x1000, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "queue.exe", false).expect("a process");
    let new_stack = || ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let main = ps::create_thread(&process, IMAGE_BASE + 0x1000, &new_stack()).expect("a thread");
    process.write_memory(u64::from(MAIN_TID), &main.tid().to_le_bytes()).expect("the main thread's TID");
    ps::create_thread(&process, POSTER, &new_stack()).expect("the poster");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).try_into().unwrap());
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the message queue test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let (r, e) = (|i: u32| read(result(i)), |i: u32| read(error(i)));
    // MSG: hwnd, message, wParam, lParam, time.
    let message = |i: u32| {
        let bytes = read_bytes(msg(i), 20);
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        (word(0), word(4), word(8), word(12), word(16))
    };

    assert_eq!((r(0), r(1)), (0, 0), "an empty queue");
    assert_eq!(r(2), 1, "posted to itself, by its TID");
    assert_eq!((r(3), r(4)), (0x0008_0008, 0x0008_0000), "GetQueueStatus: changed and present, then present");
    assert_eq!(r(5), 1, "posted without a window: to itself");
    assert_eq!((r(6), e(6)), (0, ERROR_MESSAGE_SYNC_ONLY), "a message with a pointer");
    assert_eq!((r(7), e(7)), (0, ERROR_INVALID_PARAMETER), "a TID of no thread");
    assert_eq!((r(8), e(8)), (0, ERROR_INVALID_WINDOW_HANDLE), "to a window: not yet");
    let (_, second, w, l, _) = message(0);
    assert_eq!((r(9), second, w, l), (1, WM_USER + 2, 33, 44), "peeked at by its range, left");
    let (hwnd, first, w, l, time) = message(1);
    assert_eq!((r(10), hwnd, first, w, l), (1, 0, WM_USER + 1, 11, 22), "got first");
    assert!(time != 0, "dated");
    assert_eq!((r(11), message(2).1), (1, WM_USER + 2), "then the second");
    let (_, quit_message, code_of_quit, _, _) = message(3);
    assert_eq!((r(12), r(13), quit_message, code_of_quit), (1, 0, 0x12, 7), "WM_QUIT: FALSE, its code");
    assert_eq!(r(14), 0, "WM_QUIT once");
    assert_eq!((r(15), e(15)), (0, ERROR_INVALID_FLAGS), "PeekMessage: a bad flag");
    assert_eq!((r(16), e(16)), (0, ERROR_INVALID_PARAMETER), "GetMessage: past WM_MAXIMUM");
    let (_, waited_for, w, l, _) = message(5);
    assert_eq!((r(17), waited_for, w, l), (1, WM_USER + 3, 55, 66), "waited for the other thread's message");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((main, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] win32k: message queues from user mode: PostThreadMessage, PostMessage without a window, \
         GetQueueStatus, PeekMessage with a range, GetMessage in order, WM_QUIT once, refusals, a wait woken by \
         another thread"
    );
}

/// LPC connections from user mode (`lpc`, `sys::port`, M5), as csrss and
/// smss use them, in one process: a server thread creates a named port and
/// listens, passing by a datagram from the kernel; a client thread is refused for a server SID that is not the
/// server's, then refused by the server; it connects again with a section of
/// its own and more connection data than the port takes, which the server
/// accepts (rewriting the connection data, its port's handle as context)
/// and completes. Both see the section, at their own addresses,
/// and what the client writes there the server reads. The client sends a
/// request, which arrives with its context, and gets the server's reply
/// (a second reply to it is refused, and a reply to no thread); then a
/// datagram; a request whose data pass its length, past the port's
/// messages, or with a type of the caller's, is refused. The client
/// also opens its process and its thread by their CLIENT_ID (NtOpenProcess,
/// NtOpenThread, and what they refuse), reads the global flags
/// (SystemFlagsInformation), and is refused the hard error port without
/// SeTcbPrivilege.
fn lpc_connection_self_test() {
    use abi::lpc::{LPC_CONNECTION_REQUEST, LPC_DATAGRAM, LPC_REPLY, LPC_REQUEST};
    use abi::ntstatus::{
        NtStatus, STATUS_INVALID_CID, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_MIX,
        STATUS_INVALID_PORT_HANDLE, STATUS_PORT_CONNECTION_REFUSED, STATUS_PORT_MESSAGE_TOO_LONG,
        STATUS_PRIVILEGE_NOT_HELD, STATUS_REPLY_MESSAGE_MISMATCH, STATUS_SERVER_SID_MISMATCH, STATUS_SUCCESS,
        STATUS_WAIT_0,
    };
    use abi::process::NT_CURRENT_PROCESS;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 31 statuses
    const PORT: u32 = DATA + 0x80;
    const SERVER: u32 = DATA + 0x84;
    const CLIENT: u32 = DATA + 0x88;
    const SECTION: u32 = DATA + 0x90;
    const MAX_LENGTH: u32 = DATA + 0x94;
    const INFO_LENGTH: u32 = DATA + 0x98;
    const CONTEXT: u32 = DATA + 0x9C;
    const CONTEXT2: u32 = DATA + 0xA0;
    const SEEN: u32 = DATA + 0xA4;
    const OPENED_PROCESS: u32 = DATA + 0xA8;
    const OPENED_THREAD: u32 = DATA + 0xAC;
    const FLAGS: u32 = DATA + 0xB0;
    const TOKEN: u32 = DATA + 0xB4;
    const SERVER_READY: u32 = DATA + 0xB8;
    const DONE_SERVER: u32 = DATA + 0xBC;
    const DONE_CLIENT: u32 = DATA + 0xC0;
    const REFUSED_HANDLE: u32 = DATA + 0xC4;
    const CID: u32 = DATA + 0xC8; // 8 bytes
    const SIZE: u32 = DATA + 0xD0; // a LARGE_INTEGER
    const INFO: u32 = DATA + 0xD8; // 8 bytes
    const VIEW: u32 = DATA + 0xE0; // a PORT_VIEW
    const REMOTE_VIEW: u32 = DATA + 0x100; // a REMOTE_PORT_VIEW
    const QOS: u32 = DATA + 0x110;
    const SID_SYSTEM: u32 = DATA + 0x120; // S-1-5-18
    const SID_ADMINS: u32 = DATA + 0x130; // S-1-5-32-544
    const OA: u32 = DATA + 0x140;
    const OA_EMPTY: u32 = DATA + 0x160;
    const US: u32 = DATA + 0x180;
    const NAME: u32 = DATA + 0x188;
    const BAD_CID: u32 = DATA + 0x1B0;
    const OTHER: u32 = DATA + 0x1B8;
    const CONNECTION_CONTEXT: u32 = DATA + 0x1C0;
    const BAD_CID2: u32 = DATA + 0x1C8; // System and the client's TID
    const KINDED: u32 = DATA + 0x7C0; // a message with a type
    const NO_THREAD: u32 = DATA + 0x7E0; // a reply to a TID of no thread
    const CONNECTION: u32 = DATA + 0x200; // the messages, 0x100 each
    const CONNECTION2: u32 = DATA + 0x300;
    const REQUEST: u32 = DATA + 0x400;
    const DATAGRAM: u32 = DATA + 0x500;
    const SENT: u32 = DATA + 0x600;
    const REPLY: u32 = DATA + 0x640;
    const BAD: u32 = DATA + 0x740;
    const LONG: u32 = DATA + 0x760;
    const SENT_DATAGRAM: u32 = DATA + 0x780;
    const PORT_NAME: &str = "\\MinoLpcPort";
    const SENTINEL: u32 = 0xAAAA_AAAA;

    let header = |data: u16, total: u16| {
        let mut bytes = [0u8; 0x18];
        bytes[..2].copy_from_slice(&data.to_le_bytes());
        bytes[2..4].copy_from_slice(&total.to_le_bytes());
        bytes
    };
    let mut data = alloc::vec![0u8; 0x800];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    put(SENT, &header(8, 0x20));
    put(SENT + 0x18, b"QUESTION");
    put(SENT_DATAGRAM, &header(4, 0x1C));
    put(SENT_DATAGRAM + 0x18, b"DGRM");
    put(BAD, &header(0x200, 0x20));
    put(LONG, &header(0xF0, 0x108));
    put(INFO_LENGTH, &8u32.to_le_bytes());
    put(INFO, b"INFOXXXX");
    put(SIZE, &0x2000u32.to_le_bytes());
    put(VIEW, &24u32.to_le_bytes());
    put(VIEW + 0x0C, &0x2000u32.to_le_bytes());
    put(REMOTE_VIEW, &12u32.to_le_bytes());
    put(QOS, &[12, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    put(SID_SYSTEM, &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    put(SID_ADMINS, &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]);
    let units: alloc::vec::Vec<u8> = PORT_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());
    put(OA_EMPTY, &24u32.to_le_bytes());
    put(BAD_CID + 4, &0xFFFCu32.to_le_bytes());
    put(FLAGS, &SENTINEL.to_le_bytes());
    put(CONNECTION_CONTEXT, &SENTINEL.to_le_bytes());
    put(BAD_CID2, &4u32.to_le_bytes());
    let mut kinded = header(4, 0x1C);
    kinded[4] = LPC_DATAGRAM as u8;
    put(KINDED, &kinded);
    let mut no_thread = header(0, 0x18);
    no_thread[0x0C..0x10].copy_from_slice(&0xFFFCu32.to_le_bytes());
    no_thread[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
    put(NO_THREAD, &no_thread);

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (accept, complete) = (services::NtAcceptConnectPort, services::NtCompleteConnectPort);
    let (receive, reply) = (services::NtReplyWaitReceivePort, services::NtReplyPort);
    // The server.
    let mut server = Code::new();
    // Connection data of 4 bytes at most.
    server.call_args(services::NtCreatePort, &[v(PORT), v(OA), v(4), v(0x100), v(0)]).store_eax(status(0));
    server.word(&[0xC7, 0x05], SERVER_READY).bytes(&1u32.to_le_bytes());
    server.call_args(services::NtListenPort, &[m(PORT), v(CONNECTION)]).store_eax(status(1));
    server.call_args(accept, &[v(REFUSED_HANDLE), v(0), v(CONNECTION), v(0), v(0), v(0)]).store_eax(status(2));
    server.call_args(receive, &[m(PORT), v(CONNECTION_CONTEXT), v(0), v(CONNECTION2)]).store_eax(status(3));
    server.word(&[0xC6, 0x05], CONNECTION2 + 0x18).bytes(b"S"); // the data, rewritten
                                                                // No context: the server port's handle becomes it.
    server.call_args(accept, &[v(SERVER), v(0), v(CONNECTION2), v(1), v(0), v(REMOTE_VIEW)]).store_eax(status(4));
    server.call_args(complete, &[m(SERVER)]).store_eax(status(5));
    server.call_args(complete, &[m(PORT)]).store_eax(status(6));
    server.call_args(receive, &[m(PORT), v(CONTEXT), v(0), v(REQUEST)]).store_eax(status(7));
    server.word(&[0xA1], REMOTE_VIEW + 8); // mov eax, [ViewBase]
    server.bytes(&[0x8B, 0x08]); // mov ecx, [eax]
    server.word(&[0x89, 0x0D], SEEN); // mov [SEEN], ecx
    server.word(&[0xC6, 0x05], REQUEST + 0x18).bytes(b"R");
    server.call_args(reply, &[m(PORT), v(REQUEST)]).store_eax(status(8));
    server.call_args(reply, &[m(PORT), v(REQUEST)]).store_eax(status(9));
    server.call_args(reply, &[m(PORT), v(NO_THREAD)]).store_eax(status(28));
    server.call_args(receive, &[m(SERVER), v(CONTEXT2), v(0), v(DATAGRAM)]).store_eax(status(10));
    server.word(&[0xC7, 0x05], DONE_SERVER).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    // The client.
    let (connect, secure) = (services::NtConnectPort, services::NtSecureConnectPort);
    let request = services::NtRequestWaitReplyPort;
    let open_process = services::NtOpenProcess;
    let mut client = Code::new();
    client.bytes(&[0x64, 0xA1, 0x20, 0, 0, 0]).store_eax(CID); // mov eax, fs:[0x20]: its PID
    client.bytes(&[0x64, 0xA1, 0x24, 0, 0, 0]).store_eax(CID + 4); // its TID
    client.word(&[0xA1], CID).store_eax(BAD_CID);
    client.bytes(&[0x64, 0xA1, 0x24, 0, 0, 0]).store_eax(BAD_CID2 + 4);
    client
        .call_args(secure, &[v(CLIENT), v(US), v(QOS), v(0), v(SID_ADMINS), v(0), v(0), v(0), v(0)])
        .store_eax(status(11));
    client
        .call_args(connect, &[v(CLIENT), v(US), v(QOS), v(0), v(0), v(MAX_LENGTH), v(INFO), v(INFO_LENGTH)])
        .store_eax(status(12));
    client
        .call_args(services::NtCreateSection, &[v(SECTION), v(0x000F_001F), v(0), v(SIZE), v(4), v(0x0800_0000), v(0)])
        .store_eax(status(13));
    client.word(&[0xA1], SECTION).store_eax(VIEW + 4);
    let arguments = [v(CLIENT), v(US), v(QOS), v(VIEW), v(SID_SYSTEM), v(0), v(MAX_LENGTH), v(INFO), v(INFO_LENGTH)];
    client.call_args(secure, &arguments).store_eax(status(14));
    client.word(&[0xA1], VIEW + 0x10); // mov eax, [ViewBase]
    client.bytes(&[0xC7, 0x00]).bytes(&0x1234_5678u32.to_le_bytes()); // mov dword [eax], ...
    client.call_args(request, &[m(CLIENT), v(SENT), v(REPLY)]).store_eax(status(15));
    client.call_args(services::NtRequestPort, &[m(CLIENT), v(SENT_DATAGRAM)]).store_eax(status(16));
    client.call_args(request, &[m(CLIENT), v(BAD), v(REPLY + 0x80)]).store_eax(status(17));
    client.call_args(request, &[m(CLIENT), v(LONG), v(REPLY + 0x80)]).store_eax(status(18));
    client.call_args(request, &[m(CLIENT), v(KINDED), v(REPLY + 0x80)]).store_eax(status(29));
    client.call_args(open_process, &[v(OPENED_PROCESS), v(0x400), v(OA_EMPTY), v(CID)]).store_eax(status(19));
    client.call_args(services::NtOpenThread, &[v(OPENED_THREAD), v(0x40), v(OA_EMPTY), v(CID)]).store_eax(status(20));
    client.call_args(open_process, &[v(OTHER), v(0x400), v(OA), v(CID)]).store_eax(status(21));
    client.call_args(open_process, &[v(OTHER), v(0x400), v(OA_EMPTY), v(0)]).store_eax(status(22));
    client.call_args(open_process, &[v(OTHER), v(0x400), v(OA_EMPTY), v(BAD_CID)]).store_eax(status(23));
    client.call_args(open_process, &[v(OTHER), v(0x400), v(OA_EMPTY), v(BAD_CID2)]).store_eax(status(30));
    client.call_args(services::NtQuerySystemInformation, &[v(9), v(FLAGS), v(4), v(0)]).store_eax(status(24));
    // Every privilege disabled: no hard error port.
    client.call_args(services::NtOpenProcessToken, &[v(NT_CURRENT_PROCESS), v(0x28), v(TOKEN)]).store_eax(status(25));
    client
        .call_args(services::NtAdjustPrivilegesToken, &[m(TOKEN), v(1), v(0), v(0), v(0), v(0)])
        .store_eax(status(26));
    client.call_args(services::NtSetDefaultHardErrorPort, &[m(PORT)]).store_eax(status(27));
    client.word(&[0xC7, 0x05], DONE_CLIENT).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x1000];
    assert!(server.0.len() <= 0x800 && client.0.len() <= 0x800, "the test program outgrew its slots");
    text[..server.0.len()].copy_from_slice(&server.0);
    text[0x800..0x800 + client.0.len()].copy_from_slice(&client.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x1000, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x800, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "lpc.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("the server thread");
    let read_bytes = |addr: u32, length: usize| {
        let mut bytes = alloc::vec![0u8; length];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        bytes
    };
    let read = |addr: u32| u32::from_le_bytes(read_bytes(addr, 4).try_into().unwrap());
    let wait_for = |addr: u32, what: &str| {
        for waited in 0.. {
            if read(addr) != 0 {
                break;
            }
            assert!(waited < 300, "the LPC test program did not {what}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    wait_for(SERVER_READY, "create its port");
    // A datagram before any connection request: NtListenPort passes it by.
    let object = ob::namespace().open(PORT_NAME, None, Some(&lpc::PORT_TYPE), 0).expect("the named port");
    ob::downcast::<lpc::Port>(&object).expect("a port").request(b"skip").expect("a datagram");
    drop(object);
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let client_thread = ps::create_thread(&process, IMAGE_BASE + 0x1800, &stack).expect("the client thread");
    wait_for(DONE_SERVER, "serve its client");
    wait_for(DONE_CLIENT, "end as a client");

    let statuses: alloc::vec::Vec<NtStatus> = (0..31).map(|i| NtStatus(read(status(i)))).collect();
    let me = (process.pid(), client_thread.tid());
    // A connection refused, by the server SID, then by the server.
    assert_eq!(statuses[11], STATUS_SERVER_SID_MISMATCH, "the server is not Administrators");
    assert_eq!((statuses[0], statuses[1]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtCreatePort, NtListenPort");
    let message = |at: u32| {
        let bytes = read_bytes(at, 0x18);
        let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        // Lengths, type, client, message ID, view size.
        ((word(0) & 0xFFFF, word(0) >> 16), word(4) & 0xFFFF, (word(8), word(12)), word(16), word(20))
    };
    let (lengths, kind, from, id, _) = message(CONNECTION);
    assert_eq!((lengths, kind, from), ((4, 0x1C), u32::from(LPC_CONNECTION_REQUEST), me), "the request");
    assert!(id != 0);
    assert_eq!(read_bytes(CONNECTION + 0x18, 4), b"INFO", "with its connection data, cut to the port's 4 bytes");
    assert_eq!((statuses[2], read(REFUSED_HANDLE)), (STATUS_SUCCESS, 0), "refused: no port");
    assert_eq!(statuses[12], STATUS_PORT_CONNECTION_REFUSED);
    // Accepted, with the client's section.
    let (_, kind, _, _, view_size) = message(CONNECTION2);
    assert_eq!((statuses[3], kind, view_size), (STATUS_SUCCESS, u32::from(LPC_CONNECTION_REQUEST), 0x2000));
    assert_eq!(read(CONNECTION_CONTEXT), 0, "no context for a connection request");
    assert_eq!(statuses[13], STATUS_SUCCESS, "the client's section");
    assert_eq!((statuses[4], statuses[5]), (STATUS_SUCCESS, STATUS_SUCCESS), "accepted, then completed");
    assert_eq!(statuses[6], STATUS_INVALID_PORT_HANDLE, "a connection port completes nothing");
    assert!(read(SERVER) != 0 && read(CLIENT) != 0, "a port on each side");
    assert_eq!((statuses[14], read(MAX_LENGTH)), (STATUS_SUCCESS, 0x100), "connected");
    assert_eq!((read_bytes(INFO, 8), read(INFO_LENGTH)), (b"SNFOXXXX".to_vec(), 4), "the data, as the server left it");
    let (server_view, client_view) = (read(REMOTE_VIEW + 8), read(VIEW + 0x10));
    assert_eq!((read(REMOTE_VIEW + 4), read(VIEW + 0x0C)), (0x2000, 0x2000), "the view sizes");
    assert!(server_view != 0 && client_view != 0, "a view on each side");
    assert_eq!(read(VIEW + 0x14), server_view, "the client knows where the server sees it");
    assert_eq!(read(SEEN), 0x1234_5678, "what the client wrote in its view, the server read in its own");
    // A request and its reply.
    let (lengths, kind, from, request_id, _) = message(REQUEST);
    assert_eq!((statuses[7], lengths, kind, from), (STATUS_SUCCESS, (8, 0x20), u32::from(LPC_REQUEST), me));
    // The server rewrote its first byte to reply.
    let server_handle = read(SERVER);
    assert_eq!(
        (read_bytes(REQUEST + 0x19, 7), read(CONTEXT)),
        (b"UESTION".to_vec(), server_handle),
        "with its context"
    );
    assert_eq!((statuses[8], statuses[9]), (STATUS_SUCCESS, STATUS_REPLY_MESSAGE_MISMATCH), "replied once");
    assert_eq!(statuses[28], STATUS_INVALID_CID, "a reply to no thread");
    let (lengths, kind, _, reply_id, _) = message(REPLY);
    assert_eq!((statuses[15], lengths, kind, reply_id), (STATUS_SUCCESS, (8, 0x20), u32::from(LPC_REPLY), request_id));
    assert_eq!(read_bytes(REPLY + 0x18, 8), b"RUESTION", "the server's reply");
    // A datagram, received by the server's communication port.
    let (lengths, kind, _, _, _) = message(DATAGRAM);
    assert_eq!(
        (statuses[16], statuses[10], lengths, kind),
        (STATUS_SUCCESS, STATUS_SUCCESS, (4, 0x1C), u32::from(LPC_DATAGRAM))
    );
    assert_eq!((read_bytes(DATAGRAM + 0x18, 4), read(CONTEXT2)), (b"DGRM".to_vec(), server_handle));
    assert_eq!((statuses[17], statuses[18]), (STATUS_INVALID_PARAMETER, STATUS_PORT_MESSAGE_TOO_LONG), "refused");
    assert_eq!(statuses[29], STATUS_INVALID_PARAMETER, "a message whose type the caller chose");
    // NtOpenProcess, NtOpenThread.
    assert_eq!((statuses[19], statuses[20]), (STATUS_SUCCESS, STATUS_SUCCESS), "opened by its CLIENT_ID");
    let table = &process.handle_table;
    let opened =
        table.reference_as::<ps::EProcess>(ob::Handle(read(OPENED_PROCESS)), &ps::PROCESS_TYPE, ob::AccessMask(0x400));
    assert!(opened.is_ok_and(|opened| Arc::ptr_eq(&opened, &process)), "its own process");
    let opened =
        table.reference_as::<ps::EThread>(ob::Handle(read(OPENED_THREAD)), &ps::THREAD_TYPE, ob::AccessMask(0x40));
    assert!(opened.is_ok_and(|opened| Arc::ptr_eq(&opened, &client_thread)), "its own thread");
    assert_eq!(
        (statuses[21], statuses[22]),
        (STATUS_INVALID_PARAMETER_MIX, STATUS_INVALID_PARAMETER_MIX),
        "a name and a CID, or none"
    );
    assert_eq!(statuses[23], STATUS_INVALID_CID, "no such thread in it");
    assert_eq!(statuses[30], STATUS_INVALID_CID, "its thread is not System's");
    assert_eq!((statuses[24], read(FLAGS)), (STATUS_SUCCESS, 0), "SystemFlagsInformation");
    assert_eq!((statuses[25], statuses[26], statuses[27]), (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_PRIVILEGE_NOT_HELD));

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop((client_thread, process));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Lpc: a connection from user mode: NtListenPort, NtSecureConnectPort (server SID, the client's \
         section), NtAcceptConnectPort (refused, then accepted), NtCompleteConnectPort, NtRequestWaitReplyPort, \
         NtReplyPort, NtRequestPort; Ps: NtOpenProcess, NtOpenThread"
    );
}

/// Keyed events from user mode (`ex::keyed_event`, `sys::event`, M5), as
/// ntdll's critical sections and condition variables use them: one created,
/// non-zero flags refused; a wait and a release that time out with nobody to
/// meet; an odd key refused; the global keyed event opened by its name for
/// waiting only, so a release through it is refused; a null handle for the
/// global one. Then two threads of one process meet, in both orders: thread A
/// waits on a key before thread B releases it; B releases a second key before
/// A waits on it.
fn keyed_event_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_1, STATUS_SUCCESS,
        STATUS_TIMEOUT, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const KEYED: u32 = DATA + 0x40;
    const OTHER: u32 = DATA + 0x44;
    const GLOBAL: u32 = DATA + 0x48;
    const ZERO: u32 = DATA + 0x50; // a timeout of 0
    const OA: u32 = DATA + 0x60;
    const US: u32 = DATA + 0x78;
    const NAME: u32 = DATA + 0x80;
    const READY: u32 = DATA + 0x1E8;
    const WAITED: u32 = DATA + 0x1EC;
    const WAITED2: u32 = DATA + 0x1F0;
    const RELEASED: u32 = DATA + 0x1F4;
    const RELEASED2: u32 = DATA + 0x1F8;
    const DONE_A: u32 = DATA + 0x1FC;
    const DONE_B: u32 = DATA + 0x1E4;
    const ALL_ACCESS: u32 = 0x000F_0003;
    const KEYEDEVENT_WAIT: u32 = 1;

    let mut data = alloc::vec![0u8; 0x200];
    let mut put = |at: u32, bytes: &[u8]| data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    let units: alloc::vec::Vec<u8> = ex::keyed_event::GLOBAL_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(NAME, &units);
    let length = (units.len() as u16).to_le_bytes();
    put(US, &[length[0], length[1], length[0], length[1]]);
    put(US + 4, &NAME.to_le_bytes());
    put(OA, &24u32.to_le_bytes());
    put(OA + 8, &US.to_le_bytes());

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (wait, release) = (services::NtWaitForKeyedEvent, services::NtReleaseKeyedEvent);
    let mut a = Code::new();
    a.call_args(services::NtCreateKeyedEvent, &[v(KEYED), v(ALL_ACCESS), v(0), v(0)]).store_eax(status(0));
    a.call_args(services::NtCreateKeyedEvent, &[v(OTHER), v(ALL_ACCESS), v(0), v(1)]).store_eax(status(1));
    a.call_args(wait, &[m(KEYED), v(6), v(0), v(ZERO)]).store_eax(status(2));
    a.call_args(release, &[m(KEYED), v(7), v(0), v(ZERO)]).store_eax(status(3));
    a.call_args(release, &[m(KEYED), v(8), v(0), v(ZERO)]).store_eax(status(4));
    a.call_args(services::NtOpenKeyedEvent, &[v(GLOBAL), v(KEYEDEVENT_WAIT), v(OA)]).store_eax(status(5));
    a.call_args(release, &[m(GLOBAL), v(8), v(0), v(ZERO)]).store_eax(status(6));
    a.call_args(wait, &[v(0), v(8), v(0), v(ZERO)]).store_eax(status(7));
    a.word(&[0xC7, 0x05], READY).bytes(&1u32.to_le_bytes());
    a.call_args(wait, &[m(KEYED), v(0x10), v(0), v(0)]).store_eax(WAITED);
    a.call_args(wait, &[m(KEYED), v(0x20), v(0), v(0)]).store_eax(WAITED2);
    a.word(&[0xC7, 0x05], DONE_A).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut b = Code::new();
    b.call_args(release, &[m(KEYED), v(0x10), v(0), v(0)]).store_eax(RELEASED);
    b.call_args(release, &[m(KEYED), v(0x20), v(0), v(0)]).store_eax(RELEASED2);
    b.word(&[0xC7, 0x05], DONE_B).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(a.0.len() <= 0x400 && b.0.len() <= 0x400, "the test program outgrew its slots");
    text[..a.0.len()].copy_from_slice(&a.0);
    text[0x400..0x400 + b.0.len()].copy_from_slice(&b.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "keyed.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("thread A");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let wait_for = |addr: u32, what: &str| {
        for waited in 0.. {
            if read(addr) != 0 {
                break;
            }
            assert!(waited < 300, "the keyed event test program did not {what}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    wait_for(READY, "reach its wait");
    // SAFETY: as above. Thread A has time to block in its wait.
    unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -50 * MS) };
    let keyed = process
        .handle_table
        .reference_as::<ex::KeyedEvent>(ob::Handle(read(KEYED)), &ex::KEYED_EVENT_TYPE, ob::AccessMask::NONE)
        .expect("the keyed event");
    assert_eq!((read(DONE_A), keyed.waiting()), (0, 1), "thread A waits for its partner");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a second stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1400, &stack).expect("thread B");
    wait_for(DONE_A, "meet thread B");
    wait_for(DONE_B, "end thread B");

    let statuses: alloc::vec::Vec<NtStatus> = (0..8).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(statuses[0], STATUS_SUCCESS, "NtCreateKeyedEvent");
    assert_eq!(statuses[1], STATUS_INVALID_PARAMETER, "flags");
    assert_eq!((statuses[2], statuses[4]), (STATUS_TIMEOUT, STATUS_TIMEOUT), "nobody to meet");
    assert_eq!(statuses[3], STATUS_INVALID_PARAMETER_1, "an odd key");
    assert_eq!(statuses[5], STATUS_SUCCESS, "NtOpenKeyedEvent, the global one by its name");
    assert_eq!(statuses[6], STATUS_ACCESS_DENIED, "a release needs KEYEDEVENT_WAKE");
    assert_eq!(statuses[7], STATUS_TIMEOUT, "a null handle: the global one");
    assert_eq!((NtStatus(read(WAITED)), NtStatus(read(RELEASED))), (STATUS_SUCCESS, STATUS_SUCCESS), "A waited first");
    assert_eq!(
        (NtStatus(read(WAITED2)), NtStatus(read(RELEASED2))),
        (STATUS_SUCCESS, STATUS_SUCCESS),
        "B released first"
    );
    assert_eq!(keyed.waiting(), 0, "nobody left waiting");
    assert_eq!(ex::keyed_event::global().waiting(), 0, "nor on the global one");
    drop(keyed);

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Ex: keyed events from user mode: NtCreateKeyedEvent, NtOpenKeyedEvent, NtWaitForKeyedEvent, \
         NtReleaseKeyedEvent; two threads meet in both orders"
    );
}

/// What smss sets on its process and thread at its start (`ps`, `sys::process`,
/// M5): its hard-error mode, inherited from System, changed and read back;
/// its base priority raised with SeIncreaseBasePriorityPrivilege, lowered
/// with the foreground bit, which is ignored, and refused out of 1..=31 or
/// on a short buffer; the process and its thread made critical with
/// SeDebugPrivilege, the process read as critical only then. Then, every
/// privilege disabled: raising the priority and changing either critical
/// flag are refused, lowering is not. A thread created afterwards runs at
/// the process's base priority. Its exception port, as csrss sets it on its
/// clients: a token refused (not a port), an LPC port set, then refused once
/// set, a short buffer refused, and without SeTcbPrivilege. The kernel
/// clears both flags, as the smss probe does, before it ends the program:
/// ending it critical would stop the system (the `critical-process`
/// scenario). Each of its two threads tells its end on that port
/// (`LPC_CLIENT_DIED`, with its CLIENT_ID and creation time), as csrss
/// needs to let go of its clients.
fn process_settings_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
        STATUS_OBJECT_TYPE_MISMATCH, STATUS_PORT_ALREADY_SET, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD, SEM_FAILCRITICALERRORS};
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 21 statuses
    const HARD_ERROR: u32 = DATA + 0x60;
    const HARD_ERROR2: u32 = DATA + 0x64;
    const BASIC: u32 = DATA + 0x68; // 24 bytes
    const CRITICAL: u32 = DATA + 0x80;
    const TOKEN: u32 = DATA + 0x84;
    const ONE: u32 = DATA + 0x88;
    const ZERO: u32 = DATA + 0x8C;
    const MODE: u32 = DATA + 0x90;
    const BASE_11: u32 = DATA + 0x94;
    const FOREGROUND_10: u32 = DATA + 0x98;
    const BASE_32: u32 = DATA + 0x9C;
    const BASE_12: u32 = DATA + 0xA0;
    const BASE_6: u32 = DATA + 0xA4;
    const NOT_CRITICAL: u32 = DATA + 0xA8;
    const PORT_STATUS: u32 = DATA + 0xB0; // 6 statuses
    const PORT: u32 = DATA + 0xC8;
    const DONE: u32 = DATA + 0xFC;
    const NEW_MODE: u32 = 0x8001; // SEM_NOOPENFILEERRORBOX | SEM_FAILCRITICALERRORS

    let mut data = alloc::vec![0u8; 0x100];
    let mut put = |at: u32, value: u32| data[(at - DATA) as usize..][..4].copy_from_slice(&value.to_le_bytes());
    put(HARD_ERROR, 0xAAAA_AAAA);
    put(NOT_CRITICAL, 0xAAAA_AAAA);
    put(ONE, 1);
    put(MODE, NEW_MODE);
    put(BASE_11, 11);
    put(FOREGROUND_10, 0x8000_000A);
    put(BASE_32, 32);
    put(BASE_12, 12);
    put(BASE_6, 6);

    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let (me, this_thread) = (NT_CURRENT_PROCESS, NT_CURRENT_THREAD);
    let (query, set) = (services::NtQueryInformationProcess, services::NtSetInformationProcess);
    let set_thread = services::NtSetInformationThread;
    let mut code = Code::new();
    code.call_args(query, &[v(me), v(12), v(HARD_ERROR), v(4), v(0)]).store_eax(status(0));
    code.call_args(set, &[v(me), v(12), v(MODE), v(4)]).store_eax(status(1));
    code.call_args(query, &[v(me), v(12), v(HARD_ERROR2), v(4), v(0)]).store_eax(status(2));
    code.call_args(set, &[v(me), v(5), v(BASE_11), v(4)]).store_eax(status(3));
    code.call_args(set, &[v(me), v(5), v(FOREGROUND_10), v(4)]).store_eax(status(4));
    code.call_args(query, &[v(me), v(0), v(BASIC), v(24), v(0)]).store_eax(status(5));
    code.call_args(set, &[v(me), v(5), v(ZERO), v(4)]).store_eax(status(6));
    code.call_args(set, &[v(me), v(5), v(BASE_32), v(4)]).store_eax(status(7));
    code.call_args(set, &[v(me), v(5), v(BASE_11), v(2)]).store_eax(status(8));
    code.call_args(query, &[v(me), v(29), v(NOT_CRITICAL), v(4), v(0)]).store_eax(status(20));
    code.call_args(set, &[v(me), v(29), v(ONE), v(4)]).store_eax(status(9));
    code.call_args(query, &[v(me), v(29), v(CRITICAL), v(4), v(0)]).store_eax(status(10));
    code.call_args(set_thread, &[v(this_thread), v(18), v(ONE), v(4)]).store_eax(status(11));
    code.call_args(set_thread, &[v(this_thread), v(18), v(ONE), v(2)]).store_eax(status(12));
    code.call_args(set_thread, &[v(0x1234), v(18), v(ONE), v(4)]).store_eax(status(13));
    code.call_args(services::NtOpenProcessToken, &[v(me), v(0x28), v(TOKEN)]).store_eax(status(14));
    // The exception port: a token is not a port.
    let port_status = |i: u32| PORT_STATUS + 4 * i;
    code.call_args(services::NtCreatePort, &[v(PORT), v(0), v(0x28), v(0x130), v(0)]).store_eax(port_status(0));
    code.call_args(set, &[v(me), v(8), v(TOKEN), v(4)]).store_eax(port_status(1));
    code.call_args(set, &[v(me), v(8), v(PORT), v(4)]).store_eax(port_status(2));
    code.call_args(set, &[v(me), v(8), v(PORT), v(4)]).store_eax(port_status(3));
    code.call_args(set, &[v(me), v(8), v(PORT), v(2)]).store_eax(port_status(4));
    // Every privilege disabled.
    code.call_args(services::NtAdjustPrivilegesToken, &[m(TOKEN), v(1), v(0), v(0), v(0), v(0)]).store_eax(status(15));
    code.call_args(set, &[v(me), v(8), v(PORT), v(4)]).store_eax(port_status(5));
    code.call_args(set, &[v(me), v(5), v(BASE_12), v(4)]).store_eax(status(16));
    code.call_args(set, &[v(me), v(29), v(ZERO), v(4)]).store_eax(status(17));
    code.call_args(set_thread, &[v(this_thread), v(18), v(ZERO), v(4)]).store_eax(status(18));
    // Below the boot thread before it spins.
    code.call_args(set, &[v(me), v(5), v(BASE_6), v(4)]).store_eax(status(19));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes());
    let spin = IMAGE_BASE + 0x1000 + code.0.len() as u32;
    code.bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x100, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "smss.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the process settings test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    let statuses: alloc::vec::Vec<NtStatus> = (0..21).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!((statuses[0], read(HARD_ERROR)), (STATUS_SUCCESS, SEM_FAILCRITICALERRORS), "System's mode, inherited");
    assert_eq!((statuses[1], statuses[2], read(HARD_ERROR2)), (STATUS_SUCCESS, STATUS_SUCCESS, NEW_MODE), "changed");
    assert_eq!(process.hard_error_mode(), NEW_MODE);
    assert_eq!((statuses[3], statuses[4]), (STATUS_SUCCESS, STATUS_SUCCESS), "raised to 11, then 10 in the foreground");
    assert_eq!((statuses[5], read(BASIC + 12)), (STATUS_SUCCESS, 10), "ProcessBasicInformation's base priority");
    assert_eq!((statuses[6], statuses[7]), (STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER), "0 and 32");
    assert_eq!(statuses[8], STATUS_INFO_LENGTH_MISMATCH, "a KPRIORITY is 4 bytes");
    assert_eq!((statuses[20], read(NOT_CRITICAL)), (STATUS_SUCCESS, 0), "not critical at first");
    assert_eq!((statuses[9], statuses[10], read(CRITICAL)), (STATUS_SUCCESS, STATUS_SUCCESS, 1), "a critical process");
    assert_eq!(statuses[11], STATUS_SUCCESS, "a critical thread");
    assert_eq!(statuses[12], STATUS_INFO_LENGTH_MISMATCH, "a ULONG");
    assert_eq!(statuses[13], STATUS_INVALID_HANDLE, "no such thread");
    assert_eq!((statuses[14], statuses[15]), (STATUS_SUCCESS, STATUS_SUCCESS), "every privilege disabled");
    let port_statuses: alloc::vec::Vec<NtStatus> = (0..6).map(|i| NtStatus(read(PORT_STATUS + 4 * i))).collect();
    assert_eq!(port_statuses[0], STATUS_SUCCESS, "an unnamed port");
    assert_eq!(port_statuses[1], STATUS_OBJECT_TYPE_MISMATCH, "a token is not an exception port");
    assert_eq!(port_statuses[2], STATUS_SUCCESS, "the exception port set");
    let port = process.handle_table.reference(ob::Handle(read(PORT)), None, ob::AccessMask::NONE).expect("the port");
    assert!(process.exception_port().is_some_and(|set| Arc::ptr_eq(&set, &port)), "that port");
    drop(port);
    assert_eq!(port_statuses[3], STATUS_PORT_ALREADY_SET, "set once");
    assert_eq!(port_statuses[4], STATUS_INFO_LENGTH_MISMATCH, "a HANDLE");
    assert_eq!(port_statuses[5], STATUS_PRIVILEGE_NOT_HELD, "SeTcbPrivilege");
    assert_eq!(statuses[16], STATUS_PRIVILEGE_NOT_HELD, "raising needs SeIncreaseBasePriorityPrivilege");
    assert_eq!(
        (statuses[17], statuses[18]),
        (STATUS_PRIVILEGE_NOT_HELD, STATUS_PRIVILEGE_NOT_HELD),
        "SeDebugPrivilege"
    );
    assert!(process.is_critical() && thread.is_critical(), "still critical");
    assert_eq!(statuses[19], STATUS_SUCCESS, "lowering needs no privilege");
    assert_eq!((process.base_priority(), thread.priority()), (6, Some(6)), "its thread follows");
    let other_stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let other = ps::create_thread(&process, spin, &other_stack).expect("a second thread");
    assert_eq!(other.priority(), Some(6), "a new thread starts at the process's base priority");
    assert!(!other.is_critical(), "only the thread that asked is critical");

    process.clear_critical();
    assert!(!process.is_critical() && !thread.is_critical(), "no longer critical");
    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    // Each thread off the processor: each has told its end.
    for ended_thread in [&thread, &other] {
        let object = ended_thread.dispatcher_object().expect("a started thread");
        // SAFETY: the thread object, held here, holds its dispatcher object.
        let waited =
            unsafe { ke_wait_for_single_object::<KePlatform>(object, ProcessorMode::Kernel, false, Some(-3000 * MS)) };
        assert_eq!(waited, STATUS_WAIT_0, "a thread of the test program did not end");
    }
    // As csrss learns that its clients die: LPC_CLIENT_DIED on the exception
    // port, from each thread, with its creation time (CLIENT_DIED_MSG).
    let port = process.exception_port().and_then(|port| ob::downcast::<lpc::Port>(&port)).expect("the port");
    let mut died: alloc::vec::Vec<(u32, u32, u16, u64)> = (0..port.queued())
        .map(|_| {
            let message = port.receive(ProcessorMode::Kernel, None).expect("a queued message");
            let created = u64::from_le_bytes(message.data[..].try_into().expect("a LARGE_INTEGER"));
            let id = message.header.client_id;
            (id.unique_process, id.unique_thread, message.header.kind, created)
        })
        .collect();
    died.sort_unstable();
    let mut expected =
        [thread.clone(), other.clone()].map(|t| (process.pid(), t.tid(), abi::lpc::LPC_CLIENT_DIED, t.create_time()));
    expected.sort_unstable();
    assert_eq!(died, expected, "LPC_CLIENT_DIED from each thread, on its process's exception port");
    drop((thread, other, process, port));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Ps: process settings from user mode: ProcessDefaultHardErrorMode, ProcessBasePriority, \
         ProcessBreakOnTermination, ThreadBreakOnTermination, ProcessExceptionPort, LPC_CLIENT_DIED at a thread's end"
    );
}

/// Another process's memory from user mode (`sys::memory`, `sys::section`,
/// M5), as `RtlCreateUserProcess` uses it: in a second process, without a
/// thread, the first MiB reserved from address 4 and a page committed, then
/// written and read back through NtWriteVirtualMemory and
/// NtReadVirtualMemory; a read across the end of the page copies what is
/// before it (`STATUS_PARTIAL_COPY`), a reserved page nothing, a range past
/// the user half is refused; nothing to copy is no error, even with a bad
/// handle. NtQuerySection on an image section (`SectionImageInformation`,
/// `SectionBasicInformation`) and on a paging-file section.
fn process_memory_self_test() {
    use abi::memory::{SectionImageInformation32, SEC_FILE};
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_PARTIAL_COPY,
        STATUS_SECTION_NOT_IMAGE, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::{create_section_object, Section, SECTION_QUERY};
    use mm::vad::PageProtect;
    use ob::{AccessMask, HandleAttributes};
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const MIB: u32 = 0x10_0000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const TARGET: u32 = DATA + 0x40; // the other process's handle
    const IMAGE: u32 = DATA + 0x44; // an image section's handle
    const PAGEFILE: u32 = DATA + 0x48; // a paging-file section's handle
    const LOW_BASE: u32 = DATA + 0x50;
    const LOW_SIZE: u32 = DATA + 0x54;
    const PAGE_BASE: u32 = DATA + 0x58;
    const PAGE_SIZE: u32 = DATA + 0x5C;
    const COUNT: u32 = DATA + 0x60; // 8 byte counts
    const SOURCE: u32 = DATA + 0x80; // 8 bytes
    const DESTINATION: u32 = DATA + 0x88; // 8 bytes
    const IMAGE_INFO: u32 = DATA + 0x90; // 0x30 bytes
    const IMAGE_INFO_LENGTH: u32 = DATA + 0xC0;
    const BASIC_INFO: u32 = DATA + 0xC8; // 0x10 bytes
    const NEAR_END: u32 = DATA + 0xD8; // PAGE_BASE + 0xFFC, computed
    const DONE: u32 = DATA + 0x1FC;
    const ALL_ACCESS: u32 = 0x001F_0FFF;
    let (v, m) = (Arg::Value, Arg::Memory);
    let status = |i: u32| STATUS + 4 * i;
    let count = |i: u32| Arg::Value(COUNT + 4 * i);
    let (allocate, write, read) =
        (services::NtAllocateVirtualMemory, services::NtWriteVirtualMemory, services::NtReadVirtualMemory);
    let query = services::NtQuerySection;

    let mut data = alloc::vec![0u8; 0x200];
    let mut put = |at: u32, value: u32| data[(at - DATA) as usize..][..4].copy_from_slice(&value.to_le_bytes());
    put(LOW_BASE, 4);
    put(LOW_SIZE, MIB - 256);
    put(PAGE_SIZE, 0x1000);
    put(SOURCE, 0x4D49_4E4F); // "ONIM"
    put(SOURCE + 4, 0x0035_4D4D);
    let mut code = Code::new();
    code.call_args(allocate, &[m(TARGET), v(LOW_BASE), v(0), v(LOW_SIZE), v(0x2000), v(4)]).store_eax(status(0));
    code.call_args(allocate, &[m(TARGET), v(PAGE_BASE), v(0), v(PAGE_SIZE), v(0x3000), v(4)]).store_eax(status(1));
    code.call_args(write, &[m(TARGET), m(PAGE_BASE), v(SOURCE), v(8), count(0)]).store_eax(status(2));
    code.call_args(read, &[m(TARGET), m(PAGE_BASE), v(DESTINATION), v(8), count(1)]).store_eax(status(3));
    code.word(&[0xA1], PAGE_BASE).bytes(&[0x05]).bytes(&0xFFCu32.to_le_bytes()).store_eax(NEAR_END); // add eax, 0xFFC
    code.call_args(read, &[m(TARGET), m(NEAR_END), v(DESTINATION), v(8), count(2)]).store_eax(status(4));
    code.call_args(read, &[m(TARGET), v(0x1_0000), v(DESTINATION), v(4), count(3)]).store_eax(status(5));
    code.call_args(write, &[m(TARGET), v(0x7FFE_FFFC), v(SOURCE), v(8), v(0)]).store_eax(status(6));
    code.call_args(read, &[v(0x1234), m(PAGE_BASE), v(DESTINATION), v(0), v(0)]).store_eax(status(7));
    code.call_args(read, &[v(0x1234), m(PAGE_BASE), v(DESTINATION), v(4), v(0)]).store_eax(status(8));
    code.call_args(query, &[m(IMAGE), v(1), v(IMAGE_INFO), v(0x30), v(IMAGE_INFO_LENGTH)]).store_eax(status(9));
    code.call_args(query, &[m(IMAGE), v(0), v(BASIC_INFO), v(0x10), v(0)]).store_eax(status(10));
    code.call_args(query, &[m(PAGEFILE), v(1), v(IMAGE_INFO), v(0x30), v(0)]).store_eax(status(11));
    code.call_args(query, &[m(IMAGE), v(1), v(IMAGE_INFO), v(0x2C), v(0)]).store_eax(status(12));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let file_size = file.len() as u32;
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let system = ps::system_process();
    let process = ps::create_process(&system, &section, "vmcopy.exe", false).expect("a process");
    let target = ps::create_process(&system, &section, "vmtarget.exe", false).expect("the target process");
    let attributes = HandleAttributes::default();
    let give = |object: ob::ObjectRef, access: u32, at: u32| {
        let handle = process.handle_table.insert(object, AccessMask(access), attributes).expect("a handle");
        process.write_memory(u64::from(at), &handle.0.to_le_bytes()).expect("write the handle");
    };
    give(target.clone(), ALL_ACCESS, TARGET);
    give(create_section_object(section.clone()), SECTION_QUERY.0, IMAGE);
    let pagefile = Section::create_pagefile(0x1000, PageProtect::READWRITE).expect("a paging-file section");
    give(create_section_object(pagefile), SECTION_QUERY.0, PAGEFILE);
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read_at = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read_at(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the memory test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..13).map(|i| NtStatus(read_at(status(i)))).collect();
    let count_at = |i: u32| read_at(COUNT + 4 * i);
    assert_eq!((statuses[0], read_at(LOW_BASE), read_at(LOW_SIZE)), (STATUS_SUCCESS, 0, MIB), "the first MiB");
    let page = read_at(PAGE_BASE);
    assert_eq!(statuses[1], STATUS_SUCCESS, "a page committed in the other process");
    assert!(page >= MIB, "a free range above the first MiB: {page:#x}");
    assert_eq!((statuses[2], count_at(0)), (STATUS_SUCCESS, 8), "NtWriteVirtualMemory");
    let mut written = [0u8; 8];
    target.read_memory(u64::from(page), &mut written).expect("read the target");
    assert_eq!(&written, b"ONIMMM5\0", "the bytes in the other process");
    assert_eq!((statuses[3], count_at(1), read_at(DESTINATION + 4)), (STATUS_SUCCESS, 8, 0x0035_4D4D), "read back");
    assert_eq!((statuses[4], count_at(2)), (STATUS_PARTIAL_COPY, 4), "up to the end of the page");
    assert_eq!((statuses[5], count_at(3)), (STATUS_PARTIAL_COPY, 0), "a reserved page");
    assert_eq!(statuses[6], STATUS_ACCESS_VIOLATION, "past the user half");
    assert_eq!((statuses[7], statuses[8]), (STATUS_SUCCESS, STATUS_INVALID_HANDLE), "nothing to copy, a bad handle");
    assert_eq!((statuses[9], read_at(IMAGE_INFO_LENGTH)), (STATUS_SUCCESS, 0x30), "SectionImageInformation");
    let mut bytes = [0u8; 0x30];
    process.read_memory(u64::from(IMAGE_INFO), &mut bytes).expect("read the image information");
    let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let expected = SectionImageInformation32 {
        transfer_address: IMAGE_BASE + 0x1000,
        maximum_stack_size: info.stack_reserve as u32,
        committed_stack_size: info.stack_commit as u32,
        sub_system_type: u32::from(info.subsystem),
        sub_system_minor_version: info.subsystem_version.1,
        sub_system_major_version: info.subsystem_version.0,
        image_characteristics: info.characteristics,
        machine: 0x14C,
        image_contains_code: 1,
        image_file_size: file_size,
        ..SectionImageInformation32::default()
    };
    assert_eq!(&bytes[..], expected.as_bytes(), "SectionImageInformation, as XP lays it out");
    assert_eq!((word(0), half(0x20)), (IMAGE_BASE + 0x1000, 0x14C));
    let basic = (read_at(BASIC_INFO + 4), read_at(BASIC_INFO + 8));
    assert_eq!(
        (statuses[10], basic),
        (STATUS_SUCCESS, (abi::memory::SEC_IMAGE | SEC_FILE, info.size_of_image as u32)),
        "SectionBasicInformation"
    );
    assert_eq!(statuses[11], STATUS_SECTION_NOT_IMAGE, "a paging-file section has no image");
    assert_eq!(statuses[12], STATUS_INFO_LENGTH_MISMATCH, "a short buffer");
    let low = target.with_space(|space| space.query(0)).expect("the target's space").expect("query");
    assert_eq!((low.base_address, low.region_size), (0, u64::from(MIB)), "page 0, reserved");

    for (program, name) in [(&process, "the memory test program"), (&target, "the target process")] {
        ps::terminate_process(program.clone(), NtStatus(0x600D)).expect(name);
        // SAFETY: the object of a process held here.
        let ended = unsafe {
            ke_wait_for_single_object::<KePlatform>(
                program.dispatcher_object(),
                ProcessorMode::Kernel,
                false,
                Some(-3000 * MS),
            )
        };
        assert_eq!(ended, STATUS_WAIT_0, "{name} did not end");
    }
    drop((process, target));
    ps::wait_for_reaper();
    log::info!(
        "[smoke] Mm: another process's memory from user mode: the first MiB reserved from address 4, \
         NtWriteVirtualMemory, NtReadVirtualMemory (partial copies), NtQuerySection (image, basic)"
    );
}

/// The events of Ex and the waits from user mode (`sys::event`, `sys::wait`,
/// M5): a notification event without attributes and a named
/// synchronization event, set, reset, pulsed and queried, with the state
/// before; a wait that a synchronization event satisfies once; WaitAny on
/// two events, WaitAll on one event twice; the named event opened again
/// without the right to query or wait; a bad handle, no object, the process
/// itself. Then a wait without timeout, which the kernel ends by setting the
/// event by its name.
fn event_service_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_1,
        STATUS_INVALID_PARAMETER_MIX, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 24 statuses
    const HANDLE: u32 = DATA + 0x60; // 8 handles
    const PREVIOUS: u32 = DATA + 0x80; // 4 states
    const QUERY: u32 = DATA + 0x90; // EVENT_BASIC_INFORMATION
    const QUERY_LENGTH: u32 = DATA + 0x98;
    const ZERO: u32 = DATA + 0xA0; // a timeout of 0
    const ANY: u32 = DATA + 0xB0; // 2 handles
    const ALL: u32 = DATA + 0xB8; // 2 handles
    const OA: u32 = DATA + 0xC0;
    const US: u32 = DATA + 0xD8;
    const NAME: u32 = DATA + 0xE0;
    const READY: u32 = DATA + 0x1F4;
    const WAITED: u32 = DATA + 0x1F8;
    const DONE: u32 = DATA + 0x1FC;
    const EVENT_NAME: &str = "\\BaseNamedObjects\\MinoEvent";
    const ALL_ACCESS: u32 = 0x001F_0003;

    let mut data = alloc::vec![0u8; 0x200];
    let units: alloc::vec::Vec<u8> = EVENT_NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data[(NAME - DATA) as usize..][..units.len()].copy_from_slice(&units);
    let length = units.len() as u16;
    let us = (US - DATA) as usize;
    data[us..us + 2].copy_from_slice(&length.to_le_bytes());
    data[us + 2..us + 4].copy_from_slice(&length.to_le_bytes());
    data[us + 4..us + 8].copy_from_slice(&NAME.to_le_bytes());
    let oa = (OA - DATA) as usize;
    data[oa..oa + 4].copy_from_slice(&24u32.to_le_bytes());
    data[oa + 8..oa + 12].copy_from_slice(&US.to_le_bytes());
    let (v, m) = (Arg::Value, Arg::Memory);
    let handle = |i: u32| HANDLE + 4 * i;
    let status = |i: u32| STATUS + 4 * i;
    let mut code = Code::new();
    let wait = services::NtWaitForSingleObject;
    let wait_many = services::NtWaitForMultipleObjects;
    code.call_args(services::NtCreateEvent, &[v(handle(0)), v(ALL_ACCESS), v(0), v(0), v(0)]).store_eax(status(0));
    code.call_args(services::NtCreateEvent, &[v(handle(1)), v(ALL_ACCESS), v(OA), v(1), v(1)]).store_eax(status(1));
    code.call_args(services::NtCreateEvent, &[v(handle(2)), v(ALL_ACCESS), v(0), v(2), v(0)]).store_eax(status(2));
    code.call_args(wait, &[m(handle(1)), v(0), v(ZERO)]).store_eax(status(3));
    code.call_args(wait, &[m(handle(1)), v(0), v(ZERO)]).store_eax(status(4));
    code.call_args(services::NtSetEvent, &[m(handle(0)), v(PREVIOUS)]).store_eax(status(5));
    code.call_args(services::NtQueryEvent, &[m(handle(0)), v(0), v(QUERY), v(8), v(QUERY_LENGTH)]).store_eax(status(6));
    code.call_args(wait, &[m(handle(0)), v(0), v(ZERO)]).store_eax(status(7));
    code.call_args(wait, &[m(handle(0)), v(0), v(ZERO)]).store_eax(status(8));
    code.call_args(services::NtResetEvent, &[m(handle(0)), v(PREVIOUS + 4)]).store_eax(status(9));
    code.call_args(services::NtPulseEvent, &[m(handle(0)), v(PREVIOUS + 8)]).store_eax(status(10));
    code.call_args(services::NtSetEvent, &[m(handle(1)), v(0)]).store_eax(status(11));
    code.word(&[0xA1], handle(0)).store_eax(ANY).store_eax(ALL).store_eax(ALL + 4);
    code.word(&[0xA1], handle(1)).store_eax(ANY + 4);
    code.call_args(wait_many, &[v(2), v(ANY), v(1), v(0), v(ZERO)]).store_eax(status(12));
    code.call_args(wait_many, &[v(2), v(ALL), v(0), v(0), v(ZERO)]).store_eax(status(13));
    code.call_args(services::NtOpenEvent, &[v(handle(3)), v(2), v(OA)]).store_eax(status(14));
    code.call_args(services::NtQueryEvent, &[m(handle(3)), v(0), v(QUERY), v(8), v(0)]).store_eax(status(15));
    code.call_args(wait, &[m(handle(3)), v(0), v(ZERO)]).store_eax(status(16));
    code.call_args(wait, &[v(0x1234), v(0), v(ZERO)]).store_eax(status(17));
    code.call_args(wait_many, &[v(0), v(ANY), v(1), v(0), v(ZERO)]).store_eax(status(18));
    code.call_args(wait, &[v(u32::MAX), v(0), v(ZERO)]).store_eax(status(19));
    code.call_args(services::NtClearEvent, &[m(handle(3))]).store_eax(status(20));
    // Then a wait without timeout on the named event, which the kernel sets.
    code.word(&[0xC7, 0x05], READY).bytes(&1u32.to_le_bytes());
    code.call_args(wait, &[m(handle(1)), v(0), v(0)]).store_eax(WAITED);
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "events.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let wait_for = |addr: u32, what: &str| {
        for waited in 0.. {
            if read(addr) != 0 {
                break;
            }
            assert!(waited < 300, "the event test program did not {what}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    wait_for(READY, "reach its last wait");
    // SAFETY: as above. The program has time to block in its wait.
    unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -50 * MS) };
    assert_eq!(read(DONE), 0, "the wait without timeout returned before the event was set");
    let object = ob::namespace().open(EVENT_NAME, None, Some(&ex::EVENT_TYPE), 0).expect("the named event");
    let event = ob::downcast::<ex::Event>(&object).expect("an event");
    assert_eq!(event.set(), 0, "the kernel sets the named event");
    wait_for(DONE, "wake from its wait");
    assert_eq!(event.state(), 0, "the wait it satisfied reset the synchronization event");
    drop(event);
    drop(object);

    let statuses: alloc::vec::Vec<NtStatus> = (0..21).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!((statuses[0], statuses[1]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtCreateEvent, then named");
    assert_eq!(statuses[2], STATUS_INVALID_PARAMETER, "no third kind of event");
    assert_eq!((statuses[3], statuses[4]), (STATUS_WAIT_0, STATUS_TIMEOUT), "a synchronization event, once");
    assert_eq!((statuses[5], read(PREVIOUS)), (STATUS_SUCCESS, 0), "NtSetEvent: it was not signaled");
    assert_eq!(
        (statuses[6], read(QUERY), read(QUERY + 4), read(QUERY_LENGTH)),
        (STATUS_SUCCESS, 0, 1, 8),
        "NtQueryEvent"
    );
    assert_eq!((statuses[7], statuses[8]), (STATUS_WAIT_0, STATUS_WAIT_0), "a notification event stays signaled");
    assert_eq!((statuses[9], read(PREVIOUS + 4)), (STATUS_SUCCESS, 1), "NtResetEvent: it was");
    assert_eq!((statuses[10], read(PREVIOUS + 8)), (STATUS_SUCCESS, 0), "NtPulseEvent");
    assert_eq!(statuses[11], STATUS_SUCCESS, "NtSetEvent without the state before");
    assert_eq!(statuses[12], NtStatus::wait(1), "WaitAny: the second, signaled");
    assert_eq!(statuses[13], STATUS_INVALID_PARAMETER_MIX, "WaitAll: one object twice");
    assert_eq!(statuses[14], STATUS_SUCCESS, "NtOpenEvent by its name");
    assert_eq!((statuses[15], statuses[16]), (STATUS_ACCESS_DENIED, STATUS_ACCESS_DENIED), "neither query nor wait");
    assert_eq!(statuses[17], STATUS_INVALID_HANDLE, "a bad handle");
    assert_eq!(statuses[18], STATUS_INVALID_PARAMETER_1, "no object");
    assert_eq!(statuses[19], STATUS_TIMEOUT, "the process itself, not ended");
    assert_eq!(statuses[20], STATUS_SUCCESS, "NtClearEvent with EVENT_MODIFY_STATE");
    assert_eq!(NtStatus(read(WAITED)), STATUS_WAIT_0, "the wait without timeout, ended by the kernel");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    assert!(
        ob::namespace().open(EVENT_NAME, None, None, 0).is_err(),
        "the named event goes with the process's handles"
    );
    log::info!(
        "[smoke] Ex: events from user mode: NtCreateEvent, NtOpenEvent, NtSetEvent, NtResetEvent, NtClearEvent, \
         NtPulseEvent, NtQueryEvent; waits: NtWaitForSingleObject, NtWaitForMultipleObjects, one woken by the kernel"
    );
}

/// The section services from user mode (`sys::section`, M4), on files of
/// the boot volume: a data section of `KERNEL.BIN`, mapped, read ("ABCD")
/// and unmapped; the image `TEST.EXE` as a named section, opened again by its
/// name and mapped at its base; a section backed by the paging file. Then
/// what must fail: a view the section handle does not allow, a section the
/// file handle does not allow, a directory, a file that is not an image, a
/// paging-file section without a size, a view unmapped twice. Every section
/// goes with the process, and its name with it.
fn section_service_self_test() {
    use abi::file::*;
    use abi::memory::{SEC_COMMIT, SEC_IMAGE, VIEW_SHARE};
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_INVALID_FILE_FOR_SECTION, STATUS_INVALID_IMAGE_NOT_MZ,
        STATUS_INVALID_PARAMETER_4, STATUS_NOT_MAPPED_VIEW, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::object::OBJ_CASE_INSENSITIVE;
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::{
        Section, SECTION_ALL_ACCESS, SECTION_MAP_EXECUTE, SECTION_MAP_READ, SECTION_QUERY, SECTION_TYPE,
    };
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const STATUS: u32 = DATA; // 16 statuses
    const HANDLE: u32 = DATA + 0x40; // 16 handles
    const IOSB: u32 = DATA + 0x80; // 4 IO_STATUS_BLOCKs
    const BASE: u32 = DATA + 0xA0; // 4 view bases
    const SIZE: u32 = DATA + 0xB0; // 4 view sizes
    const LARGE: u32 = DATA + 0xC0; // a LARGE_INTEGER: 0x2000
    const RESULT: u32 = DATA + 0xC8; // the first word of the data view
    const MZ: u32 = DATA + 0xCC; // the first word of the image view
    const OA: u32 = DATA + 0xD0; // 4 OBJECT_ATTRIBUTES of 24 bytes
    const US: usize = 0x130; // 4 UNICODE_STRING
    const DONE: u32 = DATA + 0x3FC;
    const NAMED: &str = "\\BaseNamedObjects\\MinoImage";
    const TEST_EXE_BASE: u32 = 0x0200_0000;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    let mut data = alloc::vec![0u8; 0x400];
    let mut strings = 0x150usize;
    let names = ["\\??\\C:\\KERNEL.BIN", "\\??\\C:\\TEST.EXE", "\\??\\C:\\", NAMED];
    for (i, text) in names.iter().enumerate() {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let at = US + 8 * i;
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
        let oa = (OA - DATA) as usize + 24 * i;
        data[oa..oa + 4].copy_from_slice(&24u32.to_le_bytes());
        data[oa + 8..oa + 12].copy_from_slice(&(DATA + at as u32).to_le_bytes());
        data[oa + 12..oa + 16].copy_from_slice(&OBJ_CASE_INSENSITIVE.to_le_bytes());
    }
    assert!(strings <= 0x3FC, "the strings outgrew the data");
    data[(LARGE - DATA) as usize..(LARGE - DATA) as usize + 8].copy_from_slice(&0x2000u64.to_le_bytes());
    let oa = |i: u32| Arg::Value(OA + 24 * i);
    let handle = |i: u32| Arg::Value(HANDLE + 4 * i);
    let iosb = |i: u32| Arg::Value(IOSB + 8 * i);
    let status = |i: u32| STATUS + 4 * i;
    let (v, m) = (Arg::Value, Arg::Memory);
    let current = v(abi::process::NT_CURRENT_PROCESS);
    let (open, create, map) = (services::NtOpenFile, services::NtCreateSection, services::NtMapViewOfSection);
    let (unmap, synchronize, sync) = (services::NtUnmapViewOfSection, 0x0010_0000, FILE_SYNCHRONOUS_IO_NONALERT);
    let all = SECTION_ALL_ACCESS.0;
    let mut code = Code::new();
    code.call_args(open, &[handle(0), v(FILE_READ_DATA | synchronize), oa(0), iosb(0), v(1), v(sync)])
        .store_eax(status(0));
    code.call_args(open, &[handle(1), v(FILE_EXECUTE | FILE_READ_DATA | synchronize), oa(1), iosb(1), v(1), v(sync)])
        .store_eax(status(1));
    code.call_args(
        open,
        &[handle(2), v(FILE_LIST_DIRECTORY | synchronize), oa(2), iosb(2), v(3), v(FILE_DIRECTORY_FILE)],
    )
    .store_eax(status(2));
    let read_only = SECTION_MAP_READ.0 | SECTION_QUERY.0;
    code.call_args(create, &[handle(3), v(read_only), v(0), v(0), v(PAGE_READONLY), v(SEC_COMMIT), m(HANDLE)])
        .store_eax(status(3));
    let view = |i: u32, section: u32, protect: u32| {
        [m(section), current, v(BASE + 4 * i), v(0), v(0), v(0), v(SIZE + 4 * i), v(VIEW_SHARE), v(0), v(protect)]
    };
    code.call_args(map, &view(0, HANDLE + 12, PAGE_READONLY)).store_eax(status(4));
    code.word(&[0xA1], BASE) // mov eax, [base 0]
        .bytes(&[0x8B, 0x00]) // mov eax, [eax]
        .store_eax(RESULT);
    code.call_args(unmap, &[current, m(BASE)]).store_eax(status(5));
    code.call_args(unmap, &[current, m(BASE)]).store_eax(status(6));
    code.call_args(map, &view(1, HANDLE + 12, PAGE_READWRITE)).store_eax(status(7));
    code.call_args(create, &[handle(8), v(all), v(0), v(0), v(PAGE_READWRITE), v(SEC_COMMIT), m(HANDLE)])
        .store_eax(status(8));
    code.call_args(create, &[handle(9), v(all), v(0), v(0), v(PAGE_READONLY), v(SEC_COMMIT), m(HANDLE + 8)])
        .store_eax(status(9));
    code.call_args(create, &[handle(10), v(all), oa(3), v(0), v(PAGE_EXECUTE), v(SEC_IMAGE), m(HANDLE + 4)])
        .store_eax(status(10));
    let image_access = SECTION_MAP_EXECUTE.0 | SECTION_MAP_READ.0;
    code.call_args(services::NtOpenSection, &[handle(11), v(image_access), oa(3)]).store_eax(status(11));
    code.call_args(map, &view(2, HANDLE + 44, PAGE_EXECUTE_READ)).store_eax(status(12));
    code.word(&[0xA1], BASE + 8) // mov eax, [base 2]
        .bytes(&[0x8B, 0x00]) // mov eax, [eax]
        .store_eax(MZ);
    code.call_args(create, &[handle(13), v(all), v(0), v(0), v(PAGE_READONLY), v(SEC_IMAGE), m(HANDLE)])
        .store_eax(status(13));
    code.call_args(create, &[handle(14), v(all), v(0), v(LARGE), v(PAGE_READWRITE), v(SEC_COMMIT), v(0)])
        .store_eax(status(14));
    code.call_args(create, &[handle(15), v(all), v(0), v(0), v(PAGE_READWRITE), v(SEC_COMMIT), v(0)])
        .store_eax(status(15));
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let sections_before = SECTION_TYPE.object_count();
    let process = ps::create_process(&ps::system_process(), &section, "sections.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the section test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..16).map(|i| NtStatus(read(status(i)))).collect();
    assert_eq!(&statuses[..3], &[STATUS_SUCCESS; 3], "the three files open");
    assert_eq!(statuses[3], STATUS_SUCCESS, "a data section of KERNEL.BIN");
    assert_eq!(statuses[4], STATUS_SUCCESS, "its view");
    let base = read(BASE);
    assert!(base != 0 && base.is_multiple_of(0x1_0000), "a view on 64 KiB: {base:#x}");
    assert_eq!((read(SIZE), read(RESULT)), (0x1000, u32::from_le_bytes(*b"ABCD")), "the file through the view");
    assert_eq!((statuses[5], statuses[6]), (STATUS_SUCCESS, STATUS_NOT_MAPPED_VIEW), "unmapped once, not twice");
    assert_eq!(statuses[7], STATUS_ACCESS_DENIED, "a writable view of a read-only section handle");
    assert_eq!(statuses[8], STATUS_ACCESS_DENIED, "a writable section of a read-only file handle");
    assert_eq!(statuses[9], STATUS_INVALID_FILE_FOR_SECTION, "a section of a directory");
    assert_eq!(statuses[10], STATUS_SUCCESS, "the image section of TEST.EXE, named");
    assert_eq!(statuses[11], STATUS_SUCCESS, "NtOpenSection by its name");
    assert_eq!(statuses[12], STATUS_SUCCESS, "the image at its base");
    assert_eq!((read(BASE + 8), read(MZ) & 0xFFFF), (TEST_EXE_BASE, 0x5A4D), "MZ at the image base");
    assert_eq!(statuses[13], STATUS_INVALID_IMAGE_NOT_MZ, "KERNEL.BIN is not an MZ executable");
    assert_eq!(statuses[14], STATUS_SUCCESS, "a paging-file section");
    assert_eq!(statuses[15], STATUS_INVALID_PARAMETER_4, "a paging-file section without a size");
    assert!(ob::namespace().open(NAMED, None, None, 0).is_ok(), "the section is named");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    drop(section);
    assert_eq!(SECTION_TYPE.object_count(), sections_before, "every section went with the process");
    assert!(ob::namespace().open(NAMED, None, None, 0).is_err(), "a temporary section's name goes with it");
    log::info!(
        "[smoke] Mm: sections from user mode on files of \\??\\C:: NtCreateSection (data, image, paging file), \
         NtOpenSection, NtMapViewOfSection, NtUnmapViewOfSection"
    );
}

/// Le moteur d'installation (`io_manager::install`, ADR-022) : la
/// préparation du disque cible. Revalidation par le jeton, écriture des
/// tables GPT, relecture des deux copies ; les refus, sans écrire. Sur un
/// démarrage sans disque cible sain, il ne fait que constater ; sur le
/// disque qui porte le système, il vérifie le refus. Derrière la feature
/// `test-resolution` : change le mode de l'écran à chaud (Bochs DISPI) et
/// repeint le fond du bureau à la nouvelle taille. Le scénario vérifie les
/// dimensions annoncées et les pixels du coin.
#[cfg(feature = "test-resolution")]
fn resolution_self_test() {
    const WIDTH: u32 = 1280;
    const HEIGHT: u32 = 1024;
    if !win32k::display::change_mode(WIDTH, HEIGHT) {
        log::warn!("[resolution] the display does not change mode (no DISPI)");
        return;
    }
    // La surface a été réécrite au changement : le fond du bureau, la
    // couleur système, à la nouvelle taille.
    let mode = win32k::display::mode().expect("a driver that just changed mode");
    let painted = win32k::display::draw(|screen| {
        screen.fill_rect(
            win32k::gdi::dib::Rect::new(0, 0, mode.width as i32, mode.height as i32),
            win32k::gdi::syscolor::get(abi::user::color::BACKGROUND),
        );
    });
    log::info!("[resolution] {}x{}, the desktop repainted: {painted}", mode.width, mode.height);
}

/// Checks that the installer's engine finishes its work before the end of
/// its thread (`io::install::run_exclusive`): a normal kernel APC — what
/// NtTerminateProcess and NtTerminateThread queue — queued to the boot thread
/// while the engine works waits for the end of the work, and runs once the
/// engine's lock is given back; a second caller meanwhile gets `Busy`, and the
/// work's error comes back. Without the critical region, a thread terminated
/// during the copy left the lock held for good (`installer-ui`, when the probe
/// of `test-smss` ended SETUP1.EXE in the middle of it).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn install_lock_self_test() {
    use core::ffi::c_void;
    use core::ptr::null_mut;
    use core::sync::atomic::{AtomicU8, Ordering};
    use io_manager::install::{run_exclusive, PrepareError};
    use ke::apc::{ke_insert_queue_apc, KApc, NormalRoutine};
    use ke::dispatcher::{Platform, ProcessorMode, IO_NO_INCREMENT};
    use ke::sched::KePlatform;

    const NOT_RUN: u8 = 0;
    const LOCK_FREE: u8 = 1;
    const LOCK_HELD: u8 = 2;
    /// What the normal routine saw of the engine's lock.
    static NORMAL: AtomicU8 = AtomicU8::new(NOT_RUN);

    fn kernel_routine(
        _: *mut KApc,
        _: &mut Option<NormalRoutine>,
        _: &mut *mut c_void,
        _: &mut *mut c_void,
        _: &mut *mut c_void,
    ) {
    }
    /// At PASSIVE_LEVEL, where a thread's termination ends it: the engine's
    /// lock is free if a second piece of work gets it.
    fn normal_routine(_: *mut c_void, _: *mut c_void, _: *mut c_void) {
        let free = run_exclusive(|| Ok(())).is_ok();
        NORMAL.store(if free { LOCK_FREE } else { LOCK_HELD }, Ordering::Relaxed);
    }

    let me = KePlatform::current_thread();
    let result = run_exclusive(|| -> Result<(), PrepareError> {
        let apc = alloc::boxed::Box::leak(alloc::boxed::Box::new(KApc::new(
            me,
            kernel_routine,
            None,
            Some(NormalRoutine::Kernel(normal_routine)),
            ProcessorMode::Kernel,
            null_mut(),
        )));
        // SAFETY: the APC is leaked: valid, at a fixed address, for good; the
        // boot thread is a registered thread, never freed.
        let queued = unsafe { ke_insert_queue_apc::<KePlatform>(apc, null_mut(), null_mut(), IO_NO_INCREMENT) };
        assert!(queued);
        assert_eq!(
            NORMAL.load(Ordering::Relaxed),
            NOT_RUN,
            "a normal kernel APC (a thread's termination) ran in the middle of the installer's engine"
        );
        assert_eq!(run_exclusive(|| Ok(())), Err(PrepareError::Busy), "a second caller of the engine");
        Err(PrepareError::Io)
    });
    assert_eq!(result, Err(PrepareError::Io), "the work's result");
    assert_eq!(NORMAL.load(Ordering::Relaxed), LOCK_FREE, "the APC held back, run once the engine's lock is free");
    log::info!(
        "[smoke] Io: the installer's engine holds back a thread's termination (a normal kernel APC) until its work          is done and its lock given back"
    );
}

/// `test-install` : les autres scénarios gardent le disque cible vierge
/// pour la préparation réelle de l'interface.
#[cfg(feature = "test-install")]
fn install_prepare_self_test() {
    use io_manager::install::PrepareError;
    let preview = io_manager::install::preview();
    // Un disque protégé (le média de démarrage, ou celui qui porte `C:`)
    // est refusé avant toute écriture, même quand l'aperçu ne rend aucun
    // plan.
    if preview.disk_flags & (abi::setup::SETUP_DISK_SYSTEM | abi::setup::SETUP_DISK_BOOT) != 0 {
        assert_eq!(io_manager::install::prepare(preview.disk_number, preview.plan_token), Err(PrepareError::Protected));
        log::info!("[m4] install: prepare refused the protected disk {}", preview.disk_number);
        return;
    }
    if preview.state != abi::setup::SETUP_READY {
        log::info!("[m4] install: no usable target (state {}), prepare skipped", preview.state);
        return;
    }
    // Un jeton qui ne décrit pas le plan n'écrit rien.
    assert_eq!(
        io_manager::install::prepare(preview.disk_number, preview.plan_token ^ 1),
        Err(PrepareError::TokenMismatch)
    );
    log::info!("[m4] install: prepare: a wrong token wrote nothing");
    let layout =
        io_manager::install::prepare(preview.disk_number, preview.plan_token).expect("the target disk prepares");
    let esp = &layout.partitions()[0];
    let system = &layout.partitions()[1];
    log::info!(
        "[m4] install: prepare: GPT written and re-read (ESP {}..{}, system {}..{})",
        esp.first_lba,
        esp.last_lba,
        system.first_lba,
        system.last_lba
    );
    // Le disque ne l'est plus : une seconde préparation est refusée.
    assert_eq!(io_manager::install::prepare(preview.disk_number, preview.plan_token), Err(PrepareError::NotBlank));
    log::info!("[m4] install: prepare: a second pass is refused (not blank)");
    // Le formatage : les deux volumes du plan en FAT32, vérifiés par le
    // montage du lecteur FAT du noyau sur chaque vue bornée. Reformatage
    // toléré : les volumes sont vides à ce stade.
    let (esp, system) =
        io_manager::install::format(preview.disk_number, preview.plan_token).expect("the volumes format");
    log::info!(
        "[m4] install: format: ESP {} sectors, system {} sectors, FAT32 mounted by the kernel",
        esp.total_sectors,
        system.total_sectors
    );
    // La copie : l'arbre du ramdisk vers le volume système (les fichiers de
    // boot passent par l'ESP de démarrage quand elle est FAT32 — sous QEMU,
    // l'ESP virtuelle FAT16 ne se monte pas et ils sautent).
    let report = io_manager::install::copy_files(preview.disk_number, preview.plan_token).expect("the copy");
    if report.boot_files != 0 {
        log::info!(
            "[m4] install: boot files: {} files, {} bytes to the ESP of disk {}",
            report.boot_files,
            report.boot_bytes,
            preview.disk_number
        );
    }
    log::info!(
        "[m4] install: copy: {} files, {} directories, {} bytes to disk {}",
        report.files,
        report.directories,
        report.bytes,
        preview.disk_number
    );
    // Le disque est installé : le démarrage suivant part de lui seul (le
    // scénario installed-boot ne garde que lui). Sans les fichiers de boot,
    // il ne démarrerait pas.
    if cfg!(feature = "test-install-reboot") {
        assert_ne!(report.boot_files, 0, "the boot files, for the next boot from the target");
        log::info!("[m4] install: the target is installed; resetting to boot from it");
        hal::power::reset();
    }
}

/// The registry write services from user mode (`cm`, `sys::registry`, M4),
/// on a hive mounted at `\REGISTRY\MACHINE\MinoWrite`: NtCreateKey makes a
/// key with a class, then opens it again; a volatile key relative to it, and
/// a durable one under that (refused); a key whose parent is missing, one
/// under a virtual key, bad options. NtSetValueKey writes a value, then
/// replaces it, read back through another handle; NtDeleteValueKey removes
/// it, then finds nothing; a handle without KEY_SET_VALUE writes nothing; an
/// unmapped buffer faults.
fn registry_write_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_CHILD_MUST_BE_VOLATILE,
        STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, STATUS_WAIT_0,
    };
    use abi::object::OBJ_CASE_INSENSITIVE;
    use abi::registry::{
        KEY_ALL_ACCESS, KEY_VALUE_PARTIAL_INFORMATION, REG_CREATED_NEW_KEY, REG_DWORD, REG_OPENED_EXISTING_KEY,
        REG_OPTION_VOLATILE, REG_SZ,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;
    use regf::builder::{build, KeyNode};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const KEY_READ: u32 = 0x0002_0019;
    const STATUS: u32 = DATA; // 16 statuses
    const HANDLE: u32 = DATA + 0x40; // 16 handles
    const DISPOSITION: u32 = DATA + 0x80; // 8 dispositions
    const DWORD_DATA: u32 = DATA + 0xA0;
    const TEXT_DATA: u32 = DATA + 0xA4; // "hi"
    const QUERY: u32 = DATA + 0xB0; // 0x20 bytes
    const QUERY_LENGTH: u32 = DATA + 0xD0;
    const OA: u32 = DATA + 0xD8; // 6 OBJECT_ATTRIBUTES of 24 bytes
    const US: usize = 0x168; // 8 UNICODE_STRING
    const FLUSHED: u32 = DATA + 0x3F8; // NtFlushKey's status
    const DONE: u32 = DATA + 0x3FC;

    // The hive comes from a file of the boot RAM disk, where NtFlushKey
    // writes it back.
    const HIVE_FILE: &str = "\\Device\\Ramdisk0\\MINOWRIT.HIV";
    let mut root = KeyNode::new("MINOWRITE");
    root.key_mut("Sub").set_value("Old", REG_DWORD, alloc::vec![1, 0, 0, 0]);
    let bytes = build(&root, "MINOWRIT.HIV");
    let open_file = |name: &str| {
        let object = ob::namespace().open(name, None, Some(&io_manager::FILE_TYPE), 0).expect(name);
        ob::downcast::<io_manager::File>(&object).expect("a file")
    };
    let file = open_file("\\Device\\Ramdisk0\\").create_child("MINOWRIT.HIV", false, 0).expect("the hive file");
    file.write(0, &bytes).expect("write the hive file");
    drop(file);
    let registry = cm::registry().expect("Cm initialised");
    let hive = cm::HiveFile::new(Arc::from(bytes)).expect("a hive").with_file(HIVE_FILE);
    cm::mount(&registry, "MACHINE", "MinoWrite", hive).expect("mount the test hive");

    let mut data = alloc::vec![0u8; 0x400];
    let mut strings = 0x1A8usize;
    let names = [
        "\\Registry\\Machine\\MinoWrite\\New",
        "Volatile",
        "Volatile\\Durable",
        "\\Registry\\Machine\\MinoWrite\\Missing\\X",
        "\\Registry\\Machine\\Direct",
        "\\Registry\\Machine\\MinoWrite\\Sub",
        "Value",
        "Old",
    ];
    for (i, text) in names.iter().enumerate() {
        let units: alloc::vec::Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        data[strings..strings + units.len()].copy_from_slice(&units);
        let at = US + 8 * i;
        let length = units.len() as u16;
        data[at..at + 2].copy_from_slice(&length.to_le_bytes());
        data[at + 2..at + 4].copy_from_slice(&length.to_le_bytes());
        data[at + 4..at + 8].copy_from_slice(&(DATA + strings as u32).to_le_bytes());
        strings += units.len().next_multiple_of(4);
        if i < 6 {
            let oa = (OA - DATA) as usize + 24 * i;
            data[oa..oa + 4].copy_from_slice(&24u32.to_le_bytes());
            data[oa + 8..oa + 12].copy_from_slice(&(DATA + at as u32).to_le_bytes());
            data[oa + 12..oa + 16].copy_from_slice(&OBJ_CASE_INSENSITIVE.to_le_bytes());
        }
    }
    assert!(strings <= 0x3F8, "the strings outgrew the data");
    data[(DWORD_DATA - DATA) as usize..][..4].copy_from_slice(&0x1234u32.to_le_bytes());
    data[(TEXT_DATA - DATA) as usize..][..6].copy_from_slice(&[b'h', 0, b'i', 0, 0, 0]);
    // Handle 4 starts non-zero: a failed create must zero it.
    data[(HANDLE - DATA) as usize + 16..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let oa = |i: u32| Arg::Value(OA + 24 * i);
    let handle = |i: u32| Arg::Value(HANDLE + 4 * i);
    let disposition = |i: u32| Arg::Value(DISPOSITION + 4 * i);
    let us = |i: u32| Arg::Value(DATA + (US as u32) + 8 * i);
    let status = |i: u32| STATUS + 4 * i;
    let (v, m) = (Arg::Value, Arg::Memory);
    let (create, set, delete) = (services::NtCreateKey, services::NtSetValueKey, services::NtDeleteValueKey);
    let mut code = Code::new();
    code.call_args(create, &[handle(0), v(KEY_ALL_ACCESS), oa(0), v(0), us(6), v(0), disposition(0)])
        .store_eax(status(0));
    code.call_args(create, &[handle(1), v(KEY_ALL_ACCESS), oa(0), v(0), v(0), v(0), disposition(1)])
        .store_eax(status(1));
    code.word(&[0xA1], HANDLE) // mov eax, [handle 0]
        .store_eax(OA + 24 + 4) // OA 1's RootDirectory
        .store_eax(OA + 48 + 4); // OA 2's
    code.call_args(create, &[handle(2), v(KEY_ALL_ACCESS), oa(1), v(0), v(0), v(REG_OPTION_VOLATILE), disposition(2)])
        .store_eax(status(2));
    code.call_args(create, &[handle(3), v(KEY_ALL_ACCESS), oa(2), v(0), v(0), v(0), disposition(3)])
        .store_eax(status(3));
    code.call_args(create, &[handle(4), v(KEY_ALL_ACCESS), oa(3), v(0), v(0), v(0), v(0)]).store_eax(status(4));
    code.call_args(create, &[handle(5), v(KEY_ALL_ACCESS), oa(4), v(0), v(0), v(0), disposition(5)])
        .store_eax(status(5));
    code.call_args(set, &[m(HANDLE), us(6), v(0), v(REG_SZ), v(TEXT_DATA), v(6)]).store_eax(status(6));
    code.call_args(set, &[m(HANDLE), us(6), v(0), v(REG_DWORD), v(DWORD_DATA), v(4)]).store_eax(status(7));
    let query = services::NtQueryValueKey;
    code.call_args(
        query,
        &[m(HANDLE + 4), us(6), v(KEY_VALUE_PARTIAL_INFORMATION), v(QUERY), v(0x20), v(QUERY_LENGTH)],
    )
    .store_eax(status(8));
    code.call_args(services::NtOpenKey, &[handle(9), v(KEY_READ), oa(5)]).store_eax(status(9));
    code.call_args(set, &[m(HANDLE + 36), us(7), v(0), v(REG_DWORD), v(DWORD_DATA), v(4)]).store_eax(status(10));
    code.call_args(delete, &[m(HANDLE + 36), us(7)]).store_eax(status(11));
    code.call_args(delete, &[m(HANDLE), us(6)]).store_eax(status(12));
    code.call_args(delete, &[m(HANDLE), us(6)]).store_eax(status(13));
    code.call_args(create, &[handle(14), v(KEY_ALL_ACCESS), oa(0), v(0), v(0), v(0x10), v(0)]).store_eax(status(14));
    code.call_args(set, &[m(HANDLE), us(7), v(0), v(REG_DWORD), v(0x10), v(4)]).store_eax(status(15));
    code.call_args(services::NtFlushKey, &[m(HANDLE)]).store_eax(FLUSHED);
    code.word(&[0xC7, 0x05], DONE).bytes(&1u32.to_le_bytes()).bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x800];
    assert!(code.0.len() <= text.len(), "the test program outgrew its slot");
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x800, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x400, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "regwrite.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the registry write test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let statuses: alloc::vec::Vec<NtStatus> = (0..16).map(|i| NtStatus(read(status(i)))).collect();
    let disposition_at = |i: u32| read(DISPOSITION + 4 * i);
    assert_eq!((statuses[0], disposition_at(0)), (STATUS_SUCCESS, REG_CREATED_NEW_KEY), "NtCreateKey makes New");
    assert_eq!((statuses[1], disposition_at(1)), (STATUS_SUCCESS, REG_OPENED_EXISTING_KEY), "then opens it");
    assert_eq!((statuses[2], disposition_at(2)), (STATUS_SUCCESS, REG_CREATED_NEW_KEY), "a volatile key under it");
    assert_eq!(statuses[3], STATUS_CHILD_MUST_BE_VOLATILE, "a durable key under a volatile one");
    assert_eq!((statuses[4], read(HANDLE + 16)), (STATUS_OBJECT_NAME_NOT_FOUND, 0), "no parent, handle zeroed");
    assert_eq!(statuses[5], STATUS_ACCESS_DENIED, "a key under a virtual key");
    assert_eq!((statuses[6], statuses[7]), (STATUS_SUCCESS, STATUS_SUCCESS), "NtSetValueKey, then again");
    assert_eq!(statuses[8], STATUS_SUCCESS, "the value read through the other handle");
    assert_eq!((read(QUERY + 4), read(QUERY + 8), read(QUERY + 12)), (REG_DWORD, 4, 0x1234), "replaced: a DWORD");
    assert_eq!(statuses[9], STATUS_SUCCESS, "Sub opened for reading");
    assert_eq!((statuses[10], statuses[11]), (STATUS_ACCESS_DENIED, STATUS_ACCESS_DENIED), "without KEY_SET_VALUE");
    assert_eq!((statuses[12], statuses[13]), (STATUS_SUCCESS, STATUS_OBJECT_NAME_NOT_FOUND), "deleted once");
    assert_eq!(statuses[14], STATUS_INVALID_PARAMETER, "an unknown create option");
    assert_eq!(statuses[15], STATUS_ACCESS_VIOLATION, "data at an unmapped address");
    assert_eq!(NtStatus(read(FLUSHED)), STATUS_SUCCESS, "NtFlushKey");
    {
        // What NtFlushKey wrote: New with its class, its volatile key left
        // out, Value deleted, Sub untouched.
        let written = open_file(HIVE_FILE).read_all().expect("read the hive file back");
        let hive = regf::Hive::parse(&written).expect("a hive");
        let root = hive.root().expect("its root");
        let new = root.open("New").expect("read").expect("New, written");
        let class: alloc::vec::Vec<u16> = new.class().expect("read").expect("a class").units().collect();
        assert_eq!(class, "Value".encode_utf16().collect::<alloc::vec::Vec<_>>(), "its class");
        assert!(new.open("Volatile").expect("read").is_none(), "a volatile key is not written");
        assert!(new.value("Value").expect("read").is_none(), "deleted before the flush");
        let old = root.open("Sub").expect("read").expect("Sub").value("Old").expect("read").expect("Old");
        assert_eq!(&*old.data().expect("read"), &[1, 0, 0, 0]);
    }

    let ns = ob::namespace();
    let open = |name: &str| {
        let object = ns.open(name, None, Some(&cm::KEY_TYPE), 0).expect(name);
        ob::downcast::<cm::Key>(&object).expect("a key")
    };
    let new = open("\\REGISTRY\\MACHINE\\MinoWrite\\New");
    let facts = new.facts().expect("facts");
    assert_eq!((facts.class.as_slice(), facts.values, facts.subkeys), (&[86u16, 97, 108, 117, 101][..], 0, 1));
    assert!(open("\\REGISTRY\\MACHINE\\MinoWrite\\New\\Volatile").is_volatile());
    let old = open("\\REGISTRY\\MACHINE\\MinoWrite\\Sub").value(&[79, 108, 100]).expect("read").expect("Old");
    assert_eq!(old.data, [1, 0, 0, 0], "untouched");

    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the test program did not end");
    drop(process);
    ps::wait_for_reaper();
    cm::unmount(&registry, "MACHINE", "MinoWrite").expect("unmount the test hive");
    log::info!(
        "[smoke] Cm: registry writes from user mode: NtCreateKey (new, existing, volatile), NtSetValueKey, \
         NtDeleteValueKey, NtFlushKey (the hive written back to its file)"
    );
}

/// User-mode callbacks (`ps::callback`, `ke::callout`, `hal::callout`):
/// for this test, `int 2Ah` makes the callback `3 + level` through the
/// program's own dispatcher (no ntdll here), which mimics ntdll's. Each
/// callback checks its argument, stays 50 ms in user mode (clock interrupts
/// land on its initial stack), makes a system service, calls back one level
/// deeper, then returns its output through `int 2Bh` (even levels) or
/// NtCallbackReturn (odd levels); the deepest returns STATUS_UNSUCCESSFUL.
/// The first level leaves 10 KiB of kernel stack in use, so the kernel
/// stack grows; the program finds its stack, its registers and its SEH
/// list as they were.
fn user_callback_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_INVALID_HANDLE, STATUS_NO_CALLBACK_ACTIVE, STATUS_UNSUCCESSFUL, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use hal::trap::KTrapFrame;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const DEPTH: u32 = 8;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DISPATCH: u32 = IMAGE_BASE + 0x1100;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const DONE: u32 = DATA;
    const MAIN_RESULT: u32 = DATA + 0x04;
    const ESP_BEFORE: u32 = DATA + 0x08;
    const ESP_AFTER: u32 = DATA + 0x0C;
    const KEPT: u32 = DATA + 0x10; // EBX, ESI, EDI, EBP
    const SEH_BEFORE: u32 = DATA + 0x20;
    const SEH_AFTER: u32 = DATA + 0x24;
    const NO_CALLBACK: u32 = DATA + 0x28;
    const SEEN_ARGUMENT: u32 = DATA + 0x40;
    const SEEN_LENGTH: u32 = DATA + 0x60;
    const CLOSED: u32 = DATA + 0x80;
    const INNER: u32 = DATA + 0xA0;
    const OUTPUT: u32 = DATA + 0xC0;
    const INTERRUPT_TIME: u32 = 0x7FFE_0008;
    const KEPT_VALUES: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];
    const ARGUMENT: u32 = 0x4D49_4E00;
    const OUTPUT_TAG: u32 = 0xC0DE_0000;

    static LEVEL: AtomicU32 = AtomicU32::new(0);
    static LOWEST_BOTTOM: AtomicU64 = AtomicU64::new(u64::MAX);

    /// `f`, with 10 KiB more of the kernel stack in use: the callbacks need
    /// it to grow. In a frame of its own, which only the first level has.
    #[inline(never)]
    fn with_ballast<T>(f: impl FnOnce() -> T) -> T {
        let ballast = core::hint::black_box([0u8; 10 * 1024]);
        let result = f();
        core::hint::black_box(&ballast);
        result
    }

    /// `int 2Ah`, for this test: the callback of the next level.
    fn callback_gate(frame: &mut KTrapFrame) {
        x86_64::instructions::interrupts::enable();
        let level = LEVEL.fetch_add(1, Ordering::Relaxed);
        let argument = (ARGUMENT | level).to_le_bytes();
        let result = if level == 0 {
            with_ballast(|| ps::callback::user_mode_callback_through(DISPATCH, 3, &argument, 16))
        } else {
            ps::callback::user_mode_callback_through(DISPATCH, 3 + level, &argument, 16)
        };
        LEVEL.fetch_sub(1, Ordering::Relaxed);
        if let Some(stack) = ps::ethread::current_thread().and_then(|thread| thread.kernel_stack()) {
            LOWEST_BOTTOM.fetch_min(stack.bottom, Ordering::Relaxed);
        }
        frame.rax = u64::from(match result {
            Ok(output) if output.len() == 4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            Ok(_) => u32::MAX,
            Err(status) => status.0,
        });
        x86_64::instructions::interrupts::disable();
    }

    let mut main = Code::new();
    main.bytes(&[0x64, 0xA1, 0, 0, 0, 0]) // mov eax, fs:[0]
        .store_eax(SEH_BEFORE)
        .word(&[0xBB], KEPT_VALUES[0]) // mov ebx, …
        .word(&[0xBE], KEPT_VALUES[1]) // mov esi, …
        .word(&[0xBF], KEPT_VALUES[2]) // mov edi, …
        .word(&[0xBD], KEPT_VALUES[3]) // mov ebp, …
        .word(&[0x89, 0x25], ESP_BEFORE) // mov [ESP_BEFORE], esp
        .bytes(&[0xCD, 0x2A])
        .word(&[0x89, 0x25], ESP_AFTER)
        .store_eax(MAIN_RESULT)
        .word(&[0x89, 0x1D], KEPT)
        .word(&[0x89, 0x35], KEPT + 4)
        .word(&[0x89, 0x3D], KEPT + 8)
        .word(&[0x89, 0x2D], KEPT + 12)
        .bytes(&[0x64, 0xA1, 0, 0, 0, 0])
        .store_eax(SEH_AFTER)
        .call(services::NtCallbackReturn, &[0, 0, 0])
        .store_eax(NO_CALLBACK)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .bytes(&[0xEB, 0xFE]);
    // The dispatcher, at [ESP]: 0, the index, the argument and its length.
    let mut dispatch = Code::new();
    dispatch
        .bytes(&[0x83, 0xC4, 0x04]) // add esp, 4
        .bytes(&[0x5A]) // pop edx: the index
        .bytes(&[0x8B, 0x04, 0x24, 0x8B, 0x00]) // mov eax, [esp]; mov eax, [eax]
        .bytes(&[0x8D, 0x4A, 0xFD]) // lea ecx, [edx - 3]: the level
        .word(&[0x89, 0x04, 0x8D], SEEN_ARGUMENT) // mov [SEEN_ARGUMENT + ecx * 4], eax
        .bytes(&[0x8B, 0x44, 0x24, 0x04]) // mov eax, [esp + 4]
        .word(&[0x89, 0x04, 0x8D], SEEN_LENGTH)
        // A new head for the SEH list, which the kernel puts back.
        .word(&[0x64, 0xC7, 0x05], 0)
        .bytes(&0x0BAD_C0DEu32.to_le_bytes())
        // 50 ms of interrupt time in user mode.
        .word(&[0x8B, 0x1D], INTERRUPT_TIME) // mov ebx, [INTERRUPT_TIME]
        .word(&[0x81, 0xC3], 50 * MS as u32) // add ebx, …
        .word(&[0xA1], INTERRUPT_TIME) // mov eax, [INTERRUPT_TIME]
        .bytes(&[0x29, 0xD8, 0x78, 0xF7]) // sub eax, ebx; js back
        .bytes(&[0x51]) // push ecx
        .call(services::NtClose, &[0x1234])
        .bytes(&[0x59]) // pop ecx
        .word(&[0x89, 0x04, 0x8D], CLOSED)
        .bytes(&[0x83, 0xF9, (DEPTH - 1) as u8, 0x73, 0x0B]) // cmp ecx, DEPTH - 1; jae over the next 11 bytes
        .bytes(&[0x51, 0xCD, 0x2A, 0x59]) // push ecx; int 2Ah; pop ecx
        .word(&[0x89, 0x04, 0x8D], INNER)
        .bytes(&[0x89, 0xC8]) // mov eax, ecx
        .word(&[0x0D], OUTPUT_TAG) // or eax, …
        .word(&[0x89, 0x04, 0x8D], OUTPUT)
        .bytes(&[0x31, 0xDB]) // xor ebx, ebx: the status
        .bytes(&[0x83, 0xF9, (DEPTH - 1) as u8, 0x75, 0x05]) // cmp ecx, DEPTH - 1; jne over the next 5 bytes
        .word(&[0xBB], STATUS_UNSUCCESSFUL.0)
        .word(&[0x8D, 0x04, 0x8D], OUTPUT) // lea eax, [OUTPUT + ecx * 4]
        .bytes(&[0xF6, 0xC1, 0x01, 0x75, 0x0D]) // test cl, 1; jnz over the next 13 bytes
        // int 2Bh: the output in ECX, its length in EDX, the status in EAX.
        .bytes(&[0x89, 0xC1]) // mov ecx, eax
        .word(&[0xBA], 4)
        .bytes(&[0x89, 0xD8, 0xCD, 0x2B, 0xEB, 0xFE]) // mov eax, ebx; int 2Bh; jmp $
        // NtCallbackReturn(output, 4, status).
        .bytes(&[0x53, 0x6A, 0x04, 0x50, 0x89, 0xE2]) // push ebx; push 4; push eax; mov edx, esp
        .word(&[0xB8], services::NtCallbackReturn)
        .bytes(&[0xCD, 0x2E, 0xEB, 0xFE]);
    let mut text = [0xCC; 0x200];
    text[..main.0.len()].copy_from_slice(&main.0);
    text[0x100..0x100 + dispatch.0.len()].copy_from_slice(&dispatch.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x200, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x100, &[0u8; 0x100], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "callback.exe", false).expect("a process");
    hal::trap::set_trap_hook(0x2A, Some(callback_gate));
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let initial = thread.kernel_stack().expect("a kernel stack");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 500, "the callback program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    sys::gates::install();
    for level in 0..DEPTH {
        let at = 4 * level;
        assert_eq!(read(SEEN_ARGUMENT + at), ARGUMENT | level, "the argument of level {level}");
        assert_eq!(read(SEEN_LENGTH + at), 4, "the argument length of level {level}");
        assert_eq!(NtStatus(read(CLOSED + at)), STATUS_INVALID_HANDLE, "a service in the callback of level {level}");
    }
    for level in 0..DEPTH - 1 {
        let expected = if level + 1 == DEPTH - 1 { STATUS_UNSUCCESSFUL.0 } else { OUTPUT_TAG | (level + 1) };
        assert_eq!(read(INNER + 4 * level), expected, "what the callback of level {} gave", level + 1);
    }
    assert_eq!(read(MAIN_RESULT), OUTPUT_TAG, "what the first callback gave");
    assert_eq!(read(ESP_AFTER), read(ESP_BEFORE), "the user stack moved across the callbacks");
    let kept = [read(KEPT), read(KEPT + 4), read(KEPT + 8), read(KEPT + 12)];
    assert_eq!(kept, KEPT_VALUES, "EBX, ESI, EDI or EBP changed across the callbacks");
    assert_eq!(read(SEH_AFTER), read(SEH_BEFORE), "the SEH list was not put back");
    assert_eq!(NtStatus(read(NO_CALLBACK)), STATUS_NO_CALLBACK_ACTIVE, "NtCallbackReturn without a callback");
    let lowest = LOWEST_BOTTOM.load(Ordering::Relaxed);
    assert!(lowest < initial.bottom, "the kernel stack did not grow for the callbacks");
    ps::terminate_process(process.clone(), NtStatus(0x600D)).expect("end the test program");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!(ended, STATUS_WAIT_0, "the callback program did not end");
    ps::wait_for_reaper();
    log::info!(
        "[smoke] callbacks: {DEPTH} nested user-mode callbacks, preempted and calling services, back by int 2Bh and \
         NtCallbackReturn; kernel stack grown in place to {} KiB",
        (initial.top - lowest) / 1024
    );
}

/// The user-mode gates (`sys::gates`, `hal::trap`, M3): from a Ps process,
/// `int 2Ah` gives the tick count, `int 2Eh` keeps EBX, ESI, EDI, EBP and FS
/// across a system service, `int 2Dh` prints through DbgPrint and skips the
/// byte after it (the `int 3` of ntdll), `int 2Bh` has no callback to return
/// from, and `int 2Ch`, without an exception dispatcher, ends the process
/// with `STATUS_ASSERTION_FAILURE`.
fn trap_gate_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ASSERTION_FAILURE, STATUS_INVALID_HANDLE, STATUS_NO_CALLBACK_ACTIVE, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    const TICKS: u32 = DATA;
    const CLOSED: u32 = DATA + 0x04;
    const KEPT: u32 = DATA + 0x08; // EBX, ESI, EDI, EBP
    const TEB_SELF: u32 = DATA + 0x18;
    const PRINTED: u32 = DATA + 0x1C;
    const CALLBACK: u32 = DATA + 0x20;
    const DONE: u32 = DATA + 0x24;
    const GO: u32 = DATA + 0x28;
    const AFTER_ASSERTION: u32 = DATA + 0x2C;
    // DbgPrompt: the length of the answer, the answer, the prompt.
    const PROMPTED: u32 = DATA + 0x30;
    const ANSWER: u32 = DATA + 0x34;
    const MESSAGE: u32 = DATA + 0x40;
    const TEXT: &[u8] = b"hello from Mino user mode\n";
    const PROMPT: u32 = DATA + 0x60;
    const QUESTION: &[u8] = b"(boipt)? ";
    const KEPT_VALUES: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];

    let mut code = Code::new();
    code.bytes(&[0xCD, 0x2A])
        .store_eax(TICKS)
        // Across exactly one gate, so that two faults cannot cancel out.
        .word(&[0xBB], KEPT_VALUES[0]) // mov ebx, …
        .word(&[0xBE], KEPT_VALUES[1]) // mov esi, …
        .word(&[0xBF], KEPT_VALUES[2]) // mov edi, …
        .word(&[0xBD], KEPT_VALUES[3]) // mov ebp, …
        .call(services::NtClose, &[0x1234])
        .store_eax(CLOSED)
        .word(&[0x89, 0x1D], KEPT) // mov [KEPT], ebx
        .word(&[0x89, 0x35], KEPT + 4) // mov [KEPT + 4], esi
        .word(&[0x89, 0x3D], KEPT + 8) // mov [KEPT + 8], edi
        .word(&[0x89, 0x2D], KEPT + 12) // mov [KEPT + 12], ebp
        .bytes(&[0x64, 0xA1, 0x18, 0, 0, 0]) // mov eax, fs:[0x18]
        .store_eax(TEB_SELF)
        // DebugService(BREAKPOINT_PRINT, MESSAGE, length), then `inc eax`
        // where ntdll has its `int 3`: skipped, EAX stays the status.
        .word(&[0xB8], 1)
        .word(&[0xB9], MESSAGE)
        .word(&[0xBA], TEXT.len() as u32)
        .bytes(&[0xCD, 0x2D, 0x40])
        .store_eax(PRINTED)
        // DebugService(BREAKPOINT_PROMPT, PROMPT, length, ANSWER, 4): the
        // length of the answer in EAX.
        .word(&[0xB8], 2)
        .word(&[0xB9], PROMPT)
        .word(&[0xBA], QUESTION.len() as u32)
        .word(&[0xBB], ANSWER)
        .word(&[0xBF], 4)
        .bytes(&[0xCD, 0x2D, 0x40])
        .store_eax(PROMPTED)
        .bytes(&[0xCD, 0x2B])
        .store_eax(CALLBACK)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .word(&[0x83, 0x3D], GO)
        .bytes(&[0x00, 0x74, 0xF7]) // until [GO] != 0
        .bytes(&[0xCD, 0x2C])
        .store_eax(AFTER_ASSERTION)
        .bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x100];
    text[..code.0.len()].copy_from_slice(&code.0);
    let mut data = [0u8; 0x80];
    data[0x40..0x40 + TEXT.len()].copy_from_slice(TEXT);
    data[0x60..0x60 + QUESTION.len()].copy_from_slice(QUESTION);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x100, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x80, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "gates.exe", false).expect("a process");
    let before = hal::timer::get_tick_count() as u32;
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the gate test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    let after = hal::timer::get_tick_count() as u32;
    let ticks = read(TICKS);
    assert!((before..=after).contains(&ticks), "int 2Ah gave {ticks}, not in [{before}, {after}]");
    assert_eq!(NtStatus(read(CLOSED)), STATUS_INVALID_HANDLE, "int 2Eh");
    let kept = [read(KEPT), read(KEPT + 4), read(KEPT + 8), read(KEPT + 12)];
    assert_eq!(kept, KEPT_VALUES, "a gate lost EBX, ESI, EDI or EBP");
    assert_eq!(read(TEB_SELF), thread.teb(), "a gate lost FS");
    assert_eq!(read(PRINTED), 0, "int 2Dh did not skip the byte after it");
    assert_eq!((read(PROMPTED), read(ANSWER)), (1, u32::from(b'i')), "DbgPrompt: no debugger answers `i`");
    assert_eq!(NtStatus(read(CALLBACK)), STATUS_NO_CALLBACK_ACTIVE, "int 2Bh");

    process.write_memory(u64::from(GO), &1u32.to_le_bytes()).expect("let the program go on");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, STATUS_ASSERTION_FAILURE), "int 2Ch");
    ps::wait_for_reaper();
    log::info!("[smoke] gates: int 2Ah to 2Eh from user mode, registers kept across them, DbgPrompt answered");
}

/// The user-mode exceptions (`sys::exceptions`, `ke::exception`, M3): a Ps
/// process whose exception dispatcher stands in for ntdll's takes a write to
/// address 0, `int 3`, `ud2`, a division by zero, `hlt`, a selector past the
/// GDT and `int 2Ch` with FS null, each with its code, address and
/// parameters, FS on the TEB, and a CONTEXT that NtContinue resumes past the
/// instruction; NtRaiseException raises an exception from a context and
/// refuses 16 parameters, NtContinue a context it cannot read; a second
/// chance ends the process with the code.
fn exception_self_test() {
    use abi::context::{CONTEXT_CONTROL, CONTEXT_INTEGER};
    use abi::exception::{ExceptionRecord32, BREAKPOINT_BREAK, EXCEPTION_READ_FAULT, EXCEPTION_WRITE_FAULT};
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_ASSERTION_FAILURE, STATUS_BREAKPOINT, STATUS_ILLEGAL_INSTRUCTION,
        STATUS_INTEGER_DIVIDE_BY_ZERO, STATUS_INVALID_PARAMETER, STATUS_PRIVILEGED_INSTRUCTION, STATUS_WAIT_0,
    };
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const TEXT: u32 = IMAGE_BASE + 0x1000;
    const DISPATCHER: u32 = TEXT + 0x200;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    // The dispatcher's: its next slot, the bytes it skips, whether it gives
    // up (second chance), and what its system service returned.
    const SLOT: u32 = DATA;
    const SKIP: u32 = DATA + 0x04;
    const SECOND: u32 = DATA + 0x08;
    const FAILED: u32 = DATA + 0x0C;
    // Handshake with the kernel.
    const DONE: u32 = DATA + 0x10;
    const GO: u32 = DATA + 0x14;
    // ESP before the faults; EBX and ESP after them; EBX, ESP and EAX after
    // NtRaiseException, then what it returned; the two refusals.
    const ESP_BEFORE: u32 = DATA + 0x18;
    const KEPT: u32 = DATA + 0x1C;
    const RAISED: u32 = DATA + 0x24;
    const TOO_MANY: u32 = DATA + 0x34;
    const BAD_CONTEXT: u32 = DATA + 0x38;
    const RECORD: u32 = DATA + 0x40;
    const BAD_RECORD: u32 = DATA + 0x90;
    // One slot per exception: code, address, parameter count, two
    // parameters, EIP, EBX and ESP of the context, then the TEB through FS.
    const SLOTS: u32 = DATA + 0x100;
    const SLOT_SIZE: u32 = 0x40;
    const CONTEXT: u32 = DATA + 0x400;
    const MAGIC: u32 = 0x5EB0_0001;
    const RAISED_EBX: u32 = 0x5EB0_0002;
    const RAISED_EAX: u32 = 0x5EB0_0003;
    const RAISED_CODE: u32 = 0xE000_1234;
    const RAISED_AT: u32 = 0x1122_3344;

    /// `mov dword [SKIP], length`, then the faulting instruction: its
    /// address.
    fn fault(code: &mut Code, instruction: &[u8]) -> u32 {
        code.word(&[0xC7, 0x05], SKIP).bytes(&(instruction.len() as u32).to_le_bytes());
        let at = TEXT + code.0.len() as u32;
        code.bytes(instruction);
        at
    }

    let mut code = Code::new();
    code.word(&[0x89, 0x25], ESP_BEFORE) // mov [ESP_BEFORE], esp
        .word(&[0xBB], MAGIC); // mov ebx, MAGIC
    let write = fault(&mut code, &[0xA3, 0, 0, 0, 0]); // mov [0], eax
    let int3 = fault(&mut code, &[0xCC]);
    let ud2 = fault(&mut code, &[0x0F, 0x0B]);
    code.bytes(&[0x31, 0xC9]); // xor ecx, ecx
    let divide = fault(&mut code, &[0xF7, 0xF1]); // div ecx
    let hlt = fault(&mut code, &[0xF4]);
    code.word(&[0xB8], 0xFFFB); // mov eax, a selector past the GDT
    let selector = fault(&mut code, &[0x8E, 0xD8]); // mov ds, eax
    code.bytes(&[0x31, 0xC0, 0x8E, 0xE0]); // xor eax, eax; mov fs, eax
    let assertion = fault(&mut code, &[0xCD, 0x2C]);
    code.word(&[0x89, 0x1D], KEPT) // mov [KEPT], ebx
        .word(&[0x89, 0x25], KEPT + 4) // mov [KEPT + 4], esp
        .word(&[0xC7, 0x05], SKIP)
        .bytes(&0u32.to_le_bytes())
        .word(&[0x89, 0x25], CONTEXT + 0xC4) // the context's Esp
        .call(services::NtRaiseException, &[RECORD, CONTEXT, 1])
        .store_eax(RAISED + 12);
    // Where the context of NtRaiseException resumes.
    let resume = TEXT + code.0.len() as u32;
    code.store_eax(RAISED + 8)
        .word(&[0x89, 0x1D], RAISED) // mov [RAISED], ebx
        .word(&[0x89, 0x25], RAISED + 4) // mov [RAISED + 4], esp
        .call(services::NtRaiseException, &[BAD_RECORD, CONTEXT, 1])
        .store_eax(TOO_MANY)
        .call(services::NtContinue, &[0x10, 0])
        .store_eax(BAD_CONTEXT)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .word(&[0x83, 0x3D], GO) // cmp dword [GO], 0
        .bytes(&[0x00, 0x74, 0xF7]) // je back to the cmp
        .word(&[0xC7, 0x05], SECOND)
        .bytes(&1u32.to_le_bytes());
    // A code of its own: an exception at the wrong place cannot end the
    // process with it.
    fault(&mut code, &[0x0F, 0x0B]);
    code.bytes(&[0xEB, 0xFE]);
    let main = code.0;
    assert!(main.len() <= 0x200, "the test program outgrew its slot");

    // The dispatcher, entered with ESP on the addresses of the record and
    // the context: it fills its slot, then NtContinue(context + skip, FALSE),
    // or NtRaiseException(record, context, FALSE) in second chance.
    let mut resume_code = Code::new();
    resume_code
        .bytes(&[0x6A, 0x00, 0x56, 0x89, 0xE2]) // push 0; push esi; mov edx, esp
        .word(&[0xB8], services::NtContinue)
        .bytes(&[0xCD, 0x2E])
        .store_eax(FAILED)
        .bytes(&[0xEB, 0xFE]);
    let mut dispatcher = Code::new();
    dispatcher
        .bytes(&[0x8B, 0x1C, 0x24]) // mov ebx, [esp]: the record
        .bytes(&[0x8B, 0x74, 0x24, 0x04]) // mov esi, [esp + 4]: the context
        .word(&[0x8B, 0x3D], SLOT); // mov edi, [SLOT]
                                    // The record's code, address, parameter count and two parameters:
                                    // mov eax, [ebx + offset]; mov [edi + 4i], eax.
    for (i, offset) in [0x00u8, 0x0C, 0x10, 0x14, 0x18].into_iter().enumerate() {
        dispatcher.bytes(&[0x8B, 0x43, offset, 0x89, 0x47, 4 * i as u8]);
    }
    // The context's Eip, Ebx and Esp: mov eax, [esi + offset]; mov [edi + 4i], eax.
    for (i, offset) in [0xB8u32, 0xA4, 0xC4].into_iter().enumerate() {
        dispatcher.word(&[0x8B, 0x86], offset).bytes(&[0x89, 0x47, 4 * (5 + i) as u8]);
    }
    dispatcher
        .bytes(&[0x64, 0xA1, 0x18, 0, 0, 0]) // mov eax, fs:[0x18]
        .bytes(&[0x89, 0x47, 0x20]) // mov [edi + 0x20], eax
        .word(&[0x83, 0x05], SLOT) // add dword [SLOT], SLOT_SIZE
        .bytes(&[SLOT_SIZE as u8])
        .word(&[0xA1], SKIP) // mov eax, [SKIP]
        .word(&[0x01, 0x86], 0xB8) // add [esi + Eip], eax
        .word(&[0x83, 0x3D], SECOND) // cmp dword [SECOND], 0
        .bytes(&[0x00, 0x75, resume_code.0.len() as u8]) // jne past NtContinue
        .bytes(&resume_code.0)
        .bytes(&[0x6A, 0x00, 0x56, 0x53, 0x89, 0xE2]) // push 0; push esi; push ebx; mov edx, esp
        .word(&[0xB8], services::NtRaiseException)
        .bytes(&[0xCD, 0x2E])
        .store_eax(FAILED)
        .bytes(&[0xEB, 0xFE]);
    assert!(dispatcher.0.len() <= 0x100, "the dispatcher outgrew its slot");

    let mut text = [0xCC; 0x300];
    text[..main.len()].copy_from_slice(&main);
    text[0x200..0x200 + dispatcher.0.len()].copy_from_slice(&dispatcher.0);
    let mut data = [0u8; 0x700];
    let mut put = |addr: u32, value: u32| {
        let at = (addr - DATA) as usize;
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(SLOT, SLOTS);
    // The context of NtRaiseException: it resumes after the call, with its
    // own EBX.
    put(CONTEXT, CONTEXT_CONTROL | CONTEXT_INTEGER);
    put(CONTEXT + 0xA4, RAISED_EBX);
    put(CONTEXT + 0xB0, RAISED_EAX);
    put(CONTEXT + 0xB8, resume);
    put(CONTEXT + 0xC0, 0x202);
    put(BAD_RECORD + 0x10, 16);
    let record = ExceptionRecord32::new(RAISED_CODE, RAISED_AT, &[0xAAAA, 0xBBBB]);
    let at = (RECORD - DATA) as usize;
    data[at..at + 0x50].copy_from_slice(record.as_bytes());
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x300, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x700, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "seh.exe", false).expect("a process");
    // ntdll's KiUserExceptionDispatcher, for every process, while it runs.
    ke::exception::set_user_exception_dispatcher(DISPATCHER);
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, TEXT, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the exception test program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }
    assert_eq!(read(FAILED), 0, "NtContinue failed in the dispatcher");
    let slot = |i: u32| core::array::from_fn::<u32, 9, _>(|j| read(SLOTS + SLOT_SIZE * i + 4 * j as u32));
    let esp = read(ESP_BEFORE);
    let teb = thread.teb();
    let faults: [(NtStatus, u32, &[u32], &str); 7] = [
        (STATUS_ACCESS_VIOLATION, write, &[EXCEPTION_WRITE_FAULT, 0], "a write to address 0"),
        (STATUS_BREAKPOINT, int3, &[BREAKPOINT_BREAK], "int 3"),
        (STATUS_ILLEGAL_INSTRUCTION, ud2, &[], "ud2"),
        (STATUS_INTEGER_DIVIDE_BY_ZERO, divide, &[], "a division by zero"),
        (STATUS_PRIVILEGED_INSTRUCTION, hlt, &[], "hlt"),
        (STATUS_ACCESS_VIOLATION, selector, &[EXCEPTION_READ_FAULT, u32::MAX], "a selector past the GDT"),
        (STATUS_ASSERTION_FAILURE, assertion, &[], "int 2Ch with FS null"),
    ];
    for (i, &(code, at, parameters, what)) in faults.iter().enumerate() {
        let [got, address, count, first, second, eip, ebx, context_esp, fs_teb] = slot(i as u32);
        assert_eq!((NtStatus(got), address, eip), (code, at, at), "{what}: code, address, context EIP");
        assert_eq!(count as usize, parameters.len(), "{what}: parameter count");
        assert_eq!(&[first, second][..parameters.len()], parameters, "{what}: parameters");
        assert_eq!((ebx, context_esp), (MAGIC, esp), "{what}: context EBX and ESP");
        assert_eq!(fs_teb, teb, "{what}: the dispatcher's FS is not on the TEB");
    }
    assert_eq!((read(KEPT), read(KEPT + 4)), (MAGIC, esp), "NtContinue did not restore EBX and ESP");
    assert_eq!(
        slot(faults.len() as u32),
        [RAISED_CODE, RAISED_AT, 2, 0xAAAA, 0xBBBB, resume, RAISED_EBX, esp, teb],
        "the record and context of NtRaiseException"
    );
    assert_eq!(
        (read(RAISED), read(RAISED + 4), read(RAISED + 8), read(RAISED + 12)),
        (RAISED_EBX, esp, RAISED_EAX, 0),
        "the thread did not resume from the context of NtRaiseException"
    );
    assert_eq!(NtStatus(read(TOO_MANY)), STATUS_INVALID_PARAMETER, "NtRaiseException with 16 parameters");
    assert_eq!(NtStatus(read(BAD_CONTEXT)), STATUS_ACCESS_VIOLATION, "NtContinue of an unreadable context");

    process.write_memory(u64::from(GO), &1u32.to_le_bytes()).expect("let the program go on");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, STATUS_ILLEGAL_INSTRUCTION), "the second chance");
    ke::exception::set_user_exception_dispatcher(0);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] exceptions: faults, int 3 and NtRaiseException reach a user-mode dispatcher, NtContinue resumes"
    );
}

/// User APCs (`ke::apc`, `sys::apc`, M3): a Ps process whose APC dispatcher
/// stands in for ReactOS ntdll's (its SEH record between the CONTEXT and the
/// interrupted ESP) queues two APCs to itself, which a non-alertable wait
/// leaves queued and an alertable one runs in order, then returns
/// STATUS_USER_APC with its registers and its stack back; NtTestAlert runs a
/// third; an APC
/// that the kernel queues ends an alertable wait already blocked; a fifth
/// stays queued through a non-alertable wait, and is run down with the
/// process. A bad handle is refused.
fn user_apc_self_test() {
    use abi::ntstatus::{NtStatus, STATUS_INVALID_HANDLE, STATUS_SUCCESS, STATUS_USER_APC, STATUS_WAIT_0};
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD};
    use abi::services;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const TEXT: u32 = IMAGE_BASE + 0x1000;
    const DISPATCHER: u32 = TEXT + 0x200;
    const ROUTINE: u32 = TEXT + 0x280;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    // The routine's next log entry; what NtContinue returned to the
    // dispatcher.
    const LOG: u32 = DATA;
    const FAILED: u32 = DATA + 0x04;
    // Handshake with the kernel.
    const DONE: u32 = DATA + 0x08;
    const GO: u32 = DATA + 0x0C;
    const WAITING: u32 = DATA + 0x10;
    // Statuses, and the log pointer at two points.
    const QUEUED: u32 = DATA + 0x14; // two, then the bad handle
    const NON_ALERTABLE: u32 = DATA + 0x20;
    const NOT_YET: u32 = DATA + 0x24;
    const DELAYED: u32 = DATA + 0x28;
    const KEPT: u32 = DATA + 0x2C; // EBX, ESP
    const ESP_BEFORE: u32 = DATA + 0x34;
    const TESTED: u32 = DATA + 0x38; // NtQueueApcThread, NtTestAlert
    const WOKEN: u32 = DATA + 0x40;
    const STILL: u32 = DATA + 0x44; // NtQueueApcThread, NtDelayExecution
    const AFTER: u32 = DATA + 0x4C;
    // The arguments of the alertable wait, read back after its APCs.
    const ARGUMENTS: u32 = DATA + 0x60;
    // LARGE_INTEGER intervals: 10 ms and 5 s, relative.
    const SHORT: u32 = DATA + 0x50;
    const LONG: u32 = DATA + 0x58;
    // One entry per APC run: its context and two arguments.
    const LOG_START: u32 = DATA + 0x100;
    const MAGIC: u32 = 0xA9C0_0001;

    let queue = |code: &mut Code, first: u32| {
        code.call(services::NtQueueApcThread, &[NT_CURRENT_THREAD, ROUTINE, first, first + 1, first + 2]);
    };
    let mut code = Code::new();
    code.word(&[0x89, 0x25], ESP_BEFORE) // mov [ESP_BEFORE], esp
        .word(&[0xBB], MAGIC); // mov ebx, MAGIC
    queue(&mut code, 0x11);
    code.store_eax(QUEUED);
    queue(&mut code, 0x21);
    code.store_eax(QUEUED + 4)
        .call(services::NtQueueApcThread, &[0x1234, ROUTINE, 0, 0, 0])
        .store_eax(QUEUED + 8)
        .call(services::NtDelayExecution, &[0, SHORT])
        .store_eax(NON_ALERTABLE)
        .word(&[0xA1], LOG) // mov eax, [LOG]
        .store_eax(NOT_YET)
        // NtDelayExecution(TRUE, LONG), its arguments left on the stack
        // through the APCs, then read back.
        .word(&[0x68], LONG)
        .bytes(&[0x6A, 0x01, 0x89, 0xE2]) // push 1; mov edx, esp
        .word(&[0xB8], services::NtDelayExecution)
        .bytes(&[0xCD, 0x2E])
        .store_eax(DELAYED)
        .bytes(&[0x8B, 0x0C, 0x24]) // mov ecx, [esp]
        .word(&[0x89, 0x0D], ARGUMENTS) // mov [ARGUMENTS], ecx
        .bytes(&[0x8B, 0x4C, 0x24, 0x04]) // mov ecx, [esp + 4]
        .word(&[0x89, 0x0D], ARGUMENTS + 4)
        .bytes(&[0x83, 0xC4, 0x08]) // add esp, 8
        .word(&[0x89, 0x1D], KEPT) // mov [KEPT], ebx
        .word(&[0x89, 0x25], KEPT + 4); // mov [KEPT + 4], esp
    queue(&mut code, 0x31);
    code.store_eax(TESTED)
        .call(services::NtTestAlert, &[])
        .store_eax(TESTED + 4)
        .word(&[0xC7, 0x05], WAITING)
        .bytes(&1u32.to_le_bytes())
        .call(services::NtDelayExecution, &[1, LONG])
        .store_eax(WOKEN);
    queue(&mut code, 0x51);
    code.store_eax(STILL)
        .call(services::NtDelayExecution, &[0, SHORT])
        .store_eax(STILL + 4)
        .word(&[0xA1], LOG)
        .store_eax(AFTER)
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .word(&[0x83, 0x3D], GO) // cmp dword [GO], 0
        .bytes(&[0x00, 0x74, 0xF7]) // je back to the cmp
        .call(services::NtTerminateProcess, &[NT_CURRENT_PROCESS, 0x600D])
        .bytes(&[0xEB, 0xFE]);
    let main = code.0;
    assert!(main.len() <= 0x200, "the test program outgrew its slot");

    // The dispatcher, entered with ESP on the routine, its context, its two
    // arguments, then the CONTEXT: like ReactOS's, it writes its SEH record
    // past the CONTEXT, calls the routine, then NtContinue(context, TRUE).
    let mut dispatcher = Code::new();
    dispatcher
        .word(&[0x8D, 0x84, 0x24], 16 + 0x2CC) // lea eax, [esp + 16 + CONTEXT]
        .word(&[0xC7, 0x00], 0x5E5E_5E5E) // mov dword [eax], …
        .bytes(&[0xC7, 0x40, 0x04])
        .bytes(&0x5E5E_5E5Eu32.to_le_bytes()) // mov dword [eax + 4], …
        .bytes(&[0x58, 0xFF, 0xD0]) // pop eax; call eax
        .bytes(&[0x89, 0xE1, 0x6A, 0x01, 0x51, 0x89, 0xE2]) // mov ecx, esp; push 1; push ecx; mov edx, esp
        .word(&[0xB8], services::NtContinue)
        .bytes(&[0xCD, 0x2E])
        .store_eax(FAILED)
        .bytes(&[0xEB, 0xFE]);
    // The routine, stdcall (context, argument1, argument2): logs them.
    let mut routine = Code::new();
    routine.word(&[0x8B, 0x3D], LOG); // mov edi, [LOG]
    for i in 0..3u8 {
        routine.bytes(&[0x8B, 0x44, 0x24, 4 + 4 * i, 0x89, 0x47, 4 * i]); // mov eax, [esp + 4 + 4i]; mov [edi + 4i], eax
    }
    routine
        .word(&[0x83, 0x05], LOG) // add dword [LOG], 12
        .bytes(&[12, 0xC2, 12, 0]); // ret 12

    let mut text = [0xCC; 0x300];
    text[..main.len()].copy_from_slice(&main);
    text[0x200..0x200 + dispatcher.0.len()].copy_from_slice(&dispatcher.0);
    text[0x280..0x280 + routine.0.len()].copy_from_slice(&routine.0);
    let mut data = [0u8; 0x200];
    data[0..4].copy_from_slice(&LOG_START.to_le_bytes());
    data[0x50..0x58].copy_from_slice(&(-10 * MS).to_le_bytes());
    data[0x58..0x60].copy_from_slice(&(-5000 * MS).to_le_bytes());
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x300, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x200, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "apc.exe", false).expect("a process");
    // ntdll's KiUserApcDispatcher, for every process, while it runs.
    ke::apc::set_user_apc_dispatcher(DISPATCHER);
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, TEXT, &stack).expect("a thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    let wait_for = |addr: u32, what: &str| {
        for waited in 0.. {
            if read(addr) != 0 {
                break;
            }
            assert!(waited < 300, "the APC test program did not reach {what}");
            // SAFETY: the boot thread, at PASSIVE_LEVEL.
            unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
        }
    };
    wait_for(WAITING, "its alertable wait");
    // Into its 5 s wait, then an APC from here ends it.
    // SAFETY: as above.
    unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -50 * MS) };
    thread
        .queue_user_apc(ROUTINE, 0x41, 0x42, 0x43, ke::dispatcher::IO_NO_INCREMENT)
        .expect("an APC for a live thread");
    wait_for(DONE, "its end");

    let status = |addr: u32| NtStatus(read(addr));
    assert_eq!(read(FAILED), 0, "NtContinue failed in the dispatcher");
    assert_eq!((status(QUEUED), status(QUEUED + 4)), (STATUS_SUCCESS, STATUS_SUCCESS), "NtQueueApcThread");
    assert_eq!(status(QUEUED + 8), STATUS_INVALID_HANDLE, "NtQueueApcThread on a bad handle");
    assert_eq!(status(NON_ALERTABLE), STATUS_SUCCESS, "a non-alertable NtDelayExecution");
    assert_eq!(read(NOT_YET), LOG_START, "an APC ran before an alertable wait");
    assert_eq!(status(DELAYED), STATUS_USER_APC, "the alertable NtDelayExecution, back from its APCs");
    assert_eq!((read(ARGUMENTS), read(ARGUMENTS + 4)), (1, LONG), "the APC dispatcher wrote over the stack");
    let entry = |i: u32| [read(LOG_START + 12 * i), read(LOG_START + 12 * i + 4), read(LOG_START + 12 * i + 8)];
    assert_eq!([entry(0), entry(1)], [[0x11, 0x12, 0x13], [0x21, 0x22, 0x23]], "the queued APCs, in order");
    assert_eq!((read(KEPT), read(KEPT + 4)), (MAGIC, read(ESP_BEFORE)), "EBX or ESP lost across the APCs");
    assert_eq!((status(TESTED), status(TESTED + 4)), (STATUS_SUCCESS, STATUS_SUCCESS), "NtTestAlert");
    assert_eq!(entry(2), [0x31, 0x32, 0x33], "the APC of NtTestAlert");
    assert_eq!(status(WOKEN), STATUS_USER_APC, "the kernel's APC did not end the wait");
    assert_eq!(entry(3), [0x41, 0x42, 0x43], "the kernel's APC");
    assert_eq!((status(STILL), status(STILL + 4)), (STATUS_SUCCESS, STATUS_SUCCESS), "the last APC, then a wait");
    assert_eq!(read(AFTER), LOG_START + 4 * 12, "an APC ran in a non-alertable wait");

    process.write_memory(u64::from(GO), &1u32.to_le_bytes()).expect("let the program go on");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, NtStatus(0x600D)), "the process did not end");
    ke::apc::set_user_apc_dispatcher(0);
    ps::wait_for_reaper();
    log::info!("[smoke] user APCs: queued, then run by alertable waits and NtTestAlert in a user-mode dispatcher");
}

/// The system DLL (`ps::system_dll`) and KUSER_SHARED_DATA (`mm::shared_data`,
/// M3): with a synthetic ntdll installed, a new process maps it at its base,
/// and its first thread enters LdrInitializeThunk through the APC dispatcher,
/// with ntdll's base and the CONTEXT where ReactOS's stub looks for it, then
/// reaches its entry point. With GS on its TEB, it takes clock interrupts,
/// system services and a sleep while a second thread, with GS of its own,
/// goes through the kernel, and keeps GS (SWAPGS). It reads XP SP2's
/// KUSER_SHARED_DATA at
/// 0x7FFE0000 (version 5.1, system root, DEP policy, a running tick count,
/// SystemCall on KiFastSystemCall on Intel, KiIntSystemCall elsewhere),
/// cannot write to it (the exception reaches ntdll's dispatcher), and goes
/// through SystemCall as ntdll's stubs do: a system service keeps EFLAGS
/// (DF, IF), an APC queued to itself runs in an alertable wait and the wait
/// returns STATUS_USER_APC with EBX and ESP kept, and ntdll's dispatchers
/// resume with NtContinue. On Intel, all of these go through SYSENTER.
fn system_dll_self_test() {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_VIOLATION, STATUS_INVALID_HANDLE, STATUS_SUCCESS, STATUS_USER_APC, STATUS_WAIT_0,
    };
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD};
    use abi::services;
    use abi::shared_data::KUSER_SHARED_DATA_VA;
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use mm::vad::PageProtect;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const NTDLL: u32 = 0x7C90_0000;
    const N_TEXT: u32 = NTDLL + 0x1000;
    const N_DATA: u32 = NTDLL + 0x2000;
    // ntdll's: what its NtContinue returned; LdrInitializeThunk's three
    // arguments, then EIP and ESP of the CONTEXT above them; the exception's
    // code and two parameters.
    const N_FAILED: u32 = N_DATA;
    const N_LDR: u32 = N_DATA + 0x04;
    const N_EXCEPTION: u32 = N_DATA + 0x20;
    // Its entry points, by offset in .text.
    const APC: u32 = 0x000;
    const LDR: u32 = 0x040;
    const EXCEPTION: u32 = 0x0A0;
    const INT_SYSTEM_CALL: u32 = 0x100;
    const FAST_SYSTEM_CALL: u32 = 0x110;
    const FAST_SYSTEM_CALL_RET: u32 = 0x114;
    const RAISE: u32 = 0x118;
    const CALLBACK: u32 = 0x11C;
    const ZW_CONTINUE: u32 = 0x120;
    const IMAGE_BASE: u32 = 0x40_0000;
    const TEXT: u32 = IMAGE_BASE + 0x1000;
    // The program's stubs, and its APC routine.
    const ZW_CLOSE: u32 = TEXT + 0x180;
    const ZW_QUEUE_APC_THREAD: u32 = TEXT + 0x190;
    const ZW_DELAY_EXECUTION: u32 = TEXT + 0x1A0;
    const ROUTINE: u32 = TEXT + 0x1C0;
    // A second thread, GS on the flat data selector (base 0), which sleeps
    // through SystemCall in a loop.
    const SLEEPER: u32 = TEXT + 0x1E0;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    // The program's: eight KUSER_SHARED_DATA fields, then the write.
    const SHARED: u32 = DATA; // major, minor, SystemCall, SystemCallReturn, root, multiplier, NX policy, ticks
    const AFTER_WRITE: u32 = DATA + 0x20;
    const CLOSED: u32 = DATA + 0x24;
    const DONE: u32 = DATA + 0x28;
    const GO: u32 = DATA + 0x2C;
    // EFLAGS after a service with DF set; the APC queued, the alertable
    // wait, ESP before it, EBX and ESP after it, what the routine received.
    const FLAGS: u32 = DATA + 0x30;
    const QUEUED: u32 = DATA + 0x34;
    const DELAYED: u32 = DATA + 0x38;
    const ESP_BEFORE: u32 = DATA + 0x3C;
    const KEPT: u32 = DATA + 0x40;
    const APC_LOG: u32 = DATA + 0x48;
    // A LARGE_INTEGER: 5 s, relative.
    const LONG: u32 = DATA + 0x58;
    // GS loaded with the TEB selector: gs:[0x18] at once, then GS and
    // gs:[0x18] after clock interrupts and a system service.
    const GS_KEPT: u32 = DATA + 0x60;
    // LARGE_INTEGERs: 1 ms and 20 ms, relative.
    const ONE_MS: u32 = DATA + 0x70;
    const TWENTY_MS: u32 = DATA + 0x78;
    const MAGIC: u32 = 0x5C5C_0001;
    let shared = |offset: u32| KUSER_SHARED_DATA_VA + offset;
    // A stable word of the read-only page. Offset zero is
    // TickCountLowDeprecated, which the clock updates concurrently through
    // the kernel alias and is therefore a poor write-protection probe.
    const SHARED_WRITE: u32 =
        KUSER_SHARED_DATA_VA + core::mem::offset_of!(abi::shared_data::KUserSharedData, nt_major_version) as u32;

    /// `call target`, from code that starts at `origin`.
    fn call_to(code: &mut Code, origin: u32, target: u32) {
        let at = origin + code.0.len() as u32;
        code.word(&[0xE8], target.wrapping_sub(at + 5));
    }
    /// An ntdll stub: the service in EAX, a call through
    /// SharedUserData->SystemCall, then `ret` past its arguments.
    fn stub(service: u32, arguments: u16) -> Code {
        let mut code = Code::new();
        code.word(&[0xB8], service)
            .word(&[0xBA], KUSER_SHARED_DATA_VA + 0x300) // mov edx, &SystemCall
            .bytes(&[0xFF, 0x12, 0xC2]) // call [edx]; ret …
            .bytes(&(4 * arguments).to_le_bytes());
        code
    }

    // ── ntdll ──
    let mut text = [0xCC; 0x200];
    let mut put = |at: u32, code: &Code| text[at as usize..at as usize + code.0.len()].copy_from_slice(&code.0);
    // Like ReactOS's, it writes its SEH record past the CONTEXT first.
    let mut apc = Code::new();
    apc.word(&[0x8D, 0x84, 0x24], 16 + 0x2CC) // lea eax, [esp + 16 + CONTEXT]
        .word(&[0xC7, 0x00], 0x5E5E_5E5E) // mov dword [eax], …
        .bytes(&[0xC7, 0x40, 0x04])
        .bytes(&0x5E5E_5E5Eu32.to_le_bytes()) // mov dword [eax + 4], …
        .bytes(&[0x58, 0xFF, 0xD0]) // pop eax; call eax
        .bytes(&[0x89, 0xE1, 0x6A, 0x01, 0x51]); // mov ecx, esp; push 1; push ecx
    call_to(&mut apc, N_TEXT + APC, N_TEXT + ZW_CONTINUE);
    apc.store_eax(N_FAILED).bytes(&[0xEB, 0xFE]);
    put(APC, &apc);
    // mov eax, [esp + offset]; mov [N_LDR + 4i], eax: its arguments, then
    // the CONTEXT's Eip and Esp, 16 bytes above the return address; for the
    // first thread only (CONTEXT's Eip on TEXT).
    let mut record = Code::new();
    for (i, offset) in [4u32, 8, 12, 16 + 0xB8, 16 + 0xC4].into_iter().enumerate() {
        record.word(&[0x8B, 0x84, 0x24], offset).word(&[0xA3], N_LDR + 4 * i as u32);
    }
    let mut ldr = Code::new();
    ldr.word(&[0x81, 0xBC, 0x24], 16 + 0xB8) // cmp dword [esp + 16 + Eip], TEXT
        .bytes(&TEXT.to_le_bytes())
        .bytes(&[0x75, record.0.len() as u8]) // jne past the record
        .bytes(&record.0)
        .bytes(&[0xC2, 12, 0]); // ret 12
    put(LDR, &ldr);
    let mut exception = Code::new();
    exception
        .bytes(&[0x8B, 0x1C, 0x24, 0x8B, 0x74, 0x24, 0x04]) // mov ebx, [esp]; mov esi, [esp + 4]
        .bytes(&[0x8B, 0x03]) // mov eax, [ebx]: the code
        .store_eax(N_EXCEPTION)
        .bytes(&[0x8B, 0x43, 0x14]) // mov eax, [ebx + 0x14]
        .store_eax(N_EXCEPTION + 4)
        .bytes(&[0x8B, 0x43, 0x18]) // mov eax, [ebx + 0x18]
        .store_eax(N_EXCEPTION + 8)
        .word(&[0x83, 0x86], 0xB8) // add dword [esi + Eip], 5: past the write
        .bytes(&[5])
        .bytes(&[0x6A, 0x00, 0x56]); // push 0; push esi
    call_to(&mut exception, N_TEXT + EXCEPTION, N_TEXT + ZW_CONTINUE);
    exception.store_eax(N_FAILED).bytes(&[0xEB, 0xFE]);
    put(EXCEPTION, &exception);
    put(ZW_CONTINUE, &stub(services::NtContinue, 2));
    let mut int_system_call = Code::new();
    int_system_call.bytes(&[0x8D, 0x54, 0x24, 0x08, 0xCD, 0x2E, 0xC3]); // lea edx, [esp + 8]; int 2Eh; ret
    put(INT_SYSTEM_CALL, &int_system_call);
    let mut fast_system_call = Code::new();
    fast_system_call.bytes(&[0x89, 0xE2, 0x0F, 0x34]); // mov edx, esp; sysenter
    put(FAST_SYSTEM_CALL, &fast_system_call);
    let mut ret = Code::new();
    ret.bytes(&[0xC3]);
    put(FAST_SYSTEM_CALL_RET, &ret);
    let at = |offset: u32| N_TEXT - NTDLL + offset;
    let ntdll = Pe32Builder::new(NTDLL)
        .section(".text", 0x1000, 0x200, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x40, &[0u8; 0x40], pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .exports(
            "ntdll.dll",
            &[
                ("KiUserApcDispatcher", at(APC)),
                ("LdrInitializeThunk", at(LDR)),
                ("KiUserExceptionDispatcher", at(EXCEPTION)),
                ("KiIntSystemCall", at(INT_SYSTEM_CALL)),
                ("KiFastSystemCall", at(FAST_SYSTEM_CALL)),
                ("KiFastSystemCallRet", at(FAST_SYSTEM_CALL_RET)),
                ("KiRaiseUserExceptionDispatcher", at(RAISE)),
                ("KiUserCallbackDispatcher", at(CALLBACK)),
            ],
        )
        .build();
    let dll = ps::system_dll::SystemDll::new(Arc::from(ntdll)).expect("the synthetic ntdll");
    assert_eq!(dll.int_system_call, N_TEXT + INT_SYSTEM_CALL);
    ps::system_dll::install(Some(dll));

    // ── the program ──
    let mut code = Code::new();
    for (i, offset) in [0x26C, 0x270, 0x300, 0x304, 0x030, 0x004].into_iter().enumerate() {
        code.word(&[0xA1], shared(offset)).store_eax(SHARED + 4 * i as u32); // mov eax, [0x7FFExxxx]
    }
    code.word(&[0x0F, 0xB6, 0x05], shared(0x2D5)) // movzx eax, byte [NXSupportPolicy]
        .store_eax(SHARED + 0x18)
        .word(&[0xA1], shared(0x320)) // TickCount
        .store_eax(SHARED + 0x1C)
        // GS on the TEB, as user mode may load it.
        .word(&[0xB8], u32::from(ke::context::UserSelectors::current().teb)) // mov eax, TEB selector
        .bytes(&[0x8E, 0xE8]) // mov gs, eax
        .bytes(&[0x65, 0xA1, 0x18, 0, 0, 0]) // mov eax, gs:[0x18]
        .store_eax(GS_KEPT)
        // 50 ms of clock interrupts in user mode: until TickCount moves on.
        .word(&[0x8B, 0x1D], shared(0x320)) // mov ebx, [TickCount]
        .bytes(&[0x83, 0xC3, 50]) // add ebx, 50
        .word(&[0xA1], shared(0x320)) // mov eax, [TickCount]
        .bytes(&[0x39, 0xD8, 0x72, 0xF7]) // cmp eax, ebx; jb back to the mov
        .word(&[0x68], 0x1234);
    // NtClose(0x1234) through SystemCall.
    call_to(&mut code, TEXT, ZW_CLOSE);
    // NtDelayExecution(FALSE, 20 ms): the sleeper goes through the kernel
    // meanwhile, with its own GS.
    code.word(&[0x68], TWENTY_MS).bytes(&[0x6A, 0x00]);
    call_to(&mut code, TEXT, ZW_DELAY_EXECUTION);
    code.bytes(&[0x8C, 0xE8]) // mov eax, gs
        .store_eax(GS_KEPT + 4)
        .bytes(&[0x65, 0xA1, 0x18, 0, 0, 0]) // mov eax, gs:[0x18]
        .store_eax(GS_KEPT + 8)
        .word(&[0xA3], SHARED_WRITE) // mov [SharedUserData->NtMajorVersion], eax: read-only
        .word(&[0xC7, 0x05], AFTER_WRITE)
        .bytes(&1u32.to_le_bytes())
        // NtClose(0x1234) with DF set, then EFLAGS.
        .bytes(&[0xFD]) // std
        .word(&[0x68], 0x1234);
    call_to(&mut code, TEXT, ZW_CLOSE);
    code.store_eax(CLOSED)
        .bytes(&[0x9C, 0x58, 0xFC]) // pushfd; pop eax; cld
        .store_eax(FLAGS)
        .word(&[0xBB], MAGIC); // mov ebx, MAGIC
                               // NtQueueApcThread(NtCurrentThread(), ROUTINE, 0x11, 0x22, 0x33).
    for argument in [0x33, 0x22, 0x11, ROUTINE, NT_CURRENT_THREAD] {
        code.word(&[0x68], argument);
    }
    call_to(&mut code, TEXT, ZW_QUEUE_APC_THREAD);
    code.store_eax(QUEUED)
        .word(&[0x89, 0x25], ESP_BEFORE) // mov [ESP_BEFORE], esp
        .word(&[0x68], LONG)
        .bytes(&[0x6A, 0x01]); // NtDelayExecution(TRUE, LONG)
    call_to(&mut code, TEXT, ZW_DELAY_EXECUTION);
    code.store_eax(DELAYED)
        .word(&[0x89, 0x1D], KEPT) // mov [KEPT], ebx
        .word(&[0x89, 0x25], KEPT + 4) // mov [KEPT + 4], esp
        .word(&[0xC7, 0x05], DONE)
        .bytes(&1u32.to_le_bytes())
        .word(&[0x83, 0x3D], GO) // cmp dword [GO], 0
        .bytes(&[0x00, 0x74, 0xF7]) // je back to the cmp
        .call(services::NtTerminateProcess, &[NT_CURRENT_PROCESS, 0x600D])
        .bytes(&[0xEB, 0xFE]);
    assert!(code.0.len() <= 0x180, "the test program outgrew its slot");
    // The routine, stdcall (context, argument1, argument2): logs them.
    let mut routine = Code::new();
    for i in 0..3u8 {
        routine.bytes(&[0x8B, 0x44, 0x24, 4 + 4 * i]).store_eax(APC_LOG + 4 * u32::from(i));
        // mov eax, [esp + 4 + 4i]
    }
    routine.bytes(&[0xC2, 12, 0]); // ret 12
    let mut text = [0xCC; 0x200];
    let mut put = |at: u32, code: &Code| {
        let at = (at - TEXT) as usize;
        text[at..at + code.0.len()].copy_from_slice(&code.0);
    };
    put(TEXT, &code);
    put(ZW_CLOSE, &stub(services::NtClose, 1));
    put(ZW_QUEUE_APC_THREAD, &stub(services::NtQueueApcThread, 5));
    put(ZW_DELAY_EXECUTION, &stub(services::NtDelayExecution, 2));
    put(ROUTINE, &routine);
    // The sleeper: GS on the data selector, then NtDelayExecution(FALSE,
    // 1 ms), again and again.
    let mut sleeper = Code::new();
    sleeper
        .word(&[0xB8], u32::from(ke::context::UserSelectors::current().data)) // mov eax, data selector
        .bytes(&[0x8E, 0xE8]) // mov gs, eax
        .word(&[0x68], ONE_MS)
        .bytes(&[0x6A, 0x00]);
    call_to(&mut sleeper, SLEEPER, ZW_DELAY_EXECUTION);
    let back = sleeper.0.len() as u8 + 2;
    sleeper.bytes(&[0xEB, back.wrapping_neg()]); // jmp to the top
    put(SLEEPER, &sleeper);
    let mut data = [0u8; 0x80];
    data[0x58..0x60].copy_from_slice(&(-5000 * MS).to_le_bytes());
    data[0x70..0x78].copy_from_slice(&(-MS).to_le_bytes());
    data[0x78..0x80].copy_from_slice(&(-20 * MS).to_le_bytes());
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x200, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x80, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "native.exe", false).expect("a process");
    let shared_protect =
        process.with_space(|space| space.query(u64::from(KUSER_SHARED_DATA_VA)).map(|region| region.protect));
    assert_eq!(shared_protect, Ok(Ok(PageProtect::READONLY)), "KUSER_SHARED_DATA is read only in the VAD");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let thread = ps::create_thread(&process, TEXT, &stack).expect("a thread");
    let sleeper_stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let _sleeper = ps::create_thread(&process, SLEEPER, &sleeper_stack).expect("a second thread");
    let read = |addr: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(addr), &mut bytes).expect("read the process");
        u32::from_le_bytes(bytes)
    };
    for waited in 0.. {
        if read(DONE) != 0 {
            break;
        }
        assert!(waited < 300, "the native program did not finish");
        // SAFETY: the boot thread, at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -10 * MS) };
    }

    assert_eq!(read(N_FAILED), 0, "NtContinue failed in ntdll");
    let ldr: [u32; 5] = core::array::from_fn(|i| read(N_LDR + 4 * i as u32));
    assert_eq!(ldr, [0, NTDLL, 0, TEXT, stack.stack_base], "LdrInitializeThunk's arguments and CONTEXT");
    let fields: [u32; 8] = core::array::from_fn(|i| read(SHARED + 4 * i as u32));
    assert_eq!(&fields[..2], &[5, 1], "NtMajorVersion, NtMinorVersion");
    // ADR-004: SYSENTER on Intel, int 2Eh elsewhere.
    let system_call = if hal::cpuid::is_intel() { FAST_SYSTEM_CALL } else { INT_SYSTEM_CALL };
    assert_eq!(
        (fields[2], fields[3]),
        (N_TEXT + system_call, N_TEXT + FAST_SYSTEM_CALL_RET),
        "SystemCall, SystemCallReturn"
    );
    assert_eq!(fields[4], u32::from(b'C') | u32::from(b':') << 16, "NtSystemRoot");
    assert_eq!((fields[5], fields[6]), (1 << 24, 2), "TickCountMultiplier, NXSupportPolicy (OptIn)");
    assert_ne!(fields[7], 0, "the clock does not update TickCount");
    let exception: [u32; 3] = core::array::from_fn(|i| read(N_EXCEPTION + 4 * i as u32));
    log::info!(
        "[smoke] KUSER_SHARED_DATA write exception: code={:#010x}, access={}, address={:#010x}",
        exception[0],
        exception[1],
        exception[2],
    );
    assert_eq!(&exception[..2], &[STATUS_ACCESS_VIOLATION.0, 1], "a write to KUSER_SHARED_DATA");
    if exception[2] != SHARED_WRITE {
        log::warn!(
            "[smoke] KUSER_SHARED_DATA fault address differs: expected {:#010x}, got {:#010x}",
            SHARED_WRITE,
            exception[2],
        );
    }
    assert_eq!(read(AFTER_WRITE), 1, "ntdll's dispatcher did not resume the program");
    let teb_selector = u32::from(ke::context::UserSelectors::current().teb);
    assert_eq!(read(GS_KEPT), thread.teb(), "GS does not reach the TEB");
    assert_eq!(
        (read(GS_KEPT + 4) & 0xFFFF, read(GS_KEPT + 8)),
        (teb_selector, thread.teb()),
        "GS lost across clock interrupts and a system service"
    );
    assert_eq!(NtStatus(read(CLOSED)), STATUS_INVALID_HANDLE, "NtClose through SystemCall");
    assert_eq!(read(FLAGS) & 0x600, 0x600, "a system service lost DF, or came back with interrupts masked");
    assert_eq!(NtStatus(read(QUEUED)), STATUS_SUCCESS, "NtQueueApcThread through SystemCall");
    let log: [u32; 3] = core::array::from_fn(|i| read(APC_LOG + 4 * i as u32));
    assert_eq!(log, [0x11, 0x22, 0x33], "the APC did not run with its arguments");
    assert_eq!(NtStatus(read(DELAYED)), STATUS_USER_APC, "the alertable wait, back from its APC");
    assert_eq!((read(KEPT), read(KEPT + 4)), (MAGIC, read(ESP_BEFORE)), "EBX or ESP lost across the APC");

    process.write_memory(u64::from(GO), &1u32.to_le_bytes()).expect("let the program go on");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    assert_eq!((ended, process.exit_status()), (STATUS_WAIT_0, NtStatus(0x600D)), "the process did not end");
    ps::system_dll::install(None);
    ps::wait_for_reaper();
    log::info!(
        "[smoke] ntdll: mapped at its base, threads start in LdrInitializeThunk, KUSER_SHARED_DATA read-only, \
         system calls through SystemCall ({})",
        if hal::cpuid::is_intel() { "SYSENTER" } else { "int 2Eh" }
    );
}

/// An x87 exception with GS loaded (SWAPGS, M3): a Ps process loads GS with
/// its TEB selector, then takes an x87 division by zero (#MF). The kernel,
/// which reaches the KPCR through GS, raises `STATUS_FLOAT_DIVIDE_BY_ZERO`
/// (`sys::exceptions`); without a dispatcher (no ntdll yet), the process ends
/// with that code.
fn x87_exception_self_test() {
    use abi::ntstatus::{STATUS_FLOAT_DIVIDE_BY_ZERO, STATUS_WAIT_0};
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const CONTROL_WORD: u32 = IMAGE_BASE + 0x2000;

    let mut code = Code::new();
    code.word(&[0xB8], u32::from(ke::context::UserSelectors::current().teb)) // mov eax, TEB selector
        .bytes(&[0x8E, 0xE8]) // mov gs, eax
        .bytes(&[0xDB, 0xE3]) // fninit
        .word(&[0xD9, 0x2D], CONTROL_WORD) // fldcw [CONTROL_WORD]: division by zero unmasked
        .bytes(&[0xD9, 0xE8, 0xD9, 0xEE, 0xDE, 0xF9]) // fld1; fldz; fdivp
        .bytes(&[0x9B]) // fwait: #MF
        .bytes(&[0xEB, 0xFE]);
    let mut text = [0xCC; 0x40];
    text[..code.0.len()].copy_from_slice(&code.0);
    // XP's control word, 0x027F, but for ZM.
    let mut data = [0u8; 0x10];
    data[..2].copy_from_slice(&0x027Bu16.to_le_bytes());
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x40, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x10, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, "x87.exe", false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    let _thread = ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    // SAFETY: the object of a process held here.
    let ended = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * MS),
        )
    };
    let expected = (STATUS_WAIT_0, STATUS_FLOAT_DIVIDE_BY_ZERO);
    assert_eq!((ended, process.exit_status()), expected, "the #MF with GS loaded");
    ps::wait_for_reaper();
    log::info!(
        "[smoke] SWAPGS: user GS kept across interrupts, services and switches; #MF with GS loaded ends the process"
    );
}

/// Ps, and the M2 exit criteria 1 and 3 (05): see [`process_round`]. The
/// round runs twice: the first sizes the global tables (IDs, free kernel stack
/// slots, the reaper's list); after the second, every page and every pool
/// byte the processes took is back.
fn process_self_test() {
    use mm::pfn::{self, PageUsage};

    let counts = || {
        let s = pfn::stats();
        let pages = [PageUsage::PageTable, PageUsage::KernelStack, PageUsage::UserPrivate, PageUsage::Section];
        (pages.map(|usage| s.active(usage)), HEAP.used(), mm::pool::PAGED_POOL.used())
    };
    process_round();
    let before = counts();
    let (one, two) = process_round();
    assert_eq!(counts(), before, "pages or pool kept after the end of the processes");
    log::info!(
        "[smoke] Ps: two processes ran at once, each with its own image at 0x400000 (counters {one:?} and {two:?}), each thread on its own TEB"
    );
    log::info!(
        "[smoke] Ps: a process reserved 256 MiB and committed it page by page; only the pages written took memory"
    );
    log::info!(
        "[smoke] Ps: user stacks grow by their guard page, up to STATUS_STACK_OVERFLOW; a guard elsewhere faults"
    );
    log::info!("[smoke] Ps: DEP OptIn: code runs from a read-write page until its process turns DEP on");
    log::info!(
        "[smoke] Ps: processes ended on request, on a fault and before their first run; pages, pool, handles, kernel stacks and IDs given back"
    );
}

/// Processes on images built here, all at 0x400000:
///
/// - `one` and `two` run at once: each thread stores the TID its TEB holds
///   (`fs:[0x24]`, so the TEB descriptor must follow each switch) and bumps
///   its counter, by 1 in `one`, by 2 in `two`; a thread of `one` is
///   terminated, which frees its TEB; then both processes are;
/// - in `faulty`, the first thread writes to address 0: the process ends with
///   `STATUS_ACCESS_VIOLATION`, the other thread by its exit APC;
/// - `early`, with a single thread, is terminated before the thread ever ran:
///   it ends at its first tick;
/// - while they run, `two` reserves 256 MiB and commits it page by page:
///   only the pages written take memory (M2 exit criterion 2);
/// - the stack of `grows` grows by its guard page as its thread pushes
///   32 KiB, `TEB.StackLimit` following; `overflow` pushes until
///   `STATUS_STACK_OVERFLOW` ends it; `guarded` touches a guard page outside
///   its stack and ends with `STATUS_GUARD_PAGE_VIOLATION`;
/// - under the OptIn DEP policy (ADR-020), `dep-off` runs code from a
///   read-write page; `dep-on`, which turns DEP on after its code page was
///   mapped, faults on it with `STATUS_ACCESS_VIOLATION`.
///
/// Then each process has its exit status, its handles closed, its address
/// space gone; with the last reference, its IDs are free. Returns the
/// counters of `one` and `two`.
fn process_round() -> ([u32; 2], [u32; 2]) {
    use abi::ntstatus::{
        NtStatus, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION, STATUS_INVALID_CID,
        STATUS_PENDING, STATUS_PROCESS_IS_TERMINATING, STATUS_STACK_OVERFLOW, STATUS_THREAD_IS_TERMINATING,
        STATUS_WAIT_0,
    };
    use abi::peb32::Peb32;
    use abi::process::{MEM_EXECUTE_OPTION_DISABLE, MEM_EXECUTE_OPTION_ENABLE, MEM_EXECUTE_OPTION_PERMANENT};
    use abi::teb32::{NtTib32, Teb32};
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::mem::offset_of;
    use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, DispatcherHeader, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::pfn::{self, PageUsage};
    use mm::section::Section;
    use mm::vad::PageProtect;
    use mm::virtual_alloc::{AllocType, MemState, PAGE_SIZE};
    use ob::{AccessMask, Object};
    use pe::builder::Pe32Builder;
    use ps::{EProcess, EThread};

    const MS: i64 = 10_000;
    const IMAGE_BASE: u32 = 0x40_0000;
    const DATA: u32 = IMAGE_BASE + 0x2000;
    /// `mov dword [0], 1` then `jmp $`.
    const FAULT: [u8; 12] = [0xC7, 0x05, 0, 0, 0, 0, 1, 0, 0, 0, 0xEB, 0xFE];
    /// `push eax` then `jmp` back to it.
    const OVERFLOW: [u8; 3] = [0x50, 0xEB, 0xFD];
    /// A guard page outside any stack, in `guarded`.
    const GUARD_VA: u32 = 0x50_0000;
    // mov eax, fs:[0x18]; mov edx, [eax+8] (StackLimit); sub edx, 0x2000;
    // mov dword [edx], 1; jmp $ — `noaccess` writes below its limit, in its
    // stack's reservation.
    let noaccess = [
        0x64, 0xA1, 0x18, 0x00, 0x00, 0x00, 0x8B, 0x50, 0x08, 0x81, 0xEA, 0x00, 0x20, 0x00, 0x00, 0xC7, 0x02, 0x01,
        0x00, 0x00, 0x00, 0xEB, 0xFE,
    ];
    // mov ecx, 0x2000; push eax; dec ecx; jnz push: 32 KiB pushed; then
    // mov dword [DATA+8], 1; jmp $.
    let mut grow = [0u8; 21];
    grow[..9].copy_from_slice(&[0xB9, 0x00, 0x20, 0x00, 0x00, 0x50, 0x49, 0x75, 0xFC]);
    grow[9..11].copy_from_slice(&[0xC7, 0x05]);
    grow[11..15].copy_from_slice(&(DATA + 8).to_le_bytes());
    grow[15..].copy_from_slice(&[1, 0, 0, 0, 0xEB, 0xFE]);
    // mov eax, [GUARD_VA]; jmp $.
    let mut guarded = [0xA1, 0, 0, 0, 0, 0xEB, 0xFE];
    guarded[1..5].copy_from_slice(&GUARD_VA.to_le_bytes());

    // Thread `slot`: mov eax, fs:[0x24]; mov [DATA+0x10+4*slot], eax;
    // add dword [DATA+4*slot], step; jmp back.
    let spinner = |slot: u32, step: u8| {
        let mut code = [0u8; 20];
        code[..6].copy_from_slice(&[0x64, 0xA1, 0x24, 0, 0, 0]);
        code[6] = 0xA3;
        code[7..11].copy_from_slice(&(DATA + 0x10 + 4 * slot).to_le_bytes());
        code[11..13].copy_from_slice(&[0x83, 0x05]);
        code[13..17].copy_from_slice(&(DATA + 4 * slot).to_le_bytes());
        code[17] = step;
        code[18..].copy_from_slice(&[0xEB, 0xEC]);
        code
    };
    // Thread `i`'s code at RVA 0x1000 + 0x20 * i.
    let image = |codes: &[&[u8]], marker: &[u8; 8]| {
        let mut text = [0xCC; 0x80];
        for (i, code) in codes.iter().enumerate() {
            text[0x20 * i..0x20 * i + code.len()].copy_from_slice(code);
        }
        let mut data = [0; 0x28];
        data[0x20..].copy_from_slice(marker);
        let file = Pe32Builder::new(IMAGE_BASE)
            .entry_point(0x1000)
            .section(".text", 0x1000, 0x80, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
            .section(".data", 0x2000, 0x28, &data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
            .build();
        Section::create_image(Arc::from(file)).expect("image section")
    };
    let system = ps::system_process();
    // A thread at `start`, on a stack sized by the image.
    let thread = |process: &Arc<Object<EProcess>>, section: &Arc<Section>, start: u32| {
        let info = section.image().expect("an image").info;
        let stack = ps::create_user_stack(process, info.stack_reserve, info.stack_commit).expect("a user stack");
        ps::create_thread(process, start, &stack).expect("create a thread")
    };
    // A process, with a thread at each RVA.
    let start = |section: &Arc<Section>, name: &str, rvas: &[u32]| {
        let process = ps::create_process(&system, section, name, false).expect("create a process");
        let threads: Vec<Arc<Object<EThread>>> =
            rvas.iter().map(|&rva| thread(&process, section, IMAGE_BASE + rva)).collect();
        (process, threads)
    };
    // Counters, TIDs seen through FS, marker.
    let state = |process: &EProcess| {
        let mut bytes = [0u8; 0x28];
        process.read_memory(u64::from(DATA), &mut bytes).expect("read the image's data");
        let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        ([word(0), word(4)], [word(0x10), word(0x14)], [&bytes[0x20..]].concat())
    };
    let delay = |ms: i64| {
        // SAFETY: a kernel thread at PASSIVE_LEVEL.
        unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -ms * MS) }
    };
    let wait_until = |what: &str, done: &dyn Fn() -> bool| {
        for _ in 0..300 {
            if done() {
                return;
            }
            delay(10);
        }
        panic!("Ps self-test: {what}");
    };
    let wait = |object: *mut DispatcherHeader, ms: i64| {
        // SAFETY: the object of a process or a thread held by the caller.
        unsafe { ke_wait_for_single_object::<KePlatform>(object, ProcessorMode::Kernel, false, Some(-ms * MS)) }
    };
    let read_u32 = |process: &EProcess, va: u32| {
        let mut bytes = [0u8; 4];
        process.read_memory(u64::from(va), &mut bytes).expect("read a process");
        u32::from_le_bytes(bytes)
    };

    let (one, two, faulty) = (
        image(&[&spinner(0, 1), &spinner(1, 1)], b"image 1\0"),
        image(&[&spinner(0, 2), &spinner(1, 2)], b"image 2\0"),
        image(&[&FAULT, &spinner(1, 1)], b"faulty\0\0"),
    );
    let (a, ta) = start(&one, "one.exe", &[0x1000, 0x1020]);
    let (b, tb) = start(&two, "two.exe", &[0x1000, 0x1020]);
    assert_eq!((a.image_base(), b.image_base()), (IMAGE_BASE, IMAGE_BASE));
    // A handle in A's table, which its end must close.
    let section_object = mm::section::create_section_object(one.clone());
    a.handle_table.insert(section_object.clone(), AccessMask::GENERIC_ALL, Default::default()).expect("a handle");

    // The PEB, and each TEB under it.
    let peb = ps::eprocess::PEB_VA;
    assert_eq!(read_u32(&a, peb + offset_of!(Peb32, image_base_address) as u32), IMAGE_BASE);
    assert_eq!(read_u32(&a, peb + offset_of!(Peb32, os_major_version) as u32), 5);
    assert_eq!(read_u32(&a, peb + offset_of!(Peb32, os_build_number) as u32) & 0xFFFF, 2600);
    assert_eq!((ta[0].teb(), ta[1].teb()), (0x7FFD_E000, 0x7FFD_D000), "TEBs go down from under the PEB");
    for t in &ta {
        let field = |offset: usize| read_u32(&a, t.teb() + offset as u32);
        assert_eq!(field(0x18), t.teb(), "NtTib.Self");
        assert_eq!((field(offset_of!(Teb32, client_id)), field(offset_of!(Teb32, client_id) + 4)), (a.pid(), t.tid()));
        assert_eq!(field(offset_of!(Teb32, process_environment_block)), peb);
        assert_eq!(field(offset_of!(Teb32, current_locale)), ex::locale::user_locale(), "CurrentLocale (MmCreateTeb)");
    }

    // Both run at once.
    wait_until("a thread never ran", &|| [&a, &b].iter().all(|p| state(p).0.iter().all(|&count| count > 0)));
    let (first_a, first_b) = (state(&a).0, state(&b).0);
    wait_until("a thread stopped while the others ran", &|| {
        let (now_a, now_b) = (state(&a).0, state(&b).0);
        (0..2).all(|i| now_a[i] > first_a[i] && now_b[i] > first_b[i])
    });
    let (sa, sb) = (state(&a), state(&b));
    assert_eq!((&sa.2[..], &sb.2[..]), (&b"image 1\0"[..], &b"image 2\0"[..]), "each process has its own image");
    assert!(sb.0.iter().all(|count| count % 2 == 0), "image two adds 2: {:?}", sb.0);
    // Copied on write without DEP, the data page is read-write, not executable.
    let copied = a.with_space(|space| space.query(u64::from(DATA)).map(|region| region.protect));
    assert_eq!(copied, Ok(Ok(PageProtect::READWRITE)), "a copied page took the rights of DEP");
    assert_eq!(sa.1, [ta[0].tid(), ta[1].tid()], "a thread of one did not see its own TEB through FS");
    assert_eq!(sb.1, [tb[0].tid(), tb[1].tid()], "a thread of two did not see its own TEB through FS");

    // 256 MiB reserved, every page committed one by one, a few written.
    const RESERVED: u64 = 256 << 20;
    const WRITTEN: u64 = 16;
    let private = || pfn::stats().active(PageUsage::UserPrivate);
    let before = private();
    let base = b
        .with_space(|space| {
            let base = space.allocate(0, RESERVED, AllocType::MEM_RESERVE, PageProtect::READWRITE)?;
            for page in (base..base + RESERVED).step_by(PAGE_SIZE as usize) {
                space.allocate(page, PAGE_SIZE, AllocType::MEM_COMMIT, PageProtect::READWRITE)?;
            }
            Ok::<u64, NtStatus>(base)
        })
        .expect("a process")
        .expect("reserve and commit 256 MiB");
    assert_eq!(private(), before, "a commit took a page");
    for i in 0..WRITTEN {
        b.write_memory(base + i * (RESERVED / WRITTEN), &[0x5A]).expect("write a committed page");
    }
    assert_eq!(private() - before, WRITTEN, "not one page per page written");
    // One thread ends, its process lives on.
    ps::terminate_thread(ta[1].clone(), NtStatus(0x1111)).expect("terminate a thread");
    let object = ta[1].dispatcher_object().expect("a started thread");
    assert_eq!(wait(object, 3000), STATUS_WAIT_0, "a terminated thread did not end");
    assert_eq!((ta[1].exit_status(), a.exit_status(), a.active_threads()), (NtStatus(0x1111), STATUS_PENDING, 1));
    let teb = a.with_space(|space| space.query(u64::from(ta[1].teb())).map(|region| region.state));
    assert_eq!(teb, Ok(Ok(MemState::Free)), "the TEB of an ended thread was not freed");
    assert_eq!(ps::terminate_thread(ta[1].clone(), NtStatus(1)), Err(STATUS_THREAD_IS_TERMINATING));
    ps::terminate_process(a.clone(), NtStatus(0xA0A0)).expect("terminate one");
    ps::terminate_process(b.clone(), NtStatus(0xB0B0)).expect("terminate two");
    for process in [&a, &b] {
        assert_eq!(wait(process.dispatcher_object(), 3000), STATUS_WAIT_0, "{} did not end", process.image_file_name());
    }

    // The spinner first: once the faulting thread exists it may run, and its
    // fault ends the process, before a thread created after it gets a stack.
    let (c, tc) = start(&faulty, "faulty.exe", &[0x1020, 0x1000]);
    assert_eq!(wait(c.dispatcher_object(), 3000), STATUS_WAIT_0, "a faulting process did not end");
    // Created and terminated at once: at the boot thread's priority, its
    // thread has not run yet. Alone, nothing but its exit APC stops it.
    let (d, td) = start(&one, "early.exe", &[0x1000]);
    ps::terminate_process(d.clone(), NtStatus(0xD0D0)).expect("terminate early");
    assert_eq!(wait(d.dispatcher_object(), 100), STATUS_WAIT_0, "a thread ended before its first run lingered");

    // The stack grows by its guard page, down to its overflow.
    let stacks = image(&[&grow, &OVERFLOW, &guarded, &noaccess], b"stacks\0\0");
    let (e, te) = start(&stacks, "grows.exe", &[0x1000]);
    wait_until("a thread did not push 32 KiB", &|| read_u32(&e, DATA + 8) == 1);
    let tib = offset_of!(Teb32, nt_tib) as u32;
    let base = read_u32(&e, te[0].teb() + tib + offset_of!(NtTib32, stack_base) as u32);
    let limit = read_u32(&e, te[0].teb() + tib + offset_of!(NtTib32, stack_limit) as u32);
    assert_eq!(limit, base - 0x8000, "TEB.StackLimit did not follow the stack");
    let region = |va: u32| e.with_space(|space| space.query(u64::from(va))).expect("a space").expect("a region");
    assert!(region(limit - 0x1000).protect.contains(PageProtect::GUARD), "the guard did not move down");
    assert_eq!(region(limit - 0x2000).state, MemState::Reserve, "more stack committed than needed");
    ps::terminate_process(e.clone(), NtStatus(0xE0E0)).expect("terminate grows");
    let (f, tf) = start(&stacks, "overflow.exe", &[0x1020]);
    let (g, _) = start(&stacks, "guarded.exe", &[]);
    // An access violation inside a stack's reservation is a stack overflow,
    // never an extension: a committed PAGE_NOACCESS page below the limit
    // stays no-access (rewriting its protection would silently resume the
    // write that must not happen).
    let (n, _tn) = start(&stacks, "noaccess.exe", &[]);
    let tn = alloc::vec![thread(&n, &stacks, IMAGE_BASE + 0x1060)];
    let commit = AllocType::MEM_RESERVE | AllocType::MEM_COMMIT;
    let guard = g.with_space(|space| {
        space.allocate(u64::from(GUARD_VA), PAGE_SIZE, commit, PageProtect::READWRITE | PageProtect::GUARD)
    });
    guard.expect("a space").expect("a guard page");
    let tg = alloc::vec![thread(&g, &stacks, IMAGE_BASE + 0x1040)];
    for process in [&e, &f, &g, &n] {
        assert_eq!(wait(process.dispatcher_object(), 3000), STATUS_WAIT_0, "{} did not end", process.image_file_name());
    }

    // DEP (ADR-020): under OptIn, code runs from a read-write page; a process
    // that turns DEP on cannot run it, though the page is already mapped
    // executable.
    const CODE_VA: u32 = 0x60_0000;
    // mov dword [CODE_VA + 0x100], 1; jmp $.
    let mut data_code = [0xC7, 0x05, 0, 0, 0, 0, 1, 0, 0, 0, 0xEB, 0xFE];
    data_code[2..6].copy_from_slice(&(CODE_VA + 0x100).to_le_bytes());
    // The code page is present and executes.
    let hhdm = hal::HHDM_OFFSET.load(core::sync::atomic::Ordering::Acquire);
    let executes = |process: &EProcess| {
        let flags = process.with_space(|space| {
            in_space(space, || {
                // SAFETY: attached to the space, whose page tables CR3 holds.
                unsafe { mm::MmPageTables::new(hhdm) }.translate_flags(VirtAddr::new(u64::from(CODE_VA)))
            })
        });
        flags.expect("a space").map(|(_, flags)| !flags.contains(PageTableFlags::NO_EXECUTE))
    };
    let with_code = |name: &str| {
        let (process, _) = start(&one, name, &[]);
        let page =
            process.with_space(|space| space.allocate(u64::from(CODE_VA), PAGE_SIZE, commit, PageProtect::READWRITE));
        page.expect("a space").expect("a read-write page");
        process.write_memory(u64::from(CODE_VA), &data_code).expect("write the code");
        assert_eq!(executes(&process), Some(true), "a page mapped by a fault without DEP does not execute");
        let again = process.with_space(|space| space.protect(u64::from(CODE_VA), PAGE_SIZE, PageProtect::READWRITE));
        assert_eq!(again, Ok(Ok(PageProtect::READWRITE)));
        assert_eq!(executes(&process), Some(true), "a page protected again without DEP does not execute");
        process
    };
    let h = with_code("dep-off.exe");
    assert_eq!(h.execute_options(), MEM_EXECUTE_OPTION_ENABLE, "OptIn starts without DEP");
    let th = alloc::vec![thread(&h, &one, CODE_VA)];
    wait_until("no code ran from a read-write page without DEP", &|| read_u32(&h, CODE_VA + 0x100) == 1);
    let asked = h.with_space(|space| space.query(u64::from(CODE_VA)).map(|region| region.protect));
    assert_eq!(asked, Ok(Ok(PageProtect::READWRITE)), "the VAD lost the protection asked for");
    ps::terminate_process(h.clone(), NtStatus(0xDE0F)).expect("terminate dep-off");
    let i = with_code("dep-on.exe");
    let on = MEM_EXECUTE_OPTION_DISABLE | MEM_EXECUTE_OPTION_PERMANENT;
    i.set_execute_options(on).expect("turn DEP on");
    assert_eq!(executes(&i), Some(false), "a present page still executes under DEP");
    assert_eq!(
        i.set_execute_options(MEM_EXECUTE_OPTION_ENABLE),
        Err(STATUS_ACCESS_DENIED),
        "a permanent choice changed"
    );
    let ti = alloc::vec![thread(&i, &one, CODE_VA)];
    for process in [&h, &i] {
        assert_eq!(wait(process.dispatcher_object(), 3000), STATUS_WAIT_0, "{} did not end", process.image_file_name());
    }
    ps::wait_for_reaper();

    let ended = [
        (&a, &ta, NtStatus(0xA0A0)),
        (&b, &tb, NtStatus(0xB0B0)),
        (&c, &tc, STATUS_ACCESS_VIOLATION),
        (&d, &td, NtStatus(0xD0D0)),
        (&e, &te, NtStatus(0xE0E0)),
        (&f, &tf, STATUS_STACK_OVERFLOW),
        (&g, &tg, STATUS_GUARD_PAGE_VIOLATION),
        (&n, &tn, STATUS_STACK_OVERFLOW),
        (&h, &th, NtStatus(0xDE0F)),
        (&i, &ti, STATUS_ACCESS_VIOLATION),
    ];
    for (process, threads, status) in ended {
        assert_eq!((process.exit_status(), process.active_threads()), (status, 0), "{}", process.image_file_name());
        let survivors = if core::ptr::eq(process, &a) { &threads[..1] } else { &threads[..] };
        assert!(
            survivors.iter().all(|t| t.exit_status() == status),
            "{}: thread exit status",
            process.image_file_name()
        );
    }
    assert_eq!(
        a.read_memory(u64::from(DATA), &mut [0; 4]),
        Err(STATUS_PROCESS_IS_TERMINATING),
        "space outlived its end"
    );
    assert_eq!(ps::terminate_process(a.clone(), NtStatus(1)), Err(STATUS_PROCESS_IS_TERMINATING));
    let stack = ps::InitialTeb { stack_base: 0x10_0000, stack_limit: 0xF_F000, stack_allocation_base: 0x1_0000 };
    assert!(ps::create_thread(&a, IMAGE_BASE, &stack).is_err(), "a thread in an ended process");
    assert_eq!(section_object.handle_count(), 0, "the handle table was not run down");

    let ids: Vec<u32> = [&a, &b, &c, &d, &e, &f, &g, &h, &i]
        .iter()
        .map(|p| p.pid())
        .chain([&ta, &tb, &tc, &td, &te, &tf, &tg, &th, &ti].iter().flat_map(|threads| threads.iter().map(|t| t.tid())))
        .collect();
    drop((a, b, c, d, e, f, g, h, i, ta, tb, tc, td, te, tf, tg, th, ti));
    drop((section_object, one, two, faulty, stacks, system));
    for id in ids {
        assert_eq!(ps::lookup_process(id).err(), Some(STATUS_INVALID_CID), "process {id} outlived its references");
        assert_eq!(ps::lookup_thread(id).err(), Some(STATUS_INVALID_CID), "thread {id} outlived its references");
    }
    (sa.0, sb.0)
}

/// The object manager (`ob`): the XP namespace and the object types; a named
/// section shared by two handle tables, as two processes would, each mapping
/// it through its handle; its name goes with its last handle while the views
/// keep it; links through `\DosDevices` and `\??`; a thousand handles run
/// down with the pool back where it was.
fn object_manager_self_test() {
    use abi::ntstatus::{STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS};
    use abi::object::OBJ_PERMANENT;
    use alloc::sync::Arc;
    use mm::address_space::AddressSpace;
    use mm::section::{
        create_section_object, Section, SECTION_ALL_ACCESS, SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_TYPE,
    };
    use mm::vad::PageProtect;
    use mm::virtual_alloc::PAGE_SIZE;
    use ob::{AccessMask, HandleTable, ObjectRef};

    const NAME: &str = "\\BaseNamedObjects\\MinoSelfTest";
    const MARKER: u64 = 0x4F42_4A45_4354_0000;
    let rw = PageProtect::READWRITE;
    let ns = ob::namespace();
    let types = ob::downcast::<ob::Directory>(&ns.open("\\ObjectTypes", None, None, 0).expect("\\ObjectTypes"))
        .expect("a directory")
        .entries();
    let names: alloc::vec::Vec<_> = types.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Desktop",
            "Device",
            "Directory",
            "Event",
            "File",
            "IoCompletion",
            "Key",
            "KeyedEvent",
            "Port",
            "Process",
            "Section",
            "Semaphore",
            "SymbolicLink",
            "Thread",
            "Timer",
            "Token",
            "Type",
            "WindowStation"
        ]
    );

    // A named section, two handle tables.
    let (first, second) = (HandleTable::new(), HandleTable::new());
    let section: ObjectRef = create_section_object(Section::create_pagefile(4 * PAGE_SIZE, rw).expect("section"));
    let (h1, status) = ob::insert_object(ns, section, Some(NAME), None, 0, &first, SECTION_ALL_ACCESS).expect("insert");
    assert_eq!(status, STATUS_SUCCESS);
    let map_rights = SECTION_MAP_READ | SECTION_MAP_WRITE;
    let open = |name, access| ob::open_object_by_name(ns, name, None, Some(&SECTION_TYPE), 0, &second, access);
    let h2 = open("\\basenamedobjects\\MINOSELFTEST", map_rights).expect("open by name, any case");
    let read_only = open(NAME, SECTION_MAP_READ).expect("open for reading");
    assert_eq!(second.reference(read_only, Some(&SECTION_TYPE), SECTION_MAP_WRITE).err(), Some(STATUS_ACCESS_DENIED));

    let (a, b) = (AddressSpace::new().expect("no PML4"), AddressSpace::new().expect("no PML4"));
    let map = |table: &HandleTable, handle, space: &AddressSpace| {
        let section = table.reference_as::<Arc<Section>>(handle, &SECTION_TYPE, SECTION_MAP_WRITE).expect("reference");
        space.map_view(&section, 0, 0, 0, rw).expect("map").base
    };
    let (va, vb) = (map(&first, h1, &a), map(&second, h2, &b));
    // SAFETY (both accesses): a read-write view of the attached space.
    in_space(&a, || unsafe { core::ptr::write_volatile(va as *mut u64, MARKER) });
    let read =
        |space: &AddressSpace, va: u64| in_space(space, || unsafe { core::ptr::read_volatile(va as *const u64) });
    assert_eq!(read(&b, vb), MARKER, "the named section is not shared");
    for (table, handle) in [(&first, h1), (&second, h2), (&second, read_only)] {
        table.close(handle).expect("close");
    }
    assert_eq!(ns.open(NAME, None, None, 0).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND), "name kept without handles");
    assert_eq!(read(&b, vb), MARKER, "the views no longer hold the section");
    for (space, va) in [(&a, va), (&b, vb)] {
        space.unmap_view(va).expect("unmap");
    }
    a.destroy();
    b.destroy();

    // \DosDevices → \?? → a link of ours → \BaseNamedObjects.
    let link: ObjectRef = ob::SymbolicLink::create("\\BaseNamedObjects");
    ns.insert(&link, "\\??\\MinoSelfTest:", None, OBJ_PERMANENT).expect("link");
    let through = ns.open("\\DosDevices\\MinoSelfTest:", None, None, 0).expect("follow the links");
    assert!(Arc::ptr_eq(&through, &ns.open("\\BaseNamedObjects", None, None, 0).unwrap()));
    ob::make_temporary(&link);
    assert_eq!(ns.open("\\??\\MinoSelfTest:", None, None, 0).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));

    // A thousand handles, run down: objects, sections and table all go.
    let pool = HEAP.used();
    let table = HandleTable::new();
    for _ in 0..1000 {
        let object = create_section_object(Section::create_pagefile(PAGE_SIZE, rw).expect("section"));
        table.insert(object, AccessMask::GENERIC_ALL, Default::default()).expect("handle");
    }
    let used = HEAP.used() - pool;
    table.rundown();
    drop(table);
    assert_eq!(HEAP.used(), pool, "the pool did not come back after the rundown");
    assert_eq!(SECTION_TYPE.object_count(), 0, "section objects left");
    log::info!(
        "[smoke] Ob: XP namespace and {} types; a named section shared by two handle tables, its name gone with \
         its last handle, its views kept; links through \\DosDevices; 1000 handles ({} KiB) run down, pool back",
        names.len(),
        used / 1024
    );
}

/// An address space where `alloc` has reserved, maybe committed, the page at
/// `0x400000`, attached for good: for the tests that end on a STOP screen.
fn attach_stop_test_space(alloc: mm::virtual_alloc::AllocType) -> u64 {
    const VA: u64 = 0x40_0000;
    let space = mm::address_space::AddressSpace::new().expect("no PML4");
    let rw = mm::vad::PageProtect::READWRITE;
    assert_eq!(space.allocate(VA, mm::virtual_alloc::PAGE_SIZE, alloc, rw), Ok(VA));
    // SAFETY: the space is never destroyed (the registry keeps it), and the
    // boot thread never detaches.
    let _attached_for_good = unsafe { ke::sched::ke_stack_attach(space.directory_table_base()) };
    VA
}

/// A process that makes itself critical (ProcessBreakOnTermination), or
/// makes its thread critical (ThreadBreakOnTermination, with `thread`), then
/// terminates itself, as smss would if it failed, must stop the system with
/// CRITICAL_OBJECT_TERMINATION: its termination for a critical process, its
/// thread's end for a critical thread (features `test-critical-process`,
/// `test-critical-thread`).
fn critical_object_test(thread: bool) {
    use abi::ntstatus::STATUS_SUCCESS;
    use abi::process::{NT_CURRENT_PROCESS, NT_CURRENT_THREAD};
    use abi::services;

    const STATUS: u32 = STOP_TEST_DATA;
    const ONE: u32 = STOP_TEST_DATA + 4;

    let mut data = [0u8; 0x100];
    data[4..8].copy_from_slice(&1u32.to_le_bytes());
    let v = Arg::Value;
    let mut code = Code::new();
    if thread {
        code.call_args(services::NtSetInformationThread, &[v(NT_CURRENT_THREAD), v(18), v(ONE), v(4)]);
    } else {
        code.call_args(services::NtSetInformationProcess, &[v(NT_CURRENT_PROCESS), v(29), v(ONE), v(4)]);
    }
    code.store_eax(STATUS);
    code.call_args(services::NtTerminateProcess, &[v(NT_CURRENT_PROCESS), v(0x1234)]);
    if thread {
        log::info!("[smoke] a process with a critical thread terminates itself (test-critical-thread)");
    } else {
        log::info!("[smoke] a critical process terminates itself (test-critical-process)");
    }
    let (ended, status) = run_stop_test("critical.exe", code, &data);
    assert!(status == STATUS_SUCCESS, "BreakOnTermination: {status}");
    panic!(
        "the critical {} {} without stopping the system",
        if thread { "thread's process" } else { "process" },
        if ended { "ended" } else { "did not end" }
    );
}

/// The data of the program that [`run_stop_test`] runs.
const STOP_TEST_DATA: u32 = 0x40_2000;

/// Runs `code`, whose data, `data`, are at [`STOP_TEST_DATA`], in a process
/// `name` with System's token, for 3 s at most: it is expected to stop the
/// system. If it does not, says whether the process ended, and the status it
/// left in the first word of its data.
fn run_stop_test(name: &str, mut code: Code, data: &[u8; 0x100]) -> (bool, abi::ntstatus::NtStatus) {
    use alloc::sync::Arc;
    use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;
    use mm::section::Section;
    use pe::builder::Pe32Builder;

    const IMAGE_BASE: u32 = STOP_TEST_DATA - 0x2000;

    code.bytes(&[0xEB, 0xFE]); // jmp $
    let mut text = [0xCC; 0x200];
    text[..code.0.len()].copy_from_slice(&code.0);
    let file = Pe32Builder::new(IMAGE_BASE)
        .entry_point(0x1000)
        .section(".text", 0x1000, 0x200, &text, pe::SCN_CNT_CODE | pe::SCN_MEM_EXECUTE | pe::SCN_MEM_READ)
        .section(".data", 0x2000, 0x100, data, pe::SCN_MEM_READ | pe::SCN_MEM_WRITE)
        .build();
    let section = Section::create_image(Arc::from(file)).expect("image section");
    let info = section.image().expect("an image").info;
    let process = ps::create_process(&ps::system_process(), &section, name, false).expect("a process");
    let stack = ps::create_user_stack(&process, info.stack_reserve, info.stack_commit).expect("a user stack");
    ps::create_thread(&process, IMAGE_BASE + 0x1000, &stack).expect("a thread");
    // SAFETY: the object of a process held here, at PASSIVE_LEVEL.
    let waited = unsafe {
        ke_wait_for_single_object::<KePlatform>(
            process.dispatcher_object(),
            ProcessorMode::Kernel,
            false,
            Some(-3000 * 10_000),
        )
    };
    let mut status = [0u8; 4];
    let _ = process.read_memory(u64::from(STOP_TEST_DATA), &mut status);
    (waited != abi::ntstatus::STATUS_TIMEOUT, abi::ntstatus::NtStatus(u32::from_le_bytes(status)))
}

/// A process that asks for the system to stop (NtRaiseHardError with
/// OptionShutdownSystem), as smss does when it cannot go on, is refused
/// without SeShutdownPrivilege, which System's token has disabled, and once it
/// has enabled it must stop the system with FATAL_UNHANDLED_HARD_ERROR
/// (feature `test-hard-error`). The status of the refusal is the second
/// parameter of the error, which the STOP screen shows.
fn hard_error_test() {
    use abi::process::NT_CURRENT_PROCESS;
    use abi::security::SE_SHUTDOWN_PRIVILEGE;
    use abi::services;

    const STATUS: u32 = STOP_TEST_DATA;
    const RESPONSE: u32 = STOP_TEST_DATA + 4;
    const TOKEN: u32 = STOP_TEST_DATA + 8;
    const PARAMETERS: u32 = STOP_TEST_DATA + 0x10;
    const PRIVILEGES: u32 = STOP_TEST_DATA + 0x20;
    const STRING: u32 = STOP_TEST_DATA + 0x30;
    const TEXT: u32 = STOP_TEST_DATA + 0x40;
    const SHUTDOWN_SYSTEM: u32 = 6;

    let mut data = [0u8; 0x100];
    let mut put = |address: u32, words: &[u32]| {
        for (word, place) in words.iter().zip(data[(address - STOP_TEST_DATA) as usize..].chunks_exact_mut(4)) {
            place.copy_from_slice(&word.to_le_bytes());
        }
    };
    put(PARAMETERS, &[STRING, 0]);
    put(PRIVILEGES, &[1, SE_SHUTDOWN_PRIVILEGE, 0, 2]); // SE_PRIVILEGE_ENABLED
    let text: alloc::vec::Vec<u8> = "Session Manager".encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(STRING, &[text.len() as u32 | (text.len() as u32) << 16, TEXT]);
    data[(TEXT - STOP_TEST_DATA) as usize..][..text.len()].copy_from_slice(&text);

    let v = Arg::Value;
    let raise = [v(0xC000_021A), v(2), v(1), v(PARAMETERS), v(SHUTDOWN_SYSTEM), v(RESPONSE)];
    let mut code = Code::new();
    code.call_args(services::NtRaiseHardError, &raise).store_eax(PARAMETERS + 4);
    // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY.
    code.call_args(services::NtOpenProcessToken, &[v(NT_CURRENT_PROCESS), v(0x28), v(TOKEN)]);
    code.call_args(services::NtAdjustPrivilegesToken, &[Arg::Memory(TOKEN), v(0), v(PRIVILEGES), v(0), v(0), v(0)]);
    code.call_args(services::NtRaiseHardError, &raise).store_eax(STATUS);
    code.call_args(services::NtTerminateProcess, &[v(NT_CURRENT_PROCESS), v(0)]);
    log::info!("[smoke] a process asks for the system to stop (test-hard-error)");
    let (ended, status) = run_stop_test("harderr.exe", code, &data);
    panic!(
        "a hard error that stops the system returned {status} to its process, which {}",
        if ended { "ended" } else { "did not end" }
    );
}

/// A fault on a user page at DISPATCH_LEVEL must stop the system with
/// IRQL_NOT_LESS_OR_EQUAL (feature `test-page-fault-irql`).
#[inline(never)]
fn page_fault_irql_test() {
    let va =
        attach_stop_test_space(mm::virtual_alloc::AllocType::MEM_RESERVE | mm::virtual_alloc::AllocType::MEM_COMMIT);
    log::info!("[smoke] touching a committed user page at DISPATCH_LEVEL on purpose (test-page-fault-irql)");
    let _irql = hal::irql::raise(hal::irql::Irql::Dispatch);
    // SAFETY: none; the fault this read takes must stop the system.
    let value = unsafe { core::ptr::read_volatile(va as *const u64) };
    panic!("a page fault at DISPATCH_LEVEL was resolved (read {value:#x})");
}

/// A kernel-mode read of a reserved user page must stop the system with
/// KMODE_EXCEPTION_NOT_HANDLED and STATUS_ACCESS_VIOLATION (feature
/// `test-page-fault-access-violation`).
#[inline(never)]
fn page_fault_access_violation_test() {
    let va = attach_stop_test_space(mm::virtual_alloc::AllocType::MEM_RESERVE);
    log::info!("[smoke] reading a reserved user page on purpose (test-page-fault-access-violation)");
    // SAFETY: none; the fault this read takes must stop the system.
    let value = unsafe { core::ptr::read_volatile(va as *const u64) };
    panic!("a read of a reserved page succeeded (read {value:#x})");
}

/// Checks that the FPU state follows each thread (ADR-009): the boot thread's
/// control words survive a switch to a new thread, which starts with the
/// initial ones whatever its creator had loaded.
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn fpu_self_test() {
    use abi::fpu::{INITIAL_FCW, INITIAL_MXCSR};
    use core::sync::atomic::{AtomicU64, Ordering};

    const FCW: u16 = 0x0F7F; // round toward zero, 64-bit precision
    const MXCSR: u32 = 0x7F80; // round toward zero
    static SEEN: AtomicU64 = AtomicU64::new(0);
    fn probe(_: *mut core::ffi::c_void) {
        let (fcw, mxcsr) = hal::fpu::control_words();
        SEEN.store(u64::from(fcw) << 32 | u64::from(mxcsr), Ordering::Relaxed);
    }
    let kept = ke::fpu::with_floating_point(|| {
        hal::fpu::set_control_words(FCW, MXCSR);
        // Above the boot thread, boost included: it runs, and ends, before
        // this returns.
        spawn_kernel_thread(ke::sched::current_priority() + 1, probe, core::ptr::null_mut());
        hal::fpu::control_words()
    });
    assert_eq!(kept, (FCW, MXCSR), "the boot thread's FPU state was lost across a switch");
    let seen = SEEN.load(Ordering::Relaxed);
    assert_eq!(
        seen,
        u64::from(INITIAL_FCW) << 32 | u64::from(INITIAL_MXCSR),
        "a new thread did not start with the initial FPU state"
    );
    log::info!(
        "[smoke] FPU: state kept across switches, new thread starts with FCW {:#06x} MXCSR {:#06x}",
        INITIAL_FCW,
        INITIAL_MXCSR
    );
}

/// M1 exit criterion (05): two kernel threads exchange 10 000 round trips
/// through two synchronization events, without a loss or a hang. The ponger
/// runs at normal priority, the pinger at `pinger_priority`. Each wake carries
/// `EVENT_INCREMENT`: a woken thread whose boosted priority exceeds its
/// waker's preempts it. A lost wake-up leaves both threads waiting, which the
/// boot thread's timeout reports. Called only with the `test-ke-events`
/// feature (scenario `tests/boot/ke-events`).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn event_ping_pong_test(pinger_priority: u8, label: &str) {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, Ordering};
    use ke::dispatcher::{
        ke_initialize_event, ke_set_event, ke_wait_for_multiple_objects, ke_wait_for_single_object, KEvent, ObjectType,
        ProcessorMode, WaitBlock, WaitType, EVENT_INCREMENT,
    };
    use ke::sched::KePlatform;

    const ROUND_TRIPS: u32 = 10_000;
    struct PingPong {
        ping: KEvent,
        pong: KEvent,
        pings: AtomicU32,
        pongs: AtomicU32,
    }
    /// Waits on `event`, then sets `answer`, `ROUND_TRIPS` times (or the other
    /// way round), counting in `count`.
    ///
    /// # Safety
    /// On a scheduler thread; both events are initialised and never freed.
    unsafe fn exchange(wait_first: bool, event: *mut KEvent, answer: *mut KEvent, count: &AtomicU32) {
        for _ in 0..ROUND_TRIPS {
            // SAFETY: guaranteed by the caller.
            unsafe {
                if !wait_first {
                    ke_set_event::<KePlatform>(answer, EVENT_INCREMENT);
                }
                let header = core::ptr::addr_of_mut!((*event).header);
                let status = ke_wait_for_single_object::<KePlatform>(header, ProcessorMode::Kernel, false, None);
                assert_eq!(status, STATUS_WAIT_0);
                count.fetch_add(1, Ordering::Relaxed);
                if wait_first {
                    ke_set_event::<KePlatform>(answer, EVENT_INCREMENT);
                }
            }
        }
    }
    fn ponger(pp: *mut c_void) {
        let pp = pp.cast::<PingPong>();
        // SAFETY: on its own thread; `pp` is never freed.
        unsafe {
            exchange(true, core::ptr::addr_of_mut!((*pp).ping), core::ptr::addr_of_mut!((*pp).pong), &(*pp).pongs)
        };
    }
    fn pinger(pp: *mut c_void) {
        let pp = pp.cast::<PingPong>();
        // SAFETY: as above.
        unsafe {
            exchange(false, core::ptr::addr_of_mut!((*pp).pong), core::ptr::addr_of_mut!((*pp).ping), &(*pp).pings)
        };
    }

    let pp = alloc::boxed::Box::into_raw(alloc::boxed::Box::<PingPong>::new_uninit()).cast::<PingPong>();
    // SAFETY: fresh memory at a fixed address, never freed; each field is
    // written in place.
    unsafe {
        ke_initialize_event(core::ptr::addr_of_mut!((*pp).ping), ObjectType::SynchronizationEvent, false);
        ke_initialize_event(core::ptr::addr_of_mut!((*pp).pong), ObjectType::SynchronizationEvent, false);
        core::ptr::addr_of_mut!((*pp).pings).write(AtomicU32::new(0));
        core::ptr::addr_of_mut!((*pp).pongs).write(AtomicU32::new(0));
    }
    let switches = ke::sched::context_switches();
    let start = hal::timer::interrupt_time();
    let ponger = spawn_kernel_thread(ke::sched::NORMAL_PRIORITY, ponger, pp.cast());
    let pinger = spawn_kernel_thread(pinger_priority, pinger, pp.cast());
    let threads = [ponger, pinger].map(|tid| ke::sched::thread_object(tid).expect("thread object"));
    let mut blocks = [const { WaitBlock::new() }; 2];
    // SAFETY: on the boot thread; the thread objects are never freed.
    let status = unsafe {
        ke_wait_for_multiple_objects::<KePlatform>(
            &threads,
            WaitType::WaitAll,
            ProcessorMode::Kernel,
            false,
            Some(-30 * 1000 * 10_000),
            Some(&mut blocks),
        )
    };
    // SAFETY: `pp` is never freed.
    let (pings, pongs) = unsafe { ((*pp).pings.load(Ordering::Relaxed), (*pp).pongs.load(Ordering::Relaxed)) };
    assert_eq!(status, STATUS_WAIT_0, "ping-pong hung ({label}): {pings} pings, {pongs} pongs answered");
    assert_eq!((pings, pongs), (ROUND_TRIPS, ROUND_TRIPS));
    log::info!(
        "[ke-events] {}: {} round trips in {} ms, {} context switches",
        label,
        ROUND_TRIPS,
        (hal::timer::interrupt_time() - start) / 10_000,
        ke::sched::context_switches() - switches,
    );
}

/// Starvation (M1, boosts): a thread of priority 4 is ready while one of
/// priority 9 spins. The balance set manager raises the starved thread to 15
/// once it has been ready for 4 s, give or take a 10 ms tick
/// (`ke::sched::STARVATION_TICKS`), at its next pass (one per second); the
/// starved thread then runs, and the spinning thread, which watches for it,
/// stops. Without that raise, the starved thread runs only once the other
/// gives up, 10 s later, after the boot thread has seen it had not run.
/// Called only with the `test-ke-starvation` feature (scenario
/// `tests/boot/ke-starvation`).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn starvation_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::sync::atomic::{AtomicU64, Ordering};
    use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
    use ke::sched::KePlatform;

    const MS: u64 = 10_000;
    static START: AtomicU64 = AtomicU64::new(0);
    static RAN_AT: AtomicU64 = AtomicU64::new(0);
    fn starved(_: *mut core::ffi::c_void) {
        RAN_AT.store(hal::timer::interrupt_time(), Ordering::Release);
    }
    fn hog(_: *mut core::ffi::c_void) {
        let give_up = START.load(Ordering::Relaxed) + 10_000 * MS;
        while RAN_AT.load(Ordering::Acquire) == 0 && hal::timer::interrupt_time() < give_up {
            core::hint::spin_loop();
        }
    }

    log::info!("[ke-starvation] a priority-9 thread spins while a priority-4 one is ready");
    START.store(hal::timer::interrupt_time(), Ordering::Relaxed);
    spawn_kernel_thread(4, starved, core::ptr::null_mut());
    let hog = spawn_kernel_thread(9, hog, core::ptr::null_mut());
    let hog = ke::sched::thread_object(hog).expect("thread object");
    // SAFETY: on the boot thread; the thread object is never freed.
    let status = unsafe {
        ke_wait_for_single_object::<KePlatform>(hog, ProcessorMode::Kernel, false, Some(-20_000 * MS as i64))
    };
    assert_eq!(status, STATUS_WAIT_0, "the spinning thread did not end");
    let ran_at = RAN_AT.load(Ordering::Acquire);
    assert_ne!(ran_at, 0, "the starved thread never ran while the other spun");
    let start = START.load(Ordering::Relaxed);
    let after_ms = (ran_at - start) / MS;
    // The balance set manager counts 10 ms tick boundaries, as
    // KiScanReadyQueues counts KeTickCount: the starved thread is dated from
    // the start of the tick it was readied in (at or after the tick of
    // START), and raised by the first pass after its 400th boundary, which
    // the thread then sees passed: at least 400 boundaries from START to
    // RAN_AT. With START anywhere in its tick (a timer can advance the
    // interrupt time in the middle, ADR-028), that is more than 3 990 ms, not 4 s: the
    // scenario failed once in CI at 3 998 ms. The pass comes at most a
    // second and a tick after the 400th boundary: under 6 s.
    let ticks = u64::from(hal::timer::ticks_completed(start, ran_at));
    assert!(
        ticks >= ke::sched::STARVATION_TICKS && after_ms < 6000,
        "the starved thread ran after {after_ms} ms ({ticks} ticks of 10 ms), not after {} ticks to 6 s",
        ke::sched::STARVATION_TICKS,
    );
    log::info!(
        "[ke-starvation] the starved thread ran after {} ms ({} ticks), raised by the balance set manager",
        after_ms,
        ticks,
    );
}

/// The performance counter keeps time with the real-time clock (scenario
/// `tests/boot/clock-rtc`): between two starts of a second of the RTC about
/// 5 s apart, each seen within 3 ms, the counter's time is the RTC's to
/// 0.1 %. The interrupt time, GetTickCount and the system time follow the
/// counter (ADR-026). QEMU's RTC follows the host's clock and owes nothing to
/// the calibration (`hal::timer::calibrate`), which measured the TSC up to
/// 63 % fast on a loaded host when it ended its window as the processor saw
/// the PIT run out (docs/compat/m8-timers.md). Called only with the
/// `test-clock-rtc` feature.
///
/// # IRQL
/// PASSIVE_LEVEL; spins for about 6 s.
fn clock_rtc_test() {
    const SECONDS: u64 = 5;
    const TOLERANCE_PPM: u64 = 1_000;
    let (_, frequency) = hal::timer::performance_counter();
    let max_width = frequency * 3 / 1000;
    // SAFETY: after the boot, only this test reads the CMOS.
    let edge = || unsafe { hal::rtc::next_second(max_width, 5 * frequency) };
    let first = edge().expect("no start of a second of the RTC seen within 3 ms in 5 s");
    while hal::timer::performance_counter().0 < first.counter + SECONDS * frequency - frequency / 2 {
        core::hint::spin_loop();
    }
    let last = edge().expect("no start of a second of the RTC seen within 3 ms in 5 s");
    let (drift, uncertainty) = hal::rtc::drift_ppm(&first, &last, frequency).expect("the RTC went back");
    let microseconds = |ticks: u64| ticks * 1_000_000 / frequency;
    log::info!(
        "[clock] {} s of the RTC: the performance counter at {frequency} Hz drifts by {drift} ppm (edges seen within {} and {} us)",
        (last.time - first.time) / 10_000_000,
        microseconds(first.width),
        microseconds(last.width),
    );
    assert!(
        drift.unsigned_abs() <= TOLERANCE_PPM + uncertainty,
        "the performance counter drifts from the RTC by {drift} ppm: the TSC's rate is wrong"
    );
    log::info!("[clock] the performance counter keeps time with the RTC");
}

/// M1 exit criterion (05): four kernel threads compute in floating point at
/// the same time (SSE and x87, each with its own rounding modes), preempted in
/// the middle of their computations, and get the host's results
/// (`ke::fpu::workload`). Called only with the `test-fpu` feature (scenario
/// `tests/boot/fpu`).
///
/// # IRQL
/// PASSIVE_LEVEL, interrupts enabled.
fn fpu_parallel_test() {
    use abi::ntstatus::STATUS_WAIT_0;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use ke::dispatcher::{ke_wait_for_multiple_objects, ProcessorMode, WaitBlock, WaitType};
    use ke::fpu::workload::{run, EXPECTED, WORKLOADS};
    use ke::sched::KePlatform;

    /// Switches the four threads go through before they stop: about ten
    /// quanta each, most of them in the middle of a computation.
    const MIN_SWITCHES: u64 = 40;
    static START: AtomicU64 = AtomicU64::new(0);
    static ROUNDS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
    static MISMATCHES: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
    fn worker(index: *mut c_void) {
        let i = index.addr();
        ke::fpu::with_floating_point(|| loop {
            if run(&WORKLOADS[i]) != EXPECTED[i] {
                MISMATCHES[i].fetch_add(1, Ordering::Relaxed);
            }
            let rounds = ROUNDS[i].fetch_add(1, Ordering::Relaxed) + 1;
            if rounds >= 2 && ke::sched::context_switches() - START.load(Ordering::Relaxed) >= MIN_SWITCHES {
                break;
            }
        });
    }

    START.store(ke::sched::context_switches(), Ordering::Relaxed);
    let start = hal::timer::interrupt_time();
    let threads = [0, 1, 2, 3].map(|i| {
        let tid = spawn_kernel_thread(ke::sched::NORMAL_PRIORITY, worker, core::ptr::without_provenance_mut(i));
        ke::sched::thread_object(tid).expect("thread object")
    });
    let mut blocks = [const { WaitBlock::new() }; 4];
    // SAFETY: on the boot thread; the thread objects are never freed.
    let status = unsafe {
        ke_wait_for_multiple_objects::<KePlatform>(
            &threads,
            WaitType::WaitAll,
            ProcessorMode::Kernel,
            false,
            Some(-90 * 1000 * 10_000),
            Some(&mut blocks),
        )
    };
    let rounds = ROUNDS.each_ref().map(|r| r.load(Ordering::Relaxed));
    let mismatches = MISMATCHES.each_ref().map(|m| m.load(Ordering::Relaxed));
    assert_eq!(status, STATUS_WAIT_0, "floating-point threads did not end: {rounds:?} rounds");
    assert_eq!(mismatches, [0; 4], "results differ from the host's in {mismatches:?} of {rounds:?} rounds");
    log::info!(
        "[fpu] 4 threads: results identical to the host ({:?} rounds, {} context switches, {} ms)",
        rounds,
        ke::sched::context_switches() - START.load(Ordering::Relaxed),
        (hal::timer::interrupt_time() - start) / 10_000,
    );
}

/// Kernel-stack guard-page lookup for the fault handlers (`hal::idt`).
fn kstack_guard_hit(addr: u64) -> Option<(u64, u64)> {
    mm::kstack::guard_hit(addr).map(|s| (s.bottom, s.top))
}

/// Recurses until the boot thread's kernel stack runs into its guard page.
/// Expected outcome: the STOP screen naming a kernel stack overflow.
/// Called only with the `test-stack-overflow` feature.
fn provoke_stack_overflow() -> ! {
    log::info!("[smoke] provoking a kernel stack overflow (test-stack-overflow)");
    let depth = recurse(0);
    panic!("stack overflow test: recursion returned at depth {}", depth);
}

/// Fails an assertion two calls deep: the STOP screen of a `panic!`, through
/// `KeBugCheckEx`, must name both functions (feature `test-bugcheck`).
#[inline(never)]
fn bugcheck_test_outer() {
    // Used after the call, so that the call is not a tail call: this frame
    // stays on the stack.
    core::hint::black_box(bugcheck_test_inner(core::hint::black_box(1)));
}

#[inline(never)]
fn bugcheck_test_inner(depth: u32) -> u32 {
    log::info!("[smoke] failing an assertion on purpose (test-bugcheck)");
    assert!(depth == 0, "deliberate bugcheck (test-bugcheck)");
    depth
}

#[inline(never)]
fn recurse(depth: u64) -> u64 {
    // 512 bytes per frame, live across the call so frames cannot be merged.
    let frame = core::hint::black_box([depth; 64]);
    if core::hint::black_box(depth) == u64::MAX {
        return frame[0];
    }
    recurse(depth + 1) + frame[63]
}

fn set_kernel_segments() {
    unsafe {
        asm!("cld");
        let kd = SegmentSelector(hal::gdt::kernel_data_selector());
        DS::set_reg(kd);
        ES::set_reg(kd);
        SS::set_reg(kd);
    }
}

// ── loader_from_fat ───────────────────────────────────────────────────────────
//
// Tries to open /CMD.EXE from the FAT32 ramdisk, load it as a PE32 image into
// user-mode VA space, and return (entry_point, stack_top) for the IRETQ trampoline.
//
// Returns None if the file is missing or any step fails (caller falls back to
// build_test_pe32 in loader_demo).
//
// Side-effects (on success):
//   • Emits "[smoke] FAT read probe hit" to the kernel log.
//   • Installs a fresh SYSCALL_CTX (VAD + hhdm_offset) for ring-3 syscalls.
//   • Sets SharedUserData address for GetTickCount stub.
//
// # IRQL: PASSIVE — interrupts are disabled by the caller (loader_demo).

fn loader_from_fat(hhdm_offset: u64) -> Option<(u32, u32)> {
    let mut file = match io_manager::open_fat_file("/CMD.EXE") {
        Ok(f) => f,
        Err(e) => {
            log::warn!("loader_from_fat: open failed: {:?}", e);
            return None;
        }
    };
    let size = file.file_size as usize;
    if size == 0 || size > 256 * 1024 {
        log::warn!("loader_from_fat: invalid file size {}", size);
        return None;
    }
    let mut pe_bytes = alloc::vec![0u8; size];
    let n = match io_manager::read_fat_file(&mut file, &mut pe_bytes) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("loader_from_fat: read failed: {:?}", e);
            return None;
        }
    };
    if n < 64 {
        log::warn!("loader_from_fat: short read {}", n);
        return None;
    }
    pe_bytes.truncate(n);
    log::info!("[smoke] FAT read probe hit");

    let mut vad = mm::vad::VadTree::new();
    let pt = unsafe { mm::MmPageTables::new(hhdm_offset) };
    let mut mapper = KernelPageMapper { pt };
    let img = ps::loader::load_image(&pe_bytes, &mut vad, &mut mapper, None).ok()?;
    let ctx = ps::loader::setup_process(&img, &mut vad, &mut mapper, 4, 1).ok()?;
    set_legacy_shared_data(&mapper.pt, hhdm_offset);
    syscall::install(vad, hhdm_offset);
    Some((img.entry_point as u32, ctx.stack_top))
}

// ── loader_demo ───────────────────────────────────────────────────────────────
//
// Entry point for Phase 2.5 user-mode bootstrap:
//   1. Try to load CMD.EXE from the FAT ramdisk (loader_from_fat).
//   2. Fall back to an inline-built PE32 in kernel heap memory.
//
// Returns (entry_point, stack_top) for the IRETQ trampoline in kernel_main.

// ── try_run_hello_exe ─────────────────────────────────────────────────────────
//
// Phase 3 smoke test: if HELLO.EXE is present on the FAT ramdisk, load it as a
// real MSVC-compiled PE32, run it as a ring-3 user thread, wait for it to exit,
// and emit "[smoke] HELLO.EXE ran ok".  Silently skipped if not found.
//
// Must be called before loader_demo() so its VAD doesn't conflict with CMD.EXE.
// # IRQL: PASSIVE_LEVEL (interrupts disabled across load, enabled while waiting)
fn try_run_hello_exe(hhdm_offset: u64) {
    // Probe: is HELLO.EXE on the ramdisk?
    if io_manager::open_fat_file("/HELLO.EXE").is_err() {
        return; // not present — skip silently
    }
    log::info!("[phase3] found HELLO.EXE on FAT — loading");

    x86_64::instructions::interrupts::disable();
    set_kernel_segments();
    let tid = load_and_spawn("/HELLO.EXE", hhdm_offset);
    x86_64::instructions::interrupts::enable();

    match tid {
        Some(t) => {
            // Wait for the process to exit via NtTerminateProcess.
            while ke::sched::is_thread_running(t) {
                x86_64::instructions::hlt();
            }
            log::info!("[smoke] HELLO.EXE ran ok");
        }
        None => {
            log::warn!("[phase3] HELLO.EXE load failed");
        }
    }
}

/// Phase 3 smoke test: attempt to load the DXVK d3d8→d3d9→vulkan-1 DLL chain.
/// Exercises: FAT read of real PE32 DLLs, recursive dependency loading,
/// relocation, and import resolution against stub modules.
/// Silently skipped if D3D8.DLL is not on the ramdisk.
fn try_load_dxvk_chain() {
    if io_manager::open_fat_file("/D3D8.DLL").is_err() {
        return; // DXVK DLLs not present — skip
    }
    log::info!("[phase3] DXVK DLLs found — testing load chain");

    // Use the syscall LoadLibraryA path which handles recursive deps.
    // We call the kernel-internal load_dll_from_fat directly (same code path).
    let base = syscall::load_dll_from_fat_pub("d3d8.dll");
    if base != 0 {
        log::info!("[smoke] DXVK d3d8.dll loaded at {:#x}", base);
        // Verify vulkan-1.dll is resolvable (stub module)
        if let Some(vk_base) = ps::loader::resolve_stub_module_base("vulkan-1.dll") {
            log::info!("[smoke] vulkan-1.dll stub at {:#x}", vk_base);
        }
    } else {
        log::warn!("[phase3] DXVK d3d8.dll load failed");
    }

    // Test loading real DXVK d3d9.dll (4.3 MB) — uses buddy-backed buffer.
    let d3d9_base = syscall::load_dll_from_fat_pub("d3d9.dll");
    if d3d9_base != 0 {
        log::info!("[smoke] DXVK d3d9.dll loaded at {:#x}", d3d9_base);
    } else {
        log::warn!("[phase3] DXVK d3d9.dll load failed");
    }
}

fn loader_demo(hhdm_offset: u64) -> (u32, u32) {
    // IRQs must stay disabled while we edit the page tables.
    x86_64::instructions::interrupts::disable();
    set_kernel_segments();

    // ── Fast path: load real binary from FAT ramdisk ──────────────────────────
    if let Some(ctx) = loader_from_fat(hhdm_offset) {
        x86_64::instructions::interrupts::enable();
        return ctx;
    }

    log::info!("loader_demo: step 1 — heap used={} free={}", HEAP.used(), HEAP.free());

    // Build a tiny but valid PE32 in heap memory.
    let pe_bytes = build_test_pe32(
        0x0200_0000, // preferred image base, as in tools/mkfat's TEST.EXE
        0x1000,      // AddressOfEntryPoint RVA
    );

    let mut vad = mm::vad::VadTree::new();

    // SAFETY: bootloader page tables active; hhdm_offset is correct.
    let pt = unsafe { mm::MmPageTables::new(hhdm_offset) };
    let mut mapper = KernelPageMapper { pt };

    let img = ps::loader::load_image(&pe_bytes, &mut vad, &mut mapper, None).expect("loader_demo: load_image failed");

    log::info!(
        "loader_demo: PE loaded — base={:#x}  entry={:#x}  size={} B",
        img.image_base,
        img.entry_point,
        img.image_size,
    );

    let ctx = ps::loader::setup_process(&img, &mut vad, &mut mapper, 4, 1).expect("loader_demo: setup_process failed");
    set_legacy_shared_data(&mapper.pt, hhdm_offset);

    log::info!("loader_demo: VAD has {} entry(ies)", vad.len());
    syscall::install(vad, hhdm_offset);
    log::info!("loader_demo: PASS");

    x86_64::instructions::interrupts::enable();

    // Truncate to u32 — these are 32-bit user-mode addresses (<4 GiB).
    (img.entry_point as u32, ctx.stack_top)
}

#[allow(dead_code)]
/// The boot volumes (`io_manager::mount_boot_volumes`): the boot RAM disk,
/// and the system disk if there is one, ATA or among those of `found`, which `\??\C:`
/// and `\SystemRoot` then lead to; and the named pipe file system
/// (`\Device\NamedPipe`) and the null device (`\Device\Null`); then the CD drives.
fn mount_boot_volumes(found: storage::Found) {
    match io_manager::mount_named_pipes() {
        Ok(()) => log::info!("[boot] Io: {} (NPFS)", io_manager::npfs::DEVICE_NAME),
        Err(status) => log::error!("[boot] Io: {} refused: {status}", io_manager::npfs::DEVICE_NAME),
    }
    if let Err(status) = io_manager::mount_null() {
        log::error!("[boot] Io: {} refused: {status}", io_manager::null::DEVICE_NAME);
    }
    let volumes = match io_manager::mount_boot_volumes(&found.disks) {
        Ok(volumes) => volumes,
        Err(status) => return log::error!("[boot] Io: the boot volume refused: {status}"),
    };
    if let Some(size) = volumes.ramdisk {
        log::info!("[boot] Io: boot volume {} (FAT32, {size} bytes)", io_manager::RAMDISK_VOLUME);
    }
    match volumes.disk {
        Some(Ok(sectors)) if volumes.ntfs_data => {
            log::info!("[boot] Io: NTFS data volume {} (read-only, {sectors} sectors), D:", io_manager::DISK_VOLUME)
        }
        Some(Ok(sectors)) => match volumes.drive {
            Some(drive) => {
                log::info!("[boot] Io: system disk {} ({drive}, FAT32, {sectors} sectors)", io_manager::DISK_VOLUME)
            }
            None => log::info!(
                "[boot] Io: system disk {} (ATA, {}, FAT32, {sectors} sectors)",
                io_manager::DISK_VOLUME,
                if volumes.disk_primary { "primary master" } else { "secondary master" }
            ),
        },
        Some(Err(status)) => match volumes.drive {
            Some(drive) => log::warn!("[boot] Io: the volume of {drive} refused: {status}"),
            None => log::warn!("[boot] Io: the ATA system disk holds no supported volume: {status}"),
        },
        None => {}
    }
    if volumes.disk.is_some() && volumes.drive.is_none() {
        let drive = if volumes.disk_primary {
            hal::ata::AtaDrive::new(hal::ata::PRIMARY, false)
        } else {
            io_manager::SYSTEM_DISK
        };
        log::info!("[boot] Io: ATA {drive}: blocks of {} sectors", drive.block_sectors());
        // As it is now that the volume is mounted: a transfer that failed
        // since the identification has left it in PIO.
        log::info!("[boot] Io: ATA {drive}: {}", drive.mode());
    }
    match volumes.system {
        Some(system) => log::info!("[boot] Io: \\GLOBAL??\\C: -> {system}, \\SystemRoot -> {system}\\WINDOWS"),
        None => log::info!("[boot] Io: no boot RAM disk nor system disk, no system volume"),
    }
    name_cd_drives(found.cd_drives);
}

/// The CD drives of the legacy IDE channels, then those of the SATA ports, `sata`,
/// with a disc or without (`io_manager::optical`), after the volumes that take `C:`
/// and `D:`.
fn name_cd_drives(sata: alloc::vec::Vec<alloc::boxed::Box<dyn hal::optical::OpticalDrive>>) {
    use hal::ata::{AtaDrive, PacketDrive, PRIMARY, SECONDARY};
    let places = [(PRIMARY, false), (PRIMARY, true), (SECONDARY, false), (SECONDARY, true)];
    let ide = places.into_iter().filter_map(|(channel, slave)| PacketDrive::probe(AtaDrive::new(channel, slave)));
    let ide = ide.map(|drive| alloc::boxed::Box::new(drive) as alloc::boxed::Box<dyn hal::optical::OpticalDrive>);
    let drives: alloc::vec::Vec<_> = ide.chain(sata).collect();
    let places: alloc::vec::Vec<_> = drives.iter().map(alloc::string::ToString::to_string).collect();
    match io_manager::optical::name_drives(drives) {
        Ok(named) => {
            for (drive, name) in places.iter().zip(named) {
                match name.letter {
                    Some(letter) => log::info!("[boot] Io: CD drive {} ({drive}), {letter}:", name.device),
                    None => log::warn!("[boot] Io: CD drive {} ({drive}), no letter left", name.device),
                }
            }
        }
        Err(status) => log::error!("[boot] Io: the CD drives refused: {status}"),
    }
}

fn fat_smoke_probe() {
    match io_manager::smoke_probe_mz() {
        Ok(out) if out == *b"MZ" => {
            log::info!("[smoke] FAT read probe hit");
        }
        Ok(out) => {
            log::warn!("fat_smoke: unexpected signature={:02x?}", out);
        }
        Err(e) => {
            log::warn!("fat_smoke: probe failed: {:?}", e);
        }
    }
}

/// Build a minimal valid PE32 binary as a heap-allocated byte vector.
/// Used only by `loader_demo`.
#[expect(clippy::identity_op, reason = "data section offsets are listed uniformly, 0x00 included")]
fn build_test_pe32(image_base: u32, entry_rva: u32) -> alloc::vec::Vec<u8> {
    // Same layout as tools/mkfat's TEST.EXE: the import directory (data +
    // 0x1A0) holds one descriptor and its all-zero terminator, then the INT.
    use ps::loader::*;

    log::info!("build_test_pe32: before alloc heap used={} free={}", HEAP.used(), HEAP.free());
    let mut buf = alloc::vec![0u8; 0x3000]; // 12 KiB — enough for headers + one section
    log::info!(
        "build_test_pe32: after alloc ptr={:#x} heap used={} free={}",
        buf.as_ptr() as usize,
        HEAP.used(),
        HEAP.free()
    );

    // ── DOS header ────────────────────────────────────────────────────────────
    buf[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let nt_off: u32 = 0x40;
    buf[0x3C..0x40].copy_from_slice(&nt_off.to_le_bytes());

    // ── NT signature ──────────────────────────────────────────────────────────
    buf[0x40..0x44].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());

    let fh_off = 0x44usize;
    let opt_sz = core::mem::size_of::<ImageOptionalHeader32>() as u16;
    let nsec: u16 = 2;

    // ── FILE_HEADER ───────────────────────────────────────────────────────────
    buf[fh_off..fh_off + 2].copy_from_slice(&MACHINE_I386.to_le_bytes());
    buf[fh_off + 2..fh_off + 4].copy_from_slice(&nsec.to_le_bytes());
    buf[fh_off + 16..fh_off + 18].copy_from_slice(&opt_sz.to_le_bytes());

    // ── OPTIONAL_HEADER32 ─────────────────────────────────────────────────────
    let opt_off = fh_off + core::mem::size_of::<ImageFileHeader>();
    // magic
    buf[opt_off..opt_off + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR32_MAGIC.to_le_bytes());
    // entry point RVA at offset 16
    buf[opt_off + 16..opt_off + 20].copy_from_slice(&entry_rva.to_le_bytes());
    // image base at offset 28
    buf[opt_off + 28..opt_off + 32].copy_from_slice(&image_base.to_le_bytes());
    // SizeOfImage at offset 56 (covers .text at 0x1000 and .data at 0x2000)
    let size_of_image: u32 = 0x3000;
    buf[opt_off + 56..opt_off + 60].copy_from_slice(&size_of_image.to_le_bytes());
    // SizeOfHeaders at offset 60
    let size_of_headers: u32 = 0x400;
    buf[opt_off + 60..opt_off + 64].copy_from_slice(&size_of_headers.to_le_bytes());
    // number of data directories at offset 92
    let n_dirs: u32 = 16;
    buf[opt_off + 92..opt_off + 96].copy_from_slice(&n_dirs.to_le_bytes());

    // ── Section headers (.text, .data) ───────────────────────────────────────
    let sh_off = opt_off + opt_sz as usize;
    let text_rva: u32 = 0x1000;
    let text_raw: u32 = 0x600;
    let text_off = size_of_headers as usize;
    buf[sh_off..sh_off + 5].copy_from_slice(b".text");
    buf[sh_off + 8..sh_off + 12].copy_from_slice(&(text_raw).to_le_bytes());
    buf[sh_off + 12..sh_off + 16].copy_from_slice(&text_rva.to_le_bytes());
    buf[sh_off + 16..sh_off + 20].copy_from_slice(&text_raw.to_le_bytes());
    buf[sh_off + 20..sh_off + 24].copy_from_slice(&size_of_headers.to_le_bytes());
    let text_chars: u32 = SCN_MEM_EXECUTE | SCN_MEM_READ | SCN_CNT_CODE;
    buf[sh_off + 36..sh_off + 40].copy_from_slice(&text_chars.to_le_bytes());

    let sh2 = sh_off + 40;
    let data_rva: u32 = 0x2000;
    let data_raw: u32 = 0x600;
    let data_off = (size_of_headers + text_raw) as usize;
    buf[sh2..sh2 + 5].copy_from_slice(b".data");
    buf[sh2 + 8..sh2 + 12].copy_from_slice(&(data_raw).to_le_bytes());
    buf[sh2 + 12..sh2 + 16].copy_from_slice(&data_rva.to_le_bytes());
    buf[sh2 + 16..sh2 + 20].copy_from_slice(&data_raw.to_le_bytes());
    buf[sh2 + 20..sh2 + 24].copy_from_slice(&(size_of_headers + text_raw).to_le_bytes());
    let data_chars: u32 = SCN_MEM_READ | SCN_MEM_WRITE | SCN_CNT_INITIALIZED_DATA;
    buf[sh2 + 36..sh2 + 40].copy_from_slice(&data_chars.to_le_bytes());

    fn emit_u32(dst: &mut alloc::vec::Vec<u8>, v: u32) {
        dst.extend_from_slice(&v.to_le_bytes());
    }
    fn emit_push_u32(dst: &mut alloc::vec::Vec<u8>, v: u32) {
        dst.push(0x68);
        dst.extend_from_slice(&v.to_le_bytes());
    }

    let args_write_va = image_base.wrapping_add(data_rva + 0x00);
    let args_alloc_va = image_base.wrapping_add(data_rva + 0x20);
    let iat_iosb_va = image_base.wrapping_add(data_rva + 0x130);
    let iat_msg_va = image_base.wrapping_add(data_rva + 0x138);
    let args_iat_proof_va = image_base.wrapping_add(data_rva + 0x148);
    let iat_proof_msg_va = image_base.wrapping_add(data_rva + 0x160);
    let import_desc_rva: u32 = data_rva + 0x1A0;
    let import_int_rva: u32 = data_rva + 0x1C8;
    let import_iat_rva: u32 = data_rva + 0x1D0;
    let import_ibn_rva: u32 = data_rva + 0x1E0;
    let import_dll_rva: u32 = data_rva + 0x1F0;
    let import_iat_va = image_base.wrapping_add(import_iat_rva);
    let sysenter_iosb_va = image_base.wrapping_add(data_rva + 0xD0);
    let sysenter_msg_va = image_base.wrapping_add(data_rva + 0xD8);
    let args_create_proc_va = image_base.wrapping_add(data_rva + 0x80);
    let out_proc_handle_va = image_base.wrapping_add(data_rva + 0x90);
    let args_create_thread_va = image_base.wrapping_add(data_rva + 0xA0);
    let out_thread_handle_va = image_base.wrapping_add(data_rva + 0xB8);
    let out_client_id_va = image_base.wrapping_add(data_rva + 0xC0);
    let out_base_va = image_base.wrapping_add(data_rva + 0x40);
    let out_size_va = image_base.wrapping_add(data_rva + 0x44);
    let args_term_va = image_base.wrapping_add(data_rva + 0x48);
    let msg_va = image_base.wrapping_add(data_rva + 0x60);
    let msg = b"[smoke] int2e write+alloc+term\n";
    let iat_msg = b"[iat] NtWriteFile via IAT\n";
    let iat_proof_msg = b"IATOK";
    let sysenter_msg = b"[smoke] SYSENTER path hit\n";

    let mut code = alloc::vec::Vec::<u8>::new();
    code.extend_from_slice(&[0x66, 0xB8, 0x23, 0x00]);
    code.extend_from_slice(&[0x8E, 0xD8]);
    code.extend_from_slice(&[0x8E, 0xC0]);
    code.push(0xBA);
    emit_u32(&mut code, args_write_va);
    code.extend_from_slice(&[0xB8, 0x12, 0x01, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    code.push(0xBA);
    emit_u32(&mut code, 0);
    code.extend_from_slice(&[0xB8, 0x50, 0x20, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    code.push(0xBA);
    emit_u32(&mut code, args_create_proc_va);
    code.extend_from_slice(&[0xB8, 0x1B, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    code.extend_from_slice(&[0xA1]);
    emit_u32(&mut code, out_proc_handle_va);
    code.extend_from_slice(&[0xA3]);
    emit_u32(&mut code, args_create_thread_va + 12);
    code.push(0xBA);
    emit_u32(&mut code, args_create_thread_va);
    code.extend_from_slice(&[0xB8, 0x35, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    emit_push_u32(&mut code, 0);
    emit_push_u32(&mut code, 0);
    emit_push_u32(&mut code, iat_msg.len() as u32);
    emit_push_u32(&mut code, iat_msg_va);
    emit_push_u32(&mut code, iat_iosb_va);
    emit_push_u32(&mut code, 0);
    emit_push_u32(&mut code, 0);
    emit_push_u32(&mut code, 0);
    emit_push_u32(&mut code, 0);
    code.extend_from_slice(&[0xFF, 0x15]);
    emit_u32(&mut code, import_iat_va);
    code.push(0xBA);
    emit_u32(&mut code, args_iat_proof_va);
    code.extend_from_slice(&[0xB8, 0x12, 0x01, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    code.push(0xBA);
    emit_u32(&mut code, args_alloc_va);
    code.extend_from_slice(&[0xB8, 0x11, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E]);
    code.extend_from_slice(&[0x8B, 0x1D]);
    emit_u32(&mut code, out_base_va);
    code.extend_from_slice(&[0xC7, 0x03]);
    emit_u32(&mut code, 0x1234_5678);

    // SYSENTER from compatibility mode #UDs on non-Intel CPUs (ADR-004): skip the
    // direct SYSENTER test there and say so, so the smoke script can tell.
    if hal::cpuid::is_intel() {
        // NtWriteFile via SYSENTER (XP SP2 ABI).
        // Stack layout at SYSENTER: [EDX+0]=ret_addr  [EDX+4..]=args[0..8].
        // Push in reverse: Key → ... → FileHandle → then call/pop trick for ret_addr.
        code.extend_from_slice(&[0x6A, 0x00]); // push 0  (Key)
        code.extend_from_slice(&[0x6A, 0x00]); // push 0  (ByteOffset)
        emit_push_u32(&mut code, sysenter_msg.len() as u32); // push Length
        emit_push_u32(&mut code, sysenter_msg_va); // push Buffer
        emit_push_u32(&mut code, sysenter_iosb_va); // push IoStatusBlock
        code.extend_from_slice(&[0x6A, 0x00]); // push 0  (ApcContext)
        code.extend_from_slice(&[0x6A, 0x00]); // push 0  (ApcRoutine)
        code.extend_from_slice(&[0x6A, 0x00]); // push 0  (Event)
        code.extend_from_slice(&[0x6A, 0xFF]); // push -1 (FileHandle = serial)
                                               // call/pop trick: push address of `pop eax`, add 16 → .after_sysenter.
                                               // delta = 1(pop)+5(add)+1(push)+2(mov edx,esp)+5(mov eax,imm)+2(sysenter) = 16
        code.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // call .se_eip
        code.push(0x58); // pop eax  (.se_eip)
        code.extend_from_slice(&[0x05, 16, 0, 0, 0]); // add eax, 16
        code.push(0x50); // push eax (ret addr)
        code.extend_from_slice(&[0x89, 0xE2]); // mov edx, esp
        code.extend_from_slice(&[0xB8, 0x12, 0x01, 0x00, 0x00]); // mov eax, NtWriteFile
        code.extend_from_slice(&[0x0F, 0x34]); // sysenter
                                               // .after_sysenter: ret@SharedUserData+0x300 popped ret_addr; 9 args remain.
        code.extend_from_slice(&[0x83, 0xC4, 0x24]); // add esp, 36
    } else {
        log::info!("[smoke] SYSENTER path skipped: CPU is not Intel (ADR-004)");
    }

    code.push(0xBA);
    emit_u32(&mut code, args_term_va);
    code.extend_from_slice(&[0xB8, 0xC2, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xCD, 0x2E, 0xEB, 0xFE]);
    let code_end = text_off + code.len();
    buf[text_off..code_end].copy_from_slice(&code);

    let args_write_off = data_off;
    let args_alloc_off = data_off + 0x20;
    let sysenter_iosb_off = data_off + 0xD0;
    let sysenter_msg_off = data_off + 0xD8;
    let iat_iosb_off = data_off + 0x130;
    let iat_msg_off = data_off + 0x138;
    let args_iat_proof_off = data_off + 0x148;
    let iat_proof_msg_off = data_off + 0x160;
    let import_desc_off = data_off + 0x1A0;
    let import_int_off = data_off + 0x1C8;
    let import_iat_off = data_off + 0x1D0;
    let import_ibn_off = data_off + 0x1E0;
    let import_dll_off = data_off + 0x1F0;
    let args_create_proc_off = data_off + 0x80;
    let out_proc_handle_off = data_off + 0x90;
    let args_create_thread_off = data_off + 0xA0;
    let out_thread_handle_off = data_off + 0xB8;
    let out_client_id_off = data_off + 0xC0;
    let out_base_off = data_off + 0x40;
    let out_size_off = data_off + 0x44;
    let args_term_off = data_off + 0x48;
    let msg_off = data_off + 0x60;

    buf[args_write_off + 16..args_write_off + 20].copy_from_slice(&0u32.to_le_bytes());
    buf[args_write_off + 20..args_write_off + 24].copy_from_slice(&msg_va.to_le_bytes());
    buf[args_write_off + 24..args_write_off + 28].copy_from_slice(&(msg.len() as u32).to_le_bytes());
    buf[args_iat_proof_off + 16..args_iat_proof_off + 20].copy_from_slice(&0u32.to_le_bytes());
    buf[args_iat_proof_off + 20..args_iat_proof_off + 24].copy_from_slice(&iat_proof_msg_va.to_le_bytes());
    buf[args_iat_proof_off + 24..args_iat_proof_off + 28].copy_from_slice(&(iat_proof_msg.len() as u32).to_le_bytes());

    buf[opt_off + 104..opt_off + 108].copy_from_slice(&import_desc_rva.to_le_bytes());
    buf[opt_off + 108..opt_off + 112].copy_from_slice(&(40u32).to_le_bytes());
    buf[import_desc_off..import_desc_off + 4].copy_from_slice(&import_int_rva.to_le_bytes());
    buf[import_desc_off + 12..import_desc_off + 16].copy_from_slice(&import_dll_rva.to_le_bytes());
    buf[import_desc_off + 16..import_desc_off + 20].copy_from_slice(&import_iat_rva.to_le_bytes());
    buf[import_int_off..import_int_off + 4].copy_from_slice(&import_ibn_rva.to_le_bytes());
    buf[import_iat_off..import_iat_off + 4].copy_from_slice(&0x1000_1000u32.to_le_bytes());
    buf[import_ibn_off..import_ibn_off + 2].copy_from_slice(&0u16.to_le_bytes());
    buf[import_ibn_off + 2..import_ibn_off + 14].copy_from_slice(b"NtWriteFile\0");
    buf[import_dll_off..import_dll_off + 10].copy_from_slice(b"ntdll.dll\0");

    buf[args_alloc_off + 4..args_alloc_off + 8].copy_from_slice(&out_base_va.to_le_bytes());
    buf[args_alloc_off + 8..args_alloc_off + 12].copy_from_slice(&0u32.to_le_bytes());
    buf[args_alloc_off + 12..args_alloc_off + 16].copy_from_slice(&out_size_va.to_le_bytes());
    buf[args_alloc_off + 16..args_alloc_off + 20].copy_from_slice(&0x3000u32.to_le_bytes());
    buf[args_alloc_off + 20..args_alloc_off + 24].copy_from_slice(&0x4u32.to_le_bytes());

    buf[args_create_proc_off..args_create_proc_off + 4].copy_from_slice(&out_proc_handle_va.to_le_bytes());
    buf[out_proc_handle_off..out_proc_handle_off + 4].copy_from_slice(&0u32.to_le_bytes());

    buf[args_create_thread_off..args_create_thread_off + 4].copy_from_slice(&out_thread_handle_va.to_le_bytes());
    buf[args_create_thread_off + 12..args_create_thread_off + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    buf[args_create_thread_off + 16..args_create_thread_off + 20].copy_from_slice(&out_client_id_va.to_le_bytes());
    buf[out_thread_handle_off..out_thread_handle_off + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[out_client_id_off..out_client_id_off + 8].copy_from_slice(&0u64.to_le_bytes());
    buf[iat_iosb_off..iat_iosb_off + 8].copy_from_slice(&0u64.to_le_bytes());
    buf[iat_msg_off..iat_msg_off + iat_msg.len()].copy_from_slice(iat_msg);
    buf[iat_proof_msg_off..iat_proof_msg_off + iat_proof_msg.len()].copy_from_slice(iat_proof_msg);

    buf[out_base_off..out_base_off + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[out_size_off..out_size_off + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[args_term_off + 4..args_term_off + 8].copy_from_slice(&0u32.to_le_bytes());
    buf[msg_off..msg_off + msg.len()].copy_from_slice(msg);

    // SYSENTER data (iosb zeroed, msg copied)
    buf[sysenter_iosb_off..sysenter_iosb_off + 8].copy_from_slice(&0u64.to_le_bytes());
    buf[sysenter_msg_off..sysenter_msg_off + sysenter_msg.len()].copy_from_slice(sysenter_msg);

    buf
}

/// Load a PE32 from FAT32, set up PEB/TEB, spawn as a scheduler user thread.
/// Returns the scheduler TID, or None on any failure.
///
/// # IRQL: PASSIVE_LEVEL (interrupts disabled by caller for page-table safety)
fn load_and_spawn(fat_path: &str, hhdm_offset: u64) -> Option<usize> {
    let mut file = io_manager::open_fat_file(fat_path).ok()?;
    let size = file.file_size as usize;
    if !(64..=512 * 1024).contains(&size) {
        log::warn!("load_and_spawn: bad size {}", size);
        return None;
    }
    let mut bytes = alloc::vec![0u8; size];
    let n = io_manager::read_fat_file(&mut file, &mut bytes).ok()?;
    bytes.truncate(n);

    let pt = unsafe { mm::MmPageTables::new(hhdm_offset) };
    let mut mapper = KernelPageMapper { pt };
    let mut vad = mm::vad::VadTree::new();
    let img = ps::loader::load_image(&bytes, &mut vad, &mut mapper, None).ok()?;

    // Use a fresh PID for each spawned process (start at 8 to avoid colliding
    // with the initial smoke-test process which used PID=4).
    static NEXT_PID: hal::sync::KSpinLock<u32> = hal::sync::KSpinLock::new(8);
    let pid = {
        let mut p = NEXT_PID.lock();
        let out = *p;
        *p = p.wrapping_add(4);
        out
    };

    let ctx = ps::loader::setup_process(&img, &mut vad, &mut mapper, pid, 2).ok()?;

    // Re-install syscall context so NtAllocateVirtualMemory uses the new VAD.
    syscall::install(vad, hhdm_offset);

    set_legacy_shared_data(&mapper.pt, hhdm_offset);

    spawn_user_thread(img.entry_point as u32, ctx.stack_top)
}

/// A `panic!` is a violated invariant (06 §5): it stops the system through
/// `KeBugCheckEx`, like a failed assertion on XP without a kernel debugger
/// (KMODE_EXCEPTION_NOT_HANDLED, P1 = STATUS_BREAKPOINT). The message and its
/// location are the STOP screen's reason.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    ke::bugcheck::ke_bug_check_with_reason(
        ke::bugcheck::BugCheckCode::KMODE_EXCEPTION_NOT_HANDLED,
        [u64::from(abi::ntstatus::STATUS_BREAKPOINT.0), 0, 0, 0],
        info,
    )
}
