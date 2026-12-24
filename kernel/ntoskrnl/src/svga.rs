//! La carte VMware SVGA II (`drivers/video/vmsvga`,
//! `docs/compat/m8-carte-3d.md`) : [`start`] la trouve au démarrage et
//! journalise ce qu'elle offre, sans rien y changer d'autre que la version
//! négociée ; l'affichage reste à `bochs-dispi` ou à `gopfb`.
//!
//! Si elle dessine en 3D (VirtualBox), [`register`] inscrit
//! `\Device\Svga0` (ADR-033, `vmsvga::device`), par lequel un processus lui
//! donne des commandes vérifiées. Le noyau prête au pilote ce qu'il lui faut
//! ([`Kernel`]) : les pages des tampons, celles d'une section que le processus
//! projette ; la garde du début du framebuffer, que la carte perd quand elle
//! s'allume et s'éteint ; un thread ([`serve`]) qui finit les demandes et
//! rend la mémoire. La carte n'est allumée que tant qu'un fichier est ouvert.
//!
//! La feature `test-vmsvga` ajoute `self_test` : la carte prend une file de
//! commandes, copie un rectangle, puis, si elle dessine en 3D (VirtualBox),
//! efface une surface et y dessine un triangle, relu et vérifié ; ce que
//! coûte une soumission est mesuré, et l'affichage est rendu au VGA. Chaque
//! étape journalise son résultat (lignes `[vmsvga]`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::Ordering;

use abi::ntstatus::NtStatus;
use abi::object::AccessMask;
use hal::sync::{KSpinLock, Once};
use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode};
use ke::sched::KePlatform;
use mm::pfn::PageUsage;
use mm::section::{create_section_object, Section, SECTION_MAP_READ, SECTION_MAP_WRITE};
use mm::vad::PageProtect;

use vmsvga::card::{Budget, LOST_FRAMEBUFFER};
use vmsvga::device::Device;
use vmsvga::memory::Memory;
use vmsvga::mob::{Host, Pages};
use vmsvga::registers::{IoPorts, Offer, Registers};
use vmsvga::Adapter;

use crate::dma::{Lease, PAGE_SIZE};

/// The card and what it offers; `None` without one, or if it is too old.
fn negotiate() -> Option<(Adapter, Registers<IoPorts>, Offer)> {
    let adapter = Adapter::probe()?;
    // SAFETY: the card's I/O BAR (`probe`); nothing else in the kernel uses it,
    // and this module's two functions run one after the other, at boot.
    let mut registers = Registers::new(unsafe { IoPorts::new(adapter.ports) });
    let offer = Offer::negotiate(&mut registers);
    if offer.is_none() {
        log::warn!("[boot] SVGA: {} does not take the version 2 of the interface", adapter.model);
    }
    Some((adapter, registers, offer?))
}

/// Finds the card and logs what it offers.
///
/// # IRQL
/// PASSIVE_LEVEL, at boot, on the boot processor alone.
pub fn start() {
    let Some((adapter, _, offer)) = negotiate() else { return };
    let f = adapter.function;
    log::info!(
        "[boot] SVGA: {} at {:02x}:{:02x}.{}, version {:#x}, {} MiB of video memory, a FIFO of {} KiB: {}",
        adapter.model,
        f.bus,
        f.device,
        f.function,
        offer.id,
        offer.vram_bytes >> 20,
        offer.fifo_bytes >> 10,
        offer.names()
    );
    match offer.three_d {
        Some(three_d) => log::info!("[boot] SVGA: 3D: {three_d}; {}", offer.names2()),
        None => log::info!("[boot] SVGA: no 3D"),
    }
}

/// The priority of the thread that serves the device: above the programs'
/// (1 to 15), so that one that computes does not hold the others' requests.
const PRIORITY: u8 = ke::sched::LOW_REALTIME_PRIORITY;

static DEVICE: Once<Device<IoPorts>> = Once::new();

/// Registers `\Device\Svga0` if the card draws.
///
/// # IRQL
/// PASSIVE_LEVEL, once, after [`start`] and the self-test, when kernel
/// threads run.
pub fn register() {
    let Some((adapter, registers, offer)) = negotiate() else { return };
    let Some(three_d) = offer.three_d.filter(|_| offer.draws()) else { return };
    let (Some(fifo), Some(framebuffer)) =
        (card_memory(adapter.fifo, offer.fifo_bytes), card_memory(adapter.framebuffer, offer.vram_bytes))
    else {
        log::warn!("[boot] SVGA: its memory is above 4 GiB, it is not used");
        return;
    };
    let on_card = u64::from(three_d.object_memory_kib) * 1024;
    let in_guest = mm::pfn::stats().tracked * PAGE_SIZE as u64 / 2;
    let budget = Budget { memory: in_guest.min(on_card), surfaces: on_card };
    let host = Arc::new(Kernel { framebuffer: KSpinLock::new(framebuffer) });
    let clock = hal::timer::precise_time;
    let device = DEVICE.call_once(|| Device::new(registers, &offer, fifo, clock, host, budget));
    let object: ob::ObjectRef = io_manager::Device::with_driver(device.driver());
    if let Err(status) = ob::namespace().insert(&object, abi::svga::DEVICE_NAME, None, abi::object::OBJ_PERMANENT) {
        log::error!("[boot] SVGA: {} not registered: {status}", abi::svga::DEVICE_NAME);
        return;
    }
    win32k::display::set_mode_hook(|mode| {
        if let Some(device) = DEVICE.get() {
            device.set_mode(mode.width, mode.height);
        }
    });
    crate::spawn_kernel_thread(PRIORITY, serve, core::ptr::null_mut());
    log::info!(
        "[boot] SVGA: {}, {} MiB for its buffers, {} MiB for its surfaces",
        abi::svga::DEVICE_NAME,
        budget.memory >> 20,
        budget.surfaces >> 20
    );
}

/// The thread that serves the device: it looks at the card as long as it
/// works, then waits to be woken.
fn serve(_: *mut c_void) {
    let Some(device) = DEVICE.get() else { return };
    let mut on = false;
    loop {
        // Before the work: what comes during it wakes the thread again.
        device.wake().clear();
        let next = device.serve();
        // A rare event, and the way to check that all goes back to Mm.
        if on && !device.is_on() {
            let pages = mm::pfn::stats();
            log::info!(
                "[svga] the card is off: {} pages of sections, {} of buffers",
                pages.active(PageUsage::Section),
                pages.active(PageUsage::Buffer)
            );
        }
        on = device.is_on();
        // SAFETY: the event lives as long as the device, which is there for
        // good; a kernel thread of Ke, at PASSIVE_LEVEL.
        let _ = unsafe {
            ke_wait_for_single_object::<KePlatform>(
                device.wake().header(),
                ProcessorMode::Kernel,
                false,
                next.map(|time| -(time as i64)),
            )
        };
    }
}

/// What the kernel lends to the device.
struct Kernel {
    /// The card's, where the display driver draws too: only its start is
    /// touched, while nothing draws.
    framebuffer: KSpinLock<Memory>,
}

impl Host for Kernel {
    fn block(&self, bytes: usize) -> Option<Memory> {
        let order = bytes.div_ceil(PAGE_SIZE).next_power_of_two().trailing_zeros() as usize;
        let lease = Lease::new(order)?;
        let (physical, address, bytes) = (lease.physical(), lease.address(), lease.bytes());
        // SAFETY: a block just taken from Mm, contiguous and aligned on its
        // size, which nothing else uses until the lease goes.
        Some(unsafe { Memory::owned(physical, address, bytes, Arc::new(lease)) })
    }

    fn section(&self, bytes: u32) -> Result<Arc<dyn Pages>, NtStatus> {
        let section = Section::create_pagefile(bytes.into(), PageProtect::READWRITE)?;
        let numbers = section.all_pages()?.into_iter().map(|page| page.0).collect();
        Ok(Arc::new(SectionPages { section, numbers }))
    }

    fn switch(&self, change: &mut dyn FnMut()) {
        let words = LOST_FRAMEBUFFER / 4;
        let mut shown = Vec::with_capacity(words);
        win32k::display::hold(|| {
            let mut framebuffer = self.framebuffer.lock();
            shown.extend((0..words).map(|index| framebuffer.read(index)));
            change();
            framebuffer.write_all(0, &shown);
        });
    }
}

/// The pages of a section, which holds them.
struct SectionPages {
    section: Arc<Section>,
    numbers: Vec<u64>,
}

impl Pages for SectionPages {
    fn numbers(&self) -> &[u64] {
        &self.numbers
    }

    fn open(&self) -> Result<u32, NtStatus> {
        let object = create_section_object(self.section.clone());
        let access = AccessMask(SECTION_MAP_READ.0 | SECTION_MAP_WRITE.0);
        crate::sys::current_process().handle_table.insert(object, access, Default::default()).map(|handle| handle.0)
    }
}

/// The card's self-test (`vmsvga::self_test`).
///
/// # IRQL
/// PASSIVE_LEVEL, at boot, once.
#[cfg(feature = "test-vmsvga")]
pub fn self_test() {
    let Some((adapter, registers, offer)) = negotiate() else {
        log::warn!("[vmsvga] no SVGA II card");
        return;
    };
    match test(&adapter, registers, offer) {
        Ok(()) => {}
        Err((step, failure)) => log::error!("[vmsvga] FAIL: {step}: {failure}"),
    }
}

/// The part of the direct map at a BAR of the card.
fn card_memory(physical: u64, bytes: u32) -> Option<Memory> {
    if physical + u64::from(bytes) > 1 << 32 {
        return None;
    }
    let address = (hal::HHDM_OFFSET.load(Ordering::Acquire) + physical) as *mut u8;
    // SAFETY: a memory BAR of the card, under 4 GiB and so in the direct map
    // for good; its size is the card's own register.
    Some(unsafe { Memory::new(physical, address, bytes as usize) })
}

/// The steps, in order; the first to fail ends the test.
#[cfg(feature = "test-vmsvga")]
fn test(
    adapter: &Adapter,
    registers: Registers<IoPorts>,
    offer: Offer,
) -> Result<(), (&'static str, vmsvga::self_test::Failure)> {
    use vmsvga::self_test::{Bench, Failure, PAGES};

    fn step<T, E: Into<Failure>>(name: &'static str, result: Result<T, E>) -> Result<T, (&'static str, Failure)> {
        result.map_err(|error| (name, error.into()))
    }

    let (Some(fifo), Some(mut framebuffer)) =
        (card_memory(adapter.fifo, offer.fifo_bytes), card_memory(adapter.framebuffer, offer.vram_bytes))
    else {
        log::warn!("[vmsvga] its memory is above 4 GiB");
        return Ok(());
    };
    let block = match crate::dma::block(PAGES.next_power_of_two().trailing_zeros() as usize) {
        Ok(block) => block,
        Err(reason) => {
            log::warn!("[vmsvga] {reason}");
            return Ok(());
        }
    };
    // SAFETY: a block just taken from Mm for good, contiguous and aligned on
    // its size, given to the card and to its test only.
    let memory = unsafe { Memory::new(block.physical, block.address, block.bytes) };
    let mut bench = step("start", Bench::start(registers, offer, fifo, memory, hal::timer::precise_time))?;
    log::info!("[vmsvga] the FIFO is laid out");
    let result = steps(&mut bench, &mut framebuffer);
    // Whatever happened: the display goes back to the VGA.
    let image = result.is_ok().then(|| picture(&bench));
    step("stop", bench.stop())?;
    result?;
    if let Some(Some(pixels)) = image {
        show(&pixels);
    }
    log::info!("[vmsvga] PASS");
    return Ok(());

    fn steps(
        bench: &mut Bench<IoPorts>,
        framebuffer: &mut Memory,
    ) -> Result<(), (&'static str, vmsvga::self_test::Failure)> {
        use vmsvga::vmware::CAP_RECT_COPY;
        if bench.offer().has(CAP_RECT_COPY) {
            step("rectangle", bench.copy_rectangle(framebuffer))?;
            log::info!("[vmsvga] the card copied a rectangle of its framebuffer");
        }
        match bench.fence() {
            Ok(fence) => log::info!("[vmsvga] the card passed the fence {fence}"),
            Err(vmsvga::Error::NoFence) => log::info!("[vmsvga] the card writes no fence"),
            Err(error) => return step("fence", Err(error)),
        }
        if !bench.offer().draws() {
            log::info!("[vmsvga] the card does not draw in 3D");
            return Ok(());
        }
        step("command buffer", bench.start_context())?;
        log::info!("[vmsvga] the card ran a command buffer");
        step("surface", bench.round_trip())?;
        log::info!("[vmsvga] a surface went to the card and back");
        step("clear", bench.clear())?;
        log::info!("[vmsvga] the card cleared the surface");
        let drawn = step("triangle", bench.draw())?;
        log::info!(
            "[vmsvga] the card drew the triangle: {} pixels inside, {} outside, colours within {}",
            drawn.inside,
            drawn.outside,
            drawn.difference
        );
        step("measures", bench.measure(|what, cost| log::info!("[vmsvga] cost: {what}: {cost}")))?;
        Ok(())
    }
}

/// The pixels of the surface, as last read back, if the card drew.
#[cfg(feature = "test-vmsvga")]
fn picture(bench: &vmsvga::self_test::Bench<IoPorts>) -> Option<alloc::vec::Vec<u32>> {
    use vmsvga::triangle::SIZE;
    bench.offer().draws().then(|| (0..SIZE * SIZE).map(|i| bench.pixel(i % SIZE, i / SIZE)).collect())
}

/// Puts the image in the middle of the screen, which is the VGA's again: a
/// capture of the screen shows both the triangle and that the display is back.
#[cfg(feature = "test-vmsvga")]
fn show(pixels: &[u32]) {
    use vmsvga::triangle::SIZE;
    let Some(mode) = win32k::display::mode() else { return };
    let (left, top) = (mode.width.saturating_sub(SIZE) / 2, mode.height.saturating_sub(SIZE) / 2);
    let shown = win32k::display::draw(|screen| {
        for (row, y) in pixels.chunks_exact(SIZE as usize).zip(top..) {
            for (&pixel, x) in row.iter().zip(left..) {
                screen.set_pixel(x, y, pixel);
            }
        }
    });
    log::info!("[vmsvga] the triangle shown at ({left}, {top}) of {}x{}: {shown}", mode.width, mode.height);
}
