//! La carte VMware SVGA II au démarrage (`drivers/video/vmsvga`,
//! `docs/compat/m8-carte-3d.md`) : [`start`] la trouve et journalise ce
//! qu'elle offre, sans rien y changer d'autre que la version négociée ;
//! l'affichage reste à `bochs-dispi` ou à `gopfb`.
//!
//! La feature `test-vmsvga` ajoute `self_test` : la carte prend une file de
//! commandes, copie un rectangle, puis, si elle dessine en 3D (VirtualBox),
//! efface une surface et y dessine un triangle, relu et vérifié ; ce que
//! coûte une soumission est mesuré, et l'affichage est rendu au VGA. Chaque
//! étape journalise son résultat (lignes `[vmsvga]`).

use vmsvga::registers::{IoPorts, Offer, Registers};
use vmsvga::Adapter;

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
#[cfg(feature = "test-vmsvga")]
fn card_memory(physical: u64, bytes: u32) -> Option<vmsvga::memory::Memory> {
    use core::sync::atomic::Ordering;
    if physical + u64::from(bytes) > 1 << 32 {
        return None;
    }
    let address = (hal::HHDM_OFFSET.load(Ordering::Acquire) + physical) as *mut u8;
    // SAFETY: a memory BAR of the card, under 4 GiB and so in the direct map
    // for good; its size is the card's own register.
    Some(unsafe { vmsvga::memory::Memory::new(physical, address, bytes as usize) })
}

/// The steps, in order; the first to fail ends the test.
#[cfg(feature = "test-vmsvga")]
fn test(
    adapter: &Adapter,
    registers: Registers<IoPorts>,
    offer: Offer,
) -> Result<(), (&'static str, vmsvga::self_test::Failure)> {
    use vmsvga::memory::Memory;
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
