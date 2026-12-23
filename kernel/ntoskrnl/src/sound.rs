//! Le son au démarrage (ADR-030, `docs/compat/m8-son.md`) : le contrôleur
//! HD Audio (`drivers/audio/hda`), s'il y en a un, devient le périphérique
//! [`hda::DEVICE_NAME`], dont l'instance et les interfaces de son filtre de
//! rendu (KSCATEGORY_AUDIO et KSCATEGORY_RENDER) vont au registre
//! ([`crate::pnp`]) : `wdmaud.drv` les trouve par SetupDiGetClassDevs, et
//! `mmixer` ouvre le filtre par son lien.
//!
//! Le contrôleur est mis en route ([`bring_up`] : ses registres par la
//! projection directe de sa barre 0, la maîtrise du bus, l'anneau du flux et
//! les anneaux de commandes pris à Mm sous 4 Gio), puis le thread du son
//! ([`sound_thread`]) fait avancer le flux tant que le DMA tourne : toutes
//! les 5 ms, le temps du flux suit la position de lecture, les écritures
//! jouées finissent, la suite va dans l'anneau (`hda::stream`). Un codec qui
//! a une entrée a aussi sa capture, sur un second anneau : au même passage,
//! ce que le DMA d'entrée a écrit va aux lectures (`hda::capture`), et le
//! filtre a son pin de capture et l'interface KSCATEGORY_CAPTURE. Sans flux
//! (pas de codec, plus de mémoire), le filtre s'inscrit quand même, et un pin
//! ne s'ouvre pas.
//!
//! Pas encore : les registres projetés sans cache (PCD) ; la projection
//! directe est en écriture différée, ce dont QEMU et VirtualBox ne
//! souffrent pas.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ffi::c_void;
use core::sync::atomic::Ordering;

use abi::ks::{GUID_DEVCLASS_MEDIA, KSCATEGORY_AUDIO, KSCATEGORY_CAPTURE, KSCATEGORY_RENDER};
use abi::ntstatus::NtStatus;
use hda::controller::{Dma, Mmio, REGISTER_BYTES};
use hda::device::{COMMAND_BYTES, RING_BYTES};
use ke::dispatcher::{
    ke_delay_execution_thread, ke_wait_for_multiple_objects, ke_wait_for_single_object, ProcessorMode, WaitType,
};
use ke::sched::KePlatform;
use mm::pfn::{self, PageUsage};

use crate::pnp;

/// La priorité du thread du son : temps réel (LOW_REALTIME_PRIORITY + 8),
/// au-dessus des threads des programmes ordinaires (priorités 1 à 15), pour
/// qu'un programme qui calcule ne retarde pas la fin des écritures.
const PRIORITY: u8 = ke::sched::LOW_REALTIME_PRIORITY + 8;
/// Un passage toutes les 5 ms (une échéance relative, en 100 ns) tant que
/// le DMA tourne : l'anneau de 128 Kio dure 743 ms.
const PERIOD: i64 = -50_000;
/// L'ordre du bloc de l'anneau (32 pages, 128 Kio).
const RING_ORDER: usize = 5;
const PAGE_SIZE: usize = 4096;

/// Trouve le contrôleur et inscrit son filtre ; rien sans contrôleur.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après le montage de la ruche SYSTEM.
pub fn start() {
    let Some(controller) = hda::Controller::probe() else { return };
    let f = controller.function;
    let (playback, capture) = match bring_up(&controller) {
        Ok(Streams { playback, capture }) => (Some(playback), capture),
        Err(reason) => {
            log::error!("[boot] sound: HD Audio {} not started: {reason}", controller.model);
            (None, None)
        }
    };
    match register(controller, playback, capture) {
        Ok(link) => log::info!(
            "[boot] sound: HD Audio {} at {:02x}:{:02x}.{}, {}, filter {link}",
            controller.model,
            f.bus,
            f.device,
            f.function,
            hda::DEVICE_NAME
        ),
        Err(status) => log::error!("[boot] sound: HD Audio {} not registered: {status}", controller.model),
    }
}

/// Le périphérique du contrôleur, son instance et ses interfaces ; rend le
/// lien de l'interface de KSCATEGORY_AUDIO.
fn register(
    controller: hda::Controller,
    playback: Option<Arc<hda::SoundStream>>,
    capture: Option<Arc<hda::SoundCapture>>,
) -> Result<alloc::string::String, NtStatus> {
    let captures = capture.is_some();
    let driver = Arc::new(hda::HdaDriver::new(controller, playback, capture));
    let device: ob::ObjectRef = io_manager::Device::with_driver(driver);
    ob::namespace().insert(&device, hda::DEVICE_NAME, None, abi::object::OBJ_PERMANENT)?;
    let instance_id = controller.instance_id();
    let hardware_ids = controller.hardware_ids();
    pnp::register_instance(&pnp::Instance {
        id: &instance_id,
        class: "MEDIA",
        class_guid: GUID_DEVCLASS_MEDIA,
        hardware_ids: &hardware_ids,
        description: hda::FRIENDLY_NAME,
        manufacturer: "Mino",
    })?;
    let link =
        pnp::register_interface(&instance_id, KSCATEGORY_AUDIO, hda::REFERENCE, hda::FRIENDLY_NAME, hda::DEVICE_NAME)?;
    pnp::register_interface(&instance_id, KSCATEGORY_RENDER, hda::REFERENCE, hda::FRIENDLY_NAME, hda::DEVICE_NAME)?;
    if captures {
        pnp::register_interface(
            &instance_id,
            KSCATEGORY_CAPTURE,
            hda::REFERENCE,
            hda::FRIENDLY_NAME,
            hda::DEVICE_NAME,
        )?;
    }
    Ok(link)
}

/// Un bloc de 2^`order` pages de Mm sous 4 Gio (la projection directe), à
/// zéro, que le contrôleur lit ou écrit par DMA pour toujours.
fn dma_block(order: usize) -> Result<Dma, &'static str> {
    let pfn = pfn::allocate_pages(order, PageUsage::Buffer).ok_or("no memory for its DMA")?;
    let physical = pfn.to_phys();
    let bytes = PAGE_SIZE << order;
    if physical + bytes as u64 > 1 << 32 {
        pfn::free_pages(pfn, order);
        return Err("its DMA memory above 4 GiB");
    }
    let address = (hal::HHDM_OFFSET.load(Ordering::Acquire) + physical) as *mut u8;
    // SAFETY: a block just allocated, under 4 GiB (the direct map), given to
    // the controller and the driver for good.
    unsafe { core::ptr::write_bytes(address, 0, bytes) };
    Ok(Dma { physical, address, bytes })
}

/// Le flux d'un contrôleur mis en route, et sa capture s'il a une entrée.
struct Streams {
    playback: Arc<hda::SoundStream>,
    capture: Option<Arc<hda::SoundCapture>>,
}

/// Le contrôleur mis en route, ses flux, et le thread qui les fait avancer.
fn bring_up(controller: &hda::Controller) -> Result<Streams, &'static str> {
    let bar = hal::pci::memory_bar(controller.function, 0).ok_or("no memory BAR")?;
    if bar + REGISTER_BYTES as u64 > 1 << 32 {
        return Err("its registers above 4 GiB");
    }
    hal::pci::enable_bus_master(controller.function);
    // SAFETY: BAR 0 is the controller's register block (16 KiB), under 4 GiB
    // and so in the direct map; only this driver touches it.
    let registers = unsafe { Mmio::new((hal::HHDM_OFFSET.load(Ordering::Acquire) + bar) as usize) };
    let commands = dma_block(0)?;
    debug_assert!(commands.bytes >= COMMAND_BYTES);
    let ring = dma_block(RING_ORDER)?.slice(0, RING_BYTES);
    // The input ring is taken before the codecs are known: 128 KiB that a
    // controller without input never uses.
    let input_ring = dma_block(RING_ORDER)?.slice(0, RING_BYTES);
    let (output, input) =
        hda::device::bring_up(registers, commands, ring, input_ring).map_err(|_| "no codec output")?;
    let found = *output.output();
    log::info!("[boot] sound: codec {} output: converter {}, pin {}", found.codec, found.converter, found.pin);
    let capture = input.map(|input| {
        let found = *input.input();
        log::info!("[boot] sound: codec {} input: converter {}, pin {}", found.codec, found.converter, found.pin);
        Arc::new(hda::capture::Capture::new(Box::new(input) as Box<dyn hda::capture::InputRing>))
    });
    let playback = Arc::new(hda::stream::Playback::new(Box::new(output) as Box<dyn hda::stream::Ring>));
    let streams = Streams { playback, capture };
    // The thread holds its references for good.
    let held = Box::new(Streams { playback: streams.playback.clone(), capture: streams.capture.clone() });
    crate::spawn_kernel_thread(PRIORITY, sound_thread, Box::into_raw(held).cast::<c_void>());
    Ok(streams)
}

/// Le thread du son : tant qu'un DMA tourne, un passage toutes les
/// [`PERIOD`] ; sinon, il attend que le flux ou la capture démarre.
fn sound_thread(context: *mut c_void) {
    // SAFETY: `bring_up` gave this thread its own `Streams`, never freed.
    let streams = unsafe { &*context.cast_const().cast::<Streams>() };
    loop {
        // Both pass, whatever the first says.
        let playing = streams.playback.pump();
        let capturing = streams.capture.as_ref().is_some_and(|capture| capture.pump());
        if playing || capturing {
            // SAFETY: a kernel thread of Ke, at PASSIVE_LEVEL; it waits for
            // nothing but the interval.
            let _ = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, PERIOD) };
        } else if let Some(capture) = &streams.capture {
            let events = [streams.playback.active().header(), capture.active().header()];
            // SAFETY: the events live as long as the streams, which this
            // thread holds; two objects fit the thread's own wait blocks.
            let _ = unsafe {
                ke_wait_for_multiple_objects::<KePlatform>(
                    &events,
                    WaitType::WaitAny,
                    ProcessorMode::Kernel,
                    false,
                    None,
                    None,
                )
            };
        } else {
            // SAFETY: the event lives as long as the stream, which this
            // thread holds.
            let _ = unsafe {
                ke_wait_for_single_object::<KePlatform>(
                    streams.playback.active().header(),
                    ProcessorMode::Kernel,
                    false,
                    None,
                )
            };
        }
    }
}
