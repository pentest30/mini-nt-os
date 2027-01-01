//! La carte Wi-Fi RTL8852BE (M9, `docs/compat/m9-wifi.md`) : au démarrage, si
//! la machine en a une, un thread l'allume, y fait démarrer son firmware
//! (`\SystemRoot\System32\drivers\rtw8852b.bin`), lit ce que l'usine y a
//! gravé, écoute les canaux de la bande 2,4 GHz pour y trouver les réseaux, et
//! l'éteint. Le système ne l'attend pas.
//!
//! Aucune machine virtuelle n'a cette carte et le PC qui l'a n'a pas de port
//! série : ce qu'elle a répondu est aussi écrit dans `C:\WIFI.TXT`, qu'une
//! personne ouvre avec le Bloc-notes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;

use abi::ntstatus::NtStatus;
use hal::dma::Dma;
use hal::sync::Once;
use hal::timer::precise_time;
use rtw8852be::{
    firmware, Adapter, Failure, Listener, Memory, Mmio, Registers, CHANNELS, COMMANDS_BYTES, MODEL, RECEIVE_BYTES,
    REGISTER_BYTES, RINGS_BYTES,
};
use wlan::{Action, Network, Station};

use crate::dma::PAGE_SIZE;

const FIRMWARE: &str = "\\SystemRoot\\System32\\drivers\\rtw8852b.bin";
const REPORT: &str = "WIFI.TXT";
/// Sous les programmes : les attentes de la carte occupent le processeur.
const PRIORITY: u8 = 4;
/// Le temps d'un tour des canaux, et un peu plus, en millisecondes.
const SCAN: u64 = 4000;
/// Entre deux tours de la station, en microsecondes.
const SLICE: u32 = 10_000;

static ADAPTER: Once<Adapter> = Once::new();

/// Cherche la carte, et lance le thread qui l'essaie.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, quand le volume système est là.
pub fn start() {
    let Some(adapter) = Adapter::probe() else { return };
    let f = adapter.function;
    log::info!("[boot] wifi: {MODEL} at {:02x}:{:02x}.{}", f.bus, f.device, f.function);
    // L'espace de configuration ne se touche qu'au démarrage.
    adapter.enable();
    ADAPTER.call_once(|| adapter);
    crate::spawn_kernel_thread(PRIORITY, try_the_card, ptr::null_mut());
}

fn try_the_card(_context: *mut c_void) {
    let Some(adapter) = ADAPTER.get() else { return };
    let started = precise_time();
    let found = examine(adapter);
    let elapsed = (precise_time() - started) / 10_000;
    let text = match &found {
        Ok(text) => {
            log::info!("[wifi] PASS: {text} ({elapsed} ms)");
            format!("{MODEL}: OK, {elapsed} ms\r\n{text}\r\n")
        }
        Err(reason) => {
            log::warn!("[wifi] FAIL: {reason} ({elapsed} ms)");
            format!("{MODEL}: FAILED, {elapsed} ms\r\n{reason}\r\n")
        }
    };
    if let Err(status) = write_report(text.as_bytes()) {
        log::warn!("[wifi] C:\\{REPORT} not written: {status}");
    }
}

fn examine(adapter: &Adapter) -> Result<String, String> {
    let bar = adapter.registers().ok_or("no memory BAR")?;
    if bar + REGISTER_BYTES as u64 > hal::HHDM_SIZE {
        return Err(format!("its registers are above 4 GiB, at {bar:#x}"));
    }
    // SAFETY: BAR 2 is the card's register block, under 4 GiB and so in the
    // direct map; only this thread, once, gives it to its driver.
    let io = unsafe { Mmio::new((hal::HHDM_OFFSET.load(Ordering::Acquire) + bar) as usize) };
    let revision = rtw8852be::revision(&io);
    let file = crate::userland::read_boot_file(FIRMWARE).ok_or("no firmware file (cargo xtask fetch-wifi)")?;
    let image = firmware::choose(&file, revision)
        .map_err(|error| format!("the firmware file for revision {revision}: {error:?}"))?;
    let memory = Memory {
        rings: block(RINGS_BYTES)?,
        commands: block(COMMANDS_BYTES)?,
        receive: [block(RECEIVE_BYTES)?, block(RECEIVE_BYTES)?],
    };
    let (found, heard) =
        rtw8852be::examine(&io, &memory, &image, |found, listener| scan(listener, found.efuse.address))
            .map_err(|failure| format!("revision {revision}, registers at {bar:#x}: {failure}"))?;
    let [a, b, c, d, e, f] = found.efuse.address;
    let [major, minor, sub, index] = image.version;
    let card = format!(
        "firmware {major}.{minor}.{sub}.{index} started, revision {}, address {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}, \
         RFE type {}, crystal {:#04x}, country {:02x?}",
        found.revision, found.efuse.rfe_type, found.efuse.crystal, found.efuse.country
    );
    match heard {
        Ok(heard) => Ok(format!("{card}\r\n{heard}")),
        Err(failure) => Err(format!("{card}\r\nradio: {failure}")),
    }
}

/// Écoute chaque canal, et dit les réseaux entendus, le plus fort d'abord.
fn scan<R: Registers>(listener: &mut Listener<R>, address: [u8; 6]) -> Result<String, Failure> {
    let started = precise_time();
    let now = || (precise_time() - started) / 10_000;
    // Sans réseau choisi, la station n'émet rien et ne tire aucune clé de sa
    // graine.
    let mut station = Station::new(address, &CHANNELS.collect::<Vec<u8>>(), [0; 32], now());
    let (mut channel, mut frames) = (0, 0);
    while now() < SCAN {
        station.tick(now());
        while let Some(action) = station.next_action() {
            if let Action::Tune(next) = action {
                channel = next;
                listener.tune(channel)?;
            }
        }
        listener.listen(SLICE, |frame, signal| {
            frames += 1;
            station.hear(frame, channel, signal.unwrap_or(i8::MIN), now());
        });
    }
    let mut networks: Vec<&Network> = station.networks().iter().collect();
    networks.sort_by_key(|network| core::cmp::Reverse(network.signal));
    let mut text = format!("{} networks ({frames} frames, {} packets)", networks.len(), listener.packets());
    for Network { address: [a, b, c, d, e, f], name, channel, security, signal, .. } in networks {
        let name = name.escape_ascii();
        text += &format!(
            "\r\n{signal} dBm, channel {channel}, {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}, {security:?}, \"{name}\""
        );
    }
    Ok(text)
}

/// Au moins `bytes` octets contigus sous 4 Gio, à la carte pour toujours : une
/// carte qui ne s'arrête pas ne peut pas écrire dans la mémoire d'un autre.
fn block(bytes: usize) -> Result<Dma, &'static str> {
    let order = bytes.div_ceil(PAGE_SIZE).next_power_of_two().trailing_zeros() as usize;
    crate::dma::block(order).map(|block| Dma { physical: block.physical, address: block.address, bytes: block.bytes })
}

/// Écrit `text` dans `C:\WIFI.TXT`, à la place de celui du démarrage d'avant.
fn write_report(text: &[u8]) -> Result<(), NtStatus> {
    let open = |path: &str| {
        ob::namespace().open(path, None, Some(&io_manager::FILE_TYPE), abi::object::OBJ_CASE_INSENSITIVE).and_then(
            |object| ob::downcast::<io_manager::File>(&object).ok_or(abi::ntstatus::STATUS_OBJECT_TYPE_MISMATCH),
        )
    };
    let root = open("\\??\\C:\\")?;
    let file = match open(&format!("\\??\\C:\\{REPORT}")) {
        Ok(file) => file,
        Err(_) => root.create_child(REPORT, false, 0)?,
    };
    file.set_size(0)?;
    file.write(0, text)
}
