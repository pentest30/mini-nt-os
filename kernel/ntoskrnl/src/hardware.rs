//! La ruche HARDWARE (02 §5.7) : volatile, bâtie au démarrage, comme XP la
//! tire de la détection du matériel, montée en `\REGISTRY\MACHINE\HARDWARE`.
//! Elle ne va jamais sur disque.
//!
//! `DESCRIPTION\System` (`AT/AT COMPATIBLE`), et pour chaque processeur
//! `CentralProcessor\N` et `FloatingPointProcessor\N` (ceux du processeur 0
//! avec la ruche, des autres une fois démarrés : [`add_processors`]) :
//! `Identifier`
//! (`x86 Family 6 Model 15 Stepping 11`, de `SystemProcessorInformation`),
//! `VendorIdentifier`, `ProcessorNameString` (la marque de CPUID, sans ses
//! espaces de tête), `FeatureSet` (KeFeatureBits). `DEVICEMAP` et
//! `RESOURCEMAP`, vides, attendent les pilotes.
//!
//! Pas encore : `~MHz` (sans mesure de la fréquence), `Configuration Data`,
//! les bus et les périphériques.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{NtStatus, STATUS_OBJECT_TYPE_MISMATCH};
use abi::registry::{REG_DWORD, REG_SZ};
use regf::builder::{build, KeyNode};

/// Un REG_SZ : le texte et son NUL, en UTF-16.
fn sz(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// L'identifiant du processeur, comme XP l'écrit.
pub fn processor_identifier() -> String {
    let info = crate::sys::processor_information();
    alloc::format!(
        "x86 Family {} Model {} Stepping {}",
        info.processor_level,
        info.processor_revision >> 8,
        info.processor_revision & 0xFF
    )
}

/// La marque du processeur, sans les espaces de tête de CPUID.
pub fn processor_brand() -> Option<String> {
    hal::cpuid::brand().map(|brand| {
        let end = brand.iter().position(|&b| b == 0).unwrap_or(brand.len());
        String::from(String::from_utf8_lossy(&brand[..end]).trim())
    })
}

/// Les valeurs de `CentralProcessor\N` (nom, type, données), les mêmes
/// pour chaque processeur : ils sont d'un seul modèle.
fn processor_values() -> Vec<(&'static str, u32, Vec<u8>)> {
    let info = crate::sys::processor_information();
    let vendor = String::from_utf8_lossy(&hal::cpuid::vendor()).into_owned();
    let mut values =
        alloc::vec![("Identifier", REG_SZ, sz(&processor_identifier())), ("VendorIdentifier", REG_SZ, sz(&vendor)),];
    if let Some(brand) = processor_brand() {
        values.push(("ProcessorNameString", REG_SZ, sz(&brand)));
    }
    values.push(("FeatureSet", REG_DWORD, info.processor_feature_bits.to_le_bytes().to_vec()));
    values
}

/// L'arbre de la ruche.
fn tree() -> KeyNode {
    let mut root = KeyNode::new("HARDWARE");
    root.key_mut("DESCRIPTION\\System").set_value("Identifier", REG_SZ, sz("AT/AT COMPATIBLE"));
    let cpu = root.key_mut("DESCRIPTION\\System\\CentralProcessor\\0");
    for (name, data_type, data) in processor_values() {
        cpu.set_value(name, data_type, data);
    }
    root.key_mut("DESCRIPTION\\System\\FloatingPointProcessor\\0").set_value(
        "Identifier",
        REG_SZ,
        sz(&processor_identifier()),
    );
    // What VIDEOPRT gives win32k: the registry key of each display device
    // (InitVideo, UserEnumDisplayDevices's `DeviceKey`).
    let video = root.key_mut("DEVICEMAP\\VIDEO");
    video.set_value("\\Device\\Video0", REG_SZ, sz(crate::sys::display::DEVICE_KEY));
    video.set_value("MaxObjectNumber", REG_DWORD, 0u32.to_le_bytes().to_vec());
    root.key_mut("RESOURCEMAP");
    root
}

/// Bâtit la ruche HARDWARE et la monte en `\REGISTRY\MACHINE\HARDWARE` ;
/// rend l'identifiant du processeur.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `cm::init`.
pub fn mount_hardware_hive() -> Result<String, NtStatus> {
    let registry = cm::registry().expect("Cm initialised");
    let file = cm::HiveFile::new(Arc::from(build(&tree(), "HARDWARE")))?;
    cm::mount(&registry, "MACHINE", "HARDWARE", file)?;
    Ok(processor_identifier())
}

/// Les processeurs démarrés après la ruche (ADR-029) : `CentralProcessor\N`
/// et `FloatingPointProcessor\N` de chacun, de 1 à `count` exclu, volatiles
/// comme toute la ruche, avec les valeurs du processeur 0.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `smp::start`.
pub fn add_processors(count: u32) -> Result<(), NtStatus> {
    let open = |name: &str| {
        let object = ob::namespace().open(name, None, Some(&cm::KEY_TYPE), 0)?;
        ob::downcast::<cm::Key>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)
    };
    let central = open("\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor")?;
    let floating = open("\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System\\FloatingPointProcessor")?;
    let units = |name: &str| name.encode_utf16().collect::<Vec<u16>>();
    let values = processor_values();
    for number in 1..count {
        let name = alloc::format!("{number}");
        let (cpu, _) = central.create_subkey(&name, &[], true)?;
        for (value, data_type, data) in &values {
            cpu.set_value(&units(value), *data_type, data.clone())?;
        }
        let (fpu, _) = floating.create_subkey(&name, &[], true)?;
        fpu.set_value(&units("Identifier"), REG_SZ, sz(&processor_identifier()))?;
    }
    Ok(())
}
