//! Le son au démarrage (ADR-030, `docs/compat/m8-son.md`) : le contrôleur
//! HD Audio (`drivers/audio/hda`), s'il y en a un, devient le périphérique
//! [`hda::DEVICE_NAME`], dont l'instance et les interfaces de son filtre de
//! rendu (KSCATEGORY_AUDIO et KSCATEGORY_RENDER) vont au registre
//! ([`crate::pnp`]) : `wdmaud.drv` les trouve par SetupDiGetClassDevs, et
//! `mmixer` ouvre le filtre par son lien.

use alloc::sync::Arc;

use abi::ks::{GUID_DEVCLASS_MEDIA, KSCATEGORY_AUDIO, KSCATEGORY_RENDER};
use abi::ntstatus::NtStatus;

use crate::pnp;

/// Trouve le contrôleur et inscrit son filtre ; rien sans contrôleur.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après le montage de la ruche SYSTEM.
pub fn start() {
    let Some(controller) = hda::Controller::probe() else { return };
    let f = controller.function;
    match register(controller) {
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
fn register(controller: hda::Controller) -> Result<alloc::string::String, NtStatus> {
    let driver = Arc::new(hda::HdaDriver::new(controller));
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
    Ok(link)
}
