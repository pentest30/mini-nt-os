//! Le filtre de rendu d'un pilote de son, dans la forme que `mmixer` sait
//! lire sur un seul filtre.
//!
//! Sous XP, `portcls` donne deux filtres : celui du flux (*wave*) et celui de
//! la topologie, reliés par une connexion physique entre leurs pins de pont.
//! `mmixer` lit aussi un filtre seul, si aucun de ses pins n'a de connexion
//! physique, mais il lui faut alors, en aval du DAC, un pin de pont qui mène
//! lui-même à un autre pin par des nœuds : sans cela, il cherche un pin qui
//! n'existe pas (`controls.c` du `mmixer` épinglé, MMixerHandlePhysicalConnection
//! et MMixerAddMixerSourceLines, lus comme spécification).
//!
//! D'où ce filtre :
//!
//! ```text
//! pin 0 (flux) → DAC → pin 1 (pont « Wave ») → volume « Wave » → somme
//!              → volume « Master Volume » → sourdine « Master Mute » → pin 2 (« Speakers »)
//! ```
//!
//! `mmixer` en tire une sortie (`waveOut`, les formats du pin 0) et un mixer :
//! la destination « Speakers » avec son volume et sa sourdine, et une source
//! « Wave » avec son volume.
//!
//! Le pin du flux s'ouvre plusieurs fois : chaque `waveOut` ouvert, de
//! n'importe quel processus, en est une instance, et le pilote mélange leurs
//! données (le rôle de `kmixer` sous XP ; ADR-030, `docs/compat/m8-son.md`).

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::AtomicI32;

use abi::ks::{
    KsDataRangeAudio, KsTopologyConnection, KSCATEGORY_AUDIO, KSCATEGORY_RENDER, KSFILTER_NODE, KSNODETYPE_DAC,
    KSNODETYPE_MUTE, KSNODETYPE_SPEAKER, KSNODETYPE_SUM, KSNODETYPE_VOLUME, KSPIN_COMMUNICATION_NONE,
    KSPIN_COMMUNICATION_SINK, KSPIN_DATAFLOW_IN, KSPIN_DATAFLOW_OUT,
};

use crate::filter::{Control, Filter, Node, Pin, Volume};

/// Le pin du flux : les données d'un `waveOut` y entrent.
pub const STREAM_PIN: usize = 0;
/// Le pin de pont entre le DAC et le mixer : la source « Wave ».
pub const WAVE_PIN: usize = 1;
/// La sortie : la destination « Speakers ».
pub const SPEAKERS_PIN: usize = 2;

pub const DAC_NODE: usize = 0;
pub const WAVE_VOLUME_NODE: usize = 1;
pub const SUM_NODE: usize = 2;
pub const MASTER_VOLUME_NODE: usize = 3;
pub const MASTER_MUTE_NODE: usize = 4;

/// Les bornes d'un volume : de −96 dB à 0 dB, par pas d'un demi-décibel
/// (en 1/65 536 dB).
pub const VOLUME_MINIMUM: i32 = -96 * 65536;
pub const VOLUME_MAXIMUM: i32 = 0;
pub const VOLUME_STEP: u32 = 32768;

/// Le filtre de rendu dont le pin du flux prend les formats `ranges`,
/// `instances` flux à la fois.
pub fn render_filter(ranges: Vec<KsDataRangeAudio>, instances: u32) -> Filter {
    let pins = vec![
        Pin::new("Wave Out", KSCATEGORY_AUDIO, KSPIN_DATAFLOW_IN, KSPIN_COMMUNICATION_SINK)
            .with_ranges(ranges, instances),
        // Seen from the mixer, the bridge is the source the wave data comes
        // from: `mmixer` types a line of an input pin of category
        // KSCATEGORY_AUDIO as the wave output's.
        Pin::new("Wave", KSCATEGORY_AUDIO, KSPIN_DATAFLOW_IN, KSPIN_COMMUNICATION_NONE),
        Pin::new("Speakers", KSNODETYPE_SPEAKER, KSPIN_DATAFLOW_OUT, KSPIN_COMMUNICATION_NONE),
    ];
    let volume = || Control::Volume(Volume::new(2, VOLUME_MINIMUM, VOLUME_MAXIMUM, VOLUME_STEP));
    let nodes = vec![
        Node::new(KSNODETYPE_DAC, "DAC", Control::None),
        Node::new(KSNODETYPE_VOLUME, "Wave", volume()),
        Node::new(KSNODETYPE_SUM, "Sum", Control::None),
        Node::new(KSNODETYPE_VOLUME, "Master Volume", volume()),
        Node::new(KSNODETYPE_MUTE, "Master Mute", Control::Mute(AtomicI32::new(0))),
    ];
    let link = |from_node: usize, from_node_pin: usize, to_node: usize, to_node_pin: usize| {
        let number = |node: usize| if node == usize::MAX { KSFILTER_NODE } else { node as u32 };
        KsTopologyConnection {
            from_node: number(from_node),
            from_node_pin: from_node_pin as u32,
            to_node: number(to_node),
            to_node_pin: to_node_pin as u32,
        }
    };
    const FILTER: usize = usize::MAX;
    let connections = vec![
        link(FILTER, STREAM_PIN, DAC_NODE, 1),
        link(DAC_NODE, 0, FILTER, WAVE_PIN),
        link(FILTER, WAVE_PIN, WAVE_VOLUME_NODE, 1),
        link(WAVE_VOLUME_NODE, 0, SUM_NODE, 1),
        link(SUM_NODE, 0, MASTER_VOLUME_NODE, 1),
        link(MASTER_VOLUME_NODE, 0, MASTER_MUTE_NODE, 1),
        link(MASTER_MUTE_NODE, 0, FILTER, SPEAKERS_PIN),
    ];
    Filter::new(pins, nodes, connections, vec![KSCATEGORY_AUDIO, KSCATEGORY_RENDER])
}
