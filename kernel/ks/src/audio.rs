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
//!
//! Un codec qui a une entrée donne le filtre de [`duplex_filter`] : le même,
//! puis la capture, après lui (les numéros du rendu ne changent pas) :
//!
//! ```text
//! pin 4 (« Line In ») → ADC → pin 3 (flux de capture)
//! ```
//!
//! `mmixer` en tire une entrée (`waveIn`, les formats du pin 3 : le pin en
//! aval de l'ADC) et une seconde destination au mixer, nommée par le pin 3.
//! Sur un seul filtre, `mmixer` ne sait pas faire de lignes de source pour
//! l'enregistrement : il compte les contrôles de la destination en amont du
//! pin de pont, qui n'a pas de nœud en amont (MMixerCountMixerControls rend
//! une erreur), et fait du pin 4, qu'aucune ligne ne réserve, une destination
//! de plus, sans contrôle (MMixerHandleAlternativeMixers). Une topologie qui
//! lui donnerait des lignes (un pin de pont entre un MUX et l'ADC) laisse ce
//! pin de pont libre, et sa destination de plus répète alors les lignes de
//! la vraie. L'entrée ne dépend pas du mixer.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::AtomicI32;

use abi::ks::{
    KsDataRangeAudio, KsTopologyConnection, KSCATEGORY_AUDIO, KSCATEGORY_CAPTURE, KSCATEGORY_RENDER, KSFILTER_NODE,
    KSNODETYPE_ADC, KSNODETYPE_DAC, KSNODETYPE_LINE_CONNECTOR, KSNODETYPE_MUTE, KSNODETYPE_SPEAKER, KSNODETYPE_SUM,
    KSNODETYPE_VOLUME, KSPIN_COMMUNICATION_NONE, KSPIN_COMMUNICATION_SINK, KSPIN_DATAFLOW_IN, KSPIN_DATAFLOW_OUT,
};

use crate::filter::{Control, Filter, Node, Pin, Volume};

/// Le pin du flux : les données d'un `waveOut` y entrent.
pub const STREAM_PIN: usize = 0;
/// Le pin de pont entre le DAC et le mixer : la source « Wave ».
pub const WAVE_PIN: usize = 1;
/// La sortie : la destination « Speakers ».
pub const SPEAKERS_PIN: usize = 2;
/// Le pin du flux de capture (filtre duplex) : les données d'un `waveIn` en
/// sortent.
pub const CAPTURE_PIN: usize = 3;
/// L'entrée de ligne, en amont de l'ADC.
pub const LINE_IN_PIN: usize = 4;

pub const DAC_NODE: usize = 0;
pub const WAVE_VOLUME_NODE: usize = 1;
pub const SUM_NODE: usize = 2;
pub const MASTER_VOLUME_NODE: usize = 3;
pub const MASTER_MUTE_NODE: usize = 4;
pub const ADC_NODE: usize = 5;

/// Les bornes d'un volume : de −96 dB à 0 dB, par pas d'un demi-décibel
/// (en 1/65 536 dB).
pub const VOLUME_MINIMUM: i32 = -96 * 65536;
pub const VOLUME_MAXIMUM: i32 = 0;
pub const VOLUME_STEP: u32 = 32768;

/// Le filtre de rendu dont le pin du flux prend les formats `ranges`,
/// `instances` flux à la fois.
pub fn render_filter(ranges: Vec<KsDataRangeAudio>, instances: u32) -> Filter {
    let (pins, nodes, connections) = render_parts(ranges, instances);
    Filter::new(pins, nodes, connections, vec![KSCATEGORY_AUDIO, KSCATEGORY_RENDER])
}

/// Le filtre de rendu, puis la capture : son pin du flux de capture prend
/// les formats `capture_ranges`, une instance à la fois.
pub fn duplex_filter(ranges: Vec<KsDataRangeAudio>, instances: u32, capture_ranges: Vec<KsDataRangeAudio>) -> Filter {
    let (mut pins, mut nodes, mut connections) = render_parts(ranges, instances);
    pins.push(
        // `mmixer` types an output pin of category KSCATEGORY_AUDIO as the
        // wave input's destination.
        Pin::new("Capture", KSCATEGORY_AUDIO, KSPIN_DATAFLOW_OUT, KSPIN_COMMUNICATION_SINK)
            .with_ranges(capture_ranges, 1),
    );
    pins.push(Pin::new("Line In", KSNODETYPE_LINE_CONNECTOR, KSPIN_DATAFLOW_IN, KSPIN_COMMUNICATION_NONE));
    nodes.push(Node::new(KSNODETYPE_ADC, "ADC", Control::None));
    connections.push(link(FILTER, LINE_IN_PIN, ADC_NODE, 1));
    connections.push(link(ADC_NODE, 0, FILTER, CAPTURE_PIN));
    debug_assert_eq!((pins.len(), nodes.len()), (LINE_IN_PIN + 1, ADC_NODE + 1));
    Filter::new(pins, nodes, connections, vec![KSCATEGORY_AUDIO, KSCATEGORY_RENDER, KSCATEGORY_CAPTURE])
}

/// 10^(-1/40), half a decibel less, in 1/2^31.
const HALF_DECIBEL: u64 = 2_027_355_295;

/// What a sample is multiplied by at `level`, 0 dB at most, in 1/32768: 32768 at 0 dB.
fn gain(level: i32) -> i32 {
    // By squaring: a level is a whole number of steps of half a decibel.
    let (mut steps, mut power, mut product) = (level.min(0).unsigned_abs() / VOLUME_STEP, HALF_DECIBEL, 1 << 31);
    while steps != 0 {
        if steps & 1 != 0 {
            product = (product * power) >> 31;
        }
        power = (power * power) >> 31;
        steps >>= 1;
    }
    (product >> 16) as i32
}

/// What the volumes and the mute of `filter` leave of a sample, left then right, in
/// 1/32768.
pub fn gains(filter: &Filter) -> [i32; 2] {
    let muted = filter.node(MASTER_MUTE_NODE).and_then(Node::muted).unwrap_or(false);
    [0, 1].map(|channel| {
        let level = |node| filter.node(node)?.volume()?.level(channel);
        match muted {
            true => 0,
            false => gain([WAVE_VOLUME_NODE, MASTER_VOLUME_NODE].into_iter().filter_map(level).sum()),
        }
    })
}

/// The filter's own end of a connection.
const FILTER: usize = usize::MAX;

/// A connection from the pin `from_node_pin` of node `from_node` to the pin
/// `to_node_pin` of node `to_node` ([`FILTER`]: a pin of the filter).
fn link(from_node: usize, from_node_pin: usize, to_node: usize, to_node_pin: usize) -> KsTopologyConnection {
    let number = |node: usize| if node == FILTER { KSFILTER_NODE } else { node as u32 };
    KsTopologyConnection {
        from_node: number(from_node),
        from_node_pin: from_node_pin as u32,
        to_node: number(to_node),
        to_node_pin: to_node_pin as u32,
    }
}

/// The pins, the nodes and the connections of the render filter.
fn render_parts(ranges: Vec<KsDataRangeAudio>, instances: u32) -> (Vec<Pin>, Vec<Node>, Vec<KsTopologyConnection>) {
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
    let connections = vec![
        link(FILTER, STREAM_PIN, DAC_NODE, 1),
        link(DAC_NODE, 0, FILTER, WAVE_PIN),
        link(FILTER, WAVE_PIN, WAVE_VOLUME_NODE, 1),
        link(WAVE_VOLUME_NODE, 0, SUM_NODE, 1),
        link(SUM_NODE, 0, MASTER_VOLUME_NODE, 1),
        link(MASTER_VOLUME_NODE, 0, MASTER_MUTE_NODE, 1),
        link(MASTER_MUTE_NODE, 0, FILTER, SPEAKERS_PIN),
    ];
    (pins, nodes, connections)
}
