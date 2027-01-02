//! Les requêtes de `mmixer` à un filtre, dans l'ordre où il les fait
//! (MMixerInitialize, puis les contrôles du mixer).

use alloc::vec;
use alloc::vec::Vec;

use abi::ks::{
    Guid, KsDataRangeAudio, KsProperty, KSCATEGORY_AUDIO, KSDATAFORMAT_SUBTYPE_PCM, KSDATAFORMAT_TYPE_AUDIO,
    KSFILTER_NODE, KSNODETYPE_DAC, KSNODETYPE_MUTE, KSNODETYPE_SPEAKER, KSNODETYPE_SUM, KSNODETYPE_VOLUME,
    KSPIN_DATAFLOW_IN, KSPROPERTY_AUDIO_MUTE, KSPROPERTY_AUDIO_VOLUMELEVEL, KSPROPERTY_GENERAL_COMPONENTID,
    KSPROPERTY_PIN_CATEGORY, KSPROPERTY_PIN_CINSTANCES, KSPROPERTY_PIN_CTYPES, KSPROPERTY_PIN_DATAFLOW,
    KSPROPERTY_PIN_DATARANGES, KSPROPERTY_PIN_NAME, KSPROPERTY_PIN_PHYSICALCONNECTION, KSPROPERTY_TOPOLOGY_CONNECTIONS,
    KSPROPERTY_TOPOLOGY_NAME, KSPROPERTY_TOPOLOGY_NODES, KSPROPERTY_TYPE_BASICSUPPORT, KSPROPERTY_TYPE_GET,
    KSPROPERTY_TYPE_SET, KSPROPERTY_TYPE_TOPOLOGY, KSPROPSETID_AUDIO, KSPROPSETID_GENERAL, KSPROPSETID_PIN,
    KSPROPSETID_TOPOLOGY,
};
use abi::ntstatus::{
    STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_SUCCESS,
};

use crate::audio::{self, MASTER_MUTE_NODE, MASTER_VOLUME_NODE, SPEAKERS_PIN, STREAM_PIN, WAVE_PIN, WAVE_VOLUME_NODE};
use crate::Filter;

fn filter() -> Filter {
    audio::render_filter(
        vec![KsDataRangeAudio {
            maximum_channels: 2,
            minimum_bits_per_sample: 16,
            maximum_bits_per_sample: 16,
            minimum_sample_frequency: 44100,
            maximum_sample_frequency: 48000,
        }],
        STREAMS,
    )
}

/// The instances of the stream pin.
const STREAMS: u32 = 3;

/// KSPROPERTY.
fn property(set: Guid, id: u32, flags: u32) -> Vec<u8> {
    KsProperty { set, id, flags }.to_bytes().to_vec()
}

/// KSP_PIN, KSP_NODE.
fn on(set: Guid, id: u32, flags: u32, index: u32) -> Vec<u8> {
    let mut request = property(set, id, flags);
    request.extend_from_slice(&index.to_le_bytes());
    // Reserved: `mmixer` leaves it uninitialised in PHYSICALCONNECTION.
    request.extend_from_slice(&0xCCCC_CCCCu32.to_le_bytes());
    request
}

/// KSNODEPROPERTY_AUDIO_CHANNEL.
fn channel(id: u32, flags: u32, node: usize, channel: i32) -> Vec<u8> {
    let mut request = on(KSPROPSETID_AUDIO, id, flags | KSPROPERTY_TYPE_TOPOLOGY, node as u32);
    request.extend_from_slice(&channel.to_le_bytes());
    request.extend_from_slice(&0u32.to_le_bytes());
    request
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn text(bytes: &[u8]) -> alloc::string::String {
    let units: Vec<u16> = bytes.chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    assert_eq!(units.last(), Some(&0), "a name ends with its null");
    alloc::string::String::from_utf16(&units[..units.len() - 1]).unwrap()
}

/// What `mmixer` does for a list: the size first (an empty buffer), then
/// the list in a buffer of that size.
fn sized(filter: &Filter, request: &[u8]) -> Vec<u8> {
    let size = filter.property(request, &[], 0).unwrap();
    assert_eq!(size.status, STATUS_BUFFER_OVERFLOW);
    assert!(size.data.is_empty());
    let answer = filter.property(request, &[], size.information as usize).unwrap();
    assert_eq!(answer.status, STATUS_SUCCESS);
    assert_eq!(answer.information as usize, answer.data.len());
    assert_eq!(answer.data.len(), size.information as usize);
    answer.data
}

#[test]
fn the_pins_and_the_topology_are_what_mmixer_reads() {
    let filter = filter();
    let count = filter.property(&property(KSPROPSETID_PIN, KSPROPERTY_PIN_CTYPES, KSPROPERTY_TYPE_GET), &[], 4);
    assert_eq!(count.unwrap().data, 3u32.to_le_bytes());

    let nodes = sized(&filter, &property(KSPROPSETID_TOPOLOGY, KSPROPERTY_TOPOLOGY_NODES, KSPROPERTY_TYPE_GET));
    assert_eq!(nodes.len(), 88);
    assert_eq!((word(&nodes, 0), word(&nodes, 4)), (88, 5));
    let kinds: Vec<Guid> = nodes[8..].chunks(16).map(|guid| Guid::from_bytes(guid).unwrap()).collect();
    assert_eq!(kinds, [KSNODETYPE_DAC, KSNODETYPE_VOLUME, KSNODETYPE_SUM, KSNODETYPE_VOLUME, KSNODETYPE_MUTE]);

    let links = sized(&filter, &property(KSPROPSETID_TOPOLOGY, KSPROPERTY_TOPOLOGY_CONNECTIONS, KSPROPERTY_TYPE_GET));
    assert_eq!(links.len(), 120);
    assert_eq!((word(&links, 0), word(&links, 4)), (120, 7));
    // The stream pin feeds the DAC, which feeds the bridge pin.
    assert_eq!([word(&links, 8), word(&links, 12), word(&links, 16), word(&links, 20)], [KSFILTER_NODE, 0, 0, 1]);
    assert_eq!([word(&links, 24), word(&links, 28), word(&links, 32), word(&links, 36)], [0, 0, KSFILTER_NODE, 1]);
    // The mute ends at the speakers.
    assert_eq!(&links[104..120], &[4, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0]);
}

#[test]
fn the_stream_pin_gives_its_pcm_range() {
    let filter = filter();
    let ranges =
        sized(&filter, &on(KSPROPSETID_PIN, KSPROPERTY_PIN_DATARANGES, KSPROPERTY_TYPE_GET, STREAM_PIN as u32));
    assert_eq!((word(&ranges, 0), word(&ranges, 4)), (8 + 88, 1));
    let range = &ranges[8..];
    assert_eq!(word(range, 0), 0x58, "the FormatSize mmixer checks");
    assert_eq!(Guid::from_bytes(&range[16..]), Some(KSDATAFORMAT_TYPE_AUDIO));
    assert_eq!(Guid::from_bytes(&range[32..]), Some(KSDATAFORMAT_SUBTYPE_PCM));
    assert_eq!([word(range, 64), word(range, 68), word(range, 76), word(range, 80)], [2, 16, 44100, 48000]);
    // A bridge pin has no format.
    let bridge = sized(&filter, &on(KSPROPSETID_PIN, KSPROPERTY_PIN_DATARANGES, KSPROPERTY_TYPE_GET, 1));
    assert_eq!((word(&bridge, 0), word(&bridge, 4)), (8, 0));
    // A list's size alone, in a ULONG.
    let request = on(KSPROPSETID_PIN, KSPROPERTY_PIN_DATARANGES, KSPROPERTY_TYPE_GET, 0);
    assert_eq!(filter.property(&request, &[], 4).unwrap().data, 96u32.to_le_bytes());
    assert_eq!(filter.property(&request, &[], 50), Err(STATUS_BUFFER_TOO_SMALL));
}

#[test]
fn no_pin_has_a_physical_connection() {
    let filter = filter();
    for pin in [STREAM_PIN, WAVE_PIN, SPEAKERS_PIN] {
        let request = on(KSPROPSETID_PIN, KSPROPERTY_PIN_PHYSICALCONNECTION, KSPROPERTY_TYPE_GET, pin as u32);
        assert_eq!(filter.property(&request, &[], 0), Err(STATUS_NOT_FOUND));
    }
}

#[test]
fn pins_and_nodes_have_names_with_their_null() {
    let filter = filter();
    let speakers = sized(&filter, &on(KSPROPSETID_PIN, KSPROPERTY_PIN_NAME, KSPROPERTY_TYPE_GET, SPEAKERS_PIN as u32));
    assert_eq!(text(&speakers), "Speakers");
    for (node, expected) in [(MASTER_MUTE_NODE, "Master Mute"), (MASTER_VOLUME_NODE, "Master Volume"), (1, "Wave")] {
        let name =
            sized(&filter, &on(KSPROPSETID_TOPOLOGY, KSPROPERTY_TOPOLOGY_NAME, KSPROPERTY_TYPE_GET, node as u32));
        assert_eq!(text(&name), expected);
    }
    let category = filter
        .property(&on(KSPROPSETID_PIN, KSPROPERTY_PIN_CATEGORY, KSPROPERTY_TYPE_GET, WAVE_PIN as u32), &[], 16)
        .unwrap();
    assert_eq!(Guid::from_bytes(&category.data), Some(KSCATEGORY_AUDIO));
    let category = filter
        .property(&on(KSPROPSETID_PIN, KSPROPERTY_PIN_CATEGORY, KSPROPERTY_TYPE_GET, SPEAKERS_PIN as u32), &[], 16)
        .unwrap();
    assert_eq!(Guid::from_bytes(&category.data), Some(KSNODETYPE_SPEAKER));
    let flow = filter
        .property(&on(KSPROPSETID_PIN, KSPROPERTY_PIN_DATAFLOW, KSPROPERTY_TYPE_GET, WAVE_PIN as u32), &[], 4)
        .unwrap();
    assert_eq!(flow.data, KSPIN_DATAFLOW_IN.to_le_bytes());
    let instances = filter
        .property(&on(KSPROPSETID_PIN, KSPROPERTY_PIN_CINSTANCES, KSPROPERTY_TYPE_GET, STREAM_PIN as u32), &[], 8)
        .unwrap();
    assert_eq!(instances.data, [STREAMS as u8, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn a_volume_gives_its_stepped_range_per_channel() {
    let filter = filter();
    let request = on(
        KSPROPSETID_AUDIO,
        KSPROPERTY_AUDIO_VOLUMELEVEL,
        KSPROPERTY_TYPE_BASICSUPPORT | KSPROPERTY_TYPE_TOPOLOGY,
        MASTER_VOLUME_NODE as u32,
    );
    // mmixer: KSPROPERTY_DESCRIPTION first, then DescriptionSize.
    let head = filter.property(&request, &[], 40).unwrap();
    assert_eq!(head.status, STATUS_SUCCESS);
    let size = word(&head.data, 4) as usize;
    assert_eq!((size, word(&head.data, 32)), (40 + 16 + 2 * 16, 1));
    let description = filter.property(&request, &[], size).unwrap().data;
    assert_eq!(description.len(), size);
    assert_eq!([word(&description, 40), word(&description, 48), word(&description, 52)], [2, 2, 2]);
    assert_eq!(word(&description, 64) as i32, -96 * 65536);
    assert_eq!(word(&description, 68) as i32, 0);
    // The access flags alone in a ULONG.
    assert_eq!(filter.property(&request, &[], 4).unwrap().data, 3u32.to_le_bytes());
}

#[test]
fn the_volumes_and_the_mute_give_what_is_left_of_a_sample() {
    let filter = filter();
    let set = |property, node, channel, value: i32| {
        let input = self::channel(property, KSPROPERTY_TYPE_SET, node, channel);
        filter.property(&input, &value.to_le_bytes(), 4).unwrap();
    };
    assert_eq!(audio::gains(&filter), [32768; 2], "0 dB at first");
    set(KSPROPERTY_AUDIO_VOLUMELEVEL, MASTER_VOLUME_NODE, 0, -6 * 65536);
    assert_eq!(audio::gains(&filter), [16422, 32768], "-6 dB to the left");
    // The two volumes add up.
    set(KSPROPERTY_AUDIO_VOLUMELEVEL, WAVE_VOLUME_NODE, 0, -14 * 65536);
    set(KSPROPERTY_AUDIO_VOLUMELEVEL, MASTER_VOLUME_NODE, 1, -96 * 65536);
    assert_eq!(audio::gains(&filter), [3276, 0], "-20 dB, and the lowest");
    set(KSPROPERTY_AUDIO_MUTE, MASTER_MUTE_NODE, 0, 1);
    assert_eq!(audio::gains(&filter), [0; 2]);
}

#[test]
fn volume_and_mute_are_kept_per_node() {
    let filter = filter();
    let get = |node, ch| channel(KSPROPERTY_AUDIO_VOLUMELEVEL, KSPROPERTY_TYPE_GET, node, ch);
    let set = |node, ch| channel(KSPROPERTY_AUDIO_VOLUMELEVEL, KSPROPERTY_TYPE_SET, node, ch);
    assert_eq!(filter.property(&get(WAVE_VOLUME_NODE, 0), &[], 4).unwrap().data, 0i32.to_le_bytes());
    // Bounded, then brought down to the step.
    let wanted = (-12 * 65536 - 1000_i32).to_le_bytes();
    assert_eq!(filter.property(&set(WAVE_VOLUME_NODE, 1), &wanted, 4).unwrap().status, STATUS_SUCCESS);
    let level = filter.property(&get(WAVE_VOLUME_NODE, 1), &[], 4).unwrap().data;
    assert_eq!(i32::from_le_bytes(level.try_into().unwrap()), -12 * 65536 - 32768);
    assert_eq!(filter.property(&get(WAVE_VOLUME_NODE, 0), &[], 4).unwrap().data, 0i32.to_le_bytes());
    let floor = (-200 * 65536_i32).to_le_bytes();
    filter.property(&set(MASTER_VOLUME_NODE, 0), &floor, 4).unwrap();
    let level = filter.property(&get(MASTER_VOLUME_NODE, 0), &[], 4).unwrap().data;
    assert_eq!(i32::from_le_bytes(level.try_into().unwrap()), -96 * 65536);
    // mmixer counts the channels by asking until a failure.
    assert_eq!(filter.property(&get(WAVE_VOLUME_NODE, 2), &[], 4), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(filter.property(&get(WAVE_VOLUME_NODE, -1), &[], 4), Err(STATUS_INVALID_PARAMETER));
    // The volume is not on the mute, nor the mute on a volume.
    assert_eq!(filter.property(&get(MASTER_MUTE_NODE, 0), &[], 4), Err(STATUS_NOT_FOUND));
    let mute = |flags| channel(KSPROPERTY_AUDIO_MUTE, flags, MASTER_MUTE_NODE, 0);
    assert_eq!(filter.property(&mute(KSPROPERTY_TYPE_GET), &[], 4).unwrap().data, 0u32.to_le_bytes());
    filter.property(&mute(KSPROPERTY_TYPE_SET), &5u32.to_le_bytes(), 4).unwrap();
    assert_eq!(filter.node(MASTER_MUTE_NODE).unwrap().muted(), Some(true));
    assert_eq!(filter.property(&mute(KSPROPERTY_TYPE_GET), &[], 4).unwrap().data, 1u32.to_le_bytes());
    let on_volume = channel(KSPROPERTY_AUDIO_MUTE, KSPROPERTY_TYPE_GET, MASTER_VOLUME_NODE, 0);
    assert_eq!(filter.property(&on_volume, &[], 4), Err(STATUS_NOT_FOUND));
}

#[test]
fn what_the_filter_does_not_have_is_not_found() {
    let filter = filter();
    let component = property(KSPROPSETID_GENERAL, KSPROPERTY_GENERAL_COMPONENTID, KSPROPERTY_TYPE_GET);
    assert_eq!(filter.property(&component, &[], 72), Err(STATUS_NOT_FOUND));
    // A node property without KSPROPERTY_TYPE_TOPOLOGY is the filter's.
    let level = on(KSPROPSETID_AUDIO, KSPROPERTY_AUDIO_VOLUMELEVEL, KSPROPERTY_TYPE_GET, 1);
    assert_eq!(filter.property(&level, &[], 4), Err(STATUS_NOT_FOUND));
    let set_pins = property(KSPROPSETID_PIN, KSPROPERTY_PIN_CTYPES, KSPROPERTY_TYPE_SET);
    assert_eq!(filter.property(&set_pins, &4u32.to_le_bytes(), 4), Err(STATUS_NOT_FOUND));
    let no_pin = on(KSPROPSETID_PIN, KSPROPERTY_PIN_NAME, KSPROPERTY_TYPE_GET, 3);
    assert_eq!(filter.property(&no_pin, &[], 0), Err(STATUS_INVALID_PARAMETER));
    let short = &on(KSPROPSETID_PIN, KSPROPERTY_PIN_NAME, KSPROPERTY_TYPE_GET, 0)[..24];
    assert_eq!(filter.property(short, &[], 0), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(filter.property(&[0; 8], &[], 0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn the_stream_pin_is_created_as_many_times_as_it_has_instances() {
    use abi::ks::{PinConnect, WaveFormat, WAVE_FORMAT_PCM};
    use abi::ntstatus::{STATUS_INSUFFICIENT_RESOURCES, STATUS_NO_MATCH};
    let filter = filter();
    let wave = |channels: u16, rate: u32, bits: u16| WaveFormat {
        format_tag: WAVE_FORMAT_PCM,
        channels,
        samples_per_sec: rate,
        avg_bytes_per_sec: rate * u32::from(channels * bits / 8),
        block_align: channels * bits / 8,
        bits_per_sample: bits,
    };
    let stereo = wave(2, 44100, 16);
    for open in 1..=STREAMS {
        assert_eq!(filter.connect(&PinConnect::audio(STREAM_PIN as u32, &stereo)), Ok((STREAM_PIN, stereo)));
        assert_eq!(filter.pin(STREAM_PIN).unwrap().current_instances(), open);
    }
    assert_eq!(
        filter.connect(&PinConnect::audio(STREAM_PIN as u32, &stereo)),
        Err(STATUS_INSUFFICIENT_RESOURCES),
        "all its instances open"
    );
    filter.release(STREAM_PIN);
    assert_eq!(filter.connect(&PinConnect::audio(STREAM_PIN as u32, &stereo)).map(|c| c.0), Ok(STREAM_PIN));
    for _ in 0..STREAMS {
        filter.release(STREAM_PIN);
    }
    assert_eq!(filter.pin(STREAM_PIN).unwrap().current_instances(), 0);
    for refused in [wave(2, 22050, 16), wave(2, 44100, 8), wave(4, 48000, 16)] {
        assert_eq!(filter.connect(&PinConnect::audio(STREAM_PIN as u32, &refused)), Err(STATUS_NO_MATCH));
    }
    assert_eq!(filter.connect(&PinConnect::audio(STREAM_PIN as u32, &wave(1, 48000, 16))).map(|c| c.0), Ok(0));
    filter.release(STREAM_PIN);
    // The bridge and the speakers are not created; nor a pin that is not.
    for pin in [WAVE_PIN as u32, SPEAKERS_PIN as u32, 7] {
        assert_eq!(filter.connect(&PinConnect::audio(pin, &stereo)), Err(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(filter.connect(&[0; 100]), Err(STATUS_INVALID_PARAMETER));
}

/// The connections of a filter, as `mmixer` reads them.
fn connections(filter: &Filter) -> Vec<[u32; 4]> {
    let links = sized(filter, &property(KSPROPSETID_TOPOLOGY, KSPROPERTY_TOPOLOGY_CONNECTIONS, KSPROPERTY_TYPE_GET));
    links[8..].chunks(16).map(|link| [word(link, 0), word(link, 4), word(link, 8), word(link, 12)]).collect()
}

/// The pins of the filter reached from node `node` through nodes only, as
/// `mmixer` searches them (MMixerGetUpOrDownStreamPins: a pin ends the walk).
fn pins_from(links: &[[u32; 4]], node: u32, upstream: bool) -> Vec<u32> {
    let mut pins = Vec::new();
    let mut seen = Vec::new();
    let mut todo = vec![node];
    while let Some(node) = todo.pop() {
        if seen.contains(&node) {
            continue;
        }
        seen.push(node);
        for &[from_node, from_pin, to_node, to_pin] in links {
            let (here, there, there_pin) =
                if upstream { (to_node, from_node, from_pin) } else { (from_node, to_node, to_pin) };
            if here != node {
                continue;
            }
            if there == KSFILTER_NODE {
                if !pins.contains(&there_pin) {
                    pins.push(there_pin);
                }
            } else {
                todo.push(there);
            }
        }
    }
    pins
}

#[test]
fn the_duplex_filter_adds_a_capture_path_after_the_render_one() {
    use abi::ks::{
        PinConnect, WaveFormat, KSCATEGORY_CAPTURE, KSNODETYPE_ADC, KSNODETYPE_LINE_CONNECTOR, KSPIN_DATAFLOW_OUT,
        WAVE_FORMAT_PCM,
    };
    use abi::ntstatus::STATUS_INSUFFICIENT_RESOURCES;
    use audio::{ADC_NODE, CAPTURE_PIN, DAC_NODE, LINE_IN_PIN, SUM_NODE};
    let range = KsDataRangeAudio {
        maximum_channels: 2,
        minimum_bits_per_sample: 16,
        maximum_bits_per_sample: 16,
        minimum_sample_frequency: 44100,
        maximum_sample_frequency: 44100,
    };
    let duplex = audio::duplex_filter(vec![range], STREAMS, vec![range]);
    let render = filter();
    let count = duplex.property(&property(KSPROPSETID_PIN, KSPROPERTY_PIN_CTYPES, KSPROPERTY_TYPE_GET), &[], 4);
    assert_eq!(count.unwrap().data, 5u32.to_le_bytes());
    let nodes = sized(&duplex, &property(KSPROPSETID_TOPOLOGY, KSPROPERTY_TOPOLOGY_NODES, KSPROPERTY_TYPE_GET));
    assert_eq!(Guid::from_bytes(&nodes[8 + 16 * ADC_NODE..]), Some(KSNODETYPE_ADC));
    let links = connections(&duplex);
    assert_eq!(&links[..7], &connections(&render)[..], "the render part does not change");

    // What MMixerInitializeFilter and MMixerAddMixerSourceLines search.
    assert_eq!(pins_from(&links, DAC_NODE as u32, true), [STREAM_PIN as u32]);
    assert_eq!(pins_from(&links, DAC_NODE as u32, false), [WAVE_PIN as u32]);
    assert_eq!(pins_from(&links, SUM_NODE as u32, true), [WAVE_PIN as u32], "the speakers' only source line");
    // The wave input: the pin after the ADC, and exactly one pin before it.
    assert_eq!(pins_from(&links, ADC_NODE as u32, false), [CAPTURE_PIN as u32]);
    assert_eq!(pins_from(&links, ADC_NODE as u32, true), [LINE_IN_PIN as u32]);

    let pin = |id: u32, index: usize| {
        let request = on(KSPROPSETID_PIN, id, KSPROPERTY_TYPE_GET, index as u32);
        duplex.property(&request, &[], 64).unwrap().data
    };
    assert_eq!(pin(KSPROPERTY_PIN_DATAFLOW, CAPTURE_PIN), KSPIN_DATAFLOW_OUT.to_le_bytes());
    assert_eq!(Guid::from_bytes(&pin(KSPROPERTY_PIN_CATEGORY, CAPTURE_PIN)), Some(KSCATEGORY_AUDIO));
    assert_eq!(Guid::from_bytes(&pin(KSPROPERTY_PIN_CATEGORY, LINE_IN_PIN)), Some(KSNODETYPE_LINE_CONNECTOR));
    assert_eq!(text(&pin(KSPROPERTY_PIN_NAME, CAPTURE_PIN)), "Capture");
    let ranges = sized(&duplex, &on(KSPROPSETID_PIN, KSPROPERTY_PIN_DATARANGES, KSPROPERTY_TYPE_GET, 3));
    assert_eq!((word(&ranges, 4), word(&ranges, 8 + 76)), (1, 44100));

    let categories =
        sized(&duplex, &property(KSPROPSETID_TOPOLOGY, abi::ks::KSPROPERTY_TOPOLOGY_CATEGORIES, KSPROPERTY_TYPE_GET));
    assert_eq!(Guid::from_bytes(&categories[8 + 32..]), Some(KSCATEGORY_CAPTURE));

    // One capture at a time.
    let stereo = WaveFormat {
        format_tag: WAVE_FORMAT_PCM,
        channels: 2,
        samples_per_sec: 44100,
        avg_bytes_per_sec: 176_400,
        block_align: 4,
        bits_per_sample: 16,
    };
    let capture = PinConnect::audio(CAPTURE_PIN as u32, &stereo);
    assert_eq!(duplex.connect(&capture), Ok((CAPTURE_PIN, stereo)));
    assert_eq!(duplex.connect(&capture), Err(STATUS_INSUFFICIENT_RESOURCES));
    duplex.release(CAPTURE_PIN);
    assert_eq!(duplex.connect(&capture).map(|c| c.0), Ok(CAPTURE_PIN));
    assert_eq!(
        duplex.connect(&PinConnect::audio(LINE_IN_PIN as u32, &stereo)),
        Err(abi::ntstatus::STATUS_INVALID_PARAMETER)
    );
}
