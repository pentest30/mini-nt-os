use super::*;
use alloc::string::ToString;
use alloc::vec;

/// The codec of a laptop, at address 0, its audio function at node 1:
///
/// - 2 and 3, converters; 6, a digital one;
/// - 0x0B, a mixer of the microphone; 0x0C, a mixer of the converter 2 and of 0x0B;
///   0x0D, a selector between 0x0B and the converter 3;
/// - 0x12, a pin where nothing hangs; 0x14, the speaker, after 0x0C, with EAPD; 0x18,
///   the microphone; 0x1E, a digital pin; 0x21, the jack of the headphones, after the
///   selector, which senses a plug.
///
/// 0x0C and 0x14 have their own amplifiers; the others have those of the function group.
pub(crate) fn laptop(command: u32) -> u32 {
    let (node, command) = (command >> 20 & 0xFF, command & 0xF_FFFF);
    let parameters = |capabilities, pin, connections| match command & 0xFF {
        0x09 => capabilities,
        0x0C => pin,
        0x0E => connections,
        _ => 0,
    };
    match (node, command >> 8) {
        (0, 0xF00) if command & 0xFF == 0 => 0x10EC_0236,
        (0, 0xF00) => 0x0001_0001,
        (1, 0xF00) => match command & 0xFF {
            0x04 => 0x0002_0020,
            0x05 => 1,
            0x0D => 0x8003_1F17,
            0x12 => 0x0002_5757,
            _ => 0,
        },
        // The power it has follows the one it is given.
        (1, 0xF05) => 0,
        (2 | 3, 0xF00) => parameters(0x0000_0405, 0, 0),
        (6, 0xF00) => parameters(0x0000_0211, 0, 0),
        (0x0B, 0xF00) => parameters(0x0020_0103, 0, 1),
        (0x0B, 0xF02) => 0x18,
        (0x0C, 0xF00) if command & 0xFF == 0x0D => 0x8000_0005,
        (0x0C, 0xF00) => parameters(0x0020_010B, 0, 2),
        (0x0C, 0xF02) => 0x0B02,
        (0x0D, 0xF00) => parameters(0x0030_0101, 0, 2),
        (0x0D, 0xF02) => 0x030B,
        (0x12, 0xF00) => parameters(0x0040_0101, 0x10, 1),
        (0x12, 0xF02) => 0x0C,
        (0x12, 0xF1C) => 0x4000_0000,
        (0x14, 0xF00) => parameters(0x0040_018D, 0x0001_0010, 1),
        (0x14, 0xF02) => 0x0C,
        (0x14, 0xF1C) => 0x9017_0110,
        (0x18, 0xF00) => parameters(0x0040_008B, 0x24, 0),
        (0x18, 0xF1C) => 0x03A1_1040,
        (0x1E, 0xF00) => parameters(0x0040_0301, 0x10, 1),
        (0x1E, 0xF02) => 6,
        (0x1E, 0xF1C) => 0x1845_1120,
        (0x21, 0xF00) => parameters(0x0040_0185, 0x0001_001C, 1),
        (0x21, 0xF02) => 0x0D,
        (0x21, 0xF1C) => 0x0321_101F & !(1 << 8),
        (0x21, 0xF09) => 0,
        // No widget.
        (_, 0xF00) if command & 0xFF == 0x09 => 0x00F0_0000,
        _ => 0,
    }
}

/// The same one, with headphones plugged in.
pub(crate) fn laptop_with_headphones(command: u32) -> u32 {
    match command {
        0x021F_0900 => PRESENT,
        command => laptop(command),
    }
}

fn outputs(codec: fn(u32) -> u32) -> Result<Vec<Output>, CodecError> {
    let mut verbs = |command: u32| Ok(codec(command));
    Codec::read(&mut verbs, 0)?.outputs(&mut verbs)
}

#[test]
fn a_laptop_plays_on_its_speaker_first_then_in_its_headphones() {
    let found = outputs(laptop).unwrap();
    let places: Vec<_> = found.iter().map(|output| (output.place, output.pin, output.converter)).collect();
    let expected = [(Place::Speaker, 0x14, 2), (Place::Headphones, 0x21, 3), (Place::Nothing, 0x12, 2)];
    assert_eq!(places, expected, "neither the microphone nor the digital pin");
    assert_eq!(found.iter().map(Output::senses).collect::<Vec<_>>(), [false, true, false]);
}

#[test]
fn the_way_to_the_speaker_is_opened_from_the_converter_to_the_pin() {
    let speaker = &outputs(laptop).unwrap()[0];
    assert_eq!(
        speaker.open(0x4011, 1),
        [
            0x0017_0500, // the function, the converter, the mixer, the pin: D0
            0x0027_0500,
            0x00C7_0500,
            0x0147_0500,
            0x0022_4011, // the format and the stream of the converter
            0x0027_0610,
            0x0023_B057, // its amplifier at 0 dB, that of the function group
            0x00C3_7005, // the mixer hears the converter, at its own 0 dB
            0x00C3_7180, // and not the microphone
            0x0143_B000, // the amplifier of the pin, which has one step
            0x0147_0740, // the pin plays, and its external amplifier
            0x0147_0C02,
        ]
    );
    assert_eq!((speaker.silence(), speaker.release()), (0x0147_0700, 0x0027_0600));
}

#[test]
fn headphones_are_heard_through_the_selector() {
    let headphones = &outputs(laptop).unwrap()[1];
    let opening = headphones.open(0x0011, 1);
    assert!(opening.contains(&0x00D7_0101), "the selector takes its second connection: {opening:x?}");
    assert!(opening.contains(&0x0217_07C0), "the pin plays, with its amplifier for headphones: {opening:x?}");
    assert_eq!(headphones.is_plugged(&mut |command| Ok(laptop(command))), Ok(false));
    assert_eq!(headphones.is_plugged(&mut |command| Ok(laptop_with_headphones(command))), Ok(true));
}

#[test]
fn a_pin_that_must_look_first_is_asked_to() {
    let must_look = |command: u32| match command {
        0x021F_000C => 0x0001_001E,
        command => laptop(command),
    };
    let headphones = &outputs(must_look).unwrap()[1];
    let mut sent = Vec::new();
    let mut verbs = |command: u32| {
        sent.push(command);
        Ok(0)
    };
    assert_eq!(headphones.is_plugged(&mut verbs), Ok(false));
    assert_eq!(sent, [0x0217_0900, 0x021F_0900]);
}

#[test]
fn the_journal_names_the_pins_that_play() {
    let codec = Codec::read(&mut |command| Ok(laptop(command)), 0).unwrap();
    assert_eq!(
        codec.to_string(),
        "codec 0 10ec:0236, pin 18 nothing (40000000), pin 20 speaker (90170110), pin 33 headphones (0321101f)"
    );
}

/// QEMU's `hda-output`, whose pin lists its converter alone.
fn qemu(command: u32) -> u32 {
    match (command >> 20 & 0xFF, command >> 8 & 0xFFF, command & 0xFF) {
        (0, 0xF00, 0x04) => 0x0001_0001,
        (1, 0xF00, 0x05) => 1,
        (1, 0xF00, 0x04) => 0x0002_0002,
        (2, 0xF00, 0x09) => 0x0000_001D,
        (2, 0xF00, 0x12) => 0x8003_4A4A,
        (3, 0xF00, 0x09) => 0x0040_0101,
        (3, 0xF00, 0x0C) => 0x0000_0010,
        (3, 0xF00, 0x0E) => 1,
        (3, 0xF02, 0) => 2,
        _ => 0,
    }
}

#[test]
fn a_virtual_machine_has_one_way() {
    let found = outputs(qemu).unwrap();
    let [line] = &found[..] else { panic!("{found:?}") };
    assert_eq!((line.place, line.converter, line.pin, line.senses()), (Place::LineOut, 2, 3, false));
    assert!(line.open(0x4011, 1).contains(&0x0023_B04A), "its converter has its own amplifier");
    // A pin that lists nothing: the first converter.
    let without_list = |command: u32| match command {
        0x003F_0009 => 0x0040_0001,
        command => qemu(command),
    };
    let found = outputs(without_list).unwrap();
    assert_eq!((found[0].converter, found[0].pin), (2, 3));
}

#[test]
fn a_codec_that_plays_nothing_is_refused() {
    let modem = |command: u32| if command == 0x001F_0005 { 2 } else { laptop(command) };
    assert_eq!(outputs(modem).err(), Some(CodecError::NoAudioFunction));
    // Its converters are all digital: that of a screen.
    let screen = |command: u32| match command {
        0x002F_0009 | 0x003F_0009 => 0x0000_0211,
        command => laptop(command),
    };
    assert_eq!(outputs(screen).err(), Some(CodecError::NoOutput));
}

#[test]
fn a_loop_of_mixers_ends() {
    // 0x0C hears 0x0B, which hears 0x0C.
    let looping = |command: u32| match command {
        0x00CF_0200 => 0x0B0B,
        0x00BF_0200 => 0x0C,
        command => laptop(command),
    };
    let found = outputs(looping).unwrap();
    assert!(found.iter().all(|output| output.pin != 0x14), "{found:?}");
}

#[test]
fn a_list_of_connections_has_ranges_and_long_entries() {
    let list = |length: u32, words: [u32; 2]| {
        let mut verbs = |command: u32| {
            Ok(match command & 0xF_FFFF {
                0xF_000E => length,
                entry => words[(entry & 0xFF) as usize / if length & 0x80 != 0 { 2 } else { 4 }],
            })
        };
        connections(&mut verbs, 0, 5).unwrap()
    };
    assert_eq!(list(5, [0x8705_0302, 0x0A]), vec![2, 3, 5, 6, 7, 10], "a range after 5");
    assert_eq!(list(0x83, [0x8005_0003, 0x0009]), vec![3, 4, 5, 9], "entries of 16 bits");
    assert_eq!(list(0, [0; 2]), vec![]);
}
