//! The codec of an HD Audio link, through its verbs (Intel High Definition
//! Audio Specification 1.0a, §7): the commands that the controller sends to
//! a codec and their encoding, the parameters a widget answers, and the walk
//! of the codec's nodes that finds an input: a converter (ADC) and the pin it takes
//! from. Its outputs are found by [`crate::output`].
//!
//! The verbs go through a [`Verbs`] (the controller's command ring, or a
//! codec simulated by the tests).

use alloc::vec::Vec;

/// A codec could not be driven: the verb that failed, or the missing part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// No answer to a verb (the command word).
    NoResponse(u32),
    /// The codec has no audio function group.
    NoAudioFunction,
    /// The audio function has no output converter with a pin that can
    /// output.
    NoOutput,
    /// The audio function has no input converter that takes from a pin that
    /// can input.
    NoInput,
}

/// Sends a command word and reads the codec's response.
pub trait Verbs {
    fn send(&mut self, command: u32) -> Result<u32, CodecError>;
}

impl<F: FnMut(u32) -> Result<u32, CodecError>> Verbs for F {
    fn send(&mut self, command: u32) -> Result<u32, CodecError> {
        self(command)
    }
}

/// GET_PARAMETER (12-bit verb).
const GET_PARAMETER: u32 = 0xF00;
/// GET_CONNECTION_LIST_ENTRY: four 8-bit entries from an index.
const GET_CONNECTION_LIST_ENTRY: u32 = 0xF02;
/// GET_CONFIGURATION_DEFAULT, of a pin.
pub(crate) const GET_CONFIGURATION: u32 = 0xF1C;
/// GET_POWER_STATE.
pub(crate) const GET_POWER_STATE: u32 = 0xF05;
/// GET_PIN_SENSE, and EXECUTE_PIN_SENSE, which some pins need before.
pub(crate) const GET_PIN_SENSE: u32 = 0xF09;
pub(crate) const START_PIN_SENSE: u32 = 0x709;
/// SET_CONNECTION_SELECT.
pub(crate) const SET_CONNECTION_SELECT: u32 = 0x701;
/// SET_POWER_STATE (D0: 0).
pub(crate) const SET_POWER_STATE: u32 = 0x705;
/// SET_CHANNEL_STREAMID: stream in bits 7:4, lowest channel in 3:0.
pub(crate) const SET_CHANNEL_STREAMID: u32 = 0x706;
/// SET_PIN_WIDGET_CONTROL.
pub(crate) const SET_PIN_WIDGET_CONTROL: u32 = 0x707;
/// SET_EAPD/BTL_ENABLE: EAPD in bit 1.
pub(crate) const SET_EAPD: u32 = 0x70C;
/// SET_CONVERTER_FORMAT (4-bit verb, 16-bit payload).
pub(crate) const SET_CONVERTER_FORMAT: u32 = 0x2;
/// SET_AMPLIFIER_GAIN_MUTE (4-bit verb, 16-bit payload).
pub(crate) const SET_AMP_GAIN_MUTE: u32 = 0x3;

/// Parameters (GET_PARAMETER).
pub const PARAMETER_VENDOR_ID: u32 = 0x00;
pub const PARAMETER_SUBORDINATE_NODES: u32 = 0x04;
pub const PARAMETER_FUNCTION_GROUP_TYPE: u32 = 0x05;
pub const PARAMETER_WIDGET_CAPABILITIES: u32 = 0x09;
pub const PARAMETER_PIN_CAPABILITIES: u32 = 0x0C;
pub const PARAMETER_INPUT_AMP_CAPABILITIES: u32 = 0x0D;
pub const PARAMETER_CONNECTION_LIST_LENGTH: u32 = 0x0E;
pub const PARAMETER_OUTPUT_AMP_CAPABILITIES: u32 = 0x12;

/// Function group type: audio.
const AUDIO_FUNCTION_GROUP: u32 = 0x01;
/// Widget types (capabilities, bits 23:20).
pub(crate) const WIDGET_AUDIO_OUTPUT: u32 = 0x0;
const WIDGET_AUDIO_INPUT: u32 = 0x1;
pub(crate) const WIDGET_PIN_COMPLEX: u32 = 0x4;
/// Widget capabilities: an input amplifier, an output amplifier, a
/// connection list.
pub(crate) const WIDGET_INPUT_AMP: u32 = 1 << 1;
pub(crate) const WIDGET_OUTPUT_AMP: u32 = 1 << 2;
pub(crate) const WIDGET_CONNECTION_LIST: u32 = 1 << 8;
/// Pin capabilities: can output, has EAPD.
pub(crate) const PIN_OUTPUT: u32 = 1 << 4;
/// Pin capabilities: can input.
const PIN_INPUT: u32 = 1 << 5;
pub(crate) const PIN_EAPD: u32 = 1 << 16;
/// Pin widget control: output enabled.
pub(crate) const PIN_OUT_ENABLE: u32 = 0x40;
/// Pin widget control: input enabled.
const PIN_IN_ENABLE: u32 = 0x20;

/// The command word of a 12-bit verb with an 8-bit payload.
pub fn verb(codec: u8, node: u8, verb: u32, payload: u8) -> u32 {
    u32::from(codec & 0xF) << 28 | u32::from(node) << 20 | (verb & 0xFFF) << 8 | u32::from(payload)
}

/// The command word of a 4-bit verb with a 16-bit payload.
pub fn verb16(codec: u8, node: u8, verb: u32, payload: u16) -> u32 {
    u32::from(codec & 0xF) << 28 | u32::from(node) << 20 | (verb & 0xF) << 16 | u32::from(payload)
}

/// The stream format of PCM (SDnFMT and the converter's format, §3.7.1):
/// 48 or 44.1 kHz (BASE), 16 bits, `channels` channels.
pub fn stream_format(rate: u32, channels: u16) -> Option<u16> {
    let base = match rate {
        48_000 => 0,
        44_100 => 1 << 14,
        _ => return None,
    };
    let bits = 0b001 << 4;
    if !(1..=16).contains(&channels) {
        return None;
    }
    Some(base | bits | (channels - 1))
}

/// An input found in a codec: its converter (ADC) and the pin it takes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    pub codec: u8,
    pub function: u8,
    pub converter: u8,
    /// The converter's input amplifier: its 0 dB step, if it has one.
    pub converter_amp: Option<u8>,
    pub pin: u8,
    /// The index of the pin in the converter's connection list, if the list
    /// has more than one entry.
    pub select: Option<u8>,
}

pub(crate) fn parameter(verbs: &mut dyn Verbs, codec: u8, node: u8, parameter: u32) -> Result<u32, CodecError> {
    verbs.send(verb(codec, node, GET_PARAMETER, parameter as u8))
}

/// The first and the count of a node's subordinate nodes.
pub(crate) fn subordinates(verbs: &mut dyn Verbs, codec: u8, node: u8) -> Result<(u8, u8), CodecError> {
    let value = parameter(verbs, codec, node, PARAMETER_SUBORDINATE_NODES)?;
    Ok(((value >> 16) as u8, value as u8))
}

/// The 0 dB step of an input amplifier (its offset, bits 6:0), if the
/// widget has one.
fn input_amp_zero_db(verbs: &mut dyn Verbs, codec: u8, node: u8, capabilities: u32) -> Result<Option<u8>, CodecError> {
    if capabilities & WIDGET_INPUT_AMP == 0 {
        return Ok(None);
    }
    let amp = parameter(verbs, codec, node, PARAMETER_INPUT_AMP_CAPABILITIES)?;
    Ok(Some((amp & 0x7F) as u8))
}

/// The audio function group of `codec`.
pub(crate) fn audio_function(verbs: &mut dyn Verbs, codec: u8) -> Result<u8, CodecError> {
    let (first, count) = subordinates(verbs, codec, 0)?;
    for node in first..first.saturating_add(count) {
        if parameter(verbs, codec, node, PARAMETER_FUNCTION_GROUP_TYPE)? & 0xFF == AUDIO_FUNCTION_GROUP {
            return Ok(node);
        }
    }
    Err(CodecError::NoAudioFunction)
}

/// The connections of a node, in the order that selects them (7.1.2): entries of 8 bits,
/// or of 16 (the top bit of the length), of which the top bit means all the nodes since
/// the entry before.
pub(crate) fn connections(verbs: &mut dyn Verbs, codec: u8, node: u8) -> Result<Vec<u8>, CodecError> {
    let length = parameter(verbs, codec, node, PARAMETER_CONNECTION_LIST_LENGTH)?;
    let (width, count) = (if length & 0x80 != 0 { 16 } else { 8 }, length & 0x7F);
    let mut list: Vec<u8> = Vec::new();
    for index in (0..count).step_by(32 / width) {
        let entries = verbs.send(verb(codec, node, GET_CONNECTION_LIST_ENTRY, index as u8))?;
        for place in 0..(count - index).min(32 / width as u32) {
            let entry = entries >> (width as u32 * place);
            let (to, is_range) = (entry as u8 & if width == 8 { 0x7F } else { 0xFF }, entry >> (width - 1) & 1 != 0);
            match list.last() {
                Some(&from) if is_range && from < to => list.extend(from + 1..=to),
                _ => list.push(to),
            }
        }
    }
    Ok(list)
}

/// The first input of `codec`: an input converter and a pin complex that can
/// input, which the converter lists among its connections (or the first such
/// pin, for a converter without a list).
pub fn find_input(verbs: &mut dyn Verbs, codec: u8) -> Result<Input, CodecError> {
    let function = audio_function(verbs, codec)?;
    let (first, count) = subordinates(verbs, codec, function)?;
    let mut converters = Vec::new();
    let mut pins = Vec::new();
    for node in first..first.saturating_add(count) {
        let capabilities = parameter(verbs, codec, node, PARAMETER_WIDGET_CAPABILITIES)?;
        match (capabilities >> 20) & 0xF {
            WIDGET_AUDIO_INPUT => converters.push((node, capabilities)),
            WIDGET_PIN_COMPLEX if parameter(verbs, codec, node, PARAMETER_PIN_CAPABILITIES)? & PIN_INPUT != 0 => {
                pins.push(node)
            }
            _ => {}
        }
    }
    for &(converter, capabilities) in &converters {
        let list =
            if capabilities & WIDGET_CONNECTION_LIST != 0 { connections(verbs, codec, converter)? } else { Vec::new() };
        let (pin, select) = if list.is_empty() {
            match pins.first() {
                Some(&pin) => (pin, None),
                None => continue,
            }
        } else if let Some(index) = list.iter().position(|n| pins.contains(n)) {
            (list[index], (list.len() > 1).then_some(index as u8))
        } else {
            continue;
        };
        return Ok(Input {
            codec,
            function,
            converter,
            converter_amp: input_amp_zero_db(verbs, codec, converter, capabilities)?,
            pin,
            select,
        });
    }
    Err(CodecError::NoInput)
}

/// The verbs that power `input`, give its converter `format` and stream
/// `stream`, set its input amplifier to 0 dB unmuted, select the pin on the
/// converter and enable the pin's input.
pub fn configure_input(input: &Input, format: u16, stream: u8) -> Vec<u32> {
    let Input { codec, function, converter, pin, .. } = *input;
    let mut commands = Vec::new();
    for node in [function, converter, pin] {
        commands.push(verb(codec, node, SET_POWER_STATE, 0));
    }
    commands.push(verb16(codec, converter, SET_CONVERTER_FORMAT, format));
    commands.push(verb(codec, converter, SET_CHANNEL_STREAMID, (stream & 0xF) << 4));
    if let Some(step) = input.converter_amp {
        // Input amplifier (bit 14), both channels, index of the selected
        // connection, unmuted, the 0 dB step.
        let index = u16::from(input.select.unwrap_or(0) & 0xF) << 8;
        commands.push(verb16(codec, converter, SET_AMP_GAIN_MUTE, 0x4000 | 0x2000 | 0x1000 | index | u16::from(step)));
    }
    if let Some(index) = input.select {
        commands.push(verb(codec, converter, SET_CONNECTION_SELECT, index));
    }
    commands.push(verb(codec, pin, SET_PIN_WIDGET_CONTROL, PIN_IN_ENABLE as u8));
    commands
}

/// The verb that stops an input converter's stream.
pub fn release_input(input: &Input) -> u32 {
    verb(input.codec, input.converter, SET_CHANNEL_STREAMID, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_encoded_as_the_specification_says() {
        assert_eq!(verb(0, 2, 0x706, 0x10), 0x0027_0610);
        assert_eq!(verb16(0, 2, 0x2, 0x4011), 0x0022_4011);
        assert_eq!(verb(1, 0, 0xF00, 0x04), 0x100F_0004);
    }

    #[test]
    fn formats_of_16_bit_pcm() {
        assert_eq!(stream_format(48_000, 2), Some(0x0011));
        assert_eq!(stream_format(44_100, 2), Some(0x4011));
        assert_eq!(stream_format(44_100, 1), Some(0x4010));
        assert_eq!(stream_format(22_050, 2), None);
    }

    #[test]
    fn the_walk_finds_the_adc_and_the_pin_it_takes_from() {
        // QEMU's `hda-duplex`: a DAC (2) and its line-out pin (3), an ADC
        // (4) with an input amplifier (0 dB at 0x4A) listing the line-in
        // pin (5).
        let mut codec = |command: u32| -> Result<u32, CodecError> {
            let node = (command >> 20) & 0xFF;
            Ok(match (node, (command >> 8) & 0xFFF, command & 0xFF) {
                (0, 0xF00, 0x04) => 0x0001_0001,
                (1, 0xF00, 0x05) => 0x0000_0001,
                (1, 0xF00, 0x04) => 0x0002_0004,
                (2, 0xF00, 0x09) => 0x0000_001D,
                (3, 0xF00, 0x09) => 0x0040_0101,
                (3, 0xF00, 0x0C) => 0x0000_0010,
                (4, 0xF00, 0x09) => 0x0010_011B,
                (4, 0xF00, 0x0D) => 0x8003_4A4A,
                (4, 0xF00, 0x0E) => 0x0000_0001,
                (4, 0xF02, 0) => 0x0000_0005,
                (5, 0xF00, 0x09) => 0x0040_0001,
                (5, 0xF00, 0x0C) => 0x0000_0020,
                _ => 0,
            })
        };
        let input = find_input(&mut codec, 0).unwrap();
        assert_eq!(
            input,
            Input { codec: 0, function: 1, converter: 4, converter_amp: Some(0x4A), pin: 5, select: None }
        );
        let commands = configure_input(&input, 0x4011, 2);
        assert!(commands.contains(&verb16(0, 4, SET_CONVERTER_FORMAT, 0x4011)));
        assert!(commands.contains(&verb(0, 4, SET_CHANNEL_STREAMID, 0x20)));
        assert!(commands.contains(&verb16(0, 4, SET_AMP_GAIN_MUTE, 0x704A)), "input amplifier, 0 dB, unmuted");
        assert_eq!(commands.last(), Some(&verb(0, 5, SET_PIN_WIDGET_CONTROL, 0x20)));
        assert_eq!(release_input(&input), verb(0, 4, SET_CHANNEL_STREAMID, 0));
        // `hda-output` has no input.
        let mut output_only = |command: u32| -> Result<u32, CodecError> {
            let node = (command >> 20) & 0xFF;
            Ok(match (node, (command >> 8) & 0xFFF, command & 0xFF) {
                (0, 0xF00, 0x04) => 0x0001_0001,
                (1, 0xF00, 0x05) => 0x0000_0001,
                (1, 0xF00, 0x04) => 0x0002_0002,
                (2, 0xF00, 0x09) => 0x0000_001D,
                (3, 0xF00, 0x09) => 0x0040_0101,
                (3, 0xF00, 0x0C) => 0x0000_0010,
                _ => 0,
            })
        };
        assert_eq!(find_input(&mut output_only, 0), Err(CodecError::NoInput));
    }
}
