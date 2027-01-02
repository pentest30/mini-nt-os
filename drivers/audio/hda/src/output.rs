//! Where a codec plays: its pins that a speaker, a line or headphones hang on, and the
//! way to each from a converter (Intel High Definition Audio Specification 1.0a, §7).
//!
//! The codec of a virtual machine has one converter and one pin. That of a PC has
//! tens of widgets: between the converter and the pin, the sound goes through mixers and
//! selectors, each with amplifiers that are muted after a reset. What hangs on a pin is
//! known by its configuration alone, which the firmware of the PC fills in (7.3.3.31):
//! a speaker inside, a jack, or nothing at all.
//!
//! [`Codec::read`] reads the widgets once; [`Codec::outputs`] finds the ways, the best
//! place first. Digital pins (HDMI, S/PDIF) are left out.

use alloc::vec::Vec;
use core::fmt;

use crate::codec::{
    audio_function, connections, parameter, subordinates, verb, verb16, CodecError, Verbs, GET_CONFIGURATION,
    GET_PIN_SENSE, GET_POWER_STATE, PARAMETER_INPUT_AMP_CAPABILITIES, PARAMETER_OUTPUT_AMP_CAPABILITIES,
    PARAMETER_PIN_CAPABILITIES, PARAMETER_VENDOR_ID, PARAMETER_WIDGET_CAPABILITIES, PIN_EAPD, PIN_OUTPUT,
    PIN_OUT_ENABLE, SET_AMP_GAIN_MUTE, SET_CHANNEL_STREAMID, SET_CONNECTION_SELECT, SET_CONVERTER_FORMAT, SET_EAPD,
    SET_PIN_WIDGET_CONTROL, SET_POWER_STATE, START_PIN_SENSE, WIDGET_AUDIO_OUTPUT, WIDGET_CONNECTION_LIST,
    WIDGET_INPUT_AMP, WIDGET_OUTPUT_AMP, WIDGET_PIN_COMPLEX,
};

/// Widget types: a mixer, a selector.
const WIDGET_MIXER: u32 = 0x2;
const WIDGET_SELECTOR: u32 = 0x3;
/// Widget capabilities: its amplifiers have their own parameters, not those of the
/// function group; it carries digital sound.
const WIDGET_AMP_OVERRIDE: u32 = 1 << 3;
const WIDGET_DIGITAL: u32 = 1 << 9;
/// Pin capabilities: the sense must be started, the pin senses a plug, it drives
/// headphones.
const PIN_TRIGGER: u32 = 1 << 1;
const PIN_PRESENCE: u32 = 1 << 2;
const PIN_HEADPHONES: u32 = 1 << 3;
/// Pin widget control: the amplifier for headphones.
const PIN_HEADPHONE_ENABLE: u32 = 0x80;
/// The sense of a pin: something is plugged in.
const PRESENT: u32 = 1 << 31;
/// An amplifier setting: of the output or of an input, both channels, muted.
const AMP_OUTPUT: u16 = 1 << 15;
const AMP_INPUT: u16 = 1 << 14;
const AMP_BOTH: u16 = 0x3000;
const AMP_MUTED: u16 = 1 << 7;
/// An amplifier setting names one of 16 inputs.
const AMP_INPUTS: usize = 16;
/// The longest way: a pin, mixers or selectors, a converter.
const LONGEST_WAY: usize = 6;
/// How many times the power state is read before the codec is used as it is.
const POWER_READINGS: u32 = 2000;

/// What hangs on a pin, the one Mino prefers first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    Speaker,
    LineOut,
    Headphones,
    Other,
    /// The firmware says that nothing does.
    Nothing,
}

impl Place {
    /// From the configuration of the pin: its port connectivity (bits 31:30) and its
    /// default device (bits 23:20).
    fn of(configuration: u32) -> Self {
        match (configuration >> 30, configuration >> 20 & 0xF) {
            (1, _) => Self::Nothing,
            (_, 0) => Self::LineOut,
            (_, 1) => Self::Speaker,
            (_, 2) => Self::Headphones,
            _ => Self::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Speaker => "speaker",
            Self::LineOut => "line out",
            Self::Headphones => "headphones",
            Self::Other => "other",
            Self::Nothing => "nothing",
        }
    }
}

struct Widget {
    node: u8,
    kind: u32,
    capabilities: u32,
    connections: Vec<u8>,
    /// Of a pin: its capabilities and its configuration.
    pin: u32,
    configuration: u32,
}

impl Widget {
    fn has(&self, capability: u32) -> bool {
        self.capabilities & capability != 0
    }

    /// A converter that plays analog sound.
    fn converts(&self) -> bool {
        self.kind == WIDGET_AUDIO_OUTPUT && !self.has(WIDGET_DIGITAL)
    }

    /// A pin that plays analog sound.
    fn plays(&self) -> bool {
        self.kind == WIDGET_PIN_COMPLEX && self.pin & PIN_OUTPUT != 0 && !self.has(WIDGET_DIGITAL)
    }

    fn place(&self) -> Place {
        Place::of(self.configuration)
    }
}

/// The widgets of a codec.
pub struct Codec {
    pub address: u8,
    vendor: u32,
    function: u8,
    widgets: Vec<Widget>,
}

/// Its vendor and its pins that can play, for the journal.
impl fmt::Display for Codec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "codec {} {:04x}:{:04x}", self.address, self.vendor >> 16, self.vendor & 0xFFFF)?;
        for pin in self.widgets.iter().filter(|widget| widget.plays()) {
            write!(f, ", pin {} {} ({:08x})", pin.node, pin.place().name(), pin.configuration)?;
        }
        Ok(())
    }
}

/// A widget of the way, and which of its connections the sound comes from.
#[derive(Clone, Copy)]
struct Hop {
    widget: usize,
    input: usize,
}

/// A place where a codec plays: a converter, a pin, and the verbs that open the way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub codec: u8,
    pub place: Place,
    pub converter: u8,
    pub pin: u8,
    /// It tells whether something is plugged in, `Some(true)` if it must first be asked
    /// to look.
    sense: Option<bool>,
    /// What gives power to the way, then what opens its amplifiers and its selectors, and
    /// the pin last.
    power: Vec<u32>,
    opening: Vec<u32>,
}

impl Codec {
    /// Gives power to the audio function of the codec at `address`, and reads its
    /// widgets.
    ///
    /// # Errors
    /// It does not answer, or plays nothing.
    pub fn read(verbs: &mut dyn Verbs, address: u8) -> Result<Self, CodecError> {
        let function = audio_function(verbs, address)?;
        verbs.send(verb(address, function, SET_POWER_STATE, 0))?;
        for _ in 0..POWER_READINGS {
            // The state it is in (bits 7:4), which follows the one it is given.
            if verbs.send(verb(address, function, GET_POWER_STATE, 0))? >> 4 & 0xF == 0 {
                break;
            }
        }
        let vendor = parameter(verbs, address, 0, PARAMETER_VENDOR_ID)?;
        let (first, count) = subordinates(verbs, address, function)?;
        let mut widgets = Vec::new();
        for node in first..first.saturating_add(count) {
            let capabilities = parameter(verbs, address, node, PARAMETER_WIDGET_CAPABILITIES)?;
            let kind = capabilities >> 20 & 0xF;
            let connections = match capabilities & WIDGET_CONNECTION_LIST {
                0 => Vec::new(),
                _ => connections(verbs, address, node)?,
            };
            let (pin, configuration) = match kind {
                WIDGET_PIN_COMPLEX => (
                    parameter(verbs, address, node, PARAMETER_PIN_CAPABILITIES)?,
                    verbs.send(verb(address, node, GET_CONFIGURATION, 0))?,
                ),
                _ => (0, 0),
            };
            widgets.push(Widget { node, kind, capabilities, connections, pin, configuration });
        }
        Ok(Self { address, vendor, function, widgets })
    }

    /// Where it plays, the best place first: a speaker, a line out, headphones. A pin
    /// where nothing hangs comes last.
    ///
    /// # Errors
    /// It does not answer any more, or no pin has a way from a converter.
    pub fn outputs(&self, verbs: &mut dyn Verbs) -> Result<Vec<Output>, CodecError> {
        let mut outputs = Vec::new();
        for (at, pin) in self.widgets.iter().enumerate().filter(|(_, widget)| widget.plays()) {
            if let Some(way) = self.way(at, LONGEST_WAY) {
                outputs.push(self.output(verbs, pin, &way)?);
            }
        }
        outputs.sort_by_key(|output| output.place);
        if outputs.is_empty() {
            return Err(CodecError::NoOutput);
        }
        Ok(outputs)
    }

    /// The way to the widget `at` from a converter, `longest` widgets at most: `at`
    /// first, by a converter it lists if there is one, else through the first mixer or
    /// selector that has a way.
    fn way(&self, at: usize, longest: usize) -> Option<Vec<Hop>> {
        let widget = &self.widgets[at];
        if widget.converts() {
            return Some(alloc::vec![Hop { widget: at, input: 0 }]);
        }
        if longest < 2 {
            return None;
        }
        let sources = || {
            let found = |node: &u8| self.widgets.iter().position(|widget| widget.node == *node);
            widget.connections.iter().enumerate().filter_map(move |(input, node)| Some((input, found(node)?)))
        };
        let passes = |kind| matches!(kind, WIDGET_MIXER | WIDGET_SELECTOR);
        let direct = sources().filter(|&(_, source)| self.widgets[source].converts());
        let through = sources().filter(|&(_, source)| passes(self.widgets[source].kind));
        let mut way = alloc::vec![Hop { widget: at, input: 0 }];
        if widget.connections.is_empty() && widget.kind == WIDGET_PIN_COMPLEX {
            // A pin that lists nothing: the codec has one way.
            let converter = self.widgets.iter().position(Widget::converts)?;
            way.push(Hop { widget: converter, input: 0 });
            return Some(way);
        }
        let (input, rest) = direct.chain(through).find_map(|(i, source)| Some((i, self.way(source, longest - 1)?)))?;
        way[0].input = input;
        way.extend(rest);
        Some(way)
    }

    /// The setting of the amplifier of `widget` for 0 dB, if it has one: of its output
    /// or of its inputs (`capability`, `parameters`).
    fn zero_db(
        &self,
        verbs: &mut dyn Verbs,
        widget: &Widget,
        capability: u32,
        parameters: u32,
    ) -> Result<Option<u16>, CodecError> {
        if !widget.has(capability) {
            return Ok(None);
        }
        let node = if widget.has(WIDGET_AMP_OVERRIDE) { widget.node } else { self.function };
        Ok(Some((parameter(verbs, self.address, node, parameters)? & 0x7F) as u16))
    }

    fn output(&self, verbs: &mut dyn Verbs, pin: &Widget, way: &[Hop]) -> Result<Output, CodecError> {
        let set = |node, command, payload: u32| verb(self.address, node, command, payload as u8);
        let amplifier = |node, setting| verb16(self.address, node, SET_AMP_GAIN_MUTE, setting);
        // From the converter to the pin, as the sound goes.
        let nodes = || way.iter().rev().map(|hop| (hop, &self.widgets[hop.widget]));
        let mut power = alloc::vec![set(self.function, SET_POWER_STATE, 0)];
        power.extend(nodes().map(|(_, widget)| set(widget.node, SET_POWER_STATE, 0)));
        let mut opening = Vec::new();
        for (hop, widget) in nodes() {
            if matches!(widget.kind, WIDGET_MIXER | WIDGET_SELECTOR) {
                let step = self.zero_db(verbs, widget, WIDGET_INPUT_AMP, PARAMETER_INPUT_AMP_CAPABILITIES)?;
                for input in (0..widget.connections.len().min(AMP_INPUTS)).filter(|_| step.is_some()) {
                    // What else a mixer hears, a microphone for one, stays out.
                    let heard = if input == hop.input { step.unwrap_or(0) } else { AMP_MUTED };
                    opening.push(amplifier(widget.node, AMP_INPUT | AMP_BOTH | (input as u16) << 8 | heard));
                }
            }
            if let Some(step) = self.zero_db(verbs, widget, WIDGET_OUTPUT_AMP, PARAMETER_OUTPUT_AMP_CAPABILITIES)? {
                opening.push(amplifier(widget.node, AMP_OUTPUT | AMP_BOTH | step));
            }
            if widget.connections.len() > 1 && widget.kind != WIDGET_MIXER {
                opening.push(set(widget.node, SET_CONNECTION_SELECT, hop.input as u32));
            }
        }
        let place = pin.place();
        let drives_headphones = place == Place::Headphones && pin.pin & PIN_HEADPHONES != 0;
        let more = if drives_headphones { PIN_HEADPHONE_ENABLE } else { 0 };
        opening.push(set(pin.node, SET_PIN_WIDGET_CONTROL, PIN_OUT_ENABLE | more));
        if pin.pin & PIN_EAPD != 0 {
            opening.push(set(pin.node, SET_EAPD, 0x02));
        }
        // A jack, that the firmware does not say to be mute about plugs (bit 8).
        let is_jack = matches!(pin.configuration >> 30, 0 | 3) && pin.configuration & 1 << 8 == 0;
        let sense = (is_jack && pin.pin & PIN_PRESENCE != 0).then_some(pin.pin & PIN_TRIGGER != 0);
        let converter = way.last().map_or(0, |hop| self.widgets[hop.widget].node);
        Ok(Output { codec: self.address, place, converter, pin: pin.node, sense, power, opening })
    }
}

impl Output {
    /// The verbs that play the stream `stream` here, of the format `format`, its
    /// channels from 0, at 0 dB.
    pub fn open(&self, format: u16, stream: u8) -> Vec<u32> {
        let mut commands = self.power.clone();
        commands.push(verb16(self.codec, self.converter, SET_CONVERTER_FORMAT, format));
        commands.push(verb(self.codec, self.converter, SET_CHANNEL_STREAMID, (stream & 0xF) << 4));
        commands.extend_from_slice(&self.opening);
        commands
    }

    /// The verb that silences the pin, when the sound plays elsewhere.
    pub fn silence(&self) -> u32 {
        verb(self.codec, self.pin, SET_PIN_WIDGET_CONTROL, 0)
    }

    /// The verb that takes its stream from the converter.
    pub fn release(&self) -> u32 {
        verb(self.codec, self.converter, SET_CHANNEL_STREAMID, 0)
    }

    /// It can tell whether something is plugged in.
    pub fn senses(&self) -> bool {
        self.sense.is_some()
    }

    /// Something is plugged in.
    ///
    /// # Errors
    /// The codec does not answer.
    pub fn is_plugged(&self, verbs: &mut dyn Verbs) -> Result<bool, CodecError> {
        let Some(must_look) = self.sense else { return Ok(false) };
        if must_look {
            verbs.send(verb(self.codec, self.pin, START_PIN_SENSE, 0))?;
        }
        Ok(verbs.send(verb(self.codec, self.pin, GET_PIN_SENSE, 0))? & PRESENT != 0)
    }
}

#[cfg(test)]
pub(crate) mod tests;
