//! What the guest played: the `sound.wav` that QEMU's `wav` audio backend
//! writes for a scenario with `audio = hda` (ADR-030), and the tones a
//! scenario expects in it (`sound = HZ MS`).
//!
//! The file is cut in windows of 10 ms; a window is loud when its RMS is
//! above a threshold. Loud windows close together (a gap of at most
//! [`GAP_WINDOWS`]) make one tone; each tone has a duration (its loud
//! windows) and a frequency: the whole periods between the rising zero
//! crossings of its first channel in its loud windows, over their length,
//! without an interval that spans a gap. A tone seldom starts and ends on a
//! window: its loud windows last up to 20 ms more than it, and only its
//! duration has that error. The expected tones match the tones of the file
//! one by one, in order.
//!
//! With `sound-gap = MS`, tones of one frequency that a silence of at most
//! MS separates count as one, their durations added ([`join`]): a stream
//! whose guest falls behind the sound card (the vCPU stopped by a loaded
//! host while QEMU's card reads on) gets silence inserted in a tone, but loses
//! none of it (`docs/compat/m8-son.md`, "DirectSound").
//!
//! QEMU writes the sizes of the RIFF header when it closes the file; a QEMU
//! that was killed leaves them at 0, so the data runs to the end of the file.

use std::path::Path;

/// One window: 10 ms.
const WINDOW_MS: u32 = 10;
/// A window is loud above this RMS (of 32767): about −40 dBFS.
const LOUD_RMS: f64 = 300.0;
/// Silent windows that may separate two loud parts of one tone (an underrun
/// of the guest).
const GAP_WINDOWS: usize = 3;
/// How far a tone's frequency may be from the expected one: 2 %.
const FREQUENCY_TOLERANCE: f64 = 0.02;
/// How far a tone's duration may be from the expected one: 10 %, and at
/// least two windows.
const DURATION_TOLERANCE: f64 = 0.10;

/// A tone a scenario expects (`sound = HZ MS`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tone {
    pub hertz: f64,
    pub milliseconds: u32,
}

impl Tone {
    /// `HZ MS`, two numbers.
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut words = value.split_whitespace();
        let (Some(hertz), Some(milliseconds), None) = (words.next(), words.next(), words.next()) else {
            return Err(format!("`{value}`: expected `HZ MS`"));
        };
        let hertz: f64 = hertz.parse().map_err(|_| format!("`{hertz}`: not a frequency"))?;
        let milliseconds: u32 = milliseconds.parse().map_err(|_| format!("`{milliseconds}`: not a duration"))?;
        if hertz <= 0.0 || milliseconds == 0 {
            return Err(format!("`{value}`: a frequency and a duration above 0"));
        }
        Ok(Self { hertz, milliseconds })
    }
}

/// A tone found in the file.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Found {
    /// Where it starts, in ms from the start of the file.
    pub start_ms: u32,
    /// Its loud windows, in ms.
    pub milliseconds: u32,
    pub hertz: f64,
}

/// The PCM of a WAV file: 16-bit samples, interleaved.
pub struct Pcm {
    pub rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

/// The PCM of `bytes`, a RIFF WAVE file of 16-bit PCM.
pub fn parse(bytes: &[u8]) -> Result<Pcm, String> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("not a RIFF WAVE file".into());
    }
    let mut at = 12;
    let mut format = None;
    while at + 8 <= bytes.len() {
        let id = &bytes[at..at + 4];
        let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        let body = at + 8;
        if id == b"fmt " {
            let field = |offset: usize| bytes.get(body + offset..body + offset + 2);
            let (Some(tag), Some(channels), Some(bits)) = (field(0), field(2), field(14)) else {
                return Err("short fmt chunk".into());
            };
            let rate = bytes.get(body + 4..body + 8).ok_or("short fmt chunk")?;
            let tag = u16::from_le_bytes(tag.try_into().unwrap());
            let channels = u16::from_le_bytes(channels.try_into().unwrap());
            let bits = u16::from_le_bytes(bits.try_into().unwrap());
            if tag != 1 || bits != 16 || channels == 0 {
                return Err(format!("format {tag}, {bits} bits, {channels} channels: not 16-bit PCM"));
            }
            format = Some((u32::from_le_bytes(rate.try_into().unwrap()), channels));
        } else if id == b"data" {
            let (rate, channels) = format.ok_or("data before fmt")?;
            // Sizes left at 0 (or too large) by a QEMU that did not close the
            // file: the data runs to the end.
            let end = if size == 0 || body + size > bytes.len() { bytes.len() } else { body + size };
            let samples = bytes[body..end].chunks_exact(2).map(|s| i16::from_le_bytes([s[0], s[1]])).collect();
            return Ok(Pcm { rate, channels, samples });
        }
        if size == 0 && id != b"fmt " {
            break;
        }
        at = body + size + (size & 1);
    }
    Err("no data chunk".into())
}

/// The tones of `pcm`, in order.
pub fn tones(pcm: &Pcm) -> Vec<Found> {
    let channels = usize::from(pcm.channels);
    let frames_per_window = (pcm.rate * WINDOW_MS / 1000) as usize;
    if frames_per_window == 0 {
        return Vec::new();
    }
    let window_samples = frames_per_window * channels;
    let windows: Vec<&[i16]> = pcm.samples.chunks_exact(window_samples).collect();
    let loud: Vec<bool> = windows
        .iter()
        .map(|window| {
            let energy: f64 = window.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
            (energy / window.len() as f64).sqrt() > LOUD_RMS
        })
        .collect();
    let mut found = Vec::new();
    let mut w = 0;
    while w < loud.len() {
        if !loud[w] {
            w += 1;
            continue;
        }
        let start = w;
        let mut loud_windows = 0u32;
        let mut crossings = Vec::new();
        let mut quiet = 0;
        while w < loud.len() && quiet <= GAP_WINDOWS {
            if loud[w] {
                loud_windows += 1;
                rising_crossings(pcm, w * frames_per_window, frames_per_window, &mut crossings);
                quiet = 0;
            } else {
                quiet += 1;
            }
            w += 1;
        }
        found.push(Found {
            start_ms: start as u32 * WINDOW_MS,
            milliseconds: loud_windows * WINDOW_MS,
            hertz: frequency(&crossings, pcm.rate),
        });
    }
    found
}

/// Appends to `out` the frames among the `count` from `first` where the
/// first channel crosses zero rising (the frame before them included).
fn rising_crossings(pcm: &Pcm, first: usize, count: usize, out: &mut Vec<usize>) {
    let channels = usize::from(pcm.channels);
    let sample = |frame: usize| pcm.samples[frame * channels];
    let mut previous = if first > 0 { sample(first - 1) } else { 0 };
    for frame in first..first + count {
        let current = sample(frame);
        if previous < 0 && current >= 0 {
            out.push(frame);
        }
        previous = current;
    }
}

/// The frequency of a tone whose rising crossings are at `frames`: its
/// periods (from one crossing to the next) over their length, without those
/// longer than 1.5 times their median, which span a gap.
fn frequency(frames: &[usize], rate: u32) -> f64 {
    let mut periods: Vec<usize> = frames.windows(2).map(|pair| pair[1] - pair[0]).collect();
    if periods.is_empty() {
        return 0.0;
    }
    let mut sorted = periods.clone();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    periods.retain(|&period| period * 2 <= median * 3);
    let length: usize = periods.iter().sum();
    f64::from(rate) * periods.len() as f64 / length as f64
}

/// Whether `found` are the `expected` tones: as many, each within the
/// tolerances; `Err` says what differs.
pub fn check(found: &[Found], expected: &[Tone]) -> Result<(), String> {
    let describe = |tones: &[Found]| {
        tones
            .iter()
            .map(|t| format!("{:.1} Hz for {} ms at {} ms", t.hertz, t.milliseconds, t.start_ms))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if found.len() != expected.len() {
        return Err(format!(
            "sound.wav: {} tone(s) expected, {} found{}{}",
            expected.len(),
            found.len(),
            if found.is_empty() { "" } else { ": " },
            describe(found)
        ));
    }
    for (index, (tone, want)) in found.iter().zip(expected).enumerate() {
        let frequency_ok = (tone.hertz - want.hertz).abs() <= want.hertz * FREQUENCY_TOLERANCE;
        let slack = (f64::from(want.milliseconds) * DURATION_TOLERANCE).max(f64::from(2 * WINDOW_MS));
        let duration_ok = (f64::from(tone.milliseconds) - f64::from(want.milliseconds)).abs() <= slack;
        if !frequency_ok || !duration_ok {
            return Err(format!(
                "sound.wav: tone {}: {:.1} Hz for {} ms expected, found {}",
                index + 1,
                want.hertz,
                want.milliseconds,
                describe(&found[index..=index])
            ));
        }
    }
    Ok(())
}

/// Joins the consecutive tones of one frequency (within
/// [`FREQUENCY_TOLERANCE`]) that only a silence of at most `gap_ms`
/// separates: one tone, from the first one's start, its durations added, its
/// frequency their mean weighted by duration (`sound-gap`). Tones of two
/// frequencies stay apart, however close.
pub fn join(found: &[Found], gap_ms: u32) -> Vec<Found> {
    let mut joined: Vec<Found> = Vec::new();
    // Where the last tone kept ends (its last part's start and duration).
    let mut end_ms = 0;
    for &tone in found {
        if let Some(last) = joined.last_mut() {
            let same = (tone.hertz - last.hertz).abs() <= last.hertz * FREQUENCY_TOLERANCE;
            if same && tone.start_ms.saturating_sub(end_ms) <= gap_ms {
                let (a, b) = (f64::from(last.milliseconds), f64::from(tone.milliseconds));
                last.hertz = (last.hertz * a + tone.hertz * b) / (a + b);
                last.milliseconds += tone.milliseconds;
                end_ms = tone.start_ms + tone.milliseconds;
                continue;
            }
        }
        joined.push(tone);
        end_ms = tone.start_ms + tone.milliseconds;
    }
    joined
}

/// Checks the tones of the WAV file `path` against `expected`; with
/// `gap_ms`, after joining the tones that a silence of at most `gap_ms`
/// splits ([`join`]).
pub fn check_file(path: &Path, expected: &[Tone], gap_ms: Option<u32>) -> Result<Vec<Found>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pcm = parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let found = match gap_ms {
        Some(gap_ms) => join(&tones(&pcm), gap_ms),
        None => tones(&pcm),
    };
    check(&found, expected)?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A WAV file of stereo 16-bit PCM at `rate`: each part is (frequency,
    /// ms), 0 Hz for silence. `sizes` writes the RIFF sizes, as a QEMU that
    /// closes its file does.
    fn wav(rate: u32, parts: &[(f64, u32)], sizes: bool) -> Vec<u8> {
        let mut samples = Vec::new();
        let mut phase = 0.0f64;
        for &(hertz, ms) in parts {
            for _ in 0..(u64::from(rate) * u64::from(ms) / 1000) {
                let value = if hertz == 0.0 { 0 } else { (phase.sin() * 8000.0) as i16 };
                samples.extend_from_slice(&[value, value]);
                phase += 2.0 * std::f64::consts::PI * hertz / f64::from(rate);
            }
        }
        let data: Vec<u8> = samples.iter().flat_map(|s| s.to_le_bytes()).collect();
        let mut file = Vec::new();
        file.extend_from_slice(b"RIFF");
        file.extend_from_slice(&(if sizes { 36 + data.len() as u32 } else { 0 }).to_le_bytes());
        file.extend_from_slice(b"WAVEfmt ");
        file.extend_from_slice(&16u32.to_le_bytes());
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&2u16.to_le_bytes());
        file.extend_from_slice(&rate.to_le_bytes());
        file.extend_from_slice(&(rate * 4).to_le_bytes());
        file.extend_from_slice(&4u16.to_le_bytes());
        file.extend_from_slice(&16u16.to_le_bytes());
        file.extend_from_slice(b"data");
        file.extend_from_slice(&(if sizes { data.len() as u32 } else { 0 }).to_le_bytes());
        file.extend_from_slice(&data);
        file
    }

    #[test]
    fn a_tone_has_its_frequency_and_duration() {
        let pcm = parse(&wav(44100, &[(0.0, 300), (440.0, 1000), (0.0, 500)], true)).unwrap();
        let found = tones(&pcm);
        assert_eq!(found.len(), 1);
        assert!((found[0].hertz - 440.0).abs() < 1.0, "{found:?}");
        assert!((found[0].milliseconds as i32 - 1000).abs() <= 20, "{found:?}");
        assert!((found[0].start_ms as i32 - 300).abs() <= 10, "{found:?}");
        check(&found, &[Tone { hertz: 440.0, milliseconds: 1000 }]).unwrap();
    }

    #[test]
    fn a_tone_off_the_windows_keeps_its_frequency() {
        // 500 ms from 305 ms: 51 loud windows, 510 ms. Counted over its loud
        // windows, its crossings gave 647 Hz, 2 % low.
        let pcm = parse(&wav(44100, &[(0.0, 305), (660.0, 500), (0.0, 300)], true)).unwrap();
        let found = tones(&pcm);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!((found[0].hertz - 660.0).abs() < 1.0, "{found:?}");
        assert_eq!(found[0].milliseconds, 510, "{found:?}");
    }

    #[test]
    fn a_killed_qemu_leaves_sizes_at_zero() {
        let pcm = parse(&wav(44100, &[(880.0, 500)], false)).unwrap();
        check(&tones(&pcm), &[Tone { hertz: 880.0, milliseconds: 500 }]).unwrap();
    }

    #[test]
    fn two_tones_are_matched_in_order() {
        let pcm = parse(&wav(48000, &[(440.0, 400), (0.0, 200), (660.0, 600)], true)).unwrap();
        let found = tones(&pcm);
        check(&found, &[Tone { hertz: 440.0, milliseconds: 400 }, Tone { hertz: 660.0, milliseconds: 600 }]).unwrap();
        assert!(check(&found, &[Tone { hertz: 660.0, milliseconds: 600 }, Tone { hertz: 440.0, milliseconds: 400 }])
            .is_err());
    }

    #[test]
    fn a_short_underrun_stays_in_its_tone() {
        let pcm = parse(&wav(44100, &[(440.0, 500), (0.0, 20), (440.0, 500)], true)).unwrap();
        let found = tones(&pcm);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!((found[0].milliseconds as i32 - 1000).abs() <= 20, "{found:?}");
        assert!((found[0].hertz - 440.0).abs() < 1.0, "the period across the gap left out: {found:?}");
    }

    #[test]
    fn a_long_underrun_is_joined_only_with_a_gap() {
        // The DirectSound run's sound: 440 Hz split by 220 ms of silence, the
        // silence written, then 660 Hz.
        let pcm =
            parse(&wav(44100, &[(440.0, 640), (0.0, 220), (440.0, 380), (0.0, 250), (660.0, 500)], true)).unwrap();
        let expected = [Tone { hertz: 440.0, milliseconds: 1000 }, Tone { hertz: 660.0, milliseconds: 500 }];
        let found = tones(&pcm);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(check(&found, &expected).is_err(), "without `sound-gap`");
        let joined = join(&found, 300);
        assert_eq!(joined.len(), 2, "{joined:?}");
        assert_eq!(joined[0].start_ms, found[0].start_ms);
        assert!((joined[0].hertz - 440.0).abs() < 1.0, "{joined:?}");
        check(&joined, &expected).unwrap();
        assert_eq!(join(&found, 200).len(), 3, "a silence longer than the gap");
    }

    #[test]
    fn a_join_keeps_two_pitches_apart_and_their_lengths() {
        // Two frequencies are never joined, however close.
        let found = tones(&parse(&wav(44100, &[(440.0, 500), (0.0, 100), (660.0, 500)], true)).unwrap());
        assert_eq!(join(&found, 1000).len(), 2, "{found:?}");
        // A half that plays twice (a buffer refilled late) lengthens its
        // tone, joined or not.
        let found = tones(&parse(&wav(44100, &[(440.0, 1000), (0.0, 100), (440.0, 250)], true)).unwrap());
        assert!(check(&join(&found, 300), &[Tone { hertz: 440.0, milliseconds: 1000 }]).is_err());
    }

    #[test]
    fn silence_a_wrong_pitch_or_length_fails() {
        let silence = parse(&wav(44100, &[(0.0, 1000)], true)).unwrap();
        assert!(check(&tones(&silence), &[Tone { hertz: 440.0, milliseconds: 1000 }]).is_err());
        let found = tones(&parse(&wav(44100, &[(440.0, 1000)], true)).unwrap());
        assert!(check(&found, &[Tone { hertz: 466.0, milliseconds: 1000 }]).is_err(), "a semitone higher");
        assert!(check(&found, &[Tone { hertz: 440.0, milliseconds: 1500 }]).is_err());
    }

    #[test]
    fn a_tone_parses_from_its_value() {
        assert_eq!(Tone::parse("440 1000"), Ok(Tone { hertz: 440.0, milliseconds: 1000 }));
        assert!(Tone::parse("440").is_err());
        assert!(Tone::parse("0 1000").is_err());
        assert!(Tone::parse("440 1000 2").is_err());
    }

    #[test]
    fn only_16_bit_pcm_is_read() {
        let mut file = wav(44100, &[(440.0, 100)], true);
        file[34] = 8; // bits per sample
        assert!(parse(&file).is_err());
        assert!(parse(b"RIFX0000WAVE").is_err());
    }
}
