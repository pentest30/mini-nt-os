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
//! With `voice = HZ MS` (or `voice = HZ MIN-MAX`), tones that play at the
//! same time, from several streams the kernel mixes, are found one by one
//! ([`voices`]): a window holds a voice when the amplitude of its
//! frequency, over [`SPAN_MS`] around the window (a DFT at that frequency,
//! Hann window), is above [`PRESENT_AMPLITUDE`] and a peak, above that of
//! the frequencies on either side where the Hann window has its first zeros
//! ([`holds`]): a louder voice cut in the span (a stream reset) spreads
//! around its own frequency, and that skirt is no voice. Its windows close
//! together make its run, which must be one; its frequency is the peak of
//! that amplitude within 5 % of the expected one, over [`MEASURE_MS`] in
//! the middle of the run. The voices after the first must play during the
//! first: it is the one the others are mixed with. The voices are sines,
//! whose consecutive samples never differ by more than half the 16-bit
//! range: a jump larger than that is a sum that wrapped around instead of
//! being held at its bound (`docs/compat/m8-son.md`, "Le mélange").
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
/// The span of a voice's amplitude around each window: 30 ms, whose Hann
/// window keeps two voices 220 Hz apart from each other.
const SPAN_MS: u32 = 30;
/// A window holds a voice above this amplitude (of 32767): about −24 dBFS.
const PRESENT_AMPLITUDE: f64 = 2000.0;
/// The span over which a voice's frequency is measured, in the middle of
/// its run.
const MEASURE_MS: u32 = 200;
/// Two consecutive samples of sines differ by less than this.
const LARGEST_STEP: i32 = 32768;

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

/// A voice a scenario expects among tones that play at once: `voice = HZ MS`
/// (within the tolerance of a tone), or `voice = HZ MIN-MAX` for a voice
/// whose end depends on the run (a stream reset as it plays).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Voice {
    pub hertz: f64,
    pub min_ms: u32,
    pub max_ms: u32,
}

impl Voice {
    /// `HZ MS` or `HZ MIN-MAX`.
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut words = value.split_whitespace();
        let (Some(hertz), Some(duration), None) = (words.next(), words.next(), words.next()) else {
            return Err(format!("`{value}`: expected `HZ MS` or `HZ MIN-MAX`"));
        };
        let hertz: f64 = hertz.parse().map_err(|_| format!("`{hertz}`: not a frequency"))?;
        let number = |word: &str| word.parse::<u32>().map_err(|_| format!("`{word}`: not a duration"));
        let (min_ms, max_ms) = match duration.split_once('-') {
            Some((min, max)) => (number(min)?, number(max)?),
            None => {
                let milliseconds = number(duration)?;
                let slack = (f64::from(milliseconds) * DURATION_TOLERANCE).max(f64::from(2 * WINDOW_MS)) as u32;
                (milliseconds.saturating_sub(slack), milliseconds + slack)
            }
        };
        if hertz <= 0.0 || max_ms == 0 || min_ms > max_ms {
            return Err(format!("`{value}`: a frequency above 0 and durations in order"));
        }
        Ok(Self { hertz, min_ms, max_ms })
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

/// The amplitude of the frequency `hertz` in the first channel of `pcm`,
/// over `span` frames around the frame `center` (a DFT at that frequency,
/// Hann window).
fn amplitude(pcm: &Pcm, center: usize, span: usize, hertz: f64) -> f64 {
    let channels = usize::from(pcm.channels);
    let frames = pcm.samples.len() / channels;
    let first = center.saturating_sub(span / 2).min(frames);
    let count = span.min(frames - first);
    if count < 2 {
        return 0.0;
    }
    let step = 2.0 * std::f64::consts::PI * hertz / f64::from(pcm.rate);
    let (turn_cos, turn_sin) = (step.cos(), step.sin());
    // The phasor turns by `step` each frame, without a sine per sample.
    let (mut cos, mut sin) = (1.0f64, 0.0f64);
    let (mut real, mut imaginary, mut gain) = (0.0, 0.0, 0.0);
    for k in 0..count {
        let hann = 0.5 - 0.5 * (2.0 * std::f64::consts::PI * k as f64 / (count - 1) as f64).cos();
        let sample = f64::from(pcm.samples[(first + k) * channels]) * hann;
        real += sample * cos;
        imaginary -= sample * sin;
        gain += hann;
        (cos, sin) = (cos * turn_cos - sin * turn_sin, sin * turn_cos + cos * turn_sin);
    }
    2.0 * (real * real + imaginary * imaginary).sqrt() / gain
}

/// Whether the frequency `hertz` plays over `span` frames around the frame
/// `center`: its amplitude is above [`PRESENT_AMPLITUDE`] and a peak, above
/// that of the frequencies on either side where the Hann window of the span
/// has its first zeros (two over its length: 66.7 Hz for 30 ms). A
/// steady tone puts nothing there, a burst of 10 ms under half its
/// amplitude; a louder tone that stops in the span (a stream reset) spreads
/// over the frequencies around it, rising towards its own, and its skirt
/// is higher there, on its side, than at `hertz`: it is not a voice. The
/// cost: a voice that plays with a louder one 110 Hz away (inside the main
/// lobe of the other, there) counts only above about 30 % of it.
fn holds(pcm: &Pcm, center: usize, span: usize, hertz: f64) -> bool {
    let level = amplitude(pcm, center, span, hertz);
    let spread = 2.0 * f64::from(pcm.rate) / span as f64;
    level > PRESENT_AMPLITUDE
        && [hertz - spread, hertz + spread].into_iter().all(|side| amplitude(pcm, center, span, side) < level)
}

/// The runs of the frequency `hertz` in `pcm`: its windows, those that a
/// silence of at most [`GAP_WINDOWS`] separates in one run, as (first
/// window, window after the last, windows that hold it).
fn runs(pcm: &Pcm, hertz: f64) -> Vec<(usize, usize, usize)> {
    let frames_per_window = (pcm.rate * WINDOW_MS / 1000) as usize;
    let span = (pcm.rate * SPAN_MS / 1000) as usize;
    let channels = usize::from(pcm.channels);
    let windows = pcm.samples.len() / channels / frames_per_window.max(1);
    let mut runs: Vec<(usize, usize, usize)> = Vec::new();
    for w in 0..windows {
        let first = w * frames_per_window;
        let samples = &pcm.samples[first * channels..(first + frames_per_window) * channels];
        let energy: f64 = samples.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
        // A silent window holds no voice: most of the file, not measured.
        if (energy / samples.len() as f64).sqrt() <= LOUD_RMS || !holds(pcm, first + frames_per_window / 2, span, hertz)
        {
            continue;
        }
        match runs.last_mut() {
            Some(run) if w - run.1 <= GAP_WINDOWS => {
                run.1 = w + 1;
                run.2 += 1;
            }
            _ => runs.push((w, w + 1, 1)),
        }
    }
    runs
}

/// The frequency within 5 % of `hertz` whose amplitude peaks over
/// [`MEASURE_MS`] in the middle of the windows `first..end`.
fn peak_frequency(pcm: &Pcm, first: usize, end: usize, hertz: f64) -> f64 {
    let frames_per_window = (pcm.rate * WINDOW_MS / 1000) as usize;
    let length = (end - first) * frames_per_window;
    let span = length.min((pcm.rate * MEASURE_MS / 1000) as usize);
    let center = first * frames_per_window + length / 2;
    (-20..=20)
        .map(|step| hertz * (1.0 + f64::from(step) * 0.0025))
        .max_by(|a, b| amplitude(pcm, center, span, *a).total_cmp(&amplitude(pcm, center, span, *b)))
        .expect("candidates")
}

/// The `expected` voices in `pcm`, each as one run of its frequency, within
/// the tolerances, the voices after the first during the first, and no sum
/// wrapped around; `Err` says what differs.
pub fn voices(pcm: &Pcm, expected: &[Voice]) -> Result<Vec<Found>, String> {
    let channels = usize::from(pcm.channels);
    for channel in 0..channels {
        let mut previous = None;
        for (frame, sample) in pcm.samples.iter().skip(channel).step_by(channels).enumerate() {
            if let Some(previous) = previous {
                let step = (i32::from(*sample) - i32::from(previous)).abs();
                if step > LARGEST_STEP {
                    return Err(format!(
                        "sound.wav: a jump of {step} at {} ms (channel {channel}): a sum wrapped around",
                        u64::try_from(frame).unwrap_or(u64::MAX) * 1000 / u64::from(pcm.rate)
                    ));
                }
            }
            previous = Some(*sample);
        }
    }
    let mut found = Vec::new();
    let mut bed = None;
    for want in expected {
        let runs = runs(pcm, want.hertz);
        let [(first, end, held)] = runs[..] else {
            let described: Vec<String> = runs
                .iter()
                .map(|&(first, end, _)| format!("{}–{} ms", first as u32 * WINDOW_MS, end as u32 * WINDOW_MS))
                .collect();
            return Err(format!(
                "sound.wav: voice {} Hz: one run expected, {} found{}{}",
                want.hertz,
                runs.len(),
                if runs.is_empty() { "" } else { ": " },
                described.join(", ")
            ));
        };
        let voice = Found {
            start_ms: first as u32 * WINDOW_MS,
            milliseconds: held as u32 * WINDOW_MS,
            hertz: peak_frequency(pcm, first, end, want.hertz),
        };
        let describe = format!("{:.1} Hz for {} ms at {} ms", voice.hertz, voice.milliseconds, voice.start_ms);
        if (voice.hertz - want.hertz).abs() > want.hertz * FREQUENCY_TOLERANCE
            || !(want.min_ms..=want.max_ms).contains(&voice.milliseconds)
        {
            return Err(format!(
                "sound.wav: voice {} Hz for {}–{} ms expected, found {describe}",
                want.hertz, want.min_ms, want.max_ms
            ));
        }
        match bed {
            None => bed = Some((first, end)),
            Some((bed_first, bed_end)) if first < bed_first || end > bed_end => {
                return Err(format!(
                    "sound.wav: voice {} Hz ({describe}) does not play during the first voice ({}–{} ms)",
                    want.hertz,
                    bed_first as u32 * WINDOW_MS,
                    bed_end as u32 * WINDOW_MS
                ));
            }
            Some(_) => {}
        }
        found.push(voice);
    }
    Ok(found)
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

/// Checks the tones of the WAV file `path` against `expected`, with
/// `gap_ms` after joining the tones that a silence of at most `gap_ms`
/// splits ([`join`]), and its `voices` ([`voices`]); returns what it found.
pub fn check_file(path: &Path, expected: &[Tone], gap_ms: Option<u32>, voices: &[Voice]) -> Result<Vec<Found>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pcm = parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut found = Vec::new();
    if !expected.is_empty() {
        found = match gap_ms {
            Some(gap_ms) => join(&tones(&pcm), gap_ms),
            None => tones(&pcm),
        };
        check(&found, expected)?;
    }
    if !voices.is_empty() {
        found.extend(self::voices(&pcm, voices)?);
    }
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

    /// A WAV file of stereo 16-bit PCM at 44.1 kHz, `total_ms` long, where
    /// voices play at once: each is (frequency, start ms, ms, amplitude); the
    /// sum is held at the 16-bit bounds, or wraps around with `wrap`.
    fn mixed(total_ms: u32, voices: &[(f64, u32, u32, f64)], wrap: bool) -> Pcm {
        let rate = 44100;
        let frames = (rate * total_ms / 1000) as usize;
        let mut samples = Vec::with_capacity(frames * 2);
        for frame in 0..frames {
            let mut sum = 0i32;
            for &(hertz, start, ms, amplitude) in voices {
                let first = (rate * start / 1000) as usize;
                if (first..first + (rate * ms / 1000) as usize).contains(&frame) {
                    let phase = 2.0 * std::f64::consts::PI * hertz * (frame - first) as f64 / f64::from(rate);
                    sum += (phase.sin() * amplitude) as i32;
                }
            }
            let value = if wrap { sum as i16 } else { sum.clamp(-32768, 32767) as i16 };
            samples.extend_from_slice(&[value, value]);
        }
        Pcm { rate, channels: 2, samples }
    }

    /// The mixing scenario's voices: 440 Hz for 3 s; 660 Hz for 1 s and
    /// 770 Hz for 250 ms (a stream reset) during it, loud enough to clip.
    const MIX: [(f64, u32, u32, f64); 3] =
        [(440.0, 200, 3000, 16000.0), (660.0, 500, 1000, 20000.0), (770.0, 1500, 250, 20000.0)];

    fn mix_voices() -> [Voice; 3] {
        [Voice::parse("440 3000").unwrap(), Voice::parse("660 1000").unwrap(), Voice::parse("770 100-800").unwrap()]
    }

    #[test]
    fn voices_that_play_at_once_are_found_each() {
        let pcm = mixed(4000, &MIX, false);
        assert!(pcm.samples.contains(&32767), "the sum clips");
        let found = voices(&pcm, &mix_voices()).unwrap();
        for (voice, (hertz, start, ms, _)) in found.iter().zip(MIX) {
            assert!((voice.hertz - hertz).abs() < hertz * 0.005, "{found:?}");
            assert!((voice.milliseconds as i32 - ms as i32).abs() <= 40, "{found:?}");
            assert!((voice.start_ms as i32 - start as i32).abs() <= 20, "{found:?}");
        }
        // The tones of `sound` do not tell them apart.
        assert!(check(&tones(&pcm), &[Tone { hertz: 440.0, milliseconds: 3000 }]).is_err());
    }

    #[test]
    fn a_voice_broken_or_overwritten_fails() {
        // The bed stops for 100 ms while the second voice joins it.
        let broken = [(440.0, 200, 400, 16000.0), (440.0, 700, 2500, 16000.0), MIX[1], MIX[2]];
        let error = voices(&mixed(4000, &broken, false), &mix_voices()).unwrap_err();
        assert!(error.contains("440 Hz: one run expected, 2 found"), "{error}");
        // A stream that overwrites the other instead of adding to it.
        let overwritten = [(440.0, 200, 300, 16000.0), MIX[1], (440.0, 1500, 1700, 16000.0)];
        assert!(voices(&mixed(4000, &overwritten, false), &mix_voices()[..2]).is_err());
    }

    #[test]
    fn a_sum_that_wraps_around_fails() {
        let error = voices(&mixed(4000, &MIX, true), &mix_voices()).unwrap_err();
        assert!(error.contains("wrapped around"), "{error}");
    }

    #[test]
    fn a_voice_out_of_the_first_off_pitch_or_long_fails() {
        let after = [MIX[0], (660.0, 3000, 1000, 20000.0)];
        let error = voices(&mixed(4500, &after, false), &mix_voices()[..2]).unwrap_err();
        assert!(error.contains("does not play during the first voice"), "{error}");
        let off = [MIX[0], (676.5, 500, 1000, 20000.0)]; // 2.5 % high
        assert!(voices(&mixed(4000, &off, false), &mix_voices()[..2]).is_err());
        let long = [MIX[0], MIX[1], (770.0, 1500, 1200, 20000.0)]; // a reset that cut nothing
        let error = voices(&mixed(4000, &long, false), &mix_voices()).unwrap_err();
        assert!(error.contains("770 Hz for 100–800 ms expected"), "{error}");
        assert!(voices(&mixed(4000, &MIX[..2], false), &mix_voices()).is_err(), "a voice missing");
    }

    /// The mixing scenario as `mix1.c` plays it, from 80 ms: the bed, 440 Hz;
    /// the voice, 660 Hz for 1 s then 770 Hz, reset after `cut` frames of
    /// 770 Hz (both loud enough to clip), and `replay` (frames after the
    /// reset, frames) of 660 Hz heard again; 1.5 s at 44.1 kHz.
    fn reset_mix(cut: usize, replay: Option<(usize, usize)>) -> Pcm {
        let (rate, start) = (44100, 3528);
        let tone = |hertz: f64, frame: usize, amplitude: f64| {
            ((2.0 * std::f64::consts::PI * hertz * frame as f64 / f64::from(rate)).sin() * amplitude) as i32
        };
        let mut samples = Vec::new();
        for frame in 0..66150usize {
            let mut sum = 0;
            if let Some(k) = frame.checked_sub(start) {
                sum += tone(440.0, k, 16000.0);
                let after = k.checked_sub(44100 + cut);
                if k < 44100
                    || replay.is_some_and(|(from, count)| after.is_some_and(|a| (from..from + count).contains(&a)))
                {
                    sum += tone(660.0, k, 20000.0);
                } else if after.is_none() {
                    sum += tone(770.0, k - 44100, 20000.0);
                }
            }
            let value = sum.clamp(-32768, 32767) as i16;
            samples.extend_from_slice(&[value, value]);
        }
        Pcm { rate, channels: 2, samples }
    }

    #[test]
    fn a_voice_reset_leaves_no_stray_window() {
        // A loud tone cut in the span of a window spreads over the
        // frequencies around it, rising towards its own: 110 Hz under
        // 770 Hz, its skirt passed 2 000 in one window out of six (a
        // `sound-mix` run of 2026-12-22 found 660 Hz again for 10 ms at the
        // reset). Cuts over one period of 770 Hz, 205 ms into it.
        let voice = [Voice::parse("660 1000").unwrap()];
        for cut in 9052..9110 {
            let found = voices(&reset_mix(cut, None), &voice);
            assert!(found.as_ref().is_ok_and(|found| found[0].milliseconds == 1000), "cut {cut}: {found:?}");
        }
    }

    #[test]
    fn a_replay_after_a_voice_reset_is_found() {
        // 10 ms of 660 Hz heard again (a piece of the ring played twice), at
        // the reset or 100 ms after it, makes a run of its own where it plays
        // (its runs alone: at the reset, the step from 770 to 660 Hz may
        // pass for a sum that wrapped around).
        for cut in (9052..9110).step_by(4) {
            for replay in [(0, 441), (4410, 441)] {
                let runs = runs(&reset_mix(cut, Some(replay)), 660.0);
                let at_ms = (3528 + 44100 + cut + replay.0) * 10 / 441;
                assert!(
                    runs[1..].iter().any(|&(first, _, _)| (first * 10).abs_diff(at_ms) <= 20),
                    "cut {cut}, {replay:?}: a run at {at_ms} ms expected: {runs:?}"
                );
            }
        }
    }

    #[test]
    fn a_voice_parses_from_its_value() {
        assert_eq!(Voice::parse("440 3000"), Ok(Voice { hertz: 440.0, min_ms: 2700, max_ms: 3300 }));
        assert_eq!(Voice::parse("770 100-800"), Ok(Voice { hertz: 770.0, min_ms: 100, max_ms: 800 }));
        assert_eq!(Voice::parse("440 100"), Ok(Voice { hertz: 440.0, min_ms: 80, max_ms: 120 }));
        assert!(Voice::parse("440").is_err());
        assert!(Voice::parse("440 800-100").is_err());
        assert!(Voice::parse("0 100").is_err());
        assert!(Voice::parse("440 a-b").is_err());
    }

    #[test]
    fn only_16_bit_pcm_is_read() {
        let mut file = wav(44100, &[(440.0, 100)], true);
        file[34] = 8; // bits per sample
        assert!(parse(&file).is_err());
        assert!(parse(b"RIFX0000WAVE").is_err());
    }
}
