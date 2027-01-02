//! The streams of a controller: the best output of its codecs (a converter and its
//! pin, [`crate::output`]) and the first output stream that reads the output ring by DMA, and,
//! if a codec has one, its first input (an input converter and the pin it
//! takes from) and the first input stream that writes the input ring. These
//! are the [`Ring`] that the voices play into and the [`InputRing`] that the
//! capture reads; the two share the controller (its command ring and its
//! registers) under one lock.
//!
//! What QEMU's `intel-hda` and its codecs require (`docs/compat/m8-son.md`):
//! a converter's format is set only while its stream is stopped (set while
//! it runs, the DMA stops for good), the converter's stream tag matches the
//! stream descriptor's (input and output tags are apart), and the entries of
//! the buffer descriptor list add up to the ring's length. QEMU's input voice
//! is fed only by the `none` audio backend among those without hardware: with
//! `wav`, an input stream never moves.

use alloc::sync::Arc;

use abi::ks::WaveFormat;
use abi::ntstatus::{NtStatus, STATUS_IO_DEVICE_ERROR, STATUS_NO_MATCH};
use hal::sync::KSpinLock;

use crate::capture::InputRing;
use crate::codec::{self, CodecError, Input};
use crate::controller::{
    Controller, ControllerError, Direction, Dma, Registers, BDL_ENTRY_BYTES, CORB_BYTES, POSITIONS_BYTES, RIRB_BYTES,
};
use crate::output::{Codec, Output, Place};
use crate::stream::Ring;

/// Each ring: 128 KiB, 743 ms at 44.1 kHz in 16-bit stereo. The sound thread
/// must pass within that time, or the DMA laps it unseen.
pub const RING_BYTES: usize = 128 * 1024;
/// The buffer descriptors of a ring: 32 of 4 KiB (23 ms). VirtualBox's
/// controller reads one at a time, and half of one of 32 KiB: 93 ms at once,
/// nearly all that `dsound` keeps in the queue (116 ms).
const PARTS: usize = 32;
/// The tags of the streams (1 to 15), given to the converters.
const OUTPUT_TAG: u8 = 1;
const INPUT_TAG: u8 = 2;
/// The offsets of the descriptor lists in the command memory, after the
/// CORB and the RIRB (each 128-byte aligned).
const OUTPUT_BDL: usize = CORB_BYTES + RIRB_BYTES;
const INPUT_BDL: usize = OUTPUT_BDL + (PARTS * BDL_ENTRY_BYTES).next_multiple_of(128);
/// What fills the input ring before its stream runs: a byte that silence
/// never has, so that bytes the capture took but the DMA did not write show
/// (the `wave-in` scenario, whose input is silence, sees zeros).
pub const UNWRITTEN: u8 = 0xA5;
/// The offset of the position buffer in the command memory.
const POSITIONS: usize = INPUT_BDL + (PARTS * BDL_ENTRY_BYTES).next_multiple_of(128);
/// The memory of the command rings and of the descriptor lists: the CORB,
/// the RIRB after it, the output list and the input list, then the position
/// buffer.
pub const COMMAND_BYTES: usize = POSITIONS + POSITIONS_BYTES;

/// The controller, shared by the two rings.
struct Hardware<R: Registers> {
    controller: Controller<R>,
}

type Shared<R> = Arc<KSpinLock<Hardware<R>>>;

/// The output: the ring that the first output stream reads.
///
/// Headphones play when they are plugged in as a stream starts, the output otherwise.
pub struct HdaOutput<R: Registers> {
    hardware: Shared<R>,
    output: Output,
    headphones: Option<Output>,
    /// Where the stream plays.
    playing: Output,
    ring: Dma,
    bdl: Dma,
}

/// The input: the ring that the first input stream writes.
pub struct HdaInput<R: Registers> {
    hardware: Shared<R>,
    input: Input,
    ring: Dma,
    bdl: Dma,
}

/// Resets the controller, starts its command rings in `commands`
/// ([`COMMAND_BYTES`], 128-byte aligned), and finds the best output among
/// its codecs, each given to `seen`, and the first input if the controller has an input
/// stream; `ring` is [`RING_BYTES`] long, and so is `input_ring`, the ring of the
/// input if one is found.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn bring_up<R: Registers>(
    registers: R,
    commands: Dma,
    ring: Dma,
    input_ring: Dma,
    mut seen: impl FnMut(&Codec),
) -> Result<(HdaOutput<R>, Option<HdaInput<R>>), ControllerError> {
    assert!(commands.bytes >= COMMAND_BYTES && ring.bytes == RING_BYTES && input_ring.bytes == RING_BYTES);
    let corb = commands.slice(0, CORB_BYTES);
    let rirb = commands.slice(CORB_BYTES, RIRB_BYTES);
    let mut controller = Controller::start(registers, corb, rirb, commands.slice(POSITIONS, POSITIONS_BYTES))?;
    let codecs: alloc::vec::Vec<u8> = controller.codecs().collect();
    let mut found: Result<alloc::vec::Vec<Output>, _> = Err(CodecError::NoOutput);
    for &address in &codecs {
        // A codec that fails (that of a screen which is off) leaves the others.
        let outputs = Codec::read(&mut controller, address).and_then(|codec| {
            seen(&codec);
            codec.outputs(&mut controller)
        });
        let place = |outputs: &Result<alloc::vec::Vec<Output>, _>| Some(outputs.as_ref().ok()?.first()?.place);
        let is_better = match (place(&outputs), place(&found)) {
            (Some(new), Some(kept)) => new < kept,
            (_, kept) => kept.is_none(),
        };
        if is_better {
            found = outputs;
        }
    }
    let mut outputs = found?.into_iter();
    let output = outputs.next().ok_or(CodecError::NoOutput)?;
    let headphones = outputs.find(|other| other.place == Place::Headphones && other.senses());
    let input = if controller.has_input_stream() {
        codecs.iter().find_map(|&address| codec::find_input(&mut controller, address).ok())
    } else {
        None
    };
    let hardware = Arc::new(KSpinLock::new(Hardware { controller }));
    let hda_output = HdaOutput {
        hardware: hardware.clone(),
        playing: output.clone(),
        output,
        headphones,
        ring,
        bdl: commands.slice(OUTPUT_BDL, PARTS * BDL_ENTRY_BYTES),
    };
    let hda_input = input.map(|input| HdaInput {
        hardware,
        input,
        ring: input_ring,
        bdl: commands.slice(INPUT_BDL, PARTS * BDL_ENTRY_BYTES),
    });
    Ok((hda_output, hda_input))
}

impl<R: Registers> HdaOutput<R> {
    /// The output found.
    pub fn output(&self) -> &Output {
        &self.output
    }
}

impl<R: Registers> HdaInput<R> {
    /// The input found.
    pub fn input(&self) -> &Input {
        &self.input
    }
}

impl<R: Registers> Hardware<R> {
    /// Sends `commands`, sets up the stream of `direction` on `ring` and runs
    /// it.
    fn start(
        &mut self,
        direction: Direction,
        commands: alloc::vec::Vec<u32>,
        ring: &Dma,
        bdl: &Dma,
        tag: u8,
        format: u16,
    ) -> Result<(), NtStatus> {
        for command in commands {
            self.controller.command(command).map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        }
        self.controller.setup_stream(direction, ring, bdl, PARTS, tag, format).map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        self.controller.run_stream(direction, true);
        Ok(())
    }
}

impl<R: Registers> Ring for HdaOutput<R> {
    fn bytes(&self) -> usize {
        self.ring.bytes
    }

    fn position(&mut self) -> usize {
        self.hardware.lock().controller.position(Direction::Output) as usize
    }

    fn write(&mut self, offset: usize, data: &[u8]) {
        self.ring.copy_in(offset, data);
    }

    fn zero(&mut self, offset: usize, count: usize) {
        self.ring.zero(offset, count);
    }

    /// The converter gets its format and the stream's tag, then the stream
    /// descriptor is set up and runs.
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
        let stream_format = codec::stream_format(format.samples_per_sec, format.channels).ok_or(STATUS_NO_MATCH)?;
        let mut hardware = self.hardware.lock();
        let mut commands = alloc::vec::Vec::new();
        self.playing = match &self.headphones {
            Some(headphones) => {
                let plugged = headphones.is_plugged(&mut hardware.controller).unwrap_or(false);
                let (plays, silent) = if plugged { (headphones, &self.output) } else { (&self.output, headphones) };
                commands.push(silent.silence());
                plays.clone()
            }
            None => self.output.clone(),
        };
        commands.extend(self.playing.open(stream_format, OUTPUT_TAG));
        hardware.start(Direction::Output, commands, &self.ring, &self.bdl, OUTPUT_TAG, stream_format)
    }

    /// The stream stops, then the converter leaves it.
    fn stop(&mut self) {
        let mut hardware = self.hardware.lock();
        hardware.controller.run_stream(Direction::Output, false);
        let _ = hardware.controller.command(self.playing.release());
    }
}

impl<R: Registers> InputRing for HdaInput<R> {
    fn bytes(&self) -> usize {
        self.ring.bytes
    }

    fn position(&mut self) -> usize {
        self.hardware.lock().controller.position(Direction::Input) as usize
    }

    fn read(&self, offset: usize, out: &mut [u8]) {
        self.ring.copy_out(offset, out);
    }

    /// The ring is filled with [`UNWRITTEN`], the converter gets its format
    /// and the stream's tag, then the stream descriptor is set up (its
    /// position at 0) and runs.
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
        let stream_format = codec::stream_format(format.samples_per_sec, format.channels).ok_or(STATUS_NO_MATCH)?;
        self.ring.fill(0, self.ring.bytes, UNWRITTEN);
        let commands = codec::configure_input(&self.input, stream_format, INPUT_TAG);
        self.hardware.lock().start(Direction::Input, commands, &self.ring, &self.bdl, INPUT_TAG, stream_format)
    }

    /// The stream stops, then the converter leaves it.
    fn stop(&mut self) {
        let mut hardware = self.hardware.lock();
        hardware.controller.run_stream(Direction::Input, false);
        let _ = hardware.controller.command(codec::release_input(&self.input));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::tests::{FakeHda, Memory};
    use crate::output::tests::{laptop, laptop_with_headphones};
    use abi::ks::WAVE_FORMAT_PCM;

    fn stereo() -> WaveFormat {
        WaveFormat {
            format_tag: WAVE_FORMAT_PCM,
            channels: 2,
            samples_per_sec: 44100,
            avg_bytes_per_sec: 176_400,
            block_align: 4,
            bits_per_sample: 16,
        }
    }

    fn memory() -> Memory {
        Memory::new(COMMAND_BYTES + 2 * RING_BYTES)
    }

    fn rings(memory: &Memory) -> (Dma, Dma, Dma) {
        (
            memory.dma(0, COMMAND_BYTES),
            memory.dma(COMMAND_BYTES, RING_BYTES),
            memory.dma(COMMAND_BYTES + RING_BYTES, RING_BYTES),
        )
    }

    #[test]
    fn the_output_is_brought_up_then_started_and_stopped() {
        let memory = memory();
        let hda = FakeHda::new(&memory);
        let (commands, ring, input_ring) = rings(&memory);
        let (mut output, input) = bring_up(hda.clone(), commands, ring, input_ring, |_| ()).expect("brought up");
        assert_eq!((output.output().converter, output.output().pin), (2, 3), "QEMU's hda-output");
        assert!(input.is_none(), "hda-output has no input");
        hda.clear_commands();
        output.start(&stereo()).unwrap();
        let sent = hda.commands();
        // The format, then the tag, on the converter, before the stream runs.
        assert!(sent.contains(&0x0022_4011), "SET_CONVERTER_FORMAT 44.1 kHz stereo: {sent:x?}");
        assert!(sent.contains(&0x0027_0610), "SET_CHANNEL_STREAMID tag 1: {sent:x?}");
        let stream = hda.output_stream();
        assert_eq!(hda.read32(stream + 0x08), RING_BYTES as u32, "CBL");
        assert_eq!(hda.read16(stream + 0x0C) as usize, PARTS - 1, "LVI");
        assert_eq!(hda.read16(stream + 0x12), 0x4011, "FMT");
        assert_eq!(hda.read8(stream + 0x02) >> 4, 1, "the stream's tag");
        assert_eq!(hda.read8(stream) & 0x02, 0x02, "running");
        for part in 0..PARTS {
            let entry = memory.read32(OUTPUT_BDL + part * 16 + 8);
            assert_eq!(entry, (RING_BYTES / PARTS) as u32);
        }
        output.stop();
        assert_eq!(hda.read8(stream) & 0x02, 0, "stopped");
        assert_eq!(hda.commands().last(), Some(&0x0027_0600), "the converter leaves the stream");
        let mono = WaveFormat { channels: 1, block_align: 2, ..stereo() };
        output.start(&WaveFormat { samples_per_sec: 22050, ..mono }).unwrap_err();
    }

    #[test]
    fn a_stream_plays_in_the_headphones_when_they_are_plugged_in() {
        let memory = memory();
        let hda = FakeHda::new(&memory);
        hda.set_codec(laptop);
        let (commands, ring, input_ring) = rings(&memory);
        let mut seen = 0;
        let (mut output, _) = bring_up(hda.clone(), commands, ring, input_ring, |_| seen += 1).expect("brought up");
        assert_eq!((seen, output.output().pin), (1, 0x14), "the speaker");
        let (speaker_plays, headphones_play) = (0x0147_0740, 0x0217_07C0);
        for (codec, plays, silent, released) in [
            (laptop as fn(u32) -> u32, speaker_plays, 0x0217_0700, 0x0027_0600),
            (laptop_with_headphones, headphones_play, 0x0147_0700, 0x0037_0600),
        ] {
            hda.set_codec(codec);
            hda.clear_commands();
            output.start(&stereo()).unwrap();
            let sent = hda.commands();
            assert!(sent.contains(&plays) && sent.contains(&silent), "{sent:x?}");
            output.stop();
            assert_eq!(hda.commands().last(), Some(&released), "the converter that played leaves the stream");
        }
    }

    #[test]
    fn the_position_comes_from_memory_and_from_the_register_without_it() {
        let memory = memory();
        let hda = FakeHda::new(&memory);
        hda.set_duplex(true);
        let (commands, ring, input_ring) = rings(&memory);
        let (mut output, input) = bring_up(hda.clone(), commands, ring, input_ring, |_| ()).expect("brought up");
        let mut input = input.expect("a duplex codec has an input");
        output.start(&stereo()).unwrap();
        input.start(&stereo()).unwrap();
        hda.set_position(hda.output_stream(), 4096);
        hda.set_position(hda.input_stream(), 8192);
        assert_eq!((output.position(), input.position()), (4096, 8192));
        assert_eq!(hda.position_reads(), 0, "no register read: it leaves the guest");
        // Started again, the stream is at 0, not where it stopped.
        output.stop();
        hda.write32(hda.output_stream() + 0x04, 0);
        output.start(&stereo()).unwrap();
        assert_eq!(output.position(), 0);
        // A controller that never writes the buffer: its register.
        hda.without_position_buffer();
        hda.set_position(hda.output_stream(), 12288);
        assert_eq!(output.position(), 12288);
    }

    #[test]
    fn the_input_of_a_duplex_codec_runs_on_the_first_input_stream() {
        let memory = memory();
        let hda = FakeHda::new(&memory);
        hda.set_duplex(true);
        let (commands, ring, input_ring) = rings(&memory);
        let (mut output, input) = bring_up(hda.clone(), commands, ring, input_ring, |_| ()).expect("brought up");
        let mut input = input.expect("a duplex codec has an input");
        assert_eq!((input.input().converter, input.input().pin), (4, 5));
        hda.clear_commands();
        let mono = WaveFormat { channels: 1, block_align: 2, avg_bytes_per_sec: 88_200, ..stereo() };
        input.start(&mono).unwrap();
        let mut first = [0; 4];
        input.read(RING_BYTES - 4, &mut first);
        assert_eq!(first, [UNWRITTEN; 4], "the ring holds no sound before the DMA writes it");
        let sent = hda.commands();
        assert!(sent.contains(&0x0042_4010), "SET_CONVERTER_FORMAT 44.1 kHz mono on the ADC: {sent:x?}");
        assert!(sent.contains(&0x0047_0620), "SET_CHANNEL_STREAMID tag 2: {sent:x?}");
        let stream = hda.input_stream();
        assert_eq!(hda.read32(stream + 0x08), RING_BYTES as u32, "CBL");
        assert_eq!(hda.read16(stream + 0x12), 0x4010, "FMT");
        assert_eq!(hda.read8(stream + 0x02) >> 4, 2, "the stream's tag");
        assert_eq!(hda.read8(stream) & 0x02, 0x02, "running");
        for part in 0..PARTS {
            let entry = memory.read32(INPUT_BDL + part * 16);
            assert_eq!(u64::from(entry), input.ring.physical as u32 as u64 + (part * RING_BYTES / PARTS) as u64);
        }
        // The output runs beside it, on its own stream.
        output.start(&stereo()).unwrap();
        assert_eq!(hda.read8(hda.output_stream()) & 0x02, 0x02);
        hda.set_position(stream, 4096);
        assert_eq!(input.position(), 4096);
        input.stop();
        assert_eq!(hda.read8(stream) & 0x02, 0, "stopped");
        assert_eq!(hda.read8(hda.output_stream()) & 0x02, 0x02, "the output still runs");
        assert_eq!(hda.commands().last(), Some(&0x0047_0600), "the ADC leaves the stream");
    }
}
