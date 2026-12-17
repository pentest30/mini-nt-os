//! The output of a controller: its first codec's output (a converter and
//! its pin), and the first output stream that reads the ring by DMA. This is
//! the [`Ring`] that a pin's stream plays into.
//!
//! What QEMU's `intel-hda` and `hda-output` require (`docs/compat/m8-son.md`):
//! the converter's format is set only while its stream is stopped (set
//! while it runs, the DMA stops for good), the converter's stream tag
//! matches the stream descriptor's, and the buffer descriptor list has
//! entries of at least 8 KiB that add up to the ring's length.

use abi::ks::WaveFormat;
use abi::ntstatus::{NtStatus, STATUS_IO_DEVICE_ERROR, STATUS_NO_MATCH};

use crate::codec::{self, CodecError, Output};
use crate::controller::{Controller, ControllerError, Dma, Registers, BDL_ENTRY_BYTES, CORB_BYTES, RIRB_BYTES};
use crate::stream::Ring;

/// The ring: 128 KiB, 743 ms at 44.1 kHz in 16-bit stereo. The sound thread
/// must pass within that time, or the reader laps it unseen.
pub const RING_BYTES: usize = 128 * 1024;
/// Its buffer descriptors: four of 32 KiB.
const PARTS: usize = 4;
/// The tag of the output stream (1 to 15), given to the converter.
const STREAM_TAG: u8 = 1;
/// The memory of the command rings and of the descriptor list: the CORB,
/// the RIRB after it, then the list (each 128-byte aligned).
pub const COMMAND_BYTES: usize = CORB_BYTES + RIRB_BYTES + PARTS * BDL_ENTRY_BYTES;

/// The controller, its output, and the ring it reads.
pub struct HdaOutput<R: Registers> {
    controller: Controller<R>,
    output: Output,
    ring: Dma,
    bdl: Dma,
}

impl<R: Registers> HdaOutput<R> {
    /// Resets the controller, starts its command rings in `commands`
    /// ([`COMMAND_BYTES`], 128-byte aligned), and finds the first output
    /// among its codecs; `ring` is [`RING_BYTES`] long.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn bring_up(registers: R, commands: Dma, ring: Dma) -> Result<Self, ControllerError> {
        assert!(commands.bytes >= COMMAND_BYTES && ring.bytes == RING_BYTES);
        let corb = commands.slice(0, CORB_BYTES);
        let rirb = commands.slice(CORB_BYTES, RIRB_BYTES);
        let bdl = commands.slice(CORB_BYTES + RIRB_BYTES, PARTS * BDL_ENTRY_BYTES);
        let mut controller = Controller::start(registers, corb, rirb)?;
        let codecs: alloc::vec::Vec<u8> = controller.codecs().collect();
        let mut error = ControllerError::Codec(CodecError::NoOutput);
        for address in codecs {
            match codec::find_output(&mut controller, address) {
                Ok(output) => return Ok(Self { controller, output, ring, bdl }),
                Err(found) => error = ControllerError::Codec(found),
            }
        }
        Err(error)
    }

    /// The output found.
    pub fn output(&self) -> &Output {
        &self.output
    }
}

impl<R: Registers> Ring for HdaOutput<R> {
    fn bytes(&self) -> usize {
        self.ring.bytes
    }

    fn position(&mut self) -> usize {
        self.controller.output_position() as usize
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
        for command in codec::configure(&self.output, stream_format, STREAM_TAG) {
            self.controller.command(command).map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        }
        self.controller
            .setup_output(&self.ring, &self.bdl, PARTS, STREAM_TAG, stream_format)
            .map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        self.controller.run_output(true);
        Ok(())
    }

    /// The stream stops, then the converter leaves it.
    fn stop(&mut self) {
        self.controller.run_output(false);
        let _ = self.controller.command(codec::release(&self.output));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::tests::{FakeHda, Memory};
    use abi::ks::WAVE_FORMAT_PCM;

    #[test]
    fn the_output_is_brought_up_then_started_and_stopped() {
        let memory = Memory::new(COMMAND_BYTES + RING_BYTES);
        let hda = FakeHda::new(&memory);
        let commands = memory.dma(0, COMMAND_BYTES);
        let ring = memory.dma(COMMAND_BYTES, RING_BYTES);
        let mut output = HdaOutput::bring_up(hda.clone(), commands, ring).expect("brought up");
        assert_eq!((output.output().converter, output.output().pin), (2, 3), "QEMU's hda-output");
        let stereo = WaveFormat {
            format_tag: WAVE_FORMAT_PCM,
            channels: 2,
            samples_per_sec: 44100,
            avg_bytes_per_sec: 176_400,
            block_align: 4,
            bits_per_sample: 16,
        };
        hda.clear_commands();
        output.start(&stereo).unwrap();
        let sent = hda.commands();
        // The format, then the tag, on the converter, before the stream runs.
        assert!(sent.contains(&0x0022_4011), "SET_CONVERTER_FORMAT 44.1 kHz stereo: {sent:x?}");
        assert!(sent.contains(&0x0027_0610), "SET_CHANNEL_STREAMID tag 1: {sent:x?}");
        let stream = hda.output_stream();
        assert_eq!(hda.read32(stream + 0x08), RING_BYTES as u32, "CBL");
        assert_eq!(hda.read16(stream + 0x0C), 3, "LVI");
        assert_eq!(hda.read16(stream + 0x12), 0x4011, "FMT");
        assert_eq!(hda.read8(stream + 0x02) >> 4, 1, "the stream's tag");
        assert_eq!(hda.read8(stream) & 0x02, 0x02, "running");
        for part in 0..PARTS {
            let entry = memory.read32(CORB_BYTES + RIRB_BYTES + part * 16 + 8);
            assert_eq!(entry, (RING_BYTES / PARTS) as u32);
        }
        output.stop();
        assert_eq!(hda.read8(stream) & 0x02, 0, "stopped");
        assert_eq!(hda.commands().last(), Some(&0x0027_0600), "the converter leaves the stream");
        let mono = WaveFormat { channels: 1, block_align: 2, ..stereo };
        output.start(&WaveFormat { samples_per_sec: 22050, ..mono }).unwrap_err();
    }
}
