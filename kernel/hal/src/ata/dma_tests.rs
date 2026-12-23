//! DMA transfers on a modelled channel and its bus master ([`super::model`]):
//! the mode of a drive, the transfers, and the return to PIO.

extern crate std;

use std::vec::Vec;

use super::model::{blank, bus_status, written, Fault, Machine, Model, DISK_SECTORS};
use super::*;

const FAILED: Mode = Mode::Pio(PioReason::Failed);

/// The command bytes that the drive accepted, without IDENTIFY and SET
/// MULTIPLE MODE.
fn data_commands(model: &Model) -> Vec<u8> {
    let data = |command: &u8| ![COMMAND_IDENTIFY, COMMAND_SET_MULTIPLE_MODE].contains(command);
    model.commands.iter().map(|&(command, ..)| command).filter(data).collect()
}

/// A drive identified, in `mode`.
fn identified(drive: AtaDrive, mode: Mode) {
    assert_eq!(drive.identify(), Ok(DISK_SECTORS as u64));
    assert_eq!(drive.mode(), mode);
}

/// Reads `sectors` sectors at `lba`, and checks them.
fn read(drive: AtaDrive, lba: usize, sectors: usize) {
    let mut read = blank(sectors);
    assert_eq!(drive.read_sectors(lba as u64, &mut read), Ok(()));
    assert!(model::with(|model| model.sectors(lba, sectors) == &read[..]), "{sectors} sectors read at {lba}");
}

/// Writes `sectors` sectors at `lba`, and checks them and their neighbours.
fn write(drive: AtaDrive, lba: usize, sectors: usize) {
    let mut disk = model::with(|model| model.disk.clone());
    let data = written(lba, sectors);
    assert_eq!(drive.write_sectors(lba as u64, &data), Ok(()));
    disk[lba * SECTOR..][..data.len()].copy_from_slice(&data);
    assert!(model::with(|model| model.disk == disk), "{sectors} sectors written at {lba}");
}

#[test]
fn sectors_go_both_ways_by_dma() {
    // The buffer in two regions of 64 KiB, or across them in three.
    for (machine, buffer, whole) in [
        (Machine::Qemu, 0x0060_0000, 2),
        (Machine::VirtualBox, 0x0060_0000, 2),
        (Machine::Qemu, 0x0060_F000, 3),
        (Machine::VirtualBox, 0x0060_F000, 3),
    ] {
        let model = Model::with_dma_at(machine, buffer).run(|drive| {
            identified(drive, Mode::Dma);
            for (lba, sectors) in [(3, 1), (7, 40), (599, 1)] {
                read(drive, lba, sectors);
                write(drive, lba, sectors);
            }
            model::with(|model| model.descriptors = 0);
            read(drive, 0, 256);
            assert_eq!(model::with(|model| model.descriptors), whole, "the regions of 128 KiB at {buffer:#x}");
            write(drive, 300, 256);
            assert_eq!(drive.flush(), Ok(()));
        });
        let (read, write) = (COMMAND_READ_DMA, COMMAND_WRITE_DMA);
        assert_eq!(data_commands(&model), [read, write, read, write, read, write, read, write, COMMAND_FLUSH_CACHE]);
        assert_eq!(bus_status(&model), 0x60, "no error, not active, the drives' bits kept");
        assert_eq!(model.resets, 0);
    }
}

/// What DMA is for: a transfer of 128 KiB takes the accesses of a sector, and
/// one more look at the transfer. By blocks of 16 sectors it takes 41.
#[test]
fn a_dma_transfer_takes_as_many_port_accesses_whatever_its_size() {
    let accesses = |sectors: usize| {
        let model = Model::with_dma(Machine::Qemu).run(|drive| {
            identified(drive, Mode::Dma);
            model::with(|model| model.accesses = 0);
            drive.read_sectors(0, &mut blank(sectors)).expect("a read");
        });
        model.accesses
    };
    // Eight for the command (its test); the table, the direction, the status
    // to clear, the start, the stop; two for each look.
    assert_eq!(accesses(1), 8 + 5 + 2);
    assert_eq!(accesses(128), 8 + 5 + 2, "64 KiB, a region");
    assert_eq!(accesses(256), 8 + 5 + 2 * 2, "128 KiB, two regions");
}

#[test]
fn the_mode_follows_the_bus_master_and_the_identity() {
    let mut words = [0u16; 256];
    let choose = |words: &[u16; 256]| Mode::choose(true, words);
    assert_eq!(choose(&words), Mode::Pio(PioReason::NotOffered), "no DMA");
    words[49] = 1 << 8;
    assert_eq!(choose(&words), Mode::Pio(PioReason::NotOffered), "DMA, no mode selected");
    words[63] = 0x0407;
    assert_eq!(choose(&words), Mode::Dma, "multiword DMA mode 2 selected");
    assert_eq!(Mode::choose(false, &words), Mode::Pio(PioReason::NoBusMaster));
    words[63] = 0x0007;
    words[88] = 0x203F;
    assert_eq!(choose(&words), Mode::Pio(PioReason::NotOffered), "word 88 is not valid without bit 2 of word 53");
    words[53] = 1 << 2;
    assert_eq!(choose(&words), Mode::Dma, "Ultra DMA mode 5 selected");
    words[88] = 0x003F;
    assert_eq!(choose(&words), Mode::Pio(PioReason::NotOffered), "Ultra DMA modes, none selected");
    words[88] = 0x203F;
    words[49] = 0;
    assert_eq!(choose(&words), Mode::Pio(PioReason::NotOffered), "a mode selected, no DMA");
}

#[test]
fn a_drive_without_dma_is_driven_by_pio() {
    let no_master = Model::new().run(|drive| {
        assert_eq!(drive.mode(), Mode::Pio(PioReason::NotIdentified));
        identified(drive, Mode::Pio(PioReason::NoBusMaster));
        read(drive, 5, 40);
    });
    assert_eq!(data_commands(&no_master), [COMMAND_READ_MULTIPLE]);
    let mut model = Model::with_dma(Machine::Qemu);
    model.identity[49] = 0x0200;
    let not_offered = model.run(|drive| {
        identified(drive, Mode::Pio(PioReason::NotOffered));
        write(drive, 5, 40);
    });
    assert_eq!(data_commands(&not_offered), [COMMAND_WRITE_MULTIPLE]);
}

/// A transfer that the bus master cannot make: the drive is left waiting for
/// it, and ignores every command until a reset. The same sectors then go by
/// PIO, and all the next ones, whatever the drive says of itself. An error of
/// the bus master is seen at once; without one, the wait lasts ten seconds.
#[test]
fn a_dma_that_fails_or_never_ends_is_redone_by_pio_after_a_reset() {
    for (fault, seconds) in [(Fault::Memory, 0), (Fault::Stuck, 10)] {
        for reads in [true, false] {
            let model = Model::failing_dma(fault).run(|drive| {
                identified(drive, Mode::Dma);
                let go = if reads { read } else { write };
                go(drive, 30, 40);
                assert_eq!(drive.mode(), FAILED);
                go(drive, 90, 40);
                identified(drive, FAILED);
                go(drive, 200, 1);
            });
            let expected = if reads {
                [COMMAND_READ_DMA, COMMAND_READ_MULTIPLE, COMMAND_READ_MULTIPLE, COMMAND_READ_SECTORS]
            } else {
                [COMMAND_WRITE_DMA, COMMAND_WRITE_MULTIPLE, COMMAND_WRITE_MULTIPLE, COMMAND_WRITE_SECTORS]
            };
            assert_eq!(data_commands(&model), expected, "{fault:?}");
            assert_eq!(model.resets, 1, "{fault:?}");
            assert_eq!(model.time / 1_000_000_000, seconds, "{fault:?}");
            assert_eq!(bus_status(&model) & 1, 0, "{fault:?}: the bus master stopped");
        }
    }
}

/// An error that only DMA has (a CRC on the cable): the drive has ended its
/// command, no reset.
#[test]
fn an_error_that_pio_does_not_have_ends_dma() {
    for active_after_error in [false, true] {
        let mut model = Model::failing_dma(Fault::Cable);
        model.active_after_error = active_after_error;
        let model = model.run(|drive| {
            identified(drive, Mode::Dma);
            write(drive, 30, 40);
            assert_eq!(drive.mode(), FAILED);
            read(drive, 30, 40);
        });
        assert_eq!(data_commands(&model), [COMMAND_WRITE_DMA, COMMAND_WRITE_MULTIPLE, COMMAND_READ_MULTIPLE]);
        assert_eq!(model.resets, 0);
    }
}

/// A bad sector fails both ways: PIO says where, and DMA goes on for the
/// others.
#[test]
fn a_bad_sector_is_told_by_pio_and_keeps_dma() {
    for machine in [Machine::Qemu, Machine::VirtualBox] {
        let mut model = Model::with_dma(machine);
        model.fault = Fault::Sector(150);
        let model = model.run(|drive| {
            identified(drive, Mode::Dma);
            let Err(AtaError::Transfer(error)) = drive.read_sectors(10, &mut blank(200)) else {
                panic!("a bad sector read");
            };
            assert_eq!(error.issued, Issued { command: COMMAND_READ_MULTIPLE, lba: 10, sectors: 200 });
            assert_eq!((error.cause, error.drive_lba), (Cause::Error(0x51, 0x40), 150));
            assert_eq!(error.done, 128, "the block of sector 140");
            assert_eq!(error.previous, Some(Issued { command: COMMAND_READ_DMA, lba: 10, sectors: 200 }));
            assert_eq!(error.reading(), Reading::DriveError);
            assert_eq!(drive.mode(), Mode::Dma);
            let Err(AtaError::Transfer(error)) = drive.write_sectors(10, &written(10, 200)) else {
                panic!("a bad sector written");
            };
            assert_eq!((error.cause, error.drive_lba), (Cause::Error(0x51, 0x10), 150));
            assert_eq!(drive.mode(), Mode::Dma);
            read(drive, 151, 200);
            write(drive, 151, 200);
        });
        assert_eq!(model.resets, 0, "the drive ended its commands");
        assert_eq!(data_commands(&model)[4..], [COMMAND_READ_DMA, COMMAND_WRITE_DMA]);
    }
}

/// A request that no command takes reaches neither the drive nor the buffer.
#[test]
fn a_request_out_of_range_is_refused_before_the_transfer() {
    let model = Model::with_dma(Machine::Qemu).run(|drive| {
        identified(drive, Mode::Dma);
        model::with(|model| model.accesses = 0);
        assert_eq!(drive.read_sectors(0, &mut blank(257)), Err(AtaError::OutOfRange));
        assert_eq!(drive.write_sectors(0, &blank(257)), Err(AtaError::OutOfRange));
        assert_eq!(drive.read_sectors((1 << 28) - 1, &mut blank(2)), Err(AtaError::OutOfRange));
        assert_eq!(drive.write_sectors(0, &[0; 100]), Err(AtaError::OutOfRange));
        assert_eq!(drive.read_sectors(0, &mut []), Err(AtaError::OutOfRange));
        assert_eq!(drive.mode(), Mode::Dma);
    });
    assert_eq!(model.accesses, 0);
}

/// A drive busy before the command: no transfer has started, nothing is said
/// of DMA.
#[test]
fn a_drive_that_stays_busy_before_a_command_keeps_dma() {
    Model::failing_dma(Fault::Busy).run(|drive| {
        identified(drive, Mode::Dma);
        assert_eq!(drive.flush(), Err(AtaError::Timeout(0xD0)));
        assert_eq!(drive.read_sectors(0, &mut blank(1)), Err(AtaError::Timeout(0xD0)));
        assert_eq!(drive.mode(), Mode::Dma);
    });
}

#[test]
fn a_mode_and_a_dma_failure_say_themselves() {
    assert_eq!(std::format!("{}", Mode::Dma), "DMA");
    assert_eq!(std::format!("{}", Mode::Pio(PioReason::NoBusMaster)), "PIO (no bus master IDE)");
    assert_eq!(std::format!("{FAILED}"), "PIO (a DMA transfer failed)");
    let failure = |fault| DmaFailure { issued: Issued { command: COMMAND_WRITE_DMA, lba: 7, sectors: 128 }, fault };
    assert_eq!(
        std::format!("{}", failure(DmaFault::Drive(0x51, 0x84))),
        "WRITE DMA at LBA 7, 128 sectors: device error (status 0x51, error 0x84)"
    );
    assert_eq!(
        std::format!("{}", failure(DmaFault::Bus { controller: 0x62, drive: 0x58 })),
        "WRITE DMA at LBA 7, 128 sectors: bus master error (controller 0x62, drive 0x58)"
    );
    assert_eq!(
        std::format!("{}", failure(DmaFault::Timeout { controller: 0x61, drive: 0x58 })),
        "WRITE DMA at LBA 7, 128 sectors: timeout (controller 0x61, drive 0x58)"
    );
}
