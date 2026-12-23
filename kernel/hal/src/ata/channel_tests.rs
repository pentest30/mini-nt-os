//! The driver on a modelled channel ([`super::model`]).

extern crate std;

use super::model::{blank, written, Fault, Model};
use super::*;

#[test]
fn sectors_go_both_ways_by_blocks_and_one_by_one() {
    let model = Model::new().run(|drive| {
        assert_eq!(drive.identify(), Ok(model::DISK_SECTORS as u64));
        assert_eq!(drive.block_sectors(), 16);
        for (lba, sectors) in [(3, 1), (7, 40), (0, 256)] {
            let mut read = blank(sectors);
            assert_eq!(drive.read_sectors(lba as u64, &mut read), Ok(()));
            assert!(model::with(|model| model.sectors(lba, sectors) == &read[..]), "{sectors} sectors read");
        }
        assert_eq!(drive.write_sectors(300, &written(300, 1)), Ok(()));
        assert_eq!(drive.write_sectors(310, &written(310, 50)), Ok(()));
        assert_eq!(drive.flush(), Ok(()));
    });
    assert_eq!(model.sectors(300, 1), written(300, 1));
    assert_eq!(model.sectors(310, 50), written(310, 50));
}

/// ERR stays in the drive's status until the next command: it says how the
/// previous one ended, not that this one is refused.
#[test]
fn a_command_that_failed_does_not_refuse_the_next_ones() {
    Model::failing(Fault::Sector(20)).run(|drive| {
        drive.identify().expect("a drive");
        let failed = drive.read_sectors(20, &mut blank(1));
        assert!(matches!(failed, Err(AtaError::Transfer(TransferError { cause: Cause::Error(0x51, 0x40), .. }))));
        assert_eq!(drive.read_sectors(21, &mut blank(1)), Ok(()), "a read after a failed one");
        assert!(drive.read_sectors(20, &mut blank(1)).is_err());
        assert_eq!(drive.flush(), Ok(()), "a flush after a failed read");
    });
}

/// A port access stops a virtual processor (0.2 ms under VirtualBox through
/// Hyper-V): the 400 ns after a selection are waited for on the clock.
#[test]
fn a_command_spends_no_port_access_on_waiting() {
    let model = Model::new().run(|drive| {
        drive.identify().expect("a drive");
        model::with(|model| model.accesses = 0);
        drive.read_sectors(9, &mut blank(1)).expect("a read");
    });
    // The control register, the drive, its status, five registers; then the
    // status, the sector, the status.
    assert_eq!(model.accesses, 8 + 3);
}

/// The drive needs 400 ns to raise BSY for a command and to answer a
/// selection (ATA): its status is not read before.
#[test]
fn the_status_is_not_read_within_400_ns_of_a_selection_or_a_command() {
    let mut model = Model::new();
    model.access_ns = 10;
    let model = model.run(|drive| {
        drive.identify().expect("a drive");
        drive.read_sectors(9, &mut blank(3)).expect("a read");
        drive.write_sectors(9, &written(9, 1)).expect("a write");
        drive.flush().expect("a flush");
    });
    assert!(model.soonest_status_ns >= 400, "a status read after {} ns", model.soonest_status_ns);
}

/// Without a TSC, the clock moves by milliseconds, or not at all with
/// interrupts masked: reads of the status make the 400 ns.
#[test]
fn without_a_tsc_the_status_reads_make_the_wait() {
    let mut model = Model::new();
    model.coarse_clock = true;
    let model = model.run(|drive| {
        drive.identify().expect("a drive");
        model::with(|model| model.accesses = 0);
        assert_eq!(drive.read_sectors(9, &mut blank(1)), Ok(()));
    });
    assert_eq!(model.accesses, 8 + 3 + 2 * 4);
}
