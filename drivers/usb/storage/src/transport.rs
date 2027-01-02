//! « Bulk only »: a command goes in a wrapper of 31 bytes, its data in the transfers
//! that follow, and the device ends with a status of 13 bytes that carries the number
//! of the command.

use crate::{Failure, Pipe, Stop};

const COMMAND_BYTES: usize = 31;
const STATUS_BYTES: usize = 13;
const COMMAND: [u8; 4] = *b"USBC";
const STATUS: [u8; 4] = *b"USBS";
/// The flag of a command whose data comes from the device.
const COMES: u8 = 0x80;
/// The status of a command that the device could do.
const PASSED: u8 = 0;
const FAILED: u8 = 1;

/// The data of a command.
pub enum Data<'a> {
    None,
    /// It comes from the device.
    In(&'a mut [u8]),
    /// It goes to the device.
    Out(&'a [u8]),
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Done; how many bytes of the data went or came.
    Done(usize),
    /// The device could not: it says why when it is asked (REQUEST SENSE).
    Failed,
}

/// Gives the command `command`, of 16 bytes at most, the `tag`th, and its data.
///
/// # Errors
/// The device lost the thread of it, and has been reset: the command may have been
/// done or not.
///
/// # IRQL
/// PASSIVE_LEVEL. Waits.
pub fn run(pipe: &mut impl Pipe, tag: u32, command: &[u8], data: Data<'_>) -> Result<End, Failure> {
    exchange(pipe, tag, command, data).map_err(|failure| match pipe.recover() {
        Ok(()) => failure,
        Err(worse) => worse,
    })
}

fn exchange(pipe: &mut impl Pipe, tag: u32, command: &[u8], data: Data<'_>) -> Result<End, Failure> {
    let (length, flags) = match &data {
        Data::None => (0, 0),
        Data::In(data) => (data.len(), COMES),
        Data::Out(data) => (data.len(), 0),
    };
    let mut wrapper = [0; COMMAND_BYTES];
    wrapper[..4].copy_from_slice(&COMMAND);
    wrapper[4..8].copy_from_slice(&tag.to_le_bytes());
    wrapper[8..12].copy_from_slice(&(length as u32).to_le_bytes());
    wrapper[12] = flags;
    wrapper[14] = command.len() as u8;
    wrapper[15..15 + command.len()].copy_from_slice(command);
    pipe.give(&wrapper).map_err(|_| "it does not take a command")?;

    // A device that refuses the data still gives a status.
    let moved = match data {
        Data::None => 0,
        Data::In(data) => match pipe.take(data) {
            Ok(came) => came,
            Err(Stop::Refused) => 0,
            Err(Stop::Lost) => return Err("its data does not come"),
        },
        Data::Out(data) => match pipe.give(data) {
            Ok(()) => data.len(),
            Err(Stop::Refused) => 0,
            Err(Stop::Lost) => return Err("it does not take its data"),
        },
    };
    let mut status = [0; STATUS_BYTES];
    let came = match pipe.take(&mut status) {
        // Refused once, it is there the second time (figure 2).
        Err(Stop::Refused) => pipe.take(&mut status),
        came => came,
    };
    if came != Ok(STATUS_BYTES) || status[..4] != STATUS || status[4..8] != tag.to_le_bytes() {
        return Err("its status makes no sense");
    }
    let left = u32::from_le_bytes([status[8], status[9], status[10], status[11]]) as usize;
    match status[12] {
        PASSED => Ok(End::Done(moved.min(length.saturating_sub(left)))),
        FAILED => Ok(End::Failed),
        _ => Err("it lost the thread of a command"),
    }
}
