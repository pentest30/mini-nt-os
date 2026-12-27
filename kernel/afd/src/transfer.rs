//! What a send and a receive have in common, whatever the socket: the buffers of
//! the call, and its wait.
//!
//! What a control names in its caller's memory is read, or probed, before the
//! lock is taken: a page fault may wait. What a receive writes there goes with
//! the end of its request ([`Completed::writes`]).

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::afd::{TransferInfo, WsaBuffer};
use abi::ntstatus::{NtStatus, STATUS_CANT_WAIT, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER};
use io_manager::device_file::Control;
use io_manager::request::{Completed, Io, Request, UserWrite};

use crate::endpoint::{Endpoint, Waiting, Work};

/// The most requests that wait on a socket: each keeps its data in the kernel.
const WAITING: usize = 1024;
/// The most buffers of one call.
const BUFFERS: u32 = 1024;
/// The most that one receive takes: past the longest datagram there can be.
const LARGEST_RECEIVE: usize = 64 * 1024;

/// The buffers of a call, read from its caller.
pub(crate) fn buffers(control: &Control, info: &TransferInfo) -> Result<Vec<WsaBuffer>, NtStatus> {
    if info.buffers > BUFFERS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = control.user.read(info.array, info.buffers as usize * WsaBuffer::BYTES)?;
    Ok(WsaBuffer::all(&bytes).collect())
}

/// The bytes of all the buffers.
pub(crate) fn total(buffers: &[WsaBuffer]) -> usize {
    buffers.iter().fold(0, |sum, buffer| sum.saturating_add(buffer.length as usize))
}

/// The buffers of a receive, no longer than it can take, once it is sure that
/// they can be written.
pub(crate) fn buffers_to_fill(control: &Control, info: &TransferInfo) -> Result<Vec<WsaBuffer>, NtStatus> {
    let mut buffers = buffers(control, info)?;
    let mut room = LARGEST_RECEIVE;
    for buffer in &mut buffers {
        buffer.length = buffer.length.min(room as u32);
        room -= buffer.length as usize;
        control.user.probe(buffer.address, buffer.length as usize)?;
    }
    Ok(buffers)
}

/// `data` spread over the buffers, and what did not fit.
pub(crate) fn spread<'a>(buffers: &[WsaBuffer], data: &'a [u8]) -> (Vec<UserWrite>, &'a [u8]) {
    let mut rest = data;
    let mut writes = Vec::new();
    for buffer in buffers {
        let (bytes, after) = rest.split_at(rest.len().min(buffer.length as usize));
        if !bytes.is_empty() {
            writes.push(UserWrite { address: buffer.address, bytes: bytes.into() });
        }
        rest = after;
    }
    (writes, rest)
}

/// Whether no more request can wait on `endpoint`.
pub(crate) fn is_full(endpoint: &Endpoint) -> bool {
    endpoint.waiting.len() >= WAITING
}

/// What a call does that can wait: its end, or its place among those that wait.
pub(crate) fn end_or_wait(
    endpoint: &mut Endpoint,
    end: Option<Completed>,
    immediate: bool,
    request: &Arc<Request>,
    work: Work,
) -> Result<Io, NtStatus> {
    match end {
        // An error found at once is the call's own.
        Some(completed) if completed.status.0 >> 30 == 3 => Err(completed.status),
        Some(completed) => Ok(Io::Done(completed)),
        None if immediate => Err(STATUS_CANT_WAIT),
        None if is_full(endpoint) => Err(STATUS_INSUFFICIENT_RESOURCES),
        None => {
            endpoint.waiting.push_back(Waiting { request: request.clone(), work });
            Ok(Io::Pending)
        }
    }
}
