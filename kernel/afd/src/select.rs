//! Who waits for something to happen to sockets: `select`
//! (IOCTL_AFD_SELECT), and `WSAEventSelect` with `WSAEnumNetworkEvents`
//! (IOCTL_AFD_EVENT_SELECT, IOCTL_AFD_ENUM_NETWORK_EVENTS).
//!
//! What can be done with a socket now is its level ([`Endpoint::ready`],
//! `AFD_EVENT_*`), looked at after each change, under the lock
//! ([`State::watch`]).
//!
//! - A `select` names its sockets by their handles, whose files are found before
//!   the lock is taken: the last reference to a file closes it, which takes the
//!   lock. It ends with the level of each, once one has something, or at its
//!   time. A socket that closes ends it, cancelled: `msafd`, which does not know
//!   the socket any more, says WSAENOTSOCK.
//! - A `WSAEventSelect` leaves an event with one socket. As on XP, what comes is
//!   recorded once, and the event set; `WSAEnumNetworkEvents` resets the event and
//!   takes the record. Each does its two halves under the lock: an event set
//!   later would wake the program for a record already taken. It is recorded
//!   again only after the program did what it calls for: a receive for FD_READ, a
//!   send without room for FD_WRITE.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use abi::afd::*;
use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_TIMEOUT,
};
use io_manager::device_file::{Control, UserEvent};
use io_manager::request::{Completed, Deferred, Io, Request, UserWrite};
use ke::dispatcher::IO_NETWORK_INCREMENT;

use crate::endpoint::{done, Endpoint, EndpointFile};
use crate::sockets::State;

/// The sockets of a call at most (`msafd` gives 64).
const SOCKETS: usize = 1024;
/// Those of all the calls that wait: they are in the kernel's memory.
const WATCHED: usize = 16 * 1024;

/// A socket of a `select`.
struct Watched {
    /// Its file.
    id: u64,
    handle: u32,
    /// What it is watched for.
    events: u32,
}

/// A `select`.
pub(crate) struct Poll {
    /// The file it is asked on.
    file: u64,
    request: Arc<Request>,
    info: PollInfo,
    sockets: Vec<Watched>,
    /// When it ends with nothing, in 100 ns; `None`: never.
    end: Option<u64>,
}

impl Poll {
    fn watches(&self, id: u64) -> bool {
        self.sockets.iter().any(|socket| socket.id == id)
    }

    /// Its end, with what `came` says of each socket.
    fn completed(&self, status: NtStatus, came: impl Fn(&Watched) -> u32) -> Completed {
        let mut bytes = self.info.to_bytes().to_vec();
        for socket in &self.sockets {
            let answer = PollHandle { handle: socket.handle, events: came(socket), status: 0 };
            bytes.extend(answer.to_bytes());
        }
        Completed::new(status, bytes.len() as u32, bytes)
    }

    /// Its end, if something came to one of its sockets, or if its time is over.
    fn look(&self, now: u64, level: impl Fn(u64) -> u32) -> Option<Completed> {
        let came = |socket: &Watched| socket.events & level(socket.id);
        if self.sockets.iter().any(|socket| came(socket) != 0) {
            return Some(self.completed(STATUS_SUCCESS, came));
        }
        self.end.is_some_and(|end| end <= now).then(|| self.completed(STATUS_TIMEOUT, |_| 0))
    }

    fn cancelled(&self) -> Completed {
        self.completed(STATUS_CANCELLED, |_| 0)
    }
}

/// A `WSAEventSelect`.
pub(crate) struct Selection {
    event: Arc<dyn UserEvent>,
    /// What it asks for.
    asked: u32,
    /// What would be recorded if it came.
    armed: u32,
    /// What came since the last `WSAEnumNetworkEvents`.
    recorded: u32,
}

impl Selection {
    /// Records what `level` has; whether there is something new.
    fn record(&mut self, level: u32) -> bool {
        let new = level & self.asked & self.armed;
        self.armed &= !new;
        self.recorded |= new;
        new != 0
    }

    /// The program did what `events` call for: they are recorded again.
    pub(crate) fn rearm(&mut self, events: u32) {
        self.armed |= events;
    }
}

impl State {
    /// Looks at the sockets that someone watches: ends the `select`s that can, and
    /// sets the events. When the next `select` ends by itself.
    pub(crate) fn watch(&mut self, clock: fn() -> u64, deferred: &mut Deferred) -> Option<u64> {
        for endpoint in self.endpoints.values_mut().filter(|endpoint| endpoint.selection.is_some()) {
            let level = endpoint.ready(&self.stack);
            if let Some(selection) = &mut endpoint.selection {
                if selection.record(level) {
                    selection.event.set(IO_NETWORK_INCREMENT);
                }
            }
        }
        if self.polls.is_empty() {
            return None;
        }
        // Each socket once, however many wait for it.
        self.looks = self.looks.wrapping_add(1);
        for socket in self.polls.iter().flat_map(|poll| &poll.sockets) {
            match self.endpoints.get_mut(&socket.id) {
                Some(endpoint) if endpoint.looked != self.looks => {
                    endpoint.looked = self.looks;
                    endpoint.level = endpoint.ready(&self.stack);
                }
                _ => {}
            }
        }
        let now = clock();
        let mut waiting = VecDeque::new();
        for poll in core::mem::take(&mut self.polls) {
            if poll.request.abandoned() {
                deferred.drop_later(poll.request);
                continue;
            }
            match poll.look(now, |id| self.endpoints.get(&id).map_or(0, |endpoint| endpoint.level)) {
                Some(completed) => deferred.finish(poll.request, completed),
                None => waiting.push_back(poll),
            }
        }
        self.polls = waiting;
        self.polls.iter().filter_map(|poll| poll.end).min()
    }

    /// Ends, cancelled, the `select`s that `over` chooses.
    fn cancel_polls(&mut self, deferred: &mut Deferred, over: impl Fn(&Poll) -> bool) {
        for poll in core::mem::take(&mut self.polls) {
            if over(&poll) {
                let completed = poll.cancelled();
                deferred.finish(poll.request, completed);
            } else {
                self.polls.push_back(poll);
            }
        }
    }

    /// The file `id` closes.
    pub(crate) fn end_polls_of(&mut self, id: u64, deferred: &mut Deferred) {
        self.cancel_polls(deferred, |poll| poll.file == id || poll.watches(id));
    }

    /// The thread `thread` cancels what it asked on the file `id`.
    pub(crate) fn cancel_polls_of(&mut self, id: u64, thread: u32, deferred: &mut Deferred) {
        self.cancel_polls(deferred, |poll| poll.file == id && poll.request.requester().thread_id() == thread);
    }
}

impl Endpoint {
    /// What can be done with it now (`AFD_EVENT_*`). There is room to send if the
    /// longest datagram has: a program that sends after a `select` is not told
    /// each time that it would block.
    fn ready(&self, stack: &net::Stack) -> u32 {
        if !self.is_udp() {
            return 0;
        }
        let bound = self.bound.as_ref();
        let sends_wait = self.waiting.iter().any(|waiting| waiting.is_send());
        let room =
            bound.is_none_or(|bound| stack.has_room_udp(&bound.port, net::DATAGRAM_BYTES, self.send_window as usize));
        let mut level = 0;
        if !self.receive_closed && bound.is_some_and(|bound| stack.is_readable_udp(&bound.port)) {
            level |= AFD_EVENT_RECEIVE;
        }
        if room && !sends_wait && !self.send_closed {
            level |= AFD_EVENT_SEND;
        }
        level
    }
}

impl EndpointFile {
    /// AfdSelect, on any file of AFD: it names the sockets.
    pub(crate) fn select(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        let (info, handles) = PollInfo::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        if info.count == 0 || info.count as usize > SOCKETS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut sockets = Vec::with_capacity(info.count as usize);
        for PollHandle { handle, events, .. } in handles {
            let file = control.user.device_file(handle)?;
            let file: &dyn Any = file.control();
            let id = file.downcast_ref::<EndpointFile>().ok_or(STATUS_INVALID_HANDLE)?.id;
            sockets.push(Watched { id, handle, events });
        }
        let mut poll = Poll { file: self.id, request: request.clone(), info, sockets, end: None };
        if control.output.len() < poll.cancelled().data.len() {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let mut timed = false;
        let io = self.sockets.with(|state, deferred| {
            // Closed since by another thread.
            if poll.sockets.iter().any(|socket| !state.endpoints.contains_key(&socket.id)) {
                return Err(STATUS_INVALID_HANDLE);
            }
            let now = self.sockets.now();
            // A positive one is an absolute time: `msafd` gives only `i64::MAX`.
            poll.end = (info.timeout <= 0).then(|| now.saturating_add(info.timeout.unsigned_abs()));
            if info.exclusive != 0 {
                state.cancel_polls(deferred, |other| {
                    other.info.exclusive != 0 && other.sockets.iter().any(|socket| poll.watches(socket.id))
                });
            }
            let level = |id| state.endpoints.get(&id).map_or(0, |endpoint| endpoint.ready(&state.stack));
            if let Some(completed) = poll.look(now, level) {
                return Ok(Io::Done(completed));
            }
            let watched: usize = state.polls.iter().map(|poll| poll.sockets.len()).sum();
            if watched + poll.sockets.len() > WATCHED {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            timed = poll.end.is_some();
            state.polls.push_back(poll);
            Ok(Io::Pending)
        })?;
        if timed {
            // The thread of the network ends it: it sleeps till a later time.
            self.sockets.wake();
        }
        Ok(io)
    }

    /// AfdEventSelect: another one, or none, takes the place of the last.
    pub(crate) fn event_select(&self, control: &Control) -> Result<Completed, NtStatus> {
        let EventSelect { event, events } = EventSelect::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let selection = if event == 0 || events == 0 {
            None
        } else {
            Some(Selection { event: control.user.event(event)?, asked: events, armed: u32::MAX, recorded: 0 })
        };
        let before = self.with(|endpoint, _| Ok(core::mem::replace(&mut endpoint.selection, selection)))?;
        drop(before);
        Ok(done())
    }

    /// AfdEnumEvents: what came, given once. The answer goes where the question
    /// was.
    pub(crate) fn network_events(&self, control: &Control) -> Result<Completed, NtStatus> {
        let event = NetworkEvents::event_to_reset(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let to_reset = if event == 0 { None } else { Some(control.user.event(event)?) };
        let events = self.with(|endpoint, _| {
            if let Some(event) = &to_reset {
                event.reset();
            }
            Ok(endpoint.selection.as_mut().map_or(0, |selection| core::mem::take(&mut selection.recorded)))
        })?;
        let answer = NetworkEvents { event, events, status: [0; 10] };
        let write = UserWrite { address: control.input_address, bytes: answer.to_bytes().into() };
        Ok(Completed { writes: Vec::from([write]), ..done() })
    }
}
