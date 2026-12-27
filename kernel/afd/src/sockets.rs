//! The sockets of all the programs, and the stack that serves them, under one
//! lock.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{NtStatus, STATUS_CANCELLED, STATUS_INVALID_PARAMETER};
use io_manager::request::Deferred;
use ke::dispatcher::IO_NETWORK_INCREMENT;
use ke::KGuardedMutex;
use net::{Next, Stack};

use crate::endpoint::{Endpoint, Waiting};
use crate::select::Poll;
use crate::stream::Sending;

pub struct Sockets {
    state: KGuardedMutex<State>,
    /// The time, in 100 ns, that never goes back.
    clock: fn() -> u64,
    /// Wakes the thread that calls [`Sockets::poll`].
    wake: fn(),
    /// What the sends of TCP keep in the kernel.
    pub(crate) sending: Sending,
}

pub(crate) struct State {
    pub(crate) stack: Stack,
    /// The files of AFD, by their identifier.
    pub(crate) endpoints: BTreeMap<u64, Endpoint>,
    /// The `select`s that wait.
    pub(crate) polls: VecDeque<Poll>,
    /// How often their sockets were looked at.
    pub(crate) looks: u64,
    last: u64,
    /// The addresses given so far: each has its number.
    pub(crate) bindings: u32,
    random: u64,
}

impl State {
    /// The file `id`, and the stack.
    pub(crate) fn endpoint(&mut self, id: u64) -> Result<(&mut Endpoint, &mut Stack), NtStatus> {
        // Closed meanwhile by another thread.
        let endpoint = self.endpoints.get_mut(&id).ok_or(STATUS_INVALID_PARAMETER)?;
        Ok((endpoint, &mut self.stack))
    }

    /// A number that a neighbour does not guess from the one before
    /// (xorshift64*), at `now`.
    pub(crate) fn random(&mut self, now: u64) -> u64 {
        let mut x = (self.random ^ now).max(1);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.random = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Moves the stack forward, then finishes the requests that this serves.
    /// `now` is read under the lock: from one call to the next, it does not go
    /// back.
    fn poll(&mut self, now: u64, deferred: &mut Deferred) -> Next {
        let next = self.stack.poll(now);
        let mut sent = false;
        for endpoint in self.endpoints.values_mut() {
            sent |= endpoint.serve(&mut self.stack, now, deferred);
        }
        if sent {
            Next::Now
        } else {
            next
        }
    }
}

impl Sockets {
    /// The sockets of `stack`. `seed` starts the numbers of the ports that the
    /// programs leave to AFD; `clock` is the stack's; `wake` wakes the thread
    /// that calls [`Sockets::poll`], and is called without a lock.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn new(stack: Stack, seed: u64, clock: fn() -> u64, wake: fn()) -> Arc<Self> {
        let state = State {
            stack,
            endpoints: BTreeMap::new(),
            polls: VecDeque::new(),
            looks: 0,
            last: 0,
            bindings: 0,
            random: seed,
        };
        Arc::new(Self { state: KGuardedMutex::new(state), clock, wake, sending: Sending::default() })
    }

    /// Does `work` under the lock, then tells those who watch the sockets what it
    /// changed; once the lock is free, sets their events and finishes the
    /// requests. The answer, and when a `select` ends by itself.
    fn locked<T>(&self, work: impl FnOnce(&mut State, &mut Deferred) -> T) -> (T, Option<u64>) {
        let mut deferred = Deferred::with_increment(IO_NETWORK_INCREMENT);
        let mut signals = Vec::new();
        let mut state = self.state.lock();
        let answer = work(&mut state, &mut deferred);
        let end = state.watch(self.clock, &mut deferred, &mut signals);
        drop(state);
        signals.iter().for_each(|event| event.set(IO_NETWORK_INCREMENT));
        deferred.run();
        (answer, end)
    }

    /// Does `work` under the lock, then finishes the requests that it gave.
    pub(crate) fn with<T>(&self, work: impl FnOnce(&mut State, &mut Deferred) -> T) -> T {
        self.locked(work).0
    }

    /// Wakes the thread of the network, once the lock is free.
    pub(crate) fn wake(&self) {
        (self.wake)();
    }

    /// The time of the stack's clock, in 100 ns.
    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Receives and sends what can be, and finishes the requests that waited for
    /// it; when to call it again.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn poll(&self) -> Next {
        match self.locked(|state, deferred| state.poll(self.now(), deferred)) {
            (Next::Idle, Some(end)) => Next::At(end),
            (Next::At(time), Some(end)) => Next::At(time.min(end)),
            (next, _) => next,
        }
    }

    /// Does `work`, which may have given the stack something to send, then sends
    /// it at once: the thread of the network has only the rest to do.
    pub(crate) fn with_poll<T>(
        &self,
        work: impl FnOnce(&mut State, &mut Deferred) -> Result<T, NtStatus>,
    ) -> Result<T, NtStatus> {
        let (answer, next) = self.with(|state, deferred| {
            let answer = work(state, deferred)?;
            Ok::<_, NtStatus>((answer, state.poll(self.now(), deferred)))
        })?;
        if next != Next::Idle {
            self.wake();
        }
        Ok(answer)
    }

    /// Does `work` on the stack: its address, an echo. The caller wakes the
    /// thread that moves it forward, if there is something for it to do.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn with_stack<T>(&self, work: impl FnOnce(&mut Stack) -> T) -> T {
        self.with(|state, _| work(&mut state.stack))
    }

    /// A new file; its identifier.
    pub(crate) fn open(&self) -> u64 {
        self.with(|state, _| {
            state.last += 1;
            state.endpoints.insert(state.last, Endpoint::default());
            state.last
        })
    }

    /// The file `id` closes: its requests finish, cancelled, and its port is
    /// free. Once is enough, twice does nothing more.
    pub(crate) fn close(&self, id: u64) {
        let now = self.now();
        // The end of a connection leaves at once.
        let closed = self.with_poll(|state, deferred| {
            state.end_polls_of(id, deferred);
            let mut endpoint = state.endpoints.remove(&id).ok_or(STATUS_INVALID_PARAMETER)?;
            let sending = endpoint.waiting.iter().any(Waiting::is_send);
            for waiting in endpoint.waiting.drain(..) {
                deferred.finish_status(waiting.request, STATUS_CANCELLED, 0);
            }
            if let Some(bound) = endpoint.bound.take() {
                state.stack.close_udp(bound.port);
            }
            if let Some(stream) = endpoint.stream.take() {
                stream.close(sending, &mut state.stack, now);
            }
            Ok(endpoint)
        });
        drop(closed);
    }
}
