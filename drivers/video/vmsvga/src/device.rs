//! `\Device\Svga0` (ADR-033, `abi::svga`) : le fichier par lequel un
//! processus dessine. Chaque ouverture a ses contextes, ses tampons et ses
//! surfaces, connus par des handles qui ne valent que pour elle ; un tampon
//! est une section de Mm, que le processus projette.
//!
//! Les commandes d'un processus sont copiées une fois, vérifiées dans la copie
//! ([`verifier`]), et c'est la copie qui va à la carte. La fermeture du
//! fichier, et donc la mort du processus, rend tout ce qu'il a : la carte le
//! perd d'abord, Mm le reprend ensuite ([`crate::card`]).
//!
//! Une attente ne tourne pas : la demande reste en attente, et le thread du
//! noyau qui appelle [`Device::serve`] la finit quand la barrière est passée,
//! ou son délai. Il ne regarde la carte que tant qu'elle a du travail, toutes
//! les millisecondes : ses interruptions ne servent pas encore.
//!
//! # IRQL
//! PASSIVE_LEVEL.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_DEVICE_BUSY, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR,
    STATUS_IO_TIMEOUT, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};
use abi::svga::*;
use io_manager::device_file::{Control, DeviceControl, Driver};
use io_manager::request::{Completed, Deferred, Io, IoEvent, Request};
use ke::apc::in_critical_region;
use ke::guarded_mutex::KGuardedMutex;

use crate::card::{Budget, Card, ContextMemory, Owner};
use crate::memory::Memory;
use crate::mob::{Host, Mob};
use crate::objects::{Buffer, Context, Objects, Surface};
use crate::registers::{Offer, Ports, Registers};
use crate::shape::{Description, Shape};
use crate::{verifier, Clock};

/// How often the card is looked at while it works: 1 ms, in 100 ns.
pub const POLL: u64 = 10_000;
/// How long the card stays on without a file: 2 s. A program that looks for
/// what it can draw with opens and closes the device several times in a row,
/// and each change shows on the screen.
const LINGER: u64 = 20_000_000;

/// The largest buffer.
const BUFFER_BYTES: u32 = 256 << 20;
const FILES: usize = 64;
const CONTEXTS_PER_FILE: usize = 32;
const WAITERS_PER_FILE: usize = 256;
/// The executions of a file that the card has not done, past which its next
/// one ends only when there are no more than that; past the second number, it
/// is refused.
const BACKLOG: usize = 32;
const MOST_BACKLOG: usize = 64;
/// The refused commands of a file that go to the log.
const LOGGED_REFUSALS: u32 = 8;

/// The shader model of the commands that the verifier knows.
const SHADER_MODEL: u64 = 40;

/// An open file.
#[derive(Default)]
struct File {
    objects: Objects,
    /// The fence of its last execution.
    given: u64,
    /// The card refused its commands: what it has on the card is no longer
    /// what `objects` says, nothing more of it is executed.
    condemned: bool,
    refusals: u32,
}

/// A request that ends when `fence` is passed, or at its deadline.
struct Waiter {
    owner: Owner,
    request: Arc<Request>,
    fence: u64,
    /// The fence to answer with ([`SvgaFences::given`]).
    given: u64,
    deadline: Option<u64>,
}

struct State<P> {
    card: Card<P>,
    files: BTreeMap<Owner, File>,
    last_file: Owner,
    waiters: Vec<Waiter>,
    /// The 3D capabilities, once read.
    capabilities: Vec<u32>,
    /// When the last file was closed.
    closed_at: u64,
    /// The thread waits for something to do.
    asleep: bool,
}

impl<P: Ports> State<P> {
    /// The file `owner`, if it can still use the card.
    fn file(&mut self, owner: Owner) -> Result<&mut File, NtStatus> {
        let lost = self.card.is_lost();
        let file = self.files.get_mut(&owner).ok_or(STATUS_INVALID_HANDLE)?;
        if lost || file.condemned {
            return Err(STATUS_IO_DEVICE_ERROR);
        }
        Ok(file)
    }

    fn pump(&mut self) {
        for owner in self.card.pump() {
            if let Some(file) = self.files.get_mut(&owner) {
                file.condemned = true;
            }
        }
    }

    /// Moves the queue on; the requests that end by it, at `now`.
    fn advance(&mut self, now: u64) -> Deferred {
        self.pump();
        let mut ended = Deferred::new();
        let Self { card, files, waiters, .. } = self;
        waiters.retain(|waiter| {
            let file = files.get(&waiter.owner);
            let status = if file.is_none() {
                STATUS_CANCELLED
            } else if card.is_lost() || file.is_some_and(|file| file.condemned) {
                STATUS_IO_DEVICE_ERROR
            } else if waiter.fence <= card.passed() {
                let fences = SvgaFences { given: waiter.given, passed: card.passed() };
                ended.finish(waiter.request.clone(), answer(&fences.to_bytes()));
                return false;
            } else if waiter.deadline.is_some_and(|deadline| deadline <= now) {
                STATUS_IO_TIMEOUT
            } else {
                return true;
            };
            ended.finish_status(waiter.request.clone(), status, 0);
            false
        });
        ended
    }

    /// Ends `request` once `fence` is passed.
    fn wait(&mut self, owner: Owner, request: &Arc<Request>, waiter: (u64, u64, Option<u64>)) -> Result<Io, NtStatus> {
        if request.abandoned() {
            return Err(STATUS_CANCELLED);
        }
        let (fence, given, deadline) = waiter;
        self.waiters.push(Waiter { owner, request: request.clone(), fence, given, deadline });
        Ok(Io::Pending)
    }

    /// Destroys on the card the buffers that nothing names any more.
    fn retire(&mut self, buffers: impl IntoIterator<Item = Arc<Buffer>>) {
        for buffer in buffers {
            if let Some(buffer) = Arc::into_inner(buffer) {
                self.card.destroy_buffer(buffer.id);
            }
        }
    }
}

struct Shared<P> {
    clock: Clock,
    host: Arc<dyn Host>,
    capabilities: u32,
    state: KGuardedMutex<State<P>>,
    /// Something to do for the thread of [`Device::serve`].
    wake: IoEvent,
}

impl<P: Ports> Shared<P> {
    /// Does `work` under the lock, then what follows from it: the queue goes
    /// on, the requests that end are ended, outside the lock. In a critical
    /// region: the end of a thread killed meanwhile comes after all of it, or
    /// requests taken off the list would never end.
    fn with<R>(&self, work: impl FnOnce(&mut State<P>) -> R) -> R {
        in_critical_region(|| {
            let mut state = self.state.lock();
            let result = work(&mut state);
            let ended = state.advance((self.clock)());
            let to_do = state.card.is_busy() || !state.waiters.is_empty();
            let wake = state.asleep && to_do;
            state.asleep &= !wake;
            drop(state);
            ended.run();
            if wake {
                self.wake.set();
            }
            result
        })
    }

    fn close(&self, owner: Owner) {
        in_critical_region(|| {
            self.with(|state| {
                let Some(_) = state.files.remove(&owner) else { return };
                state.card.close(owner);
                if state.files.is_empty() {
                    state.closed_at = (self.clock)();
                }
            });
            // Even if the card has nothing to do: it goes off later.
            self.wake.set();
        });
    }
}

/// The device: Io opens its files, a thread of the kernel serves it.
pub struct Device<P> {
    shared: Arc<Shared<P>>,
}

impl<P: Ports + Send + 'static> Device<P> {
    /// The card that `registers` reach, with `fifo` the memory of its FIFO;
    /// it draws ([`Offer::draws`]). It stays off until a file is open.
    pub fn new(
        registers: Registers<P>,
        offer: &Offer,
        fifo: Memory,
        clock: Clock,
        host: Arc<dyn Host>,
        budget: Budget,
    ) -> Self {
        let card = Card::new(registers, offer, fifo, clock, host.clone(), budget);
        let state = State {
            card,
            files: BTreeMap::new(),
            last_file: 0,
            waiters: Vec::new(),
            capabilities: Vec::new(),
            closed_at: 0,
            asleep: false,
        };
        let (state, wake) = (KGuardedMutex::new(state), IoEvent::new(false));
        Self { shared: Arc::new(Shared { clock, host, capabilities: offer.capabilities, state, wake }) }
    }

    /// The driver that Io opens files with.
    pub fn driver(&self) -> Arc<dyn Driver> {
        Arc::new(SvgaDriver { shared: self.shared.clone() })
    }

    /// What the thread waits on between two calls of [`Self::serve`]; it
    /// clears it before each.
    pub fn wake(&self) -> &IoEvent {
        &self.shared.wake
    }

    /// Is the card on: a file is open, or was a moment ago.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn is_on(&self) -> bool {
        self.shared.state.lock().card.is_on()
    }

    /// Moves everything on. The time, in 100 ns, after which to call again;
    /// `None`: once [`Self::wake`] is set, not before.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, in one thread.
    pub fn serve(&self) -> Option<u64> {
        let now = (self.shared.clock)();
        let mut state = self.shared.state.lock();
        let ended = state.advance(now);
        let unused = state.files.is_empty() && state.card.is_on() && !state.card.is_lost();
        let off_at = state.closed_at + LINGER;
        if unused && now >= off_at {
            state.card.turn_off();
            state.pump();
        }
        let next = if state.card.is_busy() || !state.waiters.is_empty() {
            Some(POLL)
        } else if unused && state.card.is_on() {
            Some(off_at.saturating_sub(now).max(POLL))
        } else {
            None
        };
        state.asleep = next != Some(POLL);
        drop(state);
        ended.run();
        next
    }

    /// The display driver changed the mode of the screen
    /// ([`Card::set_mode`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn set_mode(&self, width: u32, height: u32) {
        self.shared.state.lock().card.set_mode(width, height);
    }
}

struct SvgaDriver<P> {
    shared: Arc<Shared<P>>,
}

impl<P: Ports + Send + 'static> Driver for SvgaDriver<P> {
    /// The device itself; there is nothing under it.
    fn create(&self, remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        if !remaining.trim_start_matches('\\').is_empty() {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        let owner = self.shared.with(|state| {
            if state.files.len() >= FILES {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            state.card.turn_on()?;
            // Never one whose objects are still on their way out.
            state.last_file += 1;
            state.files.insert(state.last_file, File::default());
            Ok(state.last_file)
        })?;
        Ok(Arc::new(SvgaFile { shared: self.shared.clone(), owner }))
    }
}

/// An open file, as Io knows it.
struct SvgaFile<P: Ports> {
    shared: Arc<Shared<P>>,
    owner: Owner,
}

/// The end of a request with `data` for its output buffer.
fn answer(data: &[u8]) -> Completed {
    Completed::new(STATUS_SUCCESS, data.len() as u32, data.to_vec())
}

/// Checked before anything is done: what is made must reach the caller.
fn room_for(control: &Control, bytes: usize) -> Result<(), NtStatus> {
    (control.output.len() >= bytes).then_some(()).ok_or(STATUS_BUFFER_TOO_SMALL)
}

impl<P: Ports + Send> SvgaFile<P> {
    fn get_parameter(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, 8)?;
        let number = control.input.first_chunk().map(|bytes| u32::from_le_bytes(*bytes));
        let parameter = number.and_then(SvgaParameter::from_u32).ok_or(STATUS_INVALID_PARAMETER)?;
        let value = match parameter {
            SvgaParameter::Version => VERSION,
            SvgaParameter::Capabilities => self.shared.capabilities.into(),
            SvgaParameter::ShaderModel => SHADER_MODEL,
            SvgaParameter::BufferBytes => BUFFER_BYTES.into(),
            SvgaParameter::MemoryBytes => self.shared.with(|state| state.card.budget().memory),
            SvgaParameter::CommandBytes => verifier::MAX_BYTES as u64,
        };
        Ok(answer(&value.to_le_bytes()))
    }

    fn get_capabilities(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, 4)?;
        self.shared.with(|state| {
            state.file(self.owner)?;
            if state.capabilities.is_empty() {
                state.capabilities = state.card.capabilities();
            }
            let fit = state.capabilities.iter().take(control.output.len() / 4);
            Ok(answer(&fit.flat_map(|value| value.to_le_bytes()).collect::<Vec<u8>>()))
        })
    }

    fn create_context(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, SvgaObject::SIZE)?;
        let allowed = |state: &mut State<P>| {
            state.file(self.owner)?;
            let fewer = state.card.contexts(self.owner) < CONTEXTS_PER_FILE;
            fewer.then_some(()).ok_or(STATUS_INSUFFICIENT_RESOURCES)
        };
        // Asked twice: before Mm gives its pages, then under the lock that
        // takes them.
        self.shared.with(allowed)?;
        let memory = ContextMemory::new(&*self.shared.host)?;
        let handle = self.shared.with(|state| {
            allowed(state)?;
            let id = state.card.add_context(self.owner, memory)?;
            Ok(state.file(self.owner)?.objects.add_context(Context::new(id)))
        })?;
        Ok(answer(&SvgaObject { handle }.to_bytes()))
    }

    fn create_buffer(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, SvgaBuffer::SIZE)?;
        let SvgaBufferRequest { bytes } =
            SvgaBufferRequest::from_bytes(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        if bytes == 0 || bytes > BUFFER_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.shared.with(|state| {
            state.file(self.owner)?;
            state.card.room(bytes.into())
        })?;
        let pages = self.shared.host.section(bytes)?;
        let mob = Mob::new(&*self.shared.host, pages.clone(), bytes)?;
        let handle = self.shared.with(|state| {
            state.file(self.owner)?;
            let id = state.card.add_buffer(self.owner, mob)?;
            Ok(state.file(self.owner)?.objects.add_buffer(Buffer { id, bytes }))
        })?;
        match pages.open() {
            Ok(section) => Ok(answer(&SvgaBuffer { handle, section }.to_bytes())),
            Err(status) => {
                let _ = self.destroy_buffer(handle);
                Err(status)
            }
        }
    }

    fn create_surface(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, SvgaSurface::SIZE)?;
        let asked = SvgaSurfaceRequest::from_bytes(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let shape = Shape::new(Description {
            flags: asked.flags,
            format: asked.format,
            size: [asked.width, asked.height, asked.depth],
            levels: asked.levels,
            layers: asked.layers,
        })
        .ok_or(STATUS_INVALID_PARAMETER)?;
        let handle = self.shared.with(|state| {
            state.file(self.owner)?;
            let id = state.card.add_surface(self.owner, &shape)?;
            Ok(state.file(self.owner)?.objects.add_surface(Surface::new(id, shape)))
        })?;
        Ok(answer(&SvgaSurface { handle, bytes: shape.bytes() }.to_bytes()))
    }

    /// Takes the object that `control` names back from the process, with
    /// `destroy`.
    fn destroy(
        &self,
        control: &Control,
        destroy: impl FnOnce(&Self, u32) -> Result<(), NtStatus>,
    ) -> Result<Completed, NtStatus> {
        let SvgaObject { handle } = SvgaObject::from_bytes(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        destroy(self, handle)?;
        Ok(answer(&[]))
    }

    fn destroy_buffer(&self, handle: u32) -> Result<(), NtStatus> {
        self.shared.with(|state| {
            let buffer = state.file(self.owner)?.objects.remove_buffer(handle).ok_or(STATUS_INVALID_HANDLE)?;
            state.retire([buffer]);
            Ok(())
        })
    }

    fn destroy_surface(&self, handle: u32) -> Result<(), NtStatus> {
        self.shared.with(|state| {
            let surface = state.file(self.owner)?.objects.remove_surface(handle).ok_or(STATUS_INVALID_HANDLE)?;
            state.card.destroy_surface(surface.id);
            state.retire(surface.backing);
            Ok(())
        })
    }

    fn destroy_context(&self, handle: u32) -> Result<(), NtStatus> {
        self.shared.with(|state| {
            let context = state.file(self.owner)?.objects.remove_context(handle).ok_or(STATUS_INVALID_HANDLE)?;
            state.card.destroy_context(context.id);
            state.retire(context.shaders.into_values().filter_map(|shader| shader.code));
            state.retire(context.queries.into_values().filter_map(|query| query.result));
            Ok(())
        })
    }

    fn execute(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        room_for(control, SvgaFences::SIZE)?;
        let asked = SvgaExecution::from_bytes(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let bytes = asked.bytes as usize;
        if asked.flags != 0 || !bytes.is_multiple_of(4) || bytes > verifier::MAX_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // The only read of the process's memory: what is verified is what the
        // card gets, whatever another thread writes there meanwhile.
        let commands = if bytes == 0 { Vec::new() } else { control.user.read(asked.commands, bytes)? };
        let words = commands.chunks_exact(4).map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        let words = words.collect();
        self.shared.with(|state| {
            state.pump();
            let backlog = state.card.unpassed(self.owner).count();
            let file = state.file(self.owner)?;
            if backlog >= MOST_BACKLOG {
                return Err(STATUS_DEVICE_BUSY);
            }
            let context = (asked.context != 0).then_some(asked.context);
            let verified = verifier::verify(&mut file.objects, context, words).map_err(|refusal| {
                file.refusals += 1;
                if file.refusals <= LOGGED_REFUSALS {
                    log::warn!("vmsvga: commands of file {} refused: {refusal:?}", self.owner);
                }
                STATUS_INVALID_PARAMETER
            })?;
            let (words, context, released) = verified.into_parts();
            let fence = state.card.execute(self.owner, context, words);
            state.retire(released);
            state.file(self.owner)?.given = fence;
            // Counted from the last one, this execution's own.
            let to_pass = state.card.unpassed(self.owner).rev().nth(BACKLOG);
            match to_pass {
                Some(to_pass) => state.wait(self.owner, request, (to_pass, fence, None)),
                None => {
                    let fences = SvgaFences { given: fence, passed: state.card.passed() };
                    Ok(Io::Done(answer(&fences.to_bytes())))
                }
            }
        })
    }

    fn wait_fence(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        room_for(control, SvgaFences::SIZE)?;
        let asked = SvgaWait::from_bytes(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        self.shared.with(|state| {
            state.pump();
            let given = state.file(self.owner)?.given;
            // One it was never given would never be passed for it.
            if asked.flags != 0 || asked.fence > given {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let passed = state.card.passed();
            if asked.fence <= passed {
                return Ok(Io::Done(answer(&SvgaFences { given, passed }.to_bytes())));
            }
            if asked.timeout_us == 0 {
                return Err(STATUS_IO_TIMEOUT);
            }
            if state.waiters.iter().filter(|waiter| waiter.owner == self.owner).count() >= WAITERS_PER_FILE {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            let deadline = (self.shared.clock)() + u64::from(asked.timeout_us) * 10;
            state.wait(self.owner, request, (asked.fence, given, Some(deadline)))
        })
    }

    fn query_fence(&self, control: &Control) -> Result<Completed, NtStatus> {
        room_for(control, SvgaFences::SIZE)?;
        self.shared.with(|state| {
            state.pump();
            let given = state.file(self.owner)?.given;
            Ok(answer(&SvgaFences { given, passed: state.card.passed() }.to_bytes()))
        })
    }
}

impl<P: Ports + Send> DeviceControl for SvgaFile<P> {
    fn control(&self, control: &Control, request: &Arc<Request>) -> Result<Io, NtStatus> {
        match control.code {
            IOCTL_SVGA_GET_PARAMETER => self.get_parameter(control),
            IOCTL_SVGA_GET_CAPABILITIES => self.get_capabilities(control),
            IOCTL_SVGA_CREATE_CONTEXT => self.create_context(control),
            IOCTL_SVGA_DESTROY_CONTEXT => self.destroy(control, Self::destroy_context),
            IOCTL_SVGA_CREATE_BUFFER => self.create_buffer(control),
            IOCTL_SVGA_DESTROY_BUFFER => self.destroy(control, Self::destroy_buffer),
            IOCTL_SVGA_CREATE_SURFACE => self.create_surface(control),
            IOCTL_SVGA_DESTROY_SURFACE => self.destroy(control, Self::destroy_surface),
            IOCTL_SVGA_EXECUTE => return self.execute(control, request),
            IOCTL_SVGA_WAIT_FENCE => return self.wait_fence(control, request),
            IOCTL_SVGA_QUERY_FENCE => self.query_fence(control),
            _ => Err(STATUS_INVALID_DEVICE_REQUEST),
        }
        .map(Io::Done)
    }

    fn cancel(&self, thread: u32) {
        in_critical_region(|| {
            let mut cancelled = Deferred::new();
            self.shared.with(|state| {
                state.waiters.retain(|waiter| {
                    let theirs = waiter.owner == self.owner && waiter.request.requester().thread_id() == thread;
                    if theirs {
                        cancelled.finish_status(waiter.request.clone(), STATUS_CANCELLED, 0);
                    }
                    !theirs
                });
            });
            cancelled.run();
        });
    }

    fn cleanup(&self) {
        self.shared.close(self.owner);
    }
}

impl<P: Ports> Drop for SvgaFile<P> {
    /// A file that never had a handle has no cleanup.
    fn drop(&mut self) {
        self.shared.close(self.owner);
    }
}

#[cfg(test)]
mod tests;
