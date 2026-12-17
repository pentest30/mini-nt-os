//! Le flux de sortie d'un pin : les écritures d'IOCTL_KS_WRITE_STREAM en
//! file, copiées dans l'anneau que le contrôleur lit par DMA, et finies
//! quand leur dernier octet est joué (`docs/compat/m8-son.md`).
//!
//! Le temps du flux se compte en octets lus par le DMA depuis l'ouverture
//! (`played`, tiré de la position de lecture, LPIB). Une écriture va dans
//! l'anneau à la suite de la précédente ; après un trou (le flux qui
//! démarre, une écriture en retard), elle va [`LEAD`] octets devant la
//! lecture, assez pour que le DMA ne l'ait pas déjà dépassée (QEMU lit
//! l'anneau chaque milliseconde, 8 Kio au plus d'avance). Ce que le DMA a lu
//! est remis à zéro : l'anneau joue du silence là où rien n'est écrit. Les
//! octets de données joués (`KSAUDIO_POSITION.PlayOffset`) se tirent de la
//! place de chaque morceau copié dans le temps du flux.
//!
//! Les états KS : seul RUN joue (le DMA tourne) ; PAUSE, ACQUIRE et STOP
//! gardent la file et la position (la pause de waveOut, documentée ainsi) :
//! ce qui a été copié sans être joué revient en file, le contrôleur de QEMU
//! reprenant au début de l'anneau. KSRESET_BEGIN finit les écritures en
//! file (`STATUS_CANCELLED`) et remet la position à 0, comme waveOutReset ;
//! une écriture pendant la remise à zéro finit avec
//! `STATUS_DEVICE_NOT_READY`. Aucune écriture n'échoue dans l'appel : une
//! erreur synchrone fait tourner sans fin le thread de son de `mmebuddy`.
//!
//! Une écriture finie rend `STATUS_SUCCESS` et 48 (la taille de l'en-tête),
//! sans réécrire l'en-tête : `wdmaud.drv` compte les octets joués par son
//! `DataUsed`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ks::{WaveFormat, KSSTATE_RUN, KSSTATE_STOP, KSSTREAM_HEADER_SIZE};
use abi::ntstatus::{NtStatus, STATUS_CANCELLED, STATUS_DEVICE_NOT_READY, STATUS_SUCCESS};
use hal::sync::KSpinLock;
use io_manager::request::{Completed, Deferred, IoEvent, Request};

/// L'avance d'une écriture sur la lecture après un trou : 12 Kio (70 ms à
/// 44,1 kHz en stéréo 16 bits) ; QEMU lit environ 6 Kio dès que le flux
/// démarre.
pub const LEAD: u64 = 12 * 1024;

/// L'anneau que lit le contrôleur.
pub trait Ring: Send {
    /// Sa taille, en octets.
    fn bytes(&self) -> usize;
    /// Où le DMA lit (LPIB), de 0 à [`bytes`](Self::bytes).
    fn position(&mut self) -> usize;
    /// Copie `data` en `offset` (sans dépasser la fin).
    fn write(&mut self, offset: usize, data: &[u8]);
    /// Met `count` octets à zéro en `offset` (sans dépasser la fin).
    fn zero(&mut self, offset: usize, count: usize);
    /// Lance le DMA au début de l'anneau, au format `format` ; il ne
    /// joue que du silence tant que rien n'est écrit.
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus>;
    /// Arrête le DMA.
    fn stop(&mut self);
}

impl<R: Ring + ?Sized> Ring for alloc::boxed::Box<R> {
    fn bytes(&self) -> usize {
        (**self).bytes()
    }
    fn position(&mut self) -> usize {
        (**self).position()
    }
    fn write(&mut self, offset: usize, data: &[u8]) {
        (**self).write(offset, data)
    }
    fn zero(&mut self, offset: usize, count: usize) {
        (**self).zero(offset, count)
    }
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
        (**self).start(format)
    }
    fn stop(&mut self) {
        (**self).stop()
    }
}

/// Une écriture en file.
struct Write {
    request: Arc<Request>,
    data: Vec<u8>,
    /// Sa place dans les données du flux (le compte des octets acceptés
    /// avant elle).
    start: u64,
}

impl Write {
    fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }
}

/// Des données copiées d'un seul tenant dans l'anneau : le temps du flux
/// où elles commencent, leur place dans les données, leur longueur.
#[derive(Clone, Copy, Debug)]
struct Segment {
    time: u64,
    data: u64,
    length: u64,
}

/// Le flux, sous le verrou de [`Playback`].
struct Engine<R: Ring> {
    ring: R,
    /// Le format du pin ouvert ; `None` sans pin.
    format: Option<WaveFormat>,
    state: u32,
    /// Le DMA tourne (l'état RUN).
    running: bool,
    /// Entre KSRESET_BEGIN et KSRESET_END.
    resetting: bool,
    /// Le temps du flux au début de l'anneau, au dernier démarrage du DMA.
    base: u64,
    /// La dernière position lue (LPIB).
    last_position: usize,
    /// Le temps du flux : les octets lus par le DMA.
    played: u64,
    /// Le temps du flux où va la prochaine donnée copiée.
    filled: u64,
    segments: VecDeque<Segment>,
    writes: VecDeque<Write>,
    /// Octets de données acceptés (WriteOffset), copiés, joués (PlayOffset).
    accepted: u64,
    copied: u64,
    data_played: u64,
}

impl<R: Ring> Engine<R> {
    fn new(ring: R) -> Self {
        Self {
            ring,
            format: None,
            state: KSSTATE_STOP,
            running: false,
            resetting: false,
            base: 0,
            last_position: 0,
            played: 0,
            filled: 0,
            segments: VecDeque::new(),
            writes: VecDeque::new(),
            accepted: 0,
            copied: 0,
            data_played: 0,
        }
    }

    fn ring_offset(&self, time: u64) -> usize {
        ((time - self.base) % self.ring.bytes() as u64) as usize
    }

    /// Met à zéro `count` octets du temps `time`, autour de l'anneau.
    fn zero(&mut self, time: u64, count: usize) {
        let size = self.ring.bytes();
        let mut offset = self.ring_offset(time);
        let mut left = count.min(size);
        while left > 0 {
            let part = left.min(size - offset);
            self.ring.zero(offset, part);
            offset = (offset + part) % size;
            left -= part;
        }
    }

    /// Ce que le DMA a lu depuis la dernière fois : le temps avance, ces
    /// octets redeviennent du silence, les données jouées se comptent et
    /// les écritures jouées finissent.
    fn account(&mut self, done: &mut Deferred) {
        if self.running {
            let size = self.ring.bytes();
            let position = self.ring.position() % size;
            let consumed = (position + size - self.last_position) % size;
            if consumed != 0 {
                self.zero(self.played, consumed);
                self.played += consumed as u64;
                self.last_position = position;
            }
        }
        while let Some(segment) = self.segments.front().copied() {
            if self.played >= segment.time + segment.length {
                self.data_played = segment.data + segment.length;
                self.segments.pop_front();
            } else {
                if self.played > segment.time {
                    self.data_played = segment.data + (self.played - segment.time);
                }
                break;
            }
        }
        while self.writes.front().is_some_and(|write| write.end() <= self.data_played) {
            let write = self.writes.pop_front().expect("checked");
            done.finish(write.request, Completed::status(STATUS_SUCCESS, KSSTREAM_HEADER_SIZE as u32));
        }
    }

    /// Copie dans l'anneau ce qui attend, devant la lecture, sans
    /// rattraper la lecture d'un tour.
    fn fill(&mut self) {
        let Some(format) = self.format else { return };
        if !self.running || self.copied == self.accepted {
            return;
        }
        let size = self.ring.bytes() as u64;
        if self.filled < self.played + LEAD / 2 {
            // A gap: the next data goes LEAD ahead of the reader, its frames
            // aligned on the ring's, a partial frame kept as it was.
            let block = u64::from(format.block_align.max(1));
            let target = (self.played + LEAD - self.base).next_multiple_of(block) + self.base;
            self.filled = target + self.copied % block;
        }
        let limit = self.played + size;
        while self.filled < limit && self.copied < self.accepted {
            let index = self.writes.iter().position(|w| w.end() > self.copied).expect("accepted data is queued");
            let write = &self.writes[index];
            let from = (self.copied - write.start) as usize;
            let offset = self.ring_offset(self.filled);
            let count = (write.data.len() - from).min((limit - self.filled) as usize).min(size as usize - offset);
            let (time, data) = (self.filled, self.copied);
            self.ring.write(offset, &self.writes[index].data[from..from + count]);
            match self.segments.back_mut() {
                Some(last) if last.time + last.length == time && last.data + last.length == data => {
                    last.length += count as u64;
                }
                _ => self.segments.push_back(Segment { time, data, length: count as u64 }),
            }
            self.filled += count as u64;
            self.copied += count as u64;
        }
    }

    /// Le DMA démarre au début de l'anneau, remis à zéro.
    fn start(&mut self) -> Result<(), NtStatus> {
        let format = self.format.ok_or(STATUS_DEVICE_NOT_READY)?;
        let size = self.ring.bytes();
        self.ring.zero(0, size);
        self.ring.start(&format)?;
        self.base = self.played;
        self.last_position = 0;
        self.filled = self.played;
        self.running = true;
        self.fill();
        Ok(())
    }

    /// Le DMA s'arrête ; ce qui était copié sans être joué revient en file.
    fn stop(&mut self, done: &mut Deferred) {
        if !self.running {
            return;
        }
        self.account(done);
        self.ring.stop();
        self.running = false;
        self.copied = self.data_played;
        self.segments.clear();
        self.filled = self.played;
    }

    /// NtCancelIoFile de `thread` : ses écritures en file finissent avec
    /// STATUS_CANCELLED ; les autres restent, à la suite des données jouées.
    /// Ce qui était copié sans être joué redevient du silence et revient en
    /// file, sans les données retirées.
    fn cancel_thread(&mut self, thread: u32, done: &mut Deferred) {
        if !self.writes.iter().any(|write| write.request.requester().thread_id() == thread) {
            return;
        }
        if self.running && self.filled > self.played {
            self.zero(self.played, (self.filled - self.played) as usize);
        }
        self.segments.clear();
        self.filled = self.played;
        // The first write may be partly played: kept, it keeps its place;
        // the writes kept after it follow on, with no hole.
        let mut next = self.data_played;
        for mut write in core::mem::take(&mut self.writes) {
            if write.request.requester().thread_id() == thread {
                done.finish_status(write.request, STATUS_CANCELLED, KSSTREAM_HEADER_SIZE as u32);
                continue;
            }
            if write.start > next {
                write.start = next;
            }
            next = write.end();
            self.writes.push_back(write);
        }
        self.copied = self.data_played;
        self.accepted = next;
        self.fill();
    }

    /// Les écritures en file finissent avec `status` ; les positions
    /// repartent de 0 ; l'anneau ne garde rien.
    fn flush(&mut self, status: NtStatus, done: &mut Deferred) {
        for write in self.writes.drain(..) {
            done.finish_status(write.request, status, KSSTREAM_HEADER_SIZE as u32);
        }
        self.segments.clear();
        self.accepted = 0;
        self.copied = 0;
        self.data_played = 0;
        if self.running {
            let size = self.ring.bytes();
            self.ring.zero(0, size);
        }
        self.filled = self.played;
    }
}

/// La sortie d'un contrôleur : le flux de son pin, et le thread qui le
/// fait avancer (`ntoskrnl::sound`).
pub struct Playback<R: Ring> {
    engine: KSpinLock<Engine<R>>,
    /// Signalé tant que le DMA tourne : le thread du son attend dessus
    /// sinon.
    active: IoEvent,
}

impl<R: Ring> Playback<R> {
    pub fn new(ring: R) -> Self {
        Self { engine: KSpinLock::new(Engine::new(ring)), active: IoEvent::new(false) }
    }

    /// Signalé tant que le DMA tourne.
    pub fn active(&self) -> &IoEvent {
        &self.active
    }

    /// Le flux d'un pin ouvert au format `format`, arrêté.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn open(&self, format: WaveFormat) {
        let mut engine = self.engine.lock();
        engine.format = Some(format);
        engine.state = KSSTATE_STOP;
        engine.resetting = false;
        engine.played = 0;
        engine.filled = 0;
        engine.base = 0;
    }

    /// Le pin se ferme : le DMA s'arrête, les écritures en file finissent
    /// (`STATUS_CANCELLED`).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn close(&self) {
        let mut done = Deferred::new();
        {
            let mut engine = self.engine.lock();
            engine.stop(&mut done);
            engine.flush(STATUS_CANCELLED, &mut done);
            engine.format = None;
            engine.state = KSSTATE_STOP;
        }
        self.active.clear();
        done.run();
    }

    /// KSPROPERTY_CONNECTION_STATE (GET).
    pub fn state(&self) -> u32 {
        self.engine.lock().state
    }

    /// KSPROPERTY_CONNECTION_STATE (SET) : RUN lance le DMA, tout autre
    /// état l'arrête en gardant la file.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn set_state(&self, state: u32) -> Result<(), NtStatus> {
        let mut done = Deferred::new();
        let result = {
            let mut engine = self.engine.lock();
            let result = match (state == KSSTATE_RUN, engine.running) {
                (true, false) => engine.start(),
                (false, true) => {
                    engine.stop(&mut done);
                    Ok(())
                }
                _ => Ok(()),
            };
            if result.is_ok() {
                engine.state = state;
            }
            if engine.running {
                self.active.set();
            } else {
                self.active.clear();
            }
            result
        };
        done.run();
        result
    }

    /// IOCTL_KS_WRITE_STREAM : `data` (copié du processus) attend son
    /// tour ; `request` finit quand il est joué, tout de suite avec
    /// `STATUS_DEVICE_NOT_READY` pendant une remise à zéro ou sans pin.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn write(&self, request: Arc<Request>, data: Vec<u8>) {
        let mut done = Deferred::new();
        {
            let mut engine = self.engine.lock();
            if engine.resetting || engine.format.is_none() {
                done.finish_status(request, STATUS_DEVICE_NOT_READY, KSSTREAM_HEADER_SIZE as u32);
            } else {
                let start = engine.accepted;
                engine.accepted += data.len() as u64;
                engine.writes.push_back(Write { request, data, start });
                engine.account(&mut done);
                engine.fill();
            }
        }
        done.run();
    }

    /// IOCTL_KS_RESET_STATE : KSRESET_BEGIN (`true`) finit les écritures
    /// (`STATUS_CANCELLED`) et remet la position à 0 ; KSRESET_END accepte
    /// de nouveau des écritures.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn reset(&self, begin: bool) {
        let mut done = Deferred::new();
        {
            let mut engine = self.engine.lock();
            if begin {
                engine.account(&mut done);
                engine.flush(STATUS_CANCELLED, &mut done);
            }
            engine.resetting = begin;
        }
        done.run();
    }

    /// NtCancelIoFile : les écritures en file de `thread`, et elles seules,
    /// finissent avec STATUS_CANCELLED ; celles des autres threads restent
    /// et se jouent.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn cancel(&self, thread: u32) {
        let mut done = Deferred::new();
        {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.cancel_thread(thread, &mut done);
        }
        done.run();
    }

    /// KSAUDIO_POSITION : les octets de données joués, puis acceptés,
    /// depuis l'ouverture ou la dernière remise à zéro.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn position(&self) -> (u64, u64) {
        let mut done = Deferred::new();
        let position = {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            (engine.data_played, engine.accepted)
        };
        done.run();
        position
    }

    /// Un passage du thread du son : le temps avance, les écritures jouées
    /// finissent, la suite est copiée. Rend si le DMA tourne.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn pump(&self) -> bool {
        let mut done = Deferred::new();
        let running = {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.fill();
            engine.running
        };
        done.run();
        running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ks::{KSSTATE_ACQUIRE, KSSTATE_PAUSE, WAVE_FORMAT_PCM};
    use alloc::boxed::Box;
    use alloc::vec;
    use core::sync::atomic::{AtomicU32, Ordering};
    use io_manager::request::Requester;

    /// An anneau en mémoire, que le test fait lire (`play`) : ce qu'il a
    /// lu s'accumule dans `heard`.
    struct FakeRing {
        bytes: Vec<u8>,
        position: usize,
        running: bool,
        starts: u32,
        heard: Arc<KSpinLock<Vec<u8>>>,
    }

    impl Ring for FakeRing {
        fn bytes(&self) -> usize {
            self.bytes.len()
        }
        fn position(&mut self) -> usize {
            self.position
        }
        fn write(&mut self, offset: usize, data: &[u8]) {
            self.bytes[offset..offset + data.len()].copy_from_slice(data);
        }
        fn zero(&mut self, offset: usize, count: usize) {
            self.bytes[offset..offset + count].fill(0);
        }
        fn start(&mut self, _format: &WaveFormat) -> Result<(), NtStatus> {
            self.position = 0;
            self.running = true;
            self.starts += 1;
            Ok(())
        }
        fn stop(&mut self) {
            self.running = false;
        }
    }

    const RING: usize = 64 * 1024;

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

    fn playback() -> (Playback<FakeRing>, Arc<KSpinLock<Vec<u8>>>) {
        let heard = Arc::new(KSpinLock::new(Vec::new()));
        let ring = FakeRing { bytes: vec![0; RING], position: 0, running: false, starts: 0, heard: heard.clone() };
        let playback = Playback::new(ring);
        playback.open(stereo());
        (playback, heard)
    }

    /// The DMA reads `count` bytes, as QEMU does, then the sound thread
    /// passes.
    fn play(playback: &Playback<FakeRing>, count: usize) {
        {
            let mut engine = playback.engine.lock();
            let ring = &mut engine.ring;
            if ring.running {
                for _ in 0..count {
                    let byte = ring.bytes[ring.position];
                    ring.heard.lock().push(byte);
                    ring.position = (ring.position + 1) % RING;
                }
            }
        }
        playback.pump();
    }

    struct Caller {
        thread: u32,
        finished: Arc<AtomicU32>,
        status: Arc<KSpinLock<Option<NtStatus>>>,
    }

    impl Requester for Caller {
        fn thread_id(&self) -> u32 {
            self.thread
        }
        fn abandoned(&self) -> bool {
            false
        }
        fn deliver(&self, completed: &Completed) {
            assert_eq!(completed.information, 48);
            assert!(completed.data.is_empty(), "the header is not written back");
            self.finished.fetch_add(1, Ordering::SeqCst);
            *self.status.lock() = Some(completed.status);
        }
    }

    /// A write and what tells its end.
    fn request() -> (Arc<Request>, Arc<AtomicU32>, Arc<KSpinLock<Option<NtStatus>>>) {
        request_of(8)
    }

    /// A write of `thread`.
    fn request_of(thread: u32) -> (Arc<Request>, Arc<AtomicU32>, Arc<KSpinLock<Option<NtStatus>>>) {
        let finished = Arc::new(AtomicU32::new(0));
        let status = Arc::new(KSpinLock::new(None));
        let caller = Caller { thread, finished: finished.clone(), status: status.clone() };
        (Request::new(1, Box::new(caller)), finished, status)
    }

    fn tone(count: usize, value: u8) -> Vec<u8> {
        vec![value; count]
    }

    /// The bytes heard, without the silence around them.
    fn sound(heard: &KSpinLock<Vec<u8>>) -> Vec<u8> {
        heard.lock().iter().copied().filter(|&b| b != 0).collect()
    }

    #[test]
    fn a_write_plays_after_the_lead_and_finishes_once_played() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_ACQUIRE).unwrap();
        playback.set_state(KSSTATE_PAUSE).unwrap();
        playback.set_state(KSSTATE_RUN).unwrap();
        assert!(playback.active().is_set());
        play(&playback, 1000);
        let (write, finished, status) = request();
        playback.write(write, tone(16384, 7));
        assert_eq!(playback.position(), (0, 16384));
        // Copied, not yet played.
        play(&playback, LEAD as usize);
        assert_eq!(finished.load(Ordering::SeqCst), 0);
        play(&playback, 16384);
        assert_eq!(finished.load(Ordering::SeqCst), 1);
        assert_eq!(*status.lock(), Some(STATUS_SUCCESS));
        assert_eq!(playback.position(), (16384, 16384));
        assert_eq!(sound(&heard), tone(16384, 7));
        // Silence after it: the ring does not play it again.
        play(&playback, RING);
        assert_eq!(sound(&heard).len(), 16384);
    }

    #[test]
    fn writes_play_one_after_the_other_around_the_ring() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let mut ends = Vec::new();
        // Ten writes of 16 KiB, mmebuddy's: more than the ring holds.
        for k in 0..10u8 {
            let (write, finished, _) = request();
            playback.write(write, tone(16384, k + 1));
            ends.push(finished);
        }
        for _ in 0..200 {
            play(&playback, 1764);
        }
        assert!(ends.iter().all(|f| f.load(Ordering::SeqCst) == 1));
        let expected: Vec<u8> = (0..10u8).flat_map(|k| tone(16384, k + 1)).collect();
        assert_eq!(sound(&heard), expected, "in order, nothing lost or repeated");
    }

    #[test]
    fn a_pause_keeps_what_was_copied_and_not_played() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let (write, finished, _) = request();
        playback.write(write, (0..40000u32).map(|i| (i % 250 + 1) as u8).collect());
        play(&playback, LEAD as usize + 10000);
        playback.set_state(KSSTATE_PAUSE).unwrap();
        assert!(!playback.active().is_set());
        assert_eq!(playback.position().0, 10000);
        play(&playback, 5000); // stopped: nothing is read
        assert_eq!(playback.position().0, 10000);
        playback.set_state(KSSTATE_RUN).unwrap();
        assert_eq!(playback.engine.lock().ring.starts, 2);
        for _ in 0..40 {
            play(&playback, 2000);
        }
        assert_eq!(finished.load(Ordering::SeqCst), 1);
        let expected: Vec<u8> = (0..40000u32).map(|i| (i % 250 + 1) as u8).collect();
        assert_eq!(sound(&heard), expected, "resumed where it paused");
    }

    #[test]
    fn a_reset_cancels_the_queue_and_the_position() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let (first, first_end, first_status) = request();
        let (second, second_end, second_status) = request();
        playback.write(first, tone(16384, 3));
        playback.write(second, tone(16384, 4));
        play(&playback, LEAD as usize + 100);
        playback.reset(true);
        assert_eq!((first_end.load(Ordering::SeqCst), second_end.load(Ordering::SeqCst)), (1, 1));
        assert_eq!((*first_status.lock(), *second_status.lock()), (Some(STATUS_CANCELLED), Some(STATUS_CANCELLED)));
        assert_eq!(playback.position(), (0, 0));
        // During the reset, a write ends at once, in error.
        let (late, late_end, late_status) = request();
        playback.write(late, tone(100, 5));
        assert_eq!(late_end.load(Ordering::SeqCst), 1);
        assert_eq!(*late_status.lock(), Some(STATUS_DEVICE_NOT_READY));
        playback.reset(false);
        play(&playback, RING);
        assert_eq!(sound(&heard).len(), 100, "only what was played before the reset");
    }

    #[test]
    fn a_cancel_takes_only_the_threads_writes() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let (first, first_end, first_status) = request_of(8);
        let (second, second_end, second_status) = request_of(12);
        let (third, third_end, third_status) = request_of(8);
        playback.write(first, tone(16384, 3));
        playback.write(second, tone(16384, 4));
        playback.write(third, tone(16384, 5));
        // The first is partly played, the others copied ahead of the reader.
        play(&playback, LEAD as usize + 1000);
        playback.cancel(12);
        assert_eq!(second_end.load(Ordering::SeqCst), 1);
        assert_eq!(*second_status.lock(), Some(STATUS_CANCELLED));
        assert_eq!(playback.position(), (1000, 2 * 16384));
        // A thread with nothing in the queue cancels nothing.
        playback.cancel(16);
        assert_eq!(playback.position(), (1000, 2 * 16384));
        for _ in 0..40 {
            play(&playback, 2000);
        }
        assert_eq!((first_end.load(Ordering::SeqCst), third_end.load(Ordering::SeqCst)), (1, 1));
        assert_eq!((*first_status.lock(), *third_status.lock()), (Some(STATUS_SUCCESS), Some(STATUS_SUCCESS)));
        let expected: Vec<u8> = tone(16384, 3).into_iter().chain(tone(16384, 5)).collect();
        assert_eq!(sound(&heard), expected, "the other thread's writes, whole and in order");
        assert_eq!(playback.position(), (2 * 16384, 2 * 16384));
    }

    #[test]
    fn closing_cancels_and_stops() {
        let (playback, _) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let (write, end, status) = request();
        playback.write(write, tone(4000, 1));
        playback.close();
        assert_eq!((end.load(Ordering::SeqCst), *status.lock()), (1, Some(STATUS_CANCELLED)));
        assert!(!playback.engine.lock().ring.running);
        let (after, after_end, after_status) = request();
        playback.write(after, tone(10, 1));
        assert_eq!((after_end.load(Ordering::SeqCst), *after_status.lock()), (1, Some(STATUS_DEVICE_NOT_READY)));
    }

    #[test]
    fn a_late_write_after_an_underrun_keeps_its_frames_aligned() {
        let (playback, heard) = playback();
        playback.set_state(KSSTATE_RUN).unwrap();
        let (first, _, _) = request();
        playback.write(first, tone(1000, 9));
        play(&playback, 30000);
        let (second, second_end, _) = request();
        playback.write(second, tone(1000, 9));
        play(&playback, 30000);
        assert_eq!(second_end.load(Ordering::SeqCst), 1);
        let heard = heard.lock();
        let starts: Vec<usize> = (1..heard.len()).filter(|&i| heard[i] != 0 && heard[i - 1] == 0).collect();
        assert_eq!(starts.len(), 2);
        assert!(starts.iter().all(|s| s.is_multiple_of(4)), "frames on the ring's: {starts:?}");
    }
}
