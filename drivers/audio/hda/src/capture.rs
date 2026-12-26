//! L'entrée d'un contrôleur et son pin de capture : les lectures
//! d'IOCTL_KS_READ_STREAM, remplies de ce que le DMA écrit dans l'anneau
//! d'entrée, et finies pleines (`docs/compat/m8-son.md`, le sixième pas).
//!
//! **Le pin.** Une instance à la fois. L'anneau reçoit le format du pin tel
//! quel (16 bits, mono ou stéréo, 44,1 ou 48 kHz) : le convertisseur
//! d'entrée le produit, sans conversion du pilote.
//!
//! **Les lectures.** Une lecture attend en file, quel que soit l'état du
//! pin : `mmebuddy` les fait dès waveInAddBuffer, avant waveInStart. Le DMA
//! ne tourne qu'à l'état RUN, et démarre au début de l'anneau. À chaque
//! passage du thread du son, ce que le DMA a écrit depuis le passage
//! précédent (de la dernière position lue à LPIB) va aux lectures en file,
//! dans l'ordre. L'anneau ne donne que des trames entières (le reste d'une
//! trame attend le passage suivant), et les lectures en sont des tranches
//! qui se suivent : une lecture dont la longueur n'est pas faite de trames
//! entières (un WAVEHDR d'une longueur pareille) finit au milieu d'une
//! trame, que la suivante continue. La refuser bloquerait le programme :
//! `mmebuddy` refait la lecture refusée à chaque passage et ne rend jamais
//! son WAVEHDR. Une lecture ne finit que pleine : `mmebuddy` ne rend un
//! WAVEHDR qu'une fois ses lectures égales à sa longueur. Ce qui arrive sans
//! lecture en file est perdu, comme une capture qui déborde.
//!
//! **La fin d'une lecture** écrit ses données à l'adresse `Data` de son
//! en-tête, dans le processus du demandeur, et l'en-tête avec son `DataUsed`
//! dans le tampon de sortie, que `wdmaud.drv` lit (CommitWaveBufferApc) ;
//! elle rend `STATUS_SUCCESS` et 48 (la taille de l'en-tête).
//!
//! **Les états KS** : seul RUN capte. PAUSE, ACQUIRE et STOP arrêtent le DMA
//! (ce qu'il a écrit va d'abord aux lectures) et gardent les lectures et la
//! position, comme pour la sortie. KSRESET_BEGIN finit les lectures en file
//! avec ce qu'elles ont reçu (`STATUS_CANCELLED`, leur `DataUsed` écrit :
//! waveInReset rend ainsi le tampon en cours en partie rempli), oublie ce que
//! l'anneau tient encore et remet la position à 0. Une lecture pendant la
//! remise à zéro finit avec `STATUS_DEVICE_NOT_READY` ; NtCancelIoFile et la
//! fin d'un thread finissent les siennes comme KSRESET_BEGIN.
//!
//! **La position** (`KSAUDIO_POSITION.PlayOffset`) : les octets donnés aux
//! lectures depuis l'ouverture ou la dernière remise à zéro. Le `mmebuddy`
//! épinglé ne sert pas waveInGetPosition (WIDM_GETPOS), mais le pin y
//! répond.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ks::{WaveFormat, KSSTATE_RUN, KSSTATE_STOP, KSSTREAM_HEADER_SIZE, WAVE_FORMAT_PCM};
use abi::ntstatus::{
    NtStatus, STATUS_CANCELLED, STATUS_DEVICE_NOT_READY, STATUS_INSUFFICIENT_RESOURCES, STATUS_NO_MATCH, STATUS_SUCCESS,
};
use hal::sync::KSpinLock;
use io_manager::request::{Completed, Deferred, IoEvent, Request, UserWrite};
use ke::dispatcher::IO_SOUND_INCREMENT;

/// L'anneau qu'écrit le DMA d'entrée, vu par la capture.
pub trait InputRing: Send {
    /// Sa taille, en octets (un multiple de 4).
    fn bytes(&self) -> usize;
    /// Où le DMA écrit (LPIB), de 0 à [`bytes`](Self::bytes).
    fn position(&mut self) -> usize;
    /// Copie dans `out` les octets de l'anneau en `offset` (sans dépasser la
    /// fin).
    fn read(&self, offset: usize, out: &mut [u8]);
    /// Lance le DMA au début de l'anneau, au format `format`.
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus>;
    /// Arrête le DMA.
    fn stop(&mut self);
}

impl<R: InputRing + ?Sized> InputRing for alloc::boxed::Box<R> {
    fn bytes(&self) -> usize {
        (**self).bytes()
    }
    fn position(&mut self) -> usize {
        (**self).position()
    }
    fn read(&self, offset: usize, out: &mut [u8]) {
        (**self).read(offset, out)
    }
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
        (**self).start(format)
    }
    fn stop(&mut self) {
        (**self).stop()
    }
}

/// Les lectures que le pin garde au plus en file : arrêté, il n'en finit
/// aucune. `mmebuddy` en a dix en cours au plus.
const MOST_READS: usize = 1024;

/// Une lecture en file.
struct Read {
    request: Arc<Request>,
    /// L'en-tête tel que l'appelant l'a donné, réécrit à la fin avec son
    /// `DataUsed`.
    header: Vec<u8>,
    /// `Data` : où vont les données, dans le processus du demandeur.
    address: u32,
    /// `FrameExtent` : ce qu'elle attend.
    extent: usize,
    /// Ce qu'elle a reçu.
    data: Vec<u8>,
}

impl Read {
    /// Sa fin, avec ce qu'elle a reçu.
    fn completed(self, status: NtStatus, done: &mut Deferred) {
        let Read { request, mut header, address, data, .. } = self;
        header[36..40].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let mut completed = Completed::new(status, KSSTREAM_HEADER_SIZE as u32, header);
        if !data.is_empty() {
            completed.writes.push(UserWrite { address, bytes: data });
        }
        done.finish(request, completed);
    }
}

/// Le pin ouvert.
struct Pin {
    format: WaveFormat,
    state: u32,
    resetting: bool,
    reads: VecDeque<Read>,
    /// Les octets donnés aux lectures depuis l'ouverture ou la remise à zéro.
    captured: u64,
}

/// L'anneau, le pin, et ce que le DMA a écrit.
struct Engine<R: InputRing> {
    ring: R,
    pin: Option<Pin>,
    /// Le DMA tourne.
    running: bool,
    /// La position du DMA au dernier passage.
    seen: usize,
}

impl<R: InputRing> Engine<R> {
    /// Ce que le DMA a écrit depuis le dernier passage va aux lectures ; les
    /// lectures pleines finissent.
    fn collect(&mut self, done: &mut Deferred) {
        if !self.running {
            return;
        }
        let bytes = self.ring.bytes();
        let position = self.ring.position() % bytes;
        let Some(pin) = self.pin.as_mut() else {
            self.seen = position;
            return;
        };
        // Whole frames only: the rest of one waits for the next pass.
        let mut count = (position + bytes - self.seen) % bytes;
        count -= count % usize::from(pin.format.block_align);
        let mut offset = self.seen;
        self.seen = (self.seen + count) % bytes;
        while count > 0 {
            // Reads whose requester is gone take nothing (IoCancelThreadIo
            // will end them).
            while pin.reads.front().is_some_and(|read| read.request.requester().abandoned()) {
                let read = pin.reads.pop_front().expect("a read in front");
                done.drop_later(read.request);
            }
            let Some(read) = pin.reads.front_mut() else { return };
            let take = (read.extent - read.data.len()).min(count).min(bytes - offset);
            let start = read.data.len();
            read.data.resize(start + take, 0);
            self.ring.read(offset, &mut read.data[start..]);
            pin.captured += take as u64;
            offset = (offset + take) % bytes;
            count -= take;
            if read.data.len() == read.extent {
                let read = pin.reads.pop_front().expect("the read in front");
                read.completed(STATUS_SUCCESS, done);
            }
        }
    }

    /// Arrête le DMA, ce qu'il a écrit d'abord donné aux lectures.
    fn halt(&mut self, done: &mut Deferred) {
        self.collect(done);
        if self.running {
            self.ring.stop();
            self.running = false;
        }
    }
}

/// La capture : l'anneau d'entrée et son pin.
pub struct Capture<R: InputRing> {
    engine: KSpinLock<Engine<R>>,
    /// Signalé tant que le DMA tourne : le thread du son passe alors.
    active: IoEvent,
}

impl<R: InputRing> Capture<R> {
    /// La capture de `ring`, sans pin ouvert.
    pub fn new(ring: R) -> Self {
        let engine = Engine { ring, pin: None, running: false, seen: 0 };
        Self { engine: KSpinLock::new(engine), active: IoEvent::new(false) }
    }

    /// Signalé tant que le DMA tourne.
    pub fn active(&self) -> &IoEvent {
        &self.active
    }

    fn update_active(&self, running: bool) {
        if running {
            self.active.set();
        } else {
            self.active.clear();
        }
    }

    /// Le pin s'ouvre au format `format` : 16 bits, mono ou stéréo, 44,1 ou
    /// 48 kHz (`STATUS_NO_MATCH` sinon) ; un seul à la fois
    /// (`STATUS_INSUFFICIENT_RESOURCES`).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn open(&self, format: WaveFormat) -> Result<(), NtStatus> {
        let accepted = format.format_tag == WAVE_FORMAT_PCM
            && format.bits_per_sample == 16
            && matches!(format.channels, 1 | 2)
            && matches!(format.samples_per_sec, 44_100 | 48_000)
            && format.block_align == format.channels * 2;
        if !accepted {
            return Err(STATUS_NO_MATCH);
        }
        let mut engine = self.engine.lock();
        if engine.pin.is_some() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        engine.pin = Some(Pin { format, state: KSSTATE_STOP, resetting: false, reads: VecDeque::new(), captured: 0 });
        Ok(())
    }

    /// Le pin se ferme : le DMA s'arrête, ses lectures finissent avec ce
    /// qu'elles ont reçu (`STATUS_CANCELLED`).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn close(&self) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            engine.halt(&mut done);
            if let Some(pin) = engine.pin.take() {
                for read in pin.reads {
                    read.completed(STATUS_CANCELLED, &mut done);
                }
            }
            self.update_active(false);
        }
        done.run();
    }

    /// KSPROPERTY_CONNECTION_STATE (GET).
    pub fn state(&self) -> u32 {
        self.engine.lock().pin.as_ref().map_or(KSSTATE_STOP, |pin| pin.state)
    }

    /// KSPROPERTY_CONNECTION_STATE (SET) : RUN lance le DMA au format du pin,
    /// tout autre état l'arrête en gardant les lectures.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn set_state(&self, state: u32) -> Result<(), NtStatus> {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let result = {
            let mut engine = self.engine.lock();
            match engine.pin.as_ref().map(|pin| pin.format) {
                None => Err(STATUS_DEVICE_NOT_READY),
                Some(format) => {
                    let result = if state == KSSTATE_RUN && !engine.running {
                        engine.ring.start(&format).map(|()| {
                            engine.running = true;
                            engine.seen = 0;
                        })
                    } else {
                        if state != KSSTATE_RUN {
                            engine.halt(&mut done);
                        }
                        Ok(())
                    };
                    if result.is_ok() {
                        engine.pin.as_mut().expect("the pin is open").state = state;
                    }
                    self.update_active(engine.running);
                    result
                }
            }
        };
        done.run();
        result
    }

    /// IOCTL_KS_READ_STREAM : une lecture de `extent` octets vers `address`,
    /// d'en-tête `header` (le tampon de sortie). Elle attend en file ; une
    /// lecture vide finit tout de suite, une lecture pendant la remise à
    /// zéro ou sans pin finit avec `STATUS_DEVICE_NOT_READY`.
    ///
    /// # Errors
    /// `STATUS_INSUFFICIENT_RESOURCES`, `request` jamais finie, si la file est
    /// pleine ([`MOST_READS`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn read(&self, request: Arc<Request>, header: Vec<u8>, address: u32, extent: usize) -> Result<(), NtStatus> {
        let mut result = Ok(());
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            let read = Read { request, header, address, extent, data: Vec::new() };
            match engine.pin.as_mut() {
                Some(pin) if !pin.resetting && extent > 0 && pin.reads.len() >= MOST_READS => {
                    result = Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                Some(pin) if !pin.resetting && extent > 0 => pin.reads.push_back(read),
                Some(pin) if !pin.resetting => read.completed(STATUS_SUCCESS, &mut done),
                _ => read.completed(STATUS_DEVICE_NOT_READY, &mut done),
            }
        }
        done.run();
        result
    }

    /// IOCTL_KS_RESET_STATE : KSRESET_BEGIN (`begin`) finit les lectures
    /// avec ce qu'elles ont reçu, oublie ce que l'anneau tient et remet la
    /// position à 0 ; KSRESET_END laisse de nouveau entrer les lectures.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn reset(&self, begin: bool) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            if engine.running {
                // The DMA writes whole frames from the start of the ring:
                // the rest of the frame it is in goes to the next read.
                let position = engine.ring.position() % engine.ring.bytes();
                let frame = engine.pin.as_ref().map_or(1, |pin| usize::from(pin.format.block_align));
                engine.seen = position - position % frame;
            }
            if let Some(pin) = engine.pin.as_mut() {
                pin.resetting = begin;
                if begin {
                    for read in core::mem::take(&mut pin.reads) {
                        read.completed(STATUS_CANCELLED, &mut done);
                    }
                    pin.captured = 0;
                }
            }
        }
        done.run();
    }

    /// NtCancelIoFile : les lectures du thread `thread` finissent avec ce
    /// qu'elles ont reçu (`STATUS_CANCELLED`) ; celles des autres restent.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn cancel(&self, thread: u32) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            engine.collect(&mut done);
            if let Some(pin) = engine.pin.as_mut() {
                let (cancelled, kept) = core::mem::take(&mut pin.reads)
                    .into_iter()
                    .partition::<VecDeque<_>, _>(|read| read.request.requester().thread_id() == thread);
                pin.reads = kept;
                for read in cancelled {
                    read.completed(STATUS_CANCELLED, &mut done);
                }
            }
        }
        done.run();
    }

    /// KSAUDIO_POSITION : les octets captés (donnés aux lectures) depuis
    /// l'ouverture ou la dernière remise à zéro.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn position(&self) -> u64 {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let position = {
            let mut engine = self.engine.lock();
            engine.collect(&mut done);
            engine.pin.as_ref().map_or(0, |pin| pin.captured)
        };
        done.run();
        position
    }

    /// Un passage du thread du son : ce que le DMA a écrit va aux lectures.
    /// Rend si le DMA tourne.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn pump(&self) -> bool {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let running = {
            let mut engine = self.engine.lock();
            engine.collect(&mut done);
            engine.running
        };
        done.run();
        running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ks::KSSTATE_PAUSE;
    use alloc::boxed::Box;
    use alloc::vec;
    use io_manager::request::Requester;

    /// An input ring in memory that the test fills (`record`), as the DMA
    /// would.
    struct FakeRing {
        bytes: Vec<u8>,
        position: usize,
        running: bool,
        starts: u32,
        /// The next byte value `record` writes.
        next: u8,
    }

    const RING: usize = 4096;

    impl InputRing for FakeRing {
        fn bytes(&self) -> usize {
            self.bytes.len()
        }
        fn position(&mut self) -> usize {
            self.position
        }
        fn read(&self, offset: usize, out: &mut [u8]) {
            out.copy_from_slice(&self.bytes[offset..offset + out.len()]);
        }
        fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
            assert_eq!(format.bits_per_sample, 16);
            self.running = true;
            self.position = 0;
            self.starts += 1;
            Ok(())
        }
        fn stop(&mut self) {
            self.running = false;
        }
    }

    fn capture() -> Capture<FakeRing> {
        Capture::new(FakeRing { bytes: vec![0; RING], position: 0, running: false, starts: 0, next: 1 })
    }

    /// The DMA writes `count` bytes, numbered on from the last.
    fn record(capture: &Capture<FakeRing>, count: usize) {
        let mut engine = capture.engine.lock();
        let ring = &mut engine.ring;
        assert!(ring.running, "the DMA writes only while it runs");
        for _ in 0..count {
            let at = ring.position;
            ring.bytes[at] = ring.next;
            ring.next = ring.next.wrapping_add(1).max(1);
            ring.position = (at + 1) % RING;
        }
    }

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

    /// The format of most tests: a frame of two bytes, so that the counts
    /// they record need only be even.
    fn mono() -> WaveFormat {
        WaveFormat { channels: 1, block_align: 2, avg_bytes_per_sec: 88_200, ..stereo() }
    }

    /// What a read's end gave its caller.
    #[derive(Default)]
    struct End {
        status: Option<NtStatus>,
        data_used: u32,
        data: Vec<u8>,
        address: u32,
        finished: u32,
    }

    struct Caller {
        thread: u32,
        end: Arc<KSpinLock<End>>,
    }

    impl Requester for Caller {
        fn thread_id(&self) -> u32 {
            self.thread
        }
        fn abandoned(&self) -> bool {
            false
        }
        fn deliver(&self, completed: &Completed, increment: u8) {
            assert_eq!(increment, IO_SOUND_INCREMENT, "what a sound driver gives");
            assert_eq!(completed.information, 48);
            let mut end = self.end.lock();
            end.finished += 1;
            end.status = Some(completed.status);
            end.data_used = u32::from_le_bytes(completed.data[36..40].try_into().unwrap());
            assert_eq!(&completed.data[..4], &48u32.to_le_bytes(), "the rest of the header is kept");
            if let Some(write) = completed.writes.first() {
                end.address = write.address;
                end.data = write.bytes.clone();
            }
            assert!(completed.writes.len() <= 1);
        }
    }

    /// A read of `extent` bytes by `thread`, to 0x1000.
    fn read_of(capture: &Capture<FakeRing>, thread: u32, extent: usize) -> Arc<KSpinLock<End>> {
        let end = Arc::new(KSpinLock::new(End::default()));
        let request = Request::new(1, Box::new(Caller { thread, end: end.clone() }));
        let mut header = vec![0u8; 48];
        header[..4].copy_from_slice(&48u32.to_le_bytes());
        header[32..36].copy_from_slice(&(extent as u32).to_le_bytes());
        capture.read(request, header, 0x1000, extent).unwrap();
        end
    }

    fn read(capture: &Capture<FakeRing>, extent: usize) -> Arc<KSpinLock<End>> {
        read_of(capture, 8, extent)
    }

    fn numbered(from: u8, count: usize) -> Vec<u8> {
        let mut value = from;
        (0..count)
            .map(|_| {
                let byte = value;
                value = value.wrapping_add(1).max(1);
                byte
            })
            .collect()
    }

    #[test]
    fn reads_wait_until_the_pin_runs_then_end_full_in_order() {
        let capture = capture();
        capture.open(mono()).unwrap();
        let first = read(&capture, 100);
        let second = read(&capture, 60);
        assert!(!capture.pump() && first.lock().status.is_none(), "stopped: the reads wait");
        capture.set_state(KSSTATE_RUN).unwrap();
        assert!(capture.active().is_set());
        record(&capture, 80);
        assert!(capture.pump());
        assert!(first.lock().status.is_none(), "a read ends only full");
        record(&capture, 50);
        capture.pump();
        let end = first.lock();
        assert_eq!((end.status, end.data_used, end.address), (Some(STATUS_SUCCESS), 100, 0x1000));
        assert_eq!(end.data, numbered(1, 100), "the bytes the DMA wrote, in order");
        drop(end);
        assert!(second.lock().status.is_none());
        record(&capture, 30);
        capture.pump();
        assert_eq!(second.lock().data, numbered(101, 60));
        assert_eq!(capture.position(), 160);
        assert_eq!(first.lock().finished, 1);
    }

    #[test]
    fn the_ring_wraps_and_nothing_is_kept_without_a_read() {
        let capture = capture();
        capture.open(mono()).unwrap();
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, RING - 100);
        capture.pump();
        assert_eq!(capture.position(), 0, "no read: the data is lost");
        let read = read(&capture, 300);
        record(&capture, 300);
        capture.pump();
        let end = read.lock();
        assert_eq!(end.data_used, 300);
        let start = ((RING - 100) % 255 + 1) as u8;
        assert_eq!(end.data, numbered(start, 300), "across the ring's end");
    }

    #[test]
    fn only_whole_frames_are_taken() {
        let capture = capture();
        capture.open(stereo()).unwrap();
        let read = read(&capture, 8);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 6);
        capture.pump();
        assert_eq!(capture.position(), 4, "the half frame waits");
        record(&capture, 2);
        capture.pump();
        let end = read.lock();
        assert_eq!((end.status, &end.data), (Some(STATUS_SUCCESS), &numbered(1, 8)));
    }

    #[test]
    fn reads_that_cut_a_frame_keep_the_stream_whole() {
        let capture = capture();
        capture.open(stereo()).unwrap();
        let first = read(&capture, 6);
        let second = read(&capture, 6);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 12);
        capture.pump();
        {
            let end = first.lock();
            assert_eq!((end.status, &end.data), (Some(STATUS_SUCCESS), &numbered(1, 6)));
        }
        let end = second.lock();
        assert_eq!(
            (end.status, &end.data),
            (Some(STATUS_SUCCESS), &numbered(7, 6)),
            "the second read goes on with the frame the first one cut"
        );
    }

    #[test]
    fn pausing_keeps_the_reads_and_what_was_written() {
        let capture = capture();
        capture.open(mono()).unwrap();
        let read = read(&capture, 100);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 40);
        capture.set_state(KSSTATE_PAUSE).unwrap();
        assert!(!capture.active().is_set() && !capture.engine.lock().ring.running);
        assert_eq!(capture.position(), 40, "what the DMA wrote before the pause is taken");
        assert!(read.lock().status.is_none());
        capture.set_state(KSSTATE_RUN).unwrap();
        assert_eq!(capture.engine.lock().ring.starts, 2);
        record(&capture, 60);
        capture.pump();
        let end = read.lock();
        assert_eq!(end.data_used, 100);
        assert_eq!(&end.data[..40], &numbered(1, 40)[..]);
    }

    /// A stopped pin ends no read: without a bound, a program filled the
    /// kernel's memory with them.
    #[test]
    fn the_queue_of_a_stopped_pin_is_bounded() {
        let capture = capture();
        capture.open(mono()).unwrap();
        let kept: Vec<_> = (0..1024).map(|_| read(&capture, 100)).collect();
        let end = Arc::new(KSpinLock::new(End::default()));
        let refused = || {
            let request = Request::new(1, Box::new(Caller { thread: 8, end: end.clone() }));
            capture.read(request, vec![0; 48], 0x1000, 100) == Err(STATUS_INSUFFICIENT_RESOURCES)
        };
        assert!(refused());
        assert_eq!(end.lock().finished, 0, "its caller finishes it");
        read(&capture, 0); // Ends now: it does not wait.
        capture.cancel(8);
        assert!(kept.iter().all(|end| end.lock().finished == 1));
        assert!(!refused(), "room again");
    }

    #[test]
    fn a_reset_ends_the_reads_with_what_they_have() {
        let capture = capture();
        capture.open(mono()).unwrap();
        let first = read(&capture, 100);
        let second = read(&capture, 100);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 30);
        capture.pump();
        record(&capture, 20);
        capture.reset(true);
        {
            let end = first.lock();
            assert_eq!((end.status, end.data_used), (Some(STATUS_CANCELLED), 30), "the bytes taken, not the ring's");
            assert_eq!(end.data, numbered(1, 30));
        }
        let end = second.lock();
        assert_eq!((end.status, end.data_used, end.data.len()), (Some(STATUS_CANCELLED), 0, 0));
        drop(end);
        assert_eq!(capture.position(), 0);
        let refused = read(&capture, 10);
        assert_eq!(refused.lock().status, Some(STATUS_DEVICE_NOT_READY), "during the reset");
        capture.reset(false);
        let after = read(&capture, 10);
        record(&capture, 10);
        capture.pump();
        let end = after.lock();
        assert_eq!(end.data, numbered(51, 10), "what the ring held at the reset is dropped");
    }

    #[test]
    fn a_reset_in_the_middle_of_a_frame_keeps_the_channels_in_place() {
        let capture = capture();
        capture.open(stereo()).unwrap();
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 6);
        capture.reset(true);
        capture.reset(false);
        let read = read(&capture, 8);
        record(&capture, 6);
        capture.pump();
        let end = read.lock();
        assert_eq!(
            (end.status, &end.data),
            (Some(STATUS_SUCCESS), &numbered(5, 8)),
            "the frame cut by the reset comes whole"
        );
    }

    #[test]
    fn a_cancel_ends_the_reads_of_its_thread_only() {
        let capture = capture();
        capture.open(mono()).unwrap();
        let mine = read_of(&capture, 4, 50);
        let theirs = read_of(&capture, 8, 50);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 20);
        capture.cancel(4);
        let end = mine.lock();
        assert_eq!((end.status, end.data_used), (Some(STATUS_CANCELLED), 20));
        drop(end);
        record(&capture, 50);
        capture.pump();
        let end = theirs.lock();
        assert_eq!((end.status, &end.data), (Some(STATUS_SUCCESS), &numbered(21, 50)));
    }

    #[test]
    fn closing_stops_the_dma_and_ends_the_reads() {
        let capture = capture();
        capture.open(mono()).unwrap();
        assert_eq!(capture.open(stereo()), Err(STATUS_INSUFFICIENT_RESOURCES), "one pin at a time");
        let read = read(&capture, 100);
        capture.set_state(KSSTATE_RUN).unwrap();
        record(&capture, 10);
        capture.close();
        assert!(!capture.engine.lock().ring.running && !capture.active().is_set());
        assert_eq!(read.lock().data_used, 10);
        assert_eq!(capture.state(), KSSTATE_STOP);
        capture.open(mono()).unwrap();
    }

    #[test]
    fn formats_outside_the_converter_are_refused() {
        let capture = capture();
        let mono = WaveFormat { channels: 1, block_align: 2, avg_bytes_per_sec: 88_200, ..stereo() };
        capture.open(mono).unwrap();
        capture.close();
        let eight_bits = WaveFormat { bits_per_sample: 8, block_align: 2, ..stereo() };
        assert_eq!(capture.open(eight_bits), Err(STATUS_NO_MATCH));
        assert_eq!(capture.open(WaveFormat { samples_per_sec: 22050, ..stereo() }), Err(STATUS_NO_MATCH));
        let empty = read(&capture, 0);
        assert_eq!(empty.lock().status, Some(STATUS_DEVICE_NOT_READY), "no pin");
        capture.open(stereo()).unwrap();
        let empty = read(&capture, 0);
        let end = empty.lock();
        assert_eq!((end.status, end.data_used), (Some(STATUS_SUCCESS), 0));
    }
}
