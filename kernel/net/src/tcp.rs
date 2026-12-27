//! TCP: the connections, the ports that listen, and the ends that outlive their
//! program.
//!
//! **Listening.** `smoltcp` has no queue of connections: a socket that listens
//! becomes the connection of the first SYN. Mino keeps no such socket ready.
//! It reads each frame before `smoltcp` does ([`asked`]); one that asks for a
//! connection to a port that listens gets a socket made for it, the *door*, taken
//! away after the frame if it did not serve. A connection that exists never
//! shares its ends with a door: `smoltcp` gives a segment to the first socket that
//! accepts it, and a late copy of a SYN would otherwise take its segments.
//!
//! **Closing.** A program that closes its socket leaves the connection to the
//! stack, an *orphan*, which sends what waits, then its end, and hears the
//! other's. One with data that no one read, or that receives more, is reset, as
//! on XP: the other machine learns that they are lost. An orphan that gets no
//! answer has [`PATIENCE`].
//!
//! **Calling again.** The machine that Mino calls may still have a connection
//! between the same ends, whose last acknowledgement it never got. It does not
//! answer the call, it says its end again. Only a refusal makes it forget that
//! connection, and `smoltcp` refuses nothing but a plain acknowledgement: what
//! comes there is made one ([`Tcp::hear_caller`]).
//!
//! **Time.** `smoltcp` resends without end. Its own limit (`set_timeout`) counts
//! from the last segment received, even on a connection where nothing waits: it
//! is set only while data waits for its acknowledgement. The rest, the
//! opening and the end, has its time here ([`Connection::until`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, CongestionControl, State};
use smoltcp::time::Duration;
use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpAddress, IpListenEndpoint, IpProtocol, Ipv4Packet, TcpPacket};

use crate::udp::endpoint;

/// The most connections at once, those of the programs, those that wait for one
/// and the orphans: each has its buffers.
const CONNECTIONS: usize = 256;
/// What a connection holds of what it received, and of what it sent.
const RECEIVE_BYTES: usize = 64 * 1024;
const SEND_BYTES: usize = 16 * 1024;
/// The most connections that wait for a program on one port.
const LARGEST_BACKLOG: usize = 200;

/// A second, in 100 ns.
const SECOND: u64 = 10_000_000;
/// How long the other machine has to answer a call (as on XP), and to end one it
/// made.
const OPENING: u64 = 21 * SECOND;
/// How long nothing may come from it while data waits for its acknowledgement.
/// `smoltcp` asks a machine that has no room for more whether it has some every
/// 60 s in the end: one such question may be lost.
const SILENCE: u64 = 130 * SECOND;
/// How long it has to acknowledge the end of a connection, and to take what an
/// orphan still had for it.
const PATIENCE: u64 = 60 * SECOND;
/// How long a reset has to leave: its neighbour may have gone.
const RESET: u64 = SECOND;

/// A connection: given back once, by [`Stack::close_tcp`](crate::Stack::close_tcp)
/// or [`Stack::abort_tcp`](crate::Stack::abort_tcp).
#[derive(Debug, PartialEq, Eq)]
pub struct TcpConnection(u64);

/// A port that listens: given back once, by
/// [`Stack::close_listener`](crate::Stack::close_listener).
#[derive(Debug, PartialEq, Eq)]
pub struct TcpListener(u64);

/// Where a connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    /// The other machine has not answered yet.
    Connecting,
    /// Even once one of the two has nothing more to send, or both.
    Connected,
    /// The other machine refused it.
    Refused,
    /// The other machine did not answer in time: to the call, or to what was sent.
    Silent,
    /// The other machine cut it, or Mino lost the address it was on. What it
    /// received before can still be read.
    Reset,
}

/// Why a connection was not even asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// No machine has this address, or no program this port.
    Address,
    /// No route leads to this address.
    Unreachable,
    /// The call is from an address that cannot reach this one (127.0.0.1).
    Source,
    /// There is one already between these two ends.
    InUse,
    /// Too many connections.
    Full,
}

/// Whose a connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Program,
    /// It waits for a program to accept it, on this port.
    Listener(u64),
    /// An orphan.
    Nobody,
}

struct Connection {
    /// `None` once `smoltcp` has nothing more to do for it.
    socket: Option<SocketHandle>,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    owner: Owner,
    state: TcpState,
    /// When it is over, unless something comes, in 100 ns.
    until: Option<u64>,
    /// What waited for its acknowledgement when `until` was set.
    unsent: usize,
    /// The program has nothing more to send; nor has the other machine.
    finished: bool,
    ended: bool,
    /// What it received, once its socket is gone.
    rest: VecDeque<u8>,
}

/// A port that listens.
struct Listener {
    /// `None`: all the addresses of the machine.
    address: Option<Ipv4Addr>,
    port: u16,
    backlog: usize,
    /// The connections that a program can accept, the oldest first.
    ready: VecDeque<u64>,
}

/// A socket that listens for the frame about to be read.
struct Door {
    socket: SocketHandle,
    listener: u64,
    local: SocketAddrV4,
    remote: SocketAddrV4,
}

pub(crate) struct Tcp {
    /// By their identifier: the oldest first.
    connections: BTreeMap<u64, Connection>,
    listeners: BTreeMap<u64, Listener>,
    door: Option<Door>,
    /// The last identifier; none is given twice.
    last: u64,
}

type Sockets = SocketSet<'static>;

/// The ends of the connection that `frame` asks for: Mino's, the other's.
pub(crate) fn asked(frame: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4)> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let packet = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
    if packet.next_header() != IpProtocol::Tcp || packet.more_frags() || packet.frag_offset() != 0 {
        return None;
    }
    let (from, to) = (packet.src_addr(), packet.dst_addr());
    let segment = TcpPacket::new_checked(packet.payload()).ok()?;
    let opens = segment.syn() && !segment.ack() && !segment.rst() && !segment.fin();
    // `smoltcp` checks them too: a door for a damaged frame would be for nothing.
    let whole = opens && packet.verify_checksum() && segment.verify_checksum(&from.into(), &to.into());
    whole.then(|| (SocketAddrV4::new(to, segment.dst_port()), SocketAddrV4::new(from, segment.src_port())))
}

/// Makes the segment of `frame` a plain acknowledgement, if it acknowledges
/// something, pushes data or says an end, is whole, and goes between ends that
/// `chosen` takes: Mino's, the other's.
fn make_plain(frame: &mut [u8], chosen: impl Fn((SocketAddrV4, SocketAddrV4)) -> bool) -> Option<()> {
    let mut ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let mut packet = Ipv4Packet::new_checked(ethernet.payload_mut()).ok()?;
    if packet.next_header() != IpProtocol::Tcp || packet.more_frags() || packet.frag_offset() != 0 {
        return None;
    }
    let (from, to) = (packet.src_addr(), packet.dst_addr());
    let mut segment = TcpPacket::new_checked(packet.payload_mut()).ok()?;
    let says_more = segment.ack() && (segment.fin() || segment.psh()) && !segment.syn() && !segment.rst();
    let ends = (SocketAddrV4::new(to, segment.dst_port()), SocketAddrV4::new(from, segment.src_port()));
    // A damaged one stays so.
    if says_more && chosen(ends) && segment.verify_checksum(&from.into(), &to.into()) {
        segment.set_fin(false);
        segment.set_psh(false);
        segment.fill_checksum(&from.into(), &to.into());
    }
    Some(())
}

/// A buffer of `length` bytes, or `None` without memory for it.
fn buffer(length: usize) -> Option<tcp::SocketBuffer<'static>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).ok()?;
    bytes.resize(length, 0);
    Some(tcp::SocketBuffer::new(bytes))
}

fn socket() -> Option<tcp::Socket<'static>> {
    let mut socket = tcp::Socket::new(buffer(RECEIVE_BYTES)?, buffer(SEND_BYTES)?);
    socket.set_congestion_control(CongestionControl::Reno);
    Some(socket)
}

/// Moves all that `socket` received to the end of `rest`; whether there was
/// memory for it.
fn empty(socket: &mut tcp::Socket, rest: &mut VecDeque<u8>) -> bool {
    if rest.try_reserve_exact(socket.recv_queue()).is_err() {
        return false;
    }
    // In two parts at most: the buffer is a ring.
    while socket.can_recv() && socket.recv(|bytes| (bytes.len(), rest.extend(&*bytes))).is_ok() {}
    true
}

impl Connection {
    fn new(socket: SocketHandle, (local, remote): (SocketAddrV4, SocketAddrV4), owner: Owner, until: u64) -> Self {
        Self {
            socket: Some(socket),
            local,
            remote,
            owner,
            state: TcpState::Connecting,
            until: Some(until),
            unsent: 0,
            finished: false,
            ended: false,
            rest: VecDeque::new(),
        }
    }

    /// It must be over at `now` + `time`, unless less waits by then.
    fn limit(&mut self, unsent: usize, until: u64) {
        if self.until.is_none() || unsent < self.unsent {
            self.until = Some(until);
        }
        self.unsent = unsent;
    }

    /// Whether both have sent all they had.
    fn is_done(&self) -> bool {
        self.finished && self.ended
    }

    fn is_over(&self, now: u64) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

/// What a look at a connection decides.
enum Verdict {
    Stays,
    /// Nothing is left of it.
    Goes,
    /// Both ends are sent: its socket only waits for late segments, and forgets
    /// what no one read when it is done.
    Rests,
}

impl Tcp {
    pub(crate) fn new() -> Self {
        Self { connections: BTreeMap::new(), listeners: BTreeMap::new(), door: None, last: 0 }
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.connections.len()
    }

    /// The machines that the connections go to, as many times as they do.
    pub(crate) fn remotes(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.connections.values().filter(|connection| connection.socket.is_some()).map(|to| *to.remote.ip())
    }

    fn identifier(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    fn state_of(connection: &Connection, sockets: &Sockets) -> State {
        connection.socket.map_or(State::Closed, |socket| sockets.get::<tcp::Socket>(socket).state())
    }

    fn remove(&mut self, sockets: &mut Sockets, id: u64) {
        if let Some(socket) = self.connections.remove(&id).and_then(|connection| connection.socket) {
            sockets.remove(socket);
        }
    }

    /// Whether one more connection can be, if need be instead of the oldest
    /// orphan that only waits for late segments.
    fn make_room(&mut self, sockets: &mut Sockets) -> bool {
        if self.connections.len() < CONNECTIONS {
            return true;
        }
        let resting = self.connections.iter().find(|(_, connection)| {
            connection.owner == Owner::Nobody && Self::state_of(connection, sockets) == State::TimeWait
        });
        let Some((&id, _)) = resting else { return false };
        self.remove(sockets, id);
        true
    }

    /// Whether a connection, orphans included, has `port` on Mino's side.
    pub(crate) fn holds(&self, port: u16) -> bool {
        self.connections.values().any(|connection| connection.local.port() == port)
    }

    /// Whether no connection has these ends. An orphan that only waits for late
    /// segments leaves them.
    fn free_ends(&mut self, sockets: &mut Sockets, local: SocketAddrV4, remote: SocketAddrV4) -> bool {
        let same: Vec<u64> = self
            .connections
            .iter()
            .filter(|(_, connection)| (connection.local, connection.remote) == (local, remote))
            .map(|(&id, _)| id)
            .collect();
        same.into_iter().all(|id| {
            let connection = &self.connections[&id];
            match Self::state_of(connection, sockets) {
                State::Closed => true,
                State::TimeWait if connection.owner == Owner::Nobody => {
                    self.remove(sockets, id);
                    true
                }
                _ => false,
            }
        })
    }

    /// Asks `remote` for a connection from `local`.
    pub(crate) fn connect(
        &mut self,
        sockets: &mut Sockets,
        interface: &mut Interface,
        (local, remote): (SocketAddrV4, SocketAddrV4),
        now: u64,
    ) -> Result<TcpConnection, ConnectError> {
        if !self.free_ends(sockets, local, remote) {
            return Err(ConnectError::InUse);
        }
        if !self.make_room(sockets) {
            return Err(ConnectError::Full);
        }
        let mut socket = socket().ok_or(ConnectError::Full)?;
        let id = self.identifier();
        socket.connect(interface.context(), endpoint(remote), endpoint(local)).map_err(|_| ConnectError::Address)?;
        let socket = sockets.add(socket);
        self.connections.insert(id, Connection::new(socket, (local, remote), Owner::Program, now + OPENING));
        Ok(TcpConnection(id))
    }

    /// Listens on `port` of `address`, or of all of them.
    pub(crate) fn listen(&mut self, address: Option<Ipv4Addr>, port: u16, backlog: usize) -> TcpListener {
        let id = self.identifier();
        let backlog = backlog.clamp(1, LARGEST_BACKLOG);
        self.listeners.insert(id, Listener { address, port, backlog, ready: VecDeque::new() });
        TcpListener(id)
    }

    /// Closes `listener`: those who wait there are cut.
    pub(crate) fn close_listener(&mut self, sockets: &mut Sockets, listener: TcpListener, now: u64) {
        self.listeners.remove(&listener.0);
        let waiting = Owner::Listener(listener.0);
        let waiting: Vec<u64> =
            self.connections.iter().filter(|(_, connection)| connection.owner == waiting).map(|(&id, _)| id).collect();
        for id in waiting {
            self.cut(sockets, id, now);
        }
    }

    /// Whether a connection waits to be accepted.
    pub(crate) fn has_ready(&self, listener: &TcpListener) -> bool {
        self.listeners.get(&listener.0).is_some_and(|listener| !listener.ready.is_empty())
    }

    /// The oldest connection that waits, which is the program's from now on.
    pub(crate) fn accept(&mut self, listener: &TcpListener) -> Option<TcpConnection> {
        let id = self.listeners.get_mut(&listener.0)?.ready.pop_front()?;
        self.connections.get_mut(&id)?.owner = Owner::Program;
        Some(TcpConnection(id))
    }

    /// The listener that a call to `local` is for, that of this very address first,
    /// and its backlog.
    fn listener_of(&self, local: SocketAddrV4) -> Option<(u64, usize)> {
        let of = |address: Option<Ipv4Addr>| {
            self.listeners.iter().find(|(_, listener)| (listener.address, listener.port) == (address, local.port()))
        };
        of(Some(*local.ip())).or_else(|| of(None)).map(|(&id, listener)| (id, listener.backlog))
    }

    /// Before `smoltcp` reads `frame`: to a call without an answer, only what a
    /// segment acknowledges matters (RFC 9293, 3.10.7.3). If it is not the call,
    /// a refusal is due, even to an end or to data.
    pub(crate) fn hear_caller(&self, sockets: &Sockets, frame: &mut [u8]) {
        make_plain(frame, |ends| {
            self.connections.values().any(|connection| {
                (connection.local, connection.remote) == ends && Self::state_of(connection, sockets) == State::SynSent
            })
        });
    }

    /// Before a frame that asks for a connection between `local` and `remote`:
    /// makes a socket for it, if a program listens there and has room. Without
    /// one, `smoltcp` refuses the connection.
    pub(crate) fn open_door(&mut self, sockets: &mut Sockets, local: SocketAddrV4, remote: SocketAddrV4) {
        // Those that were given up listen again: this frame is not for them.
        let given_up: Vec<u64> = self
            .connections
            .iter()
            .filter(|(_, connection)| Self::state_of(connection, sockets) == State::Listen)
            .map(|(&id, _)| id)
            .collect();
        given_up.into_iter().for_each(|id| self.remove(sockets, id));

        let Some((id, backlog)) = self.listener_of(local) else { return };
        let owner = Owner::Listener(id);
        let waiting = self.connections.values().filter(|connection| connection.owner == owner).count();
        if waiting >= backlog || !self.free_ends(sockets, local, remote) || !self.make_room(sockets) {
            return;
        }
        let Some(mut socket) = socket() else { return };
        let here = IpListenEndpoint { addr: Some(IpAddress::Ipv4(*local.ip())), port: local.port() };
        if socket.listen(here).is_ok() {
            self.door = Some(Door { socket: sockets.add(socket), listener: id, local, remote });
        }
    }

    /// After the frame: the door is a connection, or goes.
    pub(crate) fn close_door(&mut self, sockets: &mut Sockets, now: u64) {
        let Some(Door { socket, listener, local, remote }) = self.door.take() else { return };
        let served = sockets.get::<tcp::Socket>(socket).state() == State::SynReceived;
        if served {
            let id = self.identifier();
            let owner = Owner::Listener(listener);
            self.connections.insert(id, Connection::new(socket, (local, remote), owner, now + OPENING));
        } else {
            sockets.remove(socket);
        }
    }

    /// Looks at the connections once frames were read, and before anything is
    /// sent.
    pub(crate) fn update(&mut self, sockets: &mut Sockets, now: u64) {
        let mut verdicts = Vec::new();
        for (&id, connection) in &mut self.connections {
            let before = connection.state;
            let verdict = match connection.owner {
                Owner::Nobody => Self::look_at_orphan(connection, sockets, now),
                Owner::Program | Owner::Listener(_) => Self::look(connection, sockets, now),
            };
            if let (Owner::Listener(listener), TcpState::Connecting, TcpState::Connected) =
                (connection.owner, before, connection.state)
            {
                if let Some(listener) = self.listeners.get_mut(&listener) {
                    listener.ready.push_back(id);
                }
            }
            if !matches!(verdict, Verdict::Stays) {
                verdicts.push((id, verdict));
            }
        }
        for (id, verdict) in verdicts {
            match verdict {
                Verdict::Stays => {}
                Verdict::Goes => self.remove(sockets, id),
                Verdict::Rests => self.rest(sockets, id, now),
            }
        }
    }

    fn look(connection: &mut Connection, sockets: &mut Sockets, now: u64) -> Verdict {
        let Some(handle) = connection.socket else { return Verdict::Stays };
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        match socket.state() {
            // The other machine gave up before it was connected.
            State::Listen => return Verdict::Goes,
            State::SynSent | State::SynReceived => {
                if !connection.is_over(now) {
                    return Verdict::Stays;
                }
                if connection.owner != Owner::Program {
                    return Verdict::Goes;
                }
                // Nobody is there to hear of a reset.
                connection.state = TcpState::Silent;
                connection.until = None;
                sockets.remove(handle);
                connection.socket = None;
                return Verdict::Stays;
            }
            State::Closed => {
                connection.until = None;
                connection.state = match connection.state {
                    TcpState::Connecting => TcpState::Refused,
                    TcpState::Connected if !connection.is_done() => TcpState::Reset,
                    state => state,
                };
                return Verdict::Stays;
            }
            _ => {}
        }
        if connection.state == TcpState::Connecting {
            connection.state = TcpState::Connected;
            connection.until = None;
        }
        connection.ended |=
            matches!(socket.state(), State::CloseWait | State::LastAck | State::Closing | State::TimeWait);
        let unsent = socket.send_queue();
        socket.set_timeout((unsent > 0).then_some(Duration::from_micros(SILENCE / 10)));
        match socket.state() {
            State::TimeWait => return Verdict::Rests,
            // Its end waits for its acknowledgement.
            State::FinWait1 | State::Closing | State::LastAck if unsent == 0 => {
                connection.limit(unsent, now + PATIENCE);
                if connection.is_over(now) {
                    connection.state = TcpState::Silent;
                    connection.until = None;
                    socket.abort();
                }
            }
            _ => connection.until = None,
        }
        Verdict::Stays
    }

    fn look_at_orphan(connection: &mut Connection, sockets: &mut Sockets, now: u64) -> Verdict {
        let Some(handle) = connection.socket else { return Verdict::Goes };
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if socket.state() == State::Closed {
            // Its reset has left, or nothing had to.
            let gone = socket.remote_endpoint().is_none() || connection.is_over(now);
            return if gone { Verdict::Goes } else { Verdict::Stays };
        }
        let unsent = socket.send_queue();
        socket.set_timeout((unsent > 0).then_some(Duration::from_micros(SILENCE / 10)));
        connection.limit(unsent, now + PATIENCE);
        // No one will read what comes.
        if socket.recv_queue() > 0 || connection.is_over(now) {
            socket.abort();
            connection.until = Some(now + RESET);
        }
        Verdict::Stays
    }

    /// Both ends of the connection `id` are sent: what no one read stays with it,
    /// and its socket, which has yet to acknowledge the other's, waits for late
    /// segments as an orphan.
    fn rest(&mut self, sockets: &mut Sockets, id: u64, now: u64) {
        let Some(connection) = self.connections.get_mut(&id) else { return };
        let Some(handle) = connection.socket else { return };
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        // Without memory, the next look tries again.
        if !empty(socket, &mut connection.rest) {
            return;
        }
        connection.socket = None;
        connection.until = None;
        let ends = (connection.local, connection.remote);
        if self.make_room(sockets) {
            let orphan = self.identifier();
            self.connections.insert(orphan, Connection::new(handle, ends, Owner::Nobody, now + PATIENCE));
        } else {
            // The other machine will say its end again, and be refused.
            sockets.remove(handle);
        }
    }

    /// Once the sockets have sent what they could: `smoltcp` closed those whose
    /// other machine did not acknowledge what it was sent.
    pub(crate) fn expire(&mut self, sockets: &mut Sockets) {
        for connection in self.connections.values_mut() {
            let closed = connection.socket.is_some() && Self::state_of(connection, sockets) == State::Closed;
            if closed && connection.state == TcpState::Connected && !connection.is_done() {
                connection.state = TcpState::Silent;
            }
        }
    }

    /// Mino has no address any more but those that `kept` says: the connections of
    /// the others are cut, without a word, for they have none to say it from.
    pub(crate) fn lose_addresses(&mut self, sockets: &mut Sockets, kept: impl Fn(Ipv4Addr) -> bool) {
        let lost: Vec<u64> = self
            .connections
            .iter()
            .filter(|(_, connection)| !kept(*connection.local.ip()))
            .map(|(&id, _)| id)
            .collect();
        for id in lost {
            let Some(connection) = self.connections.get_mut(&id) else { continue };
            if connection.owner != Owner::Program {
                if let Owner::Listener(listener) = connection.owner {
                    if let Some(listener) = self.listeners.get_mut(&listener) {
                        listener.ready.retain(|&ready| ready != id);
                    }
                }
                self.remove(sockets, id);
                continue;
            }
            // What it received stays: `smoltcp` would forget it.
            if let Some(handle) = connection.socket.take() {
                empty(sockets.get_mut(handle), &mut connection.rest);
                sockets.remove(handle);
                connection.state = TcpState::Reset;
                connection.until = None;
            }
        }
    }

    /// When one of them is over by itself, in 100 ns.
    pub(crate) fn next(&self) -> Option<u64> {
        self.connections.values().filter_map(|connection| connection.until).min()
    }

    fn of<'a>(&self, sockets: &'a mut Sockets, connection: &TcpConnection) -> Option<&'a mut tcp::Socket<'static>> {
        let socket = self.connections.get(&connection.0)?.socket?;
        Some(sockets.get_mut(socket))
    }

    pub(crate) fn state(&self, connection: &TcpConnection) -> TcpState {
        self.connections.get(&connection.0).map_or(TcpState::Reset, |connection| connection.state)
    }

    /// Mino's end, and the other's.
    pub(crate) fn ends(&self, connection: &TcpConnection) -> Option<(SocketAddrV4, SocketAddrV4)> {
        self.connections.get(&connection.0).map(|connection| (connection.local, connection.remote))
    }

    /// Takes what it can of `data` to send it; how much.
    pub(crate) fn send(&mut self, sockets: &mut Sockets, connection: &TcpConnection, data: &[u8]) -> usize {
        if self.state(connection) != TcpState::Connected {
            return 0;
        }
        self.of(sockets, connection).and_then(|socket| socket.send_slice(data).ok()).unwrap_or(0)
    }

    /// Whether what it is given to send leaves at once, even if little, rather
    /// than after what the other machine has not acknowledged yet (Nagle).
    pub(crate) fn set_no_delay(&mut self, sockets: &mut Sockets, connection: &TcpConnection, no_delay: bool) {
        if let Some(socket) = self.of(sockets, connection) {
            socket.set_nagle_enabled(!no_delay);
        }
    }

    pub(crate) fn has_room(&self, sockets: &Sockets, connection: &TcpConnection) -> bool {
        self.connections.get(&connection.0).is_some_and(|connection| {
            connection.state == TcpState::Connected
                && connection.socket.is_some_and(|socket| sockets.get::<tcp::Socket>(socket).can_send())
        })
    }

    /// What it sent that the other machine has not acknowledged.
    pub(crate) fn unsent(&self, sockets: &Sockets, connection: &TcpConnection) -> usize {
        let socket = self.connections.get(&connection.0).and_then(|connection| connection.socket);
        socket.map_or(0, |socket| sockets.get::<tcp::Socket>(socket).send_queue())
    }

    /// Copies what was received in `buffer`, which `peek` leaves there; how much.
    pub(crate) fn receive(
        &mut self,
        sockets: &mut Sockets,
        connection: &TcpConnection,
        buffer: &mut [u8],
        peek: bool,
    ) -> usize {
        let Some(connection) = self.connections.get_mut(&connection.0) else { return 0 };
        if connection.state == TcpState::Connecting {
            return 0;
        }
        if let Some(socket) = connection.socket {
            let socket = sockets.get_mut::<tcp::Socket>(socket);
            let received = if peek { socket.peek_slice(buffer) } else { socket.recv_slice(buffer) };
            return received.unwrap_or(0);
        }
        let length = buffer.len().min(connection.rest.len());
        for (to, from) in buffer.iter_mut().zip(&connection.rest) {
            *to = *from;
        }
        if !peek {
            connection.rest.drain(..length);
        }
        length
    }

    /// The bytes that wait to be read.
    pub(crate) fn received(&self, sockets: &Sockets, connection: &TcpConnection) -> usize {
        self.connections.get(&connection.0).map_or(0, |connection| match connection.socket {
            // Before it is connected, `smoltcp` has nothing to give.
            Some(_) if connection.state == TcpState::Connecting => 0,
            Some(socket) => sockets.get::<tcp::Socket>(socket).recv_queue(),
            None => connection.rest.len(),
        })
    }

    /// Whether the other machine has nothing more to send, and all it sent was
    /// read.
    pub(crate) fn has_ended(&self, sockets: &Sockets, connection: &TcpConnection) -> bool {
        self.state(connection) == TcpState::Connected
            && self.connections.get(&connection.0).is_some_and(|connection| connection.ended)
            && self.received(sockets, connection) == 0
    }

    /// The program has nothing more to send: the end leaves after what waits.
    pub(crate) fn finish(&mut self, sockets: &mut Sockets, connection: &TcpConnection) {
        let Some(connection) = self.connections.get_mut(&connection.0) else { return };
        if connection.state != TcpState::Connected {
            return;
        }
        connection.finished = true;
        if let Some(socket) = connection.socket {
            sockets.get_mut::<tcp::Socket>(socket).close();
        }
    }

    /// Resets the connection `id`, which is nobody's from now on.
    fn cut(&mut self, sockets: &mut Sockets, id: u64, now: u64) {
        let Some(connection) = self.connections.get_mut(&id) else { return };
        let Some(socket) = connection.socket.map(|socket| sockets.get_mut::<tcp::Socket>(socket)) else {
            return self.remove(sockets, id);
        };
        // A call that no one answered has no one to tell.
        if socket.state() == State::SynSent {
            return self.remove(sockets, id);
        }
        socket.abort();
        connection.owner = Owner::Nobody;
        connection.until = Some(now + RESET);
    }

    pub(crate) fn abort(&mut self, sockets: &mut Sockets, connection: TcpConnection, now: u64) {
        self.cut(sockets, connection.0, now);
    }

    /// The program closes `connection`.
    pub(crate) fn close(&mut self, sockets: &mut Sockets, connection: TcpConnection, now: u64) {
        let id = connection.0;
        let Some(connection) = self.connections.get_mut(&id) else { return };
        let Some(socket) = connection.socket.map(|socket| sockets.get_mut::<tcp::Socket>(socket)) else {
            return self.remove(sockets, id);
        };
        if socket.recv_queue() > 0 || connection.state != TcpState::Connected {
            return self.cut(sockets, id, now);
        }
        socket.close();
        connection.owner = Owner::Nobody;
        connection.unsent = socket.send_queue();
        connection.until = Some(now + PATIENCE);
    }
}
