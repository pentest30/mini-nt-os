//! The address of a socket, UDP or TCP: each transport has its own ports.

use abi::afd::{BindData, AFD_SHARE_REUSE};
use abi::ntstatus::{
    NtStatus, STATUS_ADDRESS_ALREADY_EXISTS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_ADDRESS,
    STATUS_INVALID_PARAMETER, STATUS_PROTOCOL_NOT_SUPPORTED,
};
use abi::tdi::TransportAddress;
use io_manager::device_file::Control;
use io_manager::request::Completed;
use net::{Ipv4Addr, SocketAddrV4};

use crate::datagram::Bound;
use crate::endpoint::{done, EndpointFile};
use crate::sockets::State;
use crate::stream::Stream;

/// The ports that AFD chooses among (RFC 6335), and how many they are.
const FIRST_FREE_PORT: u16 = 49152;
const FREE_PORTS: u16 = u16::MAX - FIRST_FREE_PORT + 1;

pub(crate) struct Address {
    /// 0.0.0.0: all the addresses of the machine.
    pub(crate) end: SocketAddrV4,
    /// SO_REUSEADDR: another socket that has it too can take the same address.
    pub(crate) shared: bool,
    /// It was asked for. The socket of an accepted connection has that of the
    /// one that listens, and keeps no one from it.
    pub(crate) bound: bool,
    /// Its rank among the addresses given.
    pub(crate) number: u32,
}

/// The end that `address` names, if it is an IPv4 one.
pub(crate) fn ip(address: Option<TransportAddress>) -> Result<SocketAddrV4, NtStatus> {
    match address.ok_or(STATUS_INVALID_PARAMETER)? {
        TransportAddress::Ip(end) => Ok(end),
        TransportAddress::Other(_) => Err(STATUS_PROTOCOL_NOT_SUPPORTED),
    }
}

impl State {
    /// Whether another socket of the transport has `end`, or a part of it, for
    /// itself.
    fn is_taken(&self, udp: bool, end: SocketAddrV4, shared: bool) -> bool {
        let same = self.endpoints.values().filter(|endpoint| endpoint.is_udp() == udp);
        same.filter_map(|endpoint| endpoint.address()).filter(|other| other.bound).any(|other| {
            let everywhere = other.end.ip().is_unspecified() || end.ip().is_unspecified();
            other.end.port() == end.port() && (everywhere || other.end.ip() == end.ip()) && !(shared && other.shared)
        })
    }

    /// `address` with a port that no socket of the transport has there, nor a
    /// connection that ends without its socket: to the same machine, a call from
    /// there would be refused.
    pub(crate) fn choose(&mut self, udp: bool, address: Ipv4Addr, now: u64) -> Option<SocketAddrV4> {
        let start = (self.random(now) >> 48) as u16 % FREE_PORTS;
        (0..FREE_PORTS)
            .map(|step| SocketAddrV4::new(address, FIRST_FREE_PORT + (start + step) % FREE_PORTS))
            .find(|&end| !self.is_taken(udp, end, false) && (udp || !self.stack.holds_tcp(end.port())))
    }

    /// The rank of one more address.
    pub(crate) fn number(&mut self) -> u32 {
        self.bindings = self.bindings.wrapping_add(1);
        self.bindings
    }
}

impl EndpointFile {
    /// AfdBindSocket. The status block says 0: `msafd` takes what it says for the
    /// handle of a TDI address, which it closes with the socket.
    pub(crate) fn bind(&self, control: &Control) -> Result<Completed, NtStatus> {
        let data = BindData::parse(control.input).ok_or(STATUS_INVALID_PARAMETER)?;
        let end = ip(Some(data.address))?;
        let shared = data.share == AFD_SHARE_REUSE;
        let now = self.sockets.now();
        self.sockets.with(|state, _| {
            let (endpoint, stack) = state.endpoint(self.id)?;
            let (udp, window) = (endpoint.is_udp(), endpoint.receive_window as usize);
            if endpoint.address().is_some() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if !end.ip().is_unspecified() && !stack.owns(*end.ip()) {
                return Err(STATUS_INVALID_ADDRESS);
            }
            let end = match end.port() {
                0 => state.choose(udp, *end.ip(), now).ok_or(STATUS_INSUFFICIENT_RESOURCES)?,
                _ if state.is_taken(udp, end, shared) => return Err(STATUS_ADDRESS_ALREADY_EXISTS),
                _ => end,
            };
            let address = Address { end, shared, bound: true, number: state.number() };
            let (endpoint, stack) = state.endpoint(self.id)?;
            if udp {
                let from = (!end.ip().is_unspecified()).then_some(*end.ip());
                let port = stack.open_udp(from, end.port(), window).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                endpoint.bound = Some(Bound { port, address, peer: None });
            } else {
                endpoint.stream = Some(Stream::new(address));
            }
            Ok(done())
        })
    }
}
