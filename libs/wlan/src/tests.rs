//! La station contre un point d'accès en mémoire, sur une radio qui peut perdre
//! des trames.

use std::vec::Vec;

use crate::ccmp::{Receiver, Sender};
use crate::frame::*;
use crate::handshake::tests::Authenticator;
use crate::handshake::{network_key, GroupKey};
use crate::security::OURS;
use crate::station::*;
use crate::Security;

const US: Address = [2, 0, 0, 0, 0, 1];
const AP: Address = [0x12, 0, 0, 0, 0, 2];
const PEER: Address = [0x22, 0, 0, 0, 0, 3];
const PHRASE: &[u8] = b"correct horse";
const RATES_HEARD: [u8; 8] = [0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24];

fn beacon(from: &Address, name: &[u8], channel: u8, security: Option<&[u8]>) -> Vec<u8> {
    let mut frame = header(BEACON, 0, [&BROADCAST, from, from], 0);
    frame.extend_from_slice(&[0; 8]);
    frame.extend_from_slice(&[100, 0]);
    let private = if security.is_some() { PRIVACY } else { 0 };
    frame.extend_from_slice(&(INFRASTRUCTURE | SHORT_SLOT | private).to_le_bytes());
    push(&mut frame, NAME, name);
    push(&mut frame, RATES, &RATES_HEARD);
    push(&mut frame, 3, &[channel]);
    push(&mut frame, MORE_RATES, &[0x30, 0x48, 0x60, 0x6C]);
    if let Some(security) = security {
        push(&mut frame, SECURITY, security);
    }
    frame
}

/// Un point d'accès, le canal qu'écoute la station, et l'heure.
struct World {
    station: Station,
    keys: Authenticator,
    open: bool,
    channel: u8,
    tuned: u8,
    now: Time,
    silent: bool,
    associated: bool,
    sender: Option<Sender>,
    receiver: Option<Receiver>,
    group: Option<Sender>,
    /// Les trames de la station à perdre, comptées depuis l'association.
    lost: Vec<usize>,
    heard: usize,
    /// Tout ce que la station a émis, et les données qu'on en a tirées.
    air: Vec<Vec<u8>>,
    data: Vec<(Address, u16, Vec<u8>)>,
    status: u16,
}

impl World {
    fn new(security: bool) -> Self {
        Self {
            station: Station::new(US, &[1, 6, 11], [9; 32], 0),
            keys: Authenticator::new(network_key(b"home", PHRASE).unwrap(), US, AP),
            open: !security,
            channel: 6,
            tuned: 0,
            now: 0,
            silent: false,
            associated: false,
            sender: None,
            receiver: None,
            group: None,
            lost: Vec::new(),
            heard: 0,
            air: Vec::new(),
            data: Vec::new(),
            status: 0,
        }
    }

    fn say(&mut self, frame: &[u8]) {
        if self.tuned == self.channel {
            self.station.hear(frame, self.channel, -50, self.now);
        }
    }

    fn manage(&mut self, kind: u8, body: &[u16]) {
        let mut frame = header(kind, 0, [&US, &AP, &AP], 0);
        body.iter().for_each(|word| frame.extend_from_slice(&word.to_le_bytes()));
        self.say(&frame);
    }

    /// Une trame de données du point d'accès, chiffrée par `key`.
    fn frame(to: &Address, from: &Address, kind: u16, data: &[u8], key: Option<(&mut Sender, u8)>) -> Vec<u8> {
        let mut frame = header(DATA, FROM_SYSTEM, [to, &AP, from], 7);
        let body = encapsulate(kind, data);
        match key {
            Some((sender, index)) => {
                assert!(sender.seal(&mut frame, &body));
                frame[HEADER_BYTES + 3] |= index << 6;
            }
            None => frame.extend_from_slice(&body),
        }
        frame
    }

    fn say_keys(&mut self, message: &[u8]) {
        let key = self.sender.as_mut().map(|sender| (sender, 0));
        let frame = Self::frame(&US, &AP, EAPOL, message, key);
        self.say(&frame);
    }

    fn hear(&mut self, frame: Vec<u8>) {
        self.air.push(frame.clone());
        if self.silent || self.tuned != self.channel {
            return;
        }
        assert_eq!((&frame[4..10], &frame[10..16]), (&AP[..], &US[..]));
        match frame[0] {
            AUTHENTICATION => {
                assert_eq!(frame[24..], [0, 0, 1, 0, 0, 0]);
                self.manage(AUTHENTICATION, &[0, 2, self.status]);
            }
            ASSOCIATION_REQUEST => {
                let asked: Vec<_> = elements(&frame[28..]).collect();
                assert_eq!(asked[0], (NAME, &b"home"[..]));
                assert_eq!(asked[1], (RATES, &RATES_HEARD[..]));
                assert_eq!(asked.last().unwrap().0 == SECURITY, !self.open);
                self.associated = true;
                self.manage(ASSOCIATION_RESPONSE, &[1, 0, 0xC001]);
                if !self.open {
                    let first = self.keys.first();
                    self.say_keys(&first);
                }
            }
            DATA => {
                self.heard += 1;
                if !self.lost.contains(&self.heard) {
                    self.hear_data(&frame);
                }
            }
            DEAUTHENTICATION => self.associated = false,
            other => panic!("frame {other:#x}"),
        }
    }

    fn hear_data(&mut self, bytes: &[u8]) {
        let to: Address = bytes[16..22].try_into().unwrap();
        let frame = Frame {
            kind: bytes[0],
            flags: bytes[1],
            to: AP,
            from: US,
            third: to,
            sequence: 0,
            priority: None,
            header: &bytes[..24],
            body: &bytes[24..],
        };
        let body = match &mut self.receiver {
            Some(receiver) => receiver.open(&frame).expect("sealed by the key in place"),
            None => frame.body.to_vec(),
        };
        let (kind, data) = payload(&body).unwrap();
        if kind != EAPOL {
            return self.data.push((to, kind, data.to_vec()));
        }
        // Le deuxième message a des données, le quatrième non.
        if data.len() > 99 {
            if self.keys.second(data) {
                let third = self.keys.third();
                self.say_keys(&third);
            }
        } else {
            assert!(self.keys.confirmed(data));
            if self.receiver.is_none() {
                self.sender = Some(Sender::new(&self.keys.traffic_key()));
                self.receiver = Some(Receiver::new(&self.keys.traffic_key(), 0));
                self.group = Some(Sender::new(&self.keys.group.key));
            }
        }
    }

    /// Fait passer `time` millisecondes, une balise toutes les cent.
    fn pass(&mut self, time: Time) {
        let end = self.now + time;
        while self.now < end {
            self.now += 20;
            if self.now.is_multiple_of(100) && !self.silent {
                let security = (!self.open).then_some(&OURS[..]);
                let frame = beacon(&AP, b"home", self.channel, security);
                self.say(&frame);
            }
            self.station.tick(self.now);
            self.act();
        }
    }

    fn act(&mut self) {
        while let Some(action) = self.station.next_action() {
            match action {
                Action::Tune(channel) => self.tuned = channel,
                Action::Transmit(frame) => self.hear(frame),
            }
        }
    }

    fn join(&mut self, phrase: &[u8]) {
        self.station.choose(Profile::new(b"home", phrase), self.now);
        self.pass(1_500);
    }

    fn connected(security: bool) -> Self {
        let mut world = Self::new(security);
        world.join(if security { PHRASE } else { b"" });
        assert_eq!(world.station.status(), Status::Connected, "{:?}", world.station.failure());
        world
    }

    fn send(&mut self, to: Address, data: &[u8]) -> bool {
        let sent = self.station.send(&[&to[..], &US, &[8, 0], data].concat(), self.now);
        self.act();
        sent
    }
}

fn ethernet(to: Address, from: Address, data: &[u8]) -> Option<Vec<u8>> {
    Some([&to[..], &from, &[8, 0], data].concat())
}

#[test]
fn data_goes_both_ways_sealed() {
    let mut world = World::connected(true);
    assert!(world.send(PEER, b"out") && world.send(BROADCAST, b"to all"));
    assert_eq!(world.data, [(PEER, 0x0800, b"out".to_vec()), (BROADCAST, 0x0800, b"to all".to_vec())]);
    assert!(!world.air.iter().any(|frame| frame.windows(3).any(|part| part == b"out")), "in clear");

    let frame = World::frame(&US, &PEER, 0x0800, b"in", world.sender.as_mut().map(|key| (key, 0)));
    world.say(&frame);
    assert_eq!(world.station.receive(), ethernet(US, PEER, b"in"));
    world.say(&frame);
    assert_eq!(world.station.receive(), None, "played again");
    let index = world.keys.group.index;
    // Le point d'accès a déjà émis quarante trames à ce groupe.
    for number in 1..=41 {
        let frame = World::frame(&BROADCAST, &PEER, 0x0800, b"all", world.group.as_mut().map(|key| (key, index)));
        world.say(&frame);
        assert_eq!(world.station.receive().is_some(), number == 41);
    }
}

#[test]
fn an_open_network_works_without_keys() {
    let mut world = World::connected(false);
    assert!(world.send(PEER, b"out"));
    assert_eq!(world.data, [(PEER, 0x0800, b"out".to_vec())]);
    let mut frame = World::frame(&US, &PEER, 0x0800, b"in", None);
    world.say(&frame);
    assert_eq!(world.station.receive(), ethernet(US, PEER, b"in"));
    frame[1] |= RETRY;
    world.say(&frame);
    assert_eq!(world.station.receive(), None, "the same frame sent again");
}

/// Ce qu'un voisin sans la clé peut dire.
#[test]
fn what_is_not_sealed_by_the_right_key_is_dropped() {
    let mut world = World::connected(true);
    let clear = World::frame(&US, &PEER, 0x0800, b"clear", None);
    world.say(&clear);
    let index = world.keys.group.index;
    // Un membre du groupe qui vise une seule station.
    let mut stolen = Sender::new(&world.keys.group.key);
    for _ in 0..50 {
        let frame = World::frame(&US, &PEER, 0x0800, b"one", Some((&mut stolen, index)));
        world.say(&frame);
    }
    let echo = World::frame(&BROADCAST, &US, 0x0800, b"echo", Some((&mut stolen, index)));
    world.say(&echo);
    let mut other = World::frame(&US, &PEER, 0x0800, b"in", world.sender.as_mut().map(|key| (key, 0)));
    other[10..16].copy_from_slice(&PEER);
    world.say(&other);
    assert_eq!(world.station.receive(), None);
    assert_eq!(world.station.status(), Status::Connected);
}

#[test]
fn lost_messages_are_said_again() {
    // La réponse au premier message, puis celle au troisième.
    for lost in [1, 2] {
        let mut world = World::new(true);
        world.lost.push(lost);
        world.join(PHRASE);
        let again = if lost == 1 { world.keys.first() } else { world.keys.third() };
        world.say_keys(&again);
        world.act();
        assert_eq!(world.station.status(), Status::Connected);
        assert!(world.send(PEER, b"out"));
        assert_eq!(world.data.len(), 1);
    }
}

#[test]
fn a_wrong_phrase_is_told() {
    let mut world = World::new(true);
    world.join(b"wrong horse");
    assert_eq!(world.station.status(), Status::Joining);
    world.manage(DEAUTHENTICATION, &[15]);
    assert_eq!(world.station.failure(), Some(Failure::WrongPhrase));
    // Sans ce message, le temps le dit.
    let mut world = World::new(true);
    world.join(b"wrong horse");
    world.pass(6_000);
    assert_eq!(world.station.failure(), Some(Failure::WrongPhrase));
    // La bonne phrase, ensuite.
    world.join(PHRASE);
    assert_eq!((world.station.status(), world.station.failure()), (Status::Connected, None));
}

#[test]
fn a_network_that_is_not_ours_is_not_joined() {
    let mut world = World::new(true);
    world.join(b"");
    assert_eq!(world.station.failure(), Some(Failure::OtherSecurity));
    // Un réseau ouvert du même nom ne reçoit rien d'une station qui a la clé.
    let mut world = World::new(false);
    world.join(PHRASE);
    assert_eq!(world.station.failure(), Some(Failure::OtherSecurity));
    assert!(world.air.is_empty());
    world.station.choose(Profile::new(b"elsewhere", PHRASE), world.now);
    world.pass(1_000);
    assert_eq!(world.station.failure(), Some(Failure::NotFound));
}

/// Le troisième message redit la clé du groupe avec un ancien numéro : les
/// trames déjà reçues ne repassent pas pour autant.
#[test]
fn a_group_key_told_again_keeps_its_numbers() {
    let mut world = World::connected(true);
    let index = world.keys.group.index;
    let mut frame = Vec::new();
    for _ in 0..41 {
        frame = World::frame(&BROADCAST, &PEER, 0x0800, b"all", world.group.as_mut().map(|key| (key, index)));
    }
    world.say(&frame);
    assert!(world.station.receive().is_some());
    let third = world.keys.third();
    world.say_keys(&third);
    world.act();
    world.say(&frame);
    assert_eq!(world.station.receive(), None);
}

#[test]
fn another_station_cannot_close_the_connection() {
    let mut world = World::connected(true);
    let mut frame = header(DEAUTHENTICATION, 0, [&US, &PEER, &AP], 0);
    frame.extend_from_slice(&[3, 0]);
    world.say(&frame);
    assert_eq!(world.station.status(), Status::Connected);
}

#[test]
fn a_silent_access_point_is_left_and_found_again() {
    let mut world = World::connected(true);
    world.silent = true;
    world.pass(5_100);
    assert_eq!(world.station.failure(), Some(Failure::Lost));
    assert!(!world.send(PEER, b"out"));
    world.silent = false;
    (world.sender, world.receiver, world.group) = (None, None, None);
    world.pass(4_000);
    assert_eq!((world.station.status(), world.station.failure()), (Status::Connected, None));
    assert!(world.send(PEER, b"out"));
    assert_eq!(world.data.len(), 1);
}

#[test]
fn a_refusal_gives_its_code() {
    let mut world = World::new(true);
    world.status = 17;
    world.join(PHRASE);
    assert_eq!(world.station.failure(), Some(Failure::Refused(17)));
    let mut world = World::connected(true);
    world.manage(DISASSOCIATION, &[8]);
    assert_eq!(world.station.failure(), Some(Failure::Closed(8)));
}

#[test]
fn an_access_point_that_never_answers_is_asked_four_times() {
    let mut world = World::new(true);
    world.station.choose(Profile::new(b"home", PHRASE), 0);
    while world.air.is_empty() {
        world.pass(20);
    }
    // Il émet ses balises mais n'entend plus rien.
    world.air.clear();
    world.station.choose(Profile::new(b"home", PHRASE), world.now);
    world.channel = 11;
    world.pass(740);
    world.silent = true;
    world.pass(900);
    assert_eq!(world.station.failure(), Some(Failure::NoAnswer));
    assert_eq!(world.air.iter().filter(|frame| frame[0] == AUTHENTICATION).count(), 4);
}

#[test]
fn both_keys_change_while_connected() {
    let mut world = World::connected(true);
    let group = GroupKey { index: 2, key: [0x31; 16], number: 0 };
    let message = world.keys.new_group(group);
    world.say_keys(&message);
    world.act();
    let mut sender = Sender::new(&group.key);
    let frame = World::frame(&BROADCAST, &PEER, 0x0800, b"new", Some((&mut sender, 2)));
    world.say(&frame);
    assert_eq!(world.station.receive(), ethernet(BROADCAST, PEER, b"new"));

    // Les clés de la station, sous celles d'avant.
    world.keys.nonce = [0x5A; 32];
    let first = world.keys.first();
    world.say_keys(&first);
    world.act();
    world.receiver = Some(Receiver::new(&world.keys.traffic_key(), 0));
    assert!(world.send(PEER, b"out"));
    assert_eq!(world.data.len(), 1);
}

#[test]
fn the_list_shows_every_neighbour() {
    let mut world = World::new(true);
    world.pass(240);
    world.tuned = 6;
    for (from, name, channel, security) in
        [(PEER, &b"cafe"[..], 6, None), ([0x42; 6], b"", 11, Some(&OURS[..])), ([0x52; 6], b"far", 36, None)]
    {
        world.station.hear(&beacon(&from, name, channel, security), 6, -70, world.now);
    }
    world.pass(1_000);
    let mut list: Vec<_> =
        world.station.networks().iter().map(|n| (&n.name[..], n.channel, n.security, n.signal)).collect();
    list.sort_unstable_by_key(|network| network.0);
    assert_eq!(
        list,
        [(&b""[..], 11, Security::Wpa2, -70), (b"cafe", 6, Security::Open, -70), (b"home", 6, Security::Wpa2, -50),]
    );
    assert_eq!(world.station.status(), Status::Listening);
}

/// N'importe quels octets, à n'importe quel moment : ni arrêt, ni connexion.
#[test]
fn noise_does_nothing() {
    let mut world = World::connected(true);
    let mut random = 1u32;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        random
    };
    let starts = [BEACON, DATA, DATA | 0x80, AUTHENTICATION, ASSOCIATION_RESPONSE];
    for round in 0..20_000 {
        let mut frame: Vec<u8> = (0..next() % 200).map(|_| next() as u8).collect();
        if frame.len() > 22 {
            frame[0] = starts[round % starts.len()];
            frame[1] = if frame[0] & 0x0C == DATA { FROM_SYSTEM | (next() as u8 & PROTECTED) } else { 0 };
            frame[4..10].copy_from_slice(&US);
            frame[10..16].copy_from_slice(&AP);
            frame[22] &= 0xF0;
        }
        world.say(&frame);
    }
    assert_eq!(world.station.receive(), None);
    assert_eq!(world.station.status(), Status::Connected);
}
