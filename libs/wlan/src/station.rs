//! La station : elle écoute les canaux, choisit le meilleur point d'accès de son
//! réseau, s'y joint, échange les clés, puis passe des trames Ethernet. Elle ne
//! touche ni à la carte ni à l'horloge : on lui donne ce que la radio a reçu et
//! l'heure, elle rend ce que la carte doit faire.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::ccmp::{key_index, Receiver, Sender};
use crate::crypto::prf;
use crate::frame::*;
use crate::handshake::{network_key, Answer, GroupKey, Handshake, NetworkKey};
use crate::security::{self, Security, OURS};

/// Le temps, en millisecondes.
pub type Time = u64;

/// Écouter un canal : une balise vient toutes les 102 ms en général.
const LISTEN: Time = 250;
/// Une réponse du point d'accès, et combien de fois la demander.
const ANSWER: Time = 200;
const TRIES: u32 = 4;
/// L'échange des clés entier : un point d'accès répète ses messages chaque
/// seconde, quatre fois.
const KEYS: Time = 6_000;
/// Sans une balise pendant ce temps, le point d'accès est perdu.
const SILENCE: Time = 5_000;
/// Après un échec, avant d'écouter de nouveau.
const REST: Time = 2_000;
/// Ce qu'on garde de points d'accès et de trames reçues.
const NEIGHBOURS: usize = 64;
const WAITING: usize = 256;

/// Les débits de 802.11b et g, en demi-mégabits.
const OUR_RATES: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
/// Ce qu'un élément de débits tient.
const RATES_IN_ELEMENT: usize = 8;

/// Une trame Ethernet : deux adresses et un type, puis au plus 1 500 octets.
const ETHERNET_HEADER: usize = 14;
const ETHERNET_DATA: usize = 1500;
/// Sous cette valeur, le type est une longueur.
const FIRST_KIND: u16 = 0x0600;

/// Le réseau que la personne a choisi.
#[derive(Clone)]
pub struct Profile {
    name: Vec<u8>,
    /// `None` : un réseau ouvert.
    key: Option<NetworkKey>,
}

impl Profile {
    /// `phrase` vide : un réseau ouvert, et lui seul. `None` si le nom ou la
    /// phrase ne se peuvent pas.
    pub fn new(name: &[u8], phrase: &[u8]) -> Option<Self> {
        if name.is_empty() || name.len() > 32 {
            return None;
        }
        let key = if phrase.is_empty() { None } else { Some(network_key(name, phrase)?) };
        Some(Self { name: name.to_vec(), key })
    }

    /// Un réseau ouvert qui prend le nom d'un réseau protégé n'est pas lui.
    fn accepts(&self, network: &Network) -> bool {
        let wanted = if self.key.is_some() { Security::Wpa2 } else { Security::Open };
        network.name == self.name && network.security == wanted
    }
}

/// Un point d'accès entendu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub address: Address,
    /// Vide s'il le cache.
    pub name: Vec<u8>,
    pub channel: u8,
    pub security: Security,
    /// La force de la dernière balise, en dBm.
    pub signal: i8,
    rates: Vec<u8>,
    capabilities: u16,
    announced: Vec<u8>,
}

/// Ce que la carte doit faire.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Écouter ce canal.
    Tune(u8),
    /// Émettre cette trame ; la carte ajoute la somme de contrôle, attend
    /// l'accusé et réessaie.
    Transmit(Vec<u8>),
}

/// Pourquoi la dernière tentative a échoué.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Aucun point d'accès de ce nom n'a été entendu.
    NotFound,
    /// Il y en a un, mais avec une autre sécurité que celle du profil.
    OtherSecurity,
    /// Il ne répond pas.
    NoAnswer,
    /// Il refuse, avec ce code de la norme.
    Refused(u16),
    /// Il n'a pas prouvé qu'il a la même phrase : celle qu'on a tapée est
    /// presque sûrement fausse.
    WrongPhrase,
    /// Il a fermé l'association, avec ce code de la norme.
    Closed(u16),
    /// Ses balises ne viennent plus.
    Lost,
    /// Tous les numéros de la clé ont servi.
    WornKey,
}

/// Où en est la station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Pas de réseau choisi : elle écoute.
    Listening,
    /// Elle cherche le sien, ou le rejoint.
    Joining,
    Connected,
}

enum State {
    /// Écoute un canal de la liste.
    Scanning {
        index: usize,
        until: Time,
    },
    Resting {
        until: Time,
    },
    Authenticating {
        until: Time,
        tries: u32,
    },
    Associating {
        until: Time,
        tries: u32,
    },
    /// Associée ; les clés manquent.
    Keying {
        until: Time,
    },
    Connected,
}

/// Le point d'accès choisi, et ce qui vit le temps de l'association.
struct Link {
    network: Network,
    heard: Time,
    handshake: Option<Handshake>,
    sender: Option<Sender>,
    own: Option<Receiver>,
    /// Deux clés du groupe se recouvrent pendant un changement ; par index.
    groups: [Option<Receiver>; 4],
    /// La dernière trame de données reçue, pour ses répétitions.
    last: Option<u16>,
}

pub struct Station {
    address: Address,
    channels: Vec<u8>,
    /// Le hasard donné au départ, et combien de fois il a servi.
    seed: [u8; 32],
    draws: u64,
    profile: Option<Profile>,
    /// Ceux du tour en cours, et ceux du dernier tour fini.
    heard: Vec<Network>,
    networks: Vec<Network>,
    state: State,
    link: Option<Link>,
    failure: Option<Failure>,
    sequence: u16,
    actions: VecDeque<Action>,
    received: VecDeque<Vec<u8>>,
}

impl Station {
    /// Une station d'adresse `address`, qui écoute tour à tour `channels` (un au
    /// moins). `seed` est du vrai hasard : deux stations, ou deux démarrages,
    /// n'ont jamais le même.
    pub fn new(address: Address, channels: &[u8], seed: [u8; 32], now: Time) -> Self {
        let mut station = Self {
            address,
            channels: channels.to_vec(),
            seed,
            draws: 0,
            profile: None,
            heard: Vec::new(),
            networks: Vec::new(),
            state: State::Resting { until: now },
            link: None,
            failure: None,
            sequence: 0,
            actions: VecDeque::new(),
            received: VecDeque::new(),
        };
        station.scan(now);
        station
    }

    /// Choisit un réseau, ou aucun ; quitte celui d'avant.
    pub fn choose(&mut self, profile: Option<Profile>, now: Time) {
        self.leave();
        self.profile = profile;
        self.failure = None;
        self.scan(now);
    }

    pub fn status(&self) -> Status {
        match (&self.state, &self.profile) {
            (State::Connected, _) => Status::Connected,
            (_, Some(_)) => Status::Joining,
            (_, None) => Status::Listening,
        }
    }

    /// Le dernier échec depuis le choix du réseau ; rien une fois connectée.
    pub fn failure(&self) -> Option<Failure> {
        self.failure
    }

    /// Les points d'accès entendus au dernier tour des canaux.
    pub fn networks(&self) -> &[Network] {
        &self.networks
    }

    /// Le point d'accès de la connexion.
    pub fn connected_to(&self) -> Option<&Network> {
        self.link.as_ref().filter(|_| matches!(self.state, State::Connected)).map(|link| &link.network)
    }

    /// Ce que la carte doit faire, dans l'ordre.
    pub fn next_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// La prochaine trame Ethernet reçue.
    pub fn receive(&mut self) -> Option<Vec<u8>> {
        self.received.pop_front()
    }

    /// Le temps passe : à appeler au moins tous les dixièmes de seconde.
    pub fn tick(&mut self, now: Time) {
        match self.state {
            State::Scanning { index, until } if now >= until => match self.channels.get(index + 1) {
                Some(&channel) => {
                    self.actions.push_back(Action::Tune(channel));
                    self.state = State::Scanning { index: index + 1, until: now + LISTEN };
                }
                None => self.pick(now),
            },
            State::Resting { until } if now >= until => self.scan(now),
            State::Authenticating { until, tries } if now >= until => {
                if tries == TRIES {
                    return self.fail(Failure::NoAnswer, now);
                }
                self.state = State::Authenticating { until: now + ANSWER, tries: tries + 1 };
                self.authenticate();
            }
            State::Associating { until, tries } if now >= until => {
                if tries == TRIES {
                    return self.fail(Failure::NoAnswer, now);
                }
                self.state = State::Associating { until: now + ANSWER, tries: tries + 1 };
                self.associate();
            }
            State::Keying { until } if now >= until => self.keys_failed(Failure::NoAnswer, now),
            State::Connected if self.link.as_ref().is_some_and(|link| now >= link.heard + SILENCE) => {
                self.fail(Failure::Lost, now);
            }
            _ => {}
        }
    }

    /// Une trame que la radio a reçue, sans sa somme de contrôle, sur `channel`
    /// et avec la force `signal` (dBm).
    pub fn hear(&mut self, frame: &[u8], channel: u8, signal: i8, now: Time) {
        let Some(frame) = Frame::parse(frame) else { return };
        if matches!(frame.kind, BEACON | PROBE_RESPONSE) {
            return self.hear_beacon(&frame, channel, signal, now);
        }
        // Le reste ne vient que du point d'accès choisi.
        let Some(link) = &self.link else { return };
        if frame.from != link.network.address {
            return;
        }
        if frame.is_data() {
            return self.hear_data(&frame, now);
        }
        if frame.third != link.network.address || (frame.to != self.address && frame.to != BROADCAST) {
            return;
        }
        let code = |at: usize| frame.body.get(at..at + 2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
        match (frame.kind, &self.state) {
            // L'algorithme ouvert (0), la deuxième étape, le verdict.
            (AUTHENTICATION, State::Authenticating { .. }) if code(0) == Some(0) && code(2) == Some(2) => {
                match code(4) {
                    Some(0) => {
                        self.state = State::Associating { until: now + ANSWER, tries: 1 };
                        self.associate();
                    }
                    Some(status) => self.fail(Failure::Refused(status), now),
                    None => {}
                }
            }
            (ASSOCIATION_RESPONSE, State::Associating { .. }) => match code(2) {
                Some(0) if self.key().is_some() => self.state = State::Keying { until: now + KEYS },
                Some(0) => self.connected(),
                Some(status) => self.fail(Failure::Refused(status), now),
                None => {}
            },
            (DEAUTHENTICATION | DISASSOCIATION, State::Keying { .. }) => {
                self.keys_failed(Failure::Closed(code(0).unwrap_or(0)), now);
            }
            (DEAUTHENTICATION | DISASSOCIATION, State::Associating { .. } | State::Connected) => {
                self.fail(Failure::Closed(code(0).unwrap_or(0)), now);
            }
            _ => {}
        }
    }

    /// Envoie une trame Ethernet ; faux si elle est perdue (pas de connexion,
    /// ou trame impossible).
    pub fn send(&mut self, ethernet: &[u8], now: Time) -> bool {
        if !matches!(self.state, State::Connected) || ethernet.len() > ETHERNET_HEADER + ETHERNET_DATA {
            return false;
        }
        let Some((header, data)) = ethernet.split_first_chunk::<ETHERNET_HEADER>() else { return false };
        let kind = u16::from_be_bytes([header[12], header[13]]);
        // Les messages des clés sont à la station seule.
        if kind < FIRST_KIND || kind == EAPOL {
            return false;
        }
        let to = core::array::from_fn(|i| header[i]);
        let protect = self.key().is_some();
        self.transmit_data(to, kind, data, protect, now)
    }

    fn key(&self) -> Option<NetworkKey> {
        self.profile.as_ref()?.key
    }

    fn scan(&mut self, now: Time) {
        self.heard.clear();
        self.actions.extend(self.channels.first().map(|&channel| Action::Tune(channel)));
        self.state = State::Scanning { index: 0, until: now + LISTEN };
    }

    /// Tous les canaux sont écoutés : le plus fort des points d'accès du réseau.
    fn pick(&mut self, now: Time) {
        self.networks = core::mem::take(&mut self.heard);
        let Some(profile) = &self.profile else { return self.rest(now) };
        let best = self.networks.iter().filter(|network| profile.accepts(network)).max_by_key(|found| found.signal);
        let Some(network) = best.cloned() else {
            let named = self.networks.iter().any(|network| network.name == profile.name);
            return self.fail(if named { Failure::OtherSecurity } else { Failure::NotFound }, now);
        };
        let handshake = profile.key.map(|key| {
            let nonce = draw(&self.seed, &mut self.draws, &self.address);
            Handshake::new(key, self.address, network.address, &network.announced, nonce)
        });
        self.actions.push_back(Action::Tune(network.channel));
        self.link = Some(Link {
            network,
            heard: now,
            handshake,
            sender: None,
            own: None,
            groups: [const { None }; 4],
            last: None,
        });
        self.state = State::Authenticating { until: now + ANSWER, tries: 1 };
        self.authenticate();
    }

    /// Un moment sans rien faire, avant un autre tour.
    fn rest(&mut self, now: Time) {
        self.state = State::Resting { until: now + REST };
    }

    fn fail(&mut self, failure: Failure, now: Time) {
        self.leave();
        self.failure = Some(failure);
        self.rest(now);
    }

    /// L'échange des clés s'est arrêté : si le point d'accès n'a rien répondu à
    /// la preuve de la station, c'est qu'elle ne le convainc pas.
    fn keys_failed(&mut self, otherwise: Failure, now: Time) {
        let doubted = self.link.as_ref().and_then(|link| link.handshake.as_ref()).is_some_and(|h| h.waits_for_proof());
        self.fail(if doubted { Failure::WrongPhrase } else { otherwise }, now);
    }

    /// Quitte le point d'accès, en le lui disant s'il nous connaît.
    fn leave(&mut self) {
        let Some(link) = self.link.take() else { return };
        // Ce qui attendait était pour lui, et avec ses clés.
        self.actions.clear();
        self.received.clear();
        if matches!(self.state, State::Keying { .. } | State::Connected) {
            let ap = link.network.address;
            let mut frame = self.management(DEAUTHENTICATION, &ap);
            // La station s'en va.
            frame.extend_from_slice(&3u16.to_le_bytes());
            self.actions.push_back(Action::Transmit(frame));
        }
    }

    fn connected(&mut self) {
        self.state = State::Connected;
        self.failure = None;
    }

    fn number(&mut self) -> u16 {
        let number = self.sequence;
        self.sequence = (number + 1) & 0x0FFF;
        number
    }

    fn management(&mut self, kind: u8, ap: &Address) -> Vec<u8> {
        let number = self.number();
        header(kind, 0, [ap, &self.address, ap], number)
    }

    /// L'authentification ouverte : celle de WPA2 aussi, qui prouve la phrase
    /// après.
    fn authenticate(&mut self) {
        let Some(ap) = self.link.as_ref().map(|link| link.network.address) else { return };
        let mut frame = self.management(AUTHENTICATION, &ap);
        frame.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
        self.actions.push_back(Action::Transmit(frame));
    }

    fn associate(&mut self) {
        let Some(network) = self.link.as_ref().map(|link| link.network.clone()) else { return };
        let mut frame = self.management(ASSOCIATION_REQUEST, &network.address);
        let capabilities = INFRASTRUCTURE | network.capabilities & (PRIVACY | SHORT_PREAMBLE | SHORT_SLOT);
        frame.extend_from_slice(&capabilities.to_le_bytes());
        // Elle dort dix balises au plus ; elle ne dort pas.
        frame.extend_from_slice(&10u16.to_le_bytes());
        push(&mut frame, NAME, &network.name);
        let rates: Vec<u8> = network.rates.iter().copied().filter(|rate| OUR_RATES.contains(&(rate & 0x7F))).collect();
        let (first, more) = rates.split_at(rates.len().min(RATES_IN_ELEMENT));
        push(&mut frame, RATES, first);
        if !more.is_empty() {
            push(&mut frame, MORE_RATES, more);
        }
        if network.security == Security::Wpa2 {
            push(&mut frame, SECURITY, &OURS);
        }
        self.actions.push_back(Action::Transmit(frame));
    }

    fn hear_beacon(&mut self, frame: &Frame, channel: u8, signal: i8, now: Time) {
        let Some(beacon) = Beacon::parse(frame.body) else { return };
        if frame.third != frame.from || beacon.capabilities & INFRASTRUCTURE == 0 {
            return;
        }
        if let Some(link) = self.link.as_mut().filter(|link| link.network.address == frame.from) {
            link.heard = now;
        }
        if !matches!(self.state, State::Scanning { .. }) {
            return;
        }
        let network = Network {
            address: frame.from,
            name: if beacon.is_hidden() { Vec::new() } else { beacon.name.to_vec() },
            // Un canal voisin s'entend aussi : la balise dit le sien.
            channel: beacon.channel.unwrap_or(channel),
            security: security::of(beacon.capabilities & PRIVACY != 0, beacon.security),
            signal,
            rates: beacon.rates,
            capabilities: beacon.capabilities,
            announced: beacon.security.unwrap_or_default().to_vec(),
        };
        if !self.channels.contains(&network.channel) {
            return;
        }
        if let Some(known) = self.heard.iter_mut().find(|known| known.address == network.address) {
            *known = network;
        } else if self.heard.len() < NEIGHBOURS {
            self.heard.push(network);
        }
    }

    fn hear_data(&mut self, frame: &Frame, now: Time) {
        let secured = self.key().is_some();
        let us = self.address;
        let Some(link) = &mut self.link else { return };
        if !matches!(self.state, State::Keying { .. } | State::Connected)
            || (frame.to != us && !is_group(&frame.to))
            // Ce que la station a envoyé à un groupe lui revient.
            || frame.third == us
        {
            return;
        }
        let protected = frame.flags & PROTECTED != 0;
        let opened;
        let body = if protected {
            let receiver = match (is_group(&frame.to), key_index(frame.body)) {
                (false, Some(0)) => link.own.as_mut(),
                (true, Some(index @ 1..)) => link.groups[usize::from(index)].as_mut(),
                _ => None,
            };
            let Some(data) = receiver.and_then(|receiver| receiver.open(frame)) else { return };
            opened = data;
            &opened[..]
        } else {
            // Sans chiffrement, ses répétitions ne se voient qu'au numéro.
            let again = frame.flags & RETRY != 0 && link.last == Some(frame.sequence);
            link.last = Some(frame.sequence);
            if again && !secured {
                return;
            }
            frame.body
        };
        let Some((kind, data)) = payload(body) else { return };
        if kind == EAPOL {
            // En clair aussi : le message se prouve lui-même.
            if frame.to == us && secured {
                self.hear_keys(data, protected, now);
            }
            return;
        }
        if secured != protected
            || !matches!(self.state, State::Connected)
            || kind < FIRST_KIND
            || data.len() > ETHERNET_DATA
            || self.received.len() == WAITING
        {
            return;
        }
        self.received.push_back([&frame.to[..], &frame.third, &kind.to_be_bytes(), data].concat());
    }

    /// Un message des clés, auquel on répond comme il est venu : en clair, ou
    /// chiffré par la clé en place.
    fn hear_keys(&mut self, message: &[u8], protected: bool, now: Time) {
        let Some(link) = &mut self.link else { return };
        let ap = link.network.address;
        let Some(handshake) = &mut link.handshake else { return };
        let Some(Answer { reply, own, group }) = handshake.hear(message) else { return };
        let done = handshake.is_done();
        if !self.transmit_data(ap, EAPOL, &reply, protected, now) {
            return;
        }
        let Some(link) = &mut self.link else { return };
        if let Some(key) = own {
            link.sender = Some(Sender::new(&key));
            link.own = Some(Receiver::new(&key, 0));
        }
        if let Some(GroupKey { index, key, number }) = group {
            let place = &mut link.groups[usize::from(index)];
            // La même clé redonnée garde ses numéros, sans quoi d'anciennes
            // trames repasseraient.
            if !place.as_ref().is_some_and(|known| known.has(&key)) {
                *place = Some(Receiver::new(&key, number));
            }
        }
        if done && matches!(self.state, State::Keying { .. }) {
            self.connected();
        }
    }

    fn transmit_data(&mut self, to: Address, kind: u16, data: &[u8], protect: bool, now: Time) -> bool {
        let number = self.number();
        let Some(link) = &mut self.link else { return false };
        let mut frame = header(DATA, TO_SYSTEM, [&link.network.address, &self.address, &to], number);
        let body = encapsulate(kind, data);
        if protect {
            let Some(sender) = &mut link.sender else { return false };
            if !sender.seal(&mut frame, &body) {
                self.fail(Failure::WornKey, now);
                return false;
            }
        } else {
            frame.extend_from_slice(&body);
        }
        self.actions.push_back(Action::Transmit(frame));
        true
    }
}

/// Un nombre qui ne sert qu'une fois, tiré de `seed`.
fn draw(seed: &[u8; 32], draws: &mut u64, address: &Address) -> [u8; 32] {
    *draws += 1;
    let mut nonce = [0; 32];
    prf(seed, b"Init Counter", &[&address[..], &draws.to_be_bytes()].concat(), &mut nonce);
    nonce
}
