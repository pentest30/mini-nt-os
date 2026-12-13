//! La description d'un filtre KS et ses réponses aux propriétés
//! (IOCTL_KS_PROPERTY).
//!
//! Une propriété se demande par une requête (KSPROPERTY, suivie pour un pin
//! de son numéro, KSP_PIN, ou pour un nœud de son numéro, KSP_NODE, et d'un
//! canal, KSNODEPROPERTY_AUDIO_CHANNEL) et un tampon de valeur, le tampon de
//! sortie de l'IOCTL (METHOD_NEITHER), qui porte aussi la valeur d'un SET.
//!
//! Les tailles, comme les décrit le DDK pour KsPropertyHandler :
//! - un tampon de valeur vide demande la taille : `STATUS_BUFFER_OVERFLOW`,
//!   la taille dans `Information` (un avertissement : `kernel32` rend alors
//!   le nombre d'octets, et `mmixer` alloue) ;
//! - un tampon trop petit : `STATUS_BUFFER_TOO_SMALL` ;
//! - une liste (KSMULTIPLE_ITEM) dans un tampon d'un ULONG : sa taille seule.
//!
//! Une propriété que le filtre n'a pas, ou qu'un nœud n'a pas :
//! `STATUS_NOT_FOUND`. Un pin ou un nœud qui n'existe pas, un canal hors du
//! nœud, une requête trop courte : `STATUS_INVALID_PARAMETER`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use abi::ks::{
    request_word, Guid, KsDataRangeAudio, KsProperty, KsTopologyConnection, KSDATARANGE_AUDIO_SIZE,
    KSMULTIPLE_ITEM_SIZE, KSNODEPROPERTY_AUDIO_CHANNEL_SIZE, KSPROPERTY_AUDIO_MUTE, KSPROPERTY_AUDIO_VOLUMELEVEL,
    KSPROPERTY_DESCRIPTION_ACCESS, KSPROPERTY_DESCRIPTION_SIZE, KSPROPERTY_MEMBERSHEADER_SIZE,
    KSPROPERTY_MEMBER_FLAG_BASICSUPPORT_MULTICHANNEL, KSPROPERTY_MEMBER_STEPPEDRANGES, KSPROPERTY_PIN_CATEGORY,
    KSPROPERTY_PIN_CINSTANCES, KSPROPERTY_PIN_COMMUNICATION, KSPROPERTY_PIN_CTYPES, KSPROPERTY_PIN_DATAFLOW,
    KSPROPERTY_PIN_DATARANGES, KSPROPERTY_PIN_NAME, KSPROPERTY_PIN_PHYSICALCONNECTION, KSPROPERTY_STEPPING_LONG_SIZE,
    KSPROPERTY_TOPOLOGY_CATEGORIES, KSPROPERTY_TOPOLOGY_CONNECTIONS, KSPROPERTY_TOPOLOGY_NAME,
    KSPROPERTY_TOPOLOGY_NODES, KSPROPERTY_TYPE_BASICSUPPORT, KSPROPERTY_TYPE_GET, KSPROPERTY_TYPE_SET,
    KSPROPERTY_TYPE_TOPOLOGY, KSPROPSETID_AUDIO, KSPROPSETID_PIN, KSPROPSETID_TOPOLOGY, KSPROPTYPESETID_GENERAL,
    KSP_PIN_SIZE, VT_I4,
};
use abi::ks::{PinConnect, WaveFormat, KSDATAFORMAT_SUBTYPE_PCM, KSDATAFORMAT_TYPE_AUDIO, KSPIN_COMMUNICATION_SINK};
use abi::ntstatus::{
    NtStatus, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_FOUND, STATUS_NO_MATCH, STATUS_SUCCESS,
};

/// Un pin du filtre (KSPIN_DESCRIPTOR).
pub struct Pin {
    /// KSPROPERTY_PIN_NAME.
    pub name: &'static str,
    /// KSPROPERTY_PIN_CATEGORY.
    pub category: Guid,
    /// KSPIN_DATAFLOW_IN ou KSPIN_DATAFLOW_OUT.
    pub dataflow: u32,
    /// KSPIN_COMMUNICATION_*.
    pub communication: u32,
    /// Ses formats (KSPROPERTY_PIN_DATARANGES) ; vide pour un pin de pont.
    pub ranges: Vec<KsDataRangeAudio>,
    /// KSPIN_CINSTANCES.PossibleCount.
    pub possible_instances: u32,
    /// KSPIN_CINSTANCES.CurrentCount.
    current_instances: AtomicU32,
}

impl Pin {
    pub fn new(name: &'static str, category: Guid, dataflow: u32, communication: u32) -> Self {
        Self {
            name,
            category,
            dataflow,
            communication,
            ranges: Vec::new(),
            possible_instances: 0,
            current_instances: AtomicU32::new(0),
        }
    }

    /// Le même pin, qui prend ces formats, ouvert `instances` fois au plus.
    pub fn with_ranges(mut self, ranges: Vec<KsDataRangeAudio>, instances: u32) -> Self {
        self.ranges = ranges;
        self.possible_instances = instances;
        self
    }

    /// Ses instances ouvertes.
    pub fn current_instances(&self) -> u32 {
        self.current_instances.load(Ordering::Relaxed)
    }
}

/// Un contrôle de volume (KSPROPERTY_AUDIO_VOLUMELEVEL), par canal, en
/// 1/65 536 dB.
pub struct Volume {
    channels: u32,
    levels: [AtomicI32; 2],
    minimum: i32,
    maximum: i32,
    step: u32,
}

impl Volume {
    /// Un volume de `channels` canaux (1 ou 2 : `mmixer` n'en lit pas plus),
    /// de `minimum` à `maximum` par pas de `step`, au maximum d'abord.
    ///
    /// # Panics
    /// Pour 0 canal, plus de 2, ou des bornes à l'envers.
    pub fn new(channels: u32, minimum: i32, maximum: i32, step: u32) -> Self {
        assert!((1..=2).contains(&channels) && minimum <= maximum && step > 0);
        Self { channels, levels: [AtomicI32::new(maximum), AtomicI32::new(maximum)], minimum, maximum, step }
    }

    /// Le niveau du canal `channel`.
    pub fn level(&self, channel: usize) -> Option<i32> {
        (channel < self.channels as usize).then(|| self.levels[channel].load(Ordering::Relaxed))
    }

    /// Règle le canal `channel` : borné, puis ramené au pas au-dessous.
    fn set_level(&self, channel: usize, level: i32) -> Option<()> {
        if channel >= self.channels as usize {
            return None;
        }
        let bounded = level.clamp(self.minimum, self.maximum);
        let steps = (i64::from(bounded) - i64::from(self.minimum)) / i64::from(self.step);
        let stepped = i64::from(self.minimum) + steps * i64::from(self.step);
        self.levels[channel].store(stepped as i32, Ordering::Relaxed);
        Some(())
    }

    /// KSPROPERTY_DESCRIPTION, son en-tête de membres et un
    /// KSPROPERTY_STEPPING_LONG par canal (KSPROPERTY_MEMBER_FLAG_BASICSUPPORT_MULTICHANNEL :
    /// `MembersCount` est le nombre de canaux).
    fn description(&self) -> Vec<u8> {
        let size = KSPROPERTY_DESCRIPTION_SIZE
            + KSPROPERTY_MEMBERSHEADER_SIZE
            + self.channels as usize * KSPROPERTY_STEPPING_LONG_SIZE;
        let mut out = description_header(size, 1);
        put(&mut out, KSPROPERTY_MEMBER_STEPPEDRANGES);
        put(&mut out, KSPROPERTY_STEPPING_LONG_SIZE as u32);
        put(&mut out, self.channels);
        put(&mut out, if self.channels > 1 { KSPROPERTY_MEMBER_FLAG_BASICSUPPORT_MULTICHANNEL } else { 0 });
        for _ in 0..self.channels {
            put(&mut out, self.step);
            put(&mut out, 0);
            put(&mut out, self.minimum as u32);
            put(&mut out, self.maximum as u32);
        }
        out
    }
}

/// Ce que contrôle un nœud.
pub enum Control {
    /// Rien : un DAC, une somme.
    None,
    Volume(Volume),
    /// KSPROPERTY_AUDIO_MUTE : coupé ou non, pour tous les canaux.
    Mute(AtomicI32),
}

/// Un nœud de la topologie du filtre.
pub struct Node {
    /// KSNODETYPE_*.
    pub kind: Guid,
    /// KSPROPERTY_TOPOLOGY_NAME.
    pub name: &'static str,
    pub control: Control,
}

impl Node {
    pub fn new(kind: Guid, name: &'static str, control: Control) -> Self {
        Self { kind, name, control }
    }

    /// Le volume qu'il porte, s'il en porte un.
    pub fn volume(&self) -> Option<&Volume> {
        match &self.control {
            Control::Volume(volume) => Some(volume),
            _ => None,
        }
    }

    /// Coupé, pour un nœud de sourdine.
    pub fn muted(&self) -> Option<bool> {
        match &self.control {
            Control::Mute(muted) => Some(muted.load(Ordering::Relaxed) != 0),
            _ => None,
        }
    }
}

/// Un filtre : ses pins, ses nœuds, les connexions entre eux et ses
/// catégories.
pub struct Filter {
    pins: Vec<Pin>,
    nodes: Vec<Node>,
    connections: Vec<KsTopologyConnection>,
    categories: Vec<Guid>,
}

/// La réponse à une propriété : ce qui va au tampon de valeur, le statut
/// (un succès, ou `STATUS_BUFFER_OVERFLOW` pour une taille demandée) et
/// `IoStatus.Information`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: NtStatus,
    pub data: Vec<u8>,
    pub information: u32,
}

impl Answer {
    fn data(data: Vec<u8>) -> Self {
        let information = data.len() as u32;
        Self { status: STATUS_SUCCESS, data, information }
    }

    fn size(size: usize) -> Self {
        Self { status: STATUS_BUFFER_OVERFLOW, data: Vec::new(), information: size as u32 }
    }
}

/// Une valeur de taille fixe, ou sa taille.
fn fixed(value: Vec<u8>, output_length: usize) -> Result<Answer, NtStatus> {
    match output_length {
        0 => Ok(Answer::size(value.len())),
        length if length < value.len() => Err(STATUS_BUFFER_TOO_SMALL),
        _ => Ok(Answer::data(value)),
    }
}

/// Une liste : KSMULTIPLE_ITEM (sa taille, son nombre d'éléments), puis les
/// éléments ; sa taille seule dans un ULONG.
fn multiple(count: usize, items: &[u8], output_length: usize) -> Result<Answer, NtStatus> {
    let size = KSMULTIPLE_ITEM_SIZE + items.len();
    if output_length == size_of_u32() {
        return Ok(Answer::data((size as u32).to_le_bytes().to_vec()));
    }
    let mut value = Vec::with_capacity(size);
    put(&mut value, size as u32);
    put(&mut value, count as u32);
    value.extend_from_slice(items);
    fixed(value, output_length)
}

/// Un nom : UTF-16 avec son nul, que `Information` compte.
fn name(text: &str, output_length: usize) -> Result<Answer, NtStatus> {
    let value: Vec<u8> = text.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
    fixed(value, output_length)
}

fn size_of_u32() -> usize {
    core::mem::size_of::<u32>()
}

fn put(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// KSPROPERTY_DESCRIPTION d'une propriété LONG lue et écrite.
fn description_header(size: usize, members_lists: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    put(&mut out, KSPROPERTY_DESCRIPTION_ACCESS);
    put(&mut out, size as u32);
    out.extend_from_slice(&KSPROPTYPESETID_GENERAL.to_bytes());
    put(&mut out, VT_I4);
    put(&mut out, 0);
    put(&mut out, members_lists);
    put(&mut out, 0);
    out
}

/// Le support de base : les droits seuls dans un ULONG, la description
/// (coupée au tampon, au moins KSPROPERTY_DESCRIPTION), ou sa taille.
fn basic_support(description: Vec<u8>, output_length: usize) -> Result<Answer, NtStatus> {
    match output_length {
        0 => Ok(Answer::size(description.len())),
        length if length >= KSPROPERTY_DESCRIPTION_SIZE => {
            Ok(Answer::data(description[..length.min(description.len())].to_vec()))
        }
        length if length >= size_of_u32() => Ok(Answer::data(KSPROPERTY_DESCRIPTION_ACCESS.to_le_bytes().to_vec())),
        _ => Err(STATUS_BUFFER_TOO_SMALL),
    }
}

impl Filter {
    /// Un filtre de ces pins et nœuds, reliés par `connections`, dans les
    /// catégories `categories`.
    ///
    /// # Panics
    /// Si une connexion nomme un pin ou un nœud qui n'existe pas.
    pub fn new(
        pins: Vec<Pin>,
        nodes: Vec<Node>,
        connections: Vec<KsTopologyConnection>,
        categories: Vec<Guid>,
    ) -> Self {
        for connection in &connections {
            for (node, pin) in
                [(connection.from_node, connection.from_node_pin), (connection.to_node, connection.to_node_pin)]
            {
                if node == abi::ks::KSFILTER_NODE {
                    assert!((pin as usize) < pins.len(), "a connection to pin {pin}");
                } else {
                    assert!((node as usize) < nodes.len(), "a connection to node {node}");
                }
            }
        }
        Self { pins, nodes, connections, categories }
    }

    /// Le pin `index`.
    pub fn pin(&self, index: usize) -> Option<&Pin> {
        self.pins.get(index)
    }

    /// Le nœud `index`.
    pub fn node(&self, index: usize) -> Option<&Node> {
        self.nodes.get(index)
    }

    /// KsValidateConnectRequest : la création d'un pin que demandent
    /// `parameters` (KSPIN_CONNECT et son format, [`abi::ks::PinConnect`]) ;
    /// rend le pin et son format, et le compte comme une instance ouverte
    /// (rendue par [`release`](Self::release)). Un pin qui n'existe pas, qui
    /// n'est pas un puits de données (un pont) ou qui se connecte à un autre :
    /// `STATUS_INVALID_PARAMETER` ; un format hors de ses plages :
    /// `STATUS_NO_MATCH` ; toutes ses instances ouvertes :
    /// `STATUS_INSUFFICIENT_RESOURCES`.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn connect(&self, parameters: &[u8]) -> Result<(usize, WaveFormat), NtStatus> {
        let connect = PinConnect::parse(parameters).ok_or(STATUS_INVALID_PARAMETER)?;
        let index = connect.pin_id as usize;
        let pin = self.pins.get(index).ok_or(STATUS_INVALID_PARAMETER)?;
        if pin.communication & KSPIN_COMMUNICATION_SINK == 0 || pin.ranges.is_empty() || connect.pin_to_handle != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let wave = connect.wave.filter(|_| {
            connect.major_format == KSDATAFORMAT_TYPE_AUDIO && connect.sub_format == KSDATAFORMAT_SUBTYPE_PCM
        });
        let wave = wave.filter(|wave| pin.ranges.iter().any(|range| range.accepts(wave))).ok_or(STATUS_NO_MATCH)?;
        pin.current_instances
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < pin.possible_instances).then_some(n + 1))
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok((index, wave))
    }

    /// Une instance du pin `index`, que [`connect`](Self::connect) a
    /// comptée, se ferme.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn release(&self, index: usize) {
        if let Some(pin) = self.pins.get(index) {
            let _ = pin.current_instances.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        }
    }

    /// IOCTL_KS_PROPERTY : la propriété que demande `request`, `value` étant
    /// le tampon de valeur (`output_length` octets, lus pour un SET).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn property(&self, request: &[u8], value: &[u8], output_length: usize) -> Result<Answer, NtStatus> {
        let property = KsProperty::parse(request).ok_or(STATUS_INVALID_PARAMETER)?;
        if property.set == KSPROPSETID_PIN {
            return self.pin_property(property, request, output_length);
        }
        if property.set == KSPROPSETID_TOPOLOGY {
            return self.topology_property(property, request, output_length);
        }
        if property.set == KSPROPSETID_AUDIO && property.flags & KSPROPERTY_TYPE_TOPOLOGY != 0 {
            return self.node_property(property, request, value, output_length);
        }
        Err(STATUS_NOT_FOUND)
    }

    /// KSPROPSETID_Pin, en GET seulement.
    fn pin_property(&self, property: KsProperty, request: &[u8], output_length: usize) -> Result<Answer, NtStatus> {
        if property.flags != KSPROPERTY_TYPE_GET {
            return Err(STATUS_NOT_FOUND);
        }
        if property.id == KSPROPERTY_PIN_CTYPES {
            return fixed((self.pins.len() as u32).to_le_bytes().to_vec(), output_length);
        }
        if request.len() < KSP_PIN_SIZE {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let index = request_word(request, abi::ks::KSPROPERTY_SIZE).unwrap_or(u32::MAX) as usize;
        let pin = self.pins.get(index).ok_or(STATUS_INVALID_PARAMETER)?;
        match property.id {
            KSPROPERTY_PIN_CINSTANCES => {
                let mut value = Vec::new();
                put(&mut value, pin.possible_instances);
                put(&mut value, pin.current_instances());
                fixed(value, output_length)
            }
            KSPROPERTY_PIN_DATAFLOW => fixed(pin.dataflow.to_le_bytes().to_vec(), output_length),
            KSPROPERTY_PIN_COMMUNICATION => fixed(pin.communication.to_le_bytes().to_vec(), output_length),
            KSPROPERTY_PIN_DATARANGES => {
                let items: Vec<u8> = pin.ranges.iter().flat_map(|range| range.to_bytes()).collect();
                debug_assert_eq!(items.len(), pin.ranges.len() * KSDATARANGE_AUDIO_SIZE);
                multiple(pin.ranges.len(), &items, output_length)
            }
            KSPROPERTY_PIN_CATEGORY => fixed(pin.category.to_bytes().to_vec(), output_length),
            KSPROPERTY_PIN_NAME => name(pin.name, output_length),
            // No pin of a Mino filter is wired to another filter: the
            // topology is on the filter itself (`mmixer` reads a failure so).
            KSPROPERTY_PIN_PHYSICALCONNECTION => Err(STATUS_NOT_FOUND),
            _ => Err(STATUS_NOT_FOUND),
        }
    }

    /// KSPROPSETID_Topology, en GET seulement.
    fn topology_property(
        &self,
        property: KsProperty,
        request: &[u8],
        output_length: usize,
    ) -> Result<Answer, NtStatus> {
        if property.flags != KSPROPERTY_TYPE_GET {
            return Err(STATUS_NOT_FOUND);
        }
        match property.id {
            KSPROPERTY_TOPOLOGY_CATEGORIES => {
                let items: Vec<u8> = self.categories.iter().flat_map(Guid::to_bytes).collect();
                multiple(self.categories.len(), &items, output_length)
            }
            KSPROPERTY_TOPOLOGY_NODES => {
                let items: Vec<u8> = self.nodes.iter().flat_map(|node| node.kind.to_bytes()).collect();
                multiple(self.nodes.len(), &items, output_length)
            }
            KSPROPERTY_TOPOLOGY_CONNECTIONS => {
                let items: Vec<u8> = self.connections.iter().flat_map(KsTopologyConnection::to_bytes).collect();
                multiple(self.connections.len(), &items, output_length)
            }
            KSPROPERTY_TOPOLOGY_NAME => {
                let node = self.request_node(request)?;
                name(node.name, output_length)
            }
            _ => Err(STATUS_NOT_FOUND),
        }
    }

    /// Le nœud d'une requête KSP_NODE.
    fn request_node(&self, request: &[u8]) -> Result<&Node, NtStatus> {
        if request.len() < KSP_PIN_SIZE {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let index = request_word(request, abi::ks::KSPROPERTY_SIZE).unwrap_or(u32::MAX) as usize;
        self.nodes.get(index).ok_or(STATUS_INVALID_PARAMETER)
    }

    /// KSPROPSETID_Audio sur un nœud (KSPROPERTY_TYPE_TOPOLOGY) : le volume
    /// et la sourdine.
    fn node_property(
        &self,
        property: KsProperty,
        request: &[u8],
        value: &[u8],
        output_length: usize,
    ) -> Result<Answer, NtStatus> {
        let node = self.request_node(request)?;
        let verb = property.flags & !KSPROPERTY_TYPE_TOPOLOGY;
        let channel = || -> Result<usize, NtStatus> {
            if request.len() < KSNODEPROPERTY_AUDIO_CHANNEL_SIZE {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let channel = request_word(request, KSP_PIN_SIZE).unwrap_or(u32::MAX) as i32;
            usize::try_from(channel).map_err(|_| STATUS_INVALID_PARAMETER)
        };
        let written = || -> Result<i32, NtStatus> {
            let bytes: [u8; 4] = value.get(..4).ok_or(STATUS_BUFFER_TOO_SMALL)?.try_into().expect("4 bytes");
            Ok(i32::from_le_bytes(bytes))
        };
        match (property.id, &node.control) {
            (KSPROPERTY_AUDIO_VOLUMELEVEL, Control::Volume(volume)) => match verb {
                KSPROPERTY_TYPE_BASICSUPPORT => basic_support(volume.description(), output_length),
                KSPROPERTY_TYPE_GET => {
                    let level = volume.level(channel()?).ok_or(STATUS_INVALID_PARAMETER)?;
                    fixed(level.to_le_bytes().to_vec(), output_length)
                }
                KSPROPERTY_TYPE_SET => {
                    let channel = channel()?;
                    volume.set_level(channel, written()?).ok_or(STATUS_INVALID_PARAMETER)?;
                    Ok(Answer::data(Vec::new()))
                }
                _ => Err(STATUS_NOT_FOUND),
            },
            (KSPROPERTY_AUDIO_MUTE, Control::Mute(muted)) => match verb {
                KSPROPERTY_TYPE_BASICSUPPORT => {
                    basic_support(description_header(KSPROPERTY_DESCRIPTION_SIZE, 0), output_length)
                }
                KSPROPERTY_TYPE_GET => {
                    channel()?;
                    fixed(muted.load(Ordering::Relaxed).to_le_bytes().to_vec(), output_length)
                }
                KSPROPERTY_TYPE_SET => {
                    channel()?;
                    muted.store(i32::from(written()? != 0), Ordering::Relaxed);
                    Ok(Answer::data(Vec::new()))
                }
                _ => Err(STATUS_NOT_FOUND),
            },
            _ => Err(STATUS_NOT_FOUND),
        }
    }
}
