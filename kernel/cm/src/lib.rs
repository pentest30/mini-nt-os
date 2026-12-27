//! Cm — le registre (02 §5.7, ADR-012).
//!
//! `\REGISTRY` est un objet `Key` de l'espace de noms d'Ob, dont la
//! procédure *parse* résout la suite du nom : chaque clé ouverte est un objet
//! `Key` qui désigne un nœud, une clé virtuelle (`\REGISTRY`,
//! `\REGISTRY\MACHINE`, `\REGISTRY\USER`) ou une clé d'une ruche montée.
//!
//! Une ruche montée est un arbre de clés en mémoire ([`HiveKey`]), lu du
//! fichier `regf` à son montage : ses valeurs s'écrivent et s'effacent, des
//! clés s'y créent et s'en détachent ([`Key::set_value`],
//! [`Key::delete_value`], [`Key::create_subkey`], [`Key::delete`]), chacune
//! sous son verrou. Les sous-clés restent
//! triées par nom en majuscules, comme dans les listes d'un fichier `regf`.
//! Une clé de sa racine peut être un lien (`CurrentControlSet`), que la
//! recherche suit en reprenant depuis la racine de l'espace de noms.
//!
//! Une ruche lue d'un fichier ([`HiveFile::with_file`]) s'y réécrit
//! ([`HiveFile::flush`], NtFlushKey) : en entier, sans ses clés volatiles,
//! par `regf::builder`, puis par Io, et le cache du disque est vidé.
//!
//! L'écriture différée (CmpLazyFlush de ReactOS, comme spécification) :
//! l'écrivain paresseux du noyau (`ntoskrnl::lazy_writer`) réécrit chaque
//! seconde les ruches dues ([`lazy_flush`]) : celles qui n'ont pas changé
//! depuis [`LAZY_FLUSH_QUIET`] (CmpLazyFlushIntervalInSeconds), ou qui
//! attendent depuis [`LAZY_FLUSH_LONGEST`] sans cesser de changer. L'arrêt
//! les réécrit toutes ([`flush_all`]). Avant elle, ce qu'une session écrivait
//! sans NtFlushKey (la clé de son profil sous `ProfileList`) était perdu à
//! l'arrêt de la machine.
//!
//! Les noms se comparent sans casse. Pas encore : le journal `.LOG` (une
//! coupure pendant l'écriture abîme la ruche), une ruche de plus de
//! [`MAX_SAVED_DEPTH`] niveaux sur disque, les clés liens, les notifications,
//! la sécurité des clés (ADR-011 : tout est accordé).
//!
//! [`info`] encode les classes d'information des services.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

pub mod info;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_DENIED, STATUS_CHILD_MUST_BE_VOLATILE, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_REGISTRY_CORRUPT, STATUS_REGISTRY_IO_FAILED,
};
use abi::registry::{KEY_ALL_ACCESS, KEY_ENUMERATE_SUB_KEYS, KEY_NOTIFY, KEY_QUERY_VALUE};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use hal::sync::{KSpinLock, Once};
use ke::KGuardedMutex;
use ob::{create_object, downcast, AccessMask, GenericMapping, Object, ObjectRef, ObjectType, Parsed};
use regf::Hive;

use info::{KeyFacts, ValueFacts};

const STANDARD_RIGHTS_READ: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// KEY_READ.
const KEY_READ: u32 = (STANDARD_RIGHTS_READ | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY) & !SYNCHRONIZE;

/// Le type `Key`.
pub static KEY_TYPE: ObjectType = ObjectType::new(
    "Key",
    AccessMask(KEY_ALL_ACCESS),
    GenericMapping {
        read: AccessMask(KEY_READ),
        write: AccessMask(0x0002_0006),
        execute: AccessMask(KEY_READ),
        all: AccessMask(KEY_ALL_ACCESS),
    },
)
.with_parse(parse_key);

/// La profondeur d'une ruche, au plus : 512 niveaux, comme XP.
pub const MAX_DEPTH: usize = 512;
/// La longueur d'un nom de clé, au plus, en caractères.
pub const MAX_KEY_NAME: usize = 255;

/// Une clé d'une ruche montée.
pub struct HiveKey {
    /// Son nom, en UTF-16.
    name: Vec<u16>,
    /// Créée volatile (`REG_OPTION_VOLATILE`) : elle n'ira pas sur disque.
    volatile: bool,
    /// Son niveau dans la ruche, la racine au niveau 1.
    depth: usize,
    state: KSpinLock<HiveKeyState>,
}

struct HiveKeyState {
    class: Vec<u16>,
    /// FILETIME de sa dernière écriture.
    last_written: u64,
    /// Dans l'ordre de l'énumération : celui du fichier, puis de l'écriture.
    values: Vec<ValueFacts>,
    /// Triées par nom en majuscules.
    subkeys: Vec<Arc<HiveKey>>,
}

fn upcased(units: &[u16]) -> impl Iterator<Item = u16> + '_ {
    units.iter().map(|&u| regf::upcase(u))
}

fn units_eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && upcased(a).eq(upcased(b))
}

impl HiveKey {
    fn new(name: Vec<u16>, class: Vec<u16>, last_written: u64, volatile: bool, depth: usize) -> Arc<Self> {
        Arc::new(Self {
            name,
            volatile,
            depth,
            state: KSpinLock::new(HiveKeyState { class, last_written, values: Vec::new(), subkeys: Vec::new() }),
        })
    }

    fn name_string(&self) -> String {
        String::from_utf16_lossy(&self.name)
    }

    /// Sa sous-clé `name`, sans casse.
    fn child(&self, name: &[u16]) -> Option<Arc<HiveKey>> {
        self.state.lock().subkeys.iter().find(|key| units_eq_ignore_case(&key.name, name)).cloned()
    }

    /// Range `child` parmi ses sous-clés, à sa place dans l'ordre des noms.
    fn insert_sorted(subkeys: &mut Vec<Arc<HiveKey>>, child: Arc<HiveKey>) {
        let at = subkeys.partition_point(|key| upcased(&key.name).lt(upcased(&child.name)));
        subkeys.insert(at, child);
    }
}

/// Le parent de `key` dans l'arbre de `root`, par son adresse : `None` pour
/// la racine elle-même ou une clé déjà détachée. La profondeur de `key`
/// borne la descente ; chaque parent reste verrouillé pendant celle de ses
/// enfants — l'ordre est toujours du haut vers le bas.
fn find_parent(root: &Arc<HiveKey>, key: &Arc<HiveKey>) -> Option<Arc<HiveKey>> {
    let state = root.state.lock();
    for child in &state.subkeys {
        if Arc::ptr_eq(child, key) {
            return Some(root.clone());
        }
        if child.depth < key.depth {
            if let Some(found) = find_parent(child, key) {
                return Some(found);
            }
        }
    }
    None
}

/// La profondeur, au plus, d'une ruche qui s'écrit sur disque : le
/// constructeur de `regf` est récursif, et la pile du noyau est petite.
pub const MAX_SAVED_DEPTH: usize = 64;

/// Une seconde, en unités de 100 ns.
const SECOND: u64 = 10_000_000;
/// L'écriture différée réécrit une ruche qui n'a pas changé depuis 5 s
/// (CmpLazyFlushIntervalInSeconds)…
pub const LAZY_FLUSH_QUIET: u64 = 5 * SECOND;
/// … ou qui attend depuis 30 s : ReactOS repousse sa minuterie à chaque
/// changement, et une ruche qui ne cesse pas de changer n'y est jamais
/// réécrite avant l'arrêt.
pub const LAZY_FLUSH_LONGEST: u64 = 30 * SECOND;

/// Une ruche montée : l'arbre de ses clés, les liens de sa racine, et le
/// fichier où elle s'écrit.
pub struct HiveFile {
    root: Arc<HiveKey>,
    /// (nom, chemin absolu de la cible) : des clés de sa racine qui sont des
    /// liens, comme `CurrentControlSet`.
    links: Vec<(String, String)>,
    /// Son fichier, un nom NT ; `None` pour une ruche qui ne va pas sur disque.
    file: Option<String>,
    /// Elle a changé depuis sa lecture ou son dernier écrit.
    dirty: AtomicBool,
    /// Quand elle a changé la dernière fois (en 100 ns, de `clock`).
    changed: AtomicU64,
    /// Quand elle a changé la première fois depuis son dernier écrit.
    dirty_since: AtomicU64,
    /// L'horloge de ces dates : le temps d'interruption ; une autre dans les
    /// tests.
    clock: fn() -> u64,
    /// Une réécriture à la fois (l'écrivain paresseux, NtFlushKey, l'arrêt) :
    /// deux réécritures entremêlées laisseraient la taille de l'une sur les
    /// octets de l'autre.
    writing: KGuardedMutex<()>,
}

impl HiveFile {
    /// La ruche du fichier `data`, lue en entier, sans lien ;
    /// `STATUS_REGISTRY_CORRUPT` si elle ne se lit pas, ou dépasse
    /// [`MAX_DEPTH`] niveaux (une boucle de cellules aussi).
    pub fn new(data: Arc<[u8]>) -> Result<Self, NtStatus> {
        let hive = Hive::parse(&data).map_err(corrupt)?;
        Ok(Self {
            root: load(&hive).map_err(corrupt)?,
            links: Vec::new(),
            file: None,
            dirty: AtomicBool::new(false),
            changed: AtomicU64::new(0),
            dirty_since: AtomicU64::new(0),
            clock: now,
            writing: KGuardedMutex::new(()),
        })
    }

    /// La même ruche, dont `clock` date les changements (des tests).
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Fait du fichier `path` (un nom NT, comme
    /// `\SystemRoot\System32\config\SYSTEM`) celui où elle s'écrit.
    pub fn with_file(mut self, path: &str) -> Self {
        self.file = Some(path.into());
        self
    }

    /// Le fichier où elle s'écrit.
    pub fn file(&self) -> Option<&str> {
        self.file.as_deref()
    }

    /// Elle a changé depuis sa lecture ou son dernier écrit.
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Elle a un fichier, et des changements qu'il n'a pas.
    pub fn is_waiting(&self) -> bool {
        self.file.is_some() && self.is_dirty()
    }

    /// L'écriture différée la réécrit à `now` (en 100 ns, de son horloge) :
    /// elle attend ([`is_waiting`](Self::is_waiting)), et n'a pas changé
    /// depuis [`LAZY_FLUSH_QUIET`] ou attend depuis [`LAZY_FLUSH_LONGEST`].
    pub fn is_due(&self, now: u64) -> bool {
        self.is_waiting()
            && (now.saturating_sub(self.changed.load(Ordering::Acquire)) >= LAZY_FLUSH_QUIET
                || now.saturating_sub(self.dirty_since.load(Ordering::Acquire)) >= LAZY_FLUSH_LONGEST)
    }

    /// Elle vient de changer : appelé après le changement, qu'une
    /// réécriture qui commence ensuite voit (une réécriture déjà commencée
    /// qui l'a manqué la laisse à réécrire).
    fn touch(&self) {
        let now = (self.clock)();
        self.changed.store(now, Ordering::Release);
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.dirty_since.store(now, Ordering::Release);
        }
    }

    /// La ruche au format `regf`, sans ses clés volatiles, nommée `name` dans
    /// son bloc de base ; `STATUS_REGISTRY_IO_FAILED` au-delà de
    /// [`MAX_SAVED_DEPTH`] niveaux.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn to_regf(&self, name: &str) -> Result<Vec<u8>, NtStatus> {
        let mut deepest = 0;
        let mut pending = alloc::vec![self.root.clone()];
        while let Some(key) = pending.pop() {
            deepest = deepest.max(key.depth);
            pending.extend(key.state.lock().subkeys.iter().filter(|k| !k.volatile).cloned());
        }
        if deepest > MAX_SAVED_DEPTH {
            return Err(STATUS_REGISTRY_IO_FAILED);
        }
        Ok(regf::builder::build(&export(&self.root), name))
    }

    /// NtFlushKey : réécrit la ruche dans son fichier si elle a changé
    /// ([`to_regf`](Self::to_regf), puis Io : le fichier est récrit en
    /// entier, et le cache du disque vidé). Sans fichier, rien à faire.
    /// Une réécriture à la fois : la suivante attend la fin de celle en
    /// cours. Erreurs : celles d'Io ; celles de `to_regf`. Elle reste à
    /// écrire si l'écriture échoue.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn flush(&self) -> Result<(), NtStatus> {
        let Some(path) = &self.file else { return Ok(()) };
        let _writing = self.writing.lock();
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let written = (|| {
            let name = path.rsplit('\\').next().unwrap_or(path);
            let bytes = self.to_regf(name)?;
            let object =
                ob::namespace().open(path, None, Some(&io_manager::FILE_TYPE), abi::object::OBJ_CASE_INSENSITIVE)?;
            let file = downcast::<io_manager::File>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
            file.write(0, &bytes)?;
            file.set_size(u32::try_from(bytes.len()).map_err(|_| STATUS_REGISTRY_IO_FAILED)?)?;
            file.flush()
        })();
        if written.is_err() {
            self.touch();
        }
        written
    }

    /// Fait de `name`, à sa racine, un lien vers la clé `target` (chemin
    /// absolu).
    pub fn with_link(mut self, name: &str, target: &str) -> Self {
        self.links.push((name.into(), target.into()));
        self
    }

    /// Le lien `name` de sa racine.
    fn link(&self, name: &str) -> Option<&str> {
        self.links.iter().find(|(link, _)| eq_ignore_case(link, name)).map(|(_, target)| target.as_str())
    }
}

/// La clé `key` et ce qui est sous elle, sans les clés volatiles, pour le
/// constructeur ; de profondeur bornée par l'appelant.
fn export(key: &HiveKey) -> regf::builder::KeyNode {
    let (class, last_written, values, subkeys) = {
        let state = key.state.lock();
        (state.class.clone(), state.last_written, state.values.clone(), state.subkeys.clone())
    };
    regf::builder::KeyNode {
        name: String::from_utf16_lossy(&key.name),
        class: String::from_utf16_lossy(&class),
        last_written,
        values: values
            .into_iter()
            .map(|v| regf::builder::ValueNode {
                name: String::from_utf16_lossy(&v.name),
                data_type: v.data_type,
                data: v.data,
            })
            .collect(),
        subkeys: subkeys.iter().filter(|k| !k.volatile).map(|k| export(k)).collect(),
    }
}

/// L'arbre des clés de `hive`, parcouru sans récursion.
///
/// Chaque clé, valeur et donnée a sa cellule : ensemble, elles tiennent dans la
/// ruche. Un fichier piégé où les mêmes cellules servent plusieurs fois (une
/// liste qui nomme deux fois la même clé, à chaque niveau) donnerait un arbre
/// plus grand que toute mémoire : il est refusé dès que ce qu'on y lit dépasse
/// la taille de la ruche.
fn load(hive: &Hive<'_>) -> Result<Arc<HiveKey>, regf::Error> {
    let mut left = hive.size();
    let mut take = |bytes: usize| -> Result<(), regf::Error> {
        left = left.checked_sub(bytes).ok_or(regf::Error::Unsupported("cells that several keys share"))?;
        Ok(())
    };
    let stored = |name: regf::Name<'_>| match name {
        regf::Name::Latin1(bytes) | regf::Name::Utf16(bytes) => bytes.len(),
    };
    let mut read = |key: &regf::Key<'_>, depth: usize| -> Result<Arc<HiveKey>, regf::Error> {
        let class = key.class()?;
        // The fixed part of a key, of a value, is 80 and 24 bytes long.
        take(80 + stored(key.name()) + class.map_or(0, stored))?;
        let class = class.map(|c| c.units().collect()).unwrap_or_default();
        let node = HiveKey::new(key.name().units().collect(), class, key.last_written(), false, depth);
        let values = key
            .values()?
            .iter()
            .map(|value| {
                // Never more than the hive, before it is counted.
                let data = value.data()?;
                take(24 + stored(value.name()) + data.len().saturating_sub(4))?;
                Ok(ValueFacts {
                    name: value.name().units().collect(),
                    data_type: value.data_type(),
                    data: data.into_owned(),
                })
            })
            .collect::<Result<Vec<_>, regf::Error>>()?;
        node.state.lock().values = values;
        Ok(node)
    };
    let root_cell = hive.root()?;
    let root = read(&root_cell, 1)?;
    let mut pending: Vec<(regf::Key<'_>, Arc<HiveKey>)> = alloc::vec![(root_cell, root.clone())];
    while let Some((cell, node)) = pending.pop() {
        let subkeys = cell.subkeys()?;
        if !subkeys.is_empty() && node.depth >= MAX_DEPTH {
            return Err(regf::Error::Unsupported("a hive deeper than 512 levels"));
        }
        for subkey in subkeys {
            let child = read(&subkey, node.depth + 1)?;
            HiveKey::insert_sorted(&mut node.state.lock().subkeys, child.clone());
            pending.push((subkey, child));
        }
    }
    Ok(root)
}

fn corrupt(_: regf::Error) -> NtStatus {
    STATUS_REGISTRY_CORRUPT
}

fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.encode_utf16().map(regf::upcase).eq(b.encode_utf16().map(regf::upcase))
}

/// Une clé hors des ruches : `\REGISTRY` et ses sous-clés.
pub struct VirtualKey {
    children: KSpinLock<Vec<(String, Child)>>,
}

#[derive(Clone)]
enum Child {
    Virtual(Arc<VirtualKey>),
    /// La racine d'une ruche montée.
    Hive(Arc<HiveFile>),
}

impl VirtualKey {
    fn new() -> Self {
        Self { children: KSpinLock::new(Vec::new()) }
    }

    fn child(&self, name: &str) -> Option<(String, Child)> {
        self.children.lock().iter().find(|(child, _)| eq_ignore_case(child, name)).cloned()
    }
}

/// Ce que désigne une clé ouverte.
#[derive(Clone)]
pub enum Node {
    Virtual(Arc<VirtualKey>),
    Hive { file: Arc<HiveFile>, key: Arc<HiveKey> },
}

/// Le corps d'un objet `Key`.
pub struct Key {
    node: Node,
    /// Son nom, le dernier composant de son chemin.
    name: String,
    /// Son chemin depuis la racine (`\REGISTRY\MACHINE\SOFTWARE`), avec la
    /// casse des clés ; celui de la cible pour une clé ouverte par un lien.
    path: String,
}

/// Le pas d'une recherche.
enum Step {
    Key(Node, String),
    /// Un lien : la suite du nom reprend depuis cette cible.
    Link(String),
}

/// Le temps système, en FILETIME, pour la date d'écriture d'une clé.
fn now() -> u64 {
    hal::timer::interrupt_time()
}

impl Key {
    /// Son nom de clé, le dernier composant de son chemin (l'objet, lui,
    /// n'est nommé dans l'espace d'Ob que pour `\REGISTRY`).
    pub fn key_name(&self) -> &str {
        &self.name
    }

    /// Son chemin complet (KeyNameInformation, CmpQueryNameInformation) :
    /// `\REGISTRY` puis le nom de chaque clé jusqu'à elle.
    pub fn full_name(&self) -> &str {
        &self.path
    }

    /// Le chemin de sa sous-clé `name`.
    fn child_path(&self, name: &str) -> String {
        format!("{}\\{name}", self.path)
    }

    /// Sa sous-clé `name`, ou le lien de ce nom ; `None` sans elle.
    fn step(&self, name: &str) -> Result<Option<Step>, NtStatus> {
        match &self.node {
            Node::Virtual(key) => Ok(key.child(name).map(|(stored, child)| match child {
                Child::Virtual(child) => Step::Key(Node::Virtual(child), stored),
                Child::Hive(file) => {
                    let key = file.root.clone();
                    Step::Key(Node::Hive { file, key }, stored)
                }
            })),
            Node::Hive { file, key } => {
                if Arc::ptr_eq(key, &file.root) {
                    if let Some(target) = file.link(name) {
                        return Ok(Some(Step::Link(target.into())));
                    }
                }
                let units: Vec<u16> = name.encode_utf16().collect();
                Ok(key.child(&units).map(|child| {
                    let name = child.name_string();
                    Step::Key(Node::Hive { file: file.clone(), key: child }, name)
                }))
            }
        }
    }

    /// Ce qu'en disent les classes d'information.
    pub fn facts(&self) -> Result<KeyFacts, NtStatus> {
        let name: Vec<u16> = self.name.encode_utf16().collect();
        match &self.node {
            Node::Virtual(key) => {
                let children = key.children.lock();
                let max_name = children.iter().map(|(n, _)| n.encode_utf16().count() * 2).max().unwrap_or(0);
                Ok(KeyFacts { name, subkeys: children.len() as u32, max_name: max_name as u32, ..KeyFacts::default() })
            }
            Node::Hive { key, .. } => {
                let state = key.state.lock();
                let bytes = |units: usize| (units * 2) as u32;
                let max_name = state.subkeys.iter().map(|k| bytes(k.name.len())).max().unwrap_or(0);
                let max_class = state.subkeys.iter().map(|k| bytes(k.state.lock().class.len())).max().unwrap_or(0);
                let max_value_name = state.values.iter().map(|v| bytes(v.name.len())).max().unwrap_or(0);
                let max_value_data = state.values.iter().map(|v| v.data.len() as u32).max().unwrap_or(0);
                Ok(KeyFacts {
                    name,
                    class: state.class.clone(),
                    last_written: state.last_written,
                    subkeys: state.subkeys.len() as u32,
                    max_name,
                    max_class,
                    values: state.values.len() as u32,
                    max_value_name,
                    max_value_data,
                })
            }
        }
    }

    /// Sa sous-clé numéro `index`, dans l'ordre de l'énumération ; `None`
    /// au-delà.
    pub fn subkey_at(&self, index: u32) -> Result<Option<Key>, NtStatus> {
        match &self.node {
            Node::Virtual(key) => {
                let children = key.children.lock();
                Ok(children.get(index as usize).map(|(name, child)| {
                    let node = match child {
                        Child::Virtual(child) => Node::Virtual(child.clone()),
                        Child::Hive(file) => Node::Hive { file: file.clone(), key: file.root.clone() },
                    };
                    Key { node, name: name.clone(), path: self.child_path(name) }
                }))
            }
            Node::Hive { file, key } => {
                let child = key.state.lock().subkeys.get(index as usize).cloned();
                Ok(child.map(|child| {
                    let name = child.name_string();
                    let path = self.child_path(&name);
                    Key { node: Node::Hive { file: file.clone(), key: child }, name, path }
                }))
            }
        }
    }

    /// Ses valeurs, dans l'ordre de l'énumération.
    pub fn values(&self) -> Result<Vec<ValueFacts>, NtStatus> {
        match &self.node {
            Node::Virtual(_) => Ok(Vec::new()),
            Node::Hive { key, .. } => Ok(key.state.lock().values.clone()),
        }
    }

    /// Sa valeur `name` (vide pour la valeur par défaut), sans casse.
    pub fn value(&self, name: &[u16]) -> Result<Option<ValueFacts>, NtStatus> {
        match &self.node {
            Node::Virtual(_) => Ok(None),
            Node::Hive { key, .. } => {
                Ok(key.state.lock().values.iter().find(|v| units_eq_ignore_case(&v.name, name)).cloned())
            }
        }
    }

    /// La clé d'une ruche qu'il désigne ; `STATUS_ACCESS_DENIED` pour une clé
    /// virtuelle, que rien n'écrit.
    fn hive_key(&self) -> Result<(&Arc<HiveFile>, &Arc<HiveKey>), NtStatus> {
        match &self.node {
            Node::Hive { file, key } => Ok((file, key)),
            Node::Virtual(_) => Err(STATUS_ACCESS_DENIED),
        }
    }

    /// NtSetValueKey : donne à sa valeur `name` (vide pour la valeur par
    /// défaut) le type `data_type` et les données `data`, la crée sinon (à la
    /// fin de l'énumération) ; la clé prend la date de l'écriture.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set_value(&self, name: &[u16], data_type: u32, data: Vec<u8>) -> Result<(), NtStatus> {
        let (file, key) = self.hive_key()?;
        let mut state = key.state.lock();
        match state.values.iter_mut().find(|v| units_eq_ignore_case(&v.name, name)) {
            Some(value) => {
                value.data_type = data_type;
                value.data = data;
            }
            None => state.values.push(ValueFacts { name: name.to_vec(), data_type, data }),
        }
        state.last_written = now();
        // After the change: touched first, a write-back that took the mark
        // in between could miss the change and leave the hive clean.
        file.touch();
        Ok(())
    }

    /// NtDeleteValueKey : efface sa valeur `name` ;
    /// `STATUS_OBJECT_NAME_NOT_FOUND` sans elle.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn delete_value(&self, name: &[u16]) -> Result<(), NtStatus> {
        let (file, key) = self.hive_key()?;
        let mut state = key.state.lock();
        let index = state
            .values
            .iter()
            .position(|v| units_eq_ignore_case(&v.name, name))
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        state.values.remove(index);
        state.last_written = now();
        file.touch();
        Ok(())
    }

    /// NtDeleteKey : détache la clé de son parent — son sous-arbre
    /// disparaît de la ruche, et sa réécriture l'efface du fichier. Les
    /// handles déjà ouverts la gardent en vie, comme ceux d'une ruche
    /// démontée, mais sa recherche ne la trouve plus ;
    /// `STATUS_ACCESS_DENIED` pour une clé virtuelle ou la racine d'une
    /// ruche. Le parent prend la date de la suppression.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn delete(&self) -> Result<(), NtStatus> {
        let (file, key) = self.hive_key()?;
        let parent = find_parent(&file.root, key).ok_or(STATUS_ACCESS_DENIED)?;
        let mut state = parent.state.lock();
        state.subkeys.retain(|child| !Arc::ptr_eq(child, key));
        state.last_written = now();
        file.touch();
        Ok(())
    }

    /// NtCreateKey, une fois le parent trouvé : sa sous-clé `name`, créée de
    /// la classe `class` (volatile avec `volatile`) si elle n'existe pas.
    /// Rend la clé, et si elle vient d'être créée. Erreurs : nom vide ou avec
    /// `\\` (`STATUS_OBJECT_NAME_INVALID`), de plus de [`MAX_KEY_NAME`]
    /// caractères (`STATUS_INVALID_PARAMETER`), un lien de la racine de la
    /// ruche (`STATUS_OBJECT_NAME_COLLISION`), une clé durable sous une clé
    /// volatile (`STATUS_CHILD_MUST_BE_VOLATILE`), une clé virtuelle
    /// (`STATUS_ACCESS_DENIED`), au-delà de [`MAX_DEPTH`] niveaux
    /// (`STATUS_INVALID_PARAMETER`).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn create_subkey(&self, name: &str, class: &[u16], volatile: bool) -> Result<(Key, bool), NtStatus> {
        let (file, key) = self.hive_key()?;
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.is_empty() || name.contains('\\') {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        if units.len() > MAX_KEY_NAME {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if Arc::ptr_eq(key, &file.root) && file.link(name).is_some() {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
        let opened = |child: Arc<HiveKey>| {
            let name = child.name_string();
            let path = self.child_path(&name);
            Key { node: Node::Hive { file: file.clone(), key: child }, name, path }
        };
        let mut state = key.state.lock();
        if let Some(child) = state.subkeys.iter().find(|k| units_eq_ignore_case(&k.name, &units)) {
            return Ok((opened(child.clone()), false));
        }
        if key.volatile && !volatile {
            return Err(STATUS_CHILD_MUST_BE_VOLATILE);
        }
        if key.depth >= MAX_DEPTH {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let time = now();
        let child = HiveKey::new(units, class.to_vec(), time, volatile, key.depth + 1);
        HiveKey::insert_sorted(&mut state.subkeys, child.clone());
        state.last_written = time;
        file.touch();
        Ok((opened(child), true))
    }

    /// La ruche de la clé ; `None` pour une clé virtuelle.
    pub fn hive_file(&self) -> Option<Arc<HiveFile>> {
        match &self.node {
            Node::Hive { file, .. } => Some(file.clone()),
            Node::Virtual(_) => None,
        }
    }

    /// NtFlushKey : réécrit dans son fichier la ruche de la clé
    /// ([`HiveFile::flush`]) ; pour une clé virtuelle, chaque ruche montée
    /// sous elle.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn flush(&self) -> Result<(), NtStatus> {
        match &self.node {
            Node::Hive { file, .. } => file.flush(),
            Node::Virtual(key) => flush_under(key),
        }
    }

    /// Une empreinte (FNV-1a sur 64 bits) de la clé et de ce qui est sous
    /// elle, sans les clés volatiles ni ses sous-clés nommées dans `skip` :
    /// les noms, les classes, les valeurs (nom, type, données), dans l'ordre
    /// de l'énumération ; pas les dates. Deux arbres qui la partagent ont le
    /// même contenu. 0 pour une clé virtuelle.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn digest(&self, skip: &[&str]) -> u64 {
        let Node::Hive { key, .. } = &self.node else { return 0 };
        let mut hash = Fnv::new();
        let skipped = |child: &HiveKey| {
            skip.iter().any(|name| units_eq_ignore_case(&child.name, &name.encode_utf16().collect::<Vec<_>>()))
        };
        let mut pending: Vec<(Arc<HiveKey>, bool)> = alloc::vec![(key.clone(), true)];
        while let Some((node, top)) = pending.pop() {
            let state = node.state.lock();
            hash.units(&node.name);
            hash.word(node.depth as u64);
            hash.units(&state.class);
            hash.word(state.values.len() as u64);
            for value in &state.values {
                hash.units(&value.name);
                hash.word(u64::from(value.data_type));
                hash.bytes(&value.data);
            }
            let children: Vec<Arc<HiveKey>> =
                state.subkeys.iter().filter(|k| !(k.volatile || top && skipped(k))).cloned().collect();
            hash.word(children.len() as u64);
            pending.extend(children.into_iter().rev().map(|child| (child, false)));
        }
        hash.0
    }

    /// La clé est volatile.
    pub fn is_volatile(&self) -> bool {
        matches!(&self.node, Node::Hive { key, .. } if key.volatile)
    }
}

/// FNV-1a sur 64 bits.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Self(0xCBF2_9CE4_8422_2325)
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.word(bytes.len() as u64);
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    fn word(&mut self, word: u64) {
        for byte in word.to_le_bytes() {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    fn units(&mut self, units: &[u16]) {
        self.word(units.len() as u64);
        for unit in units {
            self.bytes(&unit.to_le_bytes());
        }
    }
}

/// Ce qu'un passage de l'écriture différée ([`lazy_flush`]) a fait.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyFlush {
    /// Les ruches réécrites.
    pub hives: u32,
    /// La première erreur ; les autres ruches ont été réécrites quand même.
    pub error: Option<NtStatus>,
}

/// Les ruches montées sous la clé virtuelle `key`, chacune une fois.
fn mounted_hives(key: &VirtualKey, out: &mut Vec<Arc<HiveFile>>) {
    let children: Vec<Child> = key.children.lock().iter().map(|(_, child)| child.clone()).collect();
    for child in children {
        match child {
            Child::Virtual(child) => mounted_hives(&child, out),
            Child::Hive(file) => {
                if !out.iter().any(|known| Arc::ptr_eq(known, &file)) {
                    out.push(file);
                }
            }
        }
    }
}

/// Les ruches montées sous `registry` (une clé virtuelle, la racine
/// `\REGISTRY`) ; aucune sous une clé d'une ruche.
fn hives_of(registry: &Key) -> Vec<Arc<HiveFile>> {
    let mut hives = Vec::new();
    if let Node::Virtual(key) = &registry.node {
        mounted_hives(key, &mut hives);
    }
    hives
}

/// L'écriture différée (CmpLazyFlush, CmpDoFlushAll) : chaque ruche montée
/// sous `registry` qui est due à `now` ([`HiveFile::is_due`]) est réécrite.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn lazy_flush(registry: &Key, now: u64) -> LazyFlush {
    let mut done = LazyFlush::default();
    for hive in hives_of(registry).iter().filter(|hive| hive.is_due(now)) {
        match hive.flush() {
            Ok(()) => done.hives += 1,
            Err(status) => {
                done.error.get_or_insert(status);
            }
        }
    }
    done
}

/// L'arrêt (CmShutdownSystem) : chaque ruche montée sous `registry` qui a
/// changé est réécrite ; la première erreur, après avoir essayé les autres.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn flush_all(registry: &Key) -> Result<(), NtStatus> {
    let mut first = Ok(());
    for hive in hives_of(registry) {
        if let Err(status) = hive.flush() {
            first = first.and(Err(status));
        }
    }
    first
}

/// Une ruche montée sous `registry` a des changements que son fichier n'a
/// pas.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn hives_waiting(registry: &Key) -> bool {
    hives_of(registry).iter().any(|hive| hive.is_waiting())
}

/// Réécrit chaque ruche montée sous la clé virtuelle `key`.
fn flush_under(key: &VirtualKey) -> Result<(), NtStatus> {
    let children: Vec<Child> = key.children.lock().iter().map(|(_, child)| child.clone()).collect();
    for child in children {
        match child {
            Child::Virtual(child) => flush_under(&child)?,
            Child::Hive(file) => file.flush()?,
        }
    }
    Ok(())
}

/// La procédure *parse* des clés : la clé que désigne la suite du nom.
/// Plusieurs `\\` de suite comptent pour un, et ceux de la fin pour rien
/// (CmpGetNextName) : `ipconfig` ouvre la classe des cartes réseau par un
/// chemin qui finit par `\\`.
fn parse_key(object: &ObjectRef, remaining: &str) -> Result<Parsed, NtStatus> {
    let key = downcast::<Key>(object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    if remaining.is_empty() {
        return Ok(Parsed::Object(object.clone()));
    }
    let rest = remaining.strip_prefix('\\').ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let mut current = Key { node: key.node.clone(), name: key.name.clone(), path: key.path.clone() };
    let mut parts = rest.split('\\').filter(|part| !part.is_empty());
    while let Some(part) = parts.next() {
        match current.step(part)? {
            Some(Step::Key(node, name)) => {
                let path = current.child_path(&name);
                current = Key { node, name, path };
            }
            Some(Step::Link(target)) => {
                let tail: Vec<&str> = parts.collect();
                return Ok(Parsed::Reparse(if tail.is_empty() {
                    target
                } else {
                    format!("{target}\\{}", tail.join("\\"))
                }));
            }
            None => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
        }
    }
    Ok(Parsed::Object(create_object(&KEY_TYPE, current)))
}

/// La racine d'un registre neuf : `REGISTRY`, avec `MACHINE` et `USER`,
/// sans ruche.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn new_registry() -> Arc<Object<Key>> {
    let root = VirtualKey::new();
    for name in ["MACHINE", "USER"] {
        root.children.lock().push((name.into(), Child::Virtual(Arc::new(VirtualKey::new()))));
    }
    create_object(
        &KEY_TYPE,
        Key { node: Node::Virtual(Arc::new(root)), name: "REGISTRY".into(), path: "\\REGISTRY".into() },
    )
}

/// Monte `file` sous la clé virtuelle `parent` (un chemin sous la racine
/// `registry`, comme `MACHINE`), au nom `name`.
/// `STATUS_OBJECT_PATH_NOT_FOUND` sans clé virtuelle `parent` ;
/// `STATUS_OBJECT_NAME_COLLISION` si le nom est pris.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn mount(registry: &Key, parent: &str, name: &str, file: HiveFile) -> Result<(), NtStatus> {
    let parent = virtual_key(registry, parent)?;
    mount_under(&parent, name, file)
}

/// CmLoadKey (NtLoadKey) : monte `file` sous la clé ouverte `parent`, au nom
/// `name` (un seul composant), comme `userenv` charge le `NTUSER.DAT` d'un
/// utilisateur en `\REGISTRY\USER\<SID>`.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` pour une clé d'une ruche (seules les clés
/// virtuelles, `\REGISTRY\USER` ou `\REGISTRY\MACHINE`, reçoivent une ruche)
/// ou un nom vide ou de plusieurs composants ;
/// `STATUS_OBJECT_NAME_COLLISION` si le nom est pris.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn load_hive(parent: &Key, name: &str, file: HiveFile) -> Result<(), NtStatus> {
    let Node::Virtual(parent) = &parent.node else { return Err(STATUS_INVALID_PARAMETER) };
    if name.is_empty() || name.contains('\\') {
        return Err(STATUS_INVALID_PARAMETER);
    }
    mount_under(parent, name, file)
}

/// CmUnloadKey (NtUnloadKey) : la ruche montée au nom `name` sous la clé
/// ouverte `parent` est réécrite dans son fichier si elle a changé
/// ([`HiveFile::flush`]), puis démontée ; les clés déjà ouvertes la gardent.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` pour une clé d'une ruche ;
/// `STATUS_OBJECT_NAME_NOT_FOUND` sans ruche de ce nom ; celles de la
/// réécriture, la ruche restant alors montée.
///
/// # IRQL
/// PASSIVE_LEVEL (Io).
pub fn unload_hive(parent: &Key, name: &str) -> Result<(), NtStatus> {
    let Node::Virtual(parent) = &parent.node else { return Err(STATUS_INVALID_PARAMETER) };
    let file = parent
        .children
        .lock()
        .iter()
        .find_map(|(child, node)| match node {
            Child::Hive(file) if eq_ignore_case(child, name) => Some(file.clone()),
            _ => None,
        })
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    file.flush()?;
    parent.children.lock().retain(|(_, node)| !matches!(node, Child::Hive(other) if Arc::ptr_eq(other, &file)));
    Ok(())
}

/// Monte `file` sous la clé virtuelle `parent`, au nom `name`.
fn mount_under(parent: &VirtualKey, name: &str, file: HiveFile) -> Result<(), NtStatus> {
    let mut children = parent.children.lock();
    if children.iter().any(|(child, _)| eq_ignore_case(child, name)) {
        return Err(STATUS_OBJECT_NAME_COLLISION);
    }
    children.push((name.into(), Child::Hive(Arc::new(file))));
    Ok(())
}

/// Démonte la ruche `name` de la clé virtuelle `parent` ; les clés déjà
/// ouvertes la gardent. `STATUS_OBJECT_NAME_NOT_FOUND` sans elle.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn unmount(registry: &Key, parent: &str, name: &str) -> Result<(), NtStatus> {
    let parent = virtual_key(registry, parent)?;
    let mut children = parent.children.lock();
    let index = children
        .iter()
        .position(|(child, node)| eq_ignore_case(child, name) && matches!(node, Child::Hive(_)))
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    children.remove(index);
    Ok(())
}

/// La clé virtuelle au chemin `path` sous `registry`.
fn virtual_key(registry: &Key, path: &str) -> Result<Arc<VirtualKey>, NtStatus> {
    let Node::Virtual(mut key) = registry.node.clone() else { return Err(STATUS_OBJECT_PATH_NOT_FOUND) };
    for part in path.split('\\').filter(|p| !p.is_empty()) {
        match key.child(part) {
            Some((_, Child::Virtual(child))) => key = child,
            _ => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
        }
    }
    Ok(key)
}

/// Le registre du système, `\REGISTRY`.
static REGISTRY: Once<Arc<Object<Key>>> = Once::new();

/// Crée `\REGISTRY` dans l'espace de noms d'Ob.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `ob::init` et l'enregistrement du type
/// `Key`.
pub fn init() {
    let registry = REGISTRY.call_once(new_registry);
    let object: ObjectRef = registry.clone();
    ob::namespace()
        .insert(&object, "\\REGISTRY", None, abi::object::OBJ_PERMANENT)
        .expect("\\REGISTRY taken before Cm");
}

/// Le registre du système ; `None` avant [`init`].
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn registry() -> Option<Arc<Object<Key>>> {
    REGISTRY.get().cloned()
}

/// Monte la ruche SYSTEM du fichier `data` en `\REGISTRY\MACHINE\SYSTEM`,
/// avec le lien `CurrentControlSet` vers le jeu de contrôle que désigne
/// `Select\Current` (1 sans lui), et `file` (un nom NT) pour y réécrire la
/// ruche (NtFlushKey). Rend ce numéro.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn mount_system_hive(data: Arc<[u8]>, file: Option<&str>) -> Result<u32, NtStatus> {
    let registry = registry().expect("Cm not initialised");
    let current = {
        let hive = Hive::parse(&data).map_err(corrupt)?;
        let select = hive.root().and_then(|root| root.open("Select")).map_err(corrupt)?;
        let value = select.and_then(|key| key.value("Current").ok().flatten());
        value
            .and_then(|v| v.data().ok().map(|d| d.into_owned()))
            .and_then(|d| d.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
            .unwrap_or(1)
    };
    let target = format!("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet{current:03}");
    let mut hive = HiveFile::new(data)?.with_link("CurrentControlSet", &target);
    if let Some(file) = file {
        hive = hive.with_file(file);
    }
    mount(&registry, "MACHINE", "SYSTEM", hive)?;
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::registry::REG_SZ;
    use alloc::vec;
    use ob::namespace::{Lookup, Namespace};
    extern crate std;
    use regf::builder::{build, KeyNode};

    fn sz(text: &str) -> Vec<u8> {
        text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    /// A namespace with a registry, the SYSTEM hive mounted.
    fn registry() -> (Namespace, Arc<Object<Key>>) {
        let mut root = KeyNode::new("$$$PROTO.HIV");
        root.key_mut("Select").set_value("Current", 4, vec![1, 0, 0, 0]);
        let session = root.key_mut("ControlSet001\\Control\\Session Manager");
        session.set_value("ObjectDirectories", 7, sz("\\Windows"));
        session.key_mut("KnownDLLs").set_value("kernel32", REG_SZ, sz("kernel32.dll"));
        root.key_mut("ControlSet001\\Services");
        let data: Arc<[u8]> = Arc::from(build(&root, "SYSTEM"));
        let ns = Namespace::new();
        let registry = new_registry();
        let object: ObjectRef = registry.clone();
        ns.insert(&object, "\\REGISTRY", None, 0).unwrap();
        let file =
            HiveFile::new(data).unwrap().with_link("CurrentControlSet", "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001");
        mount(&registry, "MACHINE", "SYSTEM", file).unwrap();
        (ns, registry)
    }

    fn open(ns: &Namespace, name: &str) -> Result<Arc<Object<Key>>, NtStatus> {
        match ns.lookup(name, None, false)? {
            Lookup::Found(object) => downcast::<Key>(&object).ok_or(STATUS_OBJECT_TYPE_MISMATCH),
            Lookup::Missing { .. } => Err(STATUS_OBJECT_NAME_NOT_FOUND),
        }
    }

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn keys_open_by_name_through_the_hive_without_case() {
        let (ns, _) = registry();
        let session = open(&ns, "\\Registry\\Machine\\system\\ControlSet001\\Control\\SESSION MANAGER").unwrap();
        assert_eq!(session.key_name(), "Session Manager", "the stored name");
        let directories = session.value(&units("objectdirectories")).unwrap().expect("ObjectDirectories");
        assert_eq!((directories.data_type, directories.data), (7, sz("\\Windows")));
        assert!(session.value(&units("Missing")).unwrap().is_none());
        assert_eq!(open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\Missing").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert_eq!(open(&ns, "\\REGISTRY\\MACHINE\\SOFTWARE").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND), "not mounted");
    }

    #[test]
    fn separators_count_once_and_not_at_the_end() {
        let (ns, registry) = registry();
        let opened = |name: &str| open(&ns, name).map(|key| String::from(key.full_name()));
        let select = "\\REGISTRY\\MACHINE\\SYSTEM\\Select";
        for name in ["SYSTEM\\Select\\", "SYSTEM\\Select\\\\", "SYSTEM\\\\Select"] {
            assert_eq!(opened(&format!("\\REGISTRY\\MACHINE\\{name}")).as_deref(), Ok(select), "{name}");
        }
        assert_eq!(opened("\\REGISTRY\\").as_deref(), Ok("\\REGISTRY"));
        // Through a link of the hive, and from an open key.
        let through = "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\";
        assert_eq!(opened(through).as_deref(), Ok("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001"));
        let root: ObjectRef = registry.clone();
        let Ok(Lookup::Found(system)) = ns.lookup("MACHINE\\SYSTEM\\", Some(&root), false) else { panic!("SYSTEM\\") };
        assert_eq!(downcast::<Key>(&system).unwrap().full_name(), "\\REGISTRY\\MACHINE\\SYSTEM");
        assert_eq!(opened("\\REGISTRY\\MACHINE\\SYSTEM\\Missing\\").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    }

    #[test]
    fn current_control_set_leads_to_the_selected_set() {
        let (ns, _) = registry();
        let known =
            open(&ns, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs").unwrap();
        assert_eq!(known.value(&units("KERNEL32")).unwrap().unwrap().data, sz("kernel32.dll"));
        let set = open(&ns, "\\Registry\\Machine\\System\\CurrentControlSet").unwrap();
        assert_eq!(set.key_name(), "ControlSet001");
    }

    #[test]
    fn names_relative_to_a_key_go_through_its_parse_procedure() {
        let (ns, _) = registry();
        let control: ObjectRef = open(&ns, "\\Registry\\Machine\\System\\ControlSet001\\Control").unwrap();
        let found = match ns.lookup("Session Manager\\KnownDLLs", Some(&control), false).unwrap() {
            Lookup::Found(object) => downcast::<Key>(&object).unwrap(),
            Lookup::Missing { .. } => panic!("missing"),
        };
        assert_eq!(found.key_name(), "KnownDLLs");
    }

    #[test]
    fn a_key_knows_its_full_name_with_the_stored_case() {
        let (ns, registry) = registry();
        assert_eq!(registry.full_name(), "\\REGISTRY");
        let session = open(&ns, "\\registry\\machine\\system\\ControlSet001\\control\\SESSION MANAGER").unwrap();
        assert_eq!(session.full_name(), "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Session Manager");
        let set = open(&ns, "\\Registry\\Machine\\System\\CurrentControlSet").unwrap();
        assert_eq!(set.full_name(), "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001", "a link gives its target");
        let control: ObjectRef = open(&ns, "\\Registry\\Machine\\System\\ControlSet001\\Control").unwrap();
        let relative = match ns.lookup("session manager\\knowndlls", Some(&control), false).unwrap() {
            Lookup::Found(object) => downcast::<Key>(&object).unwrap(),
            Lookup::Missing { .. } => panic!("missing"),
        };
        assert_eq!(
            relative.full_name(),
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Session Manager\\KnownDLLs"
        );
        let machine = open(&ns, "\\REGISTRY\\MACHINE").unwrap();
        assert_eq!(machine.subkey_at(0).unwrap().unwrap().full_name(), "\\REGISTRY\\MACHINE\\SYSTEM", "enumerated");
        let (created, _) = session.create_subkey("New", &[], false).unwrap();
        assert_eq!(created.full_name(), "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Session Manager\\New");
    }

    #[test]
    fn virtual_keys_and_hive_keys_enumerate() {
        let (ns, registry) = registry();
        let machine = open(&ns, "\\REGISTRY\\MACHINE").unwrap();
        assert_eq!(machine.subkey_at(0).unwrap().unwrap().key_name(), "SYSTEM");
        assert!(machine.subkey_at(1).unwrap().is_none());
        let facts = registry.facts().unwrap();
        assert_eq!((facts.subkeys, facts.values, facts.max_name), (2, 0, 14), "MACHINE and USER");
        let set = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001").unwrap();
        let names: Vec<_> =
            (0..).map_while(|i| set.subkey_at(i).unwrap()).map(|k| String::from(k.key_name())).collect();
        assert_eq!(names, ["Control", "Services"]);
        let session = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Session Manager").unwrap();
        let facts = session.facts().unwrap();
        assert_eq!((facts.subkeys, facts.values, facts.max_name, facts.max_value_name), (1, 1, 18, 34));
        assert_eq!(session.values().unwrap()[0].data_type, 7);
    }

    #[test]
    fn mounting_twice_or_under_nothing_is_refused_and_unmounting_hides_the_hive() {
        let (ns, registry) = registry();
        let again = HiveFile::new(Arc::from(build(&KeyNode::new("X"), "X"))).unwrap();
        assert_eq!(mount(&registry, "MACHINE", "system", again).err(), Some(STATUS_OBJECT_NAME_COLLISION));
        let other = HiveFile::new(Arc::from(build(&KeyNode::new("X"), "X"))).unwrap();
        assert_eq!(mount(&registry, "NOWHERE", "X", other).err(), Some(STATUS_OBJECT_PATH_NOT_FOUND));
        let kept = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\Select").unwrap();
        unmount(&registry, "MACHINE", "SYSTEM").unwrap();
        assert_eq!(open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert!(kept.value(&units("Current")).unwrap().is_some(), "an open key keeps its hive");
        assert_eq!(HiveFile::new(Arc::from(&b"regf"[..])).err(), Some(STATUS_REGISTRY_CORRUPT));
    }

    #[test]
    fn values_are_set_replaced_and_deleted() {
        let (ns, _) = registry();
        let select = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\Select").unwrap();
        select.set_value(&units("Text"), REG_SZ, sz("one")).unwrap();
        select.set_value(&units(""), 4, vec![7, 0, 0, 0]).unwrap();
        select.set_value(&units("CURRENT"), 4, vec![2, 0, 0, 0]).unwrap();
        let names: Vec<_> =
            select.values().unwrap().into_iter().map(|v| String::from_utf16(&v.name).unwrap()).collect();
        assert_eq!(names, ["Current", "Text", ""], "replaced in place, new ones at the end");
        assert_eq!(select.value(&units("current")).unwrap().unwrap().data, vec![2, 0, 0, 0]);
        let again = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\Select").unwrap();
        assert_eq!(again.value(&units("text")).unwrap().unwrap().data, sz("one"), "seen through another open");
        assert_eq!(again.facts().unwrap().values, 3);
        select.delete_value(&units("TEXT")).unwrap();
        assert_eq!(select.delete_value(&units("Text")).err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert!(again.value(&units("Text")).unwrap().is_none());
        assert_eq!(again.facts().unwrap().max_value_data, 4);
    }

    #[test]
    fn subkeys_are_created_once_and_stay_sorted() {
        let (ns, _) = registry();
        let set = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001").unwrap();
        let (zeta, created) = set.create_subkey("Zeta", &units("Cls"), false).unwrap();
        assert!(created);
        assert_eq!(zeta.facts().unwrap().class, units("Cls"));
        let (alpha, _) = set.create_subkey("alpha", &[], false).unwrap();
        alpha.set_value(&units("V"), 4, vec![1, 0, 0, 0]).unwrap();
        let (same, created) = set.create_subkey("ALPHA", &units("ignored"), false).unwrap();
        assert!(!created, "an existing key opens");
        assert_eq!((same.key_name(), same.values().unwrap().len()), ("alpha", 1));
        let names: Vec<_> =
            (0..).map_while(|i| set.subkey_at(i).unwrap()).map(|k| String::from(k.key_name())).collect();
        assert_eq!(names, ["alpha", "Control", "Services", "Zeta"]);
        let found = open(&ns, "\\Registry\\Machine\\System\\CurrentControlSet\\ZETA").unwrap();
        assert_eq!(found.key_name(), "Zeta", "reached by name, through the link");
        assert_eq!(set.facts().unwrap().max_class, 6);
    }

    #[test]
    fn keys_are_deleted_with_their_subtree() {
        let (ns, _) = registry();
        let set = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001").unwrap();
        let (zeta, _) = set.create_subkey("Zeta", &[], false).unwrap();
        zeta.create_subkey("Child", &[], false).unwrap();
        zeta.set_value(&units("V"), 4, vec![1, 0, 0, 0]).unwrap();
        zeta.delete().unwrap();
        let names: Vec<_> =
            (0..).map_while(|i| set.subkey_at(i).unwrap()).map(|k| String::from(k.key_name())).collect();
        assert_eq!(names, ["Control", "Services"], "Zeta is gone with its child");
        assert_eq!(
            open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Zeta").err(),
            Some(STATUS_OBJECT_NAME_NOT_FOUND)
        );
        assert!(zeta.value(&units("V")).unwrap().is_some(), "an open handle keeps the detached key");
        assert_eq!(
            open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap().delete().err(),
            Some(STATUS_ACCESS_DENIED),
            "the root of a mounted hive stays"
        );
    }

    #[test]
    fn what_cannot_be_created() {
        let (ns, registry) = registry();
        let machine = open(&ns, "\\REGISTRY\\MACHINE").unwrap();
        assert_eq!(machine.create_subkey("New", &[], false).err(), Some(STATUS_ACCESS_DENIED), "a virtual key");
        assert_eq!(registry.set_value(&units("V"), 4, vec![0; 4]).err(), Some(STATUS_ACCESS_DENIED));
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        assert_eq!(system.create_subkey("currentcontrolset", &[], false).err(), Some(STATUS_OBJECT_NAME_COLLISION));
        assert_eq!(system.create_subkey("", &[], false).err(), Some(STATUS_OBJECT_NAME_INVALID));
        assert_eq!(system.create_subkey("a\\b", &[], false).err(), Some(STATUS_OBJECT_NAME_INVALID));
        let long = "k".repeat(MAX_KEY_NAME + 1);
        assert_eq!(system.create_subkey(&long, &[], false).err(), Some(STATUS_INVALID_PARAMETER));
        assert!(system.create_subkey(&long[1..], &[], false).is_ok(), "255 characters");
    }

    #[test]
    fn a_volatile_key_holds_only_volatile_keys() {
        let (ns, _) = registry();
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        let (volatile, _) = system.create_subkey("Volatile", &[], true).unwrap();
        assert!(volatile.is_volatile() && !system.is_volatile());
        assert_eq!(volatile.create_subkey("Durable", &[], false).err(), Some(STATUS_CHILD_MUST_BE_VOLATILE));
        assert!(volatile.create_subkey("Also", &[], true).unwrap().0.is_volatile());
    }

    #[test]
    fn a_hive_holds_512_levels() {
        let path = |levels: usize| (1..levels).map(|i| format!("K{i}")).collect::<Vec<_>>().join("\\");
        let mut deep = KeyNode::new("ROOT");
        deep.key_mut(&path(MAX_DEPTH));
        let file = HiveFile::new(Arc::from(build(&deep, "DEEP"))).expect("512 levels load");
        let ns = Namespace::new();
        let registry = new_registry();
        let object: ObjectRef = registry.clone();
        ns.insert(&object, "\\REGISTRY", None, 0).unwrap();
        mount(&registry, "MACHINE", "DEEP", file).unwrap();
        let bottom = open(&ns, &format!("\\REGISTRY\\MACHINE\\DEEP\\{}", path(MAX_DEPTH))).unwrap();
        assert_eq!(bottom.create_subkey("Deeper", &[], false).err(), Some(STATUS_INVALID_PARAMETER));
        let mut deeper = KeyNode::new("ROOT");
        deeper.key_mut(&path(MAX_DEPTH + 1));
        assert_eq!(HiveFile::new(Arc::from(build(&deeper, "DEEP"))).err(), Some(STATUS_REGISTRY_CORRUPT));
    }

    /// Each key of a chain names the next one twice: 15 levels make 2^15 keys,
    /// and 512 more than any memory. The cells of a hive are read once.
    #[test]
    fn a_hive_whose_cells_are_reached_again_and_again_is_corrupt() {
        let path = |levels: usize| (1..levels).map(|i| format!("K{i:02}")).collect::<Vec<_>>().join("\\");
        let mut root = KeyNode::new("ROOT");
        for level in 1..16 {
            // A second key beside each of the chain's: its list has two entries.
            let parent = if level == 1 { String::new() } else { format!("{}\\", path(level)) };
            root.key_mut(&format!("{parent}K{level:02}"));
            root.key_mut(&format!("{parent}Z{level:02}"));
        }
        let mut file = build(&root, "TWICE");
        HiveFile::new(Arc::from(file.clone())).expect("a hive that is not trapped");
        // The second entry of each list, the same cell as the first.
        let u32_at = |file: &[u8], at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        let mut cell = 4096 + u32_at(&file, 36) as usize + 4;
        for _ in 1..16 {
            assert_eq!(u32_at(&file, cell + 20), 2, "two subkeys");
            let list = 4096 + u32_at(&file, cell + 28) as usize + 4;
            let stride = if &file[list..list + 2] == b"li" { 4 } else { 8 };
            let first = u32_at(&file, list + 4);
            file[list + 4 + stride..list + 8 + stride].copy_from_slice(&first.to_le_bytes());
            cell = 4096 + first as usize + 4;
        }
        assert_eq!(HiveFile::new(Arc::from(file)).err(), Some(STATUS_REGISTRY_CORRUPT));
    }

    /// Hives damaged at random: read, or refused. An index out of a cell, or a
    /// tree without end, would stop the system.
    #[test]
    fn a_hive_damaged_anywhere_never_stops_the_kernel() {
        let mut root = KeyNode::new("ROOT");
        for i in 0..40 {
            let key = root.key_mut(&format!("Software\\Vendor{}\\Key{i}", i % 4));
            key.class = String::from("Class");
            key.set_value("Text", 1, vec![b'a'; 60]);
            key.set_value(&format!("Value{i}"), 4, vec![1, 2, 3, 4]);
        }
        let template = build(&root, "DAMAGED");
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % below
        };
        let mut read = 0;
        for _ in 0..20_000 {
            let mut file = template.clone();
            for _ in 0..1 + random(4) {
                let at = 4096 + 32 + random(file.len() - 4096 - 36);
                match random(3) {
                    0 => file[at] = random(256) as u8,
                    // A count or a size, huge.
                    1 => file[at & !3..(at & !3) + 4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes()),
                    // An offset, to another cell perhaps.
                    _ => {
                        let cell = (random(file.len() - 4096) & !7) as u32;
                        file[at & !3..(at & !3) + 4].copy_from_slice(&cell.to_le_bytes());
                    }
                }
            }
            read += u32::from(HiveFile::new(Arc::from(file)).is_ok());
        }
        assert!((2000..18_000).contains(&read), "{read} read");
    }

    #[test]
    fn a_hive_saves_without_its_volatile_keys_and_reads_back() {
        let (ns, registry) = registry();
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        let hive = system.hive_file().expect("a hive");
        assert!(!hive.is_dirty(), "as read");
        let (saved, _) = system.create_subkey("MinoSaved", &units("Cls"), false).unwrap();
        saved.set_value(&units("Text"), REG_SZ, sz("kept")).unwrap();
        system.create_subkey("Gone", &[], true).unwrap().0.set_value(&units("V"), 4, vec![1, 0, 0, 0]).unwrap();
        assert!(hive.is_dirty(), "written");
        let before = system.digest(&[]);

        let bytes = hive.to_regf("SYSTEM").unwrap();
        mount(&registry, "MACHINE", "SAVED", HiveFile::new(Arc::from(bytes)).unwrap()).unwrap();
        let again = open(&ns, "\\REGISTRY\\MACHINE\\SAVED").unwrap();
        assert_eq!(again.digest(&[]), before, "the same keys, classes and values");
        assert_eq!(open(&ns, "\\REGISTRY\\MACHINE\\SAVED\\Gone").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND), "volatile");
        let kept = open(&ns, "\\REGISTRY\\MACHINE\\SAVED\\minosaved").unwrap();
        assert_eq!(kept.facts().unwrap().class, units("Cls"));
        assert_eq!(kept.value(&units("TEXT")).unwrap().unwrap().data, sz("kept"));
        assert!(!again.hive_file().unwrap().is_dirty());
    }

    #[test]
    fn a_hive_loads_under_an_open_virtual_key() {
        let (ns, _) = registry();
        let users = open(&ns, "\\REGISTRY\\USER").unwrap();
        let hive = || {
            let mut root = KeyNode::new("NTUSER");
            root.subkeys.push(KeyNode::new("Control Panel"));
            HiveFile::new(Arc::from(build(&root, "NTUSER"))).unwrap()
        };
        load_hive(&users, "S-1-5-21-1-2-3-500", hive()).unwrap();
        assert!(open(&ns, "\\REGISTRY\\USER\\s-1-5-21-1-2-3-500\\Control Panel").is_ok(), "as RegLoadKey loads it");
        assert_eq!(load_hive(&users, "S-1-5-21-1-2-3-500", hive()).err(), Some(STATUS_OBJECT_NAME_COLLISION));
        assert_eq!(load_hive(&users, "", hive()).err(), Some(STATUS_INVALID_PARAMETER));
        assert_eq!(load_hive(&users, "A\\B", hive()).err(), Some(STATUS_INVALID_PARAMETER), "one component");
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        assert_eq!(load_hive(&system, "Other", hive()).err(), Some(STATUS_INVALID_PARAMETER), "a key of a hive");
    }

    #[test]
    fn an_unloaded_hive_can_load_again() {
        let (ns, _) = registry();
        let users = open(&ns, "\\REGISTRY\\USER").unwrap();
        let hive = || HiveFile::new(Arc::from(build(&KeyNode::new("NTUSER"), "NTUSER"))).unwrap();
        load_hive(&users, "S-1-5-21-1-2-3-500", hive()).unwrap();
        let kept = open(&ns, "\\REGISTRY\\USER\\S-1-5-21-1-2-3-500").unwrap();
        // As userenv does: load, write, unload, then load for the session.
        unload_hive(&users, "s-1-5-21-1-2-3-500").unwrap();
        assert_eq!(open(&ns, "\\REGISTRY\\USER\\S-1-5-21-1-2-3-500").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        assert!(kept.hive_file().is_some(), "an open key keeps its hive");
        load_hive(&users, "S-1-5-21-1-2-3-500", hive()).unwrap();
        assert_eq!(unload_hive(&users, "S-1-5-21-1-2-3-501").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        assert_eq!(unload_hive(&system, "Select").err(), Some(STATUS_INVALID_PARAMETER), "a key of a hive");
    }

    #[test]
    fn the_digest_sees_every_value_and_skips_what_it_is_told() {
        let (ns, _) = registry();
        let system = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap();
        let (base, all) = (system.digest(&["Select"]), system.digest(&[]));
        assert_ne!(base, all, "Select counts");
        let select = open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM\\Select").unwrap();
        select.set_value(&units("Current"), 4, vec![2, 0, 0, 0]).unwrap();
        assert_eq!(system.digest(&["select"]), base, "skipped, without case");
        assert_ne!(system.digest(&[]), all, "a value changed");
        assert_eq!(open(&ns, "\\REGISTRY\\MACHINE").unwrap().digest(&[]), 0, "a virtual key");
    }

    #[test]
    fn reactos_system_hive_saves_as_it_was() {
        const SYSTEM: &str =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../third_party/reactos/0.4.16/reactos/system32/config/system");
        let Ok(file) = std::fs::read(SYSTEM) else {
            std::eprintln!("skipped: no {SYSTEM} (cargo xtask fetch-userland)");
            return;
        };
        let ns = Namespace::new();
        let registry = new_registry();
        let object: ObjectRef = registry.clone();
        ns.insert(&object, "\\REGISTRY", None, 0).unwrap();
        let first = HiveFile::new(Arc::from(file)).unwrap();
        let bytes = first.to_regf("SYSTEM").unwrap();
        mount(&registry, "MACHINE", "SYSTEM", first).unwrap();
        mount(&registry, "MACHINE", "SAVED", HiveFile::new(Arc::from(bytes)).unwrap()).unwrap();
        let (a, b) =
            (open(&ns, "\\REGISTRY\\MACHINE\\SYSTEM").unwrap(), open(&ns, "\\REGISTRY\\MACHINE\\SAVED").unwrap());
        assert_eq!(a.digest(&[]), b.digest(&[]));
        let known = "\\REGISTRY\\MACHINE\\SAVED\\ControlSet001\\Control\\Session Manager\\KnownDLLs";
        assert_eq!(open(&ns, known).unwrap().value(&units("kernel32")).unwrap().unwrap().data, sz("kernel32.dll"));
    }

    /// The time of [`a_hive_is_due_once_quiet_or_after_waiting_long_enough`].
    static DUE_CLOCK: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn a_hive_is_due_once_quiet_or_after_waiting_long_enough() {
        let at = |seconds: u64| DUE_CLOCK.store(seconds * SECOND, Ordering::Relaxed);
        let hive = || {
            let mut root = KeyNode::new("SOFTWARE");
            root.key_mut("Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
            HiveFile::new(Arc::from(build(&root, "SOFTWARE"))).unwrap().with_clock(|| DUE_CLOCK.load(Ordering::Relaxed))
        };
        system_namespace();
        let (ns, registry) = registry();
        mount(&registry, "MACHINE", "SOFTWARE", hive().with_file("\\Device\\Nowhere\\SOFTWARE")).unwrap();
        mount(&registry, "MACHINE", "VOLATILE", hive()).unwrap();
        let profiles =
            open(&ns, "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList").unwrap();
        let file = profiles.hive_file().unwrap();
        let s = SECOND;
        assert!(!file.is_due(100 * s) && !hives_waiting(&registry), "as read");

        at(10);
        profiles.create_subkey("S-1-5-21-1-2-3-500", &[], false).unwrap();
        assert!(file.is_waiting() && hives_waiting(&registry));
        assert!(!file.is_due(14 * s), "changed 4 s ago");
        assert!(file.is_due(15 * s), "5 s without a change (CmpLazyFlushIntervalInSeconds)");
        // A hive that keeps changing: due 30 s after its first change.
        for second in (14..40).step_by(4) {
            at(second);
            profiles.set_value(&units("RefCount"), 4, vec![1, 0, 0, 0]).unwrap();
            assert!(!file.is_due(second * s + 4 * s) || second + 4 >= 40, "{second} s: still changing");
        }
        assert!(file.is_due(40 * s), "30 s after the first change, though it changed 2 s ago");
        assert_eq!(lazy_flush(&registry, 39 * s).hives, 0, "not yet");
        // Due, but its file is not there: an error, and it still waits.
        let done = lazy_flush(&registry, 45 * s);
        assert_eq!((done.hives, done.error.is_some()), (0, true));
        assert!(file.is_waiting(), "a write-back that failed leaves it to write");

        // A hive without a file never goes to disk, and is never due.
        let volatile = open(&ns, "\\REGISTRY\\MACHINE\\VOLATILE").unwrap();
        volatile.set_value(&units("V"), 4, vec![1, 0, 0, 0]).unwrap();
        let without = volatile.hive_file().unwrap();
        assert!(without.is_dirty() && !without.is_waiting() && !without.is_due(u64::MAX));
    }

    /// A disk in memory, for the volume the tests' hives go to.
    struct MemDisk(KSpinLock<Vec<u8>>);

    impl io_manager::BlockDevice for MemDisk {
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), io_manager::FatError> {
            let at = lba as usize * 512;
            out.copy_from_slice(self.0.lock().get(at..at + 512).ok_or(io_manager::FatError::Io)?);
            Ok(())
        }
        fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), io_manager::FatError> {
            let at = lba as usize * 512;
            self.0.lock().get_mut(at..at + 512).ok_or(io_manager::FatError::Io)?.copy_from_slice(data);
            Ok(())
        }
    }

    /// Ob's namespace, made once for the tests of this binary.
    fn system_namespace() -> &'static Namespace {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(ob::init);
        ob::namespace()
    }

    /// The file `name` of the volume of device `device`, as NtFlushKey wrote it.
    fn file_bytes(device: &str, name: &str) -> Vec<u8> {
        let path = format!("{device}\\{name}");
        let object = system_namespace().open(&path, None, Some(&io_manager::FILE_TYPE), 0).unwrap();
        downcast::<io_manager::File>(&object).unwrap().read_all().unwrap()
    }

    #[test]
    fn the_lazy_flush_writes_back_the_due_hives_and_the_shutdown_every_changed_one() {
        const DEVICE: &str = "\\Device\\CmLazyFlush";
        let mut root = KeyNode::new("SOFTWARE");
        root.key_mut("Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
        let software = build(&root, "SOFTWARE");
        let mut user = KeyNode::new("NTUSER");
        user.key_mut("Control Panel");
        let ntuser = build(&user, "NTUSER");
        let files = [
            (fatfs::image::path("SOFTWARE").unwrap(), software.clone()),
            (fatfs::image::path("NTUSER.DAT").unwrap(), ntuser.clone()),
        ];
        let image = fatfs::image::build(&files).unwrap();
        let volume = io_manager::Volume::mount(alloc::boxed::Box::new(MemDisk(KSpinLock::new(image)))).unwrap();
        let device: ObjectRef = io_manager::Device::with_volume(volume);
        system_namespace().insert(&device, DEVICE, None, 0).unwrap();

        let (ns, registry) = registry();
        let at = |name: &str| format!("{DEVICE}\\{name}");
        mount(
            &registry,
            "MACHINE",
            "SOFTWARE",
            HiveFile::new(Arc::from(software.clone())).unwrap().with_file(&at("SOFTWARE")),
        )
        .unwrap();
        let users = open(&ns, "\\REGISTRY\\USER").unwrap();
        load_hive(
            &users,
            "S-1-5-21-1-2-3-500",
            HiveFile::new(Arc::from(ntuser.clone())).unwrap().with_file(&at("NTUSER.DAT")),
        )
        .unwrap();
        assert_eq!(lazy_flush(&registry, u64::MAX), LazyFlush::default(), "nothing changed");

        // What the second boot wrote and lost: the profile's key, in SOFTWARE.
        let profiles =
            open(&ns, "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList").unwrap();
        let (profile, _) = profiles.create_subkey("S-1-5-21-1-2-3-500", &[], false).unwrap();
        profile
            .set_value(&units("ProfileImagePath"), REG_SZ, sz("%SystemDrive%\\Documents and Settings\\Administrator"))
            .unwrap();
        let changed = profiles.hive_file().unwrap().changed.load(Ordering::Relaxed);
        assert_eq!(lazy_flush(&registry, changed + LAZY_FLUSH_QUIET - 1), LazyFlush::default(), "not quiet yet");
        assert_eq!(file_bytes(DEVICE, "SOFTWARE"), software, "the file as it was");
        assert_eq!(lazy_flush(&registry, changed + LAZY_FLUSH_QUIET), LazyFlush { hives: 1, error: None });
        assert!(!hives_waiting(&registry));

        // A fresh mount of the file, as the next boot's: the key is there.
        let reread = HiveFile::new(Arc::from(file_bytes(DEVICE, "SOFTWARE"))).unwrap();
        mount(&registry, "MACHINE", "REREAD", reread).unwrap();
        let path =
            "\\REGISTRY\\MACHINE\\REREAD\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-500";
        let value = open(&ns, path).unwrap().value(&units("ProfileImagePath")).unwrap().unwrap();
        assert_eq!(value.data, sz("%SystemDrive%\\Documents and Settings\\Administrator"));

        // The shutdown: every hive that changed, due or not.
        let session = open(&ns, "\\REGISTRY\\USER\\S-1-5-21-1-2-3-500\\Control Panel").unwrap();
        session.set_value(&units("Wallpaper"), REG_SZ, sz("")).unwrap();
        assert!(hives_waiting(&registry));
        assert_eq!(flush_all(&registry), Ok(()));
        assert!(!hives_waiting(&registry));
        assert_ne!(file_bytes(DEVICE, "NTUSER.DAT"), ntuser, "written back");
        assert_eq!(flush_all(&registry), Ok(()), "nothing left");
    }
}
