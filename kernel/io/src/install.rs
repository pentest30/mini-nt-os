//! Moteur privilégié de l'installateur : inventaire sûr, plan en lecture
//! seule, puis préparation — les tables GPT du plan, écrites une fois le
//! jeton reverifié, et relues pour être vérifiées. Ce module ne formate pas
//! et ne copie rien : les volumes et les fichiers viennent après.
//!
//! Le média IDE primaire qui a démarré les scénarios et le disque qui porte
//! le système courant sont protégés. Le premier jalon ne propose donc que le
//! maître secondaire présent, non monté et distinct du système. Le plan est
//! calculé entièrement avant d'être rendu à l'interface, et revérifié
//! entièrement avant la première écriture.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use abi::ntstatus::{NtStatus, STATUS_DISK_FULL};
use abi::setup::{
    SetupPreview, SETUP_ABI_VERSION, SETUP_DISK_BOOT, SETUP_DISK_CANDIDATE, SETUP_DISK_SYSTEM, SETUP_NO_TARGET,
    SETUP_READY, SETUP_TOO_SMALL,
};

use ke::apc::{ke_enter_critical_region, ke_leave_critical_region};
use ke::sched::KePlatform;

use crate::disk::AtaDisk;
use crate::fat::{BlockDevice, FatError, FatFile, FatVolume};
use crate::partition::PartitionDevice;
use crate::volume::{Node, Volume};

/// Alignement GPT des partitions : 1 Mio sur des secteurs de 512 octets.
const ALIGNMENT: u64 = 2048;
/// L'ESP de la politique guidée a au moins 56 Mio, et davantage quand les
/// fichiers de boot du média le demandent ([`esp_sectors_for`]) : le
/// chargeur, le noyau et le ramdisk de démarrage (`fat.img`), que le disque
/// installé charge comme l'image de développement, grandissent avec
/// l'espace utilisateur. Une taille fixe ne les a tenus que jusqu'à leur
/// croissance suivante : 48 Mio jusqu'au 2026-11-10, 56 Mio jusqu'au
/// 2026-11-25 (`docs/compat/io-install.md`, « Le plan agrandi » et « L'ESP
/// suit les fichiers de boot »). Le minimum garde le plan d'avant aux médias
/// dont les fichiers y tiennent, et à ceux dont l'ESP ne se monte pas (la
/// copie saute alors les fichiers de boot).
const ESP_MIN_SECTORS: u64 = 56 * 2048;
/// La taille d'un cluster des volumes que formate le moteur
/// ([`fatfs::format`] : un secteur par cluster).
const TARGET_CLUSTER_BYTES: u64 = 512;
/// Les répertoires de l'ESP cible, d'un cluster chacun (quelques entrées) :
/// la racine, `EFI` et `EFI/BOOT`.
const BOOT_DIRECTORY_CLUSTERS: u64 = 3;
/// Numéro du maître primaire dans l'ABI.
const PRIMARY_MASTER: u32 = 1;
/// Numéro du maître secondaire dans l'ABI.
const SECONDARY_MASTER: u32 = 2;

/// 0 : système en RAM ; 1 : maître primaire ; 2 : maître secondaire.
static SYSTEM_DISK_NUMBER: AtomicU8 = AtomicU8::new(0);

/// Quand le moteur a avancé pour la dernière fois (`hal::timer::interrupt_time`,
/// en 100 ns) ; 0 avant sa première étape.
static LAST_STEP: AtomicU64 = AtomicU64::new(0);

/// Ce qu'une copie lit et écrit d'un coup, et ce qui sépare deux étapes du
/// moteur pendant la copie : `fat.img` dépasse 40 Mo, `shell32.dll` 10 Mo.
const COPY_CHUNK: usize = 1 << 20;

/// Le moteur avance : une étape commence, ou un morceau de la copie est
/// écrit.
fn step() {
    LAST_STEP.store(hal::timer::interrupt_time().max(1), Ordering::Relaxed);
}

/// Quand le moteur a avancé pour la dernière fois — le début d'une
/// préparation, d'un formatage (et de chacun de ses volumes) ou d'une copie,
/// puis chaque répertoire créé et chaque morceau d'au plus 1 Mio copié —, en
/// unités de 100 ns de `hal::timer::interrupt_time` ; `None` avant la
/// première étape. La sonde de `smss` (`ntoskrnl::userland`) compte une
/// étape comme une touche : un programme dont le noyau copie le système
/// n'est pas bloqué, même s'il ne fait rien d'autre pendant la copie.
///
/// # IRQL
/// Tout niveau (une lecture atomique).
pub fn last_step_time() -> Option<u64> {
    Some(LAST_STEP.load(Ordering::Relaxed)).filter(|&time| time != 0)
}

/// Un disque vu par le planificateur, sans accès à son contenu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disk {
    number: u32,
    sectors: u64,
    flags: u32,
}

impl Disk {
    #[cfg(test)]
    fn candidate(number: u32, sectors: u64) -> Self {
        Self { number, sectors, flags: SETUP_DISK_CANDIDATE }
    }

    #[cfg(test)]
    fn protected(number: u32, sectors: u64, flags: u32) -> Self {
        Self { number, sectors, flags }
    }
}

/// Un plan dont les champs deviennent immuables après validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    disk: Disk,
    token: u64,
    esp_first: u64,
    esp_sectors: u64,
    system_first: u64,
    system_sectors: u64,
}

/// Pourquoi aucun plan guidé ne peut être produit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Protected,
    TooSmall,
}

impl Plan {
    /// Calcule les deux partitions dans la plage utilisable d'une GPT
    /// canonique : l'ESP assez grande pour `boot_clusters` clusters
    /// ([`esp_sectors_for`] ; ce que demandent les fichiers de boot du média,
    /// [`boot_clusters`]), le volume système dans le reste. Les deux tailles
    /// doivent être acceptées par le formateur FAT32 avant que le plan soit
    /// rendu.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL ; aucun accès au disque.
    pub fn guided(disk: Disk, boot_clusters: u64) -> Result<Self, PlanError> {
        if disk.flags != SETUP_DISK_CANDIDATE {
            return Err(PlanError::Protected);
        }
        let esp_first = ALIGNMENT;
        let esp_sectors = esp_sectors_for(boot_clusters, disk.sectors)?;
        let system_first = align_up(esp_first.checked_add(esp_sectors).ok_or(PlanError::TooSmall)?)?;
        let last_usable = disk.sectors.checked_sub(34).ok_or(PlanError::TooSmall)?;
        let system_sectors = last_usable
            .checked_sub(system_first)
            .and_then(|distance| distance.checked_add(1))
            .ok_or(PlanError::TooSmall)?;
        let system = u32::try_from(system_sectors).map_err(|_| PlanError::TooSmall)?;
        if fatfs::format::Geometry::for_sectors(system).is_none() {
            return Err(PlanError::TooSmall);
        }
        let mut plan = Self { disk, token: 0, esp_first, esp_sectors, system_first, system_sectors };
        plan.token = plan.fingerprint();
        Ok(plan)
    }

    fn fingerprint(&self) -> u64 {
        // FNV-1a sert d'identifiant anti-confusion, pas de secret
        // cryptographique. Le futur appel d'exécution reverra aussi la
        // capacité et l'identité matérielle avant la première écriture.
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for value in [
            u64::from(self.disk.number),
            self.disk.sectors,
            self.esp_first,
            self.esp_sectors,
            self.system_first,
            self.system_sectors,
        ] {
            for byte in value.to_le_bytes() {
                hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        hash
    }

    fn preview(self) -> SetupPreview {
        SetupPreview {
            version: SETUP_ABI_VERSION,
            state: SETUP_READY,
            disk_number: self.disk.number,
            disk_flags: self.disk.flags,
            sector_size: 512,
            total_sectors: self.disk.sectors,
            plan_token: self.token,
            esp_first: self.esp_first,
            esp_sectors: self.esp_sectors,
            system_first: self.system_first,
            system_sectors: self.system_sectors,
        }
    }
}

fn align_up(value: u64) -> Result<u64, PlanError> {
    value.checked_add(ALIGNMENT - 1).map(|value| value / ALIGNMENT * ALIGNMENT).ok_or(PlanError::TooSmall)
}

/// La taille de l'ESP du plan : la plus petite, en Mio entiers et d'au moins
/// [`ESP_MIN_SECTORS`], dont le FAT32 de [`fatfs::format`] a `clusters`
/// clusters de données, racine comprise. [`PlanError::TooSmall`] si elle
/// dépasse le disque de `disk_sectors` secteurs.
///
/// # IRQL
/// Tout niveau (un calcul).
fn esp_sectors_for(clusters: u64, disk_sectors: u64) -> Result<u64, PlanError> {
    // Les secteurs réservés et les deux FAT s'ajoutent aux clusters : le
    // premier essai ne compte que les clusters, chaque essai suivant un Mio
    // de plus (deux au plus en pratique : les FAT font 1/64 du volume).
    let mut sectors = align_up(clusters)?.max(ESP_MIN_SECTORS);
    loop {
        if sectors > disk_sectors {
            return Err(PlanError::TooSmall);
        }
        let geometry =
            u32::try_from(sectors).ok().and_then(fatfs::format::Geometry::for_sectors).ok_or(PlanError::TooSmall)?;
        if u64::from(geometry.clusters) >= clusters {
            return Ok(sectors);
        }
        sectors = sectors.checked_add(ALIGNMENT).ok_or(PlanError::TooSmall)?;
    }
}

/// Mémorise quel disque ATA porte le système courant. `None` signifie que
/// `C:` est le disque RAM. Appelé une fois pendant le montage initial.
///
/// # IRQL
/// PASSIVE_LEVEL, pendant l'initialisation.
pub fn record_system_disk(primary: Option<bool>) {
    SYSTEM_DISK_NUMBER.store(primary.map_or(0, |primary| if primary { 1 } else { 2 }), Ordering::Release);
}

/// Rend la cible guidée et son plan sans écrire sur le disque. Le maître
/// primaire reste réservé au média de démarrage dans ce jalon ; seul un
/// maître secondaire non système peut être proposé. L'ESP du plan tient les
/// fichiers de boot du média ([`boot_need`]) ; s'ils ne se lisent pas, la
/// copie échouerait : aucune cible n'est proposée.
///
/// # IRQL
/// PASSIVE_LEVEL (IDENTIFY DEVICE attend le matériel).
pub fn preview() -> SetupPreview {
    let system = u32::from(SYSTEM_DISK_NUMBER.load(Ordering::Acquire));
    if let Some(disk) = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::SECONDARY, false)) {
        let number = SECONDARY_MASTER;
        let flags = if system == number { SETUP_DISK_SYSTEM } else { SETUP_DISK_CANDIDATE };
        let candidate = Disk { number, sectors: disk.sectors(), flags };
        let boot_clusters = match boot_need() {
            Ok(clusters) => clusters,
            Err(error) => {
                log::warn!("[m4] install: the boot files of the medium cannot be measured: {error:?}");
                return unavailable(candidate, SETUP_NO_TARGET);
            }
        };
        return match Plan::guided(candidate, boot_clusters) {
            Ok(plan) => plan.preview(),
            Err(PlanError::TooSmall) => unavailable(candidate, SETUP_TOO_SMALL),
            Err(PlanError::Protected) => unavailable(candidate, SETUP_NO_TARGET),
        };
    }
    if let Some(disk) = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::PRIMARY, false)) {
        let flags = SETUP_DISK_BOOT | if system == PRIMARY_MASTER { SETUP_DISK_SYSTEM } else { 0 };
        return unavailable(Disk { number: PRIMARY_MASTER, sectors: disk.sectors(), flags }, SETUP_NO_TARGET);
    }
    SetupPreview { version: SETUP_ABI_VERSION, state: SETUP_NO_TARGET, sector_size: 512, ..Default::default() }
}

fn unavailable(disk: Disk, state: u32) -> SetupPreview {
    SetupPreview {
        version: SETUP_ABI_VERSION,
        state,
        disk_number: disk.number,
        disk_flags: disk.flags,
        sector_size: 512,
        total_sectors: disk.sectors,
        ..Default::default()
    }
}

/// Pourquoi une préparation n'écrit rien.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareError {
    /// Le disque demandé n'est pas là.
    NoTarget,
    /// Le disque porte le système courant, ou est le média de démarrage.
    Protected,
    /// Le jeton ne décrit plus le plan du disque (capacité ou géométrie
    /// changées).
    TokenMismatch,
    /// Le disque porte déjà des tables de partitions : la revue de
    /// l'interface est la dernière étape réversible, un disque occupé ne se
    /// réécrit pas.
    NotBlank,
    /// La capacité ou la géométrie ne permettent plus le plan.
    CapacityMismatch,
    /// Une autre préparation est en cours : le verrou exclusif du moteur
    /// tient une seule écriture de tables à la fois.
    Busy,
    /// Les tables GPT de la préparation ne sont pas là : le formatage vient
    /// après la préparation.
    NotPrepared,
    /// Une écriture ou la relecture de vérification a échoué.
    Io,
    /// Le volume cible n'a plus de cluster libre pour la copie
    /// (`STATUS_DISK_FULL`, que [`PrepareError::Io`] confondait avec une
    /// erreur du disque).
    DiskFull,
}

/// Le refus d'une écriture du Volume cible : plein, ou une autre erreur.
fn target_error(status: NtStatus) -> PrepareError {
    if status == STATUS_DISK_FULL {
        PrepareError::DiskFull
    } else {
        PrepareError::Io
    }
}

/// Le verrou exclusif du moteur : une seule préparation à la fois, quel
/// que soit l'appelant. La préparation bloque son thread le temps des E/S
/// PIO ; le verrou empêche un second appelant d'écrire en même temps.
#[derive(Default)]
pub struct Exclusive(AtomicU8);

impl Exclusive {
    /// Prend le verrou ; `false` s'il est déjà pris.
    pub fn try_acquire(&self) -> bool {
        self.0.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    /// Le rend.
    pub fn release(&self) {
        self.0.store(0, Ordering::Release);
    }
}

/// Le verrou du moteur, autour de chaque préparation, formatage et copie
/// réels ([`run_exclusive`]).
static PREPARE_LOCK: Exclusive = Exclusive(AtomicU8::new(0));

/// Fait tourner `work`, le travail du moteur, sur le thread courant : le
/// verrou exclusif tenu, dans une région critique (KeEnterCriticalRegion,
/// comme un système de fichiers sous FsRtlEnterFileSystem). Un APC noyau
/// normal — la suspension du thread, NtSuspendThread — attend la sortie de
/// la région, une fois le verrou rendu : le travail va au bout. Sans la
/// région, le thread suspendu au milieu de la copie garderait le verrou
/// (tout appel suivant : `Busy`) et laisserait le volume cible à moitié
/// écrit. La fin du thread, elle, attend toujours qu'il ait rendu la main
/// (ADR-034). La région entoure le verrou : aucun APC ne tombe entre sa prise
/// et le travail, ni entre le travail et son retour. Le début du travail est
/// une étape du moteur ([`last_step_time`]).
///
/// # Errors
/// [`PrepareError::Busy`] si le verrou est pris ; sinon, ce que rend `work`.
///
/// # IRQL
/// PASSIVE_LEVEL (le travail du moteur attend le matériel). Peut bloquer.
pub fn run_exclusive<T>(work: impl FnOnce() -> Result<T, PrepareError>) -> Result<T, PrepareError> {
    ke_enter_critical_region::<KePlatform>();
    let result = if PREPARE_LOCK.try_acquire() {
        step();
        let result = work();
        PREPARE_LOCK.release();
        result
    } else {
        Err(PrepareError::Busy)
    };
    // Une suspension demandée pendant le travail est livrée ici, le verrou
    // rendu.
    ke_leave_critical_region::<KePlatform>();
    result
}

/// Un GUID tiré du jeton, d'un nonce propre à cette exécution et d'un rôle
/// (1 : le disque, 2 : l'ESP, 3 : le système). La bibliothèque GPT n'invente
/// rien ; le nonce empêche deux installations de même capacité de partager
/// leurs identifiants.
fn guid(token: u64, nonce: u64, role: u64) -> gpt::Guid {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in token.to_le_bytes().iter().chain(nonce.to_le_bytes().iter()).chain(role.to_le_bytes().iter()) {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let low = hash;
    let high = (hash ^ 0xa5a5_a5a5_a5a5_a5a5).rotate_left(23).wrapping_mul(0x0000_0100_0000_01b3);
    let mut guid = [0u8; 16];
    guid[..8].copy_from_slice(&low.to_le_bytes());
    guid[8..].copy_from_slice(&high.to_le_bytes());
    // Version 4 et variante RFC 4122 : un GUID bien formé, qui ne peut pas
    // être le GUID nul que `Layout::new` refuse.
    guid[7] = (guid[7] & 0x0f) | 0x40;
    guid[8] = (guid[8] & 0x3f) | 0x80;
    guid
}

/// [`gpt`] vu sur un [`BlockDevice`] : les mêmes secteurs de 512 octets, la
/// même erreur.
struct BlockSectors<'a, B: BlockDevice>(&'a B);

impl<B: BlockDevice> gpt::ReadSectors for BlockSectors<'_, B> {
    type Error = FatError;

    fn read_sector(&self, lba: u64, sector: &mut [u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
        self.0.read_sector(lba, sector.as_mut_slice())
    }
}

impl<B: BlockDevice> gpt::WriteSectors for BlockSectors<'_, B> {
    fn write_sector(&mut self, lba: u64, sector: &[u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
        self.0.write_sector(lba, sector.as_slice())
    }

    fn flush(&mut self) -> Result<(), FatError> {
        self.0.flush()
    }
}

/// [`fatfs`] vu sur une vue bornée de partition : les LBAs relatifs au
/// volume, la même erreur.
struct VolumeSectors<'a, D: BlockDevice>(&'a mut PartitionDevice<D>);

impl<D: BlockDevice> fatfs::format::WriteSectors for VolumeSectors<'_, D> {
    type Error = FatError;

    fn write_sector(&mut self, lba: u32, sector: &[u8; 512]) -> Result<(), FatError> {
        self.0.write_sector(u64::from(lba), sector.as_slice())
    }

    fn flush(&mut self) -> Result<(), FatError> {
        self.0.flush()
    }
}

/// Vérifie une dernière fois le plan sur ce que le disque est maintenant
/// (`flags`, capacité, et `boot_clusters`, la place que demandent les
/// fichiers de boot du média — qui entrent dans l'empreinte du jeton par les
/// tailles du plan), refuse un disque qui porte déjà des tables, écrit le MBR
/// protecteur et les deux copies GPT (la secours d'abord, [`gpt::write`]),
/// puis les relit : les deux copies valides et les plages du plan. Ne
/// formate pas et ne copie rien.
///
/// # IRQL
/// <= DISPATCH_LEVEL ; le disque doit attendre la préemption (PIO).
pub fn prepare_disk<D: gpt::WriteSectors<Error = FatError>>(
    disk: &mut D,
    sectors: u64,
    number: u32,
    flags: u32,
    token: u64,
    nonce: u64,
    boot_clusters: u64,
) -> Result<gpt::Layout, PrepareError> {
    let plan = validated_plan(sectors, number, flags, token, boot_clusters)?;
    let mut mbr = [0u8; gpt::SECTOR_SIZE];
    disk.read_sector(0, &mut mbr).map_err(|_| PrepareError::Io)?;
    if gpt::has_protective_partition(&mbr) {
        return Err(PrepareError::NotBlank);
    }
    let partition = |index: u32, role: u64, kind: gpt::Guid, first: u64, last: u64, name: &str| gpt::Partition {
        index,
        kind,
        id: guid(token, nonce, role),
        first_lba: first,
        last_lba: last,
        attributes: 0,
        name: {
            let mut units = [0u16; 36];
            for (at, unit) in name.encode_utf16().enumerate() {
                units[at] = unit;
            }
            units
        },
    };
    let partitions = alloc::vec![
        partition(1, 2, gpt::EFI_SYSTEM, plan.esp_first, plan.esp_first + plan.esp_sectors - 1, "ESP"),
        partition(2, 3, gpt::BASIC_DATA, plan.system_first, plan.system_first + plan.system_sectors - 1, "MINO"),
    ];
    let layout =
        gpt::Layout::new(sectors, guid(token, nonce, 1), partitions).map_err(|_| PrepareError::CapacityMismatch)?;
    gpt::write(disk, &layout).map_err(|_| PrepareError::Io)?;
    // La vérification après écriture : les deux copies valides, leur CRC,
    // et les plages que le plan décrivait.
    let (read_back, source) = gpt::read(disk, sectors).map_err(|_| PrepareError::Io)?;
    if source != gpt::Source::Both || read_back != layout {
        return Err(PrepareError::Io);
    }
    Ok(layout)
}

/// Prépare le disque `number` d'après le jeton `token` de l'aperçu. Le
/// média de démarrage (le maître primaire) et le disque qui porte le
/// système courant sont refusés avant toute écriture ; le verrou exclusif
/// tient une seule préparation à la fois, que la fin du thread
/// n'interrompt pas ([`run_exclusive`]).
///
/// # IRQL
/// PASSIVE_LEVEL (IDENTIFY DEVICE et les E/S PIO attendent le matériel).
pub fn prepare(number: u32, token: u64) -> Result<gpt::Layout, PrepareError> {
    if number == PRIMARY_MASTER {
        return Err(PrepareError::Protected);
    }
    if u32::from(SYSTEM_DISK_NUMBER.load(Ordering::Acquire)) == number {
        return Err(PrepareError::Protected);
    }
    if number != SECONDARY_MASTER {
        return Err(PrepareError::NoTarget);
    }
    // Une seule écriture de tables à la fois : le verrou tient toute la
    // préparation, de la sonde du disque à sa relecture.
    run_exclusive(|| prepare_locked(number, token))
}

fn prepare_locked(number: u32, token: u64) -> Result<gpt::Layout, PrepareError> {
    let disk = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::SECONDARY, false)).ok_or(PrepareError::NoTarget)?;
    let sectors = disk.sectors();
    let mut view = BlockSectors(&disk);
    let nonce = hal::rtc::system_time() ^ hal::timer::performance_counter().0 ^ token;
    prepare_disk(&mut view, sectors, number, SETUP_DISK_CANDIDATE, token, nonce, boot_need()?)
}

/// La revalidation partagée de la préparation, du formatage et de la
/// copie : le plan recalculé sur ce que le disque et les fichiers de boot du
/// média sont maintenant, et le jeton reverifié.
fn validated_plan(sectors: u64, number: u32, flags: u32, token: u64, boot_clusters: u64) -> Result<Plan, PrepareError> {
    let plan = Plan::guided(Disk { number, sectors, flags }, boot_clusters).map_err(|error| match error {
        PlanError::Protected => PrepareError::Protected,
        PlanError::TooSmall => PrepareError::CapacityMismatch,
    })?;
    if plan.token != token {
        return Err(PrepareError::TokenMismatch);
    }
    Ok(plan)
}

/// Formate les deux volumes du plan en FAT32, après la préparation. La même
/// revalidation que la préparation (plan recalculé, jeton reverifié), puis
/// les tables GPT relues pour trouver les deux partitions — qui doivent
/// être celles du plan —, et chaque partition formatée par
/// [`fatfs::format`] sur sa vue bornée, **vérifiée par le montage du
/// lecteur FAT du noyau**. Ne copie rien.
///
/// # IRQL
/// <= DISPATCH_LEVEL ; le disque doit attendre la préemption (PIO).
pub fn format_disk<D: BlockDevice>(
    disk: &mut D,
    sectors: u64,
    number: u32,
    flags: u32,
    token: u64,
    boot_clusters: u64,
) -> Result<(fatfs::format::Geometry, fatfs::format::Geometry), PrepareError> {
    let plan = validated_plan(sectors, number, flags, token, boot_clusters)?;
    // Les tables GPT de la préparation doivent être là, les deux copies
    // valides, et porter les deux volumes du plan.
    let reader = BlockSectors(&*disk);
    let (layout, source) = gpt::read(&reader, sectors).map_err(|_| PrepareError::NotPrepared)?;
    if source != gpt::Source::Both {
        return Err(PrepareError::NotPrepared);
    }
    let [esp, system] = [layout.partitions().first(), layout.partitions().get(1)].map(|partition| {
        partition.filter(|partition| {
            (partition.kind == gpt::EFI_SYSTEM || partition.kind == gpt::BASIC_DATA)
                && partition.last_lba >= partition.first_lba
        })
    });
    let (Some(esp), Some(system)) = (esp, system) else {
        return Err(PrepareError::NotPrepared);
    };
    if esp.kind != gpt::EFI_SYSTEM
        || system.kind != gpt::BASIC_DATA
        || esp.first_lba != plan.esp_first
        || system.first_lba != plan.system_first
    {
        return Err(PrepareError::NotPrepared);
    }
    let esp_sectors = esp.last_lba - esp.first_lba + 1;
    let system_sectors = system.last_lba - system.first_lba + 1;
    // L'ESP, puis le système : chaque volume formaté sur sa vue bornée, et
    // vérifié par le montage du lecteur FAT du noyau sur la même vue.
    let mut format_volume = |first: u64, count: u64| -> Result<fatfs::format::Geometry, PrepareError> {
        step();
        let mut view = PartitionDevice::new(&mut *disk, sectors, first, count).map_err(|_| PrepareError::Io)?;
        let geometry =
            fatfs::format::format(&mut VolumeSectors(&mut view), count as u32).map_err(|error| match error {
                fatfs::format::FormatError::InvalidSize => PrepareError::CapacityMismatch,
                fatfs::format::FormatError::Io(_) => PrepareError::Io,
            })?;
        crate::fat::FatVolume::mount(view).map_err(|_| PrepareError::Io)?;
        Ok(geometry)
    };
    let esp_geometry = format_volume(esp.first_lba, esp_sectors)?;
    let system_geometry = format_volume(system.first_lba, system_sectors)?;
    Ok((esp_geometry, system_geometry))
}

/// Formate les deux volumes du disque `number` d'après le jeton `token` de
/// l'aperçu, après la préparation. Les mêmes refus que la préparation, le
/// même verrou exclusif ([`run_exclusive`]).
///
/// # IRQL
/// PASSIVE_LEVEL (IDENTIFY DEVICE et les E/S PIO attendent le matériel).
pub fn format(number: u32, token: u64) -> Result<(fatfs::format::Geometry, fatfs::format::Geometry), PrepareError> {
    if number == PRIMARY_MASTER {
        return Err(PrepareError::Protected);
    }
    if u32::from(SYSTEM_DISK_NUMBER.load(Ordering::Acquire)) == number {
        return Err(PrepareError::Protected);
    }
    if number != SECONDARY_MASTER {
        return Err(PrepareError::NoTarget);
    }
    run_exclusive(|| format_locked(number, token))
}

fn format_locked(number: u32, token: u64) -> Result<(fatfs::format::Geometry, fatfs::format::Geometry), PrepareError> {
    let mut disk = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::SECONDARY, false)).ok_or(PrepareError::NoTarget)?;
    let sectors = disk.sectors();
    format_disk(&mut disk, sectors, number, SETUP_DISK_CANDIDATE, token, boot_need()?)
}

/// Ce qu'une copie a transféré.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CopyReport {
    pub files: u32,
    pub directories: u32,
    pub bytes: u64,
    /// Les fichiers de boot copiés vers l'ESP cible (aucun quand l'ESP de
    /// démarrage ne se monte pas), et leurs octets.
    pub boot_files: u32,
    pub boot_bytes: u64,
}

/// Les fichiers de boot, tels que l'ESP de démarrage les tient et que l'ESP
/// cible doit les tenir : le chargeur à la place du média amovible, puis ce
/// qu'il charge depuis la racine.
const BOOT_FILES: [&str; 3] = ["EFI/BOOT/BOOTX64.EFI", "kernel.elf", "fat.img"];
/// Makes an installed ESP win over a still-attached installation medium on
/// the next UEFI boot. It is written only after all boot files were copied.
const INSTALLED_MARKER: &str = "MINO.TAG";
const INSTALLED_MARKER_BYTES: &[u8] = b"Mino installed\r\n";

/// Le volume de l'ESP de démarrage : la partition EFI du disque primaire
/// quand il porte un GPT (l'image installée, son ESP est FAT32), sinon
/// `None` — l'ESP virtuelle FAT16 de QEMU ne se monte pas (le lecteur FAT
/// du noyau ne lit que du FAT32) et la copie des fichiers de boot passe
/// par l'image installée.
fn boot_esp_volume() -> Result<Option<FatVolume<alloc::boxed::Box<dyn BlockDevice>>>, PrepareError> {
    let disk = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::PRIMARY, false)).ok_or(PrepareError::NoTarget)?;
    let sectors = disk.sectors();
    let reader = BlockSectors(&disk);
    if let Ok((layout, source)) = gpt::read(&reader, sectors) {
        if source == gpt::Source::Both {
            let esp = layout
                .partitions()
                .iter()
                .find(|partition| partition.kind == gpt::EFI_SYSTEM)
                .ok_or(PrepareError::NotPrepared)?;
            let count = esp.last_lba - esp.first_lba + 1;
            let view = PartitionDevice::new(disk, sectors, esp.first_lba, count).map_err(|_| PrepareError::Io)?;
            let device: alloc::boxed::Box<dyn BlockDevice> = alloc::boxed::Box::new(view);
            return FatVolume::mount(device).map(Some).map_err(|_| PrepareError::Io);
        }
    }
    Ok(None)
}

/// Les clusters que les fichiers de boot de `esp` ([`BOOT_FILES`]) prennent
/// sur l'ESP cible, avec ses répertoires ([`BOOT_DIRECTORY_CLUSTERS`]) et le
/// marqueur d'installation : ce que l'ESP du plan doit tenir
/// ([`Plan::guided`]).
///
/// # Errors
/// [`PrepareError::Io`] si un fichier de boot ne se trouve pas.
///
/// # IRQL
/// PASSIVE_LEVEL (lit le répertoire de l'ESP).
fn boot_clusters<D: BlockDevice>(esp: &FatVolume<D>) -> Result<u64, PrepareError> {
    let mut clusters = BOOT_DIRECTORY_CLUSTERS + (INSTALLED_MARKER_BYTES.len() as u64).div_ceil(TARGET_CLUSTER_BYTES);
    for path in BOOT_FILES {
        let file = esp.open(path).map_err(|_| PrepareError::Io)?;
        clusters += u64::from(file.file_size).div_ceil(TARGET_CLUSTER_BYTES);
    }
    Ok(clusters)
}

/// Ce que l'ESP cible doit tenir : les clusters des fichiers de boot de
/// l'ESP de démarrage ([`boot_clusters`]), ou 0 quand elle ne se monte pas
/// (la copie les saute : [`copy_files`]). Les fichiers du média ne changent
/// pas pendant un démarrage : l'aperçu, la préparation, le formatage et la
/// copie recalculent le même plan.
///
/// # IRQL
/// PASSIVE_LEVEL (IDENTIFY DEVICE et les E/S PIO attendent le matériel).
fn boot_need() -> Result<u64, PrepareError> {
    match boot_esp_volume()? {
        Some(esp) => boot_clusters(&esp),
        None => Ok(0),
    }
}

/// Copie le fichier `file` du volume `src` dans `node`, un fichier vide du
/// Volume cible, par morceaux d'au plus 1 Mio ([`COPY_CHUNK`]) : lus par le
/// lecteur FAT, écrits par le Volume cible (qui grandit le fichier), une
/// étape du moteur à chaque morceau. La vérification : tous les octets lus,
/// et la taille de l'entrée cible relue à la fin. Rend les octets copiés.
fn copy_file_data<D: BlockDevice>(
    src: &FatVolume<D>,
    mut file: FatFile,
    dst: &Volume,
    mut node: Node,
) -> Result<u64, PrepareError> {
    let mut chunk = alloc::vec![0u8; COPY_CHUNK.min(file.file_size as usize)];
    let mut copied = 0u64;
    loop {
        let read = src.read(&mut file, &mut chunk).map_err(|_| PrepareError::Io)?;
        if read == 0 {
            break;
        }
        node = dst.write(&node, copied, &chunk[..read]).map_err(target_error)?;
        copied += read as u64;
        step();
    }
    let size = dst.current(&node).map_err(|_| PrepareError::Io)?.size;
    if copied != u64::from(file.file_size) || size != copied {
        return Err(PrepareError::Io);
    }
    Ok(copied)
}

/// Copie le fichier `path` de l'ESP de démarrage au même chemin sous
/// `dst_root`, la racine de l'ESP cible, dont les répertoires sont créés au
/// besoin (`EFI`, puis `BOOT`), par [`copy_file_data`]. Rend les octets
/// copiés.
fn copy_boot_file<D: BlockDevice>(
    esp: &FatVolume<D>,
    path: &str,
    dst: &Volume,
    dst_root: &Node,
) -> Result<u64, PrepareError> {
    let file = esp.open(path).map_err(|_| PrepareError::Io)?;
    let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut dir = *dst_root;
    for part in directories.split('/').filter(|part| !part.is_empty()) {
        dir = dst.create(&dir, part, true, 0x10).map_err(target_error)?;
    }
    let node = dst.create(&dir, name, false, 0x20).map_err(target_error)?;
    copy_file_data(esp, file, dst, node)
}

/// Copie récursive de l'arbre du répertoire `src_dir_cluster` du volume
/// source — le ramdisk, **monté une seule fois pour toute la récursion** :
/// chaque appel ne re-monte rien, la FAT reste en cache — vers le
/// répertoire `dst_dir` du volume cible. Les entrées `.` et `..` ne se
/// copient pas ; chaque fichier est créé sur la cible et copié par
/// [`copy_file_data`] (une étape du moteur par morceau d'1 Mio), chaque
/// répertoire créé est une étape. Les noms longs passent : le Volume cible
/// écrit leurs entrées VFAT et l'alias 8.3.
fn copy_dir(
    src: &FatVolume<impl BlockDevice>,
    src_dir_cluster: u32,
    src_path: &str,
    dst: &Volume,
    dst_dir: &Node,
    report: &mut CopyReport,
) -> Result<(), PrepareError> {
    let entries = src.dir_entries(src_dir_cluster).map_err(|_| PrepareError::Io)?;
    // An installer medium boots SETUP1.EXE under the Winlogon name, and keeps
    // the real userland Winlogon beside it as WINLOGON.ORG. Neither reaches
    // the installed system: SETUP1 is the medium's session, and the real
    // Winlogon stops for lack of a session to start. The session shell of
    // the installed system is the desktop of the medium, DESKTOP1.EXE, under
    // the canonical name — until a Winlogon that starts a shell itself.
    let system32 = src_path.eq_ignore_ascii_case("WINDOWS/SYSTEM32");
    let has_real_winlogon = system32 && entries.iter().any(|entry| entry.name.eq_ignore_ascii_case("WINLOGON.ORG"));
    if has_real_winlogon {
        let shell = src.find_in_dir(src.root_cluster(), "DESKTOP1.EXE").map_err(|_| PrepareError::Io)?;
        let file = FatFile { first_cluster: shell.first_cluster, file_size: shell.file_size, position: 0 };
        let node = dst.create(dst_dir, "WINLOGON.EXE", false, 0x20).map_err(target_error)?;
        report.bytes += copy_file_data(src, file, dst, node)?;
        report.files += 1;
    }
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if has_real_winlogon
            && (entry.name.eq_ignore_ascii_case("WINLOGON.EXE") || entry.name.eq_ignore_ascii_case("WINLOGON.ORG"))
        {
            continue;
        }
        let installed_name = &entry.name;
        if entry.attr & 0x10 != 0 {
            let node = dst.create(dst_dir, installed_name, true, u32::from(entry.attr)).map_err(target_error)?;
            report.directories += 1;
            step();
            let child_path =
                if src_path.is_empty() { entry.name.clone() } else { alloc::format!("{src_path}/{}", entry.name) };
            copy_dir(src, entry.first_cluster, &child_path, dst, &node, report)?;
        } else {
            let file = FatFile { first_cluster: entry.first_cluster, file_size: entry.file_size, position: 0 };
            let node = dst.create(dst_dir, installed_name, false, u32::from(entry.attr)).map_err(target_error)?;
            // La vérification après écriture : l'entrée de la cible rend la
            // taille lue de la source (copy_file_data).
            report.bytes += copy_file_data(src, file, dst, node)?;
            report.files += 1;
        }
    }
    Ok(())
}

/// Copie le système sur le disque installé : les deux fichiers de boot de
/// l'ESP de démarrage vers l'ESP cible, et l'arbre WINDOWS du volume de
/// démarrage (le ramdisk, qui porte la même arborescence) vers le volume
/// système cible. La même revalidation, le même verrou exclusif
/// ([`run_exclusive`]) ; les tables GPT du disque cible doivent être là (la
/// préparation et le formatage ont tourné).
///
/// # IRQL
/// PASSIVE_LEVEL (les E/S PIO attendent le matériel).
pub fn copy_files(number: u32, token: u64) -> Result<CopyReport, PrepareError> {
    if number == PRIMARY_MASTER {
        return Err(PrepareError::Protected);
    }
    if u32::from(SYSTEM_DISK_NUMBER.load(Ordering::Acquire)) == number {
        return Err(PrepareError::Protected);
    }
    if number != SECONDARY_MASTER {
        return Err(PrepareError::NoTarget);
    }
    run_exclusive(|| copy_locked(number, token))
}

fn copy_locked(number: u32, token: u64) -> Result<CopyReport, PrepareError> {
    let target = AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::SECONDARY, false)).ok_or(PrepareError::NoTarget)?;
    let sectors = target.sectors();
    // L'ESP de démarrage d'abord : le plan revalidé tient compte de ses
    // fichiers de boot, comme l'aperçu.
    let boot_esp = boot_esp_volume()?;
    let boot_clusters = match &boot_esp {
        Some(boot_esp) => boot_clusters(boot_esp)?,
        None => 0,
    };
    let _plan = validated_plan(sectors, number, SETUP_DISK_CANDIDATE, token, boot_clusters)?;
    // Les tables GPT du disque cible (la préparation les a écrites).
    let reader = BlockSectors(&target);
    let (layout, source) = gpt::read(&reader, sectors).map_err(|_| PrepareError::NotPrepared)?;
    if source != gpt::Source::Both {
        return Err(PrepareError::NotPrepared);
    }
    let esp = layout
        .partitions()
        .iter()
        .find(|partition| partition.kind == gpt::EFI_SYSTEM)
        .ok_or(PrepareError::NotPrepared)?;
    let system = layout
        .partitions()
        .iter()
        .find(|partition| partition.kind == gpt::BASIC_DATA)
        .ok_or(PrepareError::NotPrepared)?;
    // Les fichiers de boot vers l'ESP cible — quand l'ESP de démarrage est
    // montable en FAT32 (le GPT de l'image installée) : le chargeur, le
    // noyau et le ramdisk, de quoi démarrer le disque cible seul. L'ESP
    // virtuelle FAT16 de QEMU ne se monte pas : ils ne se copient pas dans
    // ce cas (ces scénarios testent l'arbre système).
    let mut report = CopyReport::default();
    let esp_device = PartitionDevice::new(target.clone(), sectors, esp.first_lba, esp.last_lba - esp.first_lba + 1)
        .map_err(|_| PrepareError::Io)?;
    let esp_volume = Volume::mount(alloc::boxed::Box::new(esp_device)).map_err(|_| PrepareError::Io)?;
    let esp_root = esp_volume.root();
    match &boot_esp {
        Some(boot_esp) => {
            for path in BOOT_FILES {
                report.boot_bytes += copy_boot_file(boot_esp, path, &esp_volume, &esp_root)?;
                report.boot_files += 1;
            }
            let marker = esp_volume
                .create(&esp_root, INSTALLED_MARKER, false, 0x20)
                .and_then(|marker| esp_volume.write(&marker, 0, INSTALLED_MARKER_BYTES))
                .map_err(target_error)?;
            if esp_volume.current(&marker).map_err(|_| PrepareError::Io)?.size as usize != INSTALLED_MARKER_BYTES.len()
            {
                return Err(PrepareError::Io);
            }
        }
        // Not "install: copy:": that prefix is the report of a finished copy,
        // which the scenarios wait for.
        None => log::warn!("[m4] install: boot files skipped: the boot ESP is not FAT32-mountable"),
    }
    esp_volume.flush().map_err(|_| PrepareError::Io)?;
    // L'arbre système : le ramdisk (qui porte l'arborescence du démarrage),
    // monté une fois pour toute la récursion, vers le volume système cible.
    let system_device = PartitionDevice::new(target, sectors, system.first_lba, system.last_lba - system.first_lba + 1)
        .map_err(|_| PrepareError::Io)?;
    let system_volume = Volume::mount(alloc::boxed::Box::new(system_device)).map_err(|_| PrepareError::Io)?;
    let system_root = system_volume.root();
    let source = FatVolume::mount(crate::ramdisk_device().ok_or(PrepareError::Io)?).map_err(|_| PrepareError::Io)?;
    copy_dir(&source, source.root_cluster(), "", &system_volume, &system_root, &mut report)?;
    // Tout atteint le support (les FAT en cache, puis le cache du disque) :
    // le disque peut démarrer seul juste après.
    system_volume.flush().map_err(|_| PrepareError::Io)?;
    // La vérification : les tailles écrites relues à chaque fichier dans
    // copy_dir, et le lecteur du noyau a monté les deux volumes.
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guided_plan_is_aligned_bounded_and_stable() {
        let disk = Disk::candidate(SECONDARY_MASTER, 192 * 2048);
        let first = Plan::guided(disk, 0).unwrap();
        let second = Plan::guided(disk, 0).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.esp_first % ALIGNMENT, 0);
        assert_eq!(first.system_first % ALIGNMENT, 0);
        assert!(first.system_first >= first.esp_first + first.esp_sectors);
        assert_eq!(first.system_first + first.system_sectors, disk.sectors - 33);
        assert_ne!(first.token, 0);
        assert_eq!(first.preview().state, SETUP_READY);
    }

    #[test]
    fn system_and_boot_disks_are_refused() {
        for flags in [SETUP_DISK_SYSTEM, SETUP_DISK_BOOT, SETUP_DISK_SYSTEM | SETUP_DISK_BOOT] {
            let disk = Disk::protected(SECONDARY_MASTER, 192 * 2048, flags);
            assert_eq!(Plan::guided(disk, 0), Err(PlanError::Protected));
        }
    }

    #[test]
    fn both_fat32_volumes_must_fit() {
        let too_small = Disk::candidate(SECONDARY_MASTER, 72 * 2048);
        assert_eq!(Plan::guided(too_small, 0), Err(PlanError::TooSmall));
        assert!(Plan::guided(Disk::candidate(SECONDARY_MASTER, 96 * 2048), 0).is_ok());
    }
}

#[cfg(test)]
mod prepare_tests {
    use super::*;
    use crate::fat::FatError;

    const NONCE: u64 = 0x1234_5678_9abc_def0;

    /// Le disque de développement des scénarios : 96 Mio, en mémoire. Le
    /// trait écrit à travers `&self` (comme les ports du vrai disque) : la
    /// mutabilité intérieure du test.
    #[derive(Clone)]
    struct RamSectors(core::cell::RefCell<alloc::vec::Vec<u8>>);

    impl RamSectors {
        const SECTORS: u64 = 96 * 2048;

        fn new() -> Self {
            Self(core::cell::RefCell::new(alloc::vec![0u8; Self::SECTORS as usize * 512]))
        }

        fn sector(&self, lba: u64) -> alloc::vec::Vec<u8> {
            let at = lba as usize * 512;
            self.0.borrow()[at..at + 512].to_vec()
        }
    }

    impl BlockDevice for RamSectors {
        fn sector_size(&self) -> u32 {
            512
        }

        fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            out.copy_from_slice(&self.sector(lba));
            Ok(())
        }

        fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
            self.0.borrow_mut()[lba as usize * 512..(lba as usize + 1) * 512].copy_from_slice(data);
            Ok(())
        }

        fn flush(&self) -> Result<(), FatError> {
            Ok(())
        }
    }

    impl gpt::ReadSectors for RamSectors {
        type Error = FatError;

        fn read_sector(&self, lba: u64, sector: &mut [u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
            sector.copy_from_slice(&self.sector(lba));
            Ok(())
        }
    }

    impl gpt::WriteSectors for RamSectors {
        fn write_sector(&mut self, lba: u64, sector: &[u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
            self.0.borrow_mut()[lba as usize * 512..(lba as usize + 1) * 512].copy_from_slice(sector);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), FatError> {
            Ok(())
        }
    }

    fn candidate() -> Disk {
        Disk::candidate(SECONDARY_MASTER, RamSectors::SECTORS)
    }

    fn token_of(disk: Disk) -> u64 {
        Plan::guided(disk, 0).expect("the plan").token
    }

    #[test]
    fn prepare_writes_the_plan_and_rereads_it() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        let layout =
            prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0)
                .expect("the disk prepares");
        // Les plages du plan, un MBR protecteur, et les deux copies que la
        // bibliothèque relit d'elle-même.
        let esp = &layout.partitions()[0];
        let system = &layout.partitions()[1];
        assert_eq!((esp.first_lba, esp.last_lba), (2048, 2048 + ESP_MIN_SECTORS - 1));
        assert_eq!(system.first_lba, esp.last_lba + 1);
        assert_eq!(layout.usable_range().1, RamSectors::SECTORS - 34);
        assert_eq!(disk.sector(0)[450], 0xee);
        let (read_back, source) = gpt::read(&disk, RamSectors::SECTORS).expect("the tables reread");
        assert_eq!(source, gpt::Source::Both);
        assert_eq!(read_back, layout);
    }

    #[test]
    fn a_wrong_token_writes_nothing() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        let before = disk.0.clone();
        let error =
            prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token ^ 1, NONCE, 0)
                .unwrap_err();
        assert_eq!(error, PrepareError::TokenMismatch);
        assert_eq!(disk.0, before, "not one byte written before the token passes");
    }

    #[test]
    fn a_disk_with_tables_is_refused_untouched() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0)
            .expect("the first pass");
        let after_first = disk.0.borrow().clone();
        let error =
            prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0);
        assert_eq!(error, Err(PrepareError::NotBlank));
        assert_eq!(*disk.0.borrow(), after_first, "the refusal writes nothing");
        // Un disque qui n'est pas vierge sans être à nous non plus : une
        // entrée protectrice dans son MBR suffit au refus.
        let mut foreign = RamSectors::new();
        foreign.0.borrow_mut()[450] = 0xee;
        assert_eq!(
            prepare_disk(&mut foreign, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0),
            Err(PrepareError::NotBlank)
        );
    }

    #[test]
    fn protected_flags_and_shrunk_disks_are_refused() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        for flags in [SETUP_DISK_SYSTEM, SETUP_DISK_BOOT, SETUP_DISK_SYSTEM | SETUP_DISK_BOOT] {
            assert_eq!(
                prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, flags, token, NONCE, 0),
                Err(PrepareError::Protected)
            );
        }
        // La capacité entre dans l'empreinte : un disque qui rétrécit rend
        // le jeton faux (le plan recalculé n'est plus le même), et un
        // disque trop petit pour le plan ne passe plus la revalidation.
        let shrunk = RamSectors::SECTORS - 2048;
        assert_eq!(
            prepare_disk(&mut disk, shrunk, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0),
            Err(PrepareError::TokenMismatch)
        );
        let tiny = 72 * 2048;
        assert_eq!(
            prepare_disk(&mut disk, tiny, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0),
            Err(PrepareError::CapacityMismatch)
        );
    }

    #[test]
    fn guids_are_unique_per_installation_distinct_and_well_formed() {
        let token = token_of(candidate());
        assert_eq!(guid(token, NONCE, 1), guid(token, NONCE, 1));
        assert_ne!(guid(token, NONCE, 1), guid(token, NONCE, 2));
        assert_ne!(guid(token, NONCE, 1), guid(token, NONCE ^ 1, 1));
        for role in 1..=3 {
            let guid = guid(token, NONCE, role);
            assert_ne!(guid, [0; 16]);
            assert_eq!(guid[7] >> 4, 0x4, "version 4");
            assert_eq!(guid[8] >> 6, 0b10, "RFC 4122 variant");
        }
    }

    #[test]
    fn the_engine_lock_is_exclusive_and_comes_back() {
        let lock = Exclusive::default();
        assert!(lock.try_acquire());
        assert!(!lock.try_acquire(), "a second caller waits, it does not write");
        lock.release();
        assert!(lock.try_acquire(), "the lock comes back once released");
        lock.release();
    }

    #[test]
    fn format_writes_both_volumes_the_kernel_mounts() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0)
            .expect("prepare");
        let (esp, system) =
            format_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, 0)
                .expect("the volumes format");
        assert_eq!(esp.total_sectors as u64, ESP_MIN_SECTORS, "the ESP of the plan");
        // The rest of the disk, up to the backup GPT: 39 MiB of 96.
        let system_sectors = RamSectors::SECTORS - 34 - (2048 + ESP_MIN_SECTORS) + 1;
        assert_eq!(system.total_sectors as u64, system_sectors, "the system volume of the plan");
        // Le secteur de boot de l'ESP : l'OEM de Mino et la signature, les
        // deux FAT présentes, et le montage du lecteur du noyau a validé le
        // reste (fait dans format_disk).
        let mut bpb = [0u8; 512];
        disk.read_sector(2048, &mut bpb).expect("the ESP boot sector");
        assert_eq!(&bpb[3..11], b"MINO    ");
        assert_eq!(&bpb[510..512], &[0x55, 0xAA]);
        // Reformatage : idempotent, les volumes restent montables.
        format_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, 0)
            .expect("the second pass reformats");
        let mounted = crate::fat::FatVolume::mount(
            PartitionDevice::new(disk.clone(), RamSectors::SECTORS, 2048, ESP_MIN_SECTORS).expect("the ESP view"),
        );
        assert!(mounted.is_ok(), "the formatted ESP mounts");
    }

    #[test]
    fn format_without_prepare_is_refused() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        assert_eq!(
            format_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, 0),
            Err(PrepareError::NotPrepared)
        );
    }

    #[test]
    fn format_with_wrong_token_is_refused_untouched() {
        let token = token_of(candidate());
        let mut disk = RamSectors::new();
        prepare_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token, NONCE, 0)
            .expect("prepare");
        let before = disk.0.clone();
        assert_eq!(
            format_disk(&mut disk, RamSectors::SECTORS, SECONDARY_MASTER, SETUP_DISK_CANDIDATE, token ^ 1, 0),
            Err(PrepareError::TokenMismatch)
        );
        assert_eq!(disk.0, before, "the refusal writes nothing");
    }

    /// The boot files of the installation medium of the `installer-finish`
    /// scenario on 2026-12-02 (its `esp` directory): the ramdisk had grown
    /// past what the fixed 56 MiB ESP held, and the copy failed with
    /// STATUS_IO_DEVICE_ERROR.
    const GROWN_BOOT_FILES: [(&str, usize); 3] =
        [("EFI/BOOT/BOOTX64.EFI", 41_984), ("kernel.elf", 2_470_304), ("fat.img", 57_649_152)];

    /// What [`boot_clusters`] counts for boot files of these sizes: one
    /// cluster per started 512 bytes, the three directories and the marker.
    fn clusters_of(files: &[(&str, usize)]) -> u64 {
        BOOT_DIRECTORY_CLUSTERS + 1 + files.iter().map(|&(_, size)| (size as u64).div_ceil(512)).sum::<u64>()
    }

    /// The data clusters of the FAT32 volume [`fatfs::format`] puts on the
    /// ESP of `plan`.
    fn esp_clusters(plan: Plan) -> u64 {
        u64::from(fatfs::format::Geometry::for_sectors(plan.esp_sectors as u32).expect("a FAT32 ESP").clusters)
    }

    #[test]
    fn the_esp_of_the_plan_follows_the_boot_files() {
        let disk = Disk::candidate(SECONDARY_MASTER, 128 * 2048);
        // No boot files to copy (QEMU's virtual ESP), or boot files that fit:
        // the 56 MiB of the plan before.
        let floor = Plan::guided(disk, 0).unwrap();
        assert_eq!(floor.esp_sectors, ESP_MIN_SECTORS);
        assert_eq!(Plan::guided(disk, esp_clusters(floor)).unwrap(), floor, "as many clusters as 56 MiB holds");
        // Grown boot files: the smallest ESP of whole MiB that holds them,
        // the system volume in the rest of the disk.
        let need = clusters_of(&GROWN_BOOT_FILES);
        assert!(need > esp_clusters(floor), "the medium of 2026-12-02 does not fit 56 MiB");
        let grown = Plan::guided(disk, need).unwrap();
        assert!(esp_clusters(grown) >= need);
        assert_eq!(grown.esp_sectors % ALIGNMENT, 0);
        let one_mib_less = Plan { esp_sectors: grown.esp_sectors - ALIGNMENT, ..grown };
        assert!(esp_clusters(one_mib_less) < need, "the smallest ESP that holds them");
        assert_eq!(grown.system_first, grown.esp_first + grown.esp_sectors);
        assert_eq!(grown.system_first + grown.system_sectors, disk.sectors - 33);
        assert_ne!(grown.token, floor.token, "the size of the ESP is in the token");
        // Boot files the disk cannot hold, or that leave no FAT32 system
        // volume: no plan.
        assert_eq!(Plan::guided(disk, 128 * 2048), Err(PlanError::TooSmall));
        assert_eq!(Plan::guided(disk, 100 * 2048), Err(PlanError::TooSmall));
    }

    /// A disk in memory shared by the test and the target Volume, which
    /// takes its device by value.
    #[derive(Clone)]
    struct SharedSectors(alloc::sync::Arc<hal::sync::KSpinLock<alloc::vec::Vec<u8>>>);

    impl SharedSectors {
        fn new(sectors: u64) -> Self {
            Self(alloc::sync::Arc::new(hal::sync::KSpinLock::new(alloc::vec![0u8; sectors as usize * 512])))
        }

        fn copy_to(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            let at = lba as usize * 512;
            out.copy_from_slice(self.0.lock().get(at..at + 512).ok_or(FatError::Io)?);
            Ok(())
        }

        fn copy_from(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
            let at = lba as usize * 512;
            self.0.lock().get_mut(at..at + 512).ok_or(FatError::Io)?.copy_from_slice(data);
            Ok(())
        }
    }

    impl BlockDevice for SharedSectors {
        fn sector_size(&self) -> u32 {
            512
        }

        fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            self.copy_to(lba, out)
        }

        fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
            self.copy_from(lba, data)
        }

        fn flush(&self) -> Result<(), FatError> {
            Ok(())
        }
    }

    impl gpt::ReadSectors for SharedSectors {
        type Error = FatError;

        fn read_sector(&self, lba: u64, sector: &mut [u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
            self.copy_to(lba, sector)
        }
    }

    impl gpt::WriteSectors for SharedSectors {
        fn write_sector(&mut self, lba: u64, sector: &[u8; gpt::SECTOR_SIZE]) -> Result<(), FatError> {
            self.copy_from(lba, sector)
        }

        fn flush(&mut self) -> Result<(), FatError> {
            Ok(())
        }
    }

    /// What [`copy_locked`] does with the boot files of `source`, on a new
    /// blank 128 MiB disk (the target of the scenarios): the plan for
    /// `boot_clusters`, the tables, both volumes, then each boot file and the
    /// marker on the ESP.
    fn install_boot_files(source: &FatVolume<impl BlockDevice>, boot_clusters: u64) -> Result<Plan, PrepareError> {
        const SECTORS: u64 = 128 * 2048;
        let disk = SharedSectors::new(SECTORS);
        let plan = Plan::guided(Disk::candidate(SECONDARY_MASTER, SECTORS), boot_clusters).expect("a plan");
        let (number, flags, token) = (SECONDARY_MASTER, SETUP_DISK_CANDIDATE, plan.token);
        prepare_disk(&mut disk.clone(), SECTORS, number, flags, token, NONCE, boot_clusters)?;
        format_disk(&mut disk.clone(), SECTORS, number, flags, token, boot_clusters)?;
        let view = PartitionDevice::new(disk, SECTORS, plan.esp_first, plan.esp_sectors).expect("the ESP view");
        let esp = Volume::mount(alloc::boxed::Box::new(view)).expect("the ESP mounts");
        let root = esp.root();
        for path in BOOT_FILES {
            copy_boot_file(source, path, &esp, &root)?;
        }
        esp.create(&root, INSTALLED_MARKER, false, 0x20)
            .and_then(|marker| esp.write(&marker, 0, INSTALLED_MARKER_BYTES))
            .map_err(target_error)?;
        Ok(plan)
    }

    #[test]
    fn the_boot_files_of_a_grown_medium_fit_the_esp_of_the_plan() {
        let files: alloc::vec::Vec<_> = GROWN_BOOT_FILES
            .iter()
            .map(|&(path, size)| (fatfs::path(path).unwrap(), alloc::vec![0x4d; size]))
            .collect();
        let image = fatfs::build(&files).expect("the boot ESP of the medium");
        drop(files);
        let source = FatVolume::mount(crate::write_tests::RwDisk(hal::sync::KSpinLock::new(image))).expect("it mounts");
        let need = boot_clusters(&source).expect("the boot files are measured");
        assert_eq!(need, clusters_of(&GROWN_BOOT_FILES));
        // The ESP of 56 MiB, the plan's whatever the boot files, cannot hold
        // them: the copy stops on a full volume, which the installer reported
        // as STATUS_IO_DEVICE_ERROR (`[setup] copy failed: c0000185`).
        assert_eq!(install_boot_files(&source, 0).map(|_| ()), Err(PrepareError::DiskFull));
        // The plan made for them holds them, and the marker after them.
        let plan = install_boot_files(&source, need).expect("the boot files fit the ESP of the plan");
        assert!(plan.esp_sectors > ESP_MIN_SECTORS);
    }
}
