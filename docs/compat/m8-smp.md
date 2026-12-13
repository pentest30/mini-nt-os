# M8 — plusieurs processeurs (ADR-029)

Le mainteneur a avancé le multiprocesseur du M10 au M8 le 2026-12-12 : le llvmpipe de l'ICD Mesa ne crée ses threads
que si le système annonce plus d'un processeur (`util_cpu_detect`, d'après GetSystemInfo), et Quake fait une image
par seconde sur un seul ([`m8-direct3d.md`](m8-direct3d.md)). L'ADR-029 fixe la conception ; cette page suit les
étapes et ce qu'elles ont montré.

## Les étapes

| Étape | Ce qu'elle fait | Scénario |
|---|---|---|
| 1. L'ADR-029 | La conception : MADT, INIT-SIPI-SIPI, files prêtes communes sous le verrou dispatcher, SwapBusy, IPI, TLB shootdown | — |
| 2. Le banc | `smp = N` dans un scénario, `--smp N` pour `cargo xtask run` et `test` : le `-smp` de QEMU | — |
| 3. Les AP démarrent | Cette page, plus bas : les AP restent inactifs, leur horloge comptée | `smp-boot` |
| 4. IPI et TLB shootdown | Plus bas : les entrées présentes qui changent invalidées sur les autres processeurs | `tlb-shootdown` |
| 5. Ke sur N processeurs | Plus bas : les threads sur tous les processeurs, IPI de réordonnancement, affinités | `smp-boot`, `smp-threads` |
| 6. Le nombre annoncé | Plus bas : le nombre de processeurs et les affinités annoncés aux programmes | `smp-count` |
| 7. Mesures | `quake-timedemo` et `d3d9-fps` à 4 processeurs avec WHPX | — |

## Étape 3 : les AP démarrent

Au bout de la phase 1, après les tests du noyau réglés pour un seul processeur, `ntoskrnl::smp::start` lit la MADT et
démarre les autres processeurs un à un.

- **La MADT** (`hal::acpi::processors`) : les entrées Local APIC et Local x2APIC actives, sans doublon, 32 au plus
  (`hal::pcr::MAX_PROCESSORS`). Le BSP est celle de son propre APIC.
- **Les pages sous 1 Mio** : `mm::init` réserve quatre pages contiguës sous 1 Mio, hors de la page 0
  (`mm::trampoline_pages`, `PageUsage::Trampoline`) : une startup IPI désigne la page que l'AP exécute en mode réel
  par son numéro, sur 8 bits.
- **Le trampoline** (`hal::smp`) passe du mode réel au mode long d'un coup : sa GDT de trois entrées, PAE, CR3, EFER
  (LME et NXE, ceux du BSP), puis PE et PG ensemble, et un saut lointain dans le segment de code 64 bits. Ses tables
  projettent à l'identité les 2 premiers Mio et reprennent la moitié haute du système. Il appelle `ap_entry` sur la
  pile de l'AP. Ses paramètres sont écrits par le BSP à 0xF00 dans sa page, après son code. Le saut lointain
  (`66 FF 2E`) est écrit en octets : l'opérande sur 32 bits en mode 16 bits.
- **Par processeur** : un KPCR (`hal::pcr`, un tableau statique, GS), une GDT et un TSS (`hal::gdt` : mêmes entrées
  dans le même ordre, donc les mêmes sélecteurs ; RSP0, la pile de double faute et le descripteur du TEB à chacun),
  l'IDT commune, les MSR de SYSENTER, l'état FPU, CR0 et CR4 du BSP, CR8 à PASSIVE_LEVEL, et l'APIC local
  (`hal::timer::init_processor`). Deux piles de `mm::kstack` par AP : la première, puis celle de ses doubles fautes.
- **L'APIC d'un AP** : le mode x2APIC si le BSP y est, LINT0 masqué, LINT1 pour les NMI, son horloge à 1 ms d'après
  l'étalonnage du BSP. QEMU remet les interruptions ExtINT du 8259 (le clavier, la souris) à chaque APIC qui accepte
  LINT0 : elles ne vont qu'au BSP.
- **L'horloge** : seule l'interruption du BSP fait avancer le temps et appelle Ke (`hal::idt::boot_processor_clock`).
  Celle d'un AP compte ses interruptions dans son KPCR.
- **Un AP démarré** le dit (« [smp] processor N (APIC N) running ») et reste inactif (`sti; hlt`). Le BSP vérifie
  que l'horloge de chacun interrompt : dix interruptions au moins, attendues deux secondes au plus (QEMU sans
  accélérateur fond les interruptions d'un vCPU qui attend un hôte chargé : 4 en 100 ms, vues ainsi).
- **Un AP qui ne répond pas** en une seconde arrête les démarrages : il pourrait encore lire les paramètres du
  trampoline. Ses piles restent prises.

Jusqu'à l'étape 5, Ke n'ordonnançait que sur le BSP : un AP ne touchait qu'à ses piles, son KPCR, sa GDT, son TSS et
son APIC.

## Étape 4 : IPI et TLB shootdown

- **Les IPI** (`hal::ipi`) : un seul vecteur, `0xE1`, de la classe d'IPI_LEVEL (14), au-dessus de l'horloge ; un
  processeur en demande à un autre en mettant des bits dans son KPCR (`ipi_requests`), puis en lui envoyant le
  vecteur. Un processeur qui attend avec les interruptions masquées (un `IrqLock`, l'interruption DISPATCH devant le
  verrou dispatcher, un `KSpinLock`, une réponse) fait ce qu'on lui demande dans sa boucle (`hal::ipi::poll`) : deux
  processeurs qui s'attendraient l'un l'autre ne se bloquent pas.
- **Le TLB shootdown** (`hal::tlb::invalidate`) : une entrée présente qui change (retirée, une autre page, moins de
  droits) quitte le TLB de ce processeur, puis celui des autres qui peuvent la tenir, avant que la page retourne à la
  base PFN ; le processeur attend leurs réponses (deux secondes au plus, puis un STOP). Une entrée de la moitié basse
  vise les processeurs de son répertoire, une de la moitié haute, partagée, les vise tous. Chaque KPCR tient le
  répertoire de son processeur, enregistré avant d'être chargé (`hal::tlb::load_directory`, que Ke appelle à chaque
  commutation), et chaque côté a sa barrière complète : un processeur que le shootdown laisse de côté charge le
  répertoire après le changement. Un shootdown à la fois, à DISPATCH_LEVEL au moins ; le démarrage d'un AP tient le
  même verrou (`hal::tlb::exclusive`), de sa première instruction dans les tables du système à son annonce.
- **Ce qui n'en demande pas** : une entrée qui devient présente (un processeur ne garde pas d'entrée qui ne l'est
  pas). `MmPageTables::try_map_page` ne vide plus le TLB à chaque page projetée (ce qu'elle faisait, sur ce seul
  processeur : la session de Quake l'a mesuré sans gain visible, PR 245) ; elle invalide seulement si une entrée
  au-dessus des feuilles gagne des droits ou si une grande page est découpée.
- **Mm** : `MmPageTables::invalidate` sert `unmap_page`, `update_flags`, la copie sur écriture, le retrait d'une page
  et le changement de ses droits (`address_space`). `AddressSpace::destroy` refuse un espace actif sur un processeur.
- **Par suites** (`mm::TlbBatch`, comme la liste de vidage de NT) : une suite de pages retirées, ou dont les droits
  baissent, ne demande qu'un shootdown. Le lot tient l'étendue touchée dans un répertoire et 64 pages physiques au
  plus, qu'il rend à la base PFN après l'invalidation (`MmPageTables::unmap_page_batched`) : le pool, les piles
  noyau, les vues du système, le décommit, la libération et la protection d'une plage, le retrait d'une vue. Une
  cible invalide la suite page par page jusqu'à 32 pages (`hal::tlb::Scope::Range`, `RANGE_PAGES`), tout son TLB
  au-delà. Avant, chaque page retirée demandait son shootdown ; sous WHPX, une IPI à un AP arrêté coûte 250 µs
  environ, et le StretchDIBits de 800×600 de `d3d9-fps` prenait 120 ms à quatre processeurs, contre 7 à un seul :
  le pool rendait une à une les pages de la copie de l'image.
- **Le test du lot** (`ntoskrnl::smp::check_batched_shootdown`) : 4 Mio du pool rendus, les shootdowns comptés
  (`hal::tlb::shootdowns`) : 16 pour 1 009 pages. La moitié haute de `check_shootdown` change ensuite deux pages par
  un lot, que l'AP doit voir toutes deux. Mutations : un lot d'une page (1 009 shootdowns, `tlb-shootdown` échoue),
  une cible qui n'invalide que la première page de la suite (l'AP lit l'ancienne seconde page).
- **Le test** (`ntoskrnl::smp::check_shootdown`, à chaque démarrage à plusieurs processeurs) : le dernier AP lit une
  page, le BSP en projette une autre à la même adresse, l'AP doit lire la nouvelle ; dans la moitié basse (un espace
  neuf, où l'AP passe), puis dans la moitié haute (la page du haut d'une pile de `mm::kstack`). Un AP inactif fait le
  travail qu'on lui donne au réveil de son horloge (`run_on`). Scénario `tlb-shootdown` (`smp = 3`).

## Étape 5 : Ke sur N processeurs

Les vérifications des étapes 3 et 4 faites, chaque AP entre dans l'ordonnancement de Ke et prend les threads prêts
que leur affinité lui permet.

- **L'ordonnanceur** (`ke::sched`, ADR-029) : les files prêtes restent communes, sous le verrou dispatcher global ;
  chaque processeur a son thread courant et son thread idle (`Scheduler::current`, `idle`). Un thread rendu prêt va
  à un processeur inactif de son affinité, le dernier où il s'est exécuté d'abord, sinon à celui dont le thread
  courant est le moins prioritaire sous lui (`Scheduler::target`) ; le processeur désigné reçoit une IPI de
  réordonnancement (`hal::ipi::request_dispatch_on`, `REQUEST_DISPATCH`) et examine la commutation à son
  interruption DISPATCH. Un processeur ne prend que les threads de son affinité (`highest_for`, `pop_highest`) ;
  un thread courant que son affinité exclut le quitte à l'examen suivant. Seule l'horloge du BSP avance l'horloge
  de l'ordonnanceur (famine, balance set manager).
- **Le thread courant** est dans le KPCR (`hal::pcr::current_thread`, lu en une instruction relative à GS : un
  thread qui change de processeur se lit toujours lui-même), avec son TEB (`hal::pcr::current_teb`) et le numéro du
  processeur (`current_number`). Le KPRCB de chaque processeur (`ke::prcb`) tient sa file DPC, ses ticks et sa
  demande de réordonnancement.
- **SwapBusy** (`KContext::swap_busy`) : le thread quitté est marqué sous le verrou, avant que le verrou tombe ;
  `context_switch_raw` le remet à 0 une fois sa pile quittée. Un processeur qui reprend un thread attend ce 0 avant
  de restaurer son état FPU ; `delete_thread` et le reaper de Ps (`ke::sched::wait_until_switched_out`) l'attendent
  avant de rendre sa mémoire et sa pile. Pas d'interblocage : chaque processeur remet l'ancien thread en file et
  prend le nouveau d'un seul tenant, sous le verrou.
- **L'horloge d'un AP** impute ses ticks au quantum de son thread courant (`hal::timer::processor_ticks` : l'écart du
  temps d'interruption global depuis sa dernière interruption, que QEMU sans accélérateur fond parfois).
- **Les DPC** vont dans la file du processeur qui les insère ; un DPC retient sa file (`KDpc::queue`), et son retrait
  prend le verrou de celle-ci. **Les APC noyau** d'un thread qui s'exécute ailleurs y demandent l'interruption APC
  par une IPI (`Platform::request_remote_apc_interrupt`, `REQUEST_APC`).
- **L'écran STOP et l'extinction** arrêtent les autres processeurs (`hal::ipi::freeze_others`, `REQUEST_FREEZE`) ;
  un seul processeur affiche l'écran.
- **Ce qui reste au processeur de démarrage** : les threads noyau (leur code a été écrit pour un seul processeur),
  l'ancien chargeur, et les threads GUI : `win32k` n'a pas de verrou global de USER, un thread converti y va
  (`ke::sched::set_current_affinity`, au premier appel à win32k), et la fin d'un processus GUI y appelle le rappel de
  win32k. Les autres threads des processus vont partout. Un verrou global de USER (UserEnterExclusive) libérerait
  les threads GUI : une tâche à part.
- **Mm** : une faute sur une page qu'un autre processeur vient de résoudre reprend (`fault::Resolution::Retry`,
  l'entrée du TLB de ce processeur invalidée) au lieu d'une violation d'accès ; les tables de la moitié haute,
  communes, se changent sous un verrou (`paging::KERNEL_TABLES`) ; le verrou du pool sert les IPI qu'on lui demande
  pendant qu'il attend.
- **Les vérifications** : au démarrage, un thread noyau par AP, créé sur le BSP, que son affinité mène à son
  processeur ; chacun y attend, sans le céder, que tous soient arrivés (`ntoskrnl::smp::check_scheduling`, scénario
  `smp-boot`). Dans l'espace utilisateur, `tests/native/smpthr1.c` (scénario `smp-threads`, `smp = 4`) fait tourner
  une boucle sur un thread, puis sur quatre lâchés ensemble : quatre prennent à peu près le même temps qu'un
  (l'accélération doit atteindre 1,5).

## Étape 6 : le nombre annoncé

Jusque-là, les programmes voyaient un seul processeur : SystemBasicInformation rendait 1 et le masque 1, le PEB
aussi. Le `kernel32` de ReactOS en tire GetSystemInfo (`BaseCachedSysInfo`) et le masque du système de
GetProcessAffinityMask (`BaseStaticServerData`, que `csrss` remplit) ; le `u_cpu_detect.c` de Mesa compte par
GetSystemInfo les threads de llvmpipe, et sur AMD il mène son thread sur chaque processeur par
SetThreadAffinityMask pour lire son APIC ID.

- **Le nombre** : SystemBasicInformation rend les processeurs démarrés (`hal::pcr::active_count`, `active_mask`),
  le PEB de chaque processus aussi (`NumberOfProcessors` : les sections critiques de ntdll ne tournent avant
  d'attendre qu'à plus d'un) ; la ruche HARDWARE reçoit `CentralProcessor\N` et `FloatingPointProcessor\N` de
  chaque AP démarré (`ntoskrnl::hardware::add_processors`, des clés volatiles).
- **L'affinité d'un processus** (`EProcess::affinity`) : celle de son créateur, tous les processeurs pour System ;
  ProcessBasicInformation la rend. NtSetInformationProcess(`ProcessAffinityMask`) l'accepte non nulle et parmi
  les processeurs démarrés (`STATUS_INVALID_PARAMETER` sinon), et la donne à tous ses threads, ceux qui viendront
  compris (KeSetAffinityProcess).
- **L'affinité d'un thread** (`EThread::affinity`) : celle de son processus à sa création ; ThreadBasicInformation
  la rend (SetThreadAffinityMask de `kernel32` rend l'ancienne par elle). NtSetInformationThread
  (`ThreadAffinityMask`) l'accepte non nulle et dans celle de son processus. Ke la suit
  (`ke::sched::set_thread_affinity`) : le thread courant quitte avant le retour un processeur qu'elle exclut
  (KeSetAffinityThread). `ThreadIdealProcessor` rend le processeur préféré et le change, une indication que
  l'ordonnanceur ne suit pas ; chaque nouveau thread d'un processus en a un, à tour de rôle (ThreadSeed).
- **Un thread GUI** reste sur le processeur de démarrage (`ke::sched::pin_current_thread`, à sa conversion) :
  l'affinité qu'on lui donne est gardée et rendue, mais Ke ne la suit pas.
- **La vérification** : scénario `smp-count` (`tests/native/ncpu1.c`, `smp = 4`, AMD et Intel). GetSystemInfo
  (4 processeurs, masque `f`), GetProcessAffinityMask (`f`, `f`), le PEB, `CentralProcessor\3` ;
  SetThreadAffinityMask mène un thread sur chaque processeur (l'APIC ID de CPUID, distinct pour chacun, et le même
  après un Sleep) ; SetProcessAffinityMask(4) mène sur le troisième les threads du processus, un nouveau compris ;
  les masques hors des processeurs refusés (ERROR_INVALID_PARAMETER) ; SetThreadIdealProcessor.
