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
| 7. Mesures | Plus bas : `d3d9-fps` et `quake-timedemo` à 1 et 4 processeurs avec WHPX ; le second critère du M8 n'est pas atteint | `d3d9-fps`, `quake-timedemo` |
| 8. Le verrou de USER | Plus bas : les threads GUI sur tous les processeurs, win32k sous un verrou global (ADR-031) | `gui-smp` |
| 9. Quake, les threads libres | Plus bas : `quake-timedemo` à 1 et 4 processeurs après l'étape 8, qui appelle Sleep(0), où va le temps ; quatre processeurs ne font pas mieux qu'un | `quake-timedemo` |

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
- **L'APIC d'un AP** : le mode x2APIC si le BSP y est, LINT0 masqué, LINT1 pour les NMI, son horloge à chaque tick de
  10 ms (ADR-028) d'après l'étalonnage du BSP. QEMU remet les interruptions ExtINT du 8259 (le clavier, la souris) à
  chaque APIC qui accepte LINT0 : elles ne vont qu'au BSP.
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
- **L'horloge d'un AP** impute ses ticks au quantum de son thread courant (`hal::timer::processor_clock` : l'écart de
  l'heure du TSC depuis sa dernière interruption, que QEMU sans accélérateur fond parfois).
- **Les DPC** vont dans la file du processeur qui les insère ; un DPC retient sa file (`KDpc::queue`), et son retrait
  prend le verrou de celle-ci. **Les APC noyau** d'un thread qui s'exécute ailleurs y demandent l'interruption APC
  par une IPI (`Platform::request_remote_apc_interrupt`, `REQUEST_APC`).
- **L'écran STOP et l'extinction** arrêtent les autres processeurs (`hal::ipi::freeze_others`, `REQUEST_FREEZE`) ;
  un seul processeur affiche l'écran.
- **Ce qui reste au processeur de démarrage** : les threads noyau (leur code a été écrit pour un seul processeur) et
  l'ancien chargeur. Les threads GUI y restaient aussi jusqu'à l'étape 8 : un thread converti y allait au premier
  appel à win32k, et la fin d'un processus GUI y appelait le rappel de win32k. Depuis le verrou de USER (ADR-031),
  les threads des processus vont tous partout.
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
- **Un thread GUI** restait sur le processeur de démarrage jusqu'à l'étape 8 : l'affinité qu'on lui donnait était
  gardée et rendue, mais Ke ne la suivait pas. Ke la suit depuis, comme pour tout thread.
- **La vérification** : scénario `smp-count` (`tests/native/ncpu1.c`, `smp = 4`, AMD et Intel). GetSystemInfo
  (4 processeurs, masque `f`), GetProcessAffinityMask (`f`, `f`), le PEB, `CentralProcessor\3` ;
  SetThreadAffinityMask mène un thread sur chaque processeur (l'APIC ID de CPUID, distinct pour chacun, et le même
  après un Sleep) ; SetProcessAffinityMask(4) mène sur le troisième les threads du processus, un nouveau compris ;
  les masques hors des processeurs refusés (ERROR_INVALID_PARAMETER) ; SetThreadIdealProcessor.

### Un thread qui cède le processeur gardait son relèvement (2026-12-22, corrigé)

**Le symptôme.** Après la PR 273, `smp-count` a expiré deux fois en CI (300 s, Intel dans un run, AMD dans
l'autre), sur la partie des changements d'affinité simultanés : la sonde de `smss` avait terminé le programme
au bout de ses 10 s. Les deux runs s'étaient arrêtés au même pas d'un tour, à 8 tours d'écart, et les threads
tournaient sur Sleep(0) (5,5 et 8,6 millions de NtDelayExecution).

**Ce n'est pas la PR 273.** Deux branches jetables ont chronométré chaque tour, 12 runs chacune : l'une sur `main`
avec la PR 273, l'autre sur le dernier commit sans elle (`6b54f903`). Un tour dure 0 à 2 ms, mais certains durent
4,3 à 5,0 s. C'est arrivé dans 5 runs sur 12 sans la PR 273 (3 avec deux tels tours) et dans 2 sur 12 avec elle (deux
tours chacun). Deux tels tours font passer au programme ses 10 s. Ces 4 à 5 s sont exactement le délai du relèvement
contre la famine : un thread prêt depuis 4 s, vu par le balance set manager, qui passe chaque seconde.

**Le mécanisme.** Pendant un tour, le processus est sur deux processeurs. Les trois threads qui changent l'affinité
attendent le tour suivant en tournant sur Sleep(0), et le thread principal attend la fin des trois en tournant de
même. Un de ces threads réveillé avec un relèvement (priorité 9 pour une base de 8) a un quantum neuf. Quand
`Scheduler::yield_to_equal` le faisait céder à un pair de même priorité, il repartait avec un quantum neuf et sa
priorité de 9. Trois pairs à 9 sur deux processeurs se cédaient sans cesse le processeur, sans finir un seul
quantum : le relèvement ne décroissait jamais. Le thread principal, prêt à 8, attendait le relèvement contre la
famine. Le relevé de l'ordonnanceur pris au moment où la sonde termine le programme le montre : deux threads qui
changent l'affinité prêts à 9/8 sur le masque `0xc`, le thread principal à 15/8, juste relevé contre la famine.

**La correction.** Le thread qui cède finit son quantum (`end_quantum`) : il reçoit un quantum neuf, et sa
priorité perd un niveau, ou revient à sa base après un relèvement contre la famine. C'est ce que fait
NtYieldExecution de ReactOS (`Thread->Priority = KiComputeNewPriority(Thread, 1)`). Sleep(0) ne cède toujours qu'à
un thread de même priorité. NtYieldExecution de ReactOS cède à tout thread prêt (`KiSelectReadyThread(1, Prcb)`),
mais c'est un autre choix (M5, étape 3), que cette correction ne change pas.

**La vérification.**
- **Trois tests hôte de `ke::sched`, qui échouent sans la correction :**
  - deux pairs relevés sur un processeur ;
  - trois pairs relevés sur deux processeurs, avec un thread de leur base, qui ne passait pas en 400 ticks (4 s) ;
  - un thread relevé contre la famine qui cède.
- **`smp-count`** chronomètre chaque tour. Un tour de 2 s ou plus est un FAIL qui le nomme, au lieu d'un délai de
  300 s. La ligne OK donne le tour le plus long.
- **Avec la correction, en CI** (une branche jetable, run 51148252447) : `smp-count` dans 12 jobs, 24 runs, AMD et
  Intel. Aucun FAIL, et le tour le plus long dure 3 ms. Sans elle, 7 runs sur 24 avaient un tour de 4,3 à 5,0 s
  (runs 51115820171 et 51116086953, sur les branches jetables du diagnostic).

## Étape 7 : les mesures à quatre processeurs

Mesurées les 2026-12-17 et 18 avec WHPX, sur `main` 68c0078d (la PR 265, toute la pile du SMP), sur secteur.
L'hôte est un Core i7-1355U (2 cœurs de performance et 8 d'efficacité, 12 processeurs logiques), avec QEMU 11.1.
Aucun autre QEMU ne tournait pendant les mesures. Sauf mention, QEMU pouvait tourner sur tous les processeurs de
l'hôte. Les runs du 2026-12-18 à partir de 2 h 46 le tiennent sur une classe de cœurs, par l'affinité de son
processus posée juste après son démarrage : les cœurs de performance (processeurs logiques 0 à 3) ou d'efficacité
(4 à 11). Ils sont faits sur `main` 89da71a6, qui ajoute la PR 259 (le renommage d'Io) ; deux runs de contrôle sans
affinité y donnent les chiffres du 2026-12-17. Depuis, `cargo xtask test --host-cores performance` (ou `efficiency`)
le fait ([`m8-direct3d.md`](m8-direct3d.md)).

**La méthode.** Chaque run attendait qu'aucun QEMU ne tourne, que l'hôte soit sur secteur et occupé à 20 % au plus.
Pendant le run, la charge des autres processus était relevée toutes les 15 s. C'est la somme de leurs temps de
processeur : WHPX n'impute pas le temps des processeurs virtuels au processus de QEMU, et la charge totale de l'hôte
ne dit donc pas qui l'occupe. Un run où cette charge dépassait 20 % était refait. Le run 4b de Quake a été écarté
ainsi : la compilation d'une autre session prenait de 30 à 100 % de l'hôte, et des images restaient jusqu'à 25 s à
l'écran. Les traces de Quake (`+r_speeds 1 +host_speeds 1`) sont temporaires, jamais commitées, comme le 2026-12-11
([`m8-direct3d.md`](m8-direct3d.md#quake-sous-mesa-2139--une-image-par-seconde-le-blocage-suivant)).

**`d3d9-fps`** (la scène simple de la sonde `D3D2.EXE`), en images par seconde, et la copie de StretchDIBits de
800×600 :

| Processeurs | StretchDIBits | Trames vides | La scène sans Present | La scène |
|---|---|---|---|---|
| 1, le 2026-12-13, avant le lot de l'étape 4 | 6,8 et 7,4 ms | 33 et 51 | 15 et 26 | 11 et 18,4 |
| 4, le 2026-12-13, avant le lot | 119 et 125 ms | 6,7 et 7,4 | 25,6 et 25,7 | 5,2 et 5,5 |
| 1, le 2026-12-17 | 1,6 et 3,3 ms | 137 et 165 | 70 et 84 | 44 et 51 |
| 4, les 2026-12-17 et 18 | 3,4 et 4,9 ms | 77 et 92 | 66 et 84 | 39,6 et 40,5 |
| 1, le 2026-12-18, sur les cœurs de performance | 1,1 et 1,4 ms | 222 et 256 | 129 et 150 | 90 et 93,5 |
| 1, le 2026-12-18, sur les cœurs d'efficacité | 1,7 et 1,8 ms | 146 et 183 | 92 et 96 | 64,7 et 66,6 |
| 1, le 2026-12-18, sans affinité | 1,7 et 2,6 ms | 158 et 176 | 68 et 77 | 42,5 et 45,4 |

- Le lot de l'étape 4 a ôté ce qui coûtait à quatre processeurs. La copie passe de 120 ms à 3 à 5 ms, et la scène
  de 5,4 à 40 images par seconde, au-dessus de 20 pour cette scène simple. Un troisième run à quatre processeurs
  donne 4,0 ms et 38,5. Son noyau avait en plus la trace des conversions (plus bas), et le moniteur de QEMU relevait
  la machine virtuelle. La sonde a réussi, mais xtask a dit le run en échec : le relevé tenait le moniteur quand xtask
  a voulu y prendre sa capture de l'écran.
- Les runs à un processeur ont monté aussi, de 2,4 à 4 fois, ce que le lot n'explique pas : sans AP, il n'y a pas de
  shootdown. Le 2026-12-13, la charge de l'hôte n'était pas relevée par processus, et les appels de Direct3D de la
  sonde y prenaient 3 à 4 fois plus de temps qu'aujourd'hui. Seuls les runs d'un même jour se comparent.
- Sans affinité, la scène ne va pas plus vite à quatre processeurs (39,6 et 40,5 images par seconde) qu'à un seul
  (42,5 à 51). L'attente d'une trame y fait 8,7 tours de boucle, contre 1,1 à 1,4. Les quatre threads de
  rastérisation de llvmpipe restent en effet sur le
  processeur de démarrage avec le thread de wined3d (plus bas). Ils s'y partagent un seul processeur et doivent en
  plus se synchroniser. Le troisième run le montre :
  - la sonde (`winlogon.exe` sur le disque de ce scénario) a dix threads GUI, dont neuf convertis par le crochet de
    Mesa ;
  - dans les relevés pris pendant ses mesures, les trois AP sont inactifs : dans les 139 relevés du run, chacun est
    à une même adresse du noyau dans 136 à 139, où le processeur 0 est aussi dans 93, et jamais en mode
    utilisateur (relu par l'adresse le 2026-12-24 ; le drapeau HLT de QEMU ne dit rien sous WHPX,
    [étape 9](#étape-9--quake-avec-les-threads-gui-libres)).
- **Les cœurs de l'hôte comptent.** Sur les cœurs de performance, la scène va 1,4 fois plus vite que sur les cœurs
  d'efficacité. Sans affinité, elle va moins vite que sur les uns et les autres, comme le 2026-12-17 : le processeur
  virtuel reste sur les cœurs d'efficacité et passe de l'un à l'autre. La charge de chaque processeur logique,
  relevée toutes les 15 s, le montre : 50 à 75 % sur l'un des cœurs d'efficacité, puis sur un autre. Les runs sans
  affinité sont donc ceux des cœurs lents.

**`quake-timedemo`** : images par seconde sur les deux premières minutes de la démo, d'après `r_speeds`. Le
temps d'une image se mesure dans R_RenderView, avec `gl_texture_anisotropy` à 2, la valeur du `default.cfg` de
LibreQuake.

| Run | Processeurs | Charge des autres processus | Images par seconde | R_RenderView, médiane |
|---|---|---|---|---|
| 1a | 1 | 13 % en moyenne, jusqu'à 78 % par moments | 1,81 | 470 ms |
| 1b | 1 | 11 % en moyenne, jusqu'à 77 % par moments | 1,76 | 513 ms |
| 1c | 1 | 2 % | 2,33 | 429 ms |
| 4c | 4 | 2 % | 2,25 | 439 ms |
| 4s, la machine virtuelle relevée par le moniteur de QEMU | 4 | 3 % | 2,28 | 431 ms |
| 4d, avec la trace des conversions (plus bas) | 4 | 2 % | 2,19 | 449 ms |
| 4a | 4 | 6 % en moyenne, jusqu'à 26 % par moments | 3,68 | 201 ms |
| 1p, sur les cœurs de performance | 1 | 2 % | 5,03 | 194 ms |
| 1e, sur les cœurs d'efficacité | 1 | 2 % | 2,48 | 394 ms |
| 4p, sur les cœurs de performance, relevé par le moniteur de QEMU | 4 | 3 % | 5,41 | 179 ms |

Par tranches de 30 s sur toute la démo, sans la dernière qui est incomplète :

- à un processeur, de 1,8 à 2,5 images par seconde quand l'hôte est calme, et de 0,9 à 2,1 quand d'autres sessions
  le chargent ;
- à quatre processeurs (4c, 4s et 4d), de 2,1 à 2,4 ;
- sur les cœurs de performance, de 5,0 à 5,1 à un processeur (1p) et de 5,1 à 5,5 à quatre (4p) ; sur les cœurs
  d'efficacité (1e), de 2,4 à 2,6.

**Le verdict : le second critère du M8 n'est pas atteint.** Sans affinité, Quake fait 2,2 à 2,3 images par seconde
à quatre processeurs, comme à un seul (2,3), soit un dixième des 20 demandées. Sur les cœurs de performance de
l'hôte, il en fait 5,4 à quatre processeurs et 5,0 à un seul, environ un quart. Le run 4a, à 3,7, est expliqué plus
bas.

**Pourquoi quatre processeurs ne changent rien : les threads de llvmpipe sont des threads GUI.**

- **Ce que fait Mesa.** Le `DllMain` de l'ICD (`targets/wgl/wgl.c` de Mesa 21.3.9) appelle `stw_init_thread` pour
  chaque thread qui démarre dans le processus (DLL_THREAD_ATTACH). `stw_tls_data_create`
  (`frontends/wgl/stw_tls.c`) y pose un crochet WH_CALLWNDPROC sur ce thread (SetWindowsHookEx,
  `stw_call_window_proc`), qui suit les fenêtres de ses contextes.
- **Ce que fait Mino.** Ce crochet est le premier appel à win32k du thread. Le thread devient donc un thread GUI,
  que Mino garde sur le processeur de démarrage (étape 5, `ke::sched::pin_current_thread`).
- **Ce que montre la trace.** Une trace temporaire de chaque conversion, jamais commitée, donne le service, le
  processeur et la pile utilisateur. À quatre processeurs, dix threads de Mark V sont convertis avant la démo :
  - le thread principal, par NtUserProcessConnect ;
  - les neuf autres par NtUserSetWindowsHookEx(WH_CALLWNDPROC), chacun pour lui-même. La procédure du crochet est
    en `0x6BB37BD0` : `stw_call_window_proc` dans les symboles du `libgallium_wgl.dll` construit.

  Ces neuf threads comprennent les quatre threads de rastérisation de llvmpipe et le thread de wined3d. À un
  processeur, deux threads seulement sont convertis : llvmpipe n'a alors pas de threads de rastérisation.
- **Ce qu'en fait l'ordonnanceur.** Par construction, il ne donne à ces threads que le processeur de démarrage :
  `eligible` est vérifié partout où il choisit un thread.

**Où va le processeur de démarrage.** Le moniteur de QEMU a relevé 600 fois les registres de la machine virtuelle,
toutes les 0,1 s pendant 63 s de la démo (run 4s). Les relevés sont attribués comme le 2026-12-11 : symboles du
noyau, base des DLL, symboles du `libgallium_wgl.dll` construit, thread d'après la base de FS. Dans les 600, les
trois AP sont inactifs : leur adresse est dans `ke::sched::idle_loop` pour 574 à 596 d'entre eux, le reste dans
l'interruption de leur horloge. Le processeur 0 ne l'est jamais. (Corrigé le 2026-12-24 : cette lecture tient par
l'adresse ; le drapeau HLT de QEMU, que la version précédente citait, ne dit rien sous WHPX, [étape 9](#étape-9--quake-avec-les-threads-gui-libres).)

| Où | Part du processeur 0 |
|---|---|
| Les quatre threads de rastérisation de llvmpipe (le code compilé à la volée : 63 % ; `lp_rast_triangle_*` : 1,9 %) | 66 % |
| Le thread de wined3d (Mesa 8,9 %, `ntdll` 5,7 %, wined3d 1,2 %, le noyau 9 %) | 24,8 % |
| Le thread du moteur (surtout le noyau, dont l'écriture de son journal sur le disque ATA) | 5,6 % |
| La sonde, qui relaie le journal par le port série | 3 % |

Les pistes de [`m8-direct3d.md`](m8-direct3d.md), et aucune ne domine :

- **La copie de StretchDIBits** : un relevé sur 600 est dans win32k, et `d3d9-fps` mesure la copie de 800×600 à 1,6
  à 4,9 ms, environ 1 % d'une image de 440 ms.
- **Les fautes de pages à zéro**, avec le tas qui décommite (la VAD, la mise à zéro, les pages rendues, les entrées
  du TLB) : 5,3 % du processeur, dans le thread de wined3d.
- **Les vidages de la scène** : rien de visible. Un vidage passe la scène aux threads de rastérisation, si bien que
  les fonctions qui vident (`lp_setup_flush`, `lp_rast_queue_scene`) ne montreraient rien, même nombreuses. Ce que
  ces threads font par scène et non par pixel n'a pourtant aucun des 399 relevés de leurs quatre threads : effacer
  les tuiles (`lp_rast_clear_color`, `lp_rast_clear_zstencil`), parcourir et rendre la scène (`rasterize_scene`,
  `lp_scene_*`). Ils passent 63 % du processeur dans le code compilé à la volée (les shaders de pixels, avec leurs
  lectures de textures) et 1,9 % à rastériser les triangles (`lp_rast_triangle_*`). Le nombre de scènes par image
  n'est pas compté. Le temps de Mesa dans le thread de wined3d se partage ainsi :
  - la mise en place des triangles et leur répartition en tuiles (`do_triangle_ccw`, `lp_setup_bin_triangle`) :
    2,3 % ;
  - les variables locales des threads, émulées par GCC (`__emutls_get_address`, `pthread_getspecific`) : 1,5 % ;
  - les états et les appels d'OpenGL : le reste.
- **Les commutations** (`ke::sched::switch_to`) : 2,5 %.
- **Les traces** (le journal du moteur et son relais) : environ 8 %.

Ce qui domine est la rastérisation de llvmpipe, en quatre threads sur un seul processeur.

**Ce que donnerait une rastérisation répartie.** C'est une estimation, pas une mesure. Elle part des runs 4c, 4s
et 4d, à 2,2 et 2,3 images par seconde.

- Si les quatre threads de rastérisation se répartissaient sur les quatre processeurs, leurs 66 % deviendraient
  environ 16,5 %. Avec le reste (34 %, dont 8 % de traces) inchangé, une image prendrait la moitié de son temps :
  environ 4,5 images par seconde, 5,4 sans les traces.
- Même avec une rastérisation qui ne coûte rien, le thread de wined3d (25 %) bornerait le débit vers 9 images par
  seconde.
- Sur les cœurs de performance, le run 4p donne les mêmes parts : 66 % aux threads de rastérisation et 24,5 % au
  thread de wined3d, pour 185 ms par image. Le même calcul donne environ 11 images par seconde, 12 à 13 sans les
  traces, et le thread de wined3d borne vers 22. C'est un plafond : l'hôte n'a que deux cœurs de performance, et
  quatre processeurs virtuels s'y partageraient deux cœurs à deux threads chacun.

**Corrigé le 2026-12-24 : cette estimation est réfutée.** Une fois les threads de rastérisation libres (étape 8),
Quake fait de 4,7 à 6,4 images par seconde à quatre processeurs sur les cœurs de performance, pas plus qu'à un
seul ([étape 9](#étape-9--quake-avec-les-threads-gui-libres)).

Le critère demande une image toutes les 50 ms ; elle en prend 440 dans les runs sans affinité, 185 sur les cœurs de
performance.

**Le run 4a.** Le premier run à quatre processeurs, le 2026-12-18 à 0 h 12, a fait 3,7 images par seconde sur ses
deux premières minutes : 2,1 dans ses 30 premières secondes, comme les autres, puis de 3,2 à 5,2, avec R_RenderView
de 165 à 226 ms.

Deux lectures étaient possibles : les cœurs de l'hôte, ou des threads qui auraient tourné sur les AP. L'essai du
2026-12-18 à 3 h, QEMU tenu sur une classe de cœurs (les runs 1p, 1e et 4p du tableau), donne raison aux cœurs de
l'hôte.

- **Sur les cœurs de performance, Quake va deux fois plus vite** : 5,0 images par seconde (194 ms) contre 2,5
  (394 ms) sur les cœurs d'efficacité. Le run 1c sans affinité (2,3, 429 ms) a le temps des cœurs d'efficacité,
  comme les runs sans affinité de `d3d9-fps`.
- **Le run 4a a le temps des cœurs de performance pendant une partie du run** : après la première, ses tranches de
  30 s vont de 165 à 226 ms, près de 4p (179 ms) et de 1p (194 ms), loin des 430 à 450 ms des runs sans affinité.
  Le changement est venu au milieu du run, pendant que d'autres sessions
  chargeaient l'hôte (leurs processus, de 4 à 15 %). Ce run n'a pas été relevé.
- **Pas de threads sur les AP** : dans les 600 relevés du run 4p, chaque AP est à une même adresse du noyau dans 598
  ou 599 relevés, et tous les threads de Mark V sont sur le processeur 0 (relu par l'adresse le 2026-12-24,
  [étape 9](#étape-9--quake-avec-les-threads-gui-libres)). Quatre processeurs n'y gagnent que 8 % sur un seul.
- **Ce qui reste inexpliqué.** Pendant 4a, la colonne de QEMU (la charge de l'hôte moins celle des autres
  processus) est montée d'environ un processeur virtuel, à 23 % en moyenne contre 12 à 14 % dans les autres runs.
  Ce n'est pas la vitesse du cœur : elle lit 12 et 12,5 % sur les deux classes de cœurs. Les processus courts des
  autres sessions, qui y tombent, peuvent l'expliquer : les processus relevés de ces sessions prenaient 7 % pendant
  4a, 2 à 3 % ailleurs. Comme 4a n'a pas été relevé, des threads sur les AP pendant ce seul run ne sont pas exclus
  tout à fait.

**Ce qui reste au mainteneur.** Aucune de ces suites n'est faite ici. Le 2026-12-22, le mainteneur a demandé la suite
du M8 et la première a été retenue : l'étape 8 la fait.

1. **Libérer les threads GUI du processeur de démarrage**, de l'une de deux façons :
   - un verrou global de USER (UserEnterExclusive), la tâche à part de l'étape 5 ;
   - mener un thread GUI au processeur de démarrage le temps de chaque appel à win32k seulement, comme le fait déjà
     le rappel de fin d'un processus GUI (`ps::exit`). Cela suppose que win32k ne soit atteint que par ces chemins,
     rappels de fin de thread compris.

   Le gain estimé sur Quake est d'environ deux fois, ce qui ne suffit pas au critère.
2. **Un correctif de l'ICD** (`icd::PATCHES`) qui ne pose pas le crochet sur les threads de llvmpipe. Ce serait le
   contournement d'une limite de Mino, à documenter comme tel (règle 9), pour le même gain.
3. **Le critère lui-même.** Même avec la rastérisation répartie, Quake ferait environ 4,5 à 5,4 images par seconde
   sur les cœurs d'efficacité de cet hôte, et 11 à 13 sur ses deux cœurs de performance (estimé). Le thread de
   wined3d le borne vers 9 sur les uns, 22 sur les autres. Pour 20, il faudrait la rastérisation répartie, des
   cœurs rapides, et moins de travail par image (sans les traces, par exemple).
   Les leviers possibles : d'autres réglages du jeu, une autre scène de référence, un hôte plus rapide ou KVM (pas
   encore mesuré). Pour les mesures, QEMU tenu sur les cœurs de performance, ce que xtask ne fait pas. C'est à
   trancher.
   **Corrigé le 2026-12-24** : les 11 à 13 images par seconde sont réfutées par la mesure, la rastérisation
   répartie ([étape 9](#étape-9--quake-avec-les-threads-gui-libres)).

## Étape 8 : le verrou de USER, les threads GUI libres (ADR-031)

Le `DllMain` de l'ICD pose un crochet WH_CALLWNDPROC sur chaque thread qui démarre, ce qui en fait un thread GUI : à
l'étape 7, les threads de rastérisation de llvmpipe restaient sur le processeur de démarrage. L'ADR-031 (acceptée) les
libère par un verrou global de USER, comme UserEnterExclusive et UserLeave de ReactOS.

**Les entrées dans win32k**, relevées avant de choisir :
- les services de sa table, par un seul passage (`sys::dispatch`) ;
- les rappels en mode utilisateur (`win32k::callback`, `win32k::hook`), d'où NtCallbackReturn ramène le thread
  dans win32k ;
- les rappels de fin de thread et de processus (`win32k::destroy`) ;
- le thread d'entrée brute (`ntoskrnl::input`), qui expire aussi les minuteries de win32k ;
- hors de ces chemins : les atomes globaux (NtAddAtom et les trois autres services de la table de ntoskrnl), la
  procédure *parse* des stations, le `Drop` des objets à leur dernière référence. Chacun ne tient qu'un verrou
  tournant à la fois.

win32k n'attend qu'en deux endroits : la file d'un thread (`queue::wait`) et la réponse à un message envoyé
(`sent`). Il n'a ni DPC, ni APC, ni timer de Ke.

**Ce qui est fait** (`win32k::user_lock`) :
- **Le verrou** est un `KGuardedMutex` qui retient son propriétaire, le TID de Ke. Le prendre deux fois dans un
  thread, ou le rendre sans le tenir, arrête le système.
- **Il est pris** par `sys::dispatch` pour chaque service de la table de win32k, par les deux rappels de fin, par le
  thread d'entrée brute pour chaque passage des minuteries et chaque entrée, et par le vidage des appels GDI en lot
  qui suit un rappel.
- **Il est rendu** (`user_lock::leave_for`) le temps d'un rappel (`callback::user_mode_callback`) et des deux
  attentes.
- **Plus d'épinglage** : `ke::sched::pin_current_thread` et la marque `pinned` de Ke sont partis, et le rappel de
  fin d'un processus ne change plus de processeur (`ps::exit`). Ke suit l'affinité de tout thread d'un processus.
- **Sans thread de Ke** (avant `ke::init`, tests hôte), le verrou ne fait rien, comme un `KGuardedMutex`, qui y
  tourne sur place.

**La vérification** : scénario `gui-smp` (`tests/native/guismp1.c`, `smp = 4`, AMD et Intel, dans la CI) :
- **Les threads GUI calculent en même temps.** Comme le `DllMain` de l'ICD, quatre threads posent chacun un crochet
  WH_CALLWNDPROC, puis calculent. L'accélération doit atteindre 1,5, comme pour `smp-threads`.
- **L'affinité est suivie.** Un thread GUI tenu sur le processeur 2 y reste pendant 100 PeekMessage et
  100 SendMessage à sa propre fenêtre. Le crochet fait passer ces messages par win32k, et la procédure de fenêtre,
  rappelée par win32k, s'exécute sur le même processeur. Le crochet compte les messages qu'il voit.
- **Les envois se croisent sans interblocage.** Quatre threads changent le texte de leur fenêtre, le relisent et
  envoient 200 messages à la fenêtre du suivant, pendant que deux threads GUI calculent. Un thread qui attend sa
  réponse traite les messages qu'on lui envoie : les envois en cercle passent. Aucune réponse ne doit être fausse,
  et les envoyeurs doivent s'exécuter sur deux processeurs au moins.

La CI fait aussi tourner `callwndproc`, `ll-hooks`, `dinput`, `clipboard`, `notepad-save` et `desktop-click` à
quatre processeurs. `ll-hooks` et `dinput` y sont pour le thread d'entrée brute : il tient le verrou quand il envoie une
entrée au thread d'un crochet de bas niveau, et l'attente de la réponse (`sent`) doit le rendre.

**Les mutations** (CI) :
- **Avec l'épinglage**, sur `main` : `gui-smp` échoue sur « not parallel », d'une accélération de 0,99 sous Intel.
  Avec le CPU par défaut, il reste à 0,50 au premier tour, puis la sonde le termine au bout de ses 10 s ; le
  scénario a depuis la feature `interactive`. Les parties 2 et 3 ne sont pas atteintes. Les quatre autres scénarios
  passent à quatre processeurs avant le verrou.
- **Sans le verrou à l'entrée des services** (branche jetable `claude/m8-gui-smp-mutation`) : chaque scénario de
  démarrage échoue, `smoke` compris. Les auto-tests de win32k du démarrage s'arrêtent au premier service qui rend le
  verrou : NtUserGetMessage attend sa file (`queue::wait`), et le STOP 0x1E dit « the USER lock given back by
  thread 16, which does not hold it ». La mutation prouve l'assertion du verrou, pas que la troisième partie de
  `gui-smp` verrait une course.

**Écarts avec ReactOS** :
- Le verrou est exclusif seulement : ReactOS a aussi UserEnterShared, que Mino n'a pas (pas d'ERESOURCE).
- GDI est sous le même verrou : ReactOS met un verrou sur chaque objet de GDI et laisse GDI hors du verrou de USER.
  À reprendre si une mesure montre l'attente.
- Le verrou n'hérite pas de priorité : le thread d'entrée brute peut attendre un thread de priorité normale.

## Étape 9 : Quake avec les threads GUI libres

Mesuré le 2026-12-23 (le « point 4 ») et dans la nuit du 24 (« p5 »), avec WHPX, sur l'hôte de l'étape 7 (Core
i7-1355U, QEMU 11.1), sur secteur, sans autre QEMU. Depuis l'étape 8, les threads de rastérisation de llvmpipe
tournent sur tous les processeurs.

**Les noyaux.**
- Point 4 : `main` c9efa068, avec trois branches fusionnées depuis : `claude/m8-host-cores` (PR 276),
  `claude/ke-yield-boost` (PR 281) et `claude/ata-failure-log`. Le run 4n n'a pas la PR 281.
- p5 : `main` 0ad08986. Les runs 305-1 et 305-4 ont en plus le code de la PR 305 (l'horloge à la demande, ADR-028),
  sans ses docs.

Chaque noyau avait des traces temporaires, jamais commitées : `+r_speeds 1 +host_speeds 1` pour le moteur
(`+host_speeds 1` seul pour p5-4h, le journal le plus court) et, pour les runs marqués « compteurs », les compteurs
du noyau décrits plus bas. Le masque 0x35 de p5-4e a été posé par un correctif temporaire de
`xtask/src/host_cores.rs`, jamais commité.

**La méthode.** Comme à l'étape 7. Chaque série attendait trois minutes calmes avant son premier run, puis une
minute entre deux runs : les autres processus à 20 % de l'hôte au plus pour les runs 4a à 4n, à 10 % pour les
autres. Pendant le run, leur charge était relevée toutes les 15 s. Un run était refait si elle dépassait ce
seuil, si l'hôte s'était mis en veille, si les relevés de charge avaient un trou de plus de 45 s ou
si le disque ATA avait une erreur. Le débit compte les images des 120 premières secondes de la démo, d'après
`r_speeds` (d'après `host_speeds` pour p5-4h). Les runs « relevés » ont 600 relevés des registres par le moniteur de
QEMU, un toutes les 0,1 s, attribués par l'adresse de chaque processeur : le drapeau HLT de QEMU est ignoré (voir
plus bas).

**Les deux lectures de « 4 cœurs de l'hôte ».** L'hôte a deux cœurs de performance à deux threads (les processeurs
logiques 0 à 3) et huit cœurs d'efficacité (4 à 11).
- `--host-cores performance` tient QEMU sur le masque 0xf : quatre processeurs logiques, mais **deux cœurs
  physiques**, dont les deux threads se partagent les unités de calcul.
- Le masque 0x35 (les processeurs logiques 0, 2, 4 et 5) donne **quatre cœurs physiques distincts, de deux
  classes** : un thread de chaque cœur de performance et deux cœurs d'efficacité. Seul le run p5-4e le prend.

**Les runs.**

| Run | Début | Processeurs | Cœurs de l'hôte | Noyau | Images par seconde | R_RenderView, médiane |
|---|---|---|---|---|---|---|
| 4a | le 23, 12 h 26 | 4 | 0xf | point 4 | 4,68 | 190 ms |
| 1a | le 23, 12 h 34 | 1 | 0xf | point 4 | 5,03 | 170 ms |
| 1b | le 23, 12 h 53 | 1 | 0xf | point 4 | 5,69, indicatif | 165 ms |
| 4s | le 23, 13 h 03 | 4 | 0xf | point 4, relevé | 5,36 | 153 ms |
| 4n | le 23, 13 h 12 | 4 | 0xf | point 4 sans la PR 281 | 5,40 | 156 ms |
| 4c | le 23, 13 h 32 | 4 | 0xf | point 4 | 5,73 | 136 ms |
| 1c | le 23, 13 h 41 | 1 | 0xf | point 4 | 6,58 | 148 ms |
| p5-1s | le 24, 0 h 06 | 1 | 0xf | p5, relevé | 6,65 | 146 ms |
| p5-4s | le 24, 0 h 15 | 4 | 0xf | p5, relevé | 6,43 | 127 ms |
| p5-4d | le 24, 0 h 23 | 4 | 0xf | p5, compteurs | 4,96 | 169 ms |
| p5-4h | le 24, 0 h 32 | 4 | 0xf | p5, compteurs, journal court | 5,38 | 163 ms (`gfx` de `host_speeds`) |
| p5-1d | le 24, 0 h 39 | 1 | 0xf | p5, compteurs | 6,54 | 148 ms |
| p5-4e | le 24, 0 h 47 | 4 | 0x35 | p5, compteurs | 5,37 | 168 ms |
| 305-1 | le 24, 0 h 58 | 1 | 0xf | p5 et la PR 305, compteurs | 6,41 | 151 ms |
| 305-4 | le 24, 1 h 06 | 4 | 0xf | p5 et la PR 305, compteurs | 5,26 | 171,5 ms |

Les autres processus prenaient de 2 à 6 % de l'hôte pendant le point 4, 1 ou 2 % pendant p5. Le run 4b et la fin de
1a sont écartés à la main : le jeu du mainteneur tournait sur l'hôte (12 %). 1b n'est qu'indicatif, le jeu a pu
tourner pendant ses 7 premières secondes. Chaque run finit sur le BELOW de la sonde : 300 s après le début de la
démo, elle n'est pas finie (à 20 images par seconde, elle le serait en 227 s).

**L'écart d'un run à l'autre.** Deux runs du même noyau, sur les mêmes cœurs, le même après-midi, diffèrent de 20 à
30 % : 4,68 et 5,73 à quatre processeurs (22 %), 5,03 et 6,58 à un seul (31 %). Les runs du point 4 sont allés plus
vite au fil de l'après-midi, sans cause trouvée : les autres processus sont seulement passés de 6 à 2 %. Une
différence plus petite que cet écart n'est tenue pour rien.

**Ce qui tient.**
- **Quatre processeurs ne font pas mieux qu'un.** Dans chaque série, le meilleur run à quatre processeurs reste
  sous le meilleur à un : 5,73 contre 6,58 au point 4, 6,43 contre 6,65 la nuit. Les runs faits l'un après l'autre
  aussi : 4a (4,68) puis 1a (5,03) ; 4c (5,73) puis 1c (6,58) ; p5-1s (6,65) puis p5-4s (6,43) ; p5-1d (6,54)
  entre les runs à quatre processeurs avec compteurs (4,96 à 5,38) ; 305-1 (6,41) puis 305-4 (5,26). Aucun gain ne
  dépasse l'écart.
- **Le second critère du M8, tel qu'il était, n'est pas atteint** : au mieux 6,7 images par seconde, le tiers des
  20 demandées. Le mainteneur l'a changé le 2026-12-24 ; la démo jouée jusqu'au bout l'a coché le même jour
  ([le run](m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)).

**Ce qui reste dans l'écart, sans conclusion** : le coût des compteurs (p5-4s à 6,43 sans eux, de 4,96 à 5,38 avec
eux), le journal court (p5-4h, 5,38, contre p5-4d, 4,96), les quatre cœurs distincts (p5-4e, 5,37), la PR 281 (4n,
5,40, entre 4a et 4c) et la PR 305 (plus bas).

**Où va le temps** (les runs relevés).
- **À un processeur** (p5-1s), le processeur ne s'arrête jamais. Sans autre processeur, llvmpipe n'a pas de
  threads de rastérisation : il rastérise dans le thread de wined3d, qui a 93 % des relevés. Dans ce thread, le
  code qui n'est dans aucune DLL, celui que llvmpipe compile à la volée, prend environ 70 % du processeur ; le
  noyau 18,5 % en tout, `mesaicd.dll` 9 % et Mark V 1 %.
- **À quatre processeurs** (p5-4s), chaque processeur est inactif 35 à 38 % du temps (dans `ke::sched::idle_loop`).
  L'attente du verrou dispatcher en prend 6 à 8 %, `hal::tlb::invalidate` 3 à 4 % et l'envoi des IPI 2 à 5 %. Les
  quatre threads de rastérisation tournent sur les quatre processeurs, environ 0,3 processeur chacun. Le code que
  llvmpipe compile à la volée (dans le thread de wined3d et ceux de rastérisation) prend environ 1,2 processeur, soit
  environ 190 ms de processeur par image de 155 ms, contre 105 ms à un processeur. La cause probable, une inférence
  et pas une mesure : sur le masque 0xf, deux processeurs virtuels se partagent chaque cœur.
- **Le run 4s du point 4** donne la même image : les quatre processeurs inactifs 34 à 43 % du temps, chaque thread de
  Quake sur les quatre. Par image, d'après ses 2 400 relevés (une estimation) : 290 ms de processeur inactif,
  210 ms de rastérisation, 50 ms d'attente du verrou dispatcher, 28 ms de shootdowns, 22 ms d'IPI et 13 ms
  d'écriture du journal du moteur sur le disque ATA.

**Qui appelle Sleep(0).** Les compteurs relevaient l'adresse de retour et la chaîne des EBP des appels de
NtDelayExecution d'un délai nul. Les adresses sont attribuées par la base des DLL et leurs exports, puis lues dans le
code (`objdump -d` du `d3dwine.dll` épinglé, qui n'a pas de symboles). Les chaînes du thread du moteur sont les mêmes
à un et à quatre processeurs : Mark V, puis `d3d8.dll` (Lock et Unlock d'une ressource), puis wined3d
(`d3dwine.dll`), puis `Sleep` et `SleepEx` de `kernel32`. Trois boucles de wined3d y appellent Sleep(0) :
- dans `wined3d_resource_map` (+0x19b) : tant qu'une commande en file se sert de la ressource (un compte lu par
  `InterlockedCompareExchange`) ;
- dans deux fonctions qui ne sont pas exportées (RVA 0x2a163 et 0x2a1f8), appelées par `wined3d_resource_map`
  (+0x37f) et `wined3d_resource_unmap` (+0x30) : elles mettent une commande dans la file des projections du thread de
  wined3d, puis l'attendent ;
- cette attente (RVA 0x269fa) : tant que la file n'est pas vide, si l'appelant n'est pas le thread de wined3d.

Chaque Lock et chaque Unlock est donc un aller-retour synchrone avec le thread de wined3d.

**Par image, d'après les compteurs :**

| | p5-1d, 1 processeur | p5-4d, 4 processeurs | 305-4, 4 processeurs |
|---|---|---|---|
| Appels de Sleep(0) du thread du moteur | 621 | 192 358 | 153 007 |
| Ses attentes (suites d'appels) | 595 | 2 544 | 2 445 |
| Son temps dans Sleep(0) | 120 ms | 119 ms | 110 ms |
| Ses NtSetEvent, qui réveillent le thread de wined3d | 4 160, de 4 µs | 2 661, de 13 µs | 2 549, de 13 µs |
| Les attentes du thread de wined3d (NtWaitForSingleObject) | 4 160, 13 ms | 2 673, 126 ms | 2 561, 124 ms |
| Son StretchDIBits | 0,7 ms | 24 ms | 7,7 ms |
| TLB shootdowns | 0 | 505, 33 ms | 492, 17 ms |
| IPI de réordonnancement | 0 | 2 461 | 2 380 |
| Verrou dispatcher disputé (somme des processeurs) | 0 | 7 982 fois, 44 ms | 10 559 fois, 41 ms |

- **À un processeur**, l'attente du thread du moteur est le rendu lui-même : Sleep(0) cède le processeur au thread de
  wined3d, qui rastérise. Il y a environ une attente de plus de 10 ms par image.
- **À quatre**, le thread du moteur attend autant, en 2 500 allers-retours environ. Par image : environ 1 680
  attentes de moins de 10 µs, 800 de 10 à 100 µs, 57 de 0,1 à 1 ms, 7 de 1 à 10 ms et une de plus de 10 ms. Ses
  192 000 appels de Sleep(0) sont un symptôme, pas le coût : il tourne sur place quand aucun autre thread n'est prêt
  sur son processeur.
- **Ce que les compteurs ne disent pas.** Les 126 ms d'attente du thread de wined3d mêlent l'événement de sa file et
  les threads de llvmpipe. Le nombre de projections par image n'est pas compté.

**StretchDIBits selon la lecture.** La copie d'une image de 800×600 par le thread de wined3d prend de 7,7 à 24 ms
sur le masque 0xf (305-4, p5-4h, p5-4d), 2,5 ms dans le seul run sur le masque 0x35 (p5-4e) et 0,7 ms à un
processeur. Les shootdowns prennent de 17 à 33 ms par image sur 0xf, 14 ms sur 0x35. Un seul run sur 0x35 ne permet
pas de conclure, et le débit n'en change pas.

**Ce que donnerait une rastérisation répartie : une estimation, pas une mesure.** Elle suppose qu'à un processeur
(p5-1s, 150 ms par image), les 105 ms du code compilé à la volée se répartissent parfaitement et que les 45 ms du reste
ne se répartissent pas. Elle suppose aussi le multiprocesseur gratuit : ni attentes, ni shootdowns, ni verrou. Une
image prendrait alors environ 45 + 105 / 4 = 71 ms sur quatre cœurs entiers, soit 14 images par seconde, et
45 + 105 / 2 = 98 ms sur les deux cœurs physiques du masque 0xf, soit 10. Les deux restent sous 20. Les runs à
quatre processeurs mesurent 4,7 à 6,4.
**Le 2026-12-24**, la démo entière a fait 9,4 images par seconde à quatre processeurs, en un run, sans les traces
([le run](m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)). Ce chiffre ne se compare pas à
l'estimation : il couvre toute la démo, dont le débit monte au fil des minutes (de 6,5 à 9,0 images par seconde
d'une minute à l'autre dans p5-4s), et l'estimation porte sur les 120 premières secondes.

**L'horloge à la demande (PR 305).** 305-1 se compare à p5-1d et 305-4 à p5-4d : les mêmes compteurs, les mêmes
traces. Le débit fait 6,41 contre 6,54 (−2 %) et 5,26 contre 4,96 (+6 %) : dans l'écart. Il y a environ 100
interruptions d'horloge par seconde et par processeur, au lieu de 1 000 par conception
([`m8-timers.md`](m8-timers.md#lhorloge-à-la-demande-2026-12-23)).

**Les compteurs** (temporaires, jamais commités) : des totaux du noyau, imprimés sur le port série toutes les 10 s du
temps d'interruption :
- les commutations ;
- les shootdowns (appels, cibles, durée) ;
- les IPI par sorte, et le temps de leur envoi ;
- le verrou dispatcher disputé (fois, tours, durée) ;
- par processeur, les threads que sa boucle inactive prend et les demandes de réordonnancement qu'il reçoit ;
- par thread, les appels de NtDelayExecution d'un délai nul (appels, attentes, histogrammes), leurs appelants, et le
  temps de chaque service ;
- avec la PR 305, les interruptions d'horloge de chaque processeur.

**Corrigé le 2026-12-24 : le drapeau HLT de QEMU sous WHPX.** Le relevé des registres par le moniteur de QEMU
(`info registers -a`) dit HLT=1 dans chacun des 600 relevés de chaque AP, et HLT=0 dans chacun de ceux du processeur
0, quoi qu'ils fassent. Dans p5-4s, les AP n'ont l'adresse de la boucle inactive que dans 211 à 230 relevés sur 600 :
ils exécutent les threads de Quake dans les autres. Le processeur 0, lui, a cette adresse dans 210. Ce drapeau ne dit
donc rien sous WHPX. Une première lecture du run 4s du point 4 le comptait et concluait que seul le processeur 0
travaillait ; elle est retirée. Les conclusions de l'étape 7, relues par l'adresse :
- **Le run 4s du 2026-12-18 tient** : de 574 à 596 relevés de chaque AP sont dans `ke::sched::idle_loop`, le reste
  dans l'interruption de leur horloge. Les threads GUI étaient alors gardés sur le processeur de démarrage.
- **Le run 4p tient aussi** : chaque AP est à une même adresse du noyau dans 598 ou 599 relevés sur 600, la même sur
  les trois, et aucun relevé n'est en mode utilisateur. Tous les threads de Mark V sont vus sur le processeur 0
  seulement.
- **Le troisième run de `d3d9-fps` tient aussi** : dans ses 139 relevés, chaque AP est à une même adresse du noyau
  dans 136 à 139, où le processeur 0 est aussi dans 93, et jamais en mode utilisateur.
- **L'estimation de 11 à 13 images par seconde** sur les cœurs de performance, une fois la rastérisation répartie,
  est réfutée par la mesure : libérés par l'étape 8, les threads de rastérisation tournent sur les quatre processeurs,
  et Quake fait 4,7 à 6,4 images par seconde à quatre processeurs, pas plus qu'à un. Elle supposait des processeurs
  virtuels qui vont chacun à la vitesse d'un cœur, et un multiprocesseur gratuit. Sur le masque 0xf, ils sont deux
  par cœur, et les allers-retours de wined3d, les shootdowns et le verrou dispatcher prennent leur part.

**Ce qui restait au mainteneur.** Le critère lui-même était à trancher : il demandait 20 images par seconde sur
4 cœurs de l'hôte. **Tranché le 2026-12-24** : le mainteneur l'a changé. Quake doit jouer sa démo jusqu'au bout,
sans plantage, sa vitesse notée ; les 20 images par seconde deviennent un critère du M10
([la démo jusqu'au bout](m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)). Des pistes pour
ce seuil, aucune mesurée :
- les allers-retours de wined3d à chaque Lock et Unlock, qui sont son comportement et non celui de Mino ;
- le coût du multiprocesseur dans Mino : les shootdowns (505 par image ; les threads de llvmpipe et de wined3d rendent
  de la mémoire des centaines de fois par image), le verrou dispatcher disputé, les réveils par IPI ;
- un hôte à quatre cœurs de performance, ou KVM.

## `thread-kill` échouait parfois à quatre processeurs (2026-12-25, corrigé)

**Les échecs.** Sur les 16 derniers runs de CI lisibles de `thread-kill --smp 4`, deux échecs, sans rapport entre eux :
- un système figé après la 70e création de thread, sans STOP ni message, jusqu'aux 900 s du scénario ;
- « `LEAK TerminateProcess: 136 bytes after 4 ends` ».

### Le blocage : un client mort lâché sous le verrou de la table des CID

**La cause.** Avant de répondre à un client, Lpc vérifie que son thread existe encore (`ps::ethread::client_exists`,
appelée par NtReplyPort, NtReplyWaitReceivePort et NtAcceptConnectPort). La fonction prenait une référence sur le thread
sous le verrou de la table des CID, et la lâchait avant de rendre ce verrou : la garde d'un `match TABLE.lock().get(…)`
vit jusqu'à la fin du `match`. Si un autre processeur lâchait la dernière autre référence au même instant (le *reaper*,
un handle fermé par `csrss`), celle-ci devenait la dernière. `EThread::drop` prend alors le verrou de la table pour
rendre le TID : le processeur attendait à DISPATCH_LEVEL un verrou qu'il tenait lui-même. Rien ne le détecte. Le fil
principal du programme ne revient jamais, et le premier autre processeur qui a besoin de la table s'arrête aussi. À un
processeur, rien ne peut s'intercaler.

`ps::eprocess::snapshots` (SystemProcessInformation) avait le même défaut avec les processus.

**La preuve**, avec le noyau d'avant et le relevé de chaque processeur (NMI, lignes `[nmi]`) :
- **En CI, le scénario tel quel** (run 51809007422, `plain 4`) se fige à nouveau, une fois en quatre runs. Pile :
  `nt_accept_connect_port` → `client_exists` → `EThread::drop` → le verrou de la table des CID. Les trois autres
  processeurs sont au repos.
- **Sur le PC, un programme qui ne fait que répondre à des clients morts** : trois démarrages sur trois se figent, après
  moins de 50, 650 et 1 900 réponses, avec la même pile depuis `nt_reply_port`.
- Le premier journal figé n'a pas de pile (le scénario n'avait pas de moniteur). Il s'arrête à un cas du même genre : le
  70e thread est le deuxième du cas NtRequestWaitReplyPort, qui répond à son client une fois celui-ci terminé.

**La correction.** La référence est prise sous le verrou, comparée et lâchée une fois la table rendue.

**Les tests.** Deux tests hôte de `ps::ethread` lâchent l'objet dès qu'un autre thread, qui le cherche, en tient une
référence. Sans la correction, chacun se bloque après 1 à 6 morts, à chacun des 12 essais, et échoue au bout de 20 s.
Avec elle, ils passent en moins d'une demi-seconde (deux secondes quand un seul processeur de l'hôte les porte).

**Le prochain blocage s'expliquera seul.** Tout run a maintenant le moniteur de QEMU : un run qui expire relève les
registres de chaque processeur (`hang.txt`), et chacun écrit ce qu'il fait à la réception d'un NMI, sans verrou
(`hal::nmi`). C'est ce relevé qui a nommé le verrou en CI.

### La « fuite » : ce que `csrss`, vivant, garde

**La cause.** Aucune fin de processus ne laisse ces 136 octets. Un traceur d'allocations (une branche jetable) a nommé
le bloc, en CI, dans un échec aux chiffres identiques (run 51809007422, « `136 bytes after 4 ends` ») : c'est un
événement (112 octets, plus 24 pour son objet du dispatcher) créé par `csrss` dans RtlLeaveCriticalSection, sous
RtlFreeHeap. La première fois que deux threads se disputent une section critique, `ntdll` lui crée un événement, qu'elle
garde. Ici, c'est celle du tas de `csrss`, au moment où ses threads nettoient des clients qui finissent ensemble.
L'instant est imprévisible : le plus souvent pendant la mise en route du programme, parfois pendant une mesure. Le
programme comptait donc comme perdu un objet qu'un processus vivant tient par un handle.

**Trois autres causes du même message**, que le traceur a aussi nommées :
- **Un thread de `csrss` devient un thread GUI** à son premier appel à win32k, pour un client mort. Le noyau lui donne
  son état de USER (576 octets) et l'événement de sa file. C'est encore un objet d'un vivant. Vu une fois en cent runs
  de CI, les autres causes corrigées (run 51815582361).
- **La liste du *reaper*** (`ps::exit`) gardait 32 octets de plus quand plus de quatre threads finissaient ensemble.
- **La file d'un port LPC** (`lpc::port`) gardait 224 octets de plus au port de `csrss` quand plus de quatre avis de fin
  l'attendaient. Ces deux tableaux du noyau ne rendaient jamais la place prise par une rafale : bornée, mais retenue pour
  toujours.

**Les corrections.**
- Le *reaper* prend la liste entière, et la place part avec elle. La file d'un port, une fois vide, n'en garde que pour
  quatre messages.
- NtQuerySystemInformation(SystemHandleInformation) rend les handles ouverts de chaque processus ; elle rendait des
  zéros. `ob::ObjectType::index` numérote les types.
- `KILLTHR1.EXE` compte, avec les pools, les événements que les processus vivants tiennent par un handle et leurs
  threads GUI (`TEB.Win32ThreadInfo`). Il pèse d'abord un événement et un thread GUI à lui, puis retire ce poids de la
  mesure. Ce qu'un mort laisse compte toujours : un événement sans handle, l'état d'un thread fini. Ce qui vient une
  fois par fin aussi. La limite de 90 octets n'a pas changé.

**La mesure signale toujours une vraie perte**, essayée sur des noyaux et des programmes modifiés exprès :

| Ce qui est modifié | Verdict |
|---|---|
| NtWaitForSingleObject interrompu oublie sa référence | LEAK, 136 octets par fin |
| L'état de USER d'un thread fini est oublié | LEAK, 712 octets par fin (576 et l'événement de la file) |
| Le programme garde un événement par fin, ou quatre threads deviennent GUI pour quatre fins | LEAK |
| Le programme oublie deux mutex | LEAK, 320 octets |
| Un seul événement gardé, ou un seul thread vivant devenu GUI | ok, 0 octet, l'objet annoncé |

### Vérifié (2026-12-25)

- **Le scénario entier à quatre processeurs, en CI** (dix jobs de dix runs) : 100 runs sur 100 avec le noyau et le
  programme définitifs (run 51828515414), dont un où l'événement de `csrss` est tombé pendant une mesure. Au rythme
  d'avant (2 échecs sur 16), la chance d'en voir 100 bons serait d'environ 2 sur un million.
- **Le blocage, en CI** : aucun en 200 runs du même noyau (les 100 ci-dessus et les 100 du run 51815582361). À un sur
  16, la chance serait d'environ 3 sur un million.
- **Le cas `TerminateProcess`, en boucle sur le PC** (trois QEMU à la fois, une mise en route courte qui rend ces
  premières fois fréquentes) : 90 démarrages sur 90. Dans 29, `csrss` a créé un de ces objets pendant la mesure, dont
  cinq fois l'état d'un thread GUI ; l'ancienne mesure aurait échoué 29 fois. C'est cette boucle, et non la CI, qui
  prouve la correction pour l'état d'un thread GUI, trop rare dans le scénario entier.
- **Le blocage, sur le PC** : le programme qui figeait trois démarrages sur trois fait maintenant 10 000 réponses à des
  clients morts, en cinq démarrages, sans se figer. Au rythme d'avant (trois blocages en 2 600 réponses environ), la
  chance de n'en voir aucun serait d'environ une sur cent mille.
- **À un processeur** : `thread-kill`, `tasklist` (la liste des processus) et `thread-report` (le relevé par NMI) passent,
  `thread-report` à quatre aussi.

## Une lecture du disque qui échoue sous WHPX (2026-12-22, ouvert)

**L'échec.** Le run `p1q-sse-b-r2` de la mesure du modèle de CPU (`quake-timedemo`, WHPX, un processeur, le modèle
`qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt`, QEMU tenu sur les cœurs de performance, 30 % de l'hôte pris par d'autres
sessions) a échoué sur une lecture du disque système, une page de l'ICD faute de données :

```
[WARN] io: ATA secondary master: READ SECTORS at LBA 196279, 128 sectors: device error (status 0x50, error 0x00)
[WARN] sys: page at 0x2580000 of '\WINDOWS\System32\mesaicd.dll' not read for its section: 0xc0000185
```

Le moteur meurt ensuite d'un c0000006, et le banc dit `BLOCKED`. C'est la seule erreur du disque de ce démarrage
(Io journalise les 16 premières). Le pilote ne disait ni le secteur où il en était, ni ce que le disque en disait.

**Ce que dit QEMU.** Le binaire de l'hôte se dit QEMU 11.1.0 (`v11.1.0-12130-ge470268ff4`, la forme de
`git describe`). Les sources sont lues à ce commit, « Merge tag 'v11.1.0' » de Stefan Weil, qui construit QEMU pour
Windows : la fusion de l'étiquette `v11.1.0` (`84f0721`), que GitHub sert sous
<https://github.com/qemu/qemu/commit/e470268ff4>.
- `hw/ide/core.c`, `ide_sector_read` : chaque secteur commence par l'état 0x50 (`READY_STAT | SEEK_STAT`,
  `hw/ide/ide-internal.h`) et le registre d'erreur à 0. Quand il ne reste aucun secteur, `ide_transfer_stop` efface
  DRQ et l'état reste 0x50 ; sinon BSY puis DRQ suivent.
- Les autres états d'une commande en route ne sont pas 0x50 avec 0 : une erreur de lecture de l'hôte donne 0x41 et
  l'erreur 0x04 (`ide_abort_command`) ; SRST laisse l'erreur à 1 (`cmd_exec_dev_diagnostic`). Seule une remise à zéro
  de la machine (`ide_reset`) laisse aussi 0x50 et 0.
- Le disque avait donc fini la commande alors que le pilote attendait encore un secteur, le 128e ou un autre.
- `ide_sector_read_cb` avance le LBA et décompte les secteurs avant d'offrir chaque secteur : une commande finie
  laisse le compte à 0 et le LBA après son dernier secteur.

**Les explications, et ce qu'il en reste.**
- *Une instruction `rep insw` rejouée.* Sous WHPX, une sortie d'E/S sur une chaîne passe par l'émulateur x86 de
  QEMU (`target/i386/whpx/whpx-all.c` : `whpx_handle_portio`, `emulate_instruction` ;
  `target/i386/emulate/x86_emu.c` : `string_rep`, `exec_ins_single`).
  - Si l'écriture des registres échoue ensuite (`whpx_set_registers`), QEMU écrit « WHPX: Failed to set virtual
    processor context » et continue : l'invité rejoue toute la chaîne, dont le disque a déjà donné les mots.
  - **Ce rejeu est écarté pour ce run.** Son `qemu.log` a été écrasé par le run suivant du même scénario, mais
    `xtask` avait mis la sortie de QEMU dans le rapport de l'échec : les deux avertissements habituels, rien d'autre.
  - C'est le seul rejeu que montre le code lu. Un disque en avance du pilote pour une autre cause reste ouvert.
  - La sortie d'erreur de QEMU n'est pas mise en tampon : les deux avertissements du démarrage, écrits de la même
    façon (`util/error-report.c`, sans `fflush`), sont dans le fichier, alors que QEMU est arrêté par
    TerminateProcess, qui ne vide rien.
- *Un mot perdu par l'émulateur.* Il lit le port avant d'écrire la mémoire de l'invité. Une écriture qui échoue
  perd donc le mot, et la chaîne reprend au suivant.
  - Écarté ici : ce serait un mot, pas un secteur.
  - Le tampon de la lecture d'une page, `vec![0u8; 64 Kio]` (`mm::section::FileSegment::read_in`), est dans le pool
    non paginé : présent et inscriptible dès que le pool grandit (`mm::pool::KernelBacking::map`), et déjà touché
    par la mise à zéro.
- *Une commande ignorée.* QEMU ignore sans rien dire une commande écrite pendant que BSY ou DRQ est levé
  (`ide_bus_exec_cmd`), et les registres de la commande avec elle (`ide_ioport_write`).
  - Si une commande précédente avait laissé DRQ levé, le pilote lirait la fin de celle-ci comme les données de la
    nouvelle. Ces données seraient fausses, sans erreur.
  - Puis il trouverait 0x50, à n'importe quel secteur. Le LBA du disque serait alors à la fin de la commande
    précédente.
  - Rien de connu ne laisse DRQ levé, et ce démarrage n'avait pas d'erreur avant. **Ouvert.**
- *Un compte plus court* : le disque finirait là où en est le pilote. **Ouvert.**
- *Une lecture de l'état trop tôt* : QEMU lève BSY dans l'écriture même de la commande (`ide_bus_exec_cmd`), et entre
  deux secteurs dans la lecture du dernier mot. Une lecture trop tôt verrait BSY, pas 0x50. Peu probable.
- *Le canal servi par autre chose* : seul `hal::ata` touche aux ports 0x170 et 0x376, sous le verrou du canal, et
  le run avait un seul processeur. Peu probable.

**Des données fausses sans erreur** sont possibles d'après le code de QEMU (un mot perdu, la fin d'une commande
précédente, un rejeu dont le secteur suivant n'est pas encore lu), mais **n'ont pas été vues**.

**Deux runs de reproduction**, puis arrêtés.
- Une boucle temporaire, jamais commitée, lit en READ SECTORS de 128 secteurs les 16 premiers Mio du disque système,
  par `hal::ata` directement, et compare chaque passe à la première.
- Elle vérifiait aussi, après chaque commande, le compte, le LBA et DRQ du disque.
- WHPX, un processeur, le même modèle de CPU, les cœurs de performance de l'hôte.

| Run | Hôte | Lu | Comparé | Vu |
|---|---|---|---|---|
| 1 | occupé à 64 % (29 % par d'autres) | 144 Mio | 128 Mio, 2 048 commandes | rien |
| 2 | quatre boucles à moi sur les cœurs 0 à 3 (97 %) | 48 Mio | 32 Mio, 512 commandes | rien |

- Aucune donnée décalée ou fausse, aucune erreur ; compte et LBA justes après chacune des 3 174 commandes,
  démarrage compris.
- La lecture en PIO sous WHPX fait 1,15 Mio/s sur un hôte calme, 0,25 Mio/s sous charge. 192 Mio, c'est un ou
  deux runs de Quake, et l'erreur est venue une fois en neuf runs environ.
- Ces runs écartent seulement une panne fréquente (plusieurs fois en 3 000 commandes) au démarrage, avec un seul
  tampon de longue durée et aucun processus. Ils ne disent rien d'une panne rare pendant un jeu.

**Ce qui change** : le journal d'un échec.
- Une commande READ SECTORS ou WRITE SECTORS arrêtée en route rend `AtaError::Transfer` (`hal::ata::TransferError`)
  avec :
  - le secteur que le pilote attendait ;
  - le compte et le LBA du disque, lus après l'échec ;
  - son état relu huit fois en 1 ms ;
  - la commande de données précédente du canal.
- `TransferError::reading` en tire une lecture d'après le disque de QEMU : `DriveAhead` (le disque a fini des
  secteurs avant le pilote, ce que ferait un rejeu), `ShortCount`, `PreviousCommand` (la commande a été ignorée),
  `LateData` (DRQ venu après la lecture de l'état), `StillBusy`, `DriveError`, `Unexplained`.
- Io l'écrit dans sa ligne. Pour l'échec du 2026-12-22, si le disque avait fini un secteur avant le pilote après
  une lecture des 128 secteurs précédents, elle dirait :

```
[WARN] io: ATA secondary master: READ SECTORS at LBA 196279, 128 sectors: device error (status 0x50, error 0x00)
waiting for sector 127; the drive: count 0, LBA 196407 (start +128), status then 50 50 50 50 50 50 50 50;
previous: READ SECTORS at LBA 196151, 128 sectors: the drive finished 1 sector ahead of the driver: data passed
that the driver did not count
```

- Un mot perdu, moins d'un secteur, ne fait pas échouer la commande : les mots qui manquent au pilote à la fin se
  lisent 0. Ce journal ne le voit pas.
- Rien de plus sur le chemin du succès que l'inscription de chaque commande comme la précédente du canal (un mot
  atomique, sous son verrou), et aucune relance. Le chemin d'erreur attend 1 ms de plus, à DISPATCH_LEVEL.

**Les tests hôte** de `hal::ata` posent les registres que chaque explication laisserait à la commande de l'échec
(LBA 196279, 128 secteurs) :
- le disque en avance d'un secteur, et la ligne entière ;
- un compte plus court ;
- une commande ignorée, avec et sans commande précédente ;
- DRQ venu après coup ;
- délai dépassé, erreur signalée ;
- des registres qui ne disent rien ;
- la commande gardée dans un mot.

Ils ne testent que la lecture, pas la cause. Deux mutations les font échouer : sans le disque en avance, sans la
commande précédente. Le test d'Io vérifie la ligne journalisée.

**Pas encore.**
- La cause : au prochain échec, la ligne dit laquelle des explications tient.
- Le banc de *Ghost Recon* interdit les lignes « io: ATA » et compare des fichiers installés à leurs hachages.
- La lecture par DMA, qui évite l'émulation des chaînes sous WHPX, est faite (`hal::ata::bus_master`) : les disques de
  QEMU et de VirtualBox n'ont plus de `rep insw` que pour IDENTIFY et le retour au PIO. Le défaut n'est donc plus sur
  leur chemin ordinaire ; sa cause reste ouverte.
