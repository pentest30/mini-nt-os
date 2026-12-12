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
| 5. Ke sur N processeurs | Threads sur tous les processeurs, affinités, nombre de processeurs annoncé | `smp-threads` (à venir) |
| 6. Mesures | `quake-timedemo` et `d3d9-fps` à 4 processeurs avec WHPX | — |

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

Ke n'ordonnance encore que sur le BSP : un AP ne touche qu'à ses piles, son KPCR, sa GDT, son TSS et son APIC.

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
- **Le test** (`ntoskrnl::smp::check_shootdown`, à chaque démarrage à plusieurs processeurs) : le dernier AP lit une
  page, le BSP en projette une autre à la même adresse, l'AP doit lire la nouvelle ; dans la moitié basse (un espace
  neuf, où l'AP passe), puis dans la moitié haute (la page du haut d'une pile de `mm::kstack`). Un AP inactif fait le
  travail qu'on lui donne au réveil de son horloge (`run_on`). Scénario `tlb-shootdown` (`smp = 3`).
