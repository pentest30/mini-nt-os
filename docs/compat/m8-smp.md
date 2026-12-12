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
| 4. IPI et TLB shootdown | Les entrées présentes qui changent invalidées sur les autres processeurs | `tlb-shootdown` (à venir) |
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
