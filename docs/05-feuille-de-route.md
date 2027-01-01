# 05 — Feuille de route

Les jalons sont **séquentiels**. Un jalon est terminé quand **tous** ses critères de sortie passent en CI, ou par une recette documentée pour ceux qui ne s'automatisent pas. Il n'y a pas de dates : l'ordre est imposé par les dépendances techniques, pas par un calendrier.

```
M0 Assainir ─► M1 Ke ─► M2 Mm/Ob/Ps ─► M3 Frontière NT ─► M4 Io/Cm/FS ─► M5 Console
                                            │ (spike S1)                    │ (spike S2)
                                            ▼                               ▼
                                     M6 win32k (spike S3 d'abord) ─► M7 Bureau & applications
                                                                       │
                                     M8 Multimédia & jeux ◄────────────┤
                                     M9 Matériel réel & réseau ◄───────┤
                                     M10 Maturité (sécurité, swap)┘
```

---

## M0 — Assainir

**But :** une base saine sur laquelle construire.

- Corrections immédiates de l'audit ([04 §7](04-audit-reutilisation.md#7-corrections-à-faire-tout-de-suite-avant-le-jalon-m0)).
- Piles noyau de 24 Kio hors du tas, avec page de garde. Diagnostic du débordement de pile dans le handler de double fault.
- Noyau en ELF lié en haut de l'espace et mapping identité supprimé après la phase 0 (ADR-014).
- Réactivation de `BTreeMap` et d'un vrai allocateur. Confirmation que la corruption a disparu (§4.2 de l'audit).
- Nouvelle arborescence (`abi/`, `boot/`, `kernel/*`, `drivers/*`, `libs/*`, `tools/*`, `xtask/`) et `git mv` des composants ✅.
- `cargo xtask run` et `cargo xtask test` (QEMU sans affichage, marqueurs série) en CI.

**Critères de sortie**
- [x] `cargo check --workspace` et `cargo test --workspace` passent sans warning (`-D warnings` en CI).
- [x] Le smoke test QEMU démarre jusqu'à `kernel: phase 1 done`.
- [x] Un débordement de pile noyau provoqué volontairement produit un écran d'erreur fatale lisible, pas un *triple fault*.

## M1 — Noyau Ke

**But :** de vrais threads.

- Intégration de `dispatcher.rs` (événements, sémaphores, mutants, timers, attente sur plusieurs objets, timeouts).
- Ordonnanceur à 32 priorités, état `Waiting`, quantum, boosts, `KeDelayExecutionThread`.
- APC (noyau et utilisateur) et DPC sans allocation, IRQL via le TPR.
- Sauvegarde FPU/SSE (ADR-009). Un `KPRCB` par CPU via `GS` (ADR-015).
- Écran d'erreur fatale (`KeBugCheckEx`) symbolisé.

**Critères de sortie**
- [x] Tests hôte du dispatcher : WaitAny, WaitAll partiel, mutant récursif puis abandonné, timeout déjà échu, APC pendant une attente alertable.
- [x] Scénario QEMU : 2 threads noyau échangent 10 000 signaux via deux événements, sans perte ni blocage.
- [x] Scénario QEMU : 4 threads qui font du calcul flottant en parallèle obtiennent des résultats identiques à ceux de l'hôte.

## M2 — Mémoire, objets, processus

**But :** de vrais processus.

- Base PFN et pools à dalles. Une PML4 par processus. VAD en arbre, réservation et commit, fautes de page à la demande, pages de garde.
- Sections : adossées au fichier d'échange, fichier de données, **image** (via `libs/pe`, copie sur écriture ; relocations par `ntdll` sur `STATUS_IMAGE_NOT_AT_BASE`).
- Ob complet : types, répertoires, liens symboliques, *parse*, comptes de références, table de handles par processus.
- Ps : `EPROCESS` et `ETHREAD`, création et terminaison avec *rundown*, PEB32 et TEB32 (crate `abi`).

**Critères de sortie**
- [x] Deux processus chargent chacun une image différente en `0x400000` et s'exécutent en même temps.
- [x] Un processus qui réserve 256 Mio puis commite page par page n'utilise de mémoire physique que pour les pages touchées.
- [x] Après la fin d'un processus, toute sa mémoire et tous ses handles sont libérés (compteurs de pool revenus à leur valeur initiale).

## M3 — Frontière NT, puis spike S1

**But :** faire tourner le `ntdll` de ReactOS.

- `tools/syscall-gen` : génération des tables `ntoskrnl` à partir de la version épinglée de ReactOS.
- `KTRAP_FRAME`, portes `int 2Ah` à `2Eh`, SYSENTER sur Intel (ADR-004), IF=1 pendant les appels système.
- SWAPGS à chaque entrée et sortie du mode utilisateur (interruptions, exceptions, appels système) : jusque-là, la base de GS
  (le KPCR) n'est protégée que par le fait que le code utilisateur XP ne charge pas GS.
- Primitives de sonde et de copie avec table de correction des fautes (§6.4 de l'architecture).
- `KiDispatchException` vers `KiUserExceptionDispatcher`, livraison des APC utilisateur, `NtContinue`, `NtRaiseException`.
- Le noyau mappe `ntdll`, résout ses points d'entrée et remplit `KUSER_SHARED_DATA`.
- `cargo xtask fetch-userland` : ISO ReactOS épinglée, vérifiée par SHA-256.

**Critères de sortie (spike S1)**
- [x] Un programme natif (sous-système NATIVE) compilé avec MinGW et lié à `ntdll` ReactOS affiche via `DbgPrint` et se termine.
- [x] Un test SEH (`__try`/`__except` sur une écriture à l'adresse 0) passe.
- [x] Le rapport de couverture des appels système est publié (`docs/compat/syscalls.md`).

## M4 — E/S, registre, systèmes de fichiers

**But :** lancer `smss.exe`.

- Io : IRP, piles de périphériques, objets fichier, E/S synchrones et asynchrones, ports de complétion.
- Pilotes : ATA, virtio-blk, gestionnaire de partitions, FAT32 en lecture et écriture (ADR-017).
- Cm et `libs/regf`. `tools/mkhive` génère les ruches (ADR-012).
- `\??\C:`, `\SystemRoot`, `\KnownDlls`.

**Critères de sortie**
- [x] `smss.exe` (ReactOS) démarre, lit `Session Manager`, crée les variables d'environnement et `\KnownDlls`.
- [x] Une valeur écrite dans le registre persiste après un redémarrage.
- [x] Un fichier créé sur `C:` reste lisible après un redémarrage, et `fsck.vfat` ne signale aucune erreur sur l'image.

## M5 — Mode console, puis spike S2

**But :** un `cmd.exe` interactif.

- Lpc complet. Se (jetons, mode permissif, ADR-011). Objets Ex (événements à clé, etc.).
- `csrss` (`csrsrv`, `basesrv`, `consrv`) et `kernel32`.
- Une console texte : frontal texte de `consrv` si la version épinglée en a un, sinon ce jalon dépend de la partie minimale de M6.

**Critères de sortie (spike S2)**
- [x] `cmd.exe` est interactif : `dir`, `copy`, `type`, `set`, et des scripts `.bat`.
- [x] Un programme console C (MSVC ou MinGW) qui crée 8 threads synchronisés par des sections critiques se termine correctement.
- [x] Les `rostests` `ntdll` et `kernel32` (apitests) dépassent un seuil de réussite fixé au moment du jalon, puis suivi dans le temps
  (seuil 50 % ; ntdll 44/84, kernel32 16/29 ; planchers des scénarios `rostests`, [mesures](compat/m5-rostests.md#mesures)).

## M6 — win32k, avec le spike S3 en premier

**But :** des fenêtres.

- **S3 d'abord** : `user32` s'initialise sur un win32k minimal. C'est le point qui confirme l'ADR-002 ou déclenche son repli. S3 a réussi : l'ADR-002 est acceptée depuis le 2026-12-26.
- USER : stations de fenêtres, bureaux, fenêtres, classes, files de messages, `SendMessage` entre threads, thread d'entrée, focus, crochets, timers, curseurs, presse-papiers.
- GDI : contextes de périphérique, moteur DIB, régions, palettes, texte (ADR-013).
- `KeUserModeCallback` et `int 2Bh`.
- Pilotes `gopfb`, puis `bochs-dispi` (changement de résolution), et i8042 souris.

**Critères de sortie**
- [x] `winlogon` (ouverture de session automatique), `userinit` et `explorer` affichent le bureau, la barre des tâches et le menu Démarrer (`logon`, AMD ; [parcours](compat/m6-logon.md#le-shell--explorerexe)).
- [x] Bloc-notes s'ouvre, on y tape du texte, on l'enregistre puis on le rouvre (`notepad-save`, AMD et Intel ; [parcours vérifié](compat/applications.md)).
- [x] La résolution se change depuis le panneau Affichage (QEMU) (`display-desktop` : ouvert depuis le bureau d'`explorer`, AMD et Intel ; [parcours](compat/m6-fenetres.md#étape-44--le-changement-de-résolution-le-pilote-bochs-dispi-changedisplaysettings-le-panneau-affichage)).

## M7 — Bureau et applications

**But :** un système qu'on peut utiliser au quotidien en machine virtuelle.

- Explorateur de fichiers, panneau de configuration, éditeur de registre, gestionnaire des tâches, Paint, calculatrice.
- Installeurs : MSI (`msiexec` ReactOS), InstallShield et NSIS. Ce jalon remplace la stratégie `mino-pack`.
- Ports de complétion, notifications de répertoire et `NtNotifyChangeKey` (utilisés par l'explorateur).
- Un thème libre de style XP (aucune ressource Microsoft).

**Critères de sortie**
- [x] Une liste de 10 applications libres de l'ère XP ([la liste](compat/applications.md#la-liste-du-m7-premier-critère),
  arrêtée le 2026-11-17) s'installe et s'exécute (les scénarios `app-*`, tous passés sur la même version
  [le 2026-12-26](compat/applications.md#les-dix-sur-la-même-version-le-2026-12-26)).
- [x] Une session complète (ouverture, travail, arrêt) se déroule sans erreur fatale ni fuite de pool mesurable
  (scénario `session-work`, le 2026-11-24 : [la mesure](compat/m6-logon.md#une-session-sans-fuite-de-pool-m7-le-2026-11-24),
  revue [le 2026-12-24](compat/m6-logon.md#cent-onze-kilo-octets-dun-coup-le-2026-12-24)).

## M8 — Multimédia et jeux

**But :** faire tourner le jeu de référence.

- Pile Direct3D : wined3d puis Mesa en rendu logiciel (ADR-006), par un ICD Mesa llvmpipe construit pour XP
  (ADR-025, remplacée par l'ADR-027 : Mesa 21.3.9 ; spike : [`compat/m8-direct3d.md`](compat/m8-direct3d.md)).
  Optimisation du moteur DIB et de
  `StretchDIBits` (fait : la copie par lignes d'une DIB de 32 bits peinte 1:1,
  [le chemin direct](compat/m8-direct3d.md#le-chemin-direct-de-stretchdibits)).
- Son : pilote HDA, et l'interface entre le noyau et `winmm`, `dsound` : un sous-ensemble de *kernel streaming*,
  servi à la bibliothèque `mmixer` de `wdmaud.drv` (ADR-030, acceptée le 2026-12-12 ; ce que l'espace utilisateur
  épinglé demande : [`compat/m8-son.md`](compat/m8-son.md)). Fait : les services démarrent et PlugPlay répond
  (FSCTL_PIPE_TRANSCEIVE) ; le filtre de rendu servi par le noyau, son instance et ses interfaces, que
  SetupDiGetClassDevs rend et dont `winmm` fait une sortie et un mixer (scénario `sound-devices`) ; le pilote HDA
  (le contrôleur, le codec, le flux de sortie) et le pin du flux, dont les écritures finissent une fois jouées :
  `waveOut` joue deux tons, retrouvés dans le `sound.wav` de QEMU (scénario `wave-out`) ; DirectSound joue un
  tampon secondaire en boucle, rempli à chaque notification (scénario `dsound`) ; le mélange : huit pins du flux à
  la fois, d'un processus ou de plusieurs, sommés par le pilote et tenus aux bornes de 16 bits (deux processus
  jouent ensemble, leurs trois tons retrouvés dans `sound.wav` : scénario `sound-mix`) ; la capture : l'entrée du
  codec sur le premier flux d'entrée, un pin de capture au filtre, ses lectures finies pleines (`waveIn` capte
  l'entrée muette de QEMU au rythme du flux, ses tampons pleins, puis waveInReset : scénario `wave-in` ; le contenu
  d'un son qui ne serait pas du silence, seulement en tests unitaires). Pas encore : deux fréquences à la fois (le
  rééchantillonnage), le volume du mixer appliqué aux données, les sources d'enregistrement du mixer.
- DirectInput (les crochets de bas niveau dont le `dinput` de Wine tire ses données :
  [`compat/m8-directinput.md`](compat/m8-directinput.md)), timers haute résolution (`timeBeginPeriod(1)` réel ; fait : une résolution d'une milliseconde dès le
  démarrage, l'horloge n'interrompant que quand il le faut, ADR-028, [`compat/m8-timers.md`](compat/m8-timers.md) ; calibrée sur des lectures du PIT, de
  l'APIC et du TSC prises ensemble, que le scénario `clock-rtc` compare au RTC).
- SMP, avancé du M10 par le mainteneur le 2026-12-12 (ADR-029) : llvmpipe compte ses threads de rastérisation
  par le nombre de processeurs, et Quake n'en a aucun sur un Mino monoprocesseur. Démarrage des processeurs
  secondaires (MADT, INIT-SIPI-SIPI), une GDT, un TSS et un thread idle par CPU, files prêtes communes sous le
  verrou dispatcher global, IPI, *TLB shootdown*, l'horloge de chaque CPU, le nombre de processeurs et les
  affinités annoncés aux programmes ; `smp = N` dans les scénarios (fait : le démarrage des AP, les IPI et le
  *TLB shootdown*, Ke qui ordonnance sur tous les processeurs, le nombre de processeurs et les affinités
  annoncés aux programmes ; mesuré à quatre processeurs le 2026-12-18 : Quake n'en tire rien, les threads de
  llvmpipe étant des threads GUI, gardés sur le processeur de démarrage,
  [`compat/m8-smp.md`](compat/m8-smp.md)).

**Critères de sortie**
- [x] *Ghost Recon* (GOG) atteint le menu principal, puis une mission jouable (`docs/compat/ghost-recon.md`).
  Coché le 2026-12-23 : le mainteneur a fini la première mission sous VirtualBox, avec un son normal et la souris
  corrigée ([la partie](compat/ghost-recon.md#la-première-mission-finie-la-souris-corrigée-le-2026-12-23)). Le chemin
  jusque-là :
  Le mainteneur n'a que le CD de 2001, protégé par SafeDisc v2 : il l'a fait essayer jusqu'au contrôle de SafeDisc
  le 2026-12-12 ([le CD](compat/ghost-recon.md#le-cd-du-mainteneur-safedisc-v2-le-2026-12-12), sans contourner
  SafeDisc). L'installation va au bout ; le jeu s'arrête au premier pas de SafeDisc, l'installation du pilote
  `secdrv`, sur un défaut du `services.exe` de ReactOS ([le jeu](compat/ghost-recon.md#le-jeu-jusquau-contrôle-de-safedisc),
  scénario plancher `ghost-recon`). Ce critère n'était pas atteignable ainsi. Le mainteneur a l'installeur GOG 1.4,
  sans DRM, depuis le 2026-12-22 ([la version GOG](compat/ghost-recon.md#la-version-gog-14-du-mainteneur-le-2026-12-22),
  scénario `ghost-recon-gog`) : son `GhostRecon.exe` n'a pas SafeDisc. Le premier run s'est arrêté au début de
  l'installation, sur `MEM_TOP_DOWN` que Mm refusait
  ([le blocage](compat/ghost-recon.md#le-premier-blocage--mem_top_down-le-2026-12-23)). Le 2026-12-23, sous
  VirtualBox, le jeu s'installe, arrive à son menu principal, et le mainteneur y joue une mission, avec le son
  ([le récit](compat/ghost-recon.md#le-jeu-gog-installé-au-menu-puis-en-mission-le-2026-12-23)), d'abord ralenti ;
  l'horloge à la demande (ADR-028) l'a corrigé.
- [x] Un jeu libre de référence, en Direct3D 9 ou 8 ([Quake : LibreQuake sous Mark V en Direct3D 8](compat/m8-direct3d.md#le-jeu-de-référence-du-second-critère-choisi-le-2026-12-10),
  choisi le 2026-12-10), joue sa démo jusqu'au bout en 800×600 sous QEMU avec un accélérateur (WHPX sous Windows,
  KVM sous Linux, ce dernier pas encore essayé), sur 4 cœurs de l'hôte, sans plantage ; sa vitesse est notée
  (scénario `quake-timedemo`).
  Coché le 2026-12-24 ([le run](compat/m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)) : avec WHPX, quatre processeurs, QEMU tenu sur les cœurs de
  performance de l'hôte, `main` fe83857e et la sonde qui attend la fin de la démo, la démo va au bout. Le journal
  série du run : « [quake] timedemo demo1: 4527 frames 479.2 seconds 9.4 fps », « [quake] the demo moved: its image
  changed 222 times », « [quake] PASS », puis « xtask: PASS quake-timedemo (default, 4 CPUs) in 500.8 s » ; ni
  erreur ATA, ni STOP. Sa vitesse : 9,4 images par seconde, la moyenne du moteur sur toute la démo, en un run (au
  moins 9,0 à l'horloge de l'hôte, d'après la durée du run). Elle ne se compare pas aux mesures des 120 premières
  secondes, plus bas : le débit de la démo monte au fil des minutes.
  **Changé par le mainteneur le 2026-12-24.** À la question de ce qu'il fallait faire du critère des 20 images par
  seconde, il a répondu « Le changer ». Le critère demandait qu'un tel jeu affiche au moins 20 images par seconde en
  800×600 sous QEMU avec un accélérateur, sur 4 cœurs de l'hôte (sous TCG, il était hors de portée ; précisé le
  2026-12-10, [la mesure](compat/m8-direct3d.md#le-débit-à-800600-scénario-d3d9-fps)). Ce seuil devient un critère
  du M10, le jalon des verrous plus fins : le jalon proposé au mainteneur, qui ne l'a pas nommé. La raison : les
  mesures, et une estimation, résumées à la fin de ce paragraphe. Le chemin jusque-là : reformulé le 2026-12-10
  pour accepter Direct3D 8 : `d3d8` passe par le même wined3d et le même llvmpipe
  que `d3d9`, et c'est le chemin de *Ghost Recon*. La version Direct3D 9 de Mark V s'arrête au compilateur HLSL de
  la pile épinglée ([une limite connue](compat/m8-direct3d.md#la-version-direct3d-9--le-compilateur-hlsl-une-limite-connue-de-la-pile-épinglée)) ;
  la version Direct3D 8 crée son device, puis meurt d'une récursion sans fin, le llvmpipe épinglé n'ayant pas de
  filtrage anisotrope ([le blocage](compat/m8-direct3d.md#la-version-direct3d-8--le-filtrage-anisotrope-de-llvmpipe)).
  Avec Mesa 21.3.9 (ADR-027), la démo passe ce blocage. Les threads de llvmpipe tournant sur tous les processeurs
  (ADR-031), elle fait, QEMU tenu sur les cœurs de performance de l'hôte, de 5,0 à 6,7 images par seconde à un
  processeur et de 4,7 à 6,4 à quatre, deux runs identiques différant de 20 à 30 % : quatre processeurs ne font
  pas mieux qu'un ([la mesure des 2026-12-23 et 24](compat/m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)).
  Même répartie parfaitement, sans aucun coût du multiprocesseur, la rastérisation n'en donnerait que 10 à 14 sur
  l'hôte des mesures (une estimation, sur les mêmes 120 secondes).

## M9 — Matériel réel et réseau

- Stockage AHCI et NVMe, USB xHCI avec claviers et souris HID, ACPI pour l'arrêt.
- Réseau : e1000 et virtio-net, pile TCP/IP en Rust (`smoltcp`, ADR-035), AFD. `ws2_32` et `msafd` de ReactOS. Les
  étapes sont dans [`compat/m9-reseau.md`](compat/m9-reseau.md).
- Internet par un téléphone Android branché par USB ([`compat/m9-telephone.md`](compat/m9-telephone.md)).
- Wi-Fi : la Realtek RTL8852BE du PC du mainteneur (ADR-038, proposée) ; les étapes sont dans
  [`compat/m9-wifi.md`](compat/m9-wifi.md).
- NTFS en lecture seule, ISO9660 ([`compat/m9-cd.md`](compat/m9-cd.md)).

**Critères de sortie**
- [ ] Démarrage sur au moins deux machines physiques UEFI de référence (listées dans `docs/compat/materiel.md`).
- [x] Navigation HTTP avec un navigateur de l'époque, et téléchargement d'un fichier de 100 Mio avec vérification de son SHA-256.
  Firefox 3.6.28, le 2026-12-27, dans QEMU ([`compat/m9-reseau.md`](compat/m9-reseau.md#étape-7--firefox-3628-2026-12-27)).

**Spike S4, optionnel : pilotes d'un autre système sous une couche d'émulation** (idée tracée, rien n'est décidé)

Pour le matériel qu'on n'écrira pas raisonnablement en Rust (Wi-Fi, accélération graphique moderne, longue traîne des
cartes réseau), réutiliser des pilotes de Linux ou d'un BSD derrière une réimplémentation de leur API interne, comme le
font LinuxKPI dans FreeBSD, DDE Linux dans Genode ou la couche BSD de Haiku. Les pilotes du stockage, de l'affichage de
base, de l'entrée et les systèmes de fichiers restent en Rust (ADR-008) : leurs spécifications sont publiques, et un
système de fichiers d'XP a une sémantique (modes de partage, verrous de plages, noms sans casse, oplocks) que la VFS de
Linux n'a pas. Ce spike ne conditionne pas la sortie du M9.

- Préalables :
  - la licence du pilote va avec l'Apache 2.0 de Mino (ADR-007, acceptée) : pas de source GPL-2.0-only ;
  - une ADR remplace l'ADR-008 pour cette classe de pilotes. Elle traite le C en ring 0, écarté par l'ADR-013 pour
    FreeType, et les dépendances hors de l'ADR-016 ;
  - une version du système source est épinglée (une LTS pour Linux), comme ReactOS, car son API interne change à
    chaque version.
- Préférer les sources permissives ou sous double licence : pilotes BSD, `iwlwifi`, DRM i915 et amdgpu (MIT pour
  l'essentiel). Un pilote GPL-2.0-only lié statiquement ne va pas avec la licence de Mino.
- La couche traduit vers ce que le noyau a déjà :
  - mémoire : pools et base PFN ;
  - verrous : `KSpinLock`, `KGuardedMutex` ;
  - travail différé : contexte processus à PASSIVE_LEVEL, softirq en DPC, roue de timers, threads de travail ;
  - attentes : événements Ke.

  Le bas (bus PCI, MSI, DMA, MMIO, IRQL) est celui des pilotes Rust du M9. Les blobs de firmware se chargent depuis
  le disque.

**Critères du spike S4**
- [ ] Une carte réseau émulée par QEMU, servie par le pilote importé, détecte son lien et échange une trame Ethernet brute
  (ARP) avec l'hôte, sur les deux chemins de la CI (AMD et Intel).
- [ ] La taille de la couche d'émulation et le coût d'une montée de version du système source sont mesurés et consignés
  dans `docs/compat/` ; l'ADR est alors acceptée ou rejetée.

## M10 — Maturité

- Verrous par objet ou par processeur, si les mesures l'exigent (le SMP lui-même est passé au M8 le 2026-12-12,
  ADR-029).
- Sécurité appliquée (ADR-011), plusieurs comptes utilisateur.
- Fichier d'échange (ADR-010), NTFS en écriture.
- Installeur graphique.
- Remplacement progressif de DLL ReactOS par du Rust (`userland/`), au cas par cas et seulement si la mesure le justifie.

**Critères de sortie**
- [ ] Le jeu de référence du M8 ([Quake : LibreQuake sous Mark V en Direct3D 8](compat/m8-direct3d.md#le-jeu-de-référence-du-second-critère-choisi-le-2026-12-10))
  affiche au moins 20 images par seconde en 800×600 sous QEMU avec un accélérateur (WHPX sous Windows, KVM sous
  Linux), sur 4 cœurs de l'hôte. Le second critère du M8 jusqu'au 2026-12-24, que le mainteneur a changé ; rangé
  ici, à côté des verrous plus fins, comme proposé au mainteneur, qui n'a pas nommé le jalon. Mesuré au M8 : de 4,7
  à 6,4 images par seconde à quatre processeurs, pas plus qu'à un, sur les 120 premières secondes de la démo et avec
  les traces du moteur ([la mesure](compat/m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)) ; même répartie
  sans aucun coût, la rastérisation n'en donnerait que 10 à 14 sur ces secondes-là (estimé). Sur toute la démo,
  9,4 en un run ([le run](compat/m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)) : le débit de la démo monte au fil des minutes, et les
  deux chiffres ne se comparent pas.
  Les pistes, aucune mesurée : les allers-retours de wined3d à chaque Lock et Unlock d'un tampon, le coût du
  multiprocesseur dans Mino (les shootdowns, le verrou dispatcher disputé, les réveils par IPI), un hôte à quatre
  cœurs de performance, ou KVM.
