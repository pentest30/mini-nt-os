# 03 — Décisions d'architecture (ADR)

Chaque décision précise son **statut** :

- **Acceptée** : on construit dessus.
- **Proposée** : on construit dessus, mais un spike doit la confirmer.
- **À décider** : le choix revient au mainteneur.
- **Remplacée** : abandonnée, avec un renvoi vers la décision qui la remplace.

Pour changer une décision acceptée, on écrit une nouvelle ADR qui la remplace. On ne réécrit pas l'ancienne.

L'index et les sections donnent les mêmes numéros, une fois chacun, dans l'ordre : `cargo xtask lint` le vérifie
(`xtask/src/docs.rs`). Deux PR ouvertes en même temps prennent chacune le numéro suivant ; la seconde fusionnée
renumérote la sienne.

| # | Décision | Statut |
|---|---|---|
| 001 | Noyau x86-64, mode utilisateur i386 natif sans WoW64 | Acceptée |
| 002 | Espace utilisateur ReactOS épinglé ; la frontière est l'ABI noyau de ReactOS | Acceptée |
| 003 | Version affichée : Windows XP 5.1.2600 SP2 | Acceptée |
| 004 | Appels système : `int 2Eh` partout, SYSENTER sur Intel | Acceptée |
| 005 | Dispatcher NT fidèle, verrou global puis par objet | Acceptée |
| 006 | Graphisme 3D entièrement en mode utilisateur : wined3d et Mesa | Acceptée |
| 007 | Mino est sous licence Apache 2.0 | Acceptée |
| 008 | Pilotes en Rust, liés statiquement, modèle IRP, sans compatibilité binaire | Acceptée |
| 009 | État FPU/SSE sauvegardé à chaque commutation | Acceptée |
| 010 | Pas de fichier d'échange au début | Acceptée |
| 011 | Sécurité : structures complètes, application permissive au début | Acceptée |
| 012 | Registre au format `regf`, ruches générées par `mkhive` | Acceptée |
| 013 | Polices : rastériseur TrueType en Rust dans win32k | Acceptée |
| 014 | Noyau en ELF lié dans les 2 Gio supérieurs, sans mapping identité | Acceptée |
| 015 | Un seul CPU d'abord, mais conçu pour le SMP | Remplacée par l'ADR-029 |
| 016 | Chaîne Rust : nightly épinglé, dépendances `no_std` auditées | Acceptée |
| 017 | Volume système en FAT32 tant que NTFS n'est pas en écriture | Acceptée |
| 018 | Conformance : `rostests` et scénarios QEMU | Acceptée |
| 019 | Décisions de l'ancien `CLAUDE.md` | Remplacées |
| 020 | DEP : règle OptIn d'XP SP2, exécution permise par défaut | Acceptée |
| 021 | win32k : ce que USER partage avec ses clients, à des adresses du serveur sur 32 bits | **Proposée** (spike S3) |
| 022 | FAT32 : crate partagée `fatfs` ; formatage et partitions servis par le noyau | **Proposée** (chantier d'installation) |
| 023 | Premier démarrage en mode installation : couche Mino des ruches (`mino.inf`) et fin d'installation par un programme Mino | **Proposée** (scénario `logon`) |
| 024 | Sections de fichiers : les pages lues à la faute, partagées par le segment du fichier ; le fichier d'une image tenu | **Proposée** (scénarios `section-cache` et `folder-apps`) |
| 025 | Direct3D : un ICD OpenGL Mesa llvmpipe construit pour XP depuis des sources épinglées, annoncé par le pilote d'affichage | Remplacée par l'ADR-027 |
| 026 | Horloge : le temps d'interruption suit le TSC, pas le compte des interruptions | Acceptée |
| 027 | Direct3D : l'ICD Mesa de l'ADR-025 en Mesa 21.3.9, le premier llvmpipe qui filtre de façon anisotrope | Acceptée |
| 028 | Horloge : une résolution d'une milliseconde, une interruption seulement quand il le faut, le quantum compté en ticks de 10 ms | Acceptée |
| 029 | SMP au M8 : les processeurs de la MADT démarrés par INIT-SIPI-SIPI, files prêtes communes sous le verrou dispatcher global | Acceptée |
| 030 | Son : le noyau sert à `mmixer` un sous-ensemble de *kernel streaming* | Acceptée |
| 031 | win32k sur plusieurs processeurs : un verrou global de USER, les threads GUI libres | Acceptée |
| 032 | Espace utilisateur : les défauts de ReactOS hors de portée du noyau corrigés sur une copie des binaires épinglés | Acceptée |
| 033 | 3D accélérée : la carte SVGA II de la machine virtuelle, jointe par l'ICD par un fichier de périphérique, ses commandes vérifiées par le noyau | Acceptée |
| 034 | La fin d'un thread est livrée à son retour en mode utilisateur : un service en cours rend toujours la main | Proposée (scénario `thread-kill`) |
| 035 | Réseau : la pile TCP/IP est `smoltcp`, dans le noyau, derrière une crate de Mino | Acceptée |
| 036 | Disques AHCI et NVMe : Mino n'écrit que dans la partition GPT qui porte son nom, tout le reste est en lecture seule | Acceptée |
| 037 | Thèmes visuels : le crochet d'`uxtheme` est enregistré par une DLL de Mino, que `winlogon` charge au démarrage | Acceptée |
| 038 | Wi-Fi : le pilote de la RTL8852BE est un port en Rust de `rtw89`, sous sa licence BSD, avec le firmware de Realtek | **Proposée** (essai sur le PC du mainteneur) |
| 039 | Pilotes : leur inscription au noyau et leur modèle d'E/S, à trancher (remplacerait l'ADR-008) | **À décider** |
| 040 | Journal : le noyau écrit le sien sur la clé USB de Mino, dans des fichiers faits d'avance, et nulle part ailleurs | **Proposée** (scénario `usb-journal`, essai sur le PC du mainteneur) |

---

## ADR-001 — Noyau x86-64, mode utilisateur i386 natif sans WoW64

**Contexte.** XP x86 est un système 32 bits. Le code existant (chargeur UEFI, HAL, pagination) est en x86-64 et exécute déjà du code 32 bits en mode compatibilité. Les machines UEFI récentes ne démarrent qu'en 64 bits.

**Décision.** Le noyau est en x86-64. Les processus sont des processus i386 natifs, exécutés en mode compatibilité. Le noyau sert directement l'ABI 32 bits d'XP (structures, trames, `CONTEXT` x86), sans `ntdll` 64 bits ni couche WoW64.

**Conséquences.**
- ✅ Le code existant de démarrage et de la HAL est conservé.
- ✅ Les images `LARGE_ADDRESS_AWARE` obtiennent jusqu'à 4 Gio d'espace utilisateur.
- ✅ Des processus 64 bits pourront être ajoutés plus tard.
- ❌ Les pilotes binaires d'XP ne peuvent pas être chargés. Ils étaient de toute façon hors périmètre.
- ❌ Le noyau convertit lui-même les structures 32 et 64 bits (`CONTEXT`, `EXCEPTION_RECORD`, trames de callback).
- ⚠️ SYSENTER et SYSCALL ne sont pas disponibles de la même façon selon le fabricant du CPU, d'où l'ADR-004.

**Alternatives écartées.**
- *Noyau i386 avec PAE* : il faudrait réécrire le chargeur, la HAL et la pagination, et accepter la limite de 4 Gio pour le noyau.
- *WoW64 à la Microsoft* : on aurait deux `ntdll` et une couche de traduction de plus, sans aucun bénéfice puisque Mino ne vise pas d'applications 64 bits.

---

## ADR-002 — Espace utilisateur ReactOS épinglé ; la frontière est l'ABI noyau de ReactOS

**Statut.** Acceptée par le mainteneur le 2026-12-26 (« Oui, je l'accepte »), ses trois spikes réussis : S1 au M3
([`compat/s1-ntdll.md`](compat/s1-ntdll.md)), S2 au M5 (`kernel32` connecté à `csrss`, puis `cmd.exe`
interactif), S3 au M6 (`user32` sur le win32k de Mino, jusqu'au bureau d'`explorer`). Le repli
prévu si S3 échouait (`user32` et `gdi32` de Wine) n'a pas servi. La version épinglée est la 0.4.16 depuis le M3.
L'[ADR-032](#adr-032--espace-utilisateur--les-défauts-de-reactos-hors-de-portée-du-noyau-corrigés-sur-une-copie-des-binaires-épinglés)
la précise : un défaut de ReactOS hors de portée du noyau se corrige sur une copie des binaires épinglés.

**Contexte.** Un clone d'XP exige `ntdll`, `kernel32`, `user32`, `gdi32`, `shell32`, `comctl32`, `ole32`, `explorer`, `csrss`, `winlogon`, `services` et des centaines d'autres composants. Les réécrire n'est pas faisable. Le code actuel essaie de réimplémenter Win32 **dans le noyau**, via des appels système privés et des stubs écrits en code machine, et cette approche ne passe pas à l'échelle (voir l'audit).

ReactOS fournit tout cet espace utilisateur, écrit contre l'ABI d'un noyau NT. Le projet vise le noyau NT 5.2, celui de Server 2003 ([OSNews](https://www.osnews.com/story/21087/reactos-targets-windows-2003-vista/)). Sa dernière version publiée est la 0.4.15, sortie le 21 mars 2025 ([Phoronix](https://www.phoronix.com/news/ReactOS-0.4.15-Released)). Depuis, sa pile DirectX a été alignée sur Wine 10 ([Phoronix](https://www.phoronix.com/news/ReactOS-Updated-Wine-DirectX)).

**Décision.**
- On utilise les binaires i386 **d'une version épinglée de ReactOS** pour tout l'espace utilisateur.
- Le noyau Mino implémente **l'interface noyau de cette version** :
  - les tables `ntoskrnl` et `win32k` (numéros et signatures) ;
  - les structures en mode utilisateur ;
  - les protocoles LPC de CSR ;
  - les objets partagés de win32k.
- Les numéros d'appel sont **générés** à partir des listes de services de ReactOS (`tools/syscall-gen`).
- Changer de version de ReactOS est un chantier explicite : on régénère les tables et on repasse toute la suite de tests.

**Spikes de validation** (à faire avant tout investissement lourd dans win32k) :

| Spike | Objectif | Critère de réussite |
|---|---|---|
| S1 | `ntdll` ReactOS et un programme natif | `LdrInitializeThunk` va au bout, le programme écrit sur la console de debug via `DbgPrint` ou `NtDisplayString` puis se termine. On produit la liste des appels système rencontrés. |
| S2 | `smss`, `csrss`, puis un programme console | `CsrClientConnectToServer` réussit et un programme console `kernel32` affiche « hello » |
| S3 | `user32` sur un win32k minimal | L'initialisation de `user32` (connexion au processus, mapping des informations partagées), puis `CreateWindowEx` et une boucle de messages, avec une fenêtre peinte par GDI sur le framebuffer |

**Repli si S3 échoue** (si l'interface win32k de ReactOS est trop couplée à ses structures internes) : prendre `user32` et `gdi32` chez Wine, compilés en PE, et fournir un `win32u.dll` Mino. Ce `win32u.dll` exposerait les appels `NtUser*` et `NtGdi*` tels que Wine les définit, et le noyau Mino les servirait. On garderait `ntdll`, `kernel32`, `csrss` et le shell de ReactOS.

**Conséquences.**
- ✅ Des centaines de milliers de lignes d'espace utilisateur sont disponibles immédiatement, avec leurs suites de tests (`rostests`).
- ✅ La qualité du noyau se mesure objectivement : un binaire ReactOS fonctionne ou non.
- ❌ On hérite des bogues de ReactOS dans l'espace utilisateur.
- ❌ win32k est couplé aux en-têtes internes de la version épinglée.
- ⚠️ La licence est à traiter (ADR-007).
- ⚠️ Il faut mettre en place une mise à jour contrôlée de ReactOS (la version est épinglée par un hash d'ISO).

**Alternatives écartées.**
- *DLL entièrement écrites en Rust* : irréaliste pour atteindre un bureau. Elles restent possibles une par une, plus tard (`userland/`).
- *Win32 dans le noyau* (l'approche actuelle) : elle est abandonnée.

---

## ADR-003 — Version affichée : Windows XP 5.1.2600 SP2

**Décision.**
- Le PEB affiche `OSMajorVersion = 5`, `OSMinorVersion = 1`, `OSBuildNumber = 2600`, `OSCSDVersion = 0x0200`.
- `KUSER_SHARED_DATA` affiche `NtMajorVersion = 5` et `NtMinorVersion = 1`.
- La clé `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` est cohérente avec ces valeurs.
- Le noyau implémente toutefois les appels et classes d'information de NT 5.2 dont les DLL ReactOS ont besoin, puisque les classes 5.2 sont un sur-ensemble des classes 5.1.

**Conséquence.** Les applications qui vérifient la version voient XP SP2. La configuration ReactOS fournie est ajustée par `mkhive`.

---

## ADR-004 — Appels système : `int 2Eh` partout, SYSENTER sur Intel

**Contexte.** En long mode, AMD ne prend en charge que SYSCALL/SYSRET ([OSDev](https://wiki.osdev.org/SYSENTER)). Intel, lui, ne prend pas en charge le SYSCALL 32 bits depuis le mode compatibilité, et Linux utilise SYSENTER sur Intel et SYSCALL sur AMD pour ses processus 32 bits ([`entry_64_compat.S`](https://tomoyo.sourceforge.net/cgi-bin/lxr/source/arch/x86/entry/entry_64_compat.S)). Le stub actuel, qui utilise SYSENTER en dur, plante donc sur AMD.

**Décision.**
- `int 2Eh` est toujours disponible.
- Sur Intel, le chemin rapide est SYSENTER, et `SharedUserData->SystemCall` (offset `0x300`) pointe vers `ntdll!KiFastSystemCall`.
- Sur tous les autres processeurs, ce pointeur désigne `ntdll!KiIntSystemCall`.
- Un SYSCALL en mode compatibilité sur AMD est une optimisation possible plus tard, mais il exigerait un stub `ntdll` différent. On ne le fait pas.

---

## ADR-005 — Dispatcher NT fidèle, verrou global puis par objet

**Décision.**
- On reproduit le modèle NT : `DISPATCHER_HEADER` intégré dans chaque objet attendable, `KWAIT_BLOCK`, et consommation de l'objet par le signaleur (`KiWaitTest`).
- Le timeout est un wait block supplémentaire.
- Les APC noyau défont l'attente, puis l'attente est relancée. Les APC utilisateur ne sont prises en compte que pendant une attente *alertable* en mode utilisateur.
- On commence avec un verrou dispatcher global à `DISPATCH_LEVEL`, comme XP. Le passage à un verrou par objet ne se fera qu'avec le SMP (ADR-015) et après mesure.
- Le point de départ est le fichier `dispatcher.rs`, déjà rédigé.

---

## ADR-006 — Graphisme 3D entièrement en mode utilisateur : wined3d et Mesa

**Contexte.** La règle précédente était « DXVK + `vulkan-1.dll` de 500 lignes ». Mais Vulkan exige un pilote GPU ou une implémentation logicielle, et la « couche » actuelle ne fait que renvoyer des handles factices. ReactOS utilise wined3d (pile DirectX alignée sur Wine 10), qui passe par OpenGL ou Vulkan, et son OpenGL est un rendu logiciel fourni par Mesa ([ros-dev](https://reactos.org/archives/public/ros-dev/2020-January/019111.html), [Phoronix](https://www.phoronix.com/news/ReactOS-Updated-Wine-DirectX)).

**Décision.**
- On utilise la pile de la version épinglée : `d3d8`, `d3d9` et `ddraw`, puis wined3d, puis `opengl32` de Mesa en rendu logiciel, puis GDI.
- Le noyau ne contient aucun code 3D.
- Le seul travail côté Mino porte sur la performance des blits du moteur DIB, du multithreading et de la mémoire.
- L'accélération matérielle (pilote Gallium en mode utilisateur plus miniport Rust) est une évolution prévue, mais pas planifiée.

**Remplace :** la règle « use DXVK prebuilt / write only `vulkan-1.dll` », et la piste d'un `d3d8.dll` logiciel maison évoquée dans l'audit précédent.

---

## ADR-007 — Mino est sous licence Apache 2.0

**Statut.** Acceptée par le mainteneur le 2026-12-24 (« Accepter Apache »).

**Contexte.** Mino était sous MIT, en attendant ce choix. Les binaires ReactOS distribués avec l'image sont majoritairement sous GPL-2.0-or-later ou LGPL-2.1-or-later (à vérifier composant par composant). **Traduire en Rust du code noyau de ReactOS** produirait une œuvre dérivée, donc sous GPL. Le mainteneur a mis la licence Apache 2.0 dans le dépôt (`LICENSE`) le 2026-12-24.

**Décision.**
- Le code de Mino est sous licence Apache 2.0 (`LICENSE`, `license` de `Cargo.toml`).
- ReactOS et Wine servent de **spécification** : aucun de leur code n'est traduit dans le noyau, `win32k` ni les pilotes. C'était la règle en attendant cette ADR ; elle devient définitive.
- Ce qui vient d'ailleurs garde sa licence et dit son origine (les listes de services de `tools/syscall-gen/reactos/`).
- Une image distribuée porte les licences de ses composants et donne accès aux sources des binaires ReactOS (lien vers le tag et l'archive) : c'est un agrégat, que la licence de Mino ne couvre pas.
- La règle d'hygiène de [06 — Conventions](06-conventions.md) ne change pas (aucun code Microsoft, y compris fuité).

**Conséquences.**
- ✅ Chacun peut reprendre le noyau, même dans un produit fermé, avec une licence de brevets de chaque contributeur.
- ❌ Aucun code GPL-2.0-only dans le noyau (la plupart des pilotes de Linux) : Apache 2.0 est incompatible avec la GPL version 2 seule (position de la FSF et de la fondation Apache). Le spike S4 du M9 prend des sources permissives.
- ❌ Porter du code GPL-2.0-or-later de ReactOS mettrait le noyau distribué sous GPL version 3 : il faudrait une nouvelle ADR.
- ⚠️ Qui distribue une version modifiée signale les fichiers changés.

**Options examinées.**

| Option | Ce qu'elle permet | Ce qu'elle impose |
|---|---|---|
| **A. GPL-2.0-or-later pour tout Mino** | Lire et porter librement le code ReactOS, noyau compris | Pas de réutilisation propriétaire du noyau Mino |
| **B. Rester en MIT** | Licence permissive | ReactOS comme spécification seulement ; pas de licence de brevets écrite |
| **C. Apache 2.0** (choisie) | Licence permissive, avec une licence de brevets | ReactOS comme spécification seulement ; les fichiers modifiés signalés |

L'option A était recommandée jusque-là, pour porter le gestionnaire de mémoire, Cm ou LPC : ces parties sont écrites.

**À valider.** `win32k` suit souvent ReactOS fonction par fonction, et le dit dans ses commentaires. Aucun fichier du noyau ne se dit porté de ReactOS, mais cela ne prouve rien. Avant de publier une version, une relecture dit si une partie en est une traduction plutôt qu'une réécriture d'après son comportement ; ce qui le serait est réécrit.

---

## ADR-008 — Pilotes en Rust, liés statiquement, modèle IRP, sans compatibilité binaire

**Décision.**
- Chaque pilote est une crate qui implémente le trait `Driver`.
- Le noyau les lie statiquement et les instancie au moment de l'énumération (table : identifiant PCI ou ACPI → pilote).
- Le modèle d'E/S est celui de NT (IRP, piles de périphériques) pour garder la sémantique d'XP vue depuis le mode utilisateur (`NtCreateFile`, `DeviceIoControl`, E/S asynchrones).
- Le chargement dynamique de modules Rust est repoussé à plus tard.
- Il n'y aura **jamais de chargement de `.sys` Windows** sans une ADR dédiée.

---

## ADR-009 — État FPU/SSE sauvegardé à chaque commutation

**Décision.**
- `FXSAVE`/`FXRSTOR` (ou `XSAVE`/`XRSTOR` selon CPUID) à chaque commutation entre threads qui ont un contexte utilisateur.
- Pas de commutation paresseuse, qui est sujette à la faille LazyFP et complique le SMP.
- Le noyau reste compilé sans SSE (`-sse` dans `rustflags`). Un code noyau qui aurait besoin de la FPU devra l'encadrer explicitement (`KeSaveFloatingPointState`).

---

## ADR-010 — Pas de fichier d'échange au début

**Décision.**
- Le pool paginé et les pages privées restent en mémoire.
- On réserve néanmoins dans la base PFN et dans les PTE les états *transition* et *paginé*, pour pouvoir ajouter le fichier d'échange sans tout refaire.
- Le fichier d'échange arrivera au jalon M10, ou avant si les tests révèlent une pression mémoire.

---

## ADR-011 — Sécurité : structures complètes, application permissive au début

**Contexte.** Les DLL ReactOS manipulent des jetons, des SID et des descripteurs de sécurité, et `lsass` et `winlogon` en dépendent.

**Décision.**
- Les objets `Token`, les SID, les ACL et `SeAccessCheck` sont implémentés réellement.
- Au début, un mode `SecurityEnforcement = Log` accorde l'accès mais journalise les refus qui auraient eu lieu.
- On passe en mode appliqué au jalon M10.

---

## ADR-012 — Registre au format `regf`, ruches générées par `mkhive`

**Décision.**
- Le format sur disque est `regf`, celui de Windows.
- La crate `libs/regf` est partagée entre le noyau (Cm) et les outils hôte.
- `tools/mkhive` génère les ruches initiales à partir des `.inf` de ReactOS (`hivesys`, `hivesft`, `hivedef`…), plus une couche Mino (version XP, pilotes intégrés, auto-ouverture de session).

---

## ADR-013 — Polices : rastériseur TrueType en Rust dans win32k

**Statut.** Acceptée par le mainteneur le 2026-11-04, avec les précisions ci-dessous.

**Décision.**
- On parse les polices avec `ttf-parser` (`no_std`, déjà autorisée par l'ADR-016).
- On les rastérise avec un rastériseur maison, en virgule fixe, avec antialiasing en niveaux de gris et mise en cache
  des glyphes. Il ne demande aucune nouvelle dépendance. La cible du noyau calcule les flottants en logiciel : les
  coordonnées `f32` que donne `ttf-parser` sont converties une fois, et le cache évite d'y revenir. Le rastériseur vit
  dans une bibliothèque `no_std` testée sur l'hôte (rendus de référence).
- Pas de hinting TrueType au début : son interpréteur de bytecode est un projet à lui seul. L'antialiasing en niveaux de
  gris le remplace. ClearType et un rendu monochrome (`NONANTIALIASED_QUALITY`) viendront si nécessaire.
- Les polices sont celles de ReactOS épinglé (`\SystemRoot\Fonts`). Ce sont des substituts libres qui portent les noms
  d'XP, vérifiés un par un : Tahoma de Wine (LGPL) ; Arial et Times New Roman de Liberation (OFL) ; Courier New de
  GNU FreeFont ; Verdana et Lucida Console de DejaVu ; Marlett de Wine et ReactOS. Aucune ressource Microsoft.

**Alternatives écartées.**
- FreeType en C lié au noyau, comme ReactOS : c'est du C non sûr en ring 0.
- `ab_glyph_rasterizer` : une dépendance de plus (ADR-016), en flottants, pour quelques centaines de lignes.

**À valider** à l'étape du texte, par des tests et des scénarios : le rendu de Tahoma et de ses substituts libres aux
petites tailles, sans hinting ; la métrique exacte de `GetTextExtentPoint32` et de `GetTextMetrics` (les unités des
boîtes de dialogue en dépendent).

---

## ADR-014 — Noyau en ELF lié dans les 2 Gio supérieurs, sans mapping identité

**Contexte.** Le noyau actuel est un binaire plat lié à `0x00100000` et exécuté via l'alias HHDM. Ses adresses absolues (variables statiques, pointeurs de fonctions) tombent donc dans **la plage utilisateur**, et il dépend du mapping identité 0–4 Gio, qui recouvre l'espace des processus.

**Décision.**
- `ntoskrnl` est un ELF64 lié à `0xFFFFFFFF80000000` avec `code-model=kernel`, chargé segment par segment par le chargeur, avec les bonnes permissions (W^X).
- Le mapping identité n'existe que pendant la transition du chargeur, et il est supprimé en phase 0.
- Les symboles sont conservés pour le débogage via gdb et pour symboliser les écrans d'erreur fatale.

---

## ADR-015 — Un seul CPU d'abord, mais conçu pour le SMP

**Statut.** Remplacée par l'[ADR-029](#adr-029--smp-au-m8--les-processeurs-de-la-madt-démarrés-par-init-sipi-sipi-files-prêtes-communes-sous-le-verrou-dispatcher-global) le 2026-12-12.

**Décision.**
- Dès maintenant : un `KPRCB` par CPU via `GS`, des files DPC et des files de threads prêts par CPU, et des verrous qui élèvent l'IRQL.
- Seul le BSP (processeur d'amorçage) est démarré. L'activation des AP (INIT-SIPI-SIPI), les IPI et le *TLB shootdown* sont prévus au jalon M10.

---

## ADR-016 — Chaîne Rust : nightly épinglé, dépendances `no_std` auditées

**Décision.**
- On garde un nightly épinglé dans `rust-toolchain.toml` (nécessaire pour `abi_x86_interrupt` et `naked`), mis à jour au plus une fois par trimestre, avec un passage complet de la CI.
- Toute dépendance ajoutée à une crate noyau doit être `no_std`, sans `build.rs` réseau, et doit être justifiée dans sa PR.
- Dépendances autorisées : `x86_64`, `bitflags`, `spin` (outils seulement), `log`, `ttf-parser`.

---

## ADR-017 — Volume système en FAT32 tant que NTFS n'est pas en écriture

**Décision.**
- `C:` est en FAT32 : XP s'installait aussi sur FAT32. Le pilote FAT existant (aujourd'hui en lecture seule) passe en lecture et écriture.
- NTFS arrive en lecture seule au jalon M9, puis en écriture.
- Le chargeur lit le noyau sur l'ESP et le hive `SYSTEM` sur `C:`, via les protocoles de fichiers UEFI (le firmware sait lire le FAT).

---

## ADR-018 — Conformance : `rostests` et scénarios QEMU

**Décision.** La compatibilité se mesure par :

1. les tests unitaires hôte (`cargo test`) pour toute logique pure (dispatcher, VAD, ruches, PE, FAT, GDI) ;
2. des scénarios de démarrage QEMU sans affichage, avec des marqueurs série attendus ;
3. les `rostests` de ReactOS (apitests et winetests) exécutés dans Mino. Le taux de réussite par module est suivi dans le temps.

---

## ADR-019 — Décisions de l'ancien `CLAUDE.md` (remplacées)

| Ancienne règle | Statut | Remplacée par |
|---|---|---|
| « No Win32 desktop / no Win32k GDI / no window manager » | ❌ Abandonnée | Objectif clone XP, §7 de l'architecture |
| « Mino Display Server » et lanceur egui natif | ❌ Abandonnée | `winlogon` et `explorer` |
| « DXVK prebuilt + `vulkan-1.dll` shim only » | ❌ Abandonnée | ADR-006 |
| « Do NOT implement COM fully » | ❌ Caduque | `ole32` de ReactOS |
| Win32 implémenté en appels système privés `0x2000+` | ❌ Abandonnée | ADR-002 |
| `mino-pack` (installer sous Windows puis copier) | ⚠️ Optionnelle | Les installeurs (MSI, InstallShield, NSIS) deviennent une cible du jalon M7 |
| « Monolithic kernel with NT Executive layering » | ✅ Conservée | §5 |
| « `no_std` in all kernel crates » | ✅ Conservée | ADR-016 |
| « PEB OS version 5.1.2600 » | ✅ Conservée | ADR-003 |
| « Every `unsafe` needs `// SAFETY:` » et la discipline d'IRQL | ✅ Conservées et renforcées | [06 — Conventions](06-conventions.md) |

---

## ADR-020 — DEP : règle OptIn d'XP SP2, exécution permise par défaut

**Contexte.** Le noyau tourne en mode long et pose le bit NX sur toute page utilisateur dont la protection n'est pas `PAGE_EXECUTE*`. C'est un DEP actif pour tous les processus. XP SP2 a introduit DEP avec quatre politiques système :
- `OptIn` : le défaut d'un poste client ;
- `OptOut` ;
- `AlwaysOn` ;
- `AlwaysOff`.

Sous `OptIn`, un programme qui ne l'a pas demandé tourne sans DEP. Or beaucoup de jeux de l'époque exécutent des pages de données : compilateurs à la volée, packers, code qui se modifie. Sous Mino, ils plantent, alors qu'ils tournent sur un XP SP2 par défaut.

**Décision.**
- La politique du système est `OptIn`. Les trois autres sont nommées (`ps::eprocess::DepPolicy`), et une option de démarrage les choisira plus tard.
- Chaque processus porte ses options d'exécution, avec les valeurs `MEM_EXECUTE_OPTION_*` de l'ABI (`abi::process`). Elles sont fixées à sa création d'après la politique :
  - `OptIn` : DEP coupé ;
  - `OptOut` : DEP actif ;
  - `AlwaysOn` : DEP actif, de façon permanente ;
  - `AlwaysOff` : DEP coupé, de façon permanente.
- Il n'y a pas de liste de binaires système. Sous `OptIn`, tous les processus commencent sans DEP, ceux de ReactOS compris. Un processus active DEP par `NtSetInformationProcess(ProcessExecuteFlags)` (appel système au M3, `EProcess::set_execute_options` dans le noyau) ; avec `PERMANENT`, son choix ne change plus.
- **Sans DEP**, toute page utilisateur lisible s'exécute, comme sur XP sans NX. **Avec DEP**, seules les protections `PAGE_EXECUTE*` s'exécutent.
- La VAD garde la protection demandée : `NtQueryVirtualMemory` la rend telle quelle. Seuls les droits des pages en dépendent (`AddressSpace::set_execute_enabled`), et un changement s'applique aussitôt aux pages présentes.
- Le noyau garde NX pour ses propres pages, quelle que soit la politique (W^X, ADR-014).

**Conséquences.**
- Les programmes qui exécutent leurs données tournent par défaut, comme sur XP SP2.
- Pas encore : l'émulation des thunks ATL d'XP SP2 pour les processus sous DEP (`MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION` est accepté, sans effet), ni la liste d'exceptions d'`OptOut`.

---

## ADR-021 — win32k : ce que USER partage avec ses clients, à des adresses du serveur sur 32 bits

**Contexte.** Le `user32` de ReactOS épinglé (ADR-002) lit en lecture seule ce que win32k partage avec lui : le `SERVERINFO`, la table des handles USER, plus tard les tas de bureau et le `DISPLAYINFO`. Sur un noyau 32 bits, ces structures contiennent des pointeurs du noyau : le client y retrouve un octet en ôtant un écart (`ulSharedDelta` pour la section partagée, `ulClientDelta` pour un tas de bureau : `SharedPtrToUser`, `DesktopPtrToUser`), et il compare sans les suivre ceux d'un `PROCESSINFO` ou d'un `THREADINFO` (`CLIENTINFO.ppi`, propriétaires des handles). Le noyau de Mino est en 64 bits (ADR-001) : ses adresses n'entrent pas dans ces champs de 32 bits, dont le format est imposé par `user32`.

**Décision.**
- Tout pointeur que win32k met dans une structure vue d'un client est une **adresse du serveur** sur 32 bits, dans la moitié haute des 4 Gio, où un client 32 bits ne peut rien lire : un client qui suit un tel pointeur sans l'écart fait une faute, comme sur XP.
- La section partagée de USER est en `0xBC000000` dans cet espace (`win32k::shared::SERVER_BASE`) ; l'écart d'un client est cette adresse moins celle de sa vue, modulo 2^32. `NtUserProcessConnect` rend le `SERVERINFO` et la table des handles déjà dans la vue du client, comme ReactOS (`SERVER_TO_CLIENT`) ; les pointeurs rangés *dans* la section restent des adresses du serveur.
- Un `PROCESSINFO` ou un `THREADINFO` a pour adresse du serveur une valeur tirée de son PID ou de son TID (`0x80000000 | (PID / 4) << 4`, `0x90000000 | (TID / 4) << 4`), unique tant que l'objet vit, jamais suivie par un client.
- Le noyau n'emploie pas ces adresses pour lui-même : il écrit la section par l'alias de ses pages (`mm::section::Section::write_kernel`). Chaque zone partagée à venir (tas de bureau, `DISPLAYINFO`) aura sa plage d'adresses du serveur, documentée avec le module qui la crée, entre `0xA0000000` et `0xFFFFFFFF` hors de celles déjà prises.

**Conséquences.**
- ✅ Les structures partagées gardent le format exact de la version épinglée (ADR-002), sans couche de traduction côté client.
- ✅ Un pointeur du serveur suivi par erreur fait une faute au lieu de lire n'importe quoi.
- ❌ win32k traduit lui-même ses adresses du serveur en positions dans ses zones partagées ; les plages limitent la taille de chaque zone.
- La décision suit le spike S3 : si `user32` de ReactOS s'avère trop couplé à win32k (repli de l'ADR-002, `user32` de Wine), elle ne vaudra que pour ce que ce repli partagera encore.

---

## ADR-022 — FAT32 : la crate partagée `fatfs` ; formatage et partitions servis par le noyau

**Contexte.** Le volume système est en FAT32 (ADR-017), construit à l'avance par `tools/mkfat` : le noyau monte et écrit du FAT32 (`kernel/io`), mais ne sait ni lire une table de partitions (le disque de test porte un volume brut) ni formater un volume. Le chantier « installation et formatage » doit partitionner un disque vierge, le formater et y copier le système. Sous XP, la création de partitions passe par un IOCTL du noyau (`IOCTL_DISK_SET_DRIVE_LAYOUT`, ce qu'emploie `diskpart`) ; le formatage, lui, se fait en mode utilisateur : `format.com` délègue à `fmifs.dll`, qui écrit les secteurs bruts du volume démonté.

**Décision.**
- Une crate `libs/fatfs`, `no_std` avec `alloc`, sur le pattern de `regf` (ADR-012) : la **seule source de vérité** de l'écriture FAT32. Elle tient aujourd'hui la construction d'une image entière, déplacée de `tools/mkfat` sans un changement d'octet (l'image produite est la même, test de non-régression à l'appui) ; le formatage incrémental d'un volume monté (un trait `WriteSectors`, secteur par secteur, sans tampon de la taille du disque) s'y ajoutera, partageant la géométrie et les entrées de répertoires. `tools/mkfat` ne garde que ses arguments et ses programmes de test.
- Le formatage et les partitions sont **servis par le noyau**, derrière `NtDeviceIoControlFile` (numéro déjà généré par `syscall-gen`, ADR-002) : la création de partitions par `IOCTL_DISK_SET_DRIVE_LAYOUT`, comme `diskpart` ; le formatage par un IOCTL propre à Mino (`IOCTL_MINO_FORMAT_VOLUME`, un `CTL_CODE` de la plage privée de `FILE_DEVICE_DISK_FILE_SYSTEM`, documenté dans `docs/compat/io-install.md`). Le programme d'installation (natif, lié à `ntdll`) ne fait qu'appeler ces IOCTL : aucune logique de formatage en mode utilisateur.
- Les tables de partitions : **GPT d'abord**, avec son MBR protecteur — l'image cible est GPT (02 §9.1) ; le MBR réel des disques d'XP attend le matériel (M9).
- Les tests croisés suivent l'image : `fatfs` construit, `io-manager` (le lecteur FAT du noyau) relit, `fsck.vfat` valide. Les images de test et les volumes formatés sont identiques par construction.

**Conséquences.**
- ✅ Une seule implémentation de l'écriture FAT32, partagée par l'outil hôte, le noyau et les tests : `mkfat` et le formatage ne peuvent pas diverger.
- ✅ L'énumération (`NtQueryDirectoryFile`) et le formatage ne dépendent pas du sous-système graphique : le chantier se mène en parallèle de la ligne win32k, crates disjointes.
- ❌ Un IOCTL de formatage est un écart avec XP, où `fmifs` formate côté utilisateur ; le repli (un `fmifs` en mode utilisateur au-dessus de la même crate) reste ouvert, la crate s'y prêtant.
- ❌ Un code d'IOCTL hors des numéros ReactOS : les codes d'IOCTL ne sont pas des appels système — la règle des numéros générés (06 §2) ne s'y applique pas — mais la plage privée reste à documenter là où elle sert.
- **Statut proposé** : la partie crate est acquise par construction (le repli `fmifs` l'emploierait aussi) ; c'est le service par le noyau que le mainteneur tranche.

---

## ADR-023 — Premier démarrage en mode installation : couche Mino des ruches (`mino.inf`) et fin d'installation par un programme Mino

**Contexte.** L'ADR-012 (acceptée) veut des ruches générées par `tools/mkhive` depuis les `.inf` de ReactOS, plus une
couche Mino (version XP, pilotes intégrés, ouverture de session automatique). En attendant `mkhive`, le disque porte
les ruches de la version épinglée, celles de son LiveCD : `Setup\SetupType` = 1 et `CmdLine` = `setup -mini`.
`winlogon` lance donc l'installation au lieu de l'ouverture de session (`compat/m5-csrss.md`, étape 26), ce qui
arrête le premier critère du M6 (`winlogon`, `userinit`, `explorer`). Mettre `SetupType` à 0 ne suffit pas : la ruche
SAM épinglée est vide, et `samsrv` ne crée les comptes (`Administrator`, `Guest`) qu'en mode installation
(SampIsSetupRunning lit le même `SetupType`) ; l'ouverture de session demande aussi les profils (`ProfileList`, le
profil `Default User` et son `NTUSER.DAT`), que la seconde étape de l'installation de ReactOS (`syssetup`,
InstallReactOS) crée. Le mainteneur a choisi le chemin le 2026-11-10 : le même enchaînement que ReactOS, en deux
démarrages.

**Décision.**
- La couche Mino est un fichier `.inf` (`tools/mkhive/mino.inf`), dans la syntaxe des couches de ReactOS
  (`boot/bootdata/livecd.inf` : sections `[AddReg]` et `[DelReg]`), appliqué par `tools/mkhive` aux ruches de base
  quand `xtask` construit le disque. Aujourd'hui la base est celle des ruches épinglées ; quand `mkhive` les générera
  des `.inf` de ReactOS (ADR-012), la même couche s'y appliquera.
- La couche met le système en **mode installation au premier démarrage** : `SetupType` = 1, `CmdLine` = le programme
  de fin d'installation de Mino (`%SystemRoot%\system32\minoinit.exe`). Elle porte aussi ce qu'un système installé
  a de fixe : le nom de la machine (`MINO`), l'ouverture de session automatique d'`Administrator` sans mot de passe
  (`AutoAdminLogon`, `DefaultUserName`, `DefaultDomainName`, `DefaultPassword`), le répertoire des profils et les
  dossiers du shell d'un système installé (ceux de `hivesft.inf` et `hivedef.inf`, que le LiveCD avait changés).
- Au premier démarrage, `samsrv` remplit la SAM lui-même ; `winlogon` lance `minoinit.exe` (un programme Mino,
  sous-système WINDOWS, `tests/native/minoinit.c`), qui fait la part d'InstallReactOS dont dépend l'ouverture de
  session : les profils (InitializeProfiles de `userenv`), le `NTUSER.DAT` du profil `Default User` (une copie de la
  ruche `DEFAULT`), puis `SetupType` = 0, `SystemSetupInProgress` = 0, `CmdLine` vide, les ruches réécrites sur le
  disque (NtFlushKey), et le redémarrage (NtShutdownSystem).
- Au second démarrage, `winlogon` va au logon : `msgina` ouvre la session d'`Administrator`.

**Conséquences.**
- ✅ L'enchaînement est celui de ReactOS : `samsrv`, `lsasrv` et `userenv` créent eux-mêmes leurs données, dans leurs
  formats ; Mino n'écrit pas le format interne de la SAM.
- ✅ La couche est un `.inf` lisible, qui survivra au passage à `mkhive` ; l'installateur de Mino (ADR-022) y trouve sa
  suite : le système qu'il copie finit son installation à son premier démarrage.
- ❌ Deux démarrages avant le bureau, et des écritures du registre qui persistent entre eux : le premier démarrage
  dépend de la SAM et des profils en mode utilisateur (registre, création de répertoires, copie de fichiers,
  NtFlushKey). Le scénario de bout en bout démarre deux fois sur le disque système (`disk = system`).
- ❌ Un compte `Administrator` sans mot de passe ouvert automatiquement : acceptable pour un système de développement ;
  le choix d'un mot de passe viendra avec une vraie fin d'installation.
- ⚠️ `minoinit.exe` est une partie réduite de `syssetup` ; ce qu'il ne fait pas (enregistrement des DLL, raccourcis,
  thèmes, assistant) reste à faire, par lui ou par le vrai `syssetup` quand Mino pourra l'exécuter.

**Alternatives écartées.**
- *Tout générer à la construction de l'image* (la SAM, ses comptes et ses alias, et les profils, écrits par `xtask`) :
  un seul démarrage, déterministe, mais il faudrait reproduire sur l'hôte le format interne de `samsrv`, et suivre la
  version épinglée.
- *La vraie seconde étape de ReactOS* (`setup -newsetup`, `syssetup`) : la plus fidèle, mais elle demande le
  traitement des `.inf` par `setupapi`, l'enregistrement des DLL, COM et l'assistant ; hors de portée aujourd'hui.
- *Changer `SetupType` dans le noyau au démarrage* : un contournement silencieux, et la SAM resterait vide.

**À valider.** Le scénario `logon` (`disk = system`, deux démarrages) : au premier, `samsrv` crée `Administrator` et
`minoinit.exe` va au bout ; au second, `winlogon` va au logon au lieu de l'installation, et `msgina` tente l'ouverture
de session automatique d'`Administrator`. Jusqu'où elle va est suivi dans `docs/compat/m5-csrss.md`.

---

## ADR-024 — Sections de fichiers : les pages lues à la faute, partagées par le segment du fichier ; le fichier d'une image tenu

**Contexte.** Jusqu'ici, NtCreateSection sur un fichier lisait le fichier entier en mémoire (`io::File::read_all`),
partagé entre les sections du même fichier inchangé seulement tant qu'une section le tenait (`io::section_cache`,
références faibles). Mesuré le 2026-11-21 (`docs/passation.md`, entrée « Les sous-menus du menu Démarrer ») : pour
l'icône de l'installeur d'OpenOffice (143 Mo, `C:\APPS`), `explorer` crée trois sections de données sur le fichier
(LoadLibraryEx en fichier de données) et chacune le relit en entier sur le disque ATA : 99 s, 84 s et 86 s, alors
qu'il n'en lit que quelques Kio de ressources. NT et ReactOS ne lisent une page d'une section de fichier qu'à la
faute sur une vue (MmNotPresentFaultSectionView, MmMakeSegmentResident de `ntoskrnl/mm/section.c` de ReactOS
0.4.16). Le choix engage Mm (le segment, la faute qui lit), Io (le cache des segments, la lecture de pagination),
`ntoskrnl` et `hal` (une faute de page qui attend le disque, interruptions permises), et le modèle de cohérence des
vues : il se défera difficilement.

**Décision.**
- Une section de **données** d'un fichier ouvert ne lit rien à sa création. Ses pages sont celles du **segment** du
  fichier (`mm::section::FileSegment`, le `DataSectionObject` des SECTION_OBJECT_POINTERS de NT) : un arbre des pages
  lues, la taille du fichier, et un lecteur (`mm::section::FileReader`, que `ntoskrnl::sys::section` fait d'Io sur
  l'objet fichier, tenu par le segment). Toutes les sections de données du même fichier inchangé partagent le même
  segment, qu'Io retrouve (`io::section_cache::DATA`, un `dyn Any` : Io ne connaît pas Mm).
- La première faute sur une page d'une vue la lit, **verrou de la VAD relâché**, à l'IRQL de la faute (sous
  DISPATCH_LEVEL ; une faute sur une adresse utilisateur à DISPATCH_LEVEL ou plus reste un STOP 0x0A), avec les pages
  absentes de ses 64 Kio alignés, en une lecture ; puis la faute reprend du début, comme STATUS_MM_RESTART_OPERATION
  de ReactOS (`AddressSpace::access_fault`, et la copie de MmCopyVirtualMemory). Le lecteur permet les interruptions
  le temps de la lecture (la porte de la faute les masque) ; la faute entière est une région critique
  (`ntoskrnl::sys::exceptions::page_fault_hook`) : un APC noyau normal n'est livré qu'une fois la faute finie. Une
  lecture qui échoue, ou un fichier effacé depuis, rend `STATUS_IN_PAGE_ERROR` à la faute.
- Une page lue reste au segment jusqu'à sa disparition, avec sa dernière section. Une écriture, un changement de
  taille ou l'effacement du fichier retire le segment du cache (comme avant les octets) : les sections suivantes en
  font un neuf ; l'ancien reste à ses sections, et ses pages pas encore lues se lisent du fichier tel qu'il est à
  leur faute.
- Les écritures dans une vue partagée vont aux pages du segment, que voient les autres vues et sections du fichier
  (comme sur NT), mais pas au fichier : pas d'écrivain de pages modifiées (ADR-010 : pas de fichier d'échange, et pas
  encore de retour au fichier).
- Une section d'**image** ne lit à sa création que le début du fichier, qui tient ses en-têtes
  (`io::File::image_head`, 64 Kio ; `mm::section::ImageLayout::parse_head`). Une page de l'image se remplit à sa
  première faute des pages du fichier qu'elle demande (`ImageLayout::file_pages`), lues dans le même segment que les
  sections de données, comme une page de données (`Section::create_paged_image`). Les données qu'un installeur
  ajoute à son exécutable ne sont lues que si une page les touche.
- **Le fichier d'une image est tenu**, comme MmFlushImageSection de NT : tant qu'une section d'image vit, Io refuse
  d'ouvrir son fichier pour l'écrire ou l'écraser (`STATUS_SHARING_VIOLATION`) et de l'effacer
  (`STATUS_CANNOT_DELETE`, à FILE_DELETE_ON_CLOSE comme à FileDispositionInformation) ; la section garde un jeton
  d'Io (`io::section_cache::ImageHold`). Une DLL chargée ne change donc pas sous ses vues.
  *Précisée le 2026-11-25, l'ADR encore proposée* : l'image était d'abord copiée à sa création, d'un seul bloc dans
  le tas du noyau ; l'ICD Mesa de l'ADR-025 (50 Mio) faisait alors un STOP avec les 256 Mio du banc.

**Conséquences.**
- ✅ Créer une section sur un gros fichier ne coûte plus rien ; une icône lue dans un exécutable de 143 Mo ne lit
  que ses pages. Les sections du même fichier partagent leurs pages, plus seulement leurs octets.
- ✅ Les données ajoutées d'un installeur (NSIS, Inno) ne sont plus lues pour en faire une image.
- ✅ Une image ne coûte que les pages qu'on touche : l'ICD Mesa (50 Mio) se charge avec 256 Mio de mémoire, et les
  pages de ses sections sont partagées avec ses sections de données (`shell32` en fichier de données pour ses icônes).
- ❌ Un programme qui réécrit une DLL qu'il a chargée (une mise à jour) échoue, comme sur NT : il doit écrire ailleurs
  et la remplacer au redémarrage (MoveFileEx, pas encore fait). Un handle ouvert pour écrire *avant* la création de
  la section n'est pas refusé (NT ne crée pas la section dans ce cas, Mino si).
- ❌ Une faute de page peut attendre le disque : la pile noyau d'un appel système qui touche une vue d'un fichier
  porte aussi la lecture du système de fichiers (24 Kio, `mm::kstack`), et la faute ne doit tenir aucun verrou
  tournant ni aucun verrou d'Io (les copies de NtReadFile et NtWriteFile se font hors des verrous d'Io).
- ❌ La cohérence n'est pas celle de NT : une page déjà lue garde son contenu après une écriture du fichier, une
  page lue après la voit ; ce qui s'écrit dans une vue ne retourne pas au fichier.
- ⚠️ À suivre : l'écrivain des pages modifiées et la cohérence avec NtWriteFile (le cache de fichiers de NT), les
  pages d'image partagées avec le fichier sans copie (aujourd'hui, une page d'image lue est copiée depuis les pages
  du segment, alignées sur le fichier et pas sur la section), la libération des pages d'un segment sous
  pression mémoire (avec le fichier d'échange, ADR-010), et le SMP (deux fautes sur la même page lisent toutes deux,
  la première gardée).

**Alternatives écartées.**
- *Garder la lecture complète et un cache qui retient les fichiers* : la première section paie toujours tout le
  fichier (99 s pour 143 Mo), et la mémoire tient des fichiers entiers dont on lit quelques pages.
- *Lire dans un thread système de pagination, la faute attendant son événement* : la pile du thread fautif resterait
  courte, mais c'est un écart avec NT et ReactOS (MiReadPage dans le thread fautif), et chaque faute paierait deux
  commutations.
- *Copier l'image à sa création, en morceaux plutôt que d'un bloc* : plus de STOP, mais l'ICD Mesa coûterait ses
  50 Mio de mémoire et une trentaine de secondes de lecture ATA à chaque premier chargement, pour quelques Mio de
  code exécuté.
- *Paginer les images sans tenir leur fichier* : une DLL chargée changerait sous ses vues si son fichier était
  réécrit.

**À valider.** Le scénario `section-cache` (un fichier de 3 Mio : la section et la faute d'une page lisent moins du
quart de ses pages, une seconde section moins du dixième ; la copie sur écriture, l'écriture partagée, un fichier qui
finit dans une page ; une image de 3 Mio dont la section et une faute lisent moins du quart des pages du fichier, qui ne
s'écrit ni ne s'efface tant qu'elle vit ; des pages comptées par le noyau, pas des durées, depuis le 2026-12-24)
et le scénario `folder-apps` (`explorer` ouvre `C:\APPS` et montre l'icône de l'installeur d'OpenOffice) ; les
scénarios qui chargent des images (`smss`, `logon`, `notepad`, `app-*`) ne régressent pas.

---

## ADR-025 — Direct3D : un ICD OpenGL Mesa llvmpipe construit pour XP depuis des sources épinglées, annoncé par le pilote d'affichage

**Statut.** Remplacée par l'ADR-027 le 2026-12-10. Acceptée par le mainteneur le 2026-11-24 ; elle complète
l'ADR-006 sans la remplacer.

**Contexte.** L'ADR-006 fait passer Direct3D par la pile de ReactOS épinglé : `d3d8`, `d3d9` et `ddraw` de Wine,
wined3d (`d3dwine.dll`), puis `opengl32`, dont le Mesa intégré rend en logiciel. Le spike du M8
([`compat/m8-direct3d.md`](compat/m8-direct3d.md), 2026-11-24) montre que cette pile seule ne suffit pas :
- les 36 formats de pixel de l'`opengl32` épinglé sont tous `PFD_GENERIC_FORMAT`, que wined3d écarte sans
  WGL_ARB_pixel_format ; Direct3DCreate9 rend NULL. ReactOS lui-même a besoin d'un pilote OpenGL installable (ICD)
  pour Direct3D ;
- avec un ICD Mesa Gallium llvmpipe i386, `opengl32` offre 48 formats non génériques, wined3d crée son device et **le
  triangle de la sonde s'affiche** : Mino n'a rien d'autre à fournir (WindowFromDC, NtGdiGetDCDword et les services
  du format de pixel sont faits) ;
- mais l'ICD essayé, une compilation MSVC publiée pour Vista, ne se charge pas tel quel sous un chargeur d'XP : il
  importe deux fonctions de Vista (SHGetKnownFolderPath, GetFinalPathNameByHandleW) et il a une TLS implicite, que le
  `ntdll` épinglé, comme XP, n'alloue pas à une DLL chargée par LoadLibrary (ses statiques locales initialisées une
  fois restent nulles ; le compilateur GLSL lit un pointeur nul). Importé au démarrage du processus, il marche.

Le premier critère du M8 (un jeu D3D9 libre à 20 images par seconde) passe par cet ICD : il faut décider d'où il
vient, comment il se construit et comment `opengl32` le trouve.

**Décision.**
- **Un ICD Mesa, en plus de la pile épinglée.** Mino installe un ICD OpenGL : Mesa, pilote Gallium llvmpipe, i386,
  `WINDOWS\SYSTEM32\mesaicd.dll`. C'est la seule pièce de la pile 3D qui ne vient pas de ReactOS épinglé ;
  `opengl32`, wined3d et les DLL de Direct3D restent les siennes, et la 3D reste entièrement en mode utilisateur
  (ADR-006). Sans ICD, `opengl32` garde son rendu logiciel.
- **Construit pour XP depuis des sources épinglées.** `cargo xtask` télécharge une version publiée de Mesa (et la
  version de LLVM dont llvmpipe a besoin), vérifie leur SHA-256 et les construit dans `third_party/` (ignoré par Git),
  avec la chaîne MinGW-w64 i686 déjà demandée par `requires = native`. Aucun binaire n'est commité.
- **Vérifié avant d'aller sur le disque.** `xtask` refuse une `mesaicd.dll` qui ne se chargerait pas sous le chargeur
  épinglé : version de sous-système au plus 5.1, chaque import résolu par les exports de l'espace utilisateur épinglé
  (`userland::import_closure`), aucune donnée de TLS implicite (une variable par thread passe par TlsAlloc :
  `__thread` émulé de MinGW, ni `__declspec(thread)` ni statiques locales thread-safe de MSVC).
- **Annoncé par le pilote d'affichage, comme sous XP.** win32k répond à NtGdiExtEscape : QUERYESCSUPPORT
  d'OPENGL_GETINFO, puis OPENGL_GETINFO (OPENGL_GETINFO_DRVNAME) rend le nom de l'ICD du pilote d'affichage (`Mesa`,
  Version 2, DriverVersion 1 ; `Drv_Opengl_Info` dans `abi`). `tools/mkhive/mino.inf` écrit
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\OpenGLDrivers\Mesa` (`Dll`, `Version`, `DriverVersion`,
  `Flags`). Sans la clé ou sans le fichier, `opengl32` revient à son rendu logiciel.
- **Licences.** Mesa (MIT) et LLVM (Apache 2.0 avec l'exception LLVM) sont distribués avec l'image ; leurs avis de
  licence y vont avec eux, quelle que soit l'issue de l'ADR-007.

**Conséquences.**
- ✅ Direct3D 8 et 9 (et `ddraw` par wined3d) fonctionnent avec la pile épinglée inchangée : le travail des jeux se
  concentre sur la performance (llvmpipe multithread, blits de Present) et sur ce que wined3d demande à win32k.
- ✅ Un seul ICD pour toute la machine, quel que soit l'utilisateur : pas de clé par profil.
- ✅ Le binaire est reproductible et vérifiable : sources et sommes épinglées, contraintes du chargeur vérifiées à la
  construction.
- ❌ La construction de Mesa et de LLVM pour i686 est longue (LLVM surtout) et demande Meson, Ninja et Python en plus
  de MinGW : `xtask` la met en cache, et les scénarios qui en dépendent sont sautés sans elle, comme
  `requires = native`.
- ❌ Les versions récentes de Mesa et de LLVM visent des systèmes plus récents qu'XP : la version épinglée est la plus
  récente qui passe les vérifications de `xtask`, et elle peut rester en arrière.
- ⚠️ Un nouveau service de win32k (NtGdiExtEscape, deux échappements) ; les autres échappements restent refusés.
- ⚠️ La mise à jour de Mesa suit celle de ReactOS épinglé : une nouvelle version se décide avec son passage de la CI.

**Alternatives écartées.**
- *Une distribution binaire de Mesa* (comme la publication 17.0.1 de `mesa-dist-win` essayée) : construite pour
  Vista (imports, TLS implicite), elle ne se charge pas sans être modifiée, et on ne sait pas la reconstruire.
- *Allouer la TLS implicite d'une DLL chargée dynamiquement* : c'est le `ntdll` épinglé qui le ferait, hors de la
  frontière de l'ADR-002 ; et les imports de Vista resteraient.
- *La clé `HKCU\SOFTWARE\ReactOS\OpenGL`* (ce que règle `openglcfg.cpl`) : propre à ReactOS et à chaque profil,
  annoncée par un ERR dans chaque processus ; elle reste utile pour essayer un autre ICD.
- *Remplacer l'`opengl32` épinglé par celui de Mesa* : sort de la frontière de l'ADR-002.
- *Garder les formats génériques dans wined3d* : un binaire épinglé modifié, et GDI reste la voie la plus lente.
- *softpipe* (Gallium sans LLVM) : bien plus simple à construire, trop lent pour le critère des 20 images par seconde ;
  il ne sert que si le spike montre que LLVM ne se construit pas pour cette cible.
- *DXVK, Vulkan* : écartés par l'ADR-006.

**À valider.** Le spike « ICD XP » : `cargo xtask` construit `mesaicd.dll` depuis les sources épinglées, qui passe
ses vérifications ; NtGdiExtEscape annonce l'ICD ; le scénario `d3d9-spike` va jusqu'au triangle par le chemin
ordinaire (`opengl32` charge l'ICD par LoadLibrary, sans import de la sonde), vérifié par `screen` sur un pixel
rouge et un pixel bleu. Puis le jeu D3D9 de référence du M8 mesure les images par seconde.

---

## ADR-026 — Horloge : le temps d'interruption suit le TSC, pas le compte des interruptions

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« j'accepte les ADR 026, 027, 029 et 031 »). Proposée le
2026-12-07.

**Contexte.** Sous XP, chaque interruption d'horloge avance le temps d'interruption d'un intervalle
(KeTimeIncrement) : `KUSER_SHARED_DATA` (InterruptTime, SystemTime, TickCount), GetTickCount, timeGetTime, le
temps système et les échéances des attentes et des minuteries en dépendent. Mino faisait de même
(`hal::timer::tick`). Une interruption perdue y est du temps perdu, et l'APIC n'en garde qu'une en attente par
vecteur. Mesuré le 2026-12-07 ([`compat/m8-direct3d.md`](compat/m8-direct3d.md#vu-en-chemin)) :
- sous TCG, sur un hôte Windows 11 sur batterie, QEMU demande une résolution de minuterie de 1 ms, que le système
  ignore pour un processus sans fenêtre (bridage d'énergie) : son minuteur de l'APIC ne se réveille que toutes les
  15,6 ms, et l'invité reçoit 64 interruptions par seconde au lieu de 100. Le temps d'interruption avançait de 51 à
  64 % du TSC pendant `smoke`, GetTickCount de 65 % du compteur de performance pendant `d3d9-fps` ;
- avec WHPX, 81 % dans un run où l'hôte était chargé ; l'APIC de WHPX n'est pas bridé (dans `smoke`, ses
  interruptions arrivent toutes les 8 à 12 ms) ;
- l'étalonnage de l'APIC compte aussi la programmation du PIT, lente sous TCG : sa période dure de 10,1 à 10,45 ms au
  lieu de 10, et le compte des interruptions retardait encore d'autant sans en perdre aucune.

Mino tourne surtout en machine virtuelle (QEMU, VirtualBox), où un XP invité perd l'heure de la même façon (les
outils des hyperviseurs la recalent). Le compteur de performance de Mino lit déjà le TSC, étalonné sur la même
fenêtre du PIT que l'APIC ; c'est lui qui suit l'heure de l'hôte.

**Décision.**
- À chaque interruption d'horloge, `hal::timer::tick` met le temps d'interruption au temps que le TSC a compté
  depuis l'étalonnage (`hal::timer::performance_counter`), jamais en arrière. Une interruption perdue, fusionnée ou
  en retard ne coûte plus de temps : la suivante rattrape. Sans TSC étalonné (tests hôte), chaque tick ajoute
  l'intervalle programmé.
- Le temps système (temps du démarrage plus temps d'interruption), le compte de ticks et les échéances de Ke
  suivent. La roue des timers parcourt déjà tous les emplacements atteints depuis le dernier tick (`ke::timer`) :
  les timers échus pendant un intervalle sauté expirent au tick suivant.
- Le quantum et la période de l'horloge ne changent pas ici. Depuis l'[ADR-028](#adr-028--horloge--une-résolution-dune-milliseconde-une-interruption-seulement-quand-il-le-faut-le-quantum-compté-en-ticks-de-10-ms),
  l'horloge interrompt au prochain tick de 10 ms, ou avant pour un timer ; le quantum est compté en ticks de 10 ms
  tirés du temps d'interruption, NtQueryTimerResolution rend 1 ms et NtSetTimerResolution ne change rien. Avant elle,
  le quantum était compté par interruption (KeUpdateRunTime), et l'intervalle était la période de l'APIC, que
  NtSetTimerResolution changeait.
- `KUSER_SHARED_DATA` garde ses champs, ses unités et son protocole d'écriture (High1Time, LowPart, High2Time) ;
  ses champs de version ne changent pas (ADR-003). Seuls les pas changent : le temps avance de ce qui s'est écoulé,
  plus forcément d'un multiple de l'intervalle.
- Côté hôte, `xtask` laisse à chaque QEMU la résolution qu'il demande (`xtask/src/timer_resolution.rs`) :
  l'APIC émulé interrompt toutes les 10 ms, comme le matériel qu'il imite (aux instants que l'ADR-028 lui demande
  depuis).

**Conséquences.**
- ✅ GetTickCount, timeGetTime, le temps système et les attentes suivent l'heure de l'hôte quoi qu'il arrive aux
  interruptions. GetTickCount et QueryPerformanceCounter sont d'accord, à un tick près : un jeu qui mêle les deux ne
  voit plus deux vitesses.
- ✅ Un masquage trop long dans le noyau ne décale plus l'horloge : il se voit en latence, plus en temps perdu.
- ❌ L'horloge dépend d'un TSC qui compte à rythme constant, y compris à l'arrêt en HLT. C'est déjà le cas du
  compteur de performance, et les machines de Mino démarrent par UEFI : leur TSC est invariant en pratique.
- ❌ Une lecture du TSC et deux divisions de plus par interruption d'horloge.
- ⚠️ L'erreur d'étalonnage du TSC devient la dérive de l'horloge. Sur une fenêtre de 10 ms close quand le
  processeur voyait le PIT s'épuiser, elle allait de 0,2 à 0,6 % sous TCG et avec WHPX (le dépassement du sondage
  du port 0x61), une fois 2 % avec WHPX, de 0,4 à 3,3 % sous VirtualBox, et jusqu'à 63 % sous un hôte chargé.
  Depuis le 2026-12-13, l'étalonnage ne compte que des lectures du PIT, de l'APIC et du TSC prises ensemble
  (`hal::timer::calibrate`, [`compat/m8-timers.md`](compat/m8-timers.md#la-calibration-sous-un-hôte-chargé-2026-12-13)) :
  le TSC à 0,01 % sous TCG, au repos comme sous charge ; le scénario `clock-rtc` compare le compteur au RTC (de 0 à
  −72 ppm sous TCG et avec WHPX). VirtualBox n'a pas été remesuré.
- ⚠️ La période de l'APIC est celle de l'étalonnage. Sur l'ancienne fenêtre, elle sortait de 1 à 4,5 % plus longue
  que l'intervalle sous TCG, jusqu'à 64 % sous un hôte chargé ; datés ensemble, l'APIC et le TSC sortent à 0,02 %
  de la valeur de QEMU (62 500 ticks par milliseconde), et à 0,02 % de celle de WHPX (12 500). Elle ne fait plus
  l'horloge, seulement le moment où les minuteries échues expirent ; depuis l'ADR-028, le quantum est compté en
  ticks de 10 ms tirés du temps d'interruption, plus par interruption.
- ⚠️ Les pas de GetTickCount ne sont plus des multiples de 10 ms. Aucune application connue n'en dépend.

**Alternatives écartées.**
- *Compter les interruptions, comme XP* : l'heure dépend de l'hôte ; jusqu'à 49 % de retard mesuré.
- *Ajouter les périodes manquées (n intervalles, n tiré du TSC)* : la même source, avec un arrondi par tick et deux
  horloges à réconcilier quand leurs étalonnages diffèrent.
- *Le plus grand des deux temps (interruptions comptées, TSC)* : l'horloge suivrait la plus rapide des deux, erreur
  d'étalonnage de l'APIC comprise.
- *Seulement corriger l'hôte (`xtask`)* : ni WHPX sur un hôte chargé, ni VirtualBox, ni la machine de l'utilisateur.
- *Recaler l'heure sur le RTC de temps en temps* (comme les outils des hyperviseurs) : des sauts, et les échéances
  restent fausses entre deux recalages.

**À valider.** `smoke` : 100 ms de périodes de l'horloge masquées à HIGH_LEVEL ne coûtent pas de temps
(`clock_self_test` : dix périodes à 10 ms, cent depuis l'ADR-028). `d3d9-fps` : la sonde échoue si le compte de
ticks s'écarte du compteur de performance de plus de 5 % et 100 ms sur une mesure, sous TCG (QEMU bridé ou non) et avec WHPX. VirtualBox (vu le 2026-12-07, une image
de `cargo xtask image` avec `heartbeat`) : le bureau d'`explorer` ; le temps de l'invité avance de 98,4 puis 96,8 %
du temps de l'hôte, ce que prédit à 0,1 % près l'erreur d'étalonnage du TSC de chaque démarrage (+1,7 et +3,3 %).
Compté par interruptions, il en perdait peu sous VirtualBox. Reste à valider : l'étalonnage du TSC.

---

## ADR-027 — Direct3D : l'ICD Mesa de l'ADR-025 en Mesa 21.3.9, le premier llvmpipe qui filtre de façon anisotrope

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« j'accepte les ADR 026, 027, 029 et 031 »). Proposée le
2026-12-11, sur sa décision du 2026-12-10 (« Mesa plus récent »). Elle remplace l'ADR-025.

**Contexte.** L'ADR-025 (acceptée le 2026-11-24) fait passer Direct3D par un ICD OpenGL Mesa llvmpipe construit pour
XP depuis des sources épinglées. Sa construction a épinglé Mesa 20.3.5, la dernière version qui avait les variables
de condition d'XP, et l'ADR liait la mise à jour de Mesa à celle de ReactOS épinglé. Le 2026-12-10, le jeu de
référence du second critère du M8 (Quake : LibreQuake sous Mark V en Direct3D 8) s'arrête sur cet ICD
([`compat/m8-direct3d.md`](compat/m8-direct3d.md#la-version-direct3d-8--le-filtrage-anisotrope-de-llvmpipe)) :
- le llvmpipe de Mesa 20.3.5 ne filtre pas de façon anisotrope (PIPE_CAP_ANISOTROPIC_FILTER à 0), Mesa n'annonce
  aucune extension de filtrage anisotrope ;
- wined3d donne alors MaxAnisotropy = 0 à Direct3D ;
- Mark V borne sa variable `gl_texture_anisotropy` entre 1 et ce maximum : il la remet de 1 à 0 et de 0 à 1 sans
  fin, jusqu'au débordement de sa pile.

Rien de Mino ne manque sur ce chemin. Le mainteneur a choisi un Mesa plus récent plutôt qu'un moteur corrigé. Le
filtrage anisotrope de llvmpipe vient avec Mesa 21.3.0 : ses notes de version annoncent
« GL_ARB_texture_filter_anisotropic in llvmpipe », et l'échantillonnage anisotrope de gallivm. Entre 20.3.5 et 21.3,
la lecture des sources ne trouve qu'un obstacle pour XP, les threads C11 de Mesa : depuis la 21.0, `cnd_t` est la
CONDITION_VARIABLE de Vista (InitializeConditionVariable, SleepConditionVariableCS, WakeConditionVariable,
WakeAllConditionVariable), et l'émulation pour XP a été retirée. Les verrous SRW et `cnd_monotonic.h` de Mesa ne
servent à aucun fichier de l'ICD. La construction (2026-12-11) en a trouvé deux autres, sans rapport avec le noyau :
depuis Mesa 21, le pilote WGL (les fonctions `Drv` d'un ICD) est une DLL à part, `libgallium_wgl.dll`, que
l'`opengl32.dll` de Mesa importe ; et Meson trouve `qsort_s` dans la bibliothèque d'import de `msvcrt` de MinGW, que
le `msvcrt.dll` d'XP et celui de ReactOS n'exportent pas. Les correctifs de la recette de 20.3.5 (`icd::PATCHES`)
s'appliquent tels quels à 21.3.9 : `_WIN32_WINNT` et `WINVER` à 0x0501 dans `meson.build` et les gardes de `gldrv.h`,
`dlopen` et `dladdr` pas cherchés, la version de Mako vérifiée sans `distutils`, `dumpbin` pas demandé.

**Décision.**
- **Ce que décidait l'ADR-025 reste.** Un ICD Mesa Gallium llvmpipe i386, `WINDOWS\SYSTEM32\mesaicd.dll`, en plus de
  la pile épinglée (ADR-006) ; construit pour XP par `cargo xtask icd-build` depuis des sources épinglées (taille et
  SHA-256), avec la chaîne MinGW-w64 i686 à TLS émulée ; vérifié avant d'aller sur le disque (`icd::check` :
  sous-système 5.1, imports trouvés chez ReactOS épinglé, pas de TLS implicite) ; annoncé par le pilote d'affichage
  (NtGdiExtEscape, `OpenGLDrivers\Mesa`) ; ses avis de licence sur le disque avec lui.
- **Mesa 21.3.9.** La série 21.3 est la première dont llvmpipe filtre de façon anisotrope ; la 21.3.9 (2022-06-08) est
  sa dernière publication de corrections. L'archive est épinglée par sa taille et son SHA-256, que la signature d'un
  responsable des publications de Mesa (la clé de Dylan Baker, dans `docs/release-maintainers-keys.asc`) a
  confirmé à l'épinglage. LLVM 11.1.0, zlib 1.2.11 et la chaîne (GCC 14 de winlibs) ne changent pas.
- **Le pilote WGL est l'ICD.** `icd-build` prend `libgallium_wgl.dll` (et non plus l'`opengl32.dll` de Mesa, son
  remplaçant du `opengl32` du système) et l'installe sous le même nom, `mesaicd.dll`.
- **Les variables de condition d'XP remises.** `icd::PATCHES` remet dans `include/c11/threads_win32.h` l'émulation que
  Mesa 20.3.5 compilait pour XP (l'algorithme de Boost.Interprocess, sous la licence Boost du fichier), son attente
  en millisecondes. Une attente bornée sans `timespec_get` (le cas du CRT `msvcrt` de MinGW) échoue tout de suite,
  comme dans Mesa 21.3 sous MinGW. `qsort_s` n'est plus cherché : Mesa trie par son repli (`util_tls_qsort_r`, un
  `thread_local` que GCC 14 émule).
- **L'ICD tamponné par ses sources.** Le tampon d'un ICD vérifié nomme ses octets et les sources épinglées dont il est
  construit (`icd::stamp_text`) : un ICD d'une autre version ne va plus sur le disque, et les scénarios
  `requires = icd` sont sautés jusqu'au prochain `icd-build`.
- **La version suit les besoins.** Mesa change quand une application de référence a besoin de ce qu'une version plus
  récente apporte (une fonction de llvmpipe, une correction), par le plus petit pas qui passe les vérifications
  d'`icd-build` et les scénarios `requires = icd` ; pas avec la mise à jour de ReactOS épinglé.

**Conséquences.**
- ✅ llvmpipe filtre de façon anisotrope, et Mark V ne lit plus un maximum de 0 : ni « anisotropic filtering locked
  by driver », ni le débordement de pile de son rappel, et `quake-timedemo` va jusqu'à « Playing demo from
  demo1.dem ».
- ⚠️ Le débit de `d3d9-fps` comparé à 20.3.5 n'est pas tranché : trois paires alternées avec WHPX, sur un hôte
  chargé (2026-12-11), où le bruit domine ; ce que Present ajoute à une trame varie davantage (7 à 76 ms contre 2
  à 10). À mesurer sur un hôte au repos.
- ⚠️ Le `timedemo` de Mark V n'a pas fini en 30 minutes sur un hôte chargé : le plancher de `quake-timedemo` (le
  débordement de pile) ne tient plus. Mesuré ensuite (2026-12-11) : le moteur joue la démo à une image par seconde
  environ, llvmpipe dessinant dans le thread de wined3d sur le seul processeur de Mino ; le scénario a un plancher à
  ce blocage (`compat/m8-direct3d.md`, « Quake sous Mesa 21.3.9 »).
- ❌ Une correction de plus sur l'arbre de Mesa, du code de Mesa 20.3.5 qu'on maintient : la version suivante qui
  changera ses threads C11 demandera de la refaire. Elle s'ajoute aux correctifs de la recette (17 remplacements dans
  `icd::PATCHES`), que chaque montée de Mesa revoit : un remplacement qui ne trouve plus son texte arrête
  `icd-build`, mais un sens qui a changé ne se voit qu'à l'essai.
- ❌ Les attentes bornées de Mesa (`lp_fence_timedwait`, `util_queue_fence_wait_timeout`) rendent tout de suite sans
  `timespec_get`, comme Mesa 21.3 sous MinGW ; l'émulation de 20.3.5 attendait, elle, l'heure absolue prise pour
  une durée.
- ⚠️ Un checkout dont l'ICD est construit de Mesa 20.3.5 saute les scénarios `requires = icd` jusqu'à son
  `cargo xtask icd-build` (Mesa en 51 minutes sur un hôte chargé, LLVM une fois de plus s'il avait été construit par
  une jonction).

**Alternatives écartées.**
- *Mark V corrigé pour borner le maximum à 1* : le mainteneur ne l'a pas choisi ; il corrige un jeu, pas la pile, et
  un autre jeu qui lit MaxAnisotropy = 0 bute pareil.
- *Une version plus récente que 21.3* : un plus grand pas sans besoin de plus ; ses threads C11 sont réécrits
  (non essayé).
- *21.3.0* : les mêmes fonctions, sans les corrections de la série.
- *Les variables de condition de Vista écrites dans `xtask/icd-src/xpcompat.c`* : les en-têtes de MinGW cachent le
  type sous `_WIN32_WINNT` 0x0501, et ce serait du code à nous ; l'émulation de Mesa 20.3.5 tournait déjà dans l'ICD.
- *Les exports de `kernel32_vista.dll` de ReactOS* : une DLL qu'XP n'a pas, alors que l'ICD est construit pour son
  chargeur.
- *wined3d corrigé pour donner au moins 1* : un binaire épinglé modifié (frontière de l'ADR-002).

**À valider.** Vu le 2026-12-11 : `cargo xtask icd-build` construit Mesa 21.3.9 et `icd::check` passe
(sous-système 5.1, 284 imports trouvés, un modèle de TLS de 4 octets) ; `d3d9-triangle` passe (AMD et Intel),
`d3d9-fps` aussi, avec WHPX ; Mark V passe la boucle de l'anisotropie et joue la démo, à une image par seconde
environ. Reste : le débit de `d3d9-fps` sur un hôte au repos.

---

## ADR-028 — Horloge : une résolution d'une milliseconde, une interruption seulement quand il le faut, le quantum compté en ticks de 10 ms

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« I accept it »), après une mission entière de *Ghost Recon*
jouée avec elle. Proposée le 2026-12-09, précisée le 2026-12-23. L'horloge interrompait d'abord toutes les millisecondes ;
elle n'interrompt plus que quand il le faut.

**Contexte.** Les jeux de l'époque appellent timeBeginPeriod(1). Ils attendent ensuite qu'un Sleep(1), une attente
d'une milliseconde et une minuterie multimédia périodique d'une milliseconde durent à peu près une milliseconde
(*Ghost Recon*, le jeu du M8 : [`compat/ghost-recon.md`](compat/ghost-recon.md)). Sous XP, timeBeginPeriod passe
par NtSetTimerResolution, qui raccourcit la période de l'horloge tant qu'un processus la demande. Le `winmm` de
ReactOS épinglé est celui de Wine, et il n'appelle pas le noyau (vu le 2026-12-09 en le désassemblant :
[`compat/m8-timers.md`](compat/m8-timers.md)) :
- son timeBeginPeriod de 5 ms ou moins fait seulement lire le compteur de performance à timeGetTime ;
- ses minuteries multimédias sont un thread qui attend la suivante par WaitForSingleObject.

Dans l'espace utilisateur épinglé, seuls `ntdll` et le noyau nomment NtSetTimerResolution.

Mino interrompait toutes les 10 ms : Sleep(1) en durait autant, et une minuterie d'une milliseconde rattrapait ses
rappels par salves. Du 2026-12-09 au 2026-12-23, il a interrompu toutes les millisecondes, même au repos. Mesuré le
2026-12-23 avec *Ghost Recon* sous VirtualBox à travers Hyper-V (un processeur) :
- pendant le jeu, VirtualBox ne livrait que 780 interruptions par seconde ; son horloge virtuelle prenait 28 s de
  retard en 97 s, et la carte HD Audio jouait à 78 % de sa vitesse ;
- avec un noyau à 10 ms, la carte jouait à 97 à 101 %, et le retard restait sous 0,6 s.

**Décision.**
- **Une interruption à la fois.** Le minuteur de l'APIC est en mode *one-shot*. À chaque interruption, le processeur
  de démarrage arme la suivante (`hal::timer::arm_clock`, `hal::clock`) : au prochain tick de 10 ms, ou avant pour
  la première échéance de la roue de Ke (`ke::timer::TimerTable::next_due`), à son instant exact.
- **Une milliseconde au moins entre deux cibles.** L'écart se compte de cible à cible, pas depuis l'interruption, qui
  arrive toujours un peu tard. L'horloge ne demande donc jamais plus de 1 000 interruptions par seconde, quels que
  soient les threads qui attendent, et un timer expire au plus une milliseconde après son échéance, jamais avant. Une
  minuterie périodique d'une milliseconde ne dérive pas.
- **Le réarmement.** Un timer inséré avec une échéance plus proche que la cible fait réarmer l'horloge
  (`hal::timer::timer_due`). Seul le processeur de démarrage fait avancer le temps (ADR-029) : un autre processeur le
  lui demande par une IPI. Le DPC d'expiration le demande aussi, pour les timers périodiques qu'il réarme.
- **Les échéances partent de l'heure du TSC** (`hal::timer::precise_time`), pas de la dernière interruption, qui a
  jusqu'à 10 ms.
- **L'heure visible reste celle de la dernière interruption** : GetTickCount, `KUSER_SHARED_DATA`,
  NtQuerySystemTime, et timeGetTime avant timeBeginPeriod. Au repos, elle avance par pas de 10 ms, comme sous XP. Une
  attente ne paraît jamais plus courte que demandé : l'interruption qui la finit met d'abord l'heure à jour.
  QueryPerformanceCounter, et timeGetTime après timeBeginPeriod, lisent le TSC.
- **Le quantum, les boosts et la famine restent comptés en ticks de 10 ms** (`hal::timer::TICK_INTERVAL_MS`). NT
  compte de même le quantum en périodes de KeMaximumIncrement, quelle que soit la résolution. `hal::timer::tick` rend
  le nombre de frontières de 10 ms que l'interruption a passées, et `ke::clock::ki_clock_interrupt` les impute.
- **Les autres processeurs** n'interrompent qu'à chaque tick de 10 ms, pour le quantum de leur thread.
- NtQueryTimerResolution rend la plus grossière (15 ms), la plus fine (1 ms) et la courante, 1 ms : c'est la
  résolution des timers. NtSetTimerResolution rend la courante et garde l'état du processus
  (`STATUS_TIMER_RESOLUTION_NOT_SET`, ce que vérifient les apitests), sans rien changer. Le timeBeginPeriod de
  l'ancien chargeur ne change plus rien non plus.
- **Sans fréquence du TSC** (ni le PIT ni CPUID ne l'ont donnée), l'horloge reste périodique, à une milliseconde.

**Un programme qui dort vraiment une milliseconde en boucle** demande encore près de 1 000 interruptions par seconde.
Il n'y a pas de repli, pour deux raisons :
- chaque attente part de l'heure où la précédente a fini. Un hôte lent en livre moins, sans dette à rattraper ;
- compter les interruptions livrées contre celles demandées se tromperait sous TCG, où un hôte chargé les livre en
  retard ou fusionnées.

Un tel programme peut encore ralentir l'horloge de VirtualBox. *Ghost Recon*, lui, en demande moins : 231 à 668 par
seconde en mission, le son compris (mesuré le 2026-12-23 sous VirtualBox).

**Conséquences.**
- ✅ Au repos, 100 interruptions par seconde au lieu de 1 000 : 31 en 300 ms dans `smoke`, 30 à 33 par processeur
  dans `smp-boot`.
- ✅ Les attentes sont plus justes qu'à 1 000 interruptions par seconde : l'horloge vise l'échéance, pas la période
  suivante. En CI, sous TCG, Sleep(1) dure 1,16 à 1,17 ms en moyenne (1,8 ms avant, sur un autre hôte), jamais moins
  d'une milliseconde ; la minuterie d'une milliseconde rappelle 1 001 à 1 002 fois en une seconde, sans écart de plus
  de 5 ms.
- ✅ VirtualBox suit : le 2026-12-23, le mainteneur a joué une mission de *Ghost Recon* avec un son normal, la carte à
  100 % de sa vitesse et sans retard de l'horloge virtuelle (780 interruptions par seconde, 78 % et 0,2 s de retard
  par seconde avant). C'est une seule mission, de cinq minutes environ.
- ✅ Le binaire de Wine reste tel quel (ADR-002), et rien ne dépend de ce qu'un programme demande. Le quantum ne
  change pas : 20 ms.
- ❌ Un timer inséré coûte parfois une écriture de plus à l'APIC, ou une IPI depuis un autre processeur (environ
  250 µs si le processeur de démarrage est arrêté, sous WHPX).
- ❌ L'horloge s'arrête si une interruption n'arme pas la suivante. Un seul chemin l'arme, dans l'ISR, sans condition
  et sans verrou.
- ⚠️ Le code du noyau qui lit `interrupt_time` lit une heure de 10 ms au plus. Une échéance ou un délai se calcule
  avec `precise_time`.
- ⚠️ L'APIC et le TSC sont calibrés chacun de leur côté. Le compte armé a 0,2 % de marge : sans elle, l'interruption
  pourrait venir juste avant sa cible, et il en faudrait deux.
- ⚠️ La précision dépend de l'hôte. Un QEMU que Windows 11 bride (sans `xtask`, qui l'en dispense :
  `xtask/src/timer_resolution.rs`) livre une interruption toutes les 15,6 ms au mieux. L'heure reste juste (ADR-026),
  mais Sleep(1) dure alors autant.

**Alternatives écartées.**
- *Une interruption par milliseconde, tout le temps* : la première version de cette ADR. VirtualBox ne la suit pas.
- *10 ms, et 1 ms quand un programme le demande* (NtSetTimerResolution réel, appelé par `winmm`) : c'est le
  comportement d'XP, mais il faudrait changer le binaire de Wine. Un jeu qui le demande ramènerait les 1 000
  interruptions par seconde pour tout le système. Les jeux qui ne demandent rien resteraient à 10 ms.
- *Monter la résolution au chargement de `winmm`* : une heuristique, que rien dans l'interface de ReactOS ne
  justifie, et le même coût.
- *Armer pour la fin de la milliseconde de l'échéance* : une roue plus simple à lire, mais une boucle de Sleep(1)
  durerait 2 ms par tour.
- *Le mode TSC-deadline de l'APIC* : plus direct, mais QEMU ne l'offre pas sous TCG.
- *Ne plus interrompre du tout au repos* : le quantum, l'heure visible et la famine comptent sur le tick. À 100
  interruptions par seconde, l'hôte suit.
- *Compter le quantum par interruption* : à une interruption par milliseconde, un quantum de 2 ms (62 commutations en
  200 ms mesurées au lieu de 10).

**À valider.**
- `smoke` et `smp-boot` : au plus 250 interruptions par seconde et par processeur au repos ; des attentes d'une
  milliseconde jamais trop courtes, de 5 ms au plus (médiane), sur le processeur de démarrage et sur un autre ; un
  timer périodique d'une milliseconde.
- `timer-resolution` (AMD et Intel) : Sleep(1) et une attente d'une milliseconde de moins de 3 ms en moyenne ; une
  minuterie multimédia d'une milliseconde qui rappelle au moins 500 fois en une seconde, avec au plus 25 écarts de
  plus de 5 ms.
- *Ghost Recon* sous VirtualBox : la carte son à sa vitesse et l'horloge virtuelle sans retard. Fait le 2026-12-23
  sur une mission ([les mesures](compat/m8-timers.md#lhorloge-à-la-demande-2026-12-23)).
- Reste à mesurer : WHPX.

---

## ADR-029 — SMP au M8 : les processeurs de la MADT démarrés par INIT-SIPI-SIPI, files prêtes communes sous le verrou dispatcher global

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« j'accepte les ADR 026, 027, 029 et 031 »). Proposée le
2026-12-12, le jour où il a avancé le SMP du M10 au M8. Ce qui reste à mesurer est plus bas (« À valider »). Elle
remplace l'[ADR-015](#adr-015--un-seul-cpu-dabord-mais-conçu-pour-le-smp).

**Contexte.** L'ADR-015 (acceptée) a fait un noyau monoprocesseur conçu pour le SMP : un KPCR et un KPRCB par CPU
atteints par GS (`hal::pcr`, `ke::prcb`), une file de DPC et un ordonnancement par CPU, l'IRQL dans CR8 de chaque
CPU, des verrous tournants vrais entre CPU (`KSpinLock`, `IrqLock`, le verrou dispatcher). Elle renvoyait au M10 le
démarrage des processeurs secondaires (AP), les IPI et le *TLB shootdown*.

Le second critère du M8 demande 20 images par seconde à un jeu Direct3D en 800×600, avec WHPX, sur 4 cœurs de
l'hôte. Le jeu de référence (Quake : LibreQuake sous Mark V en Direct3D 8, par wined3d et l'ICD Mesa 21.3.9 de
l'ADR-027) en fait de 1 à 1,85 (2026-12-11/12, [`compat/m8-direct3d.md`](compat/m8-direct3d.md)). Le thread de
wined3d y prend 83 % du processeur, dont 28 % dans le code que llvmpipe génère. llvmpipe compte ses threads de
rastérisation par GetSystemInfo (`dwNumberOfProcessors`, `util_cpu_detect` de Mesa) : aucun sur un seul processeur,
un par processeur sinon (16 au plus). Mino n'annonçant qu'un processeur, toute la rastérisation se fait dans le thread
de wined3d. Les autres pistes (les fautes de pages à zéro, le tas de `ntdll`) promettent au mieux 25 %. Le
2026-12-12, le mainteneur a avancé le SMP au M8.

Ce qui manque à l'état de l'ADR-015 :
- une seule GDT et un seul TSS (`hal::gdt`), dont le descripteur du TEB ;
- une commutation qui relâche le verrou dispatcher avant de changer de pile (`ke::sched::switch_to`), ce qui n'est
  juste que sur un CPU ;
- une horloge qui fait tout sur un CPU (`hal::timer`, `ke::clock`) ;
- un processeur annoncé partout (SystemBasicInformation, le PEB, les affinités de ProcessBasicInformation et de
  ThreadBasicInformation, `HARDWARE\DESCRIPTION\System\CentralProcessor`) ;
- des états globaux que seul l'IRQL protège peut-être encore : un audit les trouvera.

Mm garde déjà la mémoire sous 1 Mio hors de la base PFN pour le trampoline des AP (`mm::init`).

**Décision.**
- **Les processeurs.** Ceux que la MADT d'ACPI (table `APIC`) donne actifs : entrées Local APIC et Local x2APIC
  avec le drapeau Enabled. 32 au plus : l'affinité d'un processus i386 tient sur 32 bits, la limite d'XP en x86. Le
  BSP est le processeur 0, les AP suivent l'ordre de la MADT. Sans MADT, un seul processeur. Le nombre est fixé au
  démarrage : pas d'ajout à chaud.
- **Le démarrage des AP** (`hal::smp`), à la fin de la phase 1, avant le premier processus :
  - une page sous 1 Mio reçoit le trampoline ; trois autres, ses tables de pages temporaires (l'identité des 2
    premiers Mio, la moitié haute copiée de la PML4 du système). Mm les retire de ses listes libres pour toujours ;
  - INIT, puis deux SIPI, selon la procédure du manuel d'Intel (vol. 3, initialisation multiprocesseur) ;
  - l'AP passe du mode réel au mode long, saute dans la moitié haute du noyau, charge la PML4 du système, puis CR0,
    CR4 et EFER copiés du BSP ;
  - les AP démarrent un à un. Un AP qui ne répond pas dans le délai est journalisé et ignoré.
- **Par CPU.**
  - KPCR et KPRCB : statiques pour le BSP, pris dans le pool non paginé pour les AP, jamais rendus.
  - Une GDT et un TSS par CPU, au même plan de sélecteurs : RSP0, pile de double faute, descripteur du TEB du thread
    courant. La même IDT pour tous.
  - Les MSR de SYSENTER, de GS et le PAT de chaque CPU.
  - L'APIC local de chaque CPU, en x2APIC si le BSP y est.
  - Un thread idle par CPU : le code de démarrage de l'AP le devient.
- **L'ordonnancement.**
  - Le verrou dispatcher reste global (ADR-005) ; des verrous par objet, seulement si une mesure l'exige.
  - Un thread qui quitte un CPU est marqué occupé (le SwapBusy de NT) jusqu'à ce que son contexte soit sauvé.
    Un CPU qui va le reprendre attend que la marque tombe, et Ke ne le libère pas avant. Le verrou dispatcher se
    relâche toujours avant la commutation.
  - Les files de threads prêts sont communes à tous les processeurs, comme celles d'XP (*Windows Internals* : les
    files par processeur sont venues avec Server 2003). Les threads prêts les plus prioritaires s'exécutent, dans
    la limite de leurs affinités.
  - Un thread qui devient prêt réveille un CPU idle de son affinité, de préférence son dernier processeur. Sinon, il
    préempte le CPU de son affinité dont le thread est le moins prioritaire, s'il l'est moins que lui.
  - Chaque CPU a son thread courant, son thread idle et le décompte du quantum de son thread.
  - Chaque thread a un masque d'affinité, celui de son processus par défaut. Un CPU ne prend que les threads dont le
    masque le contient.
- **Les IPI** (`hal::ipi`). Un vecteur au niveau IPI, la classe de priorité 14 de l'APIC (les vecteurs 0xE0 à
  0xEF ; pas le vecteur 14, l'exception #PF), porte des demandes par CPU, des bits dans le KPCR comme le
  RequestSummary de NT :
  - DISPATCH : examiner une commutation, vider les DPC ;
  - APC : livrer les APC noyau du thread courant ;
  - TLB : appliquer un paquet de shootdown.

  Avant l'écran STOP, une IPI (FREEZE) arrête les autres CPU (`hal::ipi::freeze_others`), qui la servent aussi en
  attendant un verrou interruptions masquées. Un CPU figé interruptions masquées hors d'une telle attente ne
  l'entend pas ; un NMI l'arrêterait, mais le NMI sert déjà au relevé des threads (`ke::report`).
- **Le TLB shootdown** (Mm).
  - Changer une entrée présente (démapper, changer une protection, décommiter, copier sur écriture, rendre une
    table de pages) invalide l'entrée sur ce CPU, puis sur les autres CPU où l'espace d'adresses est actif. Mm
    attend leur accusé avant de rendre les pages. Un CPU qui ne répond pas dans le délai (deux secondes) arrête
    le système par un STOP : rendre une page qu'il tiendrait encore dans son TLB corromprait la mémoire sans
    signe.
  - Le masque des CPU actifs de chaque espace est tenu à la commutation. Pour la moitié haute du noyau, ce sont
    tous les CPU.
  - Une entrée qui passe de non présente à présente ne demande rien.
  - Un shootdown se fait à DISPATCH_LEVEL au plus, interruptions actives, jamais sous un `IrqLock`. En attendant ses
    accusés, un CPU traite les IPI qu'il reçoit. Un `KSpinLock` sérialise les shootdowns.
- **L'horloge.** Chaque CPU programme son minuteur de l'APIC, avec l'étalonnage du BSP : le BSP pour la prochaine
  échéance, les autres pour le prochain tick de 10 ms (ADR-028). Seul le BSP avance le temps d'interruption (ADR-026),
  écrit `KUSER_SHARED_DATA` et expire les timers ; un autre CPU lui demande par une IPI de réarmer son horloge pour un
  timer plus proche. Le BSP tire ses ticks de 10 ms du temps d'interruption, les autres de l'heure du TSC ; chacun
  les impute au quantum de son thread.
- **Ce que voient les programmes.**
  - Le nombre de processeurs : SystemBasicInformation (NumberOfProcessors, ActiveProcessorsAffinityMask), le PEB,
    la variable NUMBER_OF_PROCESSORS, une clé `CentralProcessor\n` par CPU.
  - SystemProcessorPerformanceInformation : une entrée par CPU.
  - Les affinités de ProcessBasicInformation et de ThreadBasicInformation. NtSetInformationThread(ThreadAffinityMask)
    et NtSetInformationProcess(ProcessAffinityMask) s'appliquent. ThreadIdealProcessor est accepté, comme une
    préférence.
  - La `KUSER_SHARED_DATA` d'XP n'a pas de compte de processeurs (ActiveProcessorCount est de Vista) : elle ne
    change pas (ADR-003).
- **Les tests.** `smp = N` dans un scénario donne `-smp N` à QEMU, sous TCG comme avec WHPX ; `--smp N` fait de
  même pour `cargo xtask run`, et pour les scénarios de `cargo xtask test` qui n'en demandent pas. Sans eux, un seul
  CPU. La clé `cpus` d'un scénario nomme déjà des modèles de CPU (`default`, `intel`). Les scénarios existants
  passent avec 1, puis 2 et 4 CPU au fur et à mesure.

**Conséquences.**
- ✅ llvmpipe a des threads de rastérisation, un par CPU annoncé. Le second critère du M8 redevient à portée.
- ✅ Le KPCR, le KPRCB, les DPC par CPU et les verrous de l'ADR-015 servent tels quels.
- ✅ Des files communes gardent la règle d'XP : un thread prêt plus prioritaire qu'un thread qui s'exécute ne reste
  pas en file. Pas de vol de threads ni d'équilibrage entre files.
- ❌ Tout état global que seul l'IRQL ou le masquage des interruptions protégeait doit recevoir un verrou. Un bogue de
  concurrence que le monoprocesseur cachait peut apparaître n'importe où.
- ❌ Un shootdown coûte des IPI, et une sortie vers l'hôte par IPI avec WHPX. Dans Quake, le tas de `ntdll`
  décommite environ 800 fois par seconde : la mesure dira ce qu'ils coûtent.
- ❌ Le verrou dispatcher global se dispute entre 4 CPU.
- ⚠️ Un thread d'affinité restreinte oblige à parcourir une file pour le trouver : rare, à surveiller.
- ⚠️ Le passage direct du mode réel au mode long est permis par les processeurs d'Intel et d'AMD. Un hyperviseur qui
  le refuserait demanderait une étape en mode protégé dans le trampoline.
- ⚠️ Le relevé des threads par NMI (`nmi`) arrive à tous les CPU : un seul l'écrit.
- ⚠️ Les scénarios restent à 1 CPU par défaut, à rebours d'un PC : à rouvrir une fois la suite passée avec 4 CPU.

**Alternatives écartées.**
- *Des files prêtes par CPU (ADR-015, comme Server 2003)* : sous un verrou global, elles n'apportent rien, et
  demandent de voler des threads et d'équilibrer les files pour que les plus prioritaires s'exécutent. À reprendre
  avec des verrous par processeur.
- *Un verrou par objet ou par processeur dès maintenant* : l'ADR-005 l'attend d'une mesure.
- *Garder le verrou dispatcher pendant la commutation, relâché par le thread repris* : il faudrait le relâcher à
  chaque point d'entrée d'un thread neuf (idle, threads noyau et utilisateur), et la sauvegarde de la FPU et le
  chargement de CR3 se feraient sous le verrou global.
- *L'horloge du seul BSP, le quantum des autres CPU par IPI* : une IPI par tick et par CPU, et la latence du
  BSP devient celle de tous.
- *Démarrer les AP par le protocole MP Services de l'UEFI* : ils tourneraient dans le contexte du firmware, que le
  chargeur devrait garder vivant après ExitBootServices. INIT-SIPI-SIPI marche partout.
- *Vider toute la TLB à chaque commutation au lieu des shootdowns* : faux dès que deux threads d'un même processus
  tournent sur deux CPU.
- *Rester monoprocesseur et optimiser les fautes de pages* : 25 % au mieux, loin de 20 images par seconde.

**À valider.**
- `smp-boot` : les N CPU démarrent, chacun avec son KPCR, sa GDT et son TSS, et leur horloge bat.
- `smp-threads` : N threads de calcul tournent en même temps ; leurs intervalles de TSC se recouvrent.
- `tlb-shootdown` : une page démappée par un CPU fait fauter l'autre.
- Les scénarios existants avec 1 CPU, puis 2 et 4.
- `quake-timedemo` et `d3d9-fps` à 4 CPU avec WHPX : le débit, écrit dans
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md).

---

## ADR-030 — Son : le noyau sert à `mmixer` un sous-ensemble de *kernel streaming*

**Statut.** Acceptée par le mainteneur le 2026-12-12 (« A, kernel streaming »), parmi les trois options préparées le
même jour : un sous-ensemble de *kernel streaming* (A), l'interface des pilotes de son de NT4 (B), un pilote de
`winmm` propre à Mino (C). C reste le repli si le service PlugPlay coûte trop (plus bas).

**Contexte.** Le M8 demande le son : un pilote HDA, et l'interface par laquelle l'espace utilisateur épinglé le
joint (ADR-002). Les jeux de l'époque jouent par DirectSound ou par `waveOut`. Les faits qui suivent viennent des
sources de ReactOS 0.4.16, lues comme spécification le 2026-12-12 ; leur détail, avec chaque requête, est dans
[`compat/m8-son.md`](compat/m8-son.md). Le code noyau de ReactOS (`ks`, `portcls`, `sysaudio`, `kmixer`,
`wdmaud.sys`) n'a pas été lu.
- `winmm` charge les pilotes nommés par les valeurs `wave`, `mixer`… de `Drivers32`. La ruche SOFTWARE épinglée n'a
  pas de valeur `wave` : aujourd'hui, aucun pilote de son ne se charge.
- `wdmaud.drv` est compilé avec `USE_MMIXER_LIB`. Il n'ouvre pas `\\.\wdmaud` : sa bibliothèque `mmixer`, en mode
  utilisateur, parle directement aux filtres de *kernel streaming* (KS). Le chemin d'XP (`wdmaud.sys`, `sysaudio`,
  `kmixer`) n'est pas emprunté.
  - Elle trouve les filtres par SetupDiGetClassDevs(`KSCATEGORY_AUDIO`) : les clés `DeviceClasses` et `Enum` du
    registre, et le service PlugPlay (`umpnpmgr`, dans `svchost -k DcomLaunch`), que `setupapi` interroge par RPC
    pour chaque instance. Un refus fait échouer le chargement de `wdmaud.drv`.
  - Elle interroge chaque filtre par une douzaine de propriétés (pins, topologie, nœuds de volume et de sourdine).
  - Elle ouvre un flux par KsCreatePin : un NtCreateFile relatif au filtre, dont le nom porte `KSPIN_CONNECT` et le
    format en binaire.
  - Elle écrit les données par IOCTL_KS_WRITE_STREAM, asynchrone, achevé par un APC. L'état, la position et le
    reset sont trois autres requêtes au pin.
- `dsound` est celui de Wine d'avant `mmdevapi`. Sans interface matérielle (DRV_QUERYDSOUNDIFACE, une extension
  de Wine que `wdmaud.drv` ignore), il mélange lui-même et joue par `waveOut` (fragments de 11,6 ms, minuterie de
  10 ms). DirectSound ne demande donc au noyau rien de plus que `waveOut`.
- Les binaires épinglés ont aussi `sndblst.dll`, qui parle l'interface des pilotes de son de NT4
  (`\Device\WaveOut0`, IOCTL_WAVE_*). Il n'a ni pause, ni reprise, ni position, ni mixer, et ses périphériques
  s'appellent « ROS Sound Blaster ». `mmdrv.dll`, l'autre pilote NT4, ne fixe jamais le format.
- Mino n'a ni répartition de NtDeviceIoControlFile vers un périphérique, ni IOCTL asynchrone, ni PnP (clés `Enum`,
  interfaces de périphériques). NPFS sait déjà achever une demande asynchrone. Que le service PlugPlay tourne sous
  Mino n'est pas vérifié.
- QEMU (11.1 sur l'hôte) émule un contrôleur HDA (`intel-hda`) et ses codecs (`hda-output`…), et écrit le son
  produit dans un fichier WAV (`-audiodev wav`). Un scénario peut donc vérifier ce qui sort.

**Décision.** Le noyau sert les requêtes de *kernel streaming* que `mmixer` fait, et l'espace utilisateur épinglé
(`winmm`, `wdmaud.drv`, `mmixer`, `dsound`, `sndvol32`) reste tel quel.
- `drivers/audio/hda` (PCI, CORB et RIRB, le codec, un flux de sortie) présente un filtre KS : un pin de rendu (PCM,
  les formats du codec), un pin de pont, et les nœuds DAC, volume et sourdine, topologie comprise sur le même
  filtre.
- Io répartit NtDeviceIoControlFile vers le périphérique du fichier, et achève une demande comme NPFS (bloc d'état,
  événement, APC, port de complétion).
- Le noyau enregistre les interfaces de ses périphériques comme IoRegisterDeviceInterface et
  IoSetDeviceInterfaceState : les clés `Enum` et `DeviceClasses`, `Linked`, le lien dans `\GLOBAL??`.
- `mino.inf` pose `wave` et `mixer` = `wdmaud.drv` dans `Drivers32`.
- Le premier pas, avant le pilote HDA, vérifie le service PlugPlay : une interface `KSCATEGORY_AUDIO` enregistrée
  par le noyau, rendue par SetupDiGetClassDevs, et `mmixer` qui compte une sortie (waveOutGetNumDevs rend 1). Si
  PlugPlay ne peut pas répondre à un coût raisonnable, le mainteneur reprend la question avec C.

**Conséquences.**
- ✅ C'est la frontière de l'ADR-002 : le noyau sert les requêtes que l'espace utilisateur épinglé fait déjà. Rien n'y
  change, hors des valeurs `wave` et `mixer` de `Drivers32`, que la couche Mino des ruches pose (ADR-023).
- ✅ `waveOut` complet (position, pause, reset), l'API du mixer et le volume ; DirectSound par `waveOut`.
- ✅ Le sous-ensemble est borné : `mmixer` est le seul client des filtres, et toutes ses requêtes sont connues
  ([`compat/m8-son.md`](compat/m8-son.md#ce-que-mmixer-demande-à-un-filtre)). Il n'y a ni `sysaudio`, ni `kmixer`, ni
  graphe de filtres.
- ✅ Ce que Io y gagne (IOCTL répartis et asynchrones, interfaces de périphériques) servira encore : `setupapi`
  énumère de même les périphériques HID et réseau (M9).
- ❌ Le plus de noyau des trois options : les objets KS (un filtre, des pins créés par un nom binaire), les
  propriétés que `mmixer` demande, le flux achevé par APC, les interfaces de périphériques.
- ❌ Le service PlugPlay (`umpnpmgr`, dans `svchost -k DcomLaunch`) doit tourner et répondre à `setupapi` ; ce
  n'était pas vérifié le 2026-12-12.
- ⚠️ Plusieurs programmes qui jouent ensemble : un pin n'a qu'un flux. Le filtre offre plusieurs instances de son pin
  et les mélange (le rôle de `kmixer` sous XP), ou n'en offre qu'une ; un jeu seul n'en demande qu'une, `dsound`
  mélangeant ses propres tampons. À décider avec le pilote.
- ⚠️ Les formats : le pilote annonce ce que le codec prend. Un programme qui ouvre le *wave mapper* (`WAVE_MAPPER`,
  ou `WAVE_MAPPED` comme `dsound`) peut passer par une conversion d'ACM ; qu'elle se fasse quand la création du pin
  échoue reste à vérifier. Un `waveOut` direct dans un format que le codec ne prend pas échoue, sauf si le pilote
  convertit lui-même (8 bits, mono).

**Alternatives écartées.**
- *B, l'interface des pilotes de son de NT4* (`\Device\WaveOut0`, IOCTL_WAVE_*), servie à `sndblst.dll` : le noyau le
  plus court, mais waveOutPause, waveOutRestart et waveOutGetPosition y échouent, sans mixer ni volume, et le son se
  présente comme « ROS Sound Blaster ». `dsound` met son tampon primaire en pause par waveOutPause, et des
  programmes se règlent sur waveOutGetPosition.
- *C, un pilote de `winmm` propre à Mino* (`minoaud.drv`, en C sous MinGW comme `minoinit`), sur une interface
  privée du noyau : un noyau court et un `waveOut` complet, mais un composant de l'espace utilisateur à tenir hors de
  ReactOS (un écart à l'ADR-002 plus grand que `minoinit`), sans retirer au noyau l'achèvement asynchrone des IOCTL,
  et l'API du mixer (mixerGetLineInfo…, `sndvol32`) à refaire. C'est le repli.
- *Le chemin d'XP* (`wdmaud.sys`, `sysaudio`, `kmixer` écrits en Rust) : le `wdmaud.drv` épinglé ne l'emprunte pas.
- *Les pilotes de ReactOS* (`portcls.sys`, `ks.sys`, `hdaudbus.sys`) : l'ADR-008 exclut le chargement de pilotes
  binaires, et le code noyau de ReactOS ne se porte pas tant que l'ADR-007 n'est pas tranchée.
- *`mmdrv.dll`* : il ne fixe jamais le format, et la pause, le reset et la position y sont à faire.

**À valider.** Le premier pas : l'interface rendue par SetupDiGetClassDevs, et waveOutGetNumDevs à 1. Puis deux
scénarios dont QEMU écrit le son dans un fichier WAV : une sinusoïde jouée par `waveOut`, puis par un tampon
secondaire de DirectSound. Le banc vérifie la fréquence et la durée dans le WAV, et une mutation (un flux muet, ou à
une autre fréquence) le fait échouer.

---

## ADR-031 — win32k sur plusieurs processeurs : un verrou global de USER, les threads GUI libres

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« j'accepte les ADR 026, 027, 029 et 031 »). Proposée le
2026-12-22. Ce qui reste à mesurer est plus bas (« À valider »). Elle précise l'[ADR-029](#adr-029--smp-au-m8--les-processeurs-de-la-madt-démarrés-par-init-sipi-sipi-files-prêtes-communes-sous-le-verrou-dispatcher-global)
(acceptée le même jour), qui gardait les threads GUI sur le processeur de démarrage.

**Contexte.** Avec l'ADR-029, un thread converti en thread GUI reste sur le processeur de démarrage
(`ke::sched::pin_current_thread`) : win32k a été écrit pour un seul processeur. Or le `DllMain` de l'ICD Mesa
(ADR-027) pose un crochet WH_CALLWNDPROC sur chaque thread qui démarre (`stw_tls_data_create`), et ce premier appel à
win32k en fait un thread GUI. Les threads de rastérisation de llvmpipe restent donc sur le processeur 0, les AP
s'arrêtent, et Quake fait 2,2 à 2,3 images par seconde à 4 CPU comme à 1 (2026-12-18,
[`compat/m8-smp.md`](compat/m8-smp.md#étape-7--les-mesures-à-quatre-processeurs)). Un correctif de l'ICD ne ferait que
contourner une limite de Mino (règle 9).

Ce que veut dire « écrit pour un seul processeur ». Le noyau se préempte à PASSIVE_LEVEL : des threads GUI
s'entrelacent déjà dans win32k à chaque préemption. L'état partagé de win32k est sous des `KSpinLock`, de vrais verrous
tournants entre processeurs. Un seul processeur donne encore deux garanties :
- deux threads ne s'exécutent jamais dans win32k au même instant ; une suite d'opérations sous des verrous distincts
  n'est coupée que par une préemption, rare ;
- une inversion d'ordre entre deux `KSpinLock` n'interbloque jamais : le détenteur garde DISPATCH_LEVEL jusqu'à la
  libération.

Les entrées dans win32k (relevées le 2026-12-22) :
1. **Les services de la table de win32k** : un seul passage, `sys::dispatch`. Il fait la conversion
   (PsConvertToGuiThread), vide le lot de GDI du TEB, puis appelle le handler.
2. **Les rappels en mode utilisateur** (`ps::callback::user_mode_callback`, appelé depuis `win32k::callback` et
   `win32k::hook`) : au milieu d'un service, le thread exécute du code utilisateur, puis NtCallbackReturn le ramène
   dans win32k. Ps vide le lot de GDI après le rappel (`gdi::batch::flush`, par un crochet).
3. **Les rappels de fin de thread et de processus** (`ps::exit` : `win32k::destroy::thread_exit`, `process_exit`) :
   dans le thread qui se termine, ou dans celui qui termine un processus sans thread.
4. **Le thread d'entrée brute** (`ntoskrnl::input`), un thread noyau : clavier, souris, crochets de bas niveau
   (`sent::send_hook`), minuteries de win32k (`timer::expire`).
5. **Hors de ces chemins**, sur n'importe quel processeur depuis l'ADR-029 :
   - les services des atomes globaux de la table de ntoskrnl (NtAddAtom, NtFindAtom, NtDeleteAtom,
     NtQueryInformationAtom, sur `win32k::atom`) ;
   - la procédure *parse* du type `WindowStation` (`desktop::parse_station`) ;
   - le `Drop` des objets de win32k à leur dernière référence (fenêtres, classes, crochets, presse-papiers, tas de
     bureau ; le `ThreadInfo` d'un ETHREAD, le `ProcessInfo` d'un EPROCESS) : NtClose, le rundown des handles d'un
     processus (après son rappel de fin), le *reaper*.

   Chacun ne prend qu'un `KSpinLock` à la fois.
6. **Au démarrage**, le thread de démarrage, avant tout processus : polices, affichage, auto-tests.

win32k n'attend qu'en deux endroits : la file d'un thread (`queue::wait` : GetMessage, WaitMessage) et la réponse à
un message envoyé (`sent.rs` : SendMessage, `send_hook`, les diffusions). Il n'a ni DPC, ni APC, ni timer de Ke.

**Décision.**
- **Un verrou global de USER** (`win32k::user_lock`), comme UserEnterExclusive et UserLeave de ReactOS. C'est un
  `KGuardedMutex` exclusif, non récursif, qui retient son propriétaire (le TID de Ke). Le thread qui le tient est en
  région gardée.
- **Il est pris :**
  - par `sys::dispatch` pour tout service de la table de win32k, USER et GDI, de la conversion à la fin du handler ;
  - par les rappels de fin de thread et de processus ;
  - par le thread d'entrée brute, pour chaque passage des minuteries et chaque entrée du clavier ou de la souris ;
  - par le vidage des appels GDI en lot qui suit un rappel.
- **Il est rendu (`user_lock::leave_for`) :**
  - le temps d'un rappel en mode utilisateur ; le vidage du lot de GDI après le rappel le reprend ;
  - le temps des deux attentes de win32k.
- **Les entrées du point 5 ne le prennent pas.** Elles ne prennent qu'un verrou tournant à la fois, et rien ne les
  menait au processeur 0 jusqu'ici.
- **Les threads GUI vont partout.** `ke::sched::pin_current_thread` et la marque `pinned` disparaissent : Ke suit
  l'affinité de chaque thread d'un processus. Les threads noyau restent sur le processeur de démarrage (ADR-029).
- **Prendre le verrou deux fois dans un thread, ou le rendre sans le tenir, est un invariant violé** : écran STOP.
  Un rappel lancé sans rendre le verrou se voit ainsi dès qu'un lot de GDI le suit, car son vidage le reprend.

**Conséquences.**
- ✅ Les threads de llvmpipe, et tout thread qu'un crochet a converti, calculent sur tous les processeurs.
- ✅ Deux threads ne sont jamais dans win32k en même temps, hors des attentes et des rappels. C'est plus strict
  qu'un seul processeur, où une préemption les entrelace n'importe où. L'ordre des verrous tournants de win32k peut
  rester tel quel.
- ✅ Un thread qui tient le verrou ne se termine pas au milieu de win32k (région gardée) : sa fin vient à sa
  prochaine attente ou à son prochain rappel.
- ✅ Ke n'a plus rien de propre aux threads GUI.
- ❌ USER et GDI se sérialisent. Le StretchDIBits du thread de wined3d (1 à 5 ms en 800×600 avec WHPX) tient le
  verrou pendant que le PeekMessage du moteur attend. ReactOS laisse GDI hors du verrou de USER, avec un verrou par
  objet de GDI : à faire si une mesure montre l'attente.
- ❌ La région gardée retient tout APC noyau, spéciaux compris, d'un thread qui est dans win32k hors de ses
  attentes et de ses rappels. Les E/S faites sous le verrou sont synchrones et n'attendent pas d'APC : le fichier
  d'une disposition de clavier lu par NtUserLoadKeyboardLayoutEx (FAT), le registre en mémoire.
- ❌ Inversion de priorité : le thread d'entrée brute (LOW_REALTIME_PRIORITY + 3) attend un thread de priorité
  normale qui tient le verrou. Le `KGuardedMutex` n'hérite pas de priorité ; l'ERESOURCE de NT rehausse son
  propriétaire.
- ⚠️ Une attente ajoutée à win32k sans `leave_for` interbloque les autres threads GUI, sans écran STOP.
- ⚠️ Les entrées du point 5 s'exécutent en même temps que le détenteur du verrou, comme elles le faisaient déjà
  entre deux préemptions. Un nouveau chemin de ce genre qui imbrique deux verrous doit garder leur ordre.
- ⚠️ `user32` lit le tas du bureau et la section partagée sans verrou, depuis un autre processeur que celui où
  win32k les écrit, comme sous XP multiprocesseur.

**Alternatives écartées.**
- *Garder les threads GUI sur le processeur de démarrage (ADR-029)* : c'est le blocage mesuré.
- *Mener un thread au processeur de démarrage le temps de chaque entrée dans win32k* : la sémantique d'un seul
  processeur resterait exacte, mais Ke devrait changer d'affinité à chaque entrée. Chaque appel depuis un AP coûterait
  une migration : une IPI et deux commutations, ou bien l'attente du thread courant du processeur 0 jusqu'à la fin de
  son quantum s'il est de même priorité. Or les threads de wined3d et du moteur appellent win32k plusieurs fois par
  image. Le code utilisateur des rappels s'exécuterait aussi sur le processeur 0. Les entrées à couvrir sont les
  mêmes que pour le verrou : on peut changer de choix au même endroit.
- *Un correctif de l'ICD qui ne pose pas le crochet sur les threads de llvmpipe* : il contourne une limite de Mino
  (règle 9), pour Mesa seulement. Tout autre programme dont un thread de calcul touche une fois à USER resterait
  sur le processeur 0.
- *Un verrou partagé ou exclusif (ERESOURCE, UserEnterShared de ReactOS)* : Mino n'a pas d'ERESOURCE, et l'exclusif
  suffit tant qu'aucune mesure ne montre d'attente.
- *Un verrou pour USER et un par objet pour GDI, comme ReactOS* : dans win32k, l'état de GDI (DC, surfaces, régions,
  cache des DC) est partagé avec USER. À reprendre si une mesure le demande.

**À valider.**
- `gui-smp` (`smp = 4`) :
  - des threads qui posent un crochet WH_CALLWNDPROC puis calculent le font en même temps (accélération de 1,5 au
    moins) ;
  - un thread GUI tenu sur un AP y reste pendant ses appels à win32k et ses rappels ;
  - quatre threads s'envoient des messages et changent le texte de leurs fenêtres pendant que deux autres calculent,
    sans erreur, interblocage ni écran STOP.
- Des scénarios GUI existants avec 4 CPU, dans la CI.
- `quake-timedemo` à 4 CPU avec WHPX : les threads de rastérisation sur les AP ; les attentes du verrou comptées.

---

## ADR-032 — Espace utilisateur : les défauts de ReactOS hors de portée du noyau corrigés sur une copie des binaires épinglés

**Statut.** Acceptée par le mainteneur le 2026-12-23 (« j'accepte l'ADR-032 »), le jour de sa proposition, après sa
demande de corriger la DLL en cause. Elle précise
l'[ADR-002](#adr-002--espace-utilisateur-reactos-épinglé--la-frontière-est-labi-noyau-de-reactos) (proposée), qui
prenait les binaires de ReactOS tels quels et acceptait d'en hériter les bogues.

**Contexte.** *Ghost Recon* (GOG 1.4) démarre, puis meurt avant de créer son moteur 3D. Il appelle
EnumDisplayDevicesA avec la structure de NT 4, sans `DeviceID` ni `DeviceKey` : 168 octets, ce que dit son champ
`cb`. Le `user32` de ReactOS ne lit pas `cb` et écrit ces deux champs 256 octets plus loin, sur la pile du jeu et son
adresse de retour ([`compat/corrections-reactos.md`](compat/corrections-reactos.md)).

- Le noyau n'y peut rien : NtUserEnumDisplayDevices reçoit une structure de `user32`, complète, et ne voit pas celle
  du programme. Des champs vides s'écrivent encore, par leur zéro final.
- Une version plus récente ne corrige rien : la branche `master` de ReactOS a le même code (2026-12-23). Un ticket
  décrit depuis 2017 des effets semblables, sans en donner la cause (CORE-12989). Wine teste `cb`.
- Tout programme construit avec la structure de NT 4 est touché, pas ce jeu seul.
- L'ADR-027 avait écarté un wined3d corrigé, « un binaire épinglé modifié » ; il y avait un autre remède, un Mesa plus
  récent. Ici, il n'y en a pas.

**Décision.**
- `third_party/reactos/` reste tel que ReactOS l'a publié. Une correction s'applique à une **copie**
  (`target/xtask/reactos-fixes/`), que les disques système prennent à la place du fichier épinglé
  (`reactos_fixes::apply`), comme la couche Mino des ruches (ADR-023).
- Une correction n'est permise que si :
  1. le défaut est dans ReactOS, montré par son code et par la spécification publique de la fonction ;
  2. le noyau ne peut pas le rattraper en respectant son ABI ;
  3. il est signalé à ReactOS, et la correction dit où.
- Elle remplace du code par du code écrit pour Mino, de la même longueur, commenté instruction par instruction, avec son
  équivalent en C. Aucun octet de ReactOS n'entre dans le dépôt.
- La construction s'arrête si le fichier n'a pas le SHA-256 attendu, si une relocalisation tombe dans le code
  remplacé, ou si le nouveau code n'y tient pas. La somme de contrôle de l'image est refaite : `smss` vérifie celle
  des KnownDLLs.
- Un scénario QEMU échoue sans la correction.
- Une correction disparaît quand la version épinglée de ReactOS contient la sienne.
- Rien de ceci ne touche un programme ou un jeu : seuls les binaires de ReactOS sont concernés.

**Conséquences.**
- ✅ Un défaut de ReactOS qui bloque une application se corrige pour tous les programmes, pas pour un seul.
- ✅ La liste des écarts avec ReactOS est courte, au même endroit, et vérifiée à chaque construction.
- ❌ Du code machine à relire. Une fonction qui demande plus de place que l'ancienne ne se corrige pas ainsi.
- ❌ Une montée de version de ReactOS demande de revoir chaque correction (le SHA-256 l'impose).
- ⚠️ `user32` est sous GPL : une image distribuée avec la copie doit dire qu'elle est modifiée et donner la
  correction, que ce dépôt contient (à revoir avec l'ADR-007).
- ⚠️ La tentation de corriger ReactOS au lieu du noyau : la condition 2 se vérifie d'abord.

**Alternatives écartées.**
- *Recompiler la DLL depuis les sources corrigées* : la chaîne de construction de ReactOS à installer et à épingler,
  et un binaire qui diffère partout de celui que les tests ont éprouvé. À reprendre si une correction ne tient pas
  dans la place de l'ancien code.
- *Une correction de compatibilité (« shim ») par le moteur de ReactOS* : `apphelp` ne lit que `sysmain.sdb`, qu'il
  faudrait remplacer aussi, et elle ne vaut que pour les programmes nommés.
- *Modifier le jeu* : exclu, et un autre programme buterait de même.
- *Attendre ReactOS* : le ticket date de 2017, et la version épinglée ne changera pas avant une montée de version.

**À valider.** `display-mode` (EnumDisplayDevicesA avec 168, 296 et 424 octets, AMD et Intel). Vu le 2026-12-23 : avec la
copie corrigée, *Ghost Recon* crée son moteur 3D et arrive à son menu principal (VirtualBox, un processeur).

---

## ADR-033 — 3D accélérée : la carte SVGA II de la machine virtuelle, jointe par l'ICD par un fichier de périphérique, ses commandes vérifiées par le noyau

**Statut.** Acceptée par le mainteneur le 2026-12-24, après un spike : la carte de VirtualBox efface une surface et
dessine un triangle, relu et vérifié ([`compat/m8-carte-3d.md`](compat/m8-carte-3d.md)). Elle planifie l'évolution que
l'[ADR-006](#adr-006--graphisme-3d-entièrement-en-mode-utilisateur--wined3d-et-mesa) prévoyait (« pilote Gallium en
mode utilisateur plus miniport Rust ») et ne la remplace pas.

**Contexte.** Toute la 3D de Mino se calcule sur le processeur (llvmpipe, ADR-027) : la démo de Quake va jusqu'au bout
à 9,4 images par seconde (un run sous QEMU avec WHPX, 2026-12-24). Une machine virtuelle peut faire dessiner la carte
de l'hôte.
- VirtualBox présente la carte SVGA II de VMware, 3D comprise : contextes DX, *shader model* 5. Son propre pilote
  OpenGL pour ses invités est le pilote Gallium `svga` de Mesa, sur une couche système à lui. Mesa 21.3.9, que
  l'ADR-027 épingle, contient ce pilote, et son `meson.build` le prévoit sans la couche de Linux pour la plateforme de
  l'ICD. Le construire n'est pas encore essayé.
- `svga` ne touche pas la carte : il passe par une couche système (*winsys*). Celle de Linux
  (`winsys/svga/drm`, 8 721 lignes, MIT) demande tout à son pilote noyau par des IOCTL (`vmwgfx_drm.h`).
- La carte lit et écrit la mémoire **physique** que ses objets nomment (MOB, tables d'objets). Un processus qui lui
  donnerait ses commandes sans contrôle lirait et écrirait celle du noyau et des autres processus.
- Les appels système privés sont interdits (ADR-002, règle 6 de `CLAUDE.md`), et ReactOS n'a pas d'interface 3D à
  servir : aucun composant épinglé ne parle à une telle carte. L'interface est donc entre deux composants de Mino,
  l'ICD et le noyau.

**Décision.**
- **La carte visée** est la SVGA II, avec ses objets en mémoire de l'invité (*guest-backed objects*) et ses contextes
  DX. VirtualBox est la cible vérifiée. Sans elle, sans 3D sur l'hôte ou sans contextes DX, l'ICD garde llvmpipe.
- **Le partage du travail reste celui de l'ADR-006.** Les états, les shaders et la traduction d'OpenGL sont en mode
  utilisateur (`svga`). `drivers/video/vmsvga` transporte des commandes et les vérifie ; il n'en compose aucune qui
  dessine. Le triangle est du code de test (feature `self-test`), absent d'un noyau ordinaire.
- **L'interface est un fichier de périphérique**, `\Device\Svga0`, ouvert par NtCreateFile et servi par
  NtDeviceIoControlFile, comme `kernel/ks` (ADR-030). Ses demandes ont le sens de celles de `vmwgfx_drm.h`, pour que
  la couche système soit un portage de `winsys/svga/drm` : ce que la carte offre, contextes, tampons, surfaces,
  exécution, barrières (une douzaine de demandes). Leurs structures sont dans `abi`, avec leurs assertions de taille.
- **Le noyau possède tout ce qui nomme de la mémoire physique** : les tables d'objets, les MOB et leurs pages, les
  tables d'un contexte, le framebuffer, les registres et la file.
  - Un processus reçoit des handles propres à son fichier. Le noyau met à leur place les numéros de la carte.
  - Un tampon est une section de Mm : le processus en a une vue, le noyau en donne les pages à la carte.
  - Une page n'est rendue à Mm qu'une fois passée la barrière de la dernière commande qui la nomme.
- **Chaque tampon de commandes est copié, puis vérifié dans la copie**, avant d'aller à la carte. Seules passent les
  commandes d'une liste : celles qui créent un MOB, un contexte ou une table d'objets n'y sont pas. Chaque numéro
  d'objet, chaque taille est contrôlé ; une commande inconnue fait refuser le tampon entier.
- **La fermeture du fichier rend tout** (contextes, surfaces, tampons), aussi quand le processus meurt.
- **La présentation commence par le chemin d'aujourd'hui** : la surface relue, puis StretchDIBits. Une copie directe
  de la carte vers l'écran viendra ensuite, bornée par la région visible que win32k donne.

**Conséquences.**
- ✅ Les jeux gardent la même pile (wined3d, `opengl32`, l'ICD) : seul le pilote Gallium change.
- ✅ La couche système et la vérification ont un modèle éprouvé dont la licence permet le portage : `winsys/svga/drm`
  est sous MIT, et le pilote noyau de Linux (`vmwgfx`) sous « GPL-2.0 OR MIT ».
- ✅ Soumettre coûte peu devant une image : 52 à 101 µs en médiane quand un seul accès à un port suffit, 320 à 327 µs
  avec quatre (trois runs, VirtualBox à travers Hyper-V). Une image à 20 par seconde a 50 000 µs.
- ❌ Le noyau connaît les commandes de la carte, leurs tailles et la place de leurs numéros d'objets : plus que le
  « aucun code 3D » de l'ADR-006 pris à la lettre. C'est le prix de l'isolation entre processus. Le vérificateur de
  Linux fait 4 739 lignes, pour 177 commandes ; `svga` en émet 77 au plus, dont 38 pour les contextes DX.
- ❌ La CI n'a pas de carte 3D (celle de QEMU ne fait que la 2D). Le rendu se vérifie sur un PC, dans VirtualBox ; le
  vérificateur et la couche de transport, par des tests hôte.
- ❌ Le critère du M10 (20 images par seconde) se mesure sous QEMU, dont la carte `vmware` n'a pas de 3D :
  l'accélération ne le coche pas tel qu'il est écrit. Le changer, ou non, revient au mainteneur.
- ❌ Rien pour un PC sans machine virtuelle : sa carte reste sans pilote 3D.
- ⚠️ La carte n'annonce pas l'échec des commandes sur les objets en mémoire de l'invité. Une erreur se voit à l'image.
- ⚠️ Les shaders d'un processus vont à l'hôte sans que Mino les juge : les défauts de l'analyseur de VirtualBox
  restent à sa charge.
- ⚠️ Le code de VirtualBox (GPL-3.0) ne se porte pas : il sert de spécification.

**Alternatives écartées.**
- *Le tampon de commandes projeté dans le processus, sans vérification* : le plus rapide et le plus court, mais tout
  programme lirait et écrirait toute la mémoire physique.
- *NtGdiExtEscape*, le chemin d'un ICD d'XP vers son pilote d'affichage : chaque appel prend le verrou global de USER
  (ADR-031) et fait du thread un thread GUI, au milieu du rendu.
- *Un appel système privé* : interdit (ADR-002).
- *virgl* (virtio-gpu), la 3D de QEMU : VirtualBox ne l'a pas, et c'est dans VirtualBox que le mainteneur joue. Le
  QEMU 11.1 de l'hôte de développement a cette carte (`virtio-vga-gl`), et Mesa son pilote ; rien n'en est essayé.
  C'est la voie à reprendre si le critère du M10 doit passer par une carte : une partie de l'interface décidée ici
  (un fichier, des tampons, des barrières) lui servirait.
- *Une carte de l'hôte passée directement à la machine virtuelle* : il faudrait un pilote pour cette carte-là, bien
  plus grand que celui-ci, et une carte que l'hôte n'utilise plus.
- *L'interface de Vista* (WDDM, `D3DKMT*`), celle du pilote de VirtualBox : absente d'XP et de ReactOS épinglé, et
  bien plus large que le besoin.
- *Le Direct3D 9 de Mesa* (`nine`) à la place de wined3d : une pile de plus à côté de celle de l'ADR-006, sans
  Direct3D 8 ni DirectDraw. À revoir si wined3d devient le frein.

**À valider.**
1. Le vérificateur, par des tests hôte avec des tampons hostiles : une commande interdite, une taille fausse, un
   numéro d'un autre fichier, une copie changée après la vérification.
2. Le triangle du spike dessiné par un programme en mode utilisateur, à travers `\Device\Svga0`, et tout rendu quand
   il est tué au milieu.
3. `d3d9-triangle`, puis `d3d9-fps`, avec l'ICD `svga` dans VirtualBox.

---

## ADR-034 — La fin d'un thread est livrée à son retour en mode utilisateur : un service en cours rend toujours la main

**Statut.** Proposée. Le scénario `thread-kill` la confirme ou l'infirme ; l'accepter revient au mainteneur.

**Contexte.** La fin d'un thread était un APC noyau normal, dont la routine appelait `exit_thread` et ne revenait
jamais. Un tel APC est livré dès que l'IRQL le permet : au milieu de n'importe quel service, attentes comprises. La
pile noyau n'était pas déroulée, et ce que ses variables Rust tenaient (`Arc`, `Box`, `Vec`, gardes de verrou) n'était
jamais rendu.
- Mesuré le 2026-12-24 par le scénario `thread-kill` (`tests/native/killthr1.c`, QEMU, un processeur), qui termine des
  threads et des processus dans des services et compare les totaux du pool : 27 des 33 sortes de fins laissaient de la
  mémoire. Par fin : 136 octets dans l'attente d'un événement, 2 013 dans la lecture synchrone d'un tube, 639 dans une
  connexion LPC acceptée, 968 dans SendMessage, 1 200 dans un menu, 7,3 à 8,6 Kio pour un processus. En tout, 367 Kio de
  pool et 83 pages pour 432 fins de threads et 16 de processus.
- La perte n'est pas que de la mémoire : un objet retenu garde son nom, son handle chez un autre, sa place dans une
  file.
- `\Device\Svga0` (ADR-033) l'évitait par des régions critiques autour de l'ouverture d'un fichier et du contrôle d'un
  périphérique. Tous les autres services gardaient le défaut.
- D'après la documentation publique de NT et ReactOS (spécification), la fin d'un thread est livrée par un APC en mode
  utilisateur : elle interrompt les attentes en mode utilisateur, jamais celles en mode noyau, et ne prend effet qu'au
  retour en mode utilisateur.
- Rien ne déroule une pile noyau en Rust sans que ses fonctions reviennent : le noyau est construit avec
  `panic = "abort"`.

**Décision.**
- **Un thread ne se termine qu'à la frontière du mode utilisateur**, quand plus rien n'est sur sa pile noyau. Terminer
  un thread (`ps::ethread::EThread::request_termination`), soi-même compris, note le statut, demande la fin à Ke et
  revient.
- **Ke porte la demande** : un drapeau du thread (`ke::dispatcher::KThread::end_requested`), sous le verrou dispatcher.
  Une attente en mode utilisateur finit avec `STATUS_THREAD_IS_TERMINATING`, qu'elle soit en cours, reprise après un APC
  noyau ou à venir. Une attente en mode noyau va à son terme.
- **Chaque chemin vers le mode utilisateur regarde le drapeau en dernier**, interruptions masquées
  (`hal::trap::set_user_exit_hook`) : le retour d'un service, d'une exception, d'une interruption, et le premier
  passage d'un thread. Demandée après ce regard par un autre processeur, la fin y envoie une interruption, dont le
  retour regarde à nouveau.
- **Un rappel en mode utilisateur finit** : le thread qui devait se terminer dans un rappel de win32k en sort par
  `STATUS_THREAD_IS_TERMINATING`, le service qui l'a fait rend la main, et ainsi de suite jusqu'au premier. Aucun rappel
  ne commence après la demande.
- **Un service qui attend en mode utilisateur défait ce qu'il a commencé** avant de revenir : une E/S synchrone est
  annulée puis attendue en mode noyau, une requête LPC désinscrite, un message envoyé retiré. Une boucle de messages du
  noyau (menu, déplacement) s'arrête dès que la fin est demandée.
- **Une attente en mode noyau est bornée par le noyau**, jamais par un programme : elle retient la fin du thread.

**Conséquences.**
- ✅ Les destructeurs de Rust suffisent : un service n'a rien à prévoir pour la mort de son thread, sauf autour d'une
  attente en mode utilisateur.
- ✅ Les verrous tenus au moment de la demande sont rendus par le code qui les a pris, celui de USER (ADR-031) compris.
- ✅ Les régions critiques posées contre cette perte n'ont plus cette raison d'être.
- ❌ Un service long retarde la fin du thread de toute sa durée, et une attente en mode noyau sans borne la bloquerait
  pour toujours. L'ancien noyau terminait le thread quand même.
- ❌ Chaque retour en mode utilisateur lit un drapeau de plus, interruptions comprises.
- ⚠️ Toute nouvelle attente en mode utilisateur doit traiter une troisième issue, ni réussite ni échéance. La traiter
  comme une réussite est un `panic!` ou un état faux.
- ⚠️ La suspension reste un APC noyau normal, livré au milieu d'un service : un thread peut être suspendu en tenant un
  verrou. Une région critique garde là son utilité.

**Alternatives écartées.**
- *Un APC en mode utilisateur de Ps*, comme NT : le même effet, mais il faudrait le mettre devant les APC du programme,
  le rendre livrable sans alerte, le livrer sans passer par le répartiteur de ntdll et le retrouver dans un rappel. Le
  drapeau dit la même chose en un bit, qu'aucun programme ne peut retarder.
- *Une région critique autour de chaque service* : la fin attendrait aussi les attentes sans borne, et le thread ne se
  terminerait plus.
- *Un registre par thread de ce que tient sa pile*, rendu à sa fin : chaque `Arc` et chaque `Vec` d'un service devrait
  s'y inscrire, et un oubli serait silencieux.
- *Dérouler la pile par les tables d'exceptions* (`panic = "unwind"`) : un dérouleur `no_std` de plus, des tables dans
  l'image du noyau, et un déroulement qui partirait d'une instruction quelconque, ce que Rust ne permet pas.

**À valider.** Le scénario `thread-kill` : aucune des 33 sortes de fins ne laisse de mémoire, et chaque thread terminé
finit dans son délai. Sur l'ancien noyau, il échoue.

---

## ADR-035 — Réseau : la pile TCP/IP est `smoltcp`, dans le noyau, derrière une crate de Mino

**Statut.** Acceptée par le mainteneur le 2026-12-26 (« Prends smoltcp »), entre deux options préparées le même jour :
`smoltcp`, ou une pile écrite dans Mino.

**Contexte.** Le M9 demande un navigateur de l'époque et un téléchargement de 100 Mio. L'espace utilisateur épinglé
(ADR-002) a déjà `ws2_32`, `msafd`, `iphlpapi`, et les services DHCP et DNS ; il lui manque ce que `afd.sys` et
`tcpip.sys` font dans le noyau de ReactOS. La feuille de route veut une pile TCP/IP en Rust, sans dire laquelle, et la
liste des dépendances du noyau est fermée (ADR-016). Relevé le 2026-12-26 :
- `smoltcp` 0.14.0 (août 2026) est `no_std`, sous licence 0BSD, et demande Rust 1.91 ; la chaîne épinglée est en 1.96.
  Il a Ethernet, ARP, IPv4 avec fragments, ICMP, UDP, TCP (fenêtre étendue, réassemblage, contrôle de congestion Reno ou
  CUBIC), des sockets bruts.
- Il tire six crates : `managed` (0BSD), `byteorder` (Unlicense ou MIT), `cfg-if`, `heapless`, `hash32` et
  `stable_deref_trait` (MIT ou Apache 2.0) ; `bitflags` 1 et `log`, déjà permis.
- Son `build.rs` n'écrit qu'un fichier de constantes ; celui de `heapless` essaie un petit fichier avec `rustc`. Aucun
  n'utilise le réseau.
- Un essai jetable (Ethernet, IPv4, TCP, UDP, ICMP, sockets bruts, Reno) se construit pour `x86_64-unknown-none`. Il n'a
  pas été exécuté.
- Il ne connaît ni les sockets de NT, ni leur boucle locale, ni une file de connexions en attente : une connexion
  attendue prend un socket.

**Décision.**
- La pile TCP/IP de Mino est `smoltcp`, liée au noyau, sans `std`, avec les seules fonctions dont Mino se sert, et Reno
  plutôt que CUBIC (qui calcule en flottants).
- Elle complète la liste de l'ADR-016 : `smoltcp`, et ce qu'il tire (`managed`, `byteorder`, `cfg-if`, `heapless`,
  `hash32`, `stable_deref_trait`). Sa version est exacte dans `Cargo.toml` ; en changer est une PR à part.
- **Une seule crate la nomme**, `kernel/net` : elle lui donne les cartes (`drivers/net`), l'horloge, et une carte de
  boucle locale. Le reste du noyau ne voit que ses sockets à elle.
- Elle tourne dans un thread du noyau à PASSIVE_LEVEL, sous un verrou, réveillé par une carte, par une demande, ou par
  la prochaine échéance de la pile (ADR-028).
- Ce que `smoltcp` n'a pas est fait au-dessus, dans Mino : la file des connexions en attente (plusieurs sockets à
  l'écoute), un socket fermé par son programme mais pas encore par son correspondant, la sémantique d'AFD.

**Conséquences.**
- ✅ Les parties les plus délicates (retransmission, fenêtres, réassemblage) viennent d'un code déjà éprouvé et testé
  ailleurs, dont le seul `unsafe` est dans les cartes de Linux et de BSD, que Mino ne construit pas.
- ✅ Ce que voit l'espace utilisateur (AFD, le périphérique de TCP) reste écrit par Mino, pour ReactOS.
- ❌ Sept crates de plus dans le noyau, à relire à chaque changement de version.
- ❌ Ses limites sont celles de Mino : pas de découverte du MTU du chemin, un TIME-WAIT de 10 s, des tables de taille
  fixe à la construction (adresses, routes, voisins).
- ⚠️ Un paquet du réseau est une entrée hostile : une panique de `smoltcp` arrête le système. Son journal en corrige à
  presque chaque version (deux possibles dans la 0.13.1) : on suit ses versions, et les tests de `kernel/net` lui
  donnent des trames abîmées.

**Alternatives écartées.**
- *Une pile écrite dans Mino* : aucune dépendance, et la sémantique de NT dès le départ ; mais des milliers de lignes dont
  les défauts ne se voient que sur un réseau qui perd des paquets.
- *lwIP*, celle de ReactOS : en C, écarté du noyau comme FreeType (ADR-013).
- *Les pilotes `tcpip.sys` et `afd.sys` de ReactOS* : des binaires i386 pour son noyau (ADR-008).

**À valider.** Mino répond à un `ping` et fait un échange TCP avec un serveur de l'hôte, puis télécharge 100 Mio dont
le SHA-256 est vérifié (le critère du M9). Avant de lier `smoltcp`, ses avis de sécurité (RustSec) sont relus : ce
n'était pas fait à la décision.

---

## ADR-036 — Disques AHCI et NVMe : Mino n'écrit que dans la partition GPT qui porte son nom

**Statut.** Acceptée par le mainteneur le 2026-12-28 (« Je l'accepte »), le jour de sa proposition. Les scénarios `ahci-system`,
`foreign-disk-ahci`, `nvme-system` et `foreign-disk-nvme` la vérifient sous QEMU ; elle n'est pas encore essayée sur un vrai PC.

**Contexte.** Jusqu'au M8, Mino ne voyait que des disques ATA, ceux de machines virtuelles faites pour lui. Il y prend pour
`C:` le premier volume FAT32 qu'il trouve, et y écrit. Le M9 demande AHCI et NVMe : ce sont les disques d'un vrai PC, donc
ceux de son propriétaire. Mino s'y essaie depuis une clé USB, sur une machine dont le seul disque porte un autre système et
des fichiers personnels. Une écriture au mauvais endroit y serait irréparable, et un défaut de Mino (une FAT mal lue, un
LBA faux) suffirait à la faire.

Une partition FAT32 ne dit pas à qui elle est : une partition de données, celle d'une clé, une partition de restauration
en sont. Le GPT donne à chaque partition un nom ; celles de Mino s'appellent « MINO » (`io::install`) ou « Mino System »
(`cargo xtask image`).

**Décision.**
- Un disque AHCI ou NVMe est en lecture seule, sauf une plage de secteurs : une partition GPT de type Basic Data, nommée
  « MINO » ou « Mino System », dont le premier secteur est celui d'un volume FAT32.
- Rien d'autre ne s'y écrit jamais : ni les tables de partitions, ni une autre partition, ni un disque sans GPT, ni un
  disque dont la première table est abîmée.
- **Un seul endroit applique la règle** : `io::hard_disk::HardDisk`, par où passe tout accès à ces disques. Il est fermé à sa
  création ; `io::hard_disk::find` ouvre la plage. Les pilotes ne sont joints que par lui.
- Une partition NTFS se lit (`D:`, en lecture seule) ; une partition FAT32 qui n'est pas de Mino n'est pas montée.
- L'installateur ne propose pas ces disques. Ce sera une autre décision, avec sa propre confirmation à l'écran.
- Les commandes que chaque pilote sait donner sont une liste fermée : identifier, lire, écrire, vider le cache (et, pour un
  contrôleur NVMe, fixer le nombre de ses files, les créer, et l'arrêter avec le système). Ni formatage, ni effacement, ni TRIM, ni réglage du disque.
- Les disques ATA gardent leur règle : ceux des machines virtuelles d'aujourd'hui.

**Conséquences.**
- ✅ Mino s'essaie sur un vrai PC depuis une clé sans mettre ses fichiers en jeu, tant que la règle tient en un seul
  endroit, court et testé.
- ✅ Un Mino installé sur un disque AHCI ou NVMe a son `C:` comme sur un disque ATA.
- ❌ Un volume FAT32 ordinaire d'un tel disque n'est pas visible dans Mino.
- ❌ On n'installe pas encore Mino sur un tel disque depuis Mino : il faut y écrire son image.
- ⚠️ Une partition étrangère nommée « MINO » en FAT32 serait prise pour la sienne. Le nom est un choix de Mino, pas une preuve.
- ⚠️ La règle ne protège pas d'un DMA qui se trompe d'adresse sur le disque : le LBA est contrôlé dans `HardDisk`, puis
  contre la taille du disque dans le pilote ; ensuite, c'est le contrôleur.

**Alternatives écartées.**
- *Tout disque en lecture seule* : plus simple, mais rien ne survivrait à un redémarrage sur un vrai PC.
- *Demander à l'utilisateur au démarrage* : il n'y a pas d'interface avant `C:`, et une réponse par habitude ne protège pas.
- *Un type de partition propre à Mino* : une meilleure preuve que le nom, mais les disques déjà installés ne l'ont pas, et
  les autres systèmes ne monteraient plus la partition.
- *La règle dans chaque pilote* : elle serait écrite deux fois, et un pilote ne connaît pas les partitions.

**À valider.** `ahci-system` et `nvme-system` : Mino démarre d'un tel disque, y écrit, et `fsck.vfat` trouve le volume sain.
`foreign-disk-ahci` et `foreign-disk-nvme` : le SHA-256 d'un disque étranger, qui porte un volume FAT32 avec un `\WINDOWS`, est
le même avant et après. Un essai sur un vrai PC est au mainteneur.

---

## ADR-037 — Thèmes visuels : le crochet d'`uxtheme` est enregistré par une DLL de Mino, que `winlogon` charge au démarrage

**Statut.** Acceptée par le mainteneur le 2026-12-30 (« J'accepte l'ADR »), le jour de sa proposition. Les scénarios
`visual-styles` et `desktop-theme` la vérifient sous QEMU.

**Contexte.** ReactOS dessine ses thèmes visuels par `uxtheme.dll`. Pour prendre la place du cadre que peint le noyau, cette DLL
doit entrer dans chaque programme qui a des fenêtres : un processus l'enregistre une fois par RegisterUserApiHook, et `user32`
la charge partout. Dans ReactOS, ce processus est le service Themes (`shsvcs.dll`), par ThemeHooksInstall d'`uxtheme`.

RegisterUserApiHook a deux formes. Celle d'XP (5.1) prend une DLL et une fonction ; celle de Server 2003 (5.2) prend une
structure, USERAPIHOOKINFO. ThemeHooksInstall lit la version du système et choisit la forme. Le `user32` de ReactOS, lui, n'a
que celle de 5.2. Sous la version 5.1, celle que Mino affiche (ADR-003), le service appelle donc `user32` d'une façon qu'il
refuse. Le crochet n'est jamais posé, et aucun thème ne s'affiche, sans message. C'est un défaut de ReactOS, qui ne se voit pas
chez lui : il affiche 5.2.

**Décision.**
- Mino pose le crochet lui-même, par une petite DLL à lui, `MINOTHEM.DLL` (`tests/native/minotheme.c`), qui fait le seul
  appel qu'attend `user32` : RegisterUserApiHook avec `uxtheme.dll` et `ThemeInitApiHook`.
- `winlogon` la charge au démarrage comme un *notification package*, le mécanisme public de `Winlogon\Notify`, écrit dans
  `tools/mkhive/mino.inf`. Le crochet appartient à `winlogon`, qui vit autant que le système.
- Le service Themes n'est pas installé : il ne ferait rien de plus.
- Aucun binaire de ReactOS n'est modifié. Le noyau sert NtUserRegisterUserApiHook tel que `user32` l'appelle.

**Conséquences.**
- ✅ Les quatre thèmes de ReactOS se choisissent dans son panneau Affichage, et reviennent au démarrage suivant.
- ✅ Sans thème choisi, `uxtheme` rend chaque appel à `user32` : les fenêtres gardent leur cadre classique.
- ❌ Une DLL de plus à Mino dans l'espace utilisateur, après `minoinit.exe` (ADR-023).
- ❌ Un programme qui veut poser son propre crochet est refusé : la place est prise, comme dans XP avec les thèmes.
- ⚠️ `uxtheme.dll` entre dans chaque programme qui a des fenêtres, thème ou non : un défaut de cette DLL les touche tous.
- ⚠️ Un programme qui cherche le service Themes ne le trouve pas.

**Alternatives écartées.**
- *Corriger `uxtheme` sur une copie (ADR-032)* : sa deuxième condition n'est pas remplie, puisqu'une DLL de Mino suffit.
- *Afficher la version 5.2* : l'ADR-003 l'exclut, et des programmes la lisent.
- *Accepter les deux formes dans le noyau* : `user32` refuse avant de l'appeler.
- *Le service Themes, avec une DLL de Mino à la place de `shsvcs`* : un service, son démarrage et son arrêt pour un appel.

**À valider.** `visual-styles` : le crochet posé, un thème appliqué, la fenêtre découpée, puis tout rendu. `desktop-theme` : un
thème choisi dans le vrai panneau, vu sur le bureau d'`explorer`, et encore là après une coupure de courant.

---

## ADR-038 — Wi-Fi : le pilote de la RTL8852BE est un port en Rust de `rtw89`, sous sa licence BSD, avec le firmware de Realtek

**Statut.** Proposée le 2027-01-01. Le mainteneur a demandé le pilote ; il n'a pas encore tranché ce qui suit. Ce qui la
confirmera : la carte de son PC jointe à son réseau.

**Contexte.** Le PC du mainteneur n'a pas de prise réseau : sa seule carte est une Realtek RTL8852BE (Wi-Fi). Realtek n'en publie
pas la documentation. Ce qui la décrit est le pilote `rtw89` de Linux, écrit par Realtek, dont les fichiers sont offerts sous
« GPL-2.0 OR BSD-3-Clause ». La carte contient un processeur qui ne démarre pas sans un firmware, un fichier binaire de
Realtek que `linux-firmware` distribue.

**Décision.**
- Le pilote est une crate de Mino, `drivers/net/rtw8852be`, liée statiquement (ADR-008). C'est un port en Rust des parties de
  `rtw89` que demande cette carte, pris sous la licence BSD à trois clauses. La crate garde cette licence, son
  avis et l'origine de chaque fichier ; le reste de Mino est sous Apache 2.0 (ADR-007), qui le permet.
- Le firmware n'est pas dans Git. `cargo xtask fetch-wifi` le prend dans `linux-firmware` à un commit épinglé, vérifie son
  SHA-256, et le met sur le disque avec sa licence, qui permet de le redistribuer sans le modifier.
- Le pilote s'appuiera sur le trait `net::Link`, comme e1000 : la pile (ADR-035) ne saura pas que c'est du Wi-Fi.
- Le protocole (chercher les réseaux, s'y joindre, WPA2, le chiffrement des trames) est une crate de Mino, `libs/wlan`, écrite
  d'après les normes publiques. Elle tourne dans le noyau et ne connaît pas la carte : une autre carte s'en servirait.
- SHA-1, HMAC, PBKDF2, AES et CCM y sont écrits aussi. L'ADR-016 n'admet pas de crate de chiffrement, et celles de Rust se
  servent du SSE, que le noyau ne touche pas. Les exemples des normes les vérifient.

**Conséquences.**
- ✅ Un PC sans prise réseau peut avoir Internet sous Mino.
- ❌ Un binaire sans source tourne dans la carte, et elle lit et écrit la mémoire par DMA. Mino n'a pas d'IOMMU pour la borner.
- ❌ Une seule carte est servie. Une autre carte de la famille demande ses propres tables.
- ❌ Du chiffrement écrit à la main. Son AES lit une table : un programme de la même machine qui mesure le cache pourrait en
  apprendre la clé du réseau. Un voisin du réseau ne le peut pas.
- ❌ Ni WEP, ni TKIP, ni WPA3, ni compte d'entreprise, ni réseau caché.
- ⚠️ Aucune machine virtuelle n'a cette carte : la CI ne vérifie le pilote que contre une fausse carte.

**Alternatives écartées.**
- *Le `rtw89` de FreeBSD sous une couche d'émulation (spike S4)* : il faudrait servir `mac80211` et l'API de Linux, bien plus
  grandes que ce que cette carte demande.
- *Charger le pilote pour XP ou pour un système plus récent* : l'ADR-008 exclut les `.sys`.
- *Un adaptateur USB vers Ethernet* : plus simple, mais il faut l'acheter, et la carte du PC resterait muette.

**À valider.** Dans l'ordre, sur le PC : le firmware démarre ; les réseaux voisins sont vus ; la carte se joint à un réseau WPA2 ;
Firefox affiche une page.

---

## ADR-039 — Pilotes : leur inscription au noyau et leur modèle d'E/S, à trancher (remplacerait l'ADR-008)

**Statut.** À décider. Préparée le 2027-01-01 à la demande du mainteneur, après un audit de l'infrastructure des pilotes.
Tant qu'elle n'est pas tranchée, l'ADR-008 reste la règle.

**Contexte.** L'ADR-008 a fixé le modèle des pilotes avant qu'ils existent. Au commit `4038c048` (2027-01-01), voici ce qui en
est suivi et ce qui ne l'est pas.
- **Suivi.** Chaque pilote est une crate Rust liée statiquement (douze sous `drivers/`). Aucun module n'est chargé pendant la
  marche, aucun `.sys` non plus.
- **Un trait `Driver`, mais pas celui de l'ADR-008.** `02-architecture.md` (§8) le voulait avec `DriverEntry`, `AddDevice` et
  `Dispatch[IRP_MJ_*]`. `io::device_file::Driver` n'a qu'une méthode, `create`, qui ouvre un fichier du périphérique (avec
  `DeviceControl`). Il ne sert qu'aux périphériques que le mode utilisateur ouvre par leur nom : `\Device\Null`, le son
  (`\Device\HdAudio0`, ADR-030), la carte 3D (`\Device\Svga0`, ADR-033) et le réseau (`ntoskrnl::net`). Les autres pilotes
  se branchent par un contrat propre à leur classe : `hal::disk::Drive` (AHCI, NVMe), `hal::optical::OpticalDrive`, `io::disk::Drive` (ATA), `io::fat::BlockDevice`,
  `net::Link` (e1000), `win32k::display::DisplayDriver` (`gopfb`, `bochs-dispi`), le trait `System` de `xhci`. Chaque
  pilote demande en plus ses services par des traits à lui (registres, anneaux, pages) : 27 traits publics en tout dans
  `drivers`, `hal`, `io`, `net` et le pilote d'affichage. Deux portent le même nom, `hal::disk::Drive` et `io::disk::Drive`.
- **Pas suivi : la table « identifiant PCI ou ACPI → pilote ».** `ntoskrnl` démarre les pilotes par des appels écrits à la
  main dans `main.rs` : `disk`, `storage`, le pilote d'affichage (`bochs-dispi`, sinon `gopfb`, choisi dans `main.rs` même),
  `svga`, `net`, `usb`, `input` (le thread d'entrée brute, qui sert `i8042` et cherche la souris de VirtualBox), `sound` et
  `wifi`. Chacun cherche sa carte lui-même. Ajouter un pilote demande de changer `ntoskrnl`.
- **Pas suivi : les IRP et les piles de périphériques.** `io::Irp` et `io::DeviceObject` servent l'ancienne architecture. Une
  demande qui attend est une `io::request::Request`, dont `sys::io_call` fait une E/S asynchrone (bloc d'état, événement, APC,
  port de complétion) pour les tubes et les fichiers d'un pilote. Les volumes n'ont ni E/S asynchrones, ni association à un
  port de complétion (`kernel/io/src/lib.rs`).
- **Le PnP** se borne à ce que lisent `setupapi` et `cfgmgr32` : `ntoskrnl::pnp` écrit au démarrage les instances sous `Enum`
  et les interfaces sous `DeviceClasses`. Seuls les claviers et souris USB se branchent et se débranchent pendant la marche, et
  `ntoskrnl::usb` les sert lui-même.

Deux raisons de choisir maintenant. L'écart est noté comme une dette (« Dettes du M4 » de la passation, `kernel/io/src/lib.rs`),
mais l'ADR-008 est toujours dite en vigueur : changer une décision acceptée demande une nouvelle ADR (06 §7). Et les
concentrateurs USB (étape 5 de [`compat/m9-usb.md`](compat/m9-usb.md)) ajoutent un second niveau de périphériques enfants
(branchés sur un concentrateur, lui-même sur un contrôleur), là où chaque pilote sert aujourd'hui lui-même les siens (`xhci`
ses claviers et souris, le disque ses partitions).

**Ce que toutes les options gardent.** Des pilotes en Rust, liés statiquement au noyau ; pas de chargement dynamique ; jamais de
`.sys` sans une ADR dédiée. Les ADR-030, 035 et 038 s'appuient sur ces points de l'ADR-008 : ils restent.

**Options.**

| Option | Ce qu'elle permet | Ce qu'elle impose |
|---|---|---|
| **A. Appliquer l'ADR-008 telle quelle** : objets pilote et périphérique, IRP avec emplacements de pile, `IoCallDriver`, `IoCompleteRequest`, la table d'identifiants | Le modèle du WDM d'XP, que ReactOS décrit : des piles (USB, stockage), des pilotes filtres, une annulation et une fin de demande communes à tous | Réécrire Io et le branchement de chaque pilote ; passer `Request`, les tubes et les fichiers de pilote aux IRP. Le plus gros travail des trois (une estimation), sans rien de visible pour les programmes d'XP tant qu'aucun pilote filtre n'existe |
| **B. Des contrats par classe et une table d'inscription** : les traits de classe gardés (un seul `Drive`) ; chaque pilote déclaré par une entrée de sa crate (ses identifiants, sa fonction de démarrage) que le noyau parcourt à l'énumération ; `Request` reste le modèle des demandes qui attendent ; un arbre de périphériques là seulement où un bus a des enfants (les concentrateurs USB) | Ajouter un pilote sans toucher au code de `ntoskrnl` (seulement à ses dépendances) ; avancer pilote par pilote, en quelques PR ; garder ce qui marche | Pas de pilote filtre ; chaque classe garde son contrat, à documenter ; les E/S asynchrones des volumes restent à faire, sur `Request` ; le moyen de réunir les entrées (une section de l'ELF, ou une liste dans une crate à part) se choisit à la première PR |
| **C. Garder l'état actuel jusqu'au M10** : l'écart est seulement écrit | Rien ne bouge avant les essais du M9 sur de vrais PC | `ntoskrnl` grandit à chaque pilote ; les concentrateurs USB se font dans `ntoskrnl::usb`, comme le reste de l'USB |

**Recommandation : B**, commencée avec les concentrateurs USB, après le premier essai du M9 sur le PC du mainteneur.
- La raison de l'ADR-008 pour les IRP était de garder la sémantique d'XP vue du mode utilisateur (`NtCreateFile`,
  `DeviceIoControl`, les E/S asynchrones). Pour les tubes et les fichiers d'un pilote, `Request` et `sys::io_call` la donnent
  déjà. Il manque les volumes : c'est la première chose à vérifier (« À valider »).
- Aucun programme d'XP ne voit un IRP : Mino ne charge pas de `.sys`. A coûte le plus et n'apporte rien de visible avant un
  pilote filtre, que rien ne demande.
- B garde la règle utile de l'audit : un pilote se déclare sans qu'on change `ntoskrnl`.
- C laisse grandir la dette à chaque pilote, et les concentrateurs USB l'alourdiraient.
- Changer tous les pilotes juste avant le premier essai sur un vrai PC brouillerait la cause du moindre échec : d'où l'ordre.

**Conséquences, si B est prise.**
- ✅ Un pilote se déclare dans sa crate ; `ntoskrnl` ne le nomme plus.
- ✅ Ce qui est branché sur un concentrateur USB a sa place dans un arbre, que `setupapi` peut voir sous `Enum`.
- ✅ Le stockage USB, la suite prévue de l'USB, y entre : un enfant de `xhci` qui sert `hal::disk::Drive`.
- ❌ Pas de pilote filtre, ni de pile générique. Un besoin de ce genre (un filtre de disque) demandera sa propre ADR.
- ⚠️ `02-architecture.md` (§5.6 et §8) et la feuille de route (M4 : « IRP, piles de périphériques ») décrivent l'option A : à
  réécrire avec la décision.
- ⚠️ `io::Irp` et `io::DeviceObject` partent avec l'ancienne architecture, après en avoir extrait ce qui sert (audit §5).

**À valider.**
- Pour B : une E/S asynchrone sur un fichier d'un volume (ReadFile avec OVERLAPPED, puis son port de complétion), faite sur
  `Request` sans IRP, dans un scénario de démarrage. C'est ce pour quoi l'ADR-008 voulait les IRP : si elle demande une pile,
  B ne tient pas.
- Pour B : le pilote du concentrateur USB ajouté par sa crate et son entrée, sans changer le code de `ntoskrnl`.

---

## ADR-040 — Journal : le noyau écrit le sien sur la clé USB de Mino, dans des fichiers faits d'avance

**Statut.** Proposée le 2027-01-02. Le mainteneur a demandé un journal d'événements qu'on puisse relire après un blocage.

**Contexte.** Sur un vrai PC, Mino démarre d'une clé USB, et son `C:` est un disque en mémoire : rien ne survit à l'arrêt. Le
2027-01-02, il s'est figé sur le Dell du mainteneur. Ce PC n'a pas de port série ; le journal du noyau a disparu avec le courant,
et la cause du blocage est restée inconnue.

Le seul support que Mino puisse écrire sur ce PC est la clé. L'ADR-036 ne parle que des disques AHCI et NVMe. Une clé peut aussi
être celle de quelqu'un, et un noyau en difficulté est le plus mauvais auteur d'un système de fichiers.

**Décision.**
- Chaque ligne du noyau va dans un anneau en mémoire (`hal::journal`), toujours, sans verrou. Le port série reste.
- Mino écrit cet anneau sur une clé USB, dans des fichiers qui existent déjà : `JOURNAL\BOOTn.TXT`, faits à leur taille définitive
  par `cargo xtask image --stick`. Il ne change que leurs octets : ni FAT, ni répertoire, ni date.
- Ces fichiers ne sont cherchés que dans une partition GPT de type Basic Data, nommée « MINO » ou « Mino System », en FAT32 : la
  règle de l'ADR-036. Ils doivent être d'un seul tenant. Toute autre clé est en lecture seule.
- **Un seul endroit applique la règle** : `io_manager::journal::Journal`. Aucun autre chemin n'écrit sur une clé USB.
- Le thread du contrôleur USB écrit chaque seconde. Il ne dépend ni d'un programme, ni de win32k, ni d'Io.
- Un chien de garde (`ke::watchdog`) arrête le système quand les threads du noyau ne tournent plus depuis 10 s : un écran STOP
  avec une pile vaut mieux qu'une image figée.
- Les commandes que le pilote de la clé sait donner sont une liste fermée : identifier, lire, écrire, vider le cache.

**Conséquences.**
- ✅ Un blocage laisse une trace, lisible sur n'importe quel système, avec un éditeur de texte.
- ✅ Une coupure de courant n'abîme pas la clé : sa FAT ne change jamais.
- ❌ L'écran STOP n'est pas dans le journal : plus aucun thread ne l'écrirait. On le photographie.
- ❌ Une ligne par seconde au moins use un peu la clé, tant que le noyau a quelque chose à dire.
- ⚠️ Le journal contient les noms des programmes lancés et ceux des réseaux Wi-Fi voisins : il est à son propriétaire, et ne se
  publie pas.
- ⚠️ Un défaut du noyau qui ne dure que dix secondes arrête maintenant le système, là où il se serait remis.

**Alternatives écartées.**
- *Créer et agrandir un fichier* : il faudrait changer la FAT et un répertoire au pire moment.
- *Une partition brute pour le journal* : Mino l'écrirait aussi sûrement, mais aucun système ne l'ouvrirait.
- *Le disque NVMe du PC* : c'est celui d'un autre système, que l'ADR-036 garde en lecture seule.
- *Le service EventLog de ReactOS seul* : il écrit sur `C:`, donc en mémoire, et il ne tourne plus quand le système se fige. Il
  aura les événements du noyau en plus, pas à la place.
- *Écrire l'écran STOP sur la clé* : il faudrait un second pilote USB, sans interruption ni thread. À reprendre si les photos ne
  suffisent pas.

**À valider.** `usb-journal` et `usb-mouse` : seuls les fichiers du journal changent, et une clé étrangère ne change pas d'un octet.
`stuck-dispatch` et `stuck-interrupts` : le chien de garde nomme ce qui tient le processeur. Une vraie clé, sur le PC du
mainteneur.
