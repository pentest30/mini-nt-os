# Mino sur VirtualBox : ce qui tourne, et le bogue de portabilité ouvert

État du démarrage sur VirtualBox 7.2.22 (hôte Windows 10, 2026-11-06), et
l'analyse du bogue qui y arrête la phase 1. Tout ce qui suit vient de runs
réels, journalisés sur COM1.

## Configuration de la VM « Mino »

```bash
VBoxManage createvm --name Mino --ostype Other_64 --register
VBoxManage modifyvm Mino --firmware efi --ioapic on --memory 256 \
  --cpu-profile "Intel Core i7-6700K" \
  --uart1 0x3F8 4 --uartmode1 file serial.log
VBoxManage storagectl Mino --name IDE --add ide --controller PIIX4
VBoxManage storageattach Mino --storagectl IDE --port 0 --device 0 \
  --type hdd --medium mino.vhd
```

- L'image vient de `cargo xtask image` (GPT : ESP + système), convertie par
  `VBoxManage convertfromraw --format VHD`. **IDE, pas SATA** : le noyau
  n'a que le pilote ATA/IDE (AHCI attend M9) — le firmware lit l'ESP
  où qu'elle soit, mais le noyau doit voir le disque.
- `--cpu-profile "Intel Core i7-6700K"` : les profils AMD n'existent pas
  dans la base de cette VBox ; le chemin SYSENTER (ADR-004) s'applique.

## Ce qui marche déjà sur VirtualBox

Le boot UEFI de VBox charge le loader, qui charge le noyau et le ramdisk.
Jusqu'au bogue, tout le chemin suit :

- HAL complet (GDT/IDT/TSS, APIC, PIT, W^X, SWAPGS, SYSENTER) ;
- Mm (PFN, pools, VAD, pagination à la demande) ; Ke (ordonnanceur, APC/DPC) ;
- **le GPT du disque primaire est lu** : `Io: boot partition 2: LBA 100352`,
  `\GLOBAL??\C: -> \Device\HarddiskVolume1` (FAT32 monté),
  `\SystemRoot -> \Device\HarddiskVolume1\WINDOWS` ;
- **GOP 1024×768** (l'écran journal est peint sur le framebuffer VBox) ;
- `smss` lancé, des processus utilisateur créés et schedulés.

L'écran de l'erreur fatale est lisible et symbolisé (l'écran STOP voulu
par le M0), avec la chaîne d'appels.

## Le bogue : les pages `.text` des processus vus par le CPU diffèrent
## de celles que les mêmes tables de pages rendent au noyau

`process_round` (le self-test Ps de la phase 1, inconditionnel) crée des
processus d'images bâties en mémoire (Pe32Builder) et y fait tourner des
threads de 4 instructions :

```text
64 a1 24 00 00 00    mov eax, fs:[0x24]        ; le TID du thread
a3 10 20 40 00       mov [0x402010], eax       ; .data du processus
83 05 00 20 40 00 01 add dword [0x402000], 1
eb ec                jmp 0x401000
```

Sous VBox, chaque thread s'arrête sur une faute de page **en lecture de
`0xFFFFFFFF`**, avec `rip=0x401006` — l'adresse de l'`A3`, qui est un
**store**. Instrumentation (état des registres, octets lus à `0x401000`
par le noyau via le CR3 courant, contenu du TEB et de `.data` au moment de
l'exception) :

- les octets que le noyau lit à `0x401000` sont **exactement le code
  construit** — la traduction vue du noyau est saine ;
- le TEB à `0x7ffde000` est sain (`ExceptionList=0xFFFFFFFF` initial,
  `StackBase=0x110000`), et `rax` contient **le TID du thread** : la
  première instruction a tourné avec une base FS correcte ;
- **`.data` (`0x402000`) est entièrement à zéro** : le store `A3` n'a
  jamais pris effet ;
- le fault dit *lecture* à `0xFFFFFFFF` : aucune instruction du code
  construit ne peut produire cette combinaison.

Donc : entre le moment où les tables de pages sont écrites et
l'exécution, **le CPU a traduit (ou fetché) `0x401000` autrement** que ne
le fait le noyau au moment du journal — divergence qui ne se produit ni
sur QEMU (TCG), ni à 256 Mio avec la même signature qu'à 512 Mio (les
traces changent avec la carte mémoire : nombre de processus touchés,
point de l'assert qui tombe).

Pistes classées pour la prochaine session :

1. **TLB périmé à travers les commutations de CR3** : un drapeau GLOBAL
   posé sur une entrée couvrant `0x401000` (les PTE utilisateur doivent
   n'être jamais globaux — vérifier aussi les tables de pages elles-mêmes),
   ou un PTE réécrit sans `INVLPG` pendant que la traduction est
   cachée (le `flush_all` de `paging.rs` ne couvre que ses propres
   chemins) ;
2. **PCID** : le profil 6700K l'expose ; vérifier que `CR4.PCIDE` reste
   éteint, ou que chaque écriture de CR3 porte le bit 63 (invalidation)
   si le noyau l'allume ;
3. **cache de descripteur de segment** : la base FS écrite dans la GDT
   n'est vue par le CPU qu'au rechargement du sélecteur ; vérifier
   l'ordre base-écrite/rechargement sur le chemin SYSENTER de
   `hal::ring3` et de la commutation (une base périmée ferait fauter la
   lecture `fs:[0x24]` à l'adresse `base+0x24` — mais `rax` dit qu'elle a
   réussi) ;
4. **régions mémoire de VBox** : la carte (`regions=22`, 512 ou 256 Mio)
   diffère de celle de QEMU ; vérifier dans le chargeur qu'aucune plage
   réservée du firmware (runtime services, NvVars) n'est donnée à
   l'allocateur de trames.

Le moyen le plus court de trancher : journaliser au moment de la faute la
**traduction physique** de `0x401000` vue par le noyau (PTE) et le contenu
de la trame physique via l'HHDM — si la trame physique contient le bon
code, c'est le TLB ; sinon, c'est la table de pages.

## Repro

```bash
cargo xtask image --output mino.img          # features par défaut (test-smss)
VBoxManage convertfromraw --format VHD mino.img mino.vhd
# VM ci-dessus, puis : VBoxManage startvm Mino --type headless
# le journal série montre la batteries de self-tests puis le STOP.
```

Réproduit à l'identique sur trois runs (512 Mio : trois processus
touchés ; 256 Mio : un seul, même signature). Les scénarios QEMU
équivalents (smoke, installed-persistence) restent verts.

## Le correctif DS/ES vérifié (855ea5a) — et le bogue GS suivant

Le correctif du trampoline (charger DS et ES avec le sélecteur utilisateur
avant `iretq`) **fonctionne** : les threads de `process_round` tournent sur
VirtualBox, et les seules terminaisons journalisées sont les fautes
**attendues** des self-tests (écriture à NULL → `0xC0000005 [1, 0]`,
débordement de pile → `0xC00000FD`, garde → `0x80000001` à `0x500000`,
DEP → exécution à `0x600000`, assertion, `#UD`). Les threads démarrent
dans le vrai `ntdll` (`LdrInitializeThunk` à `0x7c901000`) et la faute
volontaire d'écriture à `KUSER_SHARED_DATA` est capturée avec les bons
paramètres (`[0xC0000005, 1, 0x7ffe0000]`).

Le boot s'arrête maintenant à l'assert suivant
(`main.rs`, « GS lost across clock interrupts and a system service ») :
le programme charge GS avec le sélecteur du TEB (0x2b, base = TEB par
`set_teb_base`), prend des interruptions d'horloge et un service
(`NtDelayExecution`), puis relit **GS = 0 (sélecteur nul)** et
`gs:[0x18] = 0`. Sur QEMU (TCG), le même test passe : la base et le
sélecteur GS survivent.

Faits établis par l'instrumentation (états des registres à la faute,
marche matérielle des PTE, vue du hook de faute, descripteurs GDT par
SGDT) :

- le sélecteur GS de l'utilisateur vaut 0 **après** la séquence
  horloge + service (le programme l'avait chargé à 0x2b) ;
- `gs:[0x18]` renvoie 0 (via un sélecteur nul, l'accès #GP est attrapé par
  le SEH du programme, qui saute la seconde sauvegarde — d'où le 0 lu) ;
- CR3, les PTE et le contenu physique des pages `.text`/`.data` sont
  sains au moment de chaque faute ; `CR4.PCIDE` est éteint ;
- l'exception vue n'était **pas** un #PF mais le #GP du hook
  (`general_protection` rend les paramètres figés
  `[EXCEPTION_READ_FAULT, u32::MAX]` — d'où le « 0xffffffff » qui a
  égaré la première analyse) ;
- le descripteur CS utilisateur (entrée 3) est intact : `0x00cffb00...`,
  L=0, D=1 — le mode de compatibilité 32 bits est bien en place.

Pistes pour la prochaine session :

1. **Qui met le sélecteur GS à zéro** : le trampoline charge GS nul à
   l'entrée initiale (conforme à `pcr.rs` : « un programme peut charger
   GS » — le programme le fait) ; les sorties de trap restaurent le
   sélecteur sauvé à l'entrée (`mov gs, eax`). Journaliser `mov eax, gs`
   à chaque entrée de trap (la valeur sauvée) et à chaque sortie — la
   première qui rend 0 localise le chemin ;
2. **le couplage SWAPGS/`mov gs`** : l'ordre `swapgs` puis `mov gs, eax`
   recharge la base depuis le descripteur (le TEB, maintenu par
   `set_teb_base`) — vérifier que `IA32_KERNEL_GS_BASE` porte bien le TEB
   pendant le noyau après le premier passage (il ne semble jamais écrit :
   `pcr.rs` l'initialise à 0 et rien d'autre ne l'écrit) ;
3. **reproduire sur QEMU** : le bogue dépend du minutage des
   interruptions ; injecter les interruptions d'horloge au niveau
   utilisateur (QEMU `-icount` ou le moniteur) peut le rendre visible
   sous QEMU et donc débogable au gdbstub.

## Retest avec le diagnostic intégré (7d8fab8) : la sonde passe, le bogue GS isolé

Sur l'image `mino-vbox3` (branche à `7d8fab8`), boot VirtualBox propre :

- **la sonde KUSER_SHARED_DATA passe intégralement** : le dump de
  `log_shared_data_fault` montre `rip=0x0040109e, cr2=0x7ffe026c,
  err=0x7 (utilisateur|écriture|protection)`, les octets à `rip` =
  `a3 6c 02 fe 7f` (le store `mov [SharedUserData->NtMajorVersion], eax`
  exact), `ds=0x23, es=0x23, fs=0x2b` — **base de segment cachée et flux
  d'instructions sains** : la distinction vouloe par le diagnostic est
  tranchée du côté « rien de périmé » ;
- **l'assert GS échoue** : « GS lost across clock interrupts and a system
  service » — le programme a chargé GS = 0x2b (sélecteur du TEB, base
  maintenue par `set_teb_base`), la première lecture `gs:[0x18]` rend le
  TEB, puis **après des interruptions d'horloge et `NtDelayExecution`**,
  il relit **sélecteur GS = 0 (nul)** et `gs:[0x18] = 0` ;
- les fautes attendues des self-tests (NULL, débordement, garde, DEP)
  continuent d'arriver avec leurs signatures justes.

Le mécanisme à chercher : quel chemin remet le **sélecteur** GS à nul
entre les deux lectures — la paire `swapgs`/`mov gs, eax` de la sortie de
trap (eax = la valeur sauvée à l'entrée), la porte de l'horloge (son
entrée/sortie à elle), ou la sortie SYSEXIT (qui ne recharge pas les
segments) — sur un profil CPU où l'émulation des registres de segment est
stricte. Sur QEMU (TCG), le même enchaînement conserve 0x2b.

À noter, indépendant du noyau : le chargeur gèle parfois **en plein milieu
de sa ligne** « paging: PML4 at » (écran et série au même octet, CPU de la
VM à 0 %, vCPU en HLT), sur la même image qui passe à d'autres boots —
flakiness UEFI/UART de VBox, à rejouer plutôt qu'à déboguer.

## Résolu : le boot complet sur VirtualBox (e0b0b73)

La cause du « GS perdu » était **DS rendu nul** : une transition vers du
code noyau 64 bits invalide les sélecteurs de données sauvegardés, et les
stores du programme (via DS) #GPtaient — le SEH du programme sautait les
sauvegardes, d'où les slots à zéro lus comme « GS = 0 ». Le correctif
`e0b0b73` (recharger DS/ES depuis le SS utilisateur de la trame IRET à
**tous** les retours utilisateur) ferme la famille ouverte par le
correctif du trampoline (855ea5a).

Vérifié sur l'image `mino-vbox3` : `kernel: phase 1 done`, tous les
self-tests (y compris `process_round`, la sonde KUSER_SHARED_DATA et le
test GS), smss (36 services), et le lanceur dessiné sur le framebuffer
VBox. La fenêtre du launcher s'affiche et répond.

## Le boot sur le disque installé : la batterie smoke passe au ramdisk

Sur un boot dont `C:` est le volume **installé** (le disque secondaire où
l'installeur a écrit), la batterie smoke héritée bugcheckait : son programme
`files.exe` ouvre `KERNEL.BIN` relatif à la racine de `C:`, qui ne porte pas
les fichiers de test sur un volume installé. Le fixture déterministe est le
**ramdisk** (le loader y charge `fat.img` à chaque boot, `KERNEL.BIN` y est
toujours) : le programme ouvre désormais `\Device\Ramdisk0\` (le `\` final
fait ouvrir la racine par le parse du périphérique — ouvrir le périphérique
seul rend un Device, pas un File : OBJECT_TYPE_MISMATCH) et ses chemins
relatifs. La batterie passe ainsi quel que soit ce que `C:` porte. De même,
l'ESP virtuelle FAT16 de QEMU ne se monte pas (le lecteur FAT du noyau ne
lit que du FAT32) : la copie des fichiers de boot la saute avec journal
sous QEMU et les copie sur VBox (l'ESP GPT de l'image installée est
FAT32). Dettes notées : un cache de secteurs FAT (la copie d'un arbre
relit la FAT par cluster, lente en PIO) et l'affichage à l'écran des
refus du moteur.

## La copie des fichiers (lot 4-2) : le moteur écrit, le blocage à déboguer

Le moteur de copie est écrit : `io::install::copy_files(number, token)` —
la même revalidation que la préparation, les tables GPT du disque cible
relues (les volumes du plan), les deux fichiers de boot de l'ESP de
démarrage vers l'ESP cible (quand elle est montageable en FAT32 — l'ESP
virtuelle FAT16 de QEMU ne se monte pas : sautés avec journal), puis
l'arbre WINDOWS du volume de démarrage vers le volume système cible, chaque
fichier vérifié à la relecture de son entrée.

**Le blocage restant** : `copy_dir` entre dans `/WINDOWS/SYSTEM32/CONFIG`
et ne ressort pas — aucune sortie pendant des minutes (les deux CPU QEMU,
900 s), la copie de l'arbre ne progresse pas au-delà. Le fixture: la liste
du répertoire CONFIG passe (les entrées sont connues), le premier fichier
est SYSTEM (212 Kio). L'analyse n'a pas identifié la boucle : les chemins
de la copie sont bornés (le cache FAT en mémoire, les écritures
périphériques par cluster). **L'outil : le gdbstub de QEMU (`-s -S`) sur le
scénario installer-ui, point d'arrêt dans `copy_dir`** — la pile et le
compteur de boucle diront quelle itération tourne. Le vCPU est-il en boucle
ou bloqué : `VBoxManage metrics` sur la VM en état de copie a rendu 0 %
(dans HLT?) — sous QEMU, le gdbstub tranchera.

Le cache FAT de `FatVolume` (la dette M4) est en place : la première
copie de la FAT en mémoire, les entrées lues/écrites dedans, les secteurs
sales écrits à chaque copie de FAT au flush et à la drop (un remontage
frais les voit). 48 tests io verts, clippy propre.

## Résolu : la copie et le disque installé sous VirtualBox

Deux causes, l'une derrière l'autre.

**L'installateur tué en pleine copie.** Les échantillons de RIP
(`VBoxManage debugvm Mino getregisters rip`, symbolisés avec le `kernel.elf`
extrait de l'ESP de l'image) ne tombaient que dans des boucles `hlt` et
l'interruption d'horloge : le thread de la copie ne tournait plus. Le
journal série le disait : `[m4] SMSS.EXE: the process did not end within
10 s (of its start or the last key): terminated`. `cargo xtask image`
construisait le noyau avec `test-smss` seul ; la sonde qui lance `smss`
termine `smss`, `csrss` et le programme initial (ici `SETUP1.EXE`) 10 s
après la dernière touche — juste pour un scénario, fatal à une copie de
plusieurs minutes sans touche. Sous QEMU, la copie finissait avant ces 10 s ;
elle ne le fait plus depuis que l'arbre copié a grandi (44 Mo) : la sonde
compte maintenant chaque étape du moteur de l'installateur comme une touche
(`io::install::last_step_time`, un morceau d'1 Mio copié au plus par étape).
La feature noyau `interactive` fait attendre la sonde sans délai ;
`cargo xtask image` la met par défaut (`test-smss,interactive`). Le
scénario `interactive` (`WAIT1.EXE`, 12 s sans touche) le vérifie ; sans la
feature, il échoue (vérifié par mutation).

**Le PIO lent.** Une fois la copie laissée vivre, elle prenait 260 s, et le
démarrage du disque installé lisait `C:` pendant des minutes (tous les
échantillons dans `hal::ata::AtaDrive::read_sectors`). Chaque mot passait
par un `in`/`out` à lui : 256 sorties de VM par secteur sous VT-x. Un
secteur passe maintenant par un seul `rep insw`/`rep outsw` (`hal::ata`).

Mesuré sous VirtualBox (VM `Mino`, 256 Mo, IDE PIIX4, démarrage sans
fenêtre, touches par `VBoxManage controlvm Mino keyboardputscancode 1c 9c`) :

| | Avant | Après |
|---|---|---|
| Copie de l'installation (82 Mo : fichiers de boot 44 Mo, système 37,6 Mo) | tuée à 10 s, puis 260 s | 17 s |
| Démarrage du disque installé jusqu'à `[setup] ready` | plus de 4 min, toujours en lecture | 21 s |

Le disque installé démarre seul en maître primaire : le micrologiciel
trouve `EFI/BOOT/BOOTX64.EFI` sur l'ESP de la cible, le chargeur y charge
`kernel.elf` et `fat.img`, le noyau monte `C:` sur la partition système
(`Io: GPT system partition 2: LBA 100352`).

Quand le média d'installation reste maître primaire et la cible maître
secondaire, le reset de **Finish** peut encore lancer `BOOTX64.EFI` du média.
La copie place désormais `MINO.TAG` sur l'ESP cible. Le chargeur du média
préfère toute ESP qui porte ce marqueur et charge son `kernel.elf` et son
`fat.img` : aucun détachement manuel ni changement d'ordre des disques n'est
nécessaire. Le scénario `installer-finish` garde les deux disques attachés
pendant les deux boots pour reproduire cette topologie VirtualBox.

Restent : au premier démarrage, une cible vierge en maître secondaire
laisse `C:` sur le ramdisk (le noyau essaie le secondaire d'abord, puis ne
revient pas au GPT du primaire) ; après la phase 1, l'ancien `CMD.EXE`
(`syscall.rs`, `nt_read_file`) lit lui-même le clavier PS/2 en boucle `hlt`
et peut prendre des touches à win32k (sans effet avec `interactive`, qui
retient la phase 1 tant que le programme initial tourne).

## Résolu : le curseur qui bute avant le haut de l'écran (la souris absolue)

Avec la souris PS/2 seule, VirtualBox ne transmet que des déplacements. Le
curseur de Mino part du centre de l'écran, le pointeur de l'hôte d'ailleurs :
les deux se décalent, et quand le pointeur de l'hôte sort de la fenêtre de la
VM, le curseur de Mino s'arrête avant le bord (« il ne peut pas aller au
sommet »). Le noyau n'y était pour rien : 2000 px vers le haut envoyés par
l'API (`IMouse::PutMouseEvent`) mènent bien le curseur en y = 0, et le
scénario QEMU équivalent aussi.

La correction est celle des additions invitées : la souris absolue de VMMDev
(`abi::vmmdev`, `hal::pci`, `hal::vmmdev`, pilote `drivers/input/vboxmouse`).
Au démarrage, le thread d'entrée brute trouve VMMDev (PCI 80EE:CAFE, BAR0),
s'annonce (`ReportGuestInfo`, sans quoi VMMDev refuse le reste), puis dit
qu'il lit des positions absolues (`SetMouseStatus`, `GUEST_CAN_ABSOLUTE`).
L'hôte signale chaque position par un paquet PS/2 vide ; à chaque paquet, le
pilote lit `GetMouseStatus` et, si l'intégration de la souris de l'hôte est
active (`HOST_WANTS_ABSOLUTE`), en fait un `MOUSE_MOVE_ABSOLUTE`
(0 à 0xFFFF), que win32k ramène à l'écran (`mouse::absolute_position`). Les
boutons et la molette restent ceux du paquet. L'hôte cache son pointeur :
c'est le curseur logiciel de win32k qui se voit.

Vérifié sous VirtualBox 7.2 (VM `Mino`, souris `ps2mouse`) :
`[boot] raw input thread: VirtualBox's absolute mouse (VMMDev)`,
`IMouse.AbsoluteSupported` passe à 1 ; `PutMouseEventAbsolute(101, 51)` met
la pointe de la flèche en (100, 50) ; un clic absolu sur Next de l'assistant
donne `[setup] click primary`. Sous QEMU, pas de VMMDev : la souris reste
relative (scénarios `mouse`, `keyboard`).

Un programme en plein écran a toute la souris. Avec l'intégration, le pointeur
de l'hôte s'arrête au bord de la fenêtre de la VM, et la vue d'un jeu qui
tourne avec la souris s'arrête avec lui (*Ghost Recon*, 2026-12-23). Tant qu'un
programme tient l'écran par `CDS_FULLSCREEN` dans un autre mode que celui du
bureau (`win32k::display_settings::full_screen`), le thread d'entrée brute dit
à VMMDev que Mino ne lit plus de positions absolues (`SetMouseStatus` sans
`GUEST_CAN_ABSOLUTE` : `vboxmouse::VBoxMouse::announce`). VirtualBox capture
alors la souris au premier clic dans la fenêtre, comme pour un système sans
additions invitées ; la touche hôte (Ctrl droit) la rend. Le retour au mode du
bureau remet l'intégration. Le journal série le dit : `[input] VirtualBox
mouse: relative, for a full-screen program`, puis `absolute again`. Vérifié sur
une copie de la VM du jeu : `IMouse.AbsoluteSupported` passe à 0 avec le mode
de 640×480 ; à la fermeture du jeu, le mode du bureau et l'intégration
reviennent.
Un programme en plein écran au mode du bureau n'est pas reconnu : couper
l'intégration à la main (Ctrl droit + I).

Pas encore : `SetPointerShape` (la forme du curseur chez l'hôte), le nouveau
protocole (l'interruption de VMMDev au lieu du paquet PS/2 vide),
`ReportGuestInfo2`.

## Résolu : l'interruption d'horloge livrée après la baisse de l'IRQL (Hyper-V)

Vu le 2026-12-23 sous VirtualBox 7.2.22, hôte Windows 11. Le démarrage s'arrêtait en phase 1, au premier auto-test
de l'horloge (`tpr_self_test`) : « pending clock interrupt not delivered on IRQL drop ».

**L'hôte.** La sécurité basée sur la virtualisation de Windows y est active, et Hyper-V garde VT-x. VirtualBox passe
alors par l'API de Hyper-V (`VBox.log` : « VT-x is not available », « Snail execution mode is active! », « APIC
emulation mode: VirtualBox »).

**La cause.** VirtualBox émule l'APIC lui-même. Lu dans son journal et déduit des mesures : une écriture de CR8 ne lui
rend pas la main, et il n'apprend la baisse de l'IRQL qu'au retour suivant du processeur. L'interruption en attente
arrive donc en retard, sans être perdue. Mesuré sur 200 baisses de HIGH_LEVEL, une interruption en attente à chaque
fois : aucune livrée en moins de 1,1 ms, 4 entre 1,1 et 5 ms, 196 au-delà de 5 ms, la plus longue à 13,6 ms.

**La correction.** `tpr_self_test` et `clock_self_test` lisaient le temps d'interruption juste après la baisse. Ils
passent maintenant par `hal::timer::clock_interrupt_unmasked` : l'interruption est prise, ou elle l'est avant d'être
restée en attente pendant 30 (ou 100) périodes de l'horloge
(des millisecondes du TSC depuis que l'horloge n'a plus de période, ADR-028). Une interruption encore masquée échoue toujours. Les
auto-tests passent sous VirtualBox. Un processeur réel et QEMU la prennent à la baisse même, comme avant.

**Les périodes de l'APIC.** Avec cette correction, quatre démarrages ont passé, puis `clock_self_test` en a arrêté deux :
« 100 periods masked advanced the interrupt time by 931079 x 100 ns », puis 987 358. Il masquait l'horloge pendant 101
périodes du timer de l'APIC et demandait 100 ms au temps d'interruption. Le temps d'interruption suit le TSC, et la
calibration de ces deux démarrages était à 0,4 % de la fréquence que donne VirtualBox : ces périodes ont été comptées de
1 à 7 % trop vite. VirtualBox accélère l'horloge de ses timers quand elle a pris du retard, et d'autres compilations
chargeaient l'hôte ; c'est l'explication probable, pas vérifiée. L'auto-test masque maintenant l'horloge pendant 100 ms
du TSC.

Par mutation, en CI : si le temps d'interruption est compté par interruptions, il n'avance que de 1 ou 2 ms et
l'auto-test échoue toujours. Il ne voit plus un TSC calibré trop vite, ce que l'ancien voyait au-delà de 1 % environ :
l'attente et le temps d'interruption suivent maintenant le même compteur. Le scénario `clock-rtc` le voit, contre le
RTC, à 0,1 % et dans les deux sens, mais il ne tourne qu'en CI, pas à chaque démarrage.

**Ce qui reste.** Sur un tel hôte, une interruption levée à DISPATCH_LEVEL ou plus peut attendre une dizaine de
millisecondes après la baisse de l'IRQL. Les minuteries et le son peuvent y être moins réguliers ; ce n'est pas mesuré.

## Contourné : l'horloge virtuelle s'arrête quand un thread occupe le dernier processeur (Hyper-V)

Vu le 2026-12-25 sous VirtualBox 7.2.22, le même hôte Windows 11 que ci-dessus, une machine à quatre processeurs. Le
défaut est dans VirtualBox, pas dans Mino. **Une machine à un processeur ne l'a pas** ; celle du mainteneur en a un.
Mino le contourne en retirant le dernier processeur, dans VirtualBox seulement et seulement s'il montre le défaut.

**Le symptôme.** Direct3D 9 par la carte 3D : une trame vide prenait 673 ms à quatre processeurs, 13 à un seul
([`m8-carte-3d.md`](m8-carte-3d.md#wined3d-par-la-carte)). Le thread de rendu attendait l'autre par `Sleep(0)`, comme le
font les jeux, et l'interruption d'horloge du premier processeur arrivait jusqu'à 3,3 secondes en retard.

**Ce que montre une sonde sans 3D.** Un thread, tenu par son affinité sur chaque processeur à son tour, l'occupe
pendant 2,5 s. Le plus long temps sans que l'horloge avance, en millisecondes :

| Processeur occupé | Calcul seul | `Sleep(0)` | QueryPerformanceCounter | PeekMessage |
|---|---|---|---|---|
| 0, sur quatre | 15 | 34 | 19 | 17 |
| 1 | 14 | 15 | 15 | 18 |
| 2 | 17 | 15 | 19 | 15 |
| **3, le dernier** | **2 484** | **2 494** | **2 469** | **2 500** |
| 0, dans une machine à un seul | 36 | 31 | 35 | 31 |

Un second run à quatre processeurs dit la même chose : 14 à 27 ms sur les trois premiers, 1 125 à 2 241 sur le dernier.

**La cause, vue de l'hôte** (`VBoxManage debugvm Mino-ICDSVGA info activetimers`). Pendant que le dernier processeur
calcule, le timer de l'APIC du premier est bien armé : Mino a fait ce qu'il devait. Mais l'horloge virtuelle dont ces
timers dépendent (« VrSy ») n'avance que de 15 ms en 1 139 ms réelles ; avec elle s'arrêtent les timers de tous les
APIC, le PIT et le RTC.

**La cause, lue dans le code publié de VirtualBox** (branche `main`, le 2026-12-25 ; il est sous GPL, lu comme une
spécification, rien n'en est repris). Tous les timers sont exécutés par le thread de l'hôte d'un seul processeur virtuel,
le dernier. Quand un timer est dû, celui qui le voit pose un drapeau pour ce thread, sans toujours le réveiller :

- un autre processeur qui lit l'horloge ou programme un timer (`TMAll.cpp`) pose le drapeau, et demande de ne pas
  interrompre le dernier s'il exécute le système invité ;
- le réveil (`VMR3Emt.cpp`, la méthode d'attente « global1 ») respecte cette demande pour un processeur que Hyper-V
  exécute : il ne fait rien ;
- le timer de l'hôte, toutes les 10 ms, semble n'interrompre ce processeur que si le drapeau n'est pas encore posé.

Dès qu'un autre processeur l'a posé en premier, plus personne n'interrompt le dernier. Il ne voit le drapeau qu'en
sortant de lui-même, ce qu'un calcul ou un appel système ne fait pas, puisque Hyper-V les exécute sans VirtualBox. Les
mesures ci-dessous sont compatibles avec cette lecture. Pas vérifié : que la 7.2.22 a exactement ce code, et la règle du timer de l'hôte.

**La preuve de bout en bout.** Le même programme Direct3D, tenu sur les trois premiers processeurs
(SetProcessAffinityMask), passe de 673 à 21,9 ms par trame vide, et le plus long retard de l'horloge de 3,3 s à 15 ms.

**Ce que cela touche.** Dans une machine à plusieurs processeurs, sur un hôte où Hyper-V garde VT-x : toute attente
bornée, les minuteries et le son, dès qu'un programme occupe le dernier processeur sans attendre. Les threads de
llvmpipe le font aussi.

### Ce qui a été essayé

Mesuré le 2026-12-25, PC sur secteur, quatre processeurs, par un noyau instrumenté (pas dans le dépôt). « Arrêt » est le
plus long temps sans que l'horloge avance, pendant qu'un thread occupe le dernier processeur 1,5 s.

**Ce qui fait repartir l'horloge** : une sortie vers VirtualBox du dernier processeur, une toutes les 2 ms. Un autre ne
peut pas la faire pour lui.

| Une sortie toutes les 2 ms | Sur le dernier | Sur le processeur 1 |
|---|---|---|
| Lire l'identifiant de l'APIC | 13 à 22 ms d'arrêt, pour toutes ces sorties | 701 ms (la durée de l'essai) |
| Lire le port 80h | idem | 571 |
| CPUID | idem | 701 |
| Écrire l'EOI | idem | 700 |
| Une IPI au processeur 0 | idem | 701 |
| **Une IPI au dernier** | idem | **14** |

**Le témoin de cette série n'a pas gelé** : le dernier processeur, occupé de la même façon sans aucune sortie, a laissé
l'horloge avancer toutes les 16 ms environ (34 ms au plus long) pendant les 700 ms de son essai. Le gel ne commence donc
pas toujours aussitôt ; pourquoi, ce n'est pas établi. La colonne « sur le dernier » ne prouve donc rien à
elle seule. Le tableau suivant est plus sûr : dans un même démarrage, la lecture de l'APIC et le guetteur y font avancer
l'horloge pendant 1,5 s, et un calcul seul, remesuré à la fin, l'arrête 1 500 ms.

Une sortie du dernier processeur prend 0,5 à 0,6 ms (elle exécute aussi les timers en retard), 1,2 ms pour une IPI à
lui-même ; celles du processeur 1, 0,1 à 0,17 ms, et 0,56 ms pour une IPI au dernier.

| Voie | Arrêt, un calcul seul | Arrêt, `Sleep(0)` ou appels courts | Prix | Verdict |
|---|---|---|---|---|
| Rien | 1 500 ms | 1 500 | — | le défaut |
| Lire l'APIC au retour en mode utilisateur, si l'horloge a plus de 2 ms de retard | **1 500** | 14 | 23 à 63 cycles par appel système court, soit 3 à 7 % (9 à 24 ns), sur tous les processeurs (un seul démarrage, avec puis sans ; d'un démarrage à l'autre, le même appel sans rien a varié de 957 à 1 882 cycles) | un calcul arrête encore l'horloge |
| Une horloge propre au dernier processeur, toutes les 1 ms | **1 500** | pas mesuré | — | sans effet : son timer dépend de l'horloge arrêtée |
| Un processeur inactif qui guette l'horloge au lieu de s'arrêter, et envoie une IPI au dernier | 13 | 16 | un cœur de l'hôte occupé en permanence, et la boucle d'attente de Ke changée | trop cher |
| **Retirer le dernier processeur** | — (il ne calcule plus) | — | un processeur virtuel, 0,3 à 0,7 s au démarrage | **retenu** |

Réglages de VirtualBox, sans rien changer à Mino : les méthodes d'attente 3 (« old ») et 4 (« method1 »)
(`VBoxInternal/VM/HaltMethod`) laissent l'horloge arrêtée 2 000 ms sur 2 000 ; la méthode 2 empêche la machine de
démarrer ; `VBoxInternal/TM/TimerMillies` à 1 avec un plafond de 95 % du processeur (`--cpuexecutioncap`) la laisse arrêtée
1 983 ms. Aucun ne suffit.

### Le contournement

`ntoskrnl::smp::retire_the_clock_processor`, au démarrage, avant que les autres processeurs prennent des threads :

1. Hors de VirtualBox (VMMDev absent du bus PCI) ou avec un seul processeur, il ne fait rien.
2. Le dernier processeur calcule et regarde les interruptions d'horloge du premier. Il en faut au moins une toutes les
   10 ms ; 100 ms sans aucune, trois fois de suite, montrent le défaut. Une seule fois 500 ms sans tel silence, et
   l'horloge marche : tous les processeurs restent. C'est le cas attendu d'un VirtualBox qui a VT-x pour lui, ou d'une
   version corrigée ; aucun des deux n'a été essayé.
3. Si le défaut est là, ce processeur se retire (`hal::smp::retire`) : son horloge masquée, il quitte les processeurs
   démarrés et s'arrête, interruptions masquées. Son thread de l'hôte ne fait plus que les timers.

L'ordonnanceur n'est pas touché : Mino a un processeur de moins, comme si la machine ne l'avait pas. Les programmes en
voient un de moins aussi. Le journal série le dit : « `the clock stops while processor 3 computes` », puis
« `processor 3 retired: 3 left` ».

**Résultat.** `SMPCLK1.EXE` (`tests/native/smpclk1.c`) passe. Le plus long arrêt, en millisecondes :

| Processeurs de la machine | Avant | Avec le contournement | Mino en utilise |
|---|---|---|---|
| 4 | 18 ; **2 000** sur le dernier | 28 | 3 |
| 5 | pas mesuré | 25 | 4 |

Direct3D 9 par la carte 3D, dans la même machine à quatre processeurs, qui rendait la mesure inutilisable :

| Par la carte | Avant | Avec le contournement |
|---|---|---|
| Une trame vide de `D3D2.EXE` | 673 ms | 18,3 / 18,8 / 20,7 ms |
| Sa scène | deux runs sur trois pas finis en 110 s | 43 / 47 / 44 images par seconde |
| La scène de jeu de `D3D3.EXE` | aucun run fini | 11,3 / 12,0 images par seconde |

Ce sont les vitesses des mêmes sondes tenues à la main hors du dernier processeur
([`m8-carte-3d.md`](m8-carte-3d.md#à-quatre-processeurs)). Un noyau se compilait à côté du premier run de `D3D2.EXE`.
`D3D3.EXE` était sur le disque sous le nom `D3D1.EXE`, le chemin où elle se relance changé pour cela. Son passage par
llvmpipe va au bout aussi : 2,0 images par seconde (un run).

**Le prix.** Un processeur virtuel, que le mainteneur peut rendre en en donnant un de plus à la machine : arrêté, il ne
coûte presque rien à l'hôte (attendu, pas mesuré). Au démarrage, 0,3 à 0,4 s pour l'essai, et 0,3 s de plus quand le
contrôle de l'horloge est refait (six démarrages sur neuf). Rien par appel système.

**Ce qui reste.**

- L'essai arrête lui-même l'horloge 0,3 s, et VirtualBox l'accélère ensuite pour rattraper ce retard : 62 à 89
  interruptions en 300 ms sur onze démarrages à quatre processeurs, 41 à 45 sur un à cinq. Au-delà de 75, le contrôle de
  l'horloge au repos échouait. Il se refait donc, cinq fois au plus, après un retrait seulement ; la seconde mesure a
  toujours suffi (41 à 51).
- Un hôte si chargé qu'il arrête trois fois de suite le premier processeur 100 ms ferait perdre un processeur pour rien,
  jusqu'au démarrage suivant.
- À l'inverse, le gel ne commence pas toujours aussitôt (le témoin plus haut) : un essai qui ne le verrait pas en 500 ms
  garderait le processeur, et le défaut avec. Ce n'est arrivé à aucun des douze démarrages essayés à quatre et à
  cinq processeurs.
- Le noyau ne revient pas sur sa décision avant le prochain démarrage.
- L'écran STOP et l'extinction après un retrait sont lus, pas essayés : `hal::ipi::freeze_others` ne s'adresse qu'aux
  processeurs encore démarrés, et n'attend pas de réponse.

**Vérifié sans VirtualBox** par le scénario `retire-processor` : la feature `test-retire-processor` fait l'essai sous QEMU,
dont l'horloge ne s'arrête pas (l'essai doit le dire), puis retire le processeur quand même ; les trois autres
ordonnancent.

**Le choix du mainteneur.** Garder ce contournement, ou une machine à un processeur (rien à changer, c'est sa machine
d'aujourd'hui). Dans les deux cas, le vrai remède est chez VirtualBox : le rapport de bogue est à faire, avec
`SMPCLK1.EXE` et la cause ci-dessus. Une fois corrigé, l'essai gardera tous les processeurs de lui-même, et le
contournement pourra partir.

**À deux et à trois processeurs**, la même machine ne démarre pas : le firmware de VirtualBox s'arrête avant Mino (« X64
Exception Type - 0D », dans `CpuDxe`), deux fois sur deux à chaque nombre. À quatre et à cinq, elle démarre.

## Corrigé : le chargeur s'arrêtait quand le firmware refuse un texte

**Vu** le 2027-01-01 (un processeur, EFI, VirtualBox 7.2.22) : l'écran reste sur le logo de VirtualBox, avec le journal du
chargeur, qui finit par « bootloader: panicked at …uefi-0.26.0\src\logger.rs:107 » et « called `Result::unwrap()` on an `Err`
value ». Le noyau n'a pas démarré, et rien n'est écrit sur le disque. La machine éteinte et relancée démarre. Une copie de
cette machine s'est arrêtée ainsi une fois sur trente démarrages.

**La cause.** Le chargeur écrit son journal sur la console du firmware. Les deux fois, la console a rendu une erreur
sur la même ligne, « loader: kernel symbols at », et le journal de la crate `uefi` panique alors : c'est sa feature par défaut
`panic-on-logger-errors`. Son code dit que la console de VirtualBox perd parfois du texte et rend `EFI_DEVICE_ERROR` ; Mino
n'a pas relevé le code de l'erreur.

**Fait.** Le chargeur se construit sans cette feature (`Cargo.toml` : `default-features = false`) : la ligne est perdue, le
démarrage continue. `cargo xtask lint` refuse un chargeur qui l'a, d'où qu'elle vienne (`xtask/src/loader.rs`, sur les
features que `cargo` retient).

**Vérifié** sous QEMU, avec une console provisoirement remplacée par une autre qui rend `EFI_DEVICE_ERROR` : une seule erreur
arrête l'ancien chargeur avec le même message ; le nouveau démarre le noyau, même quand chaque texte échoue.
