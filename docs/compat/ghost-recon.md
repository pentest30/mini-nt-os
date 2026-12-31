# Ghost Recon (2001) — notes de compatibilité

Jeu de référence du jalon M8 ([05 — Feuille de route](../05-feuille-de-route.md#m8--multimédia-et-jeux)).
Ce fichier conserve ce que l'ancienne architecture (Win32 dans le noyau, commit `6d3e235`) a appris sur le jeu,
comme le demande l'audit ([04 §5](../04-audit-reutilisation.md#5-la-connaissance-à-conserver-sans-le-code)).
Le code correspondant disparaîtra, pas ces informations.

## Version visée

- **Version GOG 1.4, sans DRM**, pour le premier critère du M8. La version disque utilise SafeDisc v2, hors périmètre
  ([01 — Vision](../01-vision.md#ce-qui-nest-pas-dans-le-périmètre)) : le mainteneur, qui n'avait que celle-ci, l'a
  fait essayer jusqu'au contrôle de SafeDisc ([plus bas](#le-cd-du-mainteneur-safedisc-v2-le-2026-12-12)). Il a
  l'installeur GOG 1.4 depuis le 2026-12-22 ([plus bas](#la-version-gog-14-du-mainteneur-le-2026-12-22)).
- Lancement avec `-nointro` pour sauter les vidéos d'introduction. Sous l'ancienne architecture, elles plantaient faute de `ddraw.dll`.
  À revérifier quand `ddraw` (Wine, via ReactOS) sera disponible (ADR-006).
- Un `dbghelp.dll` présent dans le dossier du jeu entre en conflit : le renommer en `dbghelp.old.dll`.

## Le CD du mainteneur (SafeDisc v2), le 2026-12-12

Le mainteneur n'a que le CD de 2001 (version européenne en anglais, octobre 2001), protégé par SafeDisc v2. Il a choisi
le 2026-12-12 de s'en servir jusqu'au contrôle de SafeDisc (« CD up to SafeDisc »), sachant que le premier critère du
M8, qui vise la version GOG 1.4, n'est pas atteignable ainsi.

**Règles suivies.** SafeDisc n'est pas contourné : ni patch « no-CD », ni exécutable du jeu modifié, rien dans Mino qui
imite `secdrv.sys` ou la signature du disque. Le jeu s'arrête là où SafeDisc l'arrête, et on le documente. Les fichiers
du CD sont ceux du mainteneur : jamais dans le dépôt, jamais dans une image publiée, jamais envoyés ailleurs.

### Le CD sur le disque du scénario

`cargo xtask fetch-ghost-recon --from DIR` (ou `MINO_GHOST_RECON_CD=DIR`) prend les fichiers d'un répertoire où ils
ont été copiés du CD. Il vérifie la taille et le SHA-256 de chacun (35 fichiers, `xtask/src/ghost_recon.rs`), puis
les copie dans `third_party/ghost-recon/cd/`, ignoré par Git, avec un tampon `cd.sha256`. Rien ne se télécharge.
Le scénario `ghost-recon` (`requires = userland, native, ghost-recon`) les met dans `C:\GRECON` d'un disque système
qui porte tout l'arbre de ReactOS et 1 400 Mio libres. Sans eux, le scénario est sauté.

L'installeur est InstallShield 6.30 : `Setup.exe`, `ikernel.ex_` (le moteur), le script `Setup.inx` et les cabinets
`data1` et `data2`. SafeDisc v2 se voit dans `GhostRecon.exe`, que l'installeur copie depuis la racine du CD (ses
sections `stxt371` et `stxt774`), et dans `00000001.TMP`, `drvmgt.dll` et `secdrv.sys`, qui sont de Macrovision.

Deux répertoires du CD restent dehors :
- `directx8\` : le redistribuable DirectX 8.0, de Microsoft ;
- `ubicom\` : l'installeur du client ubi.com, dont le cabinet porte les runtimes C et C++, MFC et ATL de Microsoft.

`data2.cab` (524 Mio) va tel quel. Il porte les fichiers du jeu, et donc les DLL que l'installation met dans son
répertoire (la liste est plus bas). La session du M8 l'a choisi et le mainteneur l'a confirmé le 2026-12-12 (« Oui, tel
quel »). Le précédent est le banc du M7 : ses disques de test portent l'installeur d'OpenOffice, qui porte et lance
`vcredist_x86.exe` ([`applications.md`](applications.md), « Plus de 64 threads »). La règle « aucun binaire
Microsoft » (CLAUDE.md, règle 1) vise le dépôt et l'image de Mino : ici, ce sont les fichiers du mainteneur, sur un
disque de test construit chez lui. Les conditions :
- le redistribuable DirectX 8 n'est jamais lancé : il n'est pas sur le disque. Le banc répond « No » à un dialogue qui
  parle de DirectX ou d'ubi.com, et termine un `DXSETUP.EXE` ou un `DSETUP*` qui démarrerait ;
- `dbghelp.dll` est renommé `dbghelp.old.dll` après l'installation et avant le premier lancement du jeu (voir
  « Version visée »). Le banc vérifie qu'il n'est plus là, et ne lance pas le jeu sinon.

### Le banc

`tests/native/grbench.c` (`GRBENCH.EXE`) est le shell de la session d'Administrator (`session =`, deux démarrages). Il
ne juge rien et ne contourne rien :
- il lance `C:\GRECON\Setup.exe` comme une personne le ferait depuis le CD ;
- il répond à chaque page de l'assistant qui attend depuis 10 s par son bouton par défaut (DM_GETDEFID : Next, Yes,
  Finish). Un dialogue sans bouton par défaut, ou une barre de progression avec seulement Cancel, attend ;
- il journalise les processus qui viennent et partent (le moteur d'InstallShield, ce que lance le jeu) avec leur code
  de sortie, les fenêtres à l'écran et les textes des dialogues ;
- après l'installation, il liste les programmes et les bibliothèques installés, met `dbghelp.dll` de côté, puis lance
  le jeu avec `-nointro` dans son répertoire et le regarde 240 s.

Le noyau journalise chaque service sans handler à son premier appel, et chaque exception qui termine un processus. Les
marqueurs du scénario disent jusqu'où le jeu va.

### La route

Les runs se font sur le PC du mainteneur, avec WHPX (`--accel whpx`, un processeur) : sous TCG, l'extraction des
cabinets prendrait plus que le délai du scénario (4 h).

**L'installation** demandait quatre corrections de Mino, chacune dans sa PR avec son test :

| Ce qui bloquait | La correction | PR |
|---|---|---|
| `services.exe` ne démarrait aucun service : il leur parle par TransactNamedPipe | FSCTL_PIPE_TRANSCEIVE (`io::npfs`) | [247](https://github.com/pentest30/mini-nt-os/pull/247), ses tests dans la [256](https://github.com/pentest30/mini-nt-os/pull/256) |
| RpcSs, qui lance les serveurs COM d'un autre processus, ne démarrait pas sous NetworkService | Se lit les privilèges dans le jeton qu'emprunte le thread | [262](https://github.com/pentest30/mini-nt-os/pull/262) |
| Le moteur d'InstallShield (`IKernel.exe`, un serveur COM local) démarrait, mais `oleaut32` ne marshalait pas son interface (0x80029c4a) : la bibliothèque de types du moteur importe `stdole32` | `minoinit` enregistre `actxprxy` et les bibliothèques de types d'OLE Automation (scénario `com-local-server`) | [263](https://github.com/pentest30/mini-nt-os/pull/263) |
| Chaque fichier installé était copié puis effacé au lieu d'être renommé (« Forcing copy ») | NtSetInformationFile(FileRenameInformation) | [259](https://github.com/pentest30/mini-nt-os/pull/259) |

Les runs de l'installation :

| Run | Ce qui change | Résultat |
|---|---|---|
| 5 (2026-12-12) | les PR 247, 262 et 263 | coupé à 7 762 s par la mise en veille de l'hôte, avec 504 Mio installés et 3 157 copies forcées |
| 6 (2026-12-13) | le renommage | arrêté à 789 s : « The InstallShield Engine (iKernel.exe) could not be launched. (0x80040154) » (voir plus bas) |
| 7 (2026-12-13) | le même | `Setup.exe` finit avec le code 0 après 8 617 s : 955 Mio dans `C:\Program Files\Red Storm Entertainment` (5 578 fichiers), 5 686 renommages, aucun refusé, aucune copie forcée |
| 8 (2026-12-13) | le même, avec des traces temporaires (attentes de processus, tubes, ports, exceptions ; jamais commitées) | le même résultat après 6 668 s (l'horloge de l'invité ; 3 h 14 min de temps réel pour le second démarrage) |
| 9b (2026-12-17) | le plancher, sans traces, sur la branche avec `main` et la PR 263, mais pas la PR 259 | `Setup.exe` finit avec le code 0 après 8 115 s, avec 5 668 copies forcées faute de renommage |
| 10 (2026-12-17) | le plancher tel qu'il est commité (186d7f85, sans la PR 259), l'hôte chargé par d'autres sessions | échoue sur le temps : `Setup.exe` tourne encore à la limite du banc (11 000 s), avec 724 Mio et 4 168 fichiers installés, 4 249 copies forcées |
| 11 (2026-12-18) | le même plancher sur la branche avec la PR 259, seul sur l'hôte | passe en 3 754 s : `Setup.exe` finit avec le code 0 après 3 279 s (955 Mio, 5 578 fichiers, aucune copie forcée), puis la faute 0x3e6 et aucune fenêtre en 240 s |

L'assistant passe Welcome, License Agreement (Yes), Destination, « Verify Install Path » (Yes : 955 Mo demandés,
1 380 disponibles), Setup Status, puis la question du moteur sur le client ubi.com (« Would you like to install the
ubi.com game service application? »), et InstallShield Wizard Complete (Finish). Aux runs 7 et 8, le banc répondait
Yes à la question d'ubi.com, son bouton par défaut, et aucun processus n'a démarré : l'installeur du client est dans
`ubicom\`, qui n'est pas sur le disque. Il y répond maintenant No, comme à DirectX. Aucun autre processus ne démarre
après Setup Status. `dbghelp.dll` est renommé, puis le jeu démarre.

**Le run 6 : le moteur pas encore enregistré.** `Setup.exe` lance `IKernel.exe /REGSERVER` et l'attend 10 s au plus
(une attente bornée sur le processus) ; puis il ouvre la classe du moteur sous HKCR et le démarre. Au run 8, l'attente
dure 8,6 s : le processus démarre et se connecte à `csrss`, puis rien ne se passe pendant 7,3 s jusqu'à sa première
opération sur le registre, et l'enregistrement lui-même prend 250 ms. La boucle d'une seconde du banc, elle aussi, ne
journalise rien pendant 4,4 s de ces 7,3 s : ce n'est pas le moteur seul qui attend. Au run 7, l'enregistrement avait
pris 4,5 s. Au run 6, sur un hôte chargé, il a dû passer 10 s : `Setup.exe` a continué sans que la classe soit
enregistrée, d'où « class not registered » (0x80040154). L'attente bornée est celle d'InstallShield ; l'arrêt de
l'invité au démarrage d'un processus, sous WHPX, reste à diagnostiquer.

### Le jeu, jusqu'au contrôle de SafeDisc

Le run 8, avec ses traces, a montré où le jeu s'arrête :
1. Le banc lance `GhostRecon.exe -nointro` dans son répertoire : c'est le chargeur de SafeDisc qui démarre. 16,7 s
   plus tard, il lance l'assistant de SafeDisc, `~ef7194.tmp`, qui se connecte à `csrss` et devient un processus GUI.
2. 2,7 s après, `GhostRecon.exe` ouvre `\ntsvcs`, le tube du gestionnaire des services de `services.exe`. Le
   `drvmgt.dll` de SafeDisc importe CreateServiceA, OpenServiceA, StartServiceA, ControlService, DeleteService,
   QueryServiceStatus, QueryServiceObjectSecurity, SetServiceObjectSecurity, InitializeSecurityDescriptor,
   GetSecurityDescriptorDacl, SetSecurityDescriptorDacl et GetAclInformation : il installe le pilote `secdrv.sys`
   comme service, puis lit et change le DACL de ce service.
3. 17 ms plus tard, un thread RPC de `services.exe` meurt d'une violation d'accès : la lecture de l'adresse 0 en
   `0x7c96414d`, `RtlGetDaclSecurityDescriptor+0x19` dans `ntdll` (`cmpb $0x1,(%ebx)` : la révision d'un descripteur
   dont l'adresse est 0). Le runtime RPC du serveur attrape l'exception et rend une faute au client : le `rpcrt4` de
   `GhostRecon.exe` journalise « we got fault packet with status 0x3e6 » (ERROR_NOACCESS).
4. Le jeu et l'assistant tournent encore 240 s sans montrer de fenêtre, puis le banc les termine.

Le run 9b, sans traces, refait la même route : la faute 0x3e6, aucune fenêtre en 240 s, puis le banc termine
`GhostRecon.exe` et `~ef7194.tmp`. Ce que leurs threads attendent alors n'est pas relevé : sous WHPX, le NMI ne
donne pas le relevé des threads du noyau (le scénario `thread-report` échoue aussi avec `--accel whpx`), et le
scénario ne peut pas tourner sous TCG dans son temps limite.

**La cause est dans le `services.exe` de ReactOS 0.4.16.** Seuls les services Win32 y ont un descripteur de
sécurité. RCreateServiceW (`base/system/services/rpcserver.c`) n'en crée un que si `dwServiceType & SERVICE_WIN32`,
et CreateServiceListEntry (`database.c`) ne lit ou ne crée celui d'un service du registre qu'à la même condition. Le
`pSecurityDescriptor` d'un service de pilote reste donc NULL. RQueryServiceObjectSecurity le passe tel quel à
RtlQuerySecurityObject, et RSetServiceObjectSecurity à RtlSetSecurityObject. XP donne un descripteur à tout service.
Le défaut est en mode utilisateur, chez ReactOS : Mino n'y est pour rien et ne le contourne pas, puisque les binaires
de l'espace utilisateur sont ceux de ReactOS épinglé. Il est documenté ici, comme ceux de `conutils` et de `browseui`
([`applications.md`](applications.md)).

**Sans ce défaut, l'étape suivante.** StartServiceA sur `secdrv` ferait appeler NtLoadDriver par `services.exe`.
Mino n'a pas de handler pour ce service ([`syscalls.md`](syscalls.md)) : il ne charge pas de pilote tiers, ses
pilotes étant écrits en Rust, sans l'interface WDM. Le jeu s'arrêterait là au plus tard, sans `secdrv.sys`, que rien
dans Mino n'imitera (les règles plus haut).

**Le plancher.** Le scénario `ghost-recon` attend cette route :
- l'installation finie (code 0), `GhostRecon.exe` installé, `dbghelp.dll` absent ;
- le jeu démarré, `~ef7194.tmp`, la faute RPC 0x3e6 ;
- aucune fenêtre en 240 s (« BLOCKED »), puis la fin des deux processus, que le banc termine.

Un NMI à « BLOCKED » fait relever les threads sous TCG ou KVM ; sous WHPX, il ne donne rien, et le plancher ne
l'attend pas. Un run qui expire laisse `hang.txt`.

Une fenêtre du jeu, sa fin, un FAIL du banc ou un écran STOP le font échouer : le plancher se déplace alors vers le
nouveau blocage. Le scénario n'est pas dans la CI, puisque les fichiers du CD restent sur le PC du mainteneur.

## La version GOG 1.4 du mainteneur, le 2026-12-22

Le mainteneur a l'installeur GOG de la version 1.4 depuis le 2026-12-22, et a demandé de lancer ce qui reste du M8
(« lance stp ce qui reste de m8 ») : le premier critère, le menu principal puis une mission jouable. Les règles du
CD restent : rien du jeu ni de l'installeur dans le dépôt, la CI, une image publiée ou une PR (captures d'écran du jeu
comprises), aucun exécutable du jeu modifié, rien de contourné, aucun redistribuable de Microsoft lancé, et
`dbghelp.dll` renommé avant le premier lancement.

### L'installeur

`setup_tom_clancys_ghost_recon_1.4.0.0_(19232).exe`, 528 591 248 octets, SHA-256
`7338f5ea2a04dd1bf2e2a7a5a7b8022585a2eb0f8b38a2db8cc24bf41c19b9f9`, signé (Authenticode) par GOG Sp. z o.o. : Inno
Setup 5.5.7 (Unicode), un seul fichier. `GOG_Galaxy_Tom_Clancys_Ghost_Recon.exe`, à côté, est l'installeur web de
Galaxy et ne sert pas. `cargo xtask fetch-ghost-recon-gog --from FICHIER` (ou `MINO_GHOST_RECON_GOG=FICHIER`) vérifie
sa taille et son SHA-256 (`xtask/src/ghost_recon_gog.rs`), puis le copie dans `third_party/ghost-recon/gog/`, ignoré
par Git, avec un tampon `gog.sha256`. Rien ne se télécharge.

Un installeur d'un seul fichier ne permet pas de laisser un répertoire hors du disque, comme `directx8\` pour le CD :
son contenu a donc été lu d'avance, sur l'hôte et sans rien exécuter, dans son propre index (l'en-tête `setup-0`, LZMA,
et ses blocs de données, zlib et LZMA2). Il contient :
- les 5 653 fichiers du jeu, 932 Mio une fois décompressés. Inno Setup les pose dans `{tmp}`, compressés, et le code
  Pascal de GOG les décompresse à leur place (`after_install`, `unzlib_file` de son `uninstall.dll`), puis efface la
  partie compressée. Parmi eux : `GhostRecon.exe` (6 402 084 octets, sections `.text`, `.rdata`, `.data`, `.rsrc`,
  sans `stxt`), `igor.exe` et `ScriptEd.dll` (l'éditeur de Red Storm), `eax.dll` (Creative, 2.06), `dbghelp.dll`
  (de Microsoft, 5.00.2195, renommé avant le premier lancement), et deux fichiers de SafeDisc : `drvmgt.dll` et
  `secdrv.sys`. Ce `GhostRecon.exe` ne les charge pas : il n'a ni le chargeur de SafeDisc ni ses chaînes
  (`drvmgt`, `secdrv`, `SafeDisc`), et `00000001.TMP` n'est pas dans l'installeur ;
- les aides de l'installeur, posées dans `{tmp}` : `botva2.dll` (South.Tver, l'habillage de l'assistant),
  `InnoCallback.dll` (Sherlock Software), `crcdll.dll` (GOG : sommes MD5) et `uninstall.dll` (GOG, « ISI Json
  Parser », Delphi : la décompression) ;
- `__redist\ISI\scriptInterpreter.exe` (GOG, 0.1.1.450), le seul programme que l'installation lance
  (`/verysilent`). C'est lui-même un Inno Setup 5.5.7, l'« installeur de support » de GOG, avec trois fichiers :
  `uninstall.dll` dans `{commonappdata}\GOG.com\supportInstaller`, `gog.ico` et `support.ico` dans `{app}`. Il crée
  les raccourcis, écrit les clés de `GOG.com\Games\1207658751` et applique `goggame-1207658751.script`, qui écrit
  celles du jeu : `App Paths\GhostRecon.exe` et `Red Storm Entertainment\Ghost Recon\1.00.000`, `1.30.000`,
  `1.40.000` sous HKLM. Il ne lance `sdbinst.exe`, l'outil du système pour les bases de compatibilité, que si le jeu
  apporte un fichier `.sdb` (`checkSDBRun`) : celui-ci n'en a pas.

Aucun redistribuable de Microsoft (DirectX, Visual C++, .NET) : le code de l'assistant nomme DirectX et les runtimes
de Visual Studio dans ses textes, mais n'en porte ni n'en lance aucun. Il cite `\GameuxInstallHelper.dll`
(l'Explorateur de jeux de Vista) à côté de `\gog.ico` et `\Support.ico`, mais aucun fichier de ce nom n'est dans
l'installeur ni dans celui de support. Il interroge WMI (`Win32_Process`, `Win32_QuickFixEngineering`) et `msi.dll`
(MsiQueryProductStateW) sans rien installer. Le banc vérifie à l'exécution ce que l'index promet : il journalise chaque
processus qui démarre, et termine un `DXSETUP`, `DSETUP`, `VCREDIST`, `VC_REDIST`, `DOTNETFX` ou `NDP` qui
démarrerait (le scénario l'interdit).

**`drvmgt.dll` et `secdrv.sys` dans le répertoire du jeu.** Le paquet de GOG porte encore ces deux fichiers de
SafeDisc, et l'installation les met à côté du jeu. Rien de ce que l'index et les fichiers montrent n'y renvoie :
`GhostRecon.exe` n'a ni section `stxt` ni les chaînes de SafeDisc et n'importe pas `drvmgt.dll`, et le code de
l'installeur ne les nomme pas ailleurs que dans sa liste de fichiers. C'est une lecture statique, jusqu'à ce qu'un run
le confirme. La session qui mène le M8 a décidé le 2026-12-22 de les laisser tels que GOG les livre : les renommer
changerait le jeu installé sans rien gagner, et tout laisser comme GOG le livre montre que rien n'est contourné. Le
banc vérifie donc :
- avant le premier lancement, que `GhostRecon.exe` n'a pas de section `stxt` et qu'il est le fichier de l'installeur
  (6 402 084 octets, MD5 `b520f5ae90916a45b27871a3cff20e8f`, ceux de l'index et de ses données décompressées) ;
- pendant le jeu et à sa fin, que le service `secdrv` n'existe pas (toutes les 10 s) et que `drvmgt.dll` n'est chargé
  dans aucun des processus du jeu (chaque seconde, par la liste des modules de leur PEB).

L'un ou l'autre serait SafeDisc à l'œuvre : le run échoue (« FAIL: SafeDisc in use »), le banc termine le jeu, et la
règle du mainteneur s'applique (rien de contourné ni d'imité).

**Le disque.** Le 2026-12-22, sous WHPX, une lecture du disque système a échoué dans un run de Quake (« io: ATA
secondary master: READ SECTORS … device error ») : le disque avait fini la commande avant que le pilote ait reçu ses
secteurs, et une page de l'ICD manquait (c0000006). La session du multiprocesseur le diagnostique. Une installation qui
écrit 932 Mio y est exposée : le scénario interdit toute ligne « io: ATA » (un tel run ne prouve rien sur le jeu, il se
refait), et le banc compare aux hachages de l'installeur, outre `GhostRecon.exe`, ses plus gros fichiers et la carte
d'une mission : `Data\Video\outro.avi` (81 957 354 octets, que le code de GOG rejoint à partir de 7 parties),
`Data\Video\intro.avi`, `Mods\Origmiss\Sound\Music\kitmusic.wav` et
`Mods\Origmiss\Map\m13_Airbase\m13_airbase.map`. Leurs tailles et MD5 viennent de l'index et ont été vérifiés
sur les données décompressées de l'installeur (les 7 parties d'`outro.avi` mises bout à bout). Un fichier qui n'est pas
celui de l'installeur arrête le banc avant le jeu. Un plantage étrange, un CRC qui échoue dans l'installeur ou un
c0000006 font soupçonner le disque avant le jeu.

**`dbghelp.dll`** est renommé, comme pour le CD. `GhostRecon.exe` l'importe statiquement (12 fonctions :
`SymInitialize`, `StackWalk`, `SymGetSymFromAddr`, `UnDecorateSymbolName`…) ; le `dbghelp.dll` de ReactOS, dans
`system32` du disque, les exporte toutes. Ses autres imports (`kernel32`, `user32`, `gdi32`, `winmm`, `advapi32`,
`ole32`, `dinput8`, `d3d8`, et `dsound` et `wsock32` par ordinal) sont tous exportés par les DLL de ReactOS épinglé.

### Le banc et le scénario

Le scénario `ghost-recon-gog` (`requires = userland, native, icd, ghost-recon-gog`), à part du plancher du CD, met
l'installeur dans `C:\GOG` du disque de l'ICD : le jeu dessine en Direct3D 8 par wined3d et llvmpipe. Ce disque porte
aussi tout l'arbre de ReactOS et 1 400 Mio libres. `tests/native/grgog.c` (`GRGOG.EXE`), le shell de la session
d'Administrator :
- installe le jeu dans `C:\GOG Games\Ghost Recon` par l'installeur lui-même, en silence
  (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`), et imprime son journal (`/LOG`) : ses lignes d'erreur et ses
  60 dernières lignes ;
- s'arrête, et le run échoue, quand un dialogue de l'installeur reste 30 s à l'écran (personne n'y répond :
  `tests/native/dialog_watch.h`, scénario `stuck-dialog`) ou quand l'installation finit sans `GhostRecon.exe`. Au
  premier run, le banc a attendu des heures devant une boîte parue 4 s après le départ ;
- vérifie les sections de `GhostRecon.exe` (aucune `stxt`), l'absence du service `secdrv` avant et après
  l'installation, puis après le jeu, et signale les fichiers de SafeDisc ;
- renomme `dbghelp.dll`, lance le jeu avec `-nointro` dans son répertoire et le regarde 600 s.

Les runs se font sur le PC du mainteneur, avec WHPX, jamais dans la CI.

### Le premier blocage : `MEM_TOP_DOWN`, le 2026-12-23

Le premier run, sur `main` c9efa068, n'a rien installé : 4 s après son départ, l'installeur a montré une boîte « Out of
memory. », malgré `/SUPPRESSMSGBOXES`, et y est resté jusqu'à la fin du délai. Le PC s'est mis en veille 23 minutes
plus tard, et le run est donc nul ; la boîte était déjà là. Aucune ligne « io: ATA », et le service `secdrv` absent
avant l'installation ; les vérifications suivantes n'ont pas été atteintes.

La cause, lue dans le code du chargeur d'Inno Setup (Delphi) :
- il lit les chaînes de l'en-tête `setup-0`. La quatrième chaîne ANSI, le script compilé, fait 311 241 octets ;
- pour un bloc de plus de 264 748 octets, le gestionnaire de mémoire de Delphi appelle
  `VirtualAlloc(NULL, taille, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE)`, et un échec lève EOutOfMemory ;
- NtAllocateVirtualMemory ne connaissait pas `MEM_TOP_DOWN` et rendait STATUS_INVALID_PARAMETER.

Mm donne maintenant à une telle plage la plus haute place libre, et Ps cherche la place d'un TEB plus bas que ce que le
programme tient en haut de son espace. Le scénario `mem-top-down` fait le même appel, sans rien du jeu. Un nouveau run
doit confirmer que l'installation passe ce point.

### Le quatrième blocage : une exception flottante, le 2026-12-23

Vu sous VirtualBox, avec les corrections des trois premiers blocages. Le second étage de l'installeur déballe toutes ses
images, puis se termine après 79 s avec le code c0000005, sans message. Le journal série donne « [FPU] user-mode
floating-point fault » juste avant. Rien n'est encore installé.

**Ce que Mino en faisait.** L'installeur est un programme Delphi, dont le runtime démasque les exceptions flottantes.
`hal::idt` terminait le processus à une telle exception, avec `STATUS_ACCESS_VIOLATION`. Elle va maintenant au
processus (`ke::fpu`, `sys::exceptions`), comme les autres fautes du processeur, avec les codes de ReactOS :
`STATUS_FLOAT_DIVIDE_BY_ZERO` et ses semblables pour x87, à l'adresse de l'instruction qui a calculé, et
`STATUS_FLOAT_MULTIPLE_TRAPS` pour SSE. Le programme `S1FLT.EXE` du scénario `native` le vérifie, sans rien de
l'installeur.

**La cause.** NtGdiGetTransform n'avait pas de handler. `gdiplus` (graphics.c, get_gdi_transform) ne regarde pas son
résultat et prenait alors pour matrice du DC six nombres non initialisés. Avec ce service et les exceptions livrées au
processus, sous VirtualBox, le journal du noyau (les seize premières exceptions flottantes) n'en montre plus aucune, et
l'installeur prépare tout son assistant.

### Le deuxième blocage : un nom d'objet vide, le 2026-12-23

Vu sous VirtualBox, avec la correction du premier blocage (`MEM_TOP_DOWN`). L'installeur déballe son second étage et le
lance. Ce second étage montre « Access violation at address 7C949874 in module 'ntdll.dll'. Write of address
0000000C. » et s'arrête.

Cette faute n'est pas la première erreur. Lu dans le code du second étage (Delphi 2009), sans rien y changer :
- au démarrage, l'unité `Classes` crée un événement par `CreateEventW(NULL, TRUE, FALSE, L"")` ; un échec lève
  EOSError, ici avec l'erreur 6 (ERROR_INVALID_HANDLE), que le journal série montre ;
- la faute vient ensuite : `RtlEnterCriticalSection` reçoit l'adresse 8, le champ d'un objet qui n'existe pas.
  D'après l'ordre des deux erreurs, c'est le nettoyage après la première.

La cause était dans Ob. `kernel32` passe ce nom vide relatif à `\BaseNamedObjects`, avec `OBJ_OPENIF`. La recherche d'un
nom vide rendait ce répertoire lui-même, qui n'est pas un événement : STATUS_OBJECT_TYPE_MISMATCH. ReactOS ne garde
pas un nom de longueur nulle (`ob/oblife.c`, ObpCaptureObjectName) et crée l'objet sans nom ; `ob::insert_object` fait
de même. Le scénario `empty-object-name` fait les mêmes appels, sans rien de l'installeur.

### Le troisième blocage : GetRegionData, le 2026-12-23

Vu sous VirtualBox, avec les corrections des deux premiers blocages. Le second étage de l'installeur démarre, déballe ses
fichiers temporaires, puis s'arrête après 26 s, avec le code 1. Son journal donne « Access violation at address 79B31755
in module 'GDIPlus.DLL'. Read of address 02C29000. » Rien n'est encore installé.

Lu dans le code de `gdiplus` (Wine, celui de ReactOS épinglé) : pour dessiner un bitmap à travers une région de
découpage, il demande la taille des données de la région, alloue ce bloc, demande les données et copie les pixels de
chaque rectangle. NtGdiGetRegionData n'avait pas de handler et rendait 0. `gdiplus` lisait donc le nombre de rectangles
au-delà d'un bloc vide, puis des pixels à des coordonnées quelconques. L'adresse de la faute est dans cette copie des
pixels, et le premier appel à NtGdiGetRegionData du journal série la précède.

win32k rend maintenant ces données (`rgnobj::data`) : l'en-tête, puis les rectangles en bandes, comme XP et ReactOS
(`Region::bands`). Le scénario `region-data` vérifie la taille, l'ordre des rectangles et les erreurs, sans rien de
l'installeur.

## Ce que le jeu attend du système

| Point | Attente | Composant concerné |
|---|---|---|
| Version de Windows | XP 5.1.2600 (ADR-003) | PEB, `KUSER_SHARED_DATA`, registre |
| `QueryPerformanceFrequency` | Certains moteurs de l'époque attendent `1193182` (fréquence du PIT) | Ke (horloges), `NtQueryPerformanceCounter` |
| `timeBeginPeriod(1)` | Résolution réelle de 1 ms | Ke (timers), HAL (horloge). Fait dès le démarrage, le `winmm` de Wine n'appelant pas le noyau (ADR-028, [`m8-timers.md`](m8-timers.md)) |
| `CreateMutexA("DirectDrawDeviceHandle")` | Mutant nommé dans `\BaseNamedObjects\` | Ob (espace de noms), Ex (mutants) |

### Clés de registre lues

```
HKLM\Software\Microsoft\DirectX\Version                              = "4.08.00.0400"
HKLM\Software\Microsoft\DirectX\InstalledVersion                     = "4.08.00.0400"
HKLM\Software\Microsoft\Windows NT\CurrentVersion\CurrentVersion     = "5.1"
HKLM\Software\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber = "2600"
```

Elles doivent figurer dans les ruches générées par `mkhive` (ADR-012).

## Le jeu GOG installé, au menu puis en mission, le 2026-12-23

Tout s'est passé sous VirtualBox (Hyper-V actif, un processeur), sur un disque système de 2,2 Gio. Le noyau portait
des corrections qui n'étaient pas encore toutes dans `main` (voir la fin de la section).

**L'installation.** Le mode silencieux (`/VERYSILENT`) est refusé par l'installeur, pas par Mino : son script ne
quitte la page d'accueil que si l'on a cliqué sur son propre bouton Install, qu'on ne voit pas en mode silencieux. Le
mainteneur a donc accepté la licence et cliqué lui-même. L'installation va au bout en 1 772 s, avec les écritures
par suites de secteurs et par blocs de 16 (PR 292 et 293). Au même point, 328 Mio copiés, il fallait 3 048 s sans
elles, et 600 s avec.

**Le premier départ.** La dernière page de l'installeur a lancé le jeu elle-même, avant que `dbghelp.dll` soit
renommé. Il est mort avant de créer son moteur 3D : EnumDisplayDevicesA, dans le `user32` de ReactOS, ne lit pas la
taille (`cb`) de la structure qu'on lui passe, et écrivait 256 octets après celle du jeu. Mino met maintenant sur ses
disques une copie corrigée (ADR-032).

**Le menu et une mission.** Avec cette copie, `dbghelp.dll` renommé, le jeu arrive à son menu principal. Le
mainteneur a ensuite créé un profil et lancé une mission (la carte `m01_caves`), qui tourne ; le jeu a écrit une
sauvegarde.

**SafeDisc.** `GhostRecon.exe` n'a pas de section `stxt`, sa taille et son empreinte sont celles de l'installeur. Ni
avant le jeu, ni pendant, ni à sa fin, il n'y a de service `secdrv`, et `drvmgt.dll` n'est pas chargé. Aucun
exécutable du jeu n'a été modifié.

**Le son.** D'abord muet, puis haché, puis ralenti : trois causes, corrigées une à une.

| Ce qu'on entendait | La cause | La correction |
|---|---|---|
| Rien | Le jeu demande un tampon primaire à 22 050 Hz, que le pilote refusait. | Le pilote convertit chaque voix (PR 300). |
| Un son haché | Une file de 116 ms, vidée par les lectures de VirtualBox et par l'attente du thread du son. | Un anneau en blocs de 4 Kio, une marge plus courte, la position lue en mémoire, et un supplément de priorité au thread du son ([un son sans trou](m8-son.md)). |
| Un son ralenti pendant la mission | L'horloge à 1 000 Hz : VirtualBox n'en livrait que 780 par seconde, et sa carte son jouait à 78 % de sa vitesse. | Avec un noyau à 100 Hz, la carte joue à 97 à 101 %, et le mainteneur est satisfait. L'horloge n'interrompt plus que quand il le faut (ADR-028, PR 305) : [la mission rejouée](#la-mission-rejouée-avec-lhorloge-à-la-demande-le-2026-12-23) a un son normal, la carte à 100 % ([les mesures](m8-timers.md#lhorloge-à-la-demande-2026-12-23)). |

**Ce qui reste.**
- Les vidéos ne se lisent pas : il manque une classe de DirectShow (`{E436EBB3-…}`).
- Des services de win32k que le jeu appelle n'ont pas de handler : NtUserGetDoubleClickTime, NtUserUnregisterClass,
  NtUserFindWindowEx (les deux derniers faits depuis).
- Le scénario `ghost-recon-gog` installe encore en mode silencieux : il s'arrête donc à la page d'accueil. Son banc
  doit conduire l'installation visible, et renommer `dbghelp.dll` avant tout départ du jeu.

## La mission rejouée avec l'horloge à la demande, le 2026-12-23

Le noyau est celui de la PR 305 (`0b806015`) : `main` (`c7949c21`) et l'horloge qui n'interrompt que quand il le faut.

**La partie du mainteneur.** Dans sa machine virtuelle, avec sa fenêtre et le vrai son, il a joué la carte `m01_caves`
pendant cinq minutes environ. Il dit le son normal et la mission jouable. C'est une seule partie. Pendant ce temps,
onze relevés de 15 s :

| Dans la même machine, en mission | À 1 000 Hz | Avec la PR 305 |
|---|---|---|
| Vitesse de la carte son | 78 % | 100 % |
| Retard de l'horloge virtuelle (VirtualSync) | +0,2 s par seconde | 0,0 s |
| Interruptions de l'horloge par seconde | 780 | 542 à 668 |

L'horloge n'est pas la seule différence entre ces deux colonnes : le premier noyau lisait le disque par PIO, le second
par DMA. Un noyau à 100 Hz, encore en PIO, avait déjà ramené la carte à 97 à 101 % : c'est lui qui désigne l'horloge.

**Des essais sans fenêtre**, sur une copie du disque, dans une mission rapide (MP06) : au repos, puis en bougeant, puis
avec le PC chargé (8 de ses 12 processeurs). En quatre essais, l'horloge de la PR 305 n'a jamais pris de retard. Les
noyaux à 1 000 Hz en avaient toujours, de 0,3 à 5,4 s. Le ralenti lui-même n'y est apparu qu'une fois à 1 000 Hz
(77 %), et pas avec `main` sous la même charge : la preuve est la partie du mainteneur, pas ces essais.

**Le disque par DMA** (PR 296) marche sous VirtualBox : « ATA primary master: DMA », sans retour au PIO. Le banc relit
les fichiers du jeu et calcule leur MD5 avant de le lancer ; les temps, en ms :

| Fichier | PIO, 1 000 Hz (4 essais) | DMA, 1 000 Hz (`main`, 1 essai) | DMA et PR 305 (4 essais) |
|---|---|---|---|
| `outro.avi` (78 Mio) | 6 563 à 7 587 | 3 767 | 1 870 à 2 070, et 4 472 une fois |
| `intro.avi` (17 Mio) | 1 414 à 1 789 | 870 | 249 à 500 |
| `kitmusic.wav` (16 Mio) | 956 à 1 544 | 729 | 418 à 460 |

À horloge égale, le DMA lit donc environ deux fois plus vite. L'horloge semble en gagner encore, ce qu'un seul essai
de `main` ne suffit pas à établir.

## La première mission finie, la souris corrigée, le 2026-12-23

**La souris.** En tournant assez d'un côté, la vue s'arrêtait. Deux bords la bloquaient :
- celui de la fenêtre de VirtualBox : avec l'intégration de la souris, Mino recevait la place du pointeur de l'hôte.
  Un jeu en plein écran a maintenant toute la souris (PR 307, [`vbox.md`](vbox.md)) ;
- celui de l'écran de Mino : le jeu prend sa souris sans exclusivité, et les crochets d'où `dinput` tire ses
  mouvements recevaient un point borné à l'écran (PR 306, [`m8-directinput.md`](m8-directinput.md)).

Sur une copie de la machine virtuelle, la souris poussée 24 fois de 60 pixels vers la droite, dans la même mission
(MP06), tournait la vue 2 fois avant ces corrections, et 23 fois après.

**La partie du mainteneur.** De 23 h 03 à 23 h 25, avec un noyau qui réunit les PR 305, 306 et 307, il a fini la première
mission (la carte `m01_caves`). Il dit la souris « not bad at all » et note quelques arrêts brefs, « not too bad ». Ni
STOP, ni ligne « io: ATA ».

**Les arrêts brefs.** Pendant quatre minutes de cette partie, l'image et la place du processeur ont été relevées toutes
les 54 ms :
- le jeu affiche de 7 à 19 images par seconde (cette mesure n'en voit pas plus de 18,5) ;
- sur les 200 dernières secondes, trois arrêts de 280 à 440 ms ;
- 17 % du processeur vont aux suites de pages de `mm::vad`, parcourues depuis la première à chaque faute de page et à
  chaque commit. La PR 308 les cherche directement.

**Le gain de la PR 308**, mesuré le 2026-12-24 sur une copie du disque, sans fenêtre : la mission rapide MP06, la vue
tournée sans arrêt pendant 60 s, trois essais de chaque noyau, en alternance. Les deux ne diffèrent que par cette PR.

| | Sans la PR 308 | Avec |
|---|---|---|
| Part de `mm::vad` | 6,0, 4,9 et 5,1 % | 0,3, 0,3 et 0,2 % |
| Images par seconde | 5,0, 4,7 et 5,1 | 5,1, 5,0 et 5,1 |
| Intervalles de 200 ms ou plus entre deux images | 135, 167 et 145 | 127, 152 et 129 |

Le parcours a disparu, mais le jeu n'en est pas plus rapide de façon mesurable dans cette mission, et les arrêts brefs
restent. Le parcours y pesait trois fois moins que dans la partie du mainteneur (17 %), où le gain n'est pas mesuré. Ce
qui pèse le plus dans le noyau ici est l'horloge : l'armement de son minuteur prend 11 à 13 % des relevés.

**Les longs arrêts : Mesa compile ses shaders.** Sur les six essais ci-dessus, 17 arrêts durent 400 ms ou plus (jusqu'à
981 ms), la plupart dans les trois premières secondes. Les adresses relevées, comparées aux symboles de l'ICD, montrent le
compilateur de LLVM dans les 17 : 35 % des relevés pendant ces arrêts, 0,2 % le reste du temps. llvmpipe compile un
shader à son premier usage, et l'image l'attend. Dans la partie du mainteneur, un arrêt de 437 ms est de ce type ; deux
autres, d'environ 300 ms, n'ont pas d'explication.

**La compilation rapide de Mesa** (`GALLIVM_PERF=nopt` : ni passes d'optimisation, ni optimisation du code machine),
essayée le 2026-12-24 dans les mêmes conditions, trois essais de chaque réglage en alternance, les autres programmes du
PC à 8 % au plus :

| | Compilation normale | Rapide |
|---|---|---|
| Images par seconde | 6,0, 6,1 et 6,3 | 5,0, 5,4 et 5,0 |
| L'arrêt le plus long | 741, 706 et 659 ms | 573, 526 et 546 ms |
| Temps passé dans les arrêts de 400 ms ou plus, sur 60 s | 2,1, 1,3 et 1,3 s | 0,6, 0,9 et 1,0 s |

Les arrêts raccourcissent sans disparaître, et le jeu perd 16 % de ses images : le réglage n'est pas retenu. Garder les
shaders compilés sur le disque éviterait de les recompiler à la partie suivante, mais Mesa 21.3.9 n'a pas ce cache sous
Windows (`src/util/disk_cache_os.c`, « TODO »).

**Un ou quatre processeurs**, essayés les 2026-12-24 et 25 dans les mêmes conditions (`main` `a82bb438`, la mission MP06,
60 s), trois essais de chaque réglage de la machine virtuelle, les autres programmes du PC à 10 % au plus :

| | 1 processeur | 4 processeurs |
|---|---|---|
| Images par seconde | 5,1, 5,3 et 6,6 | 7,0, 5,3 et 6,1 |
| L'arrêt le plus long | 753, 850 et 866 ms | 1 057, 1 929 et 1 243 ms |
| Intervalles de 200 ms ou plus entre deux images | 162, 123 et 88 | 90, 98 et 96 |

- **Pas de gain net.** D'un essai à l'autre, un même réglage varie autant que l'écart entre les deux. Un essai de plus à
  un processeur, écarté parce que le PC compilait (14 %), donnait 6,9 images.
- **Le plus long arrêt est plus long à quatre**, dans les trois essais. La cause n'est pas cherchée.
- **À quatre, le processeur de démarrage**, le seul que ces relevés montrent, est inactif un tiers du temps. Il en passe
  près de 40 % dans les interruptions entre processeurs, l'horloge et le verrou de l'ordonnanceur, et 15 % dans les
  programmes.
- **Deux processeurs n'ont pas été mesurés** : en quatre démarrages, la machine n'est jamais arrivée au jeu. Le journal
  gardé d'un de ces démarrages montre le firmware EFI de VirtualBox 7.2.22 arrêté avant Mino, sur une exception #GP de
  son module `CpuDxe` (RCX = 0x210).

La machine du mainteneur reste donc à un processeur.

**Ce que coûte l'horloge.** Un noyau d'essai l'a comptée lui-même au TSC, dans la même mission, à un processeur (un
essai) : environ 12 % du temps, et non les 20 % que suggéraient les relevés pris de l'extérieur.

| | Par seconde | Part du temps |
|---|---|---|
| Écrire le compte du minuteur de l'APIC | 410 | 7 % |
| Acquitter l'interruption (EOI) | 335 | 4,5 % |
| L'interruption entière, acquittement compris | 335 | 10,7 % |

Les parts ne s'ajoutent pas : l'interruption contient son acquittement et la plupart des écritures. Une écriture prend
170 µs environ et un acquittement 130, le prix d'un arrêt du processeur virtuel à travers Hyper-V. Le mode x2APIC, qui
remplace ces accès par des MSR, n'est pas annoncé par VirtualBox sur ce PC, même avec `--x2apic on`. L'horloge reste
comme elle est.

## Le jeu par la carte 3D, le 2026-12-25

***Ghost Recon* dessine par la carte graphique virtuelle de VirtualBox**, que l'ICD de Mesa atteint par
`\Device\Svga0`. Mino n'a rien eu à corriger. Dans la mission rapide MP06, la vue tournée pendant 60 s, trois essais de
chaque pilote (la méthode, les autres façons de démarrer la machine et où va le temps :
[`m8-carte-3d.md`](m8-carte-3d.md#ghost-recon-par-la-carte)) :

| La machine tenue sur les cœurs rapides de l'hôte | Carte | llvmpipe |
|---|---|---|
| Images par seconde | 45,3, 44,2 et 43,4 | 36,4, 32,5 et 36,5 |
| L'image la plus longue | 51, 51 et 51 ms | 111, 128 et 108 ms |

Démarrée par `VBoxManage startvm`, comme dans les essais sans fenêtre plus haut, la machine fait 29 à 32 images par seconde par
la carte, et 6 à 10 par llvmpipe. C'est là seulement que llvmpipe s'arrête encore 400 ms et plus. Pourquoi n'est pas
établi.

**Pour y jouer par la carte**, la machine virtuelle éteinte :

```bash
VBoxManage modifyvm MACHINE --cpus 1 --graphicscontroller vboxsvga --accelerate3d on --vram 128
```

- Le disque doit porter un noyau et un ICD (`WINDOWS\SYSTEM32\MESAICD.DLL`) d'après la PR 326. Une machine installée
  avant dessine encore par llvmpipe, sans le dire à l'écran. `Ike.log`, dans le répertoire du jeu, nomme l'adaptateur :
  « VMware SVGA 3D » par la carte, « NVIDIA GeForce GTX 470 » par llvmpipe (le nom que wined3d lui donne).
- Sur un PC qui a des cœurs rapides et des cœurs lents, démarrer la machine directement et la tenir sur les rapides. Sur
  celui du mainteneur, ce sont les processeurs logiques 0 à 3, le masque `f` :

```powershell
cmd --% /c start "" /affinity f "C:\Program Files\Oracle\VirtualBox\VirtualBoxVM.exe" --startvm MACHINE
```

**Pas vérifié** : une autre résolution que 640×480. Le son, que ces essais jouent dans le vide, l'est par la partie du
mainteneur, plus bas ; le débit de la machine dans sa fenêtre n'est pas mesuré.

### La fenêtre brouillée, puis noire, le 2026-12-26 (corrigé)

Le mainteneur ouvre le jeu dans la fenêtre de VirtualBox, par la carte : l'image est cisaillée, répétée cinq fois sur la
largeur, et le bas de l'écran garde l'ancien bureau. Les essais d'avant étaient sans fenêtre, et leurs captures justes.

- **Le défaut était dans `vmsvga`.** La carte s'allume en 1024×768, quand wined3d l'interroge, et VirtualBox verrouille alors
  des lignes de 4 096 octets. Le jeu passe ensuite en 640×480. Le pilote donnait à la carte la largeur et la hauteur, pas
  la taille de ligne : elle montrait par lignes de 4 096 octets ce que win32k dessine par lignes de 2 560.
- **La correction** : `Card::show` donne la taille de ligne (`PITCHLOCK`) avant la largeur, à l'allumage et à chaque
  changement de mode. La carte des tests suit la règle de VirtualBox, et le test
  `the_lines_of_a_new_mode_have_its_width` échouait avant.
- **La fenêtre est ensuite restée noire**, sauf à droite, sous le panneau de messages de VirtualBox, le seul endroit
  qu'il repeignait. La carte ne surveillait pas la mémoire de l'écran (« Traces: false »), et Mino ne lui disait pas ce
  qui changeait. Le pointeur bougeait dans Mino sans qu'on le voie. `Card::start` demande maintenant cette surveillance
  (`TRACES`) ; le test `what_win32k_draws_shows_while_the_card_is_on` échouait avant.
- **Le premier essai de la fenêtre s'y était trompé** : une seule photo, prise quand la fenêtre venait d'être repeinte.
  Il faut comparer la fenêtre à l'écran de Mino plusieurs fois, et y changer quelque chose.
- **Vérifié** dans une fenêtre agrandie : le menu est net et suit les clics et le pointeur ; VirtualBox dit des lignes de
  2 560 octets et « Traces: true ».
- **La partie du mainteneur**, le même jour : sur une copie de sa campagne, dessinée par la carte dans la fenêtre, il joue
  la mission 2 quelques minutes. L'image, la souris, le son et la vitesse sont bons, selon lui ; le journal n'a ni STOP ni
  erreur de disque.
- **Pas mesuré** : ce que coûte cette surveillance. Les débits de cette page ont été pris sans elle.

## Ce qu'a montré l'ancienne architecture

Observé entre les commits `bc5bdd4` et `6d3e235`, avec des stubs Win32 dans le noyau.
Ces observations décrivent le comportement du jeu, pas celui de Mino.

- **Démarrage du CRT** (CRT statique du jeu) : `_heap_init` → `_mtinit` → `_ioinit` → `GetCommandLineA` → `_setenvp` →
  `_setargv` → `GetCPInfo` → `GetModuleFileNameA` → `HeapReAlloc` → `_cinit` → `_initterm`.
- `_setenvp` exige un bloc d'environnement valide, terminé par deux NUL : `GetEnvironmentStringsA` ne doit pas renvoyer `NULL`.
- Les pages commitées doivent être remplies de zéros, sinon la `.bss` hérite de données périmées.
- `_initterm` exécute **4 constructeurs C++ globaux** (`0x6F2ED9`, `0x6F66DE`, `0x702E73`, `0x6FAEC9`), puis `WinMain` est atteint.
- Environ 200 appels avant le plantage, dont ~162 opérations sur des sections critiques et ~11 `HeapAlloc` : de vraies sections critiques sont nécessaires (M1, M5).
- **Dernier blocage observé** : appel via une vtable `NULL` (`RIP=0`) depuis un objet global. Hypothèse : un `CoCreateInstance` qui échoue.
  Avec l'architecture cible, c'est `ole32` (ReactOS) qui répond (ADR-019).

## À compléter

- Les autres quirks contenus dans les handlers `win32_*` de `kernel/ntoskrnl/src/syscall.rs`, avant leur suppression.
- La liste des imports observés (`docs/compat/imports-observes.md`) et des méthodes D3D8 appelées (`docs/compat/d3d8-appels.md`), voir [04 §5](../04-audit-reutilisation.md#5-la-connaissance-à-conserver-sans-le-code).
