# Applications Win32 x86 : validation fonctionnelle

Branche `feat/m7-classic-apps`, base main `abfe106`, suite de la PR #127.
Les exécutables de référence sont ceux de ReactOS 0.4.16 (`51bfc703`), déjà
épinglés et vérifiés par `xtask fetch-userland`. Aucun binaire Microsoft.

| Application | Parcours validé | État de cette campagne |
|---|---|---|
| Bloc-notes | Nouveau document, saisie au clavier, Enregistrer sous, contenu exact sur disque, fermeture normale, réouverture et rendu | PASS QEMU AMD et Intel |
| Calculatrice | Lancer, `12 + 30 = 42`, fermer, relancer, `6 × 7 = 42`, rendu du résultat | PASS QEMU AMD et Intel (`calculator`) |
| Démineur | Drapeau au clic droit, F2, fermeture, relance | PASS QEMU AMD et Intel (`minesweeper`) |
| Gestionnaire des tâches | Fermer, relancer, naviguer entre Applications et Processus | PASS QEMU AMD et Intel (`desktop-launch`) |

## La liste du M7 (premier critère)

Le premier critère du M7 ([05](../05-feuille-de-route.md#m7--bureau-et-applications)) demande dix applications
libres de l'ère XP qui s'installent et s'exécutent. La liste a été arrêtée le 2026-11-17. Règles du choix :
logiciels libres, en 32 bits, dans une version qui tourne sur XP ; ni réseau (M9), ni DirectX, ni OpenGL (M8) ;
les installeurs du M7 (MSI, NSIS) et Inno Setup, le plus répandu chez les logiciels libres ; des toolkits variés,
pour que chaque application teste autre chose. Elles sont rangées de la plus simple à la plus lourde.

| # | Application | Licence | Installeur | Ce qu'elle teste | Parcours |
|---|---|---|---|---|---|
| 1 | 7-Zip 9.20 (2010) | LGPL | MSI | `msiexec` de ReactOS, Win32, `msvcrt` | installer, archiver un fichier, l'extraire, comparer (fait par `7z.exe`, le 2026-11-22) |
| 2 | Notepad++ 7.9.2 (2020) | GPL | NSIS | Scintilla, onglets, Rechercher et Remplacer | taper, remplacer, enregistrer, rouvrir (fait au clavier, le 2026-11-22) |
| 3 | KeePass 1.18 (2010) | GPL | Inno Setup | MFC, cryptographie, dialogues | créer une base et une entrée, enregistrer, rouvrir avec le mot de passe (fait au clavier, le 2026-11-22) |
| 4 | WinMerge 2.12.4 (2009) | GPL | Inno Setup | MFC, vues côte à côte | comparer deux fichiers, fusionner une différence, enregistrer (fait au clavier, le 2026-12-02) |
| 5 | SumatraPDF 2.5.2 (2014) | GPL | le sien | rendu de pages, défilement | ouvrir un PDF fourni, page suivante, zoom (fait au clavier, le 2026-12-03 : la page et l'agrandissement relus de ses réglages) |
| 6 | AbiWord 2.4.1 (2005) | GPL | NSIS | traitement de texte, polices, RTF | taper, mettre en gras, enregistrer en `.rtf`, rouvrir (fait au clavier, le 2026-11-27) |
| 7 | PeaZip 3.9.1 (2011) | LGPL | Inno Setup | Lazarus et Free Pascal (LCL) | ouvrir une archive, l'extraire (fait le 2026-11-23 : l'archive listée dans son titre, l'extraction par `-ext2folder`) |
| 8 | Dev-C++ 4.9.9.2 (2005) | GPL | NSIS | Delphi (VCL), processus `gcc` lancés | ouvrir un projet, le compiler, lancer le programme (fait au clavier, le 2026-12-03 : `RUN.TXT` relu, écrit par le programme compilé) |
| 9 | GIMP 2.6.12 (2011) | GPL | Inno Setup | GTK2, nombreuses DLL, fontconfig | ouvrir une image, appliquer un filtre, exporter en PNG (fait en Script-Fu, le 2026-11-22) |
| 10 | Apache OpenOffice 4.1.17 (2026) | Apache 2.0 | NSIS, qui déballe son installeur MSI | très grosse application, runtimes de Visual C++ (WinSxS, à mesurer) | Writer : taper, enregistrer en `.odt`, rouvrir (fait au clavier, le 2026-12-05 : `ROUTE.odt` relu, un ZIP, et son texte copié) |

### Les dix sur la même version, le 2026-12-26

Chaque application s'installe, s'ouvre et fait son parcours, l'une après l'autre sur la même version de Mino (commit
`d5ff72d0`, le noyau de `main` ce jour-là), dans QEMU sous TCG, sur le PC du mainteneur au repos : **le premier critère du M7 est coché**. La durée est
celle du run entier, installation du système comprise.

| Application | Run |
|---|---|
| 7-Zip | AMD : 52 s |
| Notepad++ | AMD : 69 s |
| KeePass | AMD : 69 s |
| WinMerge | AMD : 58 s |
| SumatraPDF | AMD : 50 s ; Intel : 49 s |
| AbiWord | AMD : 82 s |
| PeaZip | AMD : 94 s |
| Dev-C++ | AMD : 176 s ; Intel : 172 s |
| GIMP | AMD : 243 s |
| OpenOffice | AMD : 303 s |

**La recette.** La CI ne lance pas ces scénarios (il leur faut les installeurs) :

```bash
cargo xtask fetch-apps
cargo xtask test --boot --no-skip --scenario app-7zip      # puis notepadpp, keepass, winmerge, sumatrapdf,
                                                           # abiword, peazip, devcpp, gimp, openoffice
```

Deux défauts restaient :

- **Notepad++**, sur un hôte lent : ce que le scénario tapait après Tab allait encore au champ d'avant. Un défaut de win32k, corrigé
  ([étape 51 de
  `m6-fenetres.md`](m6-fenetres.md#étape-51--les-touches-tapées-davance-la-fenêtre-dune-touche-à-la-sortie-de-la-file)) ;
- **OpenOffice** : le banc lisait le presse-papiers trop tôt. OleSetClipboard le vide, puis le garde ouvert pendant que
  Writer propose ses formats (2,9 s mesurées), et le banc abandonnait au bout de 2 s. Mino fait ce qu'il faut ; le banc
  attend maintenant une minute au plus et dit quelle fenêtre le garde. Writer s'ouvre en 49 à 53 s (259 à 473 le
  2026-12-05) et le run entier prend 303 s (1 934 ce jour-là).

### Les installeurs épinglés

Les fichiers viennent des sources officielles des projets. Le type d'installeur est lu dans le fichier (marqueur MSI,
NSIS ou Inno Setup), sans l'exécuter. 7-Zip est un paquet MSI ; les autres sont des PE i386 qui demandent au plus
Windows 4.0 (5.1, XP, pour SumatraPDF).

| Application | Fichier | Source | Octets | SHA-256 |
|---|---|---|---:|---|
| 7-Zip | `7z920.msi` | SourceForge `sevenzip`, `/7-Zip/9.20/` | 1 122 816 | `fe4807b4698ec89f82de7d85d32deaa4c772fc871537e31fb0fccf4473455cb8` |
| Notepad++ | `npp.7.9.2.Installer.exe` | GitHub, publication `v7.9.2` de `notepad-plus-plus` | 3 853 600 | `a797da6e8cebe364becc30d3d5d540897166e7674a0fc8e386fd9593d0838f43` |
| KeePass | `KeePass-1.18-Setup.exe` | SourceForge `keepass`, `/KeePass 1.x/1.18/` | 1 533 148 | `10d63bb8185657893d5ac3cd31f12beb48a5457ac14bd8e93220f5ce21fa03f5` |
| WinMerge | `WinMerge-2.12.4-Setup.exe` | SourceForge `winmerge`, `/stable/2.12.4/` | 3 212 078 | `155896d41247f4cb933d4b24bd67ee8fd02bf2268ca4db189dc8e56b88f263c4` |
| SumatraPDF | `SumatraPDF-2.5.2-install.exe` | `files.sumatrapdfreader.org`, `/software/sumatrapdf/rel/2.5.2/` | 4 262 896 | `d1effcab0de7c5a7d706c35f80cb042c1fbc9e5f64e0d0268a741862ad93dd1a` |
| AbiWord | `abiword-setup-2.4.1.exe` | SourceForge `abiword`, `/OldFiles/` | 5 277 618 | `9b7b2ee39dbfd01a72b094aec5574e762cc295f0b974a08df6c8e015d1b91fb5` |
| PeaZip | `peazip-plain-3.9.1.WINDOWS.exe` | SourceForge `peazip`, `/3.9.1/` | 5 679 767 | `ee48b114ec1cd772937a0d1578540b526b99ea87ac16d9212f1f84824727a0a8` |
| Dev-C++ | `devcpp-4.9.9.2_setup.exe` | SourceForge `dev-cpp`, `/Binaries/Dev-C++ 4.9.9.2/` | 9 326 468 | `98ca778d39ce72d1d8dd8c362a19ff5c63d8b827cd02dfbf139d4d0fd6328c40` |
| GIMP | `gimp-2.6.12-i686-setup-2.exe` | `download.gimp.org`, `/pub/gimp/v2.6/windows/` | 21 221 232 | `9df479d366fb1682800c776c0cdb4d9f69345374f47e226ed004508b92856327` |
| Apache OpenOffice | `Apache_OpenOffice_4.1.17_Win_x86_install_en-US.exe` | Apache, `downloads.apache.org/openoffice/4.1.17/binaries/en-US/` | 143 243 640 | `dd56646e4cb7183c9144b9ee1c9ae1f4d24edbb5a92b04f5d9573ac00f80a992` |

Comparées à une empreinte publiée par la source, et égales : les MD5 de SourceForge (7-Zip, KeePass, WinMerge,
AbiWord, PeaZip, Dev-C++) et le SHA-256 d'Apache (OpenOffice). Pas encore comparées : GIMP (son `.md5`, sur
`download.gimp.org`, ne répondait plus au moment de la vérification), Notepad++ et SumatraPDF (aucune empreinte
publiée lue).

**Hors de la liste** : Firefox 3.6.28, le navigateur du M9 ([le réseau](m9-reseau.md#étape-7--firefox-3628-2026-12-27)), a
sa place dans le banc : `Firefox Setup 3.6.28.exe`, de `archive.mozilla.org`, 8 624 296 octets, SHA-256
`f052c3ad26adba7d2855c048b8f675a1dd2b03c5b8d7de5f0c7518fc2ee2872f`. Son SHA-1 est celui que Mozilla publie. Son code est sous triple
licence MPL, GPL et LGPL.

### Écarts et points ouverts

- **Notepad++** : la 5.9 (2011) n'est plus servie par une source officielle joignable (le site ne garde que les
  versions récentes et GitHub n'a pas de 5.x). La 7.9.2 est la dernière version annoncée pour XP : à confirmer en
  l'exécutant.
- **AbiWord** : `abisource.com`, qui sert la 2.8, ne répond pas ; la 2.4.1 vient du SourceForge du projet.
- **OpenOffice** : le miroir SourceForge d'OpenOffice.org 3.3.0 (2011) était trop lent pour ses 143 Mo. La liste
  prend Apache OpenOffice 4.1.17, dont la configuration requise annonce encore Windows XP
  ([sys_reqs_aoo41](https://www.openoffice.org/dev_docs/source/sys_reqs_aoo41.html)). Comme Notepad++, c'est une
  version récente qui tourne sur XP, pas une version de l'époque.
- **InstallShield** : la feuille de route le nomme parmi les installeurs du M7, mais aucun logiciel libre de la liste
  ne s'en sert (c'est un outil payant). À trancher : une application gratuite mais non libre, hors de la liste, ou
  une ADR qui le retire des installeurs du M7.
- **GIMP et OpenOffice** sont les plus lourdes : beaucoup de DLL, et les runtimes de Visual C++ par WinSxS pour
  OpenOffice. Elles viennent en dernier.

### Le banc d'essai

`cargo xtask fetch-apps [--app ID]` télécharge les installeurs épinglés (`xtask/src/apps.rs` : source, taille,
SHA-256) dans `third_party/apps/<id>/`, ou vérifie une copie déjà là, et les estampille (`<fichier>.sha256`). Un
scénario `app = ID` (`tests/boot/app-<id>/`) fait un disque système `C:` plus grand (`mkfat --free-mib`,
`fatfs::build_with_free`) : les fichiers du scénario, le reste de l'arbre de ReactOS (`userland::whole_tree` : tout
sauf `Fonts` et `system32/config`, que le disque de démarrage fournit), l'installeur et `C:\APPS\PROBE.TXT`. Le disque
RAM reste celui des autres scénarios, que le chargeur limite à 128 Mio. Sans l'installeur, le scénario est sauté.

`APPBENCH.EXE` (`tests/native/appbench.c`) prend la place de `winlogon` et lit `PROBE.TXT`. Il lance l'installeur en
silencieux (`msiexec /qn` avec son journal, NSIS `/S`, Inno Setup `/VERYSILENT` avec son journal, SumatraPDF `/s`).
Il répond par le bouton par défaut à une boîte de dialogue restée 10 s sans changer (8 fois au plus), et relance
visible un NSIS silencieux qui échoue tout seul (il ne dit rien). Il imprime les fenêtres à l'écran, le journal de
l'installeur et ce qu'il a mis sous `Program Files`, puis lance le programme installé, attend sa fenêtre et le ferme.
Il ne juge rien : le noyau journalise chaque service sans handler à son premier appel, et chaque exception qui termine
un processus. Les marqueurs d'un scénario sont un plancher, ce qui marche aujourd'hui : l'installeur démarre ; pour
Dev-C++, ses fichiers sont copiés et son programme démarre.

### Les essayer à la main : `cargo xtask image --apps`

```bash
cargo xtask fetch-apps
cargo xtask image --apps --output mino-apps.img                    # les dix, et Firefox
cargo xtask image --app keepass --app notepadpp --output mino.img   # ou quelques-unes
```

L'image est celle de `cargo xtask image` (GPT : ESP, puis le volume système), avec le vrai `winlogon` de ReactOS
(`--initial-command system`, la seule commande permise avec `--apps`) et le shell (`explorer.exe` et ses imports sur
le disque RAM, comme `shell = explorer`). `C:` y est un volume à part, fait comme celui d'un scénario `app = ID`
(`apps_disk`) : les fichiers du disque RAM, tout l'arbre de ReactOS, les installeurs choisis dans `C:\APPS` sous
leur nom publié, et la place libre de leurs installations, la somme de leurs `free_mib` (`xtask/src/apps.rs`). Le
disque RAM de l'ESP reste celui d'une image ordinaire (128 Mio au plus) ; le noyau prend `C:` sur la partition
système. Un installeur que `fetch-apps` n'a pas vérifié est signalé et sauté ; un identifiant inconnu est une
erreur. `install::create` copie le volume système par flux : il ne passe plus par la mémoire.

| Application | Installeur | Place libre prévue |
|---|---:|---:|
| 7-Zip, Notepad++, KeePass, WinMerge, SumatraPDF | 1 à 4 Mo chacun | 64 Mio chacune |
| AbiWord, PeaZip | 5 et 6 Mo | 96 Mio chacune |
| Dev-C++ | 9 Mo | 192 Mio |
| GIMP | 21 Mo | 320 Mio |
| Apache OpenOffice | 143 Mo | 1 024 Mio |
| **Les dix** | **199 Mo** | **2 048 Mio** |
| Firefox 3.6.28, le navigateur du M9 | 9 Mo | 384 Mio |

Avec les dix (mesuré le 2026-11-19) : `C:` a 1 075 fichiers et fait 2 541 Mio (l'arbre de ReactOS, les
installeurs, 2 048 Mio libres), l'ESP 59 Mio (dont le disque RAM, 53 Mio), l'image 2 602 Mio ; tout tient,
OpenOffice compris. Le noyau garde en mémoire la première FAT entière (clusters de 512 octets : 20 Mio pour ce
volume), et `mkfat` construit le volume en mémoire sur l'hôte (2,5 Go). Mémoire de la machine : celle de
l'application la plus lourde (`memory_mb` : 768 Mio avec OpenOffice, 512 avec GIMP, 256 sinon) ; `xtask`
l'imprime.

Le premier démarrage est celui de l'installation (`minoinit` : `C:\Program Files`, profils, enregistrement COM, ruches vidées sur le
disque, puis redémarrage), le second ouvre la session d'`Administrator` (AutoAdminLogon) et montre le bureau
d'`explorer`. Un installeur se lance par Win+R (`C:\APPS\KeePass-1.18-Setup.exe` ; pour 7-Zip, `msiexec /i
C:\APPS\7z920.msi`) ou depuis le Poste de travail. Ce qu'on peut en attendre est le bilan du banc (plus bas, le
2026-11-19) : KeePass s'installe et ouvre sa fenêtre, Notepad++ s'arrête sur son avertissement Authenticode, AbiWord
et Dev-C++ s'installent mais leurs programmes plantent, les autres ne s'installent pas. Une différence avec le banc :
ici l'installeur tourne sous le jeton d'`Administrator`, dans sa session, pas sous celui de System ; le profil
introuvable de SumatraPDF peut changer.

**Essai sous QEMU** (2026-11-19, AMD, 768 Mio, l'image des dix) : le premier démarrage va jusqu'au redémarrage en
133 s ; au second, la session s'ouvre et le bureau s'affiche (ses quatre icônes, la barre des tâches, l'horloge).
Win+R complète `C:\APPS\KeePass-1.18-Setup.exe` et le lance dans la session : sa boîte « Select Setup Language »
s'ouvre, mais son texte et sa liste sont des carrés. Inno Setup 5.3 est un programme ANSI, et win32k n'a pas encore
de CALLPROCDATA (« the procedure of class 0xc009 asked in the other character set », voir
[`m6-fenetres.md`](m6-fenetres.md), étape 33) ; le banc, silencieux, ne montre pas cette boîte.

**Ce qu'une session écrit survit à l'arrêt de la machine** (depuis le 2026-11-19). Avant, le noyau gardait la FAT
de `C:` en mémoire et ne l'écrivait qu'à un vidage explicite (NtFlushBuffersFile, ou l'écriture d'une ruche) ; les
ruches ne s'écrivaient qu'à NtFlushKey et NtUnloadKey ; NtShutdownSystem ne faisait que le redémarrage, sans rien
vider. Ce que le second démarrage écrivait dans la ruche SOFTWARE (la clé du profil d'`Administrator` sous
`ProfileList`) et ce qu'un installeur copiait restaient en mémoire : au troisième démarrage du même disque, la
session ne s'ouvrait plus (« ReactOS could not load the locally stored user profile » : IncrementRefCount de
`userenv` ne trouvait pas cette clé, Error 2 ; une boîte qui ne répondait ni au clavier ni à son délai), et trois
fichiers écrits pendant les sessions (le `.tmp` de KeePass sous `Local Settings\Temp`, `RECYCLED\INFO2`…) avaient
dans la FAT du disque une chaîne qui finissait sur un cluster libre.

Maintenant, un thread système du noyau, l'écrivain paresseux (`kernel/ntoskrnl/src/lazy_writer.rs`), fait chaque
seconde ce que font l'écrivain paresseux du cache et l'écriture différée des ruches de NT (CcLazyWriteScan,
CmpLazyFlush de ReactOS, comme spécification) : il réécrit les ruches qui n'ont pas changé depuis 5 s
(CmpLazyFlushIntervalInSeconds), ou qui attendent depuis 30 s sans cesser de changer (`cm::lazy_flush`), puis vide
les volumes dont quelque chose attend : les secteurs modifiés de la FAT, le cache du disque
(`io_manager::lazy_writer`). Le vidage d'un volume se fait sous son verrou, entre deux opérations : la FAT écrite
est celle d'un volume cohérent. NtShutdownSystem demande SeShutdownPrivilege, comme ReactOS, puis réécrit tout avant
le redémarrage, l'arrêt (ShutdownNoReboot : les processeurs s'arrêtent, « It is now safe to turn off your computer » à
l'écran) ou l'extinction (ShutdownPowerOff : l'état S5 de l'ACPI, `hal::power` ; sans `\_S5_`, comme l'arrêt ;
voir [`m6-logon.md`](m6-logon.md#larrêt-du-menu-démarrer-éteint-le-pc-m9-le-2026-12-28)). Couper le courant perd au plus les dernières secondes ;
quelques secondes sans écriture, et le disque est cohérent. La FAT n'a pas de journal, ni les ruches de `.LOG` : une
coupure pendant une écriture peut encore laisser une chaîne ou une ruche à moitié écrite.

Le scénario `power-cut` le vérifie sur le disque de `logon` : l'installation, puis une session ouverte dont xtask
coupe le courant (QEMU tué) une fois qu'`explorer` a listé son bureau et qu'un passage de l'écrivain paresseux n'a
rien laissé en attente (`power-cut = 2 => …`, la feature `trace-lazy-writer`), puis un troisième démarrage du même
disque, où la session s'ouvre (`expect-last`) ; la FAT relue après lui n'a aucune chaîne coupée. Sous QEMU (le
2026-11-19), les trois démarrages prennent 137 s (AMD) et 122 s (Intel) ; sans l'écriture différée des ruches (une
mutation), le troisième s'arrête sur « IncrementRefCount() failed (Error 2) » ; une ruche se réécrit sur le disque ATA en 10 à 210 ms.

Le disque n'a donc plus à être immuable. Démarrer l'image une fois, jusqu'au redémarrage de l'installation (QEMU
s'arrête de lui-même, `-no-reboot`), puis la convertir pour VirtualBox ; un disque `immutable` reste le moyen de
repartir à chaque essai de l'état d'après l'installation :

```bash
cargo xtask run --image mino-apps.img --memory 768 --headless   # l'installation (1 min 40 s), puis QEMU s'arrête
VBoxManage convertfromraw --format VDI mino-apps.img mino-apps.vdi
VBoxManage storageattach Mino --storagectl IDE --port 0 --device 0 --type hdd --medium mino-apps.vdi
```

(avec `--mtype immutable` en plus, VirtualBox jette les écritures de chaque session à la mise en marche suivante.)
La VM est celle de [`vbox.md`](vbox.md) (EFI, IDE PIIX4 en maître primaire, profil de CPU Intel), avec la mémoire
ci-dessus. Le VDI est dynamique : les secteurs à zéro de la place libre n'y sont pas écrits (520 Mio pour l'image des
dix, convertie en 2 s par VirtualBox 7.2.22). Pour éteindre, attendre quelques secondes après la dernière écriture,
puis couper la machine : le bouton ACPI de VirtualBox n'est pas encore entendu (pas de SCI), et l'arrêt par le menu
Démarrer (`ExitWindowsEx`, puis `winlogon` et NtShutdownSystem) n'est pas encore essayé. Sous QEMU seul, relancer
`cargo xtask run --image` sur l'image elle-même, ou sur une copie prise après l'installation. Le parcours sous
VirtualBox n'est pas encore essayé.

### Bilan du 2026-11-17

Sur `main` `5ca4cab`, AMD (`int 2Eh`), un passage par application (`cargo xtask test --boot --scenario app-<id>`).

| Application | Ce qui se passe | Service sans handler appelé juste avant |
|---|---|---|
| 7-Zip (MSI) | `msiexec` sort en 3 s avec 1627 (ERROR_FUNCTION_FAILED), son journal vide | NtLockFile |
| Notepad++ (NSIS) | silencieux : code 2 en 14 s ; visible : « Error! Can't initialize plug-ins directory » | NtQueryInformationFile (classe 0x23) ; aussi NtAccessCheck |
| KeePass (Inno) | « Unable to create a temporary file. Setup aborted. » | NtSetInformationFile (classe 0x13), NtQueryInformationFile (0x23) |
| WinMerge (Inno) | le même message | les mêmes |
| SumatraPDF | l'installeur plante en 3 s (0xC0000005) | NtQueryInformationProcess (classe 7, ProcessDebugPort) |
| AbiWord (NSIS) | comme Notepad++ | NtQueryInformationFile (0x23) |
| PeaZip (Inno) | comme KeePass | les mêmes |
| Dev-C++ (NSIS) | la boîte de bienvenue (répondue), le même message de plugins, mais ses fichiers sont copiés dans `C:\Dev-Cpp` (111 Mo) ; huit processus d'aide finissent sur un accès mémoire en `0x7C97B92E` (ntdll) ; `devcpp.exe` démarre et s'arrête sur « Exception EReadError in module devcpp.exe at 0001D967 » | pendant l'installation : NtAreMappedFilesTheSame, NtGdiCreatePaletteInternal, NtUserEnumDisplayMonitors, NtUserSetClassLong, NtGdiGetOutlineTextMetricsInternalW, NtUserUnregisterClass ; au lancement : NtGdiDoPalette, NtGdiGetTextCharsetInfo, NtGdiGetDCDword, NtGdiGetCharSet, NtUserGetObjectInformation |
| GIMP (Inno) | comme KeePass | les mêmes |
| Apache OpenOffice (NSIS) | la vérification de ses 143 Mo atteint 100 % en 440 s ; l'extraction écrit ~90 Mo jusqu'à la fin du délai (1500 s) | aucun bloquant vu |

Au démarrage de chaque installeur (CreateProcess, puis l'interface) : NtIsProcessInJob, NtApphelpCacheControl,
NtUserNotifyProcessCreate, NtSetInformationThread (classe 9), NtQueryDefaultUILanguage, NtUserCallOneParam (0x31),
NtUserCallHwnd, NtUserSystemParametersInfo (0x100A), NtUserSetThreadState, NtUserCallNoParam (0xF) : aucun n'arrête
seul un installeur.

Ce que le bilan désigne, dans l'ordre où il débloque le plus d'applications (des pistes, pas encore des causes
vérifiées) :

1. **NtSetInformationFile, classe 0x13** (FileAllocationInformation, que `SetEndOfFile` envoie après
   FileEndOfFileInformation) : les quatre Inno Setup. Fait le 2026-11-18 (plus bas).
2. **Le dossier de plugins de NSIS** (Notepad++, AbiWord, Dev-C++) : NtQueryInformationFile classe 0x23
   (FileAttributeTagInformation) est le seul service sans handler de la phase qui échoue. La classe est faite le
   2026-11-18 ; `DeleteFileW` va alors jusqu'à FileDispositionInformation (classe 0xd), qui ne l'est pas (la
   suppression, plus bas).
3. **NtLockFile** : `msiexec` (7-Zip, puis OpenOffice, dont l'installeur NSIS lance un MSI).
4. **SumatraPDF** : l'accès mémoire qui suit NtQueryInformationProcess(ProcessDebugPort).
5. **Dev-C++** : l'EReadError, puis le GDI et le USER qui lui manquent (palettes, métriques des polices, moniteurs).
6. **La lenteur des gros fichiers** : la vérification d'OpenOffice lit 143 Mo en 440 s. Deux suspects, à mesurer :
   le `kernel32` de ReactOS (variante DBG) écrit deux `DbgPrint` par ReadFile sur le port série (12 525 lignes), et
   un fichier de 143 Mo fait 280 000 clusters de 512 octets dans la FAT. Fait le 2026-12-04 : Io suivait la chaîne
   depuis son début à chaque lecture ([plus bas](#les-gros-fichiers-par-morceaux--la-vérification-dopenoffice-le-2026-12-04)).

### Les quatre Inno Setup, le 2026-11-18

Ce qui manquait : FileAllocationInformation (`io_manager::File::set_allocation_size` : sous la fin du fichier, le
fichier est coupé là ; au-dessus, la taille ne change pas et le volume doit avoir les clusters qui manquent, sans
que la réservation soit gardée) et FileAttributeTagInformation (`File::attribute_tag_information` : les attributs,
l'étiquette 0). Le chargeur d'Inno Setup extrait son `setup.tmp` dans `C:\WINDOWS\TEMP\is-XXXXX.tmp\` en lui donnant
d'abord sa taille (SetFilePointer puis SetEndOfFile) : c'est la seconde classe de `SetEndOfFile` qui échouait
(« Error 1: Incorrect function »).

Un second défaut, de USER, gardait ensuite le chargeur jusqu'à la limite du banc (300 s, 900 s pour GIMP, à 27 s
du délai du scénario) après la fin de `setup.tmp` : il l'attend par `MsgWaitForMultipleObjects(1, &hProcess, FALSE,
INFINITE, QS_ALLINPUT)` et recommence tant qu'elle rend 1 ; `setup.tmp` envoie des messages à la fenêtre du chargeur
(`/SL5="$20060,…"`), et le bit de changement de `QS_SENDMESSAGE` restait levé après le dernier, si bien que
`user32` rendait 1 sans attendre. `win32k::queue` l'efface maintenant avec son bit de réveil quand il ne reste
plus de message envoyé, comme ClearMsgBitsMask. Le chargeur finit alors seul, avec le code de `setup.tmp`.

Sur la branche du banc, AMD, un passage par application :

| Application | Inno Setup | Ce qui se passe |
|---|---|---|
| KeePass | 5.3.10 | `setup.tmp` démarre et écrit son journal, « User privileges: None », puis « You must be logged in as an administrator when installing this program. » (OK supposé, en silencieux) : EAbort, le chargeur rend 1 en 11 s |
| WinMerge | 5.2.3 | la même chose, en 12 s |
| PeaZip | 5.4.2 | la même chose, en 14 s |
| GIMP | 5.4.3 | la même chose (« … or as a member of the Power Users group »), en 27 s |

Les planchers de leurs scénarios sont relevés là : la version d'Inno Setup et l'installeur d'origine dans le
journal, la fin du chargeur avec son code ; « Unable to create a temporary file » et un installeur arrêté par le banc
y sont interdits.

Ce qui venait ensuite, pour les quatre (fait le même jour, section suivante) :

1. **NtAccessCheck** (Se) : Inno Setup demande si l'utilisateur est administrateur (et, pour GIMP, de Power Users)
   par `CheckTokenMembership` d'`advapi32`, qui fait NtAccessCheck sur un descripteur dont la DACL donne l'accès 1 au
   SID du groupe ; sans handler, le groupe passe pour absent. Le banc tourne sous le jeton de System, où
   Administrators est activé : NtAccessCheck suffirait à passer ce point. Notepad++ l'appelle aussi.
2. **La suppression** (Io) : à sa sortie, le chargeur efface `setup.tmp` (`DeleteFileW` :
   FileAttributeTagInformation, puis FileDispositionInformation, classe 0xd, sans handler) ; le fichier et son
   répertoire restent dans `C:\WINDOWS\TEMP`. Sans effet sur l'issue aujourd'hui ; une installation qui remplace ou
   efface des fichiers en aura besoin, et NSIS pour son dossier de plugins (point 2 du bilan).

### NtAccessCheck et l'effacement, le 2026-11-18

Ce qui est fait :

- **NtAccessCheck** (`se::access`, `sys::security`) : SeAccessCheck d'XP (ReactOS comme spécification) ; les
  privilèges d'abord (`ACCESS_SYSTEM_SECURITY`, `WRITE_OWNER`), les droits du propriétaire, une DACL absente ou nulle
  qui accorde tout, les ACE dans l'ordre (refus, autorisation, « héritage seulement » ignorées, droits génériques
  par la correspondance de l'objet), `MAXIMUM_ALLOWED`. Le service rend le vrai résultat : le mode permissif de
  l'ADR-011 ne concerne que les ouvertures d'Ob. `CheckTokenMembership` trouve Administrators dans le jeton de
  System : « User privileges: Administrative ».
- **L'effacement** (Io, FAT) : FileDispositionInformation et FILE_DELETE_ON_CLOSE le mettent en attente, sur ce
  que le volume garde d'un fichier ouvert (son FCB : les objets fichiers qui ont un handle) ; le fichier part avec
  le dernier handle (`Volume::cleanup` : son entrée, celles de son nom long, même sur deux clusters, et ses
  clusters) ; une ouverture d'un fichier en attente rend `STATUS_DELETE_PENDING` ; un fichier en lecture seule
  (`STATUS_CANNOT_DELETE`), un répertoire qui tient quelque chose (`STATUS_DIRECTORY_NOT_EMPTY`) et la racine ne
  s'effacent pas.
- **Le banc** : il imprime aussi les 12 premières lignes du journal de l'installeur (sa version, qui l'exécute), et
  entre elles et les 40 dernières, celles qui disent une erreur (« error », « fail », « exception », « rolling
  back », « abort ») ; il répond à une boîte par son bouton par défaut (DM_GETDEFID : Oui d'une question), plus
  seulement par IDOK.

Sur la branche, AMD, un passage par application :

| Application | Ce qui se passe |
|---|---|
| KeePass (Inno 5.3.10) | **installée** en 10 s : Setup rend 0, ses fichiers sont dans `C:\Program Files\KeePass Password Safe` sans temporaires laissés ; `KeePass.exe` démarre, puis finit sur un accès mémoire non géré (0xC0000005) |
| WinMerge (Inno 5.2.3) | Setup copie ses fichiers, puis l'enregistrement d'une DLL échoue (« RegSvr32 failed with exit code 0x3 ») : Abandonner, supposé en silencieux, et retour arrière ; Setup rend 5 |
| PeaZip (Inno 5.4.2) | Setup crée son répertoire temporaire, puis finit sur STATUS_BAD_STACK (0xC0000028, levée par RtlUnwind de `ntdll`) en 8 s, avant de commencer l'installation |
| GIMP (Inno 5.4.3) | de même, après son script (associations, pages de l'assistant) |
| Notepad++ (NSIS) | **installé** en 66 s (le dossier de plugins : un fichier temporaire effacé, puis un répertoire de son nom) ; `notepad++.exe` démarre, puis finit sur 0xC0000005 |
| AbiWord (NSIS) | **installé** en 108 s ; `AbiWord.exe` démarre, puis finit sur 0xC0000005 |
| Dev-C++ (NSIS) | **installé** en 459 s : ses fichiers, puis « Do you want to install Dev-C++ for all users on this computer ? » (Oui), et NSIS rend 0 ; `devcpp.exe` s'arrête toujours sur « EReadError … Code: 120 » (ERROR_CALL_NOT_IMPLEMENTED, en lisant le glyphe d'un bouton) |

L'apitest NtAccessCheck de `ntdll` passe de nouveau (`rostests` : 44/84 sur un hôte chargé, où
NtProtectVirtualMemory dépasse ses 20 s ; le plancher reste 44) ; `kernel32` reste à 16/29.

Les planchers des sept scénarios sont relevés à ce qui marche : les fichiers installés et le programme démarré pour
KeePass, Notepad++, AbiWord et Dev-C++ ; « User privileges: Administrative » et la fin de Setup pour les autres. Y
sont interdits « Unable to create a temporary file », « User privileges: None », « Can't initialize plug-ins
directory » et un installeur arrêté par le banc.

Ce qui venait ensuite, dans l'ordre où cela débloque le plus (le premier point est fait le lendemain, section
suivante) :

1. **L'accès mémoire des programmes installés** (KeePass, Notepad++, AbiWord ; peut-être SumatraPDF, dont
   l'installeur finit de même) : le filtre des exceptions non gérées de `kernel32` le prend (d'où
   NtQueryInformationProcess(ProcessDebugPort), puis NtRaiseHardError, puis la fin du processus avec 0xC0000005),
   si bien que rien ne journalise l'adresse. ProcessDebugPort en est une conséquence, pas la cause. Une trace
   temporaire de `sys::exceptions` (adresse, registres, octets du code) trouvera l'instruction et sa DLL.
2. **STATUS_BAD_STACK d'Inno Setup 5.4** (PeaZip, GIMP) : RtlUnwind trouve un cadre SEH hors des limites de pile
   du TEB, ou mal aligné. KeePass (5.3) et WinMerge (5.2) ne le rencontrent pas. Les limites du TEB suivent bien la
   croissance de la pile (`AddressSpace::extend_user_stack`) ; à chercher du côté des rappels du mode utilisateur
   (une exception levée dans une procédure de fenêtre appelée par win32k et attrapée au-dessus).
3. **L'enregistrement des DLL** (WinMerge) : Inno lance son aide d'enregistrement, qui rend 3 sur
   `ShellExtensionU.dll` ; à suivre par les services sans handler de ce processus.
4. **Le renommage** (NtSetInformationFile classe 0xa, FileRenameInformation) : Inno installe chaque fichier sous un
   nom temporaire puis le renomme ; sans renommage, il copie puis efface. Pas bloquant, mais lent et à faire.
   Fait le 2026-12-12 : [le renommage des fichiers](#le-renommage-des-fichiers-filerenameinformation-le-2026-12-12).
5. **Les raccourcis** : CoCreateInstance(CLSID_ShellLink) rend REGDB_E_CLASSNOTREG sur le disque du banc (les
   serveurs COM de `shell32` ne sont enregistrés que par `minoinit`, au premier démarrage d'une installation) ;
   Inno passe outre.

### Le plantage des programmes installés, le 2026-11-19

La cause : la liste des tas du processus (`ProcessHeaps`) suivait le PEB à 0x210, la taille du PEB d'XP. Le mode
utilisateur de ReactOS est construit pour Server 2003, dont le PEB a ses champs de stockage local aux fibres (FLS)
de 0x20C à 0x22F et fait 0x230 : `ntdll` y met son bitmap des index FLS (`FlsBitmap`, en 0x218), FlsAlloc de
`kernel32` le lit, et le noyau de ReactOS place la liste des tas après eux (`Peb + 1`). Chaque tas qu'un processus
crée s'inscrivait sur ces champs ; au quatrième (celui d'un CRT, de MFC), `Peb->FlsBitmap` désignait un tas, et
FlsAlloc, que le CRT de MSVC appelle à son démarrage, lisait l'adresse 0 dans RtlFindClearBits. Une trace
temporaire de `sys::exceptions` (adresse, registres, octets du code, pile) et la pile que le filtre des exceptions
de `kernel32` imprime l'ont montré : `ntdll!RtlFindClearBits` ← `RtlFindClearBitsAndSet` ← `kernel32!FlsAlloc` ←
`KeePass.exe`. `abi::peb32` a maintenant les champs FLS (0x230), et la liste des tas commence après eux
(`PROCESS_HEAPS_OFFSET`) ; les champs de version restent ceux d'XP (ADR-003).

Les nombreux accès invalides en `ntdll!strncpy` (0x7C97B92E) que la trace montre aussi viennent des `TRACE` de
ReactOS, qui lisent un identifiant de ressource comme une chaîne : ils sont rattrapés, sauf dans les processus
d'aide de Dev-C++ (huit, qui finissent ainsi).

Sur la branche, AMD, un passage par application :

| Application | Ce qui se passe |
|---|---|
| KeePass | ne plante plus : sa fenêtre principale s'ouvre (arbre, liste, New, Open, Save…) ; son titre se lit « K » ; elle ne se ferme pas sur WM_CLOSE en 15 s, le banc la termine |
| Notepad++ | ne plante plus : il montre « Authenticode check failed: signing certificate or hash is not recognized » (« DLL signature verification failed ») : il vérifie la signature de sa propre DLL |
| AbiWord | plante encore, ailleurs : `libAbiWord.dll` lit l'adresse 0x3C (le champ d'un objet nul), juste après NtGdiGetOutlineTextMetricsInternalW et NtGdiGetCharWidthW, sans handler |
| SumatraPDF | l'installeur ne plante plus : il ne trouve pas `ktmw32.dll` (une DLL de Vista), puis `userenv` rend l'erreur 2 (un profil introuvable), et il rend 1 en 5 s |
| Dev-C++ | inchangé : `devcpp.exe` s'arrête sur EReadError (code 120) |

Les planchers de KeePass et de Notepad++ attendent la fenêtre du programme et interdisent sa fin sur 0xC0000005.

Ce qui vient ensuite, dans l'ordre où cela débloque le plus :

1. **Authenticode** (Notepad++) : WinVerifyTrust et la chaîne de certificats de `wintrust` et `crypt32` de ReactOS.
2. **NtQueryInformationProcess, classe 7** (ProcessDebugPort ; AbiWord et SumatraPDF) : rendue sans handler, sa
   sortie reste ce qu'on lui donne et AbiWord lit son débogueur au pointeur nul (sa faute à `0x3C`, dans
   `AbiWord.exe`).
3. **Le profil que `userenv` ne trouve pas** (SumatraPDF) : le banc remplace `winlogon` et tourne sous le jeton
   de System, sans session ouverte.
4. **KeePass** : WM_CLOSE de sa fenêtre principale, et son titre.
5. Et toujours : l'enregistrement de DLL de WinMerge, le renommage (FileRenameInformation), EReadError de Dev-C++,
   les processus d'aide de Dev-C++.

### STATUS_BAD_STACK d'Inno Setup 5.4, le 2026-11-20

Ce qui manquait, en deux couches.

**La pile.** `RtlUnwind` de `ntdll` refuse tout cadre SEH posé sous `StackLimit` (`STATUS_BAD_STACK`), et la
croissance de pile de Mino laissait les deux désaccordés : la faute de garde committe la page touchée mais la
limite ne suivait pas, et la première page de la réserve restait au-dessus d'une pile utilisable.
`mm::fault::stack_extension` récrit : la limite suit toujours la page touchée, la garde ne descend que s'il
lui reste une page (la première page de la réservation ne se commite jamais), et une violation d'accès dans
la réserve étend la pile aussi — `MiCheckForUserStackOverflow` est appelé des deux, et une pile pleine n'a
plus de garde. Les deux services rendent `STATUS_STACK_OVERFLOW` à la première page de la réserve. Le smoke
vérifie les deux (`overflow` pousse jusqu'au dépassement, `guarded` hors de la pile).

**Le filtre des messages de débogage.** `NtQueryDebugFilterState` de Mino rendait `TRUE` pour tous les
composants et tous les niveaux, si bien que le `DbgPrintEx` de `ntdll` formatait chaque message chez
l'appelant avant de l'envoyer. Or le TRACE de `LCMapStringW` (locale.c:3812 du payload) pousse **`srclen` à
la place du pointeur que `debugstr_wn` devrait rendre** : le `%s` du format recevait `0x100`, et le
`strlen` du formateur lisait l'adresse 0x100, hors de toute projection — un accès mémoire de plus à chaque
`LCMapStringW` du traitement d'exception de Delphi. Le filtre suit XP maintenant (`Kd_WIN2000_Mask = 1` de
ReactOS : le niveau ERROR seul passe — celui du `DbgPrint` sans composant, de `DPRINT1` et de minoinit) ; le
TRACE de locale.c ne se formate plus du tout. Les autres niveaux attendent la clé de registre `Debug Print
Filter` (pas encore lue).

**Ce qui reste.** L'installeur finit toujours sur `STATUS_STACK_OVERFLOW`, mais sans plus aucune exception
de débogage dans la boucle : son propre code recurse (chaque niveau refaute à `0x401dc7`, lisant la page
`0xf46f61` de son tas, non projetée chez Mino) et la récursion épuise la réserve d'un fil. C'est le
blocage suivant : pourquoi la page du tas que la cible tient projetée ne l'est pas ici — le commit du tas ou
un pointeur au-delà du bloc.

**Scénarios réajustés** pour les lignes de TRACE que le filtre ne laisse plus imprimer : `logon` (le
marqueur du listage du bureau prend la ligne ReadDirectoryChangesW d'explorer), `power-cut` (sa chaîne
`expect-last`, et le déclencheur de la coupure), `smss` (les trois `Pipe name` de npipe.c, dont la preuve
est déjà dans les sondes `[m4]` des deux appels). Tests hôtes : `stack_extension` récrit ; le smoke attend
FALSE pour (0xC8, 2).

### Les métriques des polices, le 2026-11-20

Ce qui manquait : NtGdiGetCharWidthW (GreGetCharWidthW : l'avance de chaque glyphe, arrondie au pixel —
`win32k::gdi::fontobj::char_widths`, par `font::advances`) et NtGdiGetOutlineTextMetricsInternalW
(`IntGetOutlineTextMetrics` de `freetype.c` : la partie fixe de 216 octets — la structure de ReactOS s'arrête au quatrième nom — puis les quatre noms en chaînes
larges, leurs positions dans `otmp*` ; `glyph::Font::outline_numbers` lit `OS/2`, `hhea`, `head` et `post`,
`win32k::font::outline` met les nombres à la hauteur du LOGFONT, `fontobj::outline_metrics` les assemble ; la
`gdi32` de ReactOS relit ces noms comme des chaînes larges, et son GetOutlineTextMetricsA les convertit).
AbiWord passe alors `libAbiWord.dll` — ses cadres de faute — et sa faute monte dans `AbiWord.exe` : le
ProcessDebugPort du point 3. Les largeurs restent entières : les flottants de GetCharWidth, que personne du banc ne
demande, attendent (`GCW_INDICES` est fait depuis l'[étape 53 du
M6](m6-fenetres.md#étape-53--le-texte-de-firefox-52-setworldtransform-qui-déplace-getcharwidthi)). Le scénario `app-abiword` interdit désormais les deux services
non faits ; tests hôtes `fontobj::tests::char_widths_are_the_advances_of_the_glyphs` et
`an_outline_text_metric_carries_its_names_and_numbers`.

### NtLockFile : 7-Zip s'installe, le 2026-11-20

`msiexec` ouvre son paquet par le stockage structuré d'`ole32` (StgOpenStorage), qui verrouille des plages
d'octets loin derrière la fin du fichier (`0x7FFFFF00` et au-delà, LockFileEx avec LOCKFILE_FAIL_IMMEDIATELY) et
boucle tant qu'elles sont en conflit. NtLockFile et NtUnlockFile sont faits : `io::file_lock`, le FILE_LOCK du FCB
de chaque fichier, d'après FsRtl de ReactOS (`fsrtl/filelock.c`) et la documentation publique de LockFileEx, sans
portage de code ; NtReadFile et NtWriteFile respectent les verrous ; ceux d'un objet fichier partent avec son
dernier handle.

`msiexec` allait alors plus loin et s'arrêtait encore deux fois (une trace temporaire de ses services, non
commitée) :

- CreateDirectoryW de `C:\WINDOWS\Installer\`, où il copie le paquet : `kernel32` garde le `\` final, et
  NtCreateFile rendait `STATUS_OBJECT_NAME_INVALID` (un dernier composant vide). Comme vfatfs, un `\` final est
  permis à un répertoire (FILE_DIRECTORY_FILE) et refusé à un fichier (`io_manager::split_to_create`).
- `ProgramFilesFolder` vide : `msi` le lit dans `ProgramFilesDir`, que syssetup écrit à l'installation de
  ReactOS (InitializeProgramFilesDir) ; `mino.inf` ne l'avait pas, et 7-Zip s'installait dans le répertoire
  courant de `msiexec`, `C:\WINDOWS\System32\7-Zip`. `ProgramFilesDir` et `CommonFilesDir` sont dans `mino.inf`.

Sur la branche, AMD : `msiexec` rend 0 en 11 s, `C:\Program Files\7-Zip` tient ses programmes, `7z.dll` et ses langues, `7zFM.exe`
ouvre « 7-Zip File Manager » et se ferme avec 0. Le parcours (archiver un fichier, l'extraire, comparer) est fait
depuis : voir [plus bas](#le-parcours-de-7-zip-le-2026-11-22). OpenOffice, dont l'installeur NSIS lance un MSI, n'a pas été remesuré (1 500 s de banc).
### Authenticode : le banc dans une session, le 2026-11-21

Notepad++ 7.9.2 vérifie la signature de ses propres DLL (`SciLexer.dll`) : WinVerifyTrust, puis le certificat du
signataire par CryptQueryObject, CryptMsgGetParam, CertFindCertificateInStore, CertNameToStr,
CertGetCertificateContextProperty et CertGetNameString (`verifySignedfile.cpp` de Notepad++). Sous le banc, il
montrait « DLL signature verification failed » (« Unknown exception occurred ») puis « Authenticode check failed:
signing certificate or hash is not recognized ».

- CryptQueryObject rendait CRYPT_E_NO_MATCH : `crypt32` lit bien la table des certificats du PE, mais ne décode pas
  le PKCS#7 faute de fournisseur cryptographique. CryptAcquireContext de `rsaenh` (repris de Wine) demande le nom
  de l'utilisateur, même en CRYPT_VERIFYCONTEXT ; GetUserNameW demande à LSA (`\pipe\lsarpc`), et le banc, qui
  remplaçait `winlogon`, tournait sans `lsass` : RPC_S_SERVER_UNAVAILABLE.
- FormatMessage de ReactOS ne connaît pas `0x80092009` : le message d'erreur de Notepad++ concaténait un tampon
  nul, faute attrapée par son `catch (...)` (compilé en `/EHa`).
- La ruche SOFTWARE épinglée n'a aucune clé `Cryptography` (fournisseurs, fournisseurs de confiance, SIP), que
  `syssetup` pose à l'installation de ReactOS par les DllRegisterServer de `syssetup.inf`.

Correctifs : `minoinit` enregistre aussi `cryptnet`, `mscat32`, `msisip`, `rsabase`, `rsaenh`, `softpub` et
`wintrust` ; et le banc tourne dans une vraie session (choix du mainteneur) : la clé `session = APPBENCH.EXE` garde
le vrai `winlogon`, `minoinit` installe au premier démarrage, l'ouverture de session automatique a lieu au second,
et `userinit` lance le banc comme shell de l'utilisateur (`Winlogon\Shell` de la ruche du scénario), sous son jeton,
avec `lsass` et son profil. Le scénario `authenticode` (`tests/native/auth1.c`) refait les appels de Notepad++ sur
son installeur, signé du même certificat : WinVerifyTrust rend 0, le signataire est « Notepad++ ».

Notepad++ s'arrêtait alors sur « Exception On WM_CREATE » (« Unknown exception ») : GetNumaHighestNodeNumber de
`kernel32` échouait, NtQuerySystemInformation(SystemNumaProcessorMap, 55) n'étant pas servie. Elle l'est, comme
`ex/sysinfo.c` de ReactOS (un nœud, les processeurs de SystemBasicInformation). Notepad++ ouvre « new 1 -
Notepad++ » et se ferme avec 0. Son parcours (taper, remplacer, enregistrer, rouvrir) reste à faire.

### La page de progression des NSIS, le 2026-11-21

Le wizard visible (le banc en session, l'installateur sans `/S`) montre la page de progression abîmée :
l'en-tête blanc sans son titre, des restes de l'image de la page d'accueil à gauche (la zone libérée non
repeinte), la barre de progression dont le texte avance mais pas le remplissage. Reproduit dans le scénario
`app-npp-interactive` (l'installeur de Notepad++ 7.9.2 poussé par la souris de QEMU : les clics au bout
Volgende/I Agree/Install, les captures en screen.ppm converties en PNG).

La mesure (la trace temporaire des services win32k de l'installateur : 52 526 appels) : les dessins passent
par les services déjà faits (BitBlt 398, StretchDIBits 149, IntersectClipRect 717, GetRandomRgn 687) et les
manquants du symptôme sont **NtGdiSaveDC, NtGdiRestoreDC, NtGdiExtCreatePen** (faits le 2026-11-21, plus
haut), puis NtGdiGetTransform (10 appels), NtGdiSetLayout (7), NtUserSetClassLong, NtUserCallOneParam
0x20/0x28, NtGdiSetDIBitsToDeviceInternal (fait le 2026-12-25), NtUserSelectPalette, NtGdiGetDCforBitmap.
**NtGdiSaveDC et NtGdiRestoreDC** : la pile d'états du DC (`gdi::dc::save_state`/`restore_state`, d'après DC_vRestoreDC de
ReactOS comme spécification) — les niveaux relatifs négatifs, les poses d'après effacées, la région visible
hors de l'état sauvé (« Get/SetDCState() don't change hVisRgn field », DC_vCopyState), le bitmap seulement
pour un DC en mémoire. **NtGdiExtCreatePen** (`Pen::ext_create`) : PS_NULL et BS_NULL rendent le stylo nul,
un cosmétique d'un pinceau non plein refusé, les longs de style d'utilisateur lus puis jetés (les pointillés
se dessinent en approximations). **L'effacement parent** (`paint::expose`) : ce qu'un enfant découvre dans
son parent s'efface avec le fond de sa classe (le « erasing what a child window uncovers in its parent » tirait
à chaque wizard, et les restes de l'image d'accueil restaient sur le cadre).

**La page de progression reste abîmée après tout cela** : les captures montrent l'en-tête vide et la barre au
début, avec le texte qui avance (« Pak uit: cxmi… 57 % »). Le diagnostic continue : les exposés de
l'installeur tracent des rectangles aux coordonnées du bureau (391, 229)-(888, 543) quand le wizard se voit à
(0, 0)-(497, 378) — la divergence des espaces de coordonnées entre les régions de peinture et les rectangles
des fenêtres est la piste suivante, avec les restes du bitmap hors du rectangle de la page.

**Le scénario vérifie la page, le 2026-12-03.** `app-npp-interactive` attendait `screen = 0 0 000000`, qui ne
devait pas passer : le scénario servait au diagnostic, et l'on regardait sa capture. Ses clics visaient les boutons
du wizard à (0, 0). Depuis que SystemParametersInfo(SPI_GETWORKAREA) rend la zone de travail (`24faa307`, le
2026-11-23), NSIS centre son wizard comme sous XP, à (389, 207)-(890, 592) sur l'écran de 1280×800 : les clics
tombent à côté, et c'est le banc qui mène le wizard en répondant à chaque page par son bouton par défaut après 10 s
sans changement (`run_installer` d'`appbench.c`). Le pixel (0, 0) est le fond du bureau (5A7EDC) ; les captures du
2026-11-25 et du 2026-12-02 montrent le même wizard : pas de régression. Le scénario n'a plus de clics ; il attend la page de
progression (`[appbench]    control: Installing`) et vérifie ses pixels : l'en-tête blanc, son image verte, le
jambage du I de « Installing », la face de la page sous « Show details ». Pas le remplissage de la barre : sous QEMU,
l'extraction est lente (le 2026-11-25 encore à « Extract: c.xml... 64% », la barre vide ; le 2026-12-02 à 37 %), et
le banc termine l'installateur à sa neuvième réponse, une vingtaine de secondes après l'arrivée de la page (un run du
2026-12-03 avec ce pixel a échoué : l'installateur terminé, il n'avait écrit que `c.xml`, vide). Reste le défaut décrit plus haut, autour de
la page : sous l'en-tête, de part et d'autre (x 391-414 et 864-888), l'image et le fond blanc de la page d'accueil
restent, là où XP repeint de la couleur du dialogue. Le scénario ne le vérifie pas encore.

### CALLPROCDATA : Inno Setup 5.4 installe, le 2026-11-21

Les installeurs Inno Setup 5.4 (PeaZip 5.4.2, GIMP 5.4.3, tous deux ANSI) finissaient sur `STATUS_STACK_OVERFLOW`,
et en session sur une boîte de Delphi « EAccessViolation ». Le bilan précédent y voyait une page du tas que Mino ne
projetait pas. Mesuré cette fois :

- une trace temporaire (jamais commitée) des services et des exceptions des processus de l'installeur (le nom
  d'image d'EPROCESS est tronqué à 15 caractères : `peazip-plain-3.`, pour le chargeur comme pour `setup.tmp`) ;
- le `setup.tmp` récupéré du disque d'un ancien run (son entrée effacée de `Local Settings\Temp`, ses clusters
  contigus), désassemblé : `0x401dc7` est `InsertFree` du gestionnaire de mémoire de Delphi (la taille d'un bloc
  libre écrite à sa fin), et l'adresse impaire `0xf46f61` n'est pas une page oubliée mais une taille de bloc
  corrompue ; à la faute suivante, la liste libre vaut `0x67610074` et `0x4e0065`, du texte UTF-16 ;
- juste avant, le contrôle mesurait les caractères `0x3a43 0x505c 0x6f72…` : « C:\Program Files\PeaZip » en ANSI,
  lu comme de l'UTF-16.

Le TEdit de Delphi prend la procédure d'Edit par GetClassInfoA et l'appelle par CallWindowProcA ; le manifeste de
`setup.tmp` fait d'« Edit » celui de `comctl32` 6 (une classe Unicode sans FNID, `EDIT_Register`), et win32k
rendait sa procédure telle quelle à l'appelant ANSI. Le contrôle lisait donc son texte ANSI en UTF-16, et son
WM_GETTEXT écrivait deux octets par caractère dans le tampon ANSI que Delphi avait alloué pour la longueur. ReactOS
rend là une procédure d'appel (CALLPROCDATA), que CallWindowProcA convertit : c'est fait, avec deux écarts de la
même règle trouvés par le scénario de test (la classe d'un contrôle de `user32` vue par la procédure du client du
jeu demandé ; un contrôle créé en ANSI est une fenêtre ANSI). Le détail est à l'étape 47 de
[`m6-fenetres.md`](m6-fenetres.md), le test est le scénario `ansi-controls`.

Le banc après le correctif, AMD, en session :

| Application | Avant | Maintenant |
|---|---|---|
| PeaZip | `setup.tmp` finit sur `STATUS_STACK_OVERFLOW` en 11 s | l'installation commence et copie 78 fichiers dans `C:\Program Files\PeaZip`, puis ne peut créer `res\themes\nographic-embedded\fm-theme.bmp` (« The system cannot find the path specified ») et revient en arrière (code 5) : le répertoire, au nom long de 18 caractères, est sur le disque sans son nom long (seule l'entrée 8.3 `NOGRAP~1`), alors que `firecrystal.theme.7z`, de 20 caractères, a le sien |
| GIMP | la boîte « EAccessViolation », l'installeur terminé par le banc après 900 s | **s'installe** : code 0 en 558 s, « Installation process succeeded », 116 Mio écrits ; `gimp-2.6.exe` démarre puis lit l'adresse `0xC` dans `libgdk-win32-2.0-0.dll` juste après NtUserEnumDisplayMonitors, sans handler (aucun moniteur) |
| KeePass | son titre se lit « K » | son titre se lit « KeePass » ; il ne se ferme toujours pas sur WM_CLOSE |
| AbiWord | (le 2026-11-20) `libAbiWord.dll` lit `0x3C` | ouvre « Untitled1 - AbiWord » et se ferme avec 0 — déjà sur la base de la branche (`9014bc5`), pas l'effet de CALLPROCDATA |
| WinMerge, Dev-C++, Notepad++, SumatraPDF, 7-Zip | — | inchangés : WinMerge et Dev-C++ plantent au lancement de leur programme (0xC0000005, « Application Error »), Notepad++ ouvre « new 1 », SumatraPDF n'est pas trouvé où le banc le cherche, 7-Zip ouvre son gestionnaire |

Les installeurs Inno déplacent chaque fichier par MoveFile, que `kernel32` fait par une copie puis un effacement
(« Forcing copy, renaming not supported by FSD » : FileRenameInformation, la classe 0xa de NtSetInformationFile,
n'a pas de handler) : 1 729 fois pour GIMP. Le plancher de PeaZip attend « Starting the installation process. » et
interdit la fin sur `STATUS_STACK_OVERFLOW` ; celui de GIMP attend l'installation réussie et le programme lancé. Son
journal (650 Ko) dépasse le tampon du banc, qui n'en imprime que les 64 derniers Kio : le plancher ne peut plus
attendre la version d'Inno ni les privilèges, écrits au début (à corriger dans `appbench.c`).

La suite pour ces applications : le nom long d'un répertoire créé (PeaZip), NtUserEnumDisplayMonitors (GIMP),
FileRenameInformation (tous les Inno).

### Un nom long dans un trou, le 2026-11-21

PeaZip copiait ses fichiers puis ne pouvait créer `res\themes\nographic-embedded\fm-theme.bmp` (« The system cannot
find the path specified »). Les emplacements du répertoire `themes` sur le disque du run (lus emplacement par
emplacement, les effacés compris) : les deux entrées de nom long de `nographic-embedded` dans les emplacements 2
et 3, son entrée 8.3 `NOGRAP~1` dans le 10, entre elles les entrées de deux fichiers. Les emplacements 2 et 3 étaient
un trou : Inno déplace chaque fichier installé par MoveFile, que `kernel32` fait par une copie puis un effacement
(FileRenameInformation manque), et l'effacé laisse ses emplacements libres. `io::fat` mettait chaque entrée d'un nom
dans le premier emplacement libre, une à une : le nom long, séparé de son entrée 8.3, n'était plus reconnu, et le
répertoire ne se trouvait plus par son nom long, celui que PeaZip demande ; son alias `NOGRAP~1` se trouvait encore
(`FatVolume::find_entry` compare l'entrée 8.3 seule).

Comme `vfatFindDirSpace` de `vfatfs` (FATAddEntry), les entrées d'un nom prennent maintenant une suite
d'emplacements libres consécutifs (`FatVolume::add_entries`, d'un cluster au suivant au besoin) ; un trou trop
court est sauté, un trou qui suffit est repris, et sans suite assez longue le répertoire grandit avant que rien ne
soit écrit. PeaZip s'installe (code 0 en 91 s, « Installation process succeeded »), `peazip.exe` ouvre sa fenêtre
« PeaZip » et se ferme avec 0 sur WM_CLOSE ; plancher relevé. Test hôte
`a_long_name_takes_a_run_of_free_slots_past_a_short_hole`, qui échoue sans le correctif (l'entrée 8.3 à
l'emplacement 7, la disposition du disque de PeaZip).

Vu en chemin, au lancement de `peazip.exe` : NtUserSetClassLong et NtUserChildWindowFromPointEx sans handler, une DIB
section de 24 bits refusée (« not yet ») ; la fenêtre s'ouvre quand même. Son parcours (ouvrir une archive,
l'extraire) reste à faire.

### EnumDisplayMonitors : le GIMP s'ouvre, le 2026-11-22

`gimp-2.6.exe` lisait l'adresse `0xC` dans `libgdk-win32-2.0-0.dll` juste après NtUserEnumDisplayMonitors, sans
handler : il rendait 0, EnumDisplayMonitors de `user32` (qui demande le compte, puis les listes) ne rappelait rien, et
gdk restait sans moniteur. Fait comme `monitor.c` de ReactOS (`sys::monitor::nt_user_enum_display_monitors`,
`win32k::monitor::search_area`, `intersecting`, `enumerate`) : le nombre de moniteurs que coupe la zone — le
rectangle donné à l'écran, ou depuis la borne de la région visible du DC, ou cette borne ; ni l'un ni l'autre :
tout l'écran virtuel —, leurs handles et la partie coupée de chacun. Scénario `enum-monitors`
(`tests/native/enummon1.c`, AMD et Intel) ; deux mutations le font échouer (sans handler ; les rectangles d'un DC
non ramenés à son coin).

Une première relance sans la PR 162 a fini sur `STATUS_DLL_NOT_FOUND` : `libgimpbase-2.0-0.dll` avait son nom long
coupé (« libgimpbase-2 » : la seconde partie dans un trou du répertoire `bin`, le défaut de la PR 162), la
disposition des trous changeant d'un run à l'autre. Sur la PR 162, le GIMP s'installe (code 0) et `gimp-2.6.exe`
ouvre sa fenêtre « GIMP Startup » (`gdkWindowToplevel`) ; il ne se ferme pas en 15 s sur WM_CLOSE, le banc le
termine. Plancher relevé (la fenêtre attendue, toute fin du programme par lui-même interdite).

Vu ensuite dans son démarrage : NtUserGetThreadDesktop, NtUserGetObjectInformation, NtUserFindWindowEx,
NtUserGetDoubleClickTime, NtUserMapVirtualKeyEx, NtGdiModifyWorldTransform, NtGdiSaveDC et NtGdiRestoreDC (pris par
une autre session) sans handler, une DIB section de 1 bit refusée.

### SetThreadPriority : le GIMP interroge ses greffons, le 2026-11-22

Laissé plus longtemps derrière sa fenêtre « GIMP Startup » (le banc la fermait 16 s après), le GIMP montrait une
boîte « Error » de GLib : « g_thread_set_priority_win32_impl: error Incorrect function. during SetThreadPriority ».
SetThreadPriority de `kernel32` est NtSetInformationThread(ThreadBasePriority, classe 3), sans handler :
`STATUS_NOT_IMPLEMENTED`, que `kernel32` traduit en ERROR_INVALID_FUNCTION, et GLib s'arrête. Fait comme ReactOS
(`ps/query.c`, KeSetBasePriorityThread, KeQueryBasePriorityThread ; `sys::process::nt_set_information_thread`,
`ps::ethread::base_priority_of`, `EThread::set_base_increment`, `base_increment`) : un incrément de -2 à 2, ou ±16
(la saturation que `kernel32` passe pour THREAD_PRIORITY_TIME_CRITICAL et THREAD_PRIORITY_IDLE), tout incrément
dans un processus temps réel, sinon `STATUS_INVALID_PARAMETER` ; la priorité de base est celle du processus plus
l'incrément, gardée dans la classe du processus (de 1 à 15, ou de 16 à 31 en temps réel) ; le thread garde sa
saturation, que ThreadBasicInformation (GetThreadPriority) rend comme ±16. Scénario `thread-priority`
(`tests/native/prio1.c`, AMD et Intel) ; deux mutations le font échouer (la classe refusée ; la saturation oubliée) ;
test hôte `a_thread_base_priority_stays_in_its_process_class`.

Sans l'erreur, le GIMP interroge ses greffons à son premier démarrage : un processus chacun (`wind.exe`,
`whirl-pinch.exe`… `color-exchange.exe`, dans l'ordre inverse de l'alphabet), 152 en 300 s. Le banc laisse
maintenant à un programme le temps de démarrer (`program_seconds` de `xtask/src/apps.rs`, `settle=` de `PROBE.TXT` ;
5 s par défaut, 600 s pour le GIMP), et imprime ses fenêtres chaque minute. Le GIMP ouvre alors sa boîte à outils (« Toolbox »), la
fenêtre « Layers, Channels, Paths, Undo - Brushes, Patterns, Gradients » et celle de l'image (« GNU Image
Manipulation Program »), entre 440 et 560 s après son lancement, et se ferme avec 0 sur WM_CLOSE ; plancher relevé
(la boîte à outils, la fermeture). KeePass, au délai par défaut, ne change pas.

Restent à son démarrage, sans handler : NtUserGetThreadDesktop, NtUserGetObjectInformation, NtUserFindWindowEx,
NtUserGetDoubleClickTime, NtUserMapVirtualKeyEx, NtGdiModifyWorldTransform, NtGdiGetRegionData,
NtGdiExtCreateRegion ; une DIB section de 1 bit refusée. Son parcours (ouvrir une image, un filtre, l'export PNG)
reste à faire.

### Le parcours du GIMP, le 2026-11-22

Le parcours de la liste (« ouvrir une image, appliquer un filtre, exporter en PNG ») tourne en Script-Fu, sans
interface : `gimp-console-2.6.exe -i -d -f -b "(load \"C:/APPS/ROUTE.SCM\")" -b "(gimp-quit 0)"`. Le script ouvre
`C:\APPS\ROUTE.BMP` (32 × 32, la moitié gauche noire, la droite blanche, écrit par `xtask` :
`apps::half_black_bmp`), le floute (`plug-in-gauss`, rayon 10), l'exporte en `ROUTE.PNG` (`file-png-save`), rouvre le
PNG et lit le pixel de la frontière : gris (142). Chaque étape passe par un greffon, donc un processus (`file-bmp`,
`blur-gauss`, `file-png`, `script-fu`), et ses messages vont à la sortie de `gimp-console`. Le banc a pour cela une
commande de parcours par application (`route` de `xtask/src/apps.rs`, `route=` et `route-seconds=` de `PROBE.TXT`,
ses fichiers dans `C:\APPS`) : il la lance après le programme, sa sortie et ses erreurs dans
`C:\APPS\ROUTE.LOG`, puis imprime son code de fin, sa sortie et ce qu'est `ROUTE.PNG`. Résultat : « batch command
executed successfully », code 0 en 144 s, `ROUTE.PNG` un PNG de 149 octets.

L'attente du programme est devenue déterministe : au-delà de 5 s, le banc attend que le programme montre une autre
fenêtre que sa première (puis 10 s), au plus `program_seconds` (900 s pour le GIMP) ; un premier run, sur un hôte
chargé, avait vu la boîte à outils arriver juste après les 600 s fixes d'avant.

Plancher du GIMP : son installation, sa boîte à outils, sa fermeture par WM_CLOSE, puis chaque étape du parcours, le
pixel gris et le PNG ; interdits : un parcours qui ne démarre pas ou dépasse son délai.

### Le parcours de 7-Zip, le 2026-11-22

Le parcours de la liste (« archiver un fichier, l'extraire, comparer ») passe par la ligne de commande de 7-Zip,
`7z.exe`, dans un fichier de commandes que `cmd.exe` exécute : `C:\WINDOWS\system32\cmd.exe /c C:\APPS\ROUTE.CMD`.
`xtask` écrit dans `C:\APPS` le texte à archiver, `ROUTE.TXT` (2 000 lignes numérotées, 133 790 octets :
`apps::route_text`), et `ROUTE.CMD` (lignes CRLF) : `7z a` crée `ROUTE.7Z`, `7z t` le teste, `7z x -y -oC:\APPS\OUT`
l'extrait, `fc /b` compare l'extrait à l'original ; chaque étape qui échoue termine `cmd.exe` avec son propre code
(`exit 1` à `exit 4`). Pas `exit /b N` : le `cmd` de ReactOS 0.4.16 ne le transmet pas. Un fichier de commandes y
rend le code de sa dernière commande (`Batch`, `base/shell/cmd/batch.c`), et `exit /b` dans un fichier rend 0
(`CommandExit`, `internal.c`, qui ne pose que `nErrorLevel`) : `cmd /c` finissait avec 0 quand `fc` trouvait une
différence. C'est le `cmd` épinglé, pas le noyau ; `exit N` arrête l'interpréteur avec N. Le banc décrit le fichier que fait le parcours, quel qu'il soit (`route-output=` de `PROBE.TXT`, `output` de
`apps::Route`) : sa taille, s'il est un PNG et ses six premiers octets. Rien à corriger dans le noyau : du premier
coup, « Everything is Ok » aux trois commandes, « FC: no differences encountered », code 0 en 2 à 12 s, `ROUTE.7Z` de
2 202 octets qui commence par la signature de 7z (`37 7a bc af 27 1c`). Le scénario passe en 73 s (AMD, noyau déjà
construit).

Plancher de 7-Zip : son installation, son gestionnaire de fichiers, puis chaque étape du parcours (compression, test,
extraction, comparaison, la ligne finale du fichier de commandes), le code 0 et la signature de l'archive ; interdits :
un parcours qui ne démarre pas ou dépasse son délai. Vérifié par mutation : `fc /b` qui compare `ROUTE.TXT` à
`ROUTE.CMD` trouve la différence, le fichier de commandes finit avec 4 et le scénario échoue (la comparaison, la
ligne finale et le code 0 manquent) ; avec `exit /b 4`, il finissait avec 0.

### La langue de l'interface : Notepad++ en néerlandais, le 2026-11-22

En écrivant le parcours de Notepad++, un run a montré sa boîte Remplacer en néerlandais (« Vervang », « Vind wat »),
un autre en anglais. NtQueryDefaultUILanguage et NtQueryInstallUILanguage n'avaient pas de handler, et le
GetUserDefaultUILanguage du `kernel32` de ReactOS (`winnls/string/locale.c`, comme GetSystemDefaultUILanguage) ne
regarde pas le statut : il rend le LANGID de sa pile, n'importe lequel. L'installeur NSIS silencieux de Notepad++ en
tirait sa langue. Faits comme ReactOS (`ex/locale.c`, ExpGetCurrentUserUILanguage ; `config/cmcontrl.c` pour
PsInstallUILanguageId) : la langue d'installation vient d'`InstallLanguage` de `Nls\Language` (sinon celle des
paramètres régionaux du système : `ex::locale::set_install_ui_language`, lue au montage de la ruche SYSTEM) ; celle de
l'utilisateur, de `MultiUILanguageId` de son `Control Panel\Desktop` (une REG_SZ lue comme RtlUnicodeStringToInteger
en base 16 : `ex::locale::parse_ui_language`), la langue d'installation à défaut (`sys::locale`). Scénario
`ui-language` (`tests/native/uilang1.c`, AMD et Intel) : les deux services, les fonctions de `kernel32`, la valeur
de l'utilisateur en chaîne, en REG_DWORD, effacée, les pointeurs refusés ; sans les handlers, il échoue (`c0000002`,
`GetUserDefaultUILanguage` rend 0 ce jour-là). Les autres installeurs NSIS (AbiWord, Dev-C++) prenaient leur
langue de la même façon.
### Le parcours de Notepad++, le 2026-11-22

Le parcours de la liste (« taper, remplacer, enregistrer, rouvrir ») passe par les fenêtres de Notepad++, au clavier
de QEMU. Le banc a pour cela des parcours par étapes (`steps` d'`apps::Route`, `route-step=` de `PROBE.TXT`,
`run_window_route` d'`appbench.c`) : `start` lance la commande du parcours, `close` ferme le programme par WM_CLOSE et
imprime son code ; `window TEXTE => ÉTIQUETTE` attend une fenêtre visible du programme dont le titre contient le
texte, `no-window TEXTE => ÉTIQUETTE` qu'il n'y en ait plus, `clipboard => ÉTIQUETTE` que le presse-papiers change,
puis en imprime le texte ; `size OCTETS CHEMIN => ÉTIQUETTE` attend qu'un fichier ait tous ses octets, `pixel X Y RRGGBB =>
ÉTIQUETTE` qu'un pixel de l'écran ait cette couleur. Chaque attente imprime « route step: ÉTIQUETTE », et les `keys` du scénario s'y
accrochent. Le banc imprime ensuite le fichier que fait le parcours (`route-output=`), ligne à ligne si c'est un
texte court.

Notepad++ ouvre `C:\APPS\ROUTE.TXT` (« Mino route », écrit par `xtask` ; `notepad++.exe -nosession
C:\APPS\ROUTE.TXT`) ; Ctrl+Fin et « the quick brown fox jumps »
(le titre prend son `*`) ; Ctrl+H ouvre « Replace », « fox », Tab, « cat », Alt+A (Replace All), Échap (la boîte se
cache) ; Ctrl+S (le `*` part) ; fermé avec 0. Rouvert, Ctrl+A et Ctrl+C mettent son texte dans le presse-papiers, que
le banc lit : « Mino route », « the quick brown cat jumps ». Le fichier fait 37 octets, ces deux lignes. Aucun mot
tapé ne commence comme un autre du fichier : la complétion des mots de Notepad++ (dès la première lettre) n'en
propose aucun.

Deux runs ont fait deux corrections. Le deuxième a montré la boîte en néerlandais (« Vervang ») : la langue de
l'interface, plus haut, corrigée dans le noyau. Le troisième, en anglais, n'a copié que « jumps » : Ctrl+H étend la
sélection au mot sous le curseur, la session de Notepad++ la garde à la fermeture et la remet au second lancement,
après que la fenêtre montre son titre ; le Ctrl+A arrivé avant était défait. Les deux lancements prennent donc
`-nosession` (une option de Notepad++) : le second relit le fichier sur le disque, sans rien de la session ni de ses
copies de sauvegarde, ce que « rouvrir » demande. Le parcours dure alors 23 s, le scénario 246 s (AMD).

Le banc lit le texte rouvert par le presse-papiers, pas par WM_GETTEXT au contrôle Scintilla : win32k ne traduit pas
encore les pointeurs d'un message envoyé à un autre processus (`win32k::sent::unmarshalled`, « not yet »). C'est une
dette de USER, pas du parcours.

Plancher de Notepad++ : son installation, sa fenêtre, puis chaque étape du parcours, le texte du presse-papiers, sa
fermeture avec 0 et les deux lignes du fichier ; interdits : un parcours qui ne démarre pas, dépasse son délai, un
programme qui finit seul, « fox » dans le fichier. Vérifié par mutation : sans Alt+A (pas de Replace All), le reste
du parcours va au bout, mais « fox » reste dans le fichier et le scénario échoue.

### WH_CBT : KeePass n'exécutait pas son OnInitDialog, le 2026-11-22

En écrivant le parcours de KeePass, ses touches (Ctrl+N) et WM_CLOSE n'avaient aucun effet, alors qu'elles lui
parvenaient : la fenêtre est au premier plan et répond aux messages envoyés ; ses GetMessage et PeekMessage sont ceux
de la boucle modale de MFC, sans filtre ; WM_KEYDOWN de Ctrl et de N, WM_CLOSE et le WM_COMMAND IDCANCEL que poste
DefDlgProc sortent de sa file (traces temporaires dans `sys::message`). Mais après eux, aucun NtUserTranslateAccelerator,
aucun appel de son OnCancel ; NtUserCreateAcceleratorTable n'était jamais appelé ; et MFC envoyait WM_KICKIDLE et
TTM_RELAYEVENT à la fenêtre 0. Le journal disait pourquoi : « a hook of type 5 is set, but hooks of that type are not
called yet ». MFC pose un crochet WH_CBT autour de chaque CreateWindowEx et CreateDialog et, dans HCBT_CREATEWND, attache
son `CWnd` à la fenêtre et la sous-classe. Sans l'appel, le `CDialog` de KeePass n'avait jamais de fenêtre :
`AfxDlgProc` ne le trouvait pas à WM_INITDIALOG, son OnInitDialog ne tournait pas (ni accélérateurs, ni titre, ni
contrôles remplis), et ses commandes allaient à DefDlgProc, qui n'en fait rien.

Fait comme ReactOS (`co_UserCreateWindowEx`, `co_IntCallHookProc`, `User32CallHookProcFromKernel`) : WH_CBT est appelé
pour HCBT_CREATEWND dans `win32k::window::create_window`, une fois la fenêtre et le menu de sa classe faits, avant
WM_GETMINMAXINFO et WM_NCCREATE (`win32k::hook::create_window`). Son `WND` est déjà écrit dans le tas du bureau, où
`user32` le lit lui-même (depuis le 2026-12-02 : une fenêtre sans nom y était à zéro, voir le parcours de WinMerge
et le scénario `cbt-hook-wnd`). Le crochet reçoit la fenêtre et un CBT_CREATEWND :
le style réel, la place et la taille données, les pointeurs de nom et de classe de l'appelant (ReactOS donne pour la
classe une adresse du noyau ; Mino, l'atome ou le nom que l'appelant a passé) ; ce qu'il change de la place, de la
taille et de la fenêtre d'avant revient (cette dernière n'est pas encore suivie) ; un résultat non nul refuse la
fenêtre. Les arguments du rappel sont HOOKPROC_CALLBACK_ARGUMENTS puis HOOKPROC_CBT_CREATEWND_EXTRA_ARGUMENTS
(`abi::user::CbtCreateWndExtra32`), et NtUserCallNextHookEx lit et réécrit le CBT_CREATEWND de l'appelant. Les autres
codes de HCBT (ACTIVATE, DESTROYWND, SETFOCUS, MINMAX, MOVESIZE…) ne sont pas encore appelés.

Scénario `cbt-hook` (`tests/native/cbt1.c`, AMD et Intel) : ce que voit le crochet, la sous-classe (le premier
message est alors WM_GETMINMAXINFO), la largeur qu'il donne, un refus, deux crochets et CallNextHookEx, une boîte de
dialogue vue comme #32770 avant WM_INITDIALOG, puis rien une fois décroché ; il échoue si le crochet est appelé pour
une autre fenêtre et son résultat ignoré. KeePass : son titre devient « KeePass Password Safe » et WM_CLOSE le ferme
(code 2, l'IDCANCEL de DoModal) ; plancher relevé. WinMerge 2.12.4, un programme MFC lui aussi, qui finissait sur
0xC0000005 à son lancement (« Application Error »), montre maintenant sa fenêtre principale (`WinMergeWindowClassW`,
« WinMerge ») et se ferme avec 0 ; plancher relevé (son installation, sa fenêtre, sa fermeture).

### Le parcours de KeePass, le 2026-11-22

Le parcours de la liste (« créer une base et une entrée, enregistrer, rouvrir avec le mot de passe ») passe par les
fenêtres de KeePass 1.18, au clavier de QEMU, comme celui de Notepad++ (`steps` d'`apps::Route`). Il a d'abord demandé
WH_CBT (plus haut) : sans lui, KeePass ne faisait rien de ses touches. Ses fenêtres ont été trouvées par l'étape
`show SECONDES => ÉTIQUETTE` du banc (les fenêtres du programme, leurs contrôles, le premier plan, le presse-papiers,
au bout de ce temps : pour explorer, pas pour un plancher). Le banc a aussi `start ARGUMENTS` (la commande du parcours
avec ces arguments) et `new-window TEXTE` (une autre fenêtre de ce titre que la dernière trouvée : les deux boîtes du
mot de passe maître s'appellent toutes deux « Create New Password Database »), et il prend 24 étapes, en disant s'il
en laisse (il en prenait 16 sans le dire).

KeePass démarre ; Ctrl+N ouvre « Create New Password Database » : « minopass », Entrée, puis la seconde boîte, encore
« minopass », Entrée ; Ctrl+Y ouvre « Add Entry » : « Mino », Tab, « mino », Entrée ; Ctrl+S ouvre « Save As » :
`C:\APPS\ROUTE.KDB`, Entrée ; le titre devient « ROUTE.KDB - KeePass Password Safe » ; fermé par WM_CLOSE (code 2).
Puis `KeePass.exe C:\APPS\ROUTE.KDB` : « Open Database - ROUTE.KDB », « minopass », Entrée ; la base s'ouvre et Ctrl+B
copie le nom d'utilisateur de l'entrée, que le banc lit dans le presse-papiers : « mino ». `ROUTE.KDB` fait 1 388
octets et commence par la signature de KeePass 1.x (`03 d9 a2 9a 65 fb`). Ctrl+Q ne ferme pas KeePass 1.18 (le
raccourci des sources récentes) : la fermeture est celle du banc. Le parcours dure 25 s, le scénario 146 s (AMD).

Plancher de KeePass : chaque étape du parcours, les deux fermetures avec 2, le nom d'utilisateur copié, la signature
de la base ; interdits : un parcours qui ne démarre pas, dépasse son délai, un programme qui finit seul, des étapes
laissées. Vérifié par mutation : un mauvais mot de passe à la réouverture (« Invalid/wrong key ») et le scénario
échoue (le parcours dépasse son délai à « database opened »).

### Le parcours de PeaZip, le 2026-11-23

Le parcours de la liste (« ouvrir une archive, l'extraire ») est fait pour l'extraction, par la ligne de commande de
PeaZip : `peazip.exe -ext2folder C:\APPS\ROUTE.ZIP`. `xtask` écrit `ROUTE.ZIP`, une archive où `ROUTE.TXT` (66 octets,
deux lignes) est stocké (`zip::stored`, relue par `zip::entries` et `zip::extract` dans un test hôte). PeaZip lance un
second `peazip.exe`, qui confie le travail à son 7-Zip (`res\7z\7z.exe`), puis à `cmd.exe` et `pealauncher.exe`, et le
premier finit avant eux : la nouvelle étape `file CHEMIN => ÉTIQUETTE` du banc attend que le fichier existe (le
programme peut avoir fini entre-temps), puis le banc imprime ses lignes. Rien à corriger dans le noyau pour cela :
`C:\APPS\ROUTE\ROUTE.TXT` sort avec ses deux lignes. Quand le fichier attendu manque, le banc liste `C:\APPS`, et
`show` imprime aussi les contrôles des fenêtres du programme (classe et texte). L'extraction prend 14 s, le scénario
177 s (AMD).

L'ouverture dans le gestionnaire de fichiers de PeaZip n'est pas encore une étape : une capture de l'écran (le
pixel de `screen`, son image gardée) montre la boîte de la LCL « Failed to get raw image description from bitmap.
Press OK to ignore and risk data corruption. Press Cancel to kill the program. », au lancement de PeaZip comme à
l'ouverture d'une archive. C'est elle, et non le gestionnaire, la « fenêtre du programme » qu'attendait le plancher
(classe `Window`, deux boutons sans texte). Trace temporaire des services de bitmap de PeaZip : NtGdiExtGetObjectW
réussit toujours (1 486 appels), mais NtGdiCreateBitmap rend 0 pour 24 bits par pixel (16 × 16, 60 fois) et
NtGdiCreateDIBSection rend 0 136 fois, quand `win32k::gdi::surface` refuse les DIB sections de 24 bits (« pas encore :
les DIB sections de 1, 16 et 24 bits ») ; la LCL reçoit alors un HBITMAP nul. La suite : les surfaces de 24 bits
(`gdi::surface`, `dibits`, `bitblt`).

Plancher de PeaZip : son installation, ce qu'il montre, puis l'extraction (l'étape, `ROUTE.TXT` de 66 octets, ses deux
lignes) ; interdits : un parcours qui ne démarre pas ou dépasse son délai. Vérifié par mutation : un octet des données
de l'archive changé, 7-Zip écrit quand même le fichier (« QeaZip… », son CRC faux) et le scénario échoue sur sa
première ligne.

### Les bitmaps de 24 bits : PeaZip ouvre son gestionnaire, le 2026-11-23

Les surfaces de 24 bits par pixel (`win32k::gdi::surface::Format::Bgr` : BGR, trois octets, les lignes alignées sur
32 bits) : les DIB sections de 24 bits et CreateBitmap de 24 bits (ses lignes données alignées sur 16 bits) ; le
moteur dessine sur leurs pixels décodés en 32 bits ([`decode_bgr`]), puis réécrit ceux qui ont changé
([`encode_bgr`]), comme pour les DIB sections indexées ; GetObject dit 24 bits, GetDIBits écrit des lignes de 24
bits, une copie (BITMAP_CopyBitmap) garde sa profondeur. Les DIB sections de 1 bit (les masques des images de la
LCL) sont des DIB sections indexées de deux couleurs. Scénario `bitmap-24` (`tests/native/bmp24.c`, AMD et Intel) :
CreateBitmap de 24 bits (GetObject, ses bits relus), une DIB section de 24 bits (son DIBSECTION, un pixel écrit par le
processus et lu par le noyau, un autre peint par le noyau et lu par le processus, le remplissage de la ligne gardé),
GetDIBits de 24 bits, BitBlt vers 32 bits, une DIB section de 1 bit ; sans la modification, CreateBitmap et
CreateDIBSection rendent NULL et il échoue.

PeaZip montre son gestionnaire (« Computer's root ») au lieu de la boîte de la LCL, et ouvre une archive : son titre la
résume, « ROUTE.ZIP - 0 dir(s), 1 file(s), 66 B > 66 B (100%) », ce que le parcours attend. Le banc : une étape
`file` n'échoue plus quand le programme finit entre deux attentes (une seule attente, son résultat gardé ; la course
faisait dire « ended by itself »). Le parcours, sur un même run (AMD, le 2026-11-23) : l'archive ouverte 21 s après
son début, extraite à 63 s ; le scénario en 306 s. Au premier lancement, le gestionnaire ne paraît pas toujours dans les 5 s du banc (sa première fenêtre au bout
de 3 à 12 s) : le plancher ne l'attend que par le parcours.

Une fois la PR 160 (SaveDC, RestoreDC) reçue, PeaZip figeait tout le système à son premier RestoreDC : le verrou de
l'état du DC repris dans `Dc::restore_state` (le même gel que Notepad++ dans VirtualBox), corrigé par la PR 173,
fusionnée sous cette branche (scénario `save-restore-dc`).

### La fenêtre de PeaZip et sa fermeture, le 2026-11-23

Il restait deux choses : la fenêtre du gestionnaire, visible et placée (64,64)-(942,604), WS_OVERLAPPEDWINDOW, ne
paraissait pas sur la capture de l'écran ; et elle ne se fermait pas sur WM_CLOSE (le banc la termine au bout de
15 s). Mesurées l'une après l'autre, aucune ne vient de Mino.

**L'écran.** Un scénario fait sa capture quand tous ses marqueurs ont paru, donc après la fin du parcours, PeaZip
fermé : la capture montrait le bureau vide. Une capture temporaire prise à l'étape « opened » (les marqueurs suivants
retirés) montre le gestionnaire peint, son titre, sa barre d'outils, ses colonnes et l'archive. L'étape `show`
du banc imprime maintenant le style étendu de chaque fenêtre et sa partie visible (la boîte de découpage de son DC
de fenêtre, GetClipBox : NULLREGION quand rien d'elle ne se dessine).

**La fermeture.** Sur WM_CLOSE, PeaZip lance deux fois `cmd.exe /c rmdir
"C:\DOCUME~1\ADMINI~1\LOCALS~1\Temp\peazip-tmp\" /s /q` et attend la fin de chacun. Il le lance avec
DETACHED_PROCESS et sans STARTF_USESTDHANDLES : trace temporaire des paramètres du processus à son premier thread,
`ConsoleHandle` à −1, les trois handles standard nuls (c'est le `kernel32` de ReactOS du créateur qui les écrit,
BasePushProcessParameters). Trace temporaire des appels de `cmd.exe` et de `csrss` :

- le premier `cmd` efface le répertoire (NtOpenFile pour DELETE, FileDispositionInformation, NtClose), puis sort
  (NtTerminateProcess(NULL), le détachement des DLL, BasepExitProcess à `csrss`, qui répond, NtTerminateProcess) ;
- le second ne trouve plus le répertoire (NtOpenFile : STATUS_OBJECT_NAME_NOT_FOUND) et veut écrire son message
  d'erreur : NtCreateEvent (EVENT_ALL_ACCESS, SynchronizationEvent, non signalé), puis NtWaitForSingleObject sans
  délai, pour toujours. C'est RtlpWaitForCriticalSection sur une section critique jamais initialisée.

Le `cmd` de ReactOS écrit par `conutils` (`sdk/lib/conutils`, ReactOS 0.4.16 `51bfc703`, et `master` le
2026-11-23). `cmd.c` initialise ses flux par `ConStreamInit(StdErr, GetStdHandle(STD_ERROR_HANDLE), …)`.
ConStreamInitEx (`stream.c`) rend FALSE pour un handle nul ou INVALID_HANDLE_VALUE avant InitializeCriticalSection.
CON_STREAM_WRITE2 (`outstream.c`) prend `Stream->Lock` sans regarder si le flux est initialisé. Les flux sont des
globales à zéro, et une section critique à zéro (`LockCount` 0) se voit tenue par personne : la première écriture
attend sans fin. Un `cmd` détaché sans handle standard se fige donc à son premier message. D'après ces sources,
ReactOS lui-même ferait de même (pas essayé) : les handles nuls viennent de son `kernel32`, l'attente de sa
section critique, et Mino n'a rien à y corriger.

Reproduit sans PeaZip (temporaire, au début du banc, scénario `app-7zip`), trois `cmd.exe` lancés avec
DETACHED_PROCESS :

| Commande | Handles standard | Résultat |
|---|---|---|
| `mkdir C:\APPS\T & rmdir "C:\APPS\T\" /s /q` (rien à écrire) | nuls | fini, code 0 |
| `rmdir "C:\APPS\NOPE\" /s /q` (un message d'erreur) | nuls | encore là au bout de 20 s |
| la même | un fichier (STARTF_USESTDHANDLES) | fini, code 2 |

Le banc continue de terminer PeaZip 15 s après WM_CLOSE (« route program still running 15 s after WM_CLOSE »), un
symptôme contourné et maintenant expliqué. Son lancement par `-ext2folder` se ferme seul (code 0). La suite est chez
ReactOS (`conutils` : initialiser le verrou même sans handle, ou ne pas écrire sur un flux qui n'a pas pu
s'initialiser). Côté Mino, aucune tâche : un `cmd` corrigé viendrait avec un ReactOS épinglé plus récent.

### SPI_GETWORKAREA : OpenOffice ouvrait ses fenêtres hors de l'écran, le 2026-11-23

Avec les PR 181 et 182, dans l'image VirtualBox (`cargo xtask image --apps`), OpenOffice s'installe. Lancé, il ne
montre rien : `soffice.exe` et `soffice.bin` restent vivants sans fenêtre (`win32k` ne journalise pas leur fin), et
chaque nouveau lancement aussi ; le processeur est au repos. Une trace temporaire des services de `soffice.bin`
(service, arguments, résultat ; le noyau remplacé dans la partition EFI du disque de la machine, l'installation
gardée ; jamais commitée) montre :

- le premier `soffice.bin` crée son écran d'accueil (551×366) puis l'assistant du premier démarrage (601×394), les
  place par NtUserSetWindowPos en x = 0x4E4F43C0, y = 0x4E4F46CC, et en x = 0x50563CE8, les montre, et attend dans la
  boucle de messages de l'assistant (NtUserGetMessage) ;
- juste avant chaque placement, NtUserSystemParametersInfo(SPI_GETWORKAREA, 0x30) rendait FALSE (une action non
  implémentée) : VCL centre ses fenêtres dans la zone de travail, et prenait son RECT non initialisé ;
- le fil du tube d'OpenOffice accepte la demande du lancement suivant, mais ne la traite qu'une fois la boucle
  principale prête (MsgWaitForMultipleObjects) ; le second `soffice.bin` a écrit ses arguments et attend la réponse
  sans fin (NtReadFile en attente, puis NtWaitForSingleObject).

Fait comme ReactOS (`sysparams.c`, UserSystemParametersInfo : le `rcWork` du moniteur principal, SpiGet) :
`sys::sysparams::nt_user_system_parameters_info` rend la zone de travail de `win32k::monitor::primary`, `uiParam` ignoré,
FALSE pour un `pvParam` où l'on ne peut écrire.

SPI_GETWORKAREA seul faisait disparaître la barre des tâches (scénario `logon`, et dans la machine dès l'arrivée
d'OpenOffice) : le bureau du shell (`CDesktopBrowser::_Resize`) prend la zone de travail, qui restait l'écran entier
faute de SPI_SETWORKAREA ; le détecteur d'applications en plein écran d'`explorer` (`taskswnd.cpp`, chaque seconde :
une fenêtre visible qui couvre le moniteur, du thread au premier plan) le prenait pour l'une d'elles et passait la
barre au fond de l'ordre Z (`SetWindowPos(HWND_BOTTOM)`), sous le bureau. Avant, le bureau recevait un RECT non
initialisé et n'y tombait pas. SPI_SETWORKAREA fait comme ReactOS (SpiSet) : un rectangle non vide, entier dans le
moniteur, devient son `rcWork` (`win32k::monitor::set_work_area`, `checked_work_area`) ; sinon FALSE, sans rien
changer. La barre réserve sa place avant que le bureau soit créé (`explorer.cpp` : la barre d'abord). Après un
changement de résolution, le bureau, encore grand comme l'ancien écran, couvrait le nouveau, et la barre disparaissait
de nouveau (`display-desktop`, sur AMD) : comme ReactOS (co_IntSendMessageTimeout de HWND_BROADCAST), SPIF_SENDCHANGE
envoie WM_SETTINGCHANGE (`wParam` SPI_SETWORKAREA) aux fenêtres de premier niveau du bureau de l'appelant, 100 ms au
plus chacune, livré plus tard à celles qui tardent (`win32k::sent::broadcast`, que WM_DISPLAYCHANGE prend aussi), et
le bureau s'y redimensionne (`CDesktopBrowser::OnSettingChange`). Son `lParam` est nul, ce que MSDN permet ; ReactOS
passe « Control Panel\Desktop ». Un message à pointeur au `lParam` nul n'a rien à traduire : il va à un autre
processus (`win32k::queue::carries_pointer`).

Scénario `work-area` (`tests/native/workarea1.c`, AMD et Intel) : sans le correctif, FALSE et le RECT intact ; puis
SPI_SETWORKAREA relu par SPI_GETWORKAREA et GetMonitorInfo, les rectangles vides ou hors de l'écran refusés,
WM_SETTINGCHANGE reçu par la fenêtre d'un autre thread avec SPIF_SENDCHANGE seulement (sans l'envoi, le scénario
échoue). `folder-view` : la fenêtre de dossier prend la zone de travail au-dessus de la barre, sa barre d'état
remonte ; `display-desktop` attend la ligne de ReadDirectoryChangesW, comme `folder-view` (la ligne du listage du
bureau ne s'imprime plus depuis la PR 155 : il expirait sur main). Dans la
machine (le noyau des PR 181, 182 et de ce correctif dans la partition EFI de son disque), OpenOffice montre
l'assistant du premier démarrage au centre de l'écran, puis son Start Center agrandi dans la zone de travail, la
barre des tâches visible dessous. Restent : le bouton d'OpenOffice dans la barre des tâches, que rien n'y met ; le
service RpcSs, que `services.exe` ne peut démarrer (TransactNamedPipe : FSCTL_PIPE_TRANSCEIVE, classe 5 de
NtFsControlFile des tubes, manque ; fait au M8, [`m8-son.md`](m8-son.md#le-service-plugplay-sous-mino-le-premier-pas)).
### Plus de 64 threads : les runtimes de Visual C++ d'OpenOffice, le 2026-11-23

Dans l'image VirtualBox (`cargo xtask image --apps`), l'installeur d'Apache OpenOffice 4.1.17 passe son contrôle de
version (`InstallerLocation` dans `tools/mkhive/mino.inf`) et lance les runtimes de Visual C++ : `vcredist_x86.exe`,
puis `install.exe`, qui lance `msiexec.exe`. Dans `install.exe`, `rpcrt4` journalise « couldn't queue work item for
worker thread, error was 1450 » (`dll/win32/rpcrt4/rpc_server.c:592`), puis une boîte dit « Insufficient system
resources exist to complete the requested service ». QueueUserWorkItem est RtlQueueWorkItem
(`sdk/lib/rtl/threadpool.c`), qui crée un thread de travail par RtlCreateUserThread : il rendait
`STATUS_INSUFFICIENT_RESOURCES` (ERROR_NO_SYSTEM_RESOURCES, 1450), parce que `ke::sched::create_user_thread` rendait
`None`. Ke n'avait que 64 threads pour tout le système, threads noyau compris (`MAX_THREADS` : la table des TID, et
chacune des 32 files prêtes, des anneaux de 64). 197 threads utilisateur avaient été créés, plusieurs déjà finis ; XP
en fait tourner des centaines au repos.

Fait comme ReactOS (KxQueueReadyThread, `ntoskrnl/include/internal/ke_x.h` : le `WaitListEntry` du thread dans
`DispatcherReadyListHead`) : les files prêtes sont chaînées par des liens que porte chaque thread
(`ke::sched::ReadyLink`), sans capacité, et l'ordonnanceur n'alloue toujours rien à DISPATCH_LEVEL ; un thread mis
deux fois en file arrête le système, `delete_thread` refuse un thread encore en file. La table des threads
(`ThreadTable`) grandit hors du verrou dispatcher : `register_locked` prend la mémoire à PASSIVE_LEVEL
(`ThreadTable::storage`, le double), la table y copie ses emplacements sous le verrou sans allouer (`grow`), et
l'ancienne mémoire est rendue après. La mémoire est la seule limite de Ke ; restent 4 096 TEB par processus
(`ps::ethread`) et 4 096 piles noyau (`mm::kstack::MAX_STACKS`).

Scénario `many-threads` (`tests/native/manythr1.c`, AMD et Intel) : 200 threads qui attendent un événement, tous
vivants et prêts ensemble derrière leur créateur, puis libérés. Sans le changement : « thread 41 not created (error
1450) ». Tests hôte : une file de 300 threads, 200 threads prêts de même priorité à tour de rôle, une table qui grandit
trois fois. L'effet sur OpenOffice reste à mesurer (l'image VirtualBox, ou le scénario `app-openoffice`).
### Les DIB sections de 16 bits, le 2026-11-23

C'est la dette que laissaient les bitmaps de 24 bits. Aucune application du banc ne les a encore demandées (aucun
« a DIB section of 16 bits » dans les journaux gardés) : c'est un format que ReactOS fait et que Mino refusait.

- **Le format.** `win32k::gdi::surface::Format::Rgb16` : 16 bits par pixel sous trois masques. C'est 5-5-5 en
  BI_RGB, et les masques de BI_BITFIELDS sinon : 5-6-5, ou tout masque de bits consécutifs, disjoints, dans les
  16 bits (`masks_fit_16`).
- **Le dessin.** Le moteur dessine sur les pixels décodés en 32 bits, puis réécrit ceux qui ont changé. Au décodage,
  une composante de n bits est étendue à 8 bits par arrondi : ce sont les tables 5 → 8 de ReactOS, et sa table
  6 → 8 à une unité près sur quelques valeurs. À l'encodage, une composante garde ses bits hauts, comme
  EXLATEOBJ_iXlateRGBto555 et RGBto565. Les trois formats convertis (indexé, 16 et 24 bits) passent maintenant par le
  même chemin (`Format::decode`, `Format::encode`).
- **GetObject.** Le DIBSECTION dit BI_RGB pour 5-5-5, BI_BITFIELDS sinon, et donne ses masques, comme
  BITMAP_GetObject de ReactOS.
- **GetDIBits.** La description dit 16 bits et BI_BITFIELDS, comme ReactOS. Les lignes de 16 bits sont en 5-5-5 pour
  BI_RGB. En BI_BITFIELDS, elles prennent les masques de la DIB section de 16 bits, ou 5-6-5 pour un autre bitmap.
  ReactOS donne les masques de la palette de toute DIB section, ce qui n'a pas de sens pour une de 32 bits.
- **La copie.** Une copie (GetIconInfo) garde ses 16 bits et ses masques.

Scénario `bitmap-16` (`tests/native/bmp16.c`, AMD et Intel) :
- une DIB section de 5-5-5 : son DIBSECTION, un pixel écrit par le processus et lu par le noyau, d'autres peints par
  le noyau et lus par le processus (le gris 128 devient 16 sur 31, relu 132) ;
- GetDIBits : la description, les lignes de 16 et de 32 bits ;
- une DIB section de 5-6-5 : ses masques par GetObject et par GetDIBits ;
- un BitBlt de 5-5-5 vers 5-6-5.

Sans la modification (une mutation : 16 bits refusés), il échoue à l'étape 1.

Pas encore : CreateBitmap de 16 bits ; en 32 bits, d'autres masques que ceux de BI_RGB.

### Les polygones : les traînées d'OpenOffice, le 2026-11-24

**Le constat** (machine VirtualBox, Apache OpenOffice 4.1.17 installé) : déplacer une fenêtre d'OpenOffice laisse des
traînées, et un menu fermé reste peint à l'écran.

**Le diagnostic** (QEMU sur une copie du disque de la machine, une trace temporaire des appels de `soffice.bin`).
Le menu de la fenêtre ouvert par Alt+Espace puis fermé par Échap : OpenOffice repeint la zone découverte
(GetUpdateRect, BeginPaint, EndPaint), puis peint le fond de son centre de démarrage, un dégradé, par bandes : pour
chacune NtGdiCreateSolidBrush et NtGdiPolyPolyDraw (Polygon, une figure), sans handler, qui rendait 0. Rien n'était
peint : ce que le menu, ou la fenêtre avant son déplacement, avait laissé restait. VCL dessine ses formes avec
NULL_PEN, et NtGdiGetStockObject(NULL_PEN) rendait 0 (pas de stylos de stock). Deux points écartés : le DC propre
d'une fenêtre (CS_OWNDC, que win32k remplace par un DC du cache) n'y est pour rien (une fenêtre CS_OWNDC déplacée
par pas, peinte par son DC gardé, ne laisse rien) ; et il faut deux Échap pour quitter le menu de la fenêtre ouvert
au clavier, comme sous XP (MENU_KeyEscape : le premier ferme le menu déroulant, la barre reste en mode menu).

**Le changement** (`fillshap.c`, `polyfill.c`, `line.c` de ReactOS comme spécification) :

- NtGdiPolyPolyDraw (`win32k::gdi::shape`) et ses six fonctions : Polygon et PolyPolygon (le pinceau du DC, puis le
  contour fermé du stylo), Polyline et PolyPolyline, PolylineTo, PolyBezier et PolyBezierTo (la position courante),
  CreatePolygonRgn et CreatePolyPolygonRgn (la région, coupée à ±32767) ;
- le remplissage (`win32k::gdi::polyfill`) : un pixel est dedans quand son centre l'est, la règle des régions de
  GDI, si bien que des bandes voisines se pavent sans trou ni recouvrement (ReactOS suit les arêtes par Bresenham) ;
  les figures d'un PolyPolygon ensemble, selon `lFillMode` (ALTERNATE : un trou reste vide ; WINDING), là où
  ReactOS remplit chaque figure à part et lit `jFillMode`, que `gdi32` n'écrit pas ;
- les stylos de stock (WHITE_PEN, BLACK_PEN, NULL_PEN ; BLACK_PEN dans un DC neuf) et le stylo des attributs du DC
  (DC_vUpdateLineBrush, `dc::line_pen`) : SelectObject de `gdi32` y écrit le stylo sans appeler le noyau, et LineTo
  traçait toujours en noir ;
- le mode de mélange des attributs (`jROP2`, `dc::draw_modes`) pour le remplissage et les traits : R2_NOT inverse,
  comme VCL le fait pour ses cadres ;
- LineTo et Rectangle comme ReactOS : un trait s'arrête avant son dernier pixel (IntEngLineTo), Rectangle remplit
  sans sa colonne de droite ni sa ligne du bas, son contour du stylo du DC, rien pour un stylo nul ;
- la couleur d'un trait dans l'ordre d'octets de la surface : un stylo rouge traçait en bleu sur l'écran et les DIB
  sections de 32 bits ;
- NtGdiSetPixel, par lequel VCL finit ses traits (SetPixelV).

Scénario `polygons` (`tests/native/poly1.c`, AMD et Intel) : les étapes de GDI sur une DIB section, puis une fenêtre
peinte par bandes de Polygon, un menu montré par-dessus puis détruit : l'écran montre de nouveau les bandes.

**Pas encore** : ExtCreateRegion (VCL se replie sur CreateRectRgn et CombineRgn), les chemins (BeginPath, EndPath,
PathToRegion, SelectClipPath), les ellipses, SetDIBitsToDevice (fait le 2026-12-25), GetTransform, le DC propre d'une
fenêtre ou de sa classe.

### Le parcours d'AbiWord, le 2026-11-27

Le parcours de la liste (« taper, mettre en gras, enregistrer en `.rtf`, rouvrir ») passe par les fenêtres
d'AbiWord, au clavier de QEMU, comme ceux de Notepad++ et KeePass (`steps` d'`apps::Route`, le banc
`run_window_route`). Une ligne est tapée dans le document sans nom (le titre prend son `*`), tout passe en gras
(Ctrl+A, Ctrl+B), et Ctrl+S ouvre la boîte « Save File As » (un document sans nom) : la boête standard, où le nom
est tapé dans le champ (il a le focus), la liste des types sautée à son entrée `r` — *Rich Text Format* — par
Alt+T puis `r`, et Entrée écrit le fichier. Ses crans comptés depuis le haut étaient .abw, .awt, .doc puis HTML
(qui ouvre sa boîte d'options d'export) : sauter par la lettre évite de compter, et marche du premier coup. Le
fichier va dans *My Documents* (`C:\Documents and Settings\Administrator\My Documents`), le dossier par défaut
de la boîte — pas `C:\APPS`, le dossier de travail du banc. Rouvert par sa ligne de commande, son texte revient
au presse-papiers (Ctrl+A, Ctrl+C) : « the quick brown fox jumps », la ligne tapée, relue du fichier. AbiWord ne
se ferme pas sur WM_CLOSE en 15 s (comme la fenêtre de KeePass) : le banc le termine.

### Le parcours de WinMerge, le 2026-12-02

Le parcours de la liste (« comparer deux fichiers, fusionner une différence, enregistrer ») passe par les fenêtres
de WinMerge 2.12.4, au clavier de QEMU. Ses deux fichiers sont sur sa ligne de commande (`ROUTE-L.TXT` et
`ROUTE-R.TXT`, dont la seconde ligne diffère) ; la comparaison s'ouvre dans une fille MDI nommée d'après eux
(« ROUTE-L.TXT - ROUTE-R.TXT »), que l'étape `child TEXT` du banc attend (une fenêtre du programme qui tient une
fille de ce titre : `find_child_window` d'`appbench.c`). Next Difference, le premier item du menu Merge (Alt+M,
Entrée), choisit la différence, Alt+→ la copie du volet de gauche à celui de droite ; WinMerge dit alors « The selected files are identical. » dans une boîte de son propre
titre (`new-window WinMerge`), qu'Entrée ferme ; Ctrl+S enregistre le fichier de droite, Ctrl+A et Ctrl+C copient
son texte. Le banc relit `ROUTE-R.TXT` : « Mino route », puis « the line the merge copies », la ligne de gauche.

Deux défauts de Mino l'arrêtaient, mesurés avant d'être corrigés :

1. **FileInternalInformation** (classe 6 de NtQueryInformationFile) n'était pas servie. GetFileInformationByHandle
   de `kernel32` la demande (après FileBasicInformation, avant FileFsVolumeInformation et
   FileStandardInformation), et le `fstat` du runtime C de WinMerge (DiffFileData::OpenFiles) passe par lui : sans
   elle, « An error occurred while comparing the files ». Le numéro du fichier sur son volume est, comme celui de
   `vfatfs`, son premier cluster fois la taille d'un cluster (0 pour un fichier vide, qui n'en a pas) ; sur NTFS,
   son enregistrement de la MFT, comme le pilote de ReactOS ; 0 pour un tube, comme NPFS
   (`io_manager::Node::index_number`, `File::internal_information`). 8 octets, sans droit d'accès demandé. Test
   hôte (Io : le numéro d'un fichier, le même rouvert, un autre pour un autre fichier, 0 vide, un répertoire) et
   scénario `file-index` (`tests/native/finfo1.c`, AMD et Intel : GetFileInformationByHandle d'un fichier, d'un
   autre, d'un répertoire ; 7 octets refusés, 8 acceptés ; un tube) ; sans la classe, GetFileInformationByHandle
   rend l'erreur 87 et le scénario échoue.
2. **`DC_DIBSECTION`** : un DC en mémoire où était choisi un bitmap du noyau (CreateBitmap, CreateCompatibleBitmap :
   ses pixels sont dans une section, vue du noyau seul) disait `DC_DIBSECTION` dans ses attributs. CreateCompatibleBitmap
   de `gdi32` y fait alors une DIB section d'après le DIBSECTION du bitmap choisi, que GetObject ne donnait pas
   (24 octets, un BITMAP) : il rendait NULL. Le volet de position de WinMerge (« Location Pane ») copie le rectangle
   visible dans un bitmap compatible, puis l'assombrit ; sur un bitmap nul, GetObjectW échoue, sa largeur et sa
   hauteur restent ce qu'il y avait sur la pile, et l'index de ses pixels sort de son tampon : 0xC0000005 dans son
   WM_PAINT (`0x409439`), que `user32` attrape (« Exception when calling unicode WndProc »), trois fois par
   comparaison. Comme le `hSecure` de ReactOS, seule une DIB section (CreateDIBSection) le dit maintenant
   (`gdi::surface::Surface::is_dib_section`, `Pixels::Section::dib`) ; GetDIBits d'un bitmap du noyau de 16 bits
   en BI_BITFIELDS donne ainsi 5-6-5, comme pour ReactOS. Scénario `bitmap` (une étape : CreateCompatibleBitmap
   dans un DC qui tient un bitmap du noyau, puis une DIB section ; sans la correction, « none 0 »).

**La copie depuis `0x04609250`** (0xC0000005 dans le `memcpy` de `ntdll`, appelé de `0x7c37939f`, dix fois dans un
run ; « StretchDIBits fail to read [...] Bits: 04609250 & Size: 13680 » de `gdi32`), diagnostiquée le 2026-12-02 :
**un défaut de MFC 7.1, pas de Mino**. Mesuré par une trace temporaire (la VAD de WinMergeU.exe et sa pile à la
faute, ses vues et ses allocations au-dessus de `0x03000000`) et par les ressources du WinMergeU.exe installé, lu
sur le disque du run :

- `0x7c37939f` est dans StretchDIBits de `gdi32` (base `0x7c370000`) : `gdi32` de ReactOS copie les bits de
  l'appelant en mode utilisateur sous SEH, et rend 0 si la copie fait une faute. Les dix fautes sont ses dix échecs,
  cinq par lancement de WinMerge (le lancement seul, puis le parcours).
- L'appelant de StretchDIBits est `MFC71U.DLL` (`0x7c25e247`, base `0x7c250000`), qui charge le bitmap d'une barre
  d'outils (304×15 pour la destination) : une fois pour la barre du cadre principal (la barre 100,
  `IDR_MAINFRAME`, appelé en `0x44694c` de WinMergeU.exe), puis une fois par menu
  (`BCMenu::LoadToolbar(IDR_MAINFRAME)` de `CMainFrame::NewMenu`, appelé en `0x408cc7`).
- Ce bitmap est la ressource 100 de WinMergeU.exe : en `0x00609228` (RVA `0x209228`, dans `.rsrc` ; l'image va de
  `0x00400000` à `0x0063f000`), 304×15, **24 bits**, `BI_RGB`, `biClrUsed` 0. Ses bits sont donc en `0x00609250`,
  juste après l'en-tête de 40 octets. La recherche de la ressource (`ntdll`, Mm) rend la bonne adresse :
  `0x00609228` est sur la pile de la faute.
- Le pointeur que MFC71U passe a `0x04000000` de plus, soit 4 × 2^24 : une table de 2^24 couleurs, qu'un DIB de
  24 bits n'a pas. Ce décalage ne dépend que de l'en-tête du fichier. Rien n'est projeté de `0x01720000` à
  `0x10000000` dans le processus, et rien n'y a jamais été projeté ni alloué.
- Le décalage ne dépend que de l'en-tête du fichier et de la base de l'image (sa base préférée) : sous XP, MFC71U
  passerait la même adresse, que la lecture n'atteindrait pas davantage, sauf si quelque chose y était projeté par
  hasard. Dans la barre d'outils, l'effet ne se voit pas : WinMerge remplace ensuite ses images par ses propres
  listes d'images (`LoadToolbarImages` de son `MainFrm.cpp`), et une capture de l'écran montre ses icônes.

Rien à corriger dans Mino, et rien n'y est contourné.

**Les menus vides**, diagnostiqués et corrigés le 2026-12-02 : un défaut de Mino. Les menus de WinMerge sont des
`BCMenu`, dont chaque item est dessiné par son propriétaire. Une trace temporaire de la mise en page (jamais
commitée) montre les quinze items du menu Merge : tous MFT_OWNERDRAW (dont quatre séparateurs), sans texte, avec
leur identifiant et leur donnée. Mino ne leur envoyait ni WM_MEASUREITEM (des items de 0 pixel de haut : une fenêtre
de 29 × 36 sans rien) ni WM_DRAWITEM. Les deux messages sont maintenant envoyés à la propriétaire du menu, comme le
font MENU_CalcItemSize et MENU_DrawMenuItem de ReactOS (`win32k::menupopup`,
[étape 49 de `m6-fenetres.md`](m6-fenetres.md#étape-49--les-items-de-menu-dessinés-par-leur-propriétaire-wm_measureitem-wm_drawitem)).
Le menu Merge s'ouvre à 266 × 221 pixels, avec ses icônes, ses textes et ses raccourcis (la capture d'un run,
Alt+M après la comparaison). Scénario `owner-draw-menu` (`tests/native/odmenu1.c`), vérifié par mutation ; le
parcours choisit sa différence par le menu Merge (Alt+M, Entrée) et non plus par Alt+↓, et passe ainsi par les
WM_MEASUREITEM et WM_DRAWITEM de WinMerge. Les autres messages vus à ce moment ne causaient pas les menus vides :
NtGdiGetDCforBitmap (sans handler, appelé de `gdi32` avec un bitmap ; `gdi32` fait alors un DC compatible) et
« GetObject of a brush, a pen, a region or a DC: not yet » paraissent plus tôt, à la comparaison ; l'assertion de
`user32` et « Outside Access and Denied! », à Alt+M avant la mise en page, venaient d'un autre défaut (ci-dessous).

**L'assertion et le refus de `user32` à l'ouverture d'un menu**, diagnostiqués et corrigés le 2026-12-02 : un
défaut de Mino. `user32` disait « Assertion failed: Ptr != NULL » (`user_x.h`, ligne 20 : DesktopPtrToUser) puis
« Outside Access and Denied! » (`class.c:1145` : GetWindowLong de GWLP_WNDPROC refusé par TestWindowProcess). Une
trace temporaire (jamais commitée) du `WND` dans le tas du bureau à chaque appel de WH_CBT montre les deux messages
pendant le crochet HCBT_CREATEWND de WinMerge pour la fenêtre #32768 du menu, dont le `WND` était à zéro : win32k ne
l'écrivait qu'à la première mise à jour de la fenêtre (son nom, le menu de sa classe, sa place après le crochet), si
bien que toute fenêtre sans nom arrivait au crochet sans thread, sans classe ni liste de propriétés pour `user32`
(325 appels du crochet dans le parcours, presque tous ainsi ; seul le #32768 faisait parler `user32`). La ligne 20
est le `pcls` nul de la fenêtre (GetClassLong et ses semblables), pas la liste des propriétés que l'on soupçonnait
(IntGetProp s'arrêterait à la ligne 6). Le `WND` est maintenant écrit dès que la fenêtre est dans la table des
handles (`win32k::window::create_window`, comme IntCreateWindow ;
[étape 49 de `m6-fenetres.md`](m6-fenetres.md#étape-49--les-items-de-menu-dessinés-par-leur-propriétaire-wm_measureitem-wm_drawitem)).
Scénario `cbt-hook-wnd` (`tests/native/cbtwnd1.c`, AMD et Intel), qui échoue sans la correction ; les deux messages
ont disparu du parcours de WinMerge, dont le scénario les interdit désormais.

**Pas encore**, vus dans son journal sans arrêter le parcours : NtGdiGetDCforBitmap ; GetObject d'un pinceau, d'un
stylo, d'une région ou d'un DC ;
NtGdiGetTransform (« NtGdiGetTransform failed! » de GetOutlineTextMetricsW ; fait le 2026-12-23), NtUserQueryInputContext,
NtUserCallOneParam 0x31, la classe 0x26 de NtUserSystemParametersInfo ; la DLL de langue cherchée sous un nom
illisible (`C:\APPS\ǽ`).

### Le parcours de SumatraPDF, le 2026-12-03

**`C:\Program Files`, fait à l'installation.** L'installeur de SumatraPDF 2.5.2 (`/s`) rendait 0 en 4 s sans rien
installer : le banc imprimait « C:\Program Files: nothing (error 3) », puis « not installed ». Le registre nommait
bien le répertoire (`ProgramFilesDir` et `CommonFilesDir` de `SOFTWARE\Microsoft\Windows\CurrentVersion`, que
`tools/mkhive/mino.inf` écrit), mais personne ne le créait. Inno Setup, MSI et NSIS le créent eux-mêmes (« Creating
directory: C:\Program Files » dans les journaux de KeePass, PeaZip et WinMerge) ; l'installeur de SumatraPDF, non.
Sous ReactOS 0.4.16, le répertoire renommé, cet installeur échoue de même (la note 4 des [dix applications sous
ReactOS](#les-dix-applications-sous-reactos-0416-le-2026-12-02)) : l'écart venait du disque de Mino.

Sous XP et ReactOS, c'est l'installation qui le fait : InitializeProgramFilesDir de `syssetup` (InstallReactOS,
avant les profils) écrit les deux valeurs, crée `ProgramFilesDir`, puis `CommonFilesDir` (dont l'échec n'est pas
fatal). `minoinit.exe`, la fin d'installation de Mino (ADR-023), qui fait déjà les autres pas d'InstallReactOS dont
la session dépend, le fait maintenant au même moment : il lit les deux valeurs du registre et crée les répertoires
qu'elles nomment (`make_the_program_directories`). Pas `xtask` ni `tools/mkfat` à la construction du disque : le
répertoire vient de l'installation, comme sur un système installé, et le registre reste le seul endroit qui le
nomme ; les disques des scénarios `app-*` et l'image de `cargo xtask image --apps`, qui passent tous deux par
`minoinit`, l'ont. Scénario `program-files` (`tests/native/progdir1.c`, dans la session d'`Administrator`) :
`%ProgramFiles%` et `%CommonProgramFiles%` (que `userenv` tire du registre à l'ouverture de session) sont des
répertoires, et un répertoire s'y crée ; sans l'étape de `minoinit`, il échoue (« does not exist », erreurs 2 et 3).

**Le parcours** (« ouvrir un PDF fourni, page suivante, zoom ») passe par la fenêtre de SumatraPDF, au clavier de
QEMU (`steps` d'`apps::Route`, `run_window_route` du banc). `ROUTE.PDF` est un PDF de trois pages que `xtask` écrit
(`apps::route_pdf` : « Mino route, page N » en Helvetica, une police standard, rien d'embarqué). Donné sur la ligne
de commande, il s'ouvre dans la fenêtre « ROUTE.PDF - SumatraPDF », dont la barre d'outils dit le nombre de pages
(« / 3 », un contrôle Static, que l'étape `child / 3` lit par GetWindowText). Puis `n` passe à la page suivante, `+`
deux fois agrandit (de « fit page » à 66,67 %, puis 75 %, les crans de `ZoomLevels`, pour sa fenêtre de 618×800 sur
l'écran de 1280×800), et Ctrl+Y ouvre la boîte « Zoom factor » : elle ne paraît qu'une fois traitées les touches qui
la précèdent, si bien que le banc l'attend au lieu d'un délai ; Échap la ferme sans changer l'agrandissement.
Fermé par WM_CLOSE (code 0), SumatraPDF écrit dans ses réglages ce qu'il retient du document
(`%APPDATA%\SumatraPDF\SumatraPDF-settings.txt`, en UTF-8 avec sa marque d'ordre des octets, que le banc saute
maintenant) : `FilePath = C:\APPS\ROUTE.PDF`, `PageNo = 2`, `Zoom = 75`. Le banc les relit ; le plancher de
`app-sumatrapdf` va jusque-là, sur AMD et Intel.

**Pas encore** : lire la case de la page (« 2 ») pendant le parcours. C'est un contrôle Edit de SumatraPDF, dont
GetWindowText, depuis un autre processus, ne donne que le titre que garde la fenêtre (un Edit ne le change pas) ; il
faut lui envoyer WM_GETTEXT, et win32k ne porte pas encore à un autre processus un message qui porte un pointeur
(`win32k::sent` : refusé, `ERROR_CALL_NOT_IMPLEMENTED`). D'où les réglages, relus après la fermeture. Et aussi, vus
dans le journal pendant son premier lancement (où `rpcss` démarre aussi), sans arrêter le parcours :
NtNotifyChangeDirectoryFile (sans doute l'observation du répertoire du document, pour le recharger s'il change :
`ReloadModifiedDocuments` ; pas vérifié),
NtUserSetClassLong (l'index -12, GCL_HCURSOR), NtUserGetDoubleClickTime, NtGdiGetCharSet, NtGdiGetTextCharsetInfo,
la classe 0x68 de NtUserSystemParametersInfo (SPI_GETWHEELSCROLLLINES), la classe 0x10 de NtQueryInformationThread
(ThreadIsIoPending).

### Le parcours de Dev-C++, le 2026-12-03

**Le démarrage.** Lancé sans argument, Dev-C++ 4.9.9.2 montre sa boîte « Beta version Notice », puis sa configuration
du premier démarrage (la langue et le thème, puis la complétion du code, dont il propose de créer le cache en lisant
les en-têtes de `C:\Dev-Cpp\include`). Dans l'exploration, Entrée à chaque page a choisi Oui aux deux, et le cache
n'était pas fait au bout de 550 s sous QEMU (TCG) : lenteur ou attente, pas mesuré. Le parcours n'y passe pas :
`-c C:\APPS` donne à Dev-C++ le répertoire de sa configuration (`devcpp.ini`), que le banc écrit avec ce que Dev-C++
y écrit lui-même à la fin de cette configuration (`First=0` et sa `Version` dans `[Options]`), et `ShowTipsOnStart=0`.
C'est un contournement : la création du cache reste à diagnostiquer (voir plus bas). `route.dev`, donné ensuite sur la
ligne de commande (un programme console en C d'un seul fichier, `route.c`, écrit comme les projets de ses `Examples`),
s'ouvre en 7 à 15 s : « Dev-C++ 4.9.9.2  -  [ Route ] - route.dev ».

**La compilation : un `.bat` refusé comme une image mal formée.** Ctrl+F9 ouvre la boîte « Compile Progress » et
lance `make.exe -f Makefile.win all` (le `mingw32-make` de `C:\Dev-Cpp\bin`), dont il lit la sortie par un tube. Sans
`sh.exe`, `mingw32-make` passe chaque commande du makefile par un fichier de commandes temporaire
(`%TEMP%\makN.tmp.bat`), qu'il lance par CreateProcess. Mesuré avant de corriger, par une trace temporaire (jamais
commitée) des sections d'image que refusait NtCreateSection :
`\DOCUME~1\ADMINI~1\LOCALS~1\Temp\mak4.tmp.bat`, 68 octets qui commencent par « @echo off », refusé avec
STATUS_INVALID_IMAGE_FORMAT ; `kernel32` disait alors « Failed to create section: c000007b » (`proc.c:3349`) et
CreateProcess échouait avec ERROR_BAD_EXE_FORMAT : `make` ne construisait rien. CreateProcessW de `kernel32` ne donne
un `.bat` ou un `.cmd` à « cmd /c » que sur STATUS_INVALID_IMAGE_NOT_MZ. Mm (`ImageLayout::parse_within`) rend
maintenant ce statut pour un fichier plus court qu'un en-tête DOS (64 octets) ou qui ne commence pas par « MZ », comme
l'attend l'apitest `NtMapViewOfSection.c` de ReactOS pour la section d'image d'un fichier dont l'en-tête a été écrasé
(0xDEADBABE) ; un fichier qui commence par « MZ » sans être un PE32 cohérent reste STATUS_INVALID_IMAGE_FORMAT, et
`KERNEL.BIN` (« ABCD ») des tests du noyau en phase 1 passe à STATUS_INVALID_IMAGE_NOT_MZ. Test hôte
`a_file_that_is_not_mz_is_an_invalid_image_not_mz` (un fichier de commandes, un fichier vide, une image sans son
« MZ », 63 octets d'une image puis 64, et la section paginée du fichier de commandes) ; scénario `batch-file`
(`tests/native/batch1.c`, AMD et Intel) : NtCreateSection(SEC_IMAGE) d'un fichier de commandes et d'un fichier vide
rend c000012f, d'un fichier « MZ » sans PE c000007b ; CreateProcessW du fichier de commandes : `cmd.exe` l'exécute, il
écrit son fichier et finit avec 7 ; le fichier « MZ » : erreur 193. Sans la correction, le scénario échoue à la
deuxième étape, avec l'erreur 193 de Dev-C++.

**Le parcours** (« ouvrir un projet, le compiler, lancer le programme ») passe par la fenêtre de Dev-C++, au clavier de
QEMU (`steps` d'`apps::Route`). Ctrl+F9 : `make` et gcc 3.4.2 (`cc1`, `as`, `ld`) tournent sous Mino, et
`route.exe` paraît en 4 à 5 s. La boîte « Compile Progress » reste ouverte, avec son seul bouton « &Close » (un
contrôle `TButton`, que l'étape `child &Close` trouve) : Entrée la ferme. Ctrl+F10 lance le programme, dans une
console à lui ; il écrit `C:\APPS\RUN.TXT`, que le banc relit : « Dev-C++ route: built by gcc 3.4.2, 6 * 7 = 42 ».
Puis WM_CLOSE : Dev-C++ finit avec 0. Le parcours prend 32 s sur AMD, 22 s sur Intel. Le plancher de `app-devcpp` va
jusque-là, sur AMD et Intel, et interdit « Failed to create section: c000007b ».

**Pas encore.** La création du cache de la complétion du code, à la configuration du premier démarrage, que le
parcours évite : à mesurer (lenteur de TCG, ou une attente). La fin de Dev-C++ après WM_CLOSE, lors du premier
lancement du banc (sans `-c`, la boîte « Beta version Notice » et la configuration du premier démarrage à l'écran) :
il a fini avec 0 dans la plupart des runs de ce parcours (les trois derniers), mais vivait encore 15 s après dans un
run de l'exploration et dans celui de la note 7 des [dix applications sous
ReactOS](#les-dix-applications-sous-reactos-0416-le-2026-12-02) ; le plancher ne l'attend donc pas (mesurée
depuis : [la fin de Dev-C++ après WM_CLOSE](#la-fin-de-dev-c-après-wm_close-le-2026-12-06)). Vus dans le
journal du run, sans arrêter le parcours : NtGdiGetTransform (« NtGdiGetTransform failed! » de `gdi32`,
`font.c:1455`, des dizaines de fois) et NtUserAlterWindowStyle.

### Les gros fichiers par morceaux : la vérification d'OpenOffice, le 2026-12-04

**Le constat.** L'installeur d'Apache OpenOffice (NSIS, 143 Mo), lancé sans l'interface de son MSI (`/S
/GUILEVEL=qn`), vérifie son contenu de plus en plus lentement : 18 % à 30 s, 46 % à 120 s, 72 % à 300 s, un débit
inverse du point atteint dans le fichier. Il ne lance son `setup.exe` qu'après 2 580 s de vérification et
d'extraction, et le MSI n'a copié qu'une soixantaine de fichiers quand le banc le termine, à 3 600 s. C'est le
point 6 du bilan de départ (« la lenteur des gros fichiers »). Ses deux suspects étaient le `kernel32` de la variante
DBG, dont les `DbgPrint` ne passent plus depuis `Kd_WIN2000_Mask` (le journal du run n'en a aucun), et les 280 000
clusters de 512 octets d'un fichier de 143 Mo.

**La cause.** Io cherchait le cluster d'une lecture en suivant la chaîne depuis le premier cluster du fichier, à
chaque lecture (`io::fat::FatVolume::read`) : une lecture de 32 Kio à 100 Mo suivait 200 000 entrées de la FAT, en
mémoire mais chacune sous le verrou du cache. Une écriture parcourait la chaîne entière deux fois (sa longueur, puis la
liste de ses clusters). Un fichier lu ou écrit par morceaux prenait donc un temps qui croissait comme le carré de sa
taille.

**La correction.** Le cache de la FAT garde, pour huit chaînes, le dernier point atteint (`FatCache::cursors` :
l'index d'un cluster dans sa chaîne et ce cluster), comme vfatfs garde dans chaque FCB le dernier cluster atteint et
son offset (`LastCluster`, `LastOffset` de `rw.c`). Une lecture ou une écriture à un index qui n'est pas avant le
curseur part de lui (`FatVolume::cluster_at`), la longueur d'une chaîne aussi (`chain_len`). Une écriture qui
allonge un fichier ne fait plus la liste de ses clusters (`set_chain_length`, et `write_into` par le curseur). Toute
écriture de la FAT qui change un lien ou libère un cluster efface les curseurs : un curseur ne suit que des liens
encore là.

**Les tests.** Les tests hôte comptent les entrées de la FAT lues (`FatVolume::lookups`, sous `cfg(test)`) :
- un fichier de 1 024 clusters lu, puis écrit, par morceaux de 4 Kio en lit au plus trois par cluster, contre 66 000
  et 130 000 avant ;
- un curseur ne survit pas aux clusters qu'il a traversés : un fichier effacé dont un autre reprend le premier
  cluster, une chaîne coupée puis allongée ailleurs ;
- douze fichiers lus tour à tour, plus que les curseurs.

Ils sont vérifiés par mutation :
- sans curseur dans `cluster_at`, les tests de lecture et d'écriture échouent ;
- sans curseur dans `chain_len`, celui de l'écriture échoue ;
- sans l'effacement des curseurs, celui des clusters traversés échoue.

Scénario `sequential-file` (`tests/native/seqfile1.c`, AMD et Intel, 22 s) :
- `SHELL32.DLL` (10 Mio) lu par morceaux de 4 Kio : son dernier Mio en 20 ms, comme le premier ;
- un fichier de 3 Mio écrit de même : son dernier demi-Mio en 30 à 40 ms, comme le premier ;
- le fichier relu de sa fin à son début, coupé, allongé, effacé.

Sans la correction, la lecture de la première étape ne finissait pas en 300 s.

**L'effet sur OpenOffice.** Le scénario `app-openoffice`, avant et après la correction, sur le même disque :
- la vérification passe 72 % à 90 s, contre 300 s ;
- `setup.exe` part à 390 s, contre 2 580 s ;
- le MSI commence sa copie à 510 s, contre 2 673 s ;
- l'installation finit seule en 1 404 s (code 0, `soffice.exe` installé) ; avant, le banc la terminait à 3 600 s.

**Pas encore.**
- Les clusters libres se comptent en parcourant toute la FAT (`free_clusters`, 2,9 millions d'entrées sur le disque
  du banc), à chaque FileFsSizeInformation et à chaque FileAllocationInformation qui agrandit.
- Les clusters de 512 octets des disques de `libs/fatfs` font une FAT de 11 Mio en mémoire pour le disque du banc,
  huit fois celle de clusters de 4 Kio.
- Chaque lecture relit l'entrée du fichier sur le disque (`FatVolume::current_locked`), et chaque secteur écrit va
  seul au disque (`write_into`).
- Deux lecteurs d'un même fichier à des endroits différents se partagent un curseur, comme dans vfatfs.

### La fin de Dev-C++ après WM_CLOSE, le 2026-12-06

**Le constat.** Sur `main`, `app-devcpp` échouait sur AMD (le CPU par défaut de QEMU) et passait sur Intel. À
l'étape du programme comme à la fin du parcours, Dev-C++ vivait encore 15 s après WM_CLOSE (« route program still
running 15 s after WM_CLOSE », que le scénario interdit). Deux suspects :
- le chemin `int 2Eh` d'AMD (`KiIntSystemCall`), au lieu de SYSENTER ;
- les 1,27 million de NtQueryDebugFilterState de la vie de Dev-C++ (les TRACE du `kernel32` de la variante DBG).

**Ce qui a été mesuré** (outils temporaires, jamais commités) :
- **`int 2Eh` n'est pas la cause.** Un programme natif chronométrait un aller-retour : NtQueryDebugFilterState
  coûte 2,06 µs sur AMD et 1,64 µs sur Intel, soit 0,43 µs de plus par appel. Une boucle de calcul prend le même
  temps sur les deux (82 ms). Sur la fin de Dev-C++ (55 000 appels), l'écart fait 24 ms ; sur toute sa vie, 0,5 s.
- **L'échec suit la charge de l'hôte, pas le fabricant.** Hôte au repos, la fin prend 9 à 10 s sur les deux CPU,
  qui passent. Portable sur batterie (processeur bridé), Intel échoue aussi : 15,1 s.
- **Où va le temps.** Un profileur temporaire de `sys::gates` mesurait le temps exclusif de chaque service pour le
  processus de Dev-C++, de WM_CLOSE à sa fin. Sur la fin qui échouait, 13,9 s des 15,1 s passent dans les services
  et 1,2 s en mode utilisateur :

  | Service | Appels | Temps | Par appel |
  |---|---|---|---|
  | NtWriteFile | 1 947 | 10,6 s | 5,45 ms |
  | NtCreateFile | 543 | 2,4 s | 4,4 ms |
  | NtReadFile | 268 | 0,47 s | 1,8 ms |
  | NtQueryInformationFile | 810 | 0,23 s | 0,28 ms |
  | NtQueryDebugFilterState | 55 560 | 0,09 s | 1,6 µs |
- **Qui écrit autant.** Dev-C++ enregistre ses réglages clé par clé dans ses fichiers INI, par
  WritePrivateProfileString. Le `profile.c` de `kernel32` (celui de Wine) relit le fichier s'il a moins de 2,1 s
  (`is_not_current`). Puis il le réécrit en entier pour chaque clé (`PROFILE_FlushFile` : CREATE_ALWAYS, un WriteFile
  par ligne). Ici, 543 réécritures de 3,6 lignes en moyenne. C'est le code de ReactOS, que Mino ne change pas.
- **Ce que coûte une petite écriture dans Io.** Dix transferts de secteurs, sept lectures et trois écritures :
  - l'entrée lue (`current_locked`) ;
  - le secteur de données lu et écrit ;
  - la taille écrite (`update_entry` : l'entrée lue, puis son secteur relu pour l'écrire) ;
  - les dates écrites (`set_times` : de même) ;
  - l'entrée relue pour rendre le nœud.

  Un secteur ATA en PIO coûte de 175 à 240 µs sous TCG sur cet hôte, deux fois plus quand il est bridé : de 2,4 à
  5,5 ms par écriture, ce que montre le profil. vfatfs (la spécification) garde la taille et les dates dans le FCB.
  Il n'écrit l'entrée que si l'allocation change, au cleanup ou au flush (`rw.c`, `finfo.c`, `cleanup.c`,
  `flush.c`).

**La décision.** Un défaut de Mino : Io lisait deux fois chaque entrée qu'il changeait, et l'écrivait deux fois par
écriture. Le banc n'a pas à attendre plus longtemps.

**La correction.** `FatVolume::patch_entry` change une entrée en une lecture et une écriture de son secteur, après
les secteurs sales de la FAT (l'ordre d'écriture prudent de `write_entry`). Les autres changements passent par lui :
- `record_change` met en une fois le premier cluster, la taille et les dates d'une écriture ;
- `FatMount::change` rend le nœud tiré des octets écrits, sans relire ;
- la création rend l'entrée datée par `set_times`, sans la relire ;
- `update_entry` et `set_basic`.

Une petite écriture fait cinq transferts (trois lectures, deux écritures). Un fichier vidé (CREATE_ALWAYS) en fait
cinq aussi : deux lectures, trois écritures, dont la FAT dans ses deux copies.

**Le test.** `a_small_write_reads_and_writes_the_entry_once` (`kernel/io/src/write_tests.rs`) compte les secteurs lus
et écrits par une ligne ajoutée à un INI, puis par le fichier vidé. Il vérifie aussi la taille, la date et les
octets. Sans la correction, il échoue : sept lectures et trois écritures au lieu de trois et deux.

**L'effet.**
- **Un banc A/B** (temporaire, jamais commité) : un programme natif sur le disque système ATA, et les secteurs
  comptés par le pilote ATA. L'ancien et le nouvel Io tournaient dos à dos, sur AMD, quatre fois en alternance. Le
  programme répète 100 fois CREATE_ALWAYS, huit WriteFile de 11 octets et la fermeture :

  | Io | Secteurs lus | Secteurs écrits | Par tour |
  |---|---|---|---|
  | avant | 7 341 | 3 098 | 17,5 et 18,6 ms |
  | après | 3 743 | 2 199 | 11,2 ms |

  43 % de transferts en moins, 38 % de temps en moins. La boucle de calcul et NtQueryDebugFilterState servaient de
  témoins de la vitesse de l'hôte : 11,2 ms vient du tour qui avait la même vitesse que les deux d'avant. Le tour
  plus rapide (2,5 fois, l'hôte en charge) donne 6,2 ms. Soixante clés écrites par WritePrivateProfileString lisent
  et écrivent 3 025 secteurs avant, 2 428 après : les relectures de l'INI et du répertoire y dominent.
- **`app-devcpp` profilé**, sur l'hôte sur batterie : AMD et Intel passent. La fin du parcours a la même charge
  qu'avant (2 276 écritures, 600 créations). Elle prend 13,7 s sur AMD et 12,1 s sur Intel ; Intel échouait à 15,1 s
  avant la correction. La vitesse de l'hôte changeait d'un facteur 2 d'un run à l'autre : ces durées ne mesurent pas
  la correction seule.
- **Sans trace, l'hôte sur secteur** : `app-devcpp` passe sur AMD (357 s) et sur Intel (259 s). Dev-C++ finit
  avec 0 à l'étape du programme comme à la fin du parcours ; celle-ci prend 8 s sur AMD et 7 s sur Intel (de
  RUN.TXT relu à la fin du parcours, WM_CLOSE compris).

(Ce test s'appelle depuis `a_small_write_reads_its_entry_once_and_writes_its_data_alone`, puis
`a_small_write_writes_its_data_alone` : voir [l'entrée gardée
en mémoire](#lentrée-gardée-en-mémoire--la-fin-de-dev-c-sur-un-hôte-lent-le-2026-12-06) et [les secteurs en
mémoire](#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10).)

**Pas encore.**
- L'entrée est encore écrite à chaque écriture : vfatfs ne l'écrit qu'au changement d'allocation, au cleanup ou au
  flush, avec un FCB que Io n'a pas. (Fait : [l'entrée gardée en
  mémoire](#lentrée-gardée-en-mémoire--la-fin-de-dev-c-sur-un-hôte-lent-le-2026-12-06).)
- Chaque ouverture relit les secteurs des répertoires de son chemin : Io n'a pas de cache de secteurs. (Fait :
  [les secteurs en mémoire](#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10).)
- La réécriture complète de l'INI pour chaque clé vient du `kernel32` de ReactOS.
- 15 s reste peu sur un hôte très bridé : sur celui-ci, la fin de Dev-C++ passe encore 9 à 10 s dans les
  services, presque tous de fichiers.
- Après la fusion de `main` (le soir du 2026-12-06), `app-devcpp` échouait de nouveau sur AMD : trois runs sur
  trois, le premier avec le QEMU d'une autre session sur l'hôte, les deux autres l'hôte seul et sur secteur. Profilée,
  la fin du parcours faisait le même travail qu'avant la fusion (2 276 écritures, 600 créations) ; l'hôte était plus
  lent (NtQueryDebugFilterState à 2,16 µs au lieu de 1,24 µs, une écriture à 3,9 ms au lieu de 3,0). Intel passait
  (10 s). Pour tenir 15 s sur un hôte lent, Io devait écrire l'entrée moins souvent ou garder ses secteurs de
  répertoire : ce sont les deux corrections qui ont suivi (liens plus haut).

### L'entrée gardée en mémoire : la fin de Dev-C++ sur un hôte lent, le 2026-12-06

**Le constat.** Après [la correction précédente](#la-fin-de-dev-c-après-wm_close-le-2026-12-06), une ligne écrite
dans un INI coûtait encore cinq transferts de secteurs ATA : l'entrée lue (`current_locked`), le secteur de données
lu et écrit, le secteur de l'entrée lu et écrit (`record_change`). Profilée sur un hôte bridé, la fin de Dev-C++
prenait encore 13,7 s sur AMD, près des 15 s que le scénario permet.

**Deux voies, mesurées sur l'hôte.** Un test temporaire (jamais commité) rejouait un cycle de `profile.c` sur un
disque de test aux clusters de 512 octets, comme ceux de `libs/fatfs` : ouvrir l'INI, le vider (CREATE_ALWAYS),
écrire 30 lignes, fermer, lire ses attributs. Sur `main`, le cycle fait 175 transferts, dont 160 pour les
écritures ; une écriture qui n'alloue pas en fait cinq, dont trois pour l'entrée (deux lectures, une écriture).
- **Un cache des secteurs de répertoire** ôterait les deux lectures de l'entrée, pas son écriture. Il doit aussi
  rester juste face aux écritures de la FAT, des données et des répertoires.
- **L'entrée gardée en mémoire**, comme vfatfs garde la taille et les dates dans son FCB, ôte les trois. C'est ce
  que fait la spécification : l'entrée va au disque quand l'allocation change, au cleanup, au flush, et par
  l'écrivain paresseux (`rw.c`, `cleanup.c`, `flush.c`).

La seconde est retenue. Avec elle, le cycle fait 91 transferts.

**La correction** (`io::fat`, `io::fat_volume`, `io::volume`) :
- **L'entrée gardée.** `FatMount::change` compare les clusters du fichier avant et après une écriture ou un
  changement de taille. Si le premier cluster et leur nombre restent les mêmes, l'entrée changée est gardée en
  mémoire, par sa place (`FatVolume::hold_change`, le champ `held`). Sinon, elle est écrite tout de suite, après
  la FAT (`record_change`). L'entrée du disque nomme donc toujours la chaîne du fichier : après une coupure de
  courant, fsck trouve le volume propre, le fichier à sa taille d'avant. Les octets écrits au-delà sont dans ses
  clusters, hors du fichier.
- **Ce qui la voit.** `read_entry` rend l'entrée gardée sans lire le disque : `current` d'un autre handle,
  `still_names`, la suppression. `read_cluster` la met à sa place dans un cluster de répertoire lu : recherche,
  énumération (NtQueryDirectoryFile), place d'une nouvelle entrée.
- **Quand elle va au disque.** À la prochaine écriture de son secteur (`patch_entry`, qui y met aussi les autres
  entrées gardées de ce secteur) : ses clusters changent, elle est effacée, ses attributs ou ses dates changent. Et
  aussi à la dernière fermeture du fichier (`Volume::cleanup`, `FatMount::write_entry_of`), au vidage
  (`FatVolume::flush`, après la FAT) et par l'écrivain paresseux, pour qui une entrée gardée rend le volume sale
  (`is_dirty`). Un fichier que le noyau écrit sans le fermer, une ruche par exemple, est ainsi écrit dans la
  seconde, ou à son vidage.
- **Les clusters ajoutés ne sont pas lus.** Un secteur qu'une écriture remplit en partie dans un cluster qu'elle
  ajoute est fait de zéros au lieu d'être lu (`write_into`, l'octet `fresh` de `write_file`). Avant, la première
  ligne d'un fichier vidé lisait son secteur deux fois : pour les données, puis pour les zéros d'après. Le cycle
  passe à 85 transferts.

Une ligne écrite coûte deux transferts au lieu de cinq : le secteur de données lu et écrit. La première ligne d'un
fichier vidé en coûte six (l'entrée lue et écrite, les données, la FAT dans ses deux copies), et la fermeture deux.

**Les tests** (`kernel/io/src/write_tests.rs`), écrits avant la correction :
- `a_small_write_reads_and_writes_the_entry_once` devient
  `a_small_write_reads_its_entry_once_and_writes_its_data_alone` : (2, 1) pour la ligne, (1, 3) pour le fichier vidé.
  Il s'appelle depuis `a_small_write_writes_its_data_alone` ([les secteurs en mémoire](#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10)).
- `a_write_within_its_clusters_leaves_its_entry_in_memory_until_the_close` : deux lignes ajoutées font (2, 1) puis
  (1, 1) secteurs lus et écrits. Un autre handle, une lecture et l'énumération voient la nouvelle taille et la
  nouvelle date, sans rien écrire. Une coupure à cet instant (un nouveau montage d'une copie des octets du disque)
  trouve l'ancienne taille, la chaîne à la mesure de la taille. La fermeture du dernier handle écrit l'entrée en
  (1, 1).
- `an_entry_in_memory_goes_to_the_disk_with_its_clusters_a_flush_or_the_lazy_writer` : le vidage, l'écrivain
  paresseux, un second cluster, une taille réduite dans ses clusters puis à rien, un fichier effacé dont l'entrée
  attendait (il reste effacé, son cluster rendu), puis `fsck.vfat` sur l'image.
- `the_clusters_a_write_adds_are_written_without_being_read` : sur un disque dont les clusters libres gardent
  `0xA5`, la première écriture fait (0, 1), celle qui prend un second cluster (1, 2), et ce qui reste des clusters
  ajoutés se lit à zéro.

Avec l'Io de `main`, les quatre échouent :
- (3, 2) au lieu de (2, 1) pour la ligne, dans le premier et le troisième ;
- (2, 2) au lieu de (0, 1) pour le premier cluster ;
- une taille de 200 sur le disque, où l'entrée gardée en laisse 100.

**L'effet.** Mesuré sur AMD par des outils temporaires (jamais commités) : le banc A/B de la correction
précédente, et le profileur de `sys::gates`. La vitesse de l'hôte, un portable sur secteur puis sur batterie,
changeait d'un facteur 2 à 6 d'un run à l'autre. Chaque temps est donc donné avec ses témoins : une boucle de calcul
et NtQueryDebugFilterState.
- **Les secteurs**, comptés par le pilote ATA, ne dépendent pas de l'hôte. Le banc répète 100 fois CREATE_ALWAYS,
  huit WriteFile de 11 octets et la fermeture. Il écrit ensuite 60 clés par WritePrivateProfileString, puis
  réécrit 1 000 fois 11 octets au début d'un fichier ouvert (SetFilePointer, WriteFile) :

  | Io | 100 tours | 60 clés | 1 000 réécritures |
  |---|---|---|---|
  | `main` | 3 743 lus, 2 199 écrits | 1 994 lus, 557 écrits | 3 000 lus, 2 000 écrits |
  | entrée gardée | 2 343 lus, 1 499 écrits | 1 874 lus, 497 écrits | 1 000 lus, 1 000 écrits |

- **Le temps, à vitesse égale.** Trois runs consécutifs : entrée gardée, `main`, entrée gardée. Leurs témoins :
  130, 104 et 99 ms pour la boucle de calcul ; 5 577, 5 089 et 4 331 ns pour NtQueryDebugFilterState.

  | | entrée gardée | `main` | entrée gardée |
  |---|---|---|---|
  | une réécriture de 11 octets | 0,40 ms | 1,26 ms | 0,51 ms |
  | un tour (CREATE_ALWAYS, 8 lignes, fermeture) | 10,4 ms | 20,8 ms | 12,7 ms |
  | une clé (WritePrivateProfileString) | 13,9 ms | 17,2 ms | 14,8 ms |

  Une réécriture coûte deux à trois fois moins. Les trois transferts qu'elle ne fait plus valaient environ 0,8 ms,
  270 µs chacun sur cet hôte. Un tour coûte à peu près moitié moins. Une clé gagne moins, car `profile.c` y relit
  l'INI et son répertoire.

  Les huit runs d'avant, l'hôte sur secteur, ne permettaient pas de conclure : leur vitesse variait d'un facteur 2,
  sans deux runs consécutifs à vitesse égale. Deux autres, sur un hôte six fois plus lent, n'ont pas fini dans le
  temps que la sonde de `smss` laisse au banc.
- **`app-devcpp` profilé**, le 2026-12-07, l'hôte sur batterie, l'Io de `main` puis celui-ci, dos à dos :
  - avec `main`, il échoue, à l'étape du programme comme à la fin du parcours (« still running 15 s after
    WM_CLOSE »). À la fin du parcours, NtWriteFile coûte 9,3 ms (1 155 appels avant la fin forcée) et
    NtQueryDebugFilterState 4,4 µs ;
  - avec l'entrée gardée, il passe. La fin du parcours prend 10,7 s : 2 276 NtWriteFile à 1,97 ms, 600
    NtCreateFile à 3,2 ms, et NtQueryDebugFilterState à 0,97 µs.

  Les témoins de la fin du parcours diffèrent d'un facteur 4 : ce couple montre que l'échec disparaît, pas
  l'ampleur du gain, que donne le banc. Sur secteur, la veille, l'entrée gardée passait aussi : la fin en 11,0 s,
  NtWriteFile à 1,96 ms, NtQueryDebugFilterState à 1,1 µs.
- **`app-devcpp` sans trace**, le 2026-12-07, l'hôte sur batterie : il échoue sur AMD et sur Intel, à la fin du
  parcours (« still running 15 s after WM_CLOSE »). L'hôte y était plus lent que pour les deux runs profilés qui
  passent : la compilation (de « compiling » à « compiled ») y prend 10 s, contre 6 et 7 s, et le projet s'ouvre
  après 15 et 21 s, contre 11 s. La fin de Dev-C++, 11 s environ sur l'hôte au repos, dépasse donc les 15 s dès
  que l'hôte est 1,4 fois plus lent. La correction rend le scénario sûr sur un hôte au repos, pas sur un hôte
  chargé.
- **Les secteurs de la fin de Dev-C++**, comptés par le pilote ATA dans un dernier run profilé (l'hôte 3,5 fois
  plus lent, NtQueryDebugFilterState à 3,6 µs : il échoue) : de l'étape « ran » à la fin forcée, 12 071 secteurs
  lus et 6 542 écrits, pour 2 002 NtWriteFile, 552 NtCreateFile et 285 NtReadFile. C'est 9 transferts par
  écriture, quand une ligne du banc en coûte 2. Les clusters du disque font 512 octets (`libs/fatfs`) : un INI
  réécrit après CREATE_ALWAYS prend un cluster par secteur, avec la FAT et l'entrée à chaque fois. La répartition
  de ces transferts n'est pas encore mesurée.

**Pas encore.**
- Ce que coûte une écriture de Dev-C++ à sa fin : 9 transferts par NtWriteFile, NtWriteFile à 1,97 ms sur l'hôte
  au repos, cinq fois une réécriture du banc. Les répartir (lectures des écritures partielles, allocations des
  clusters de 512 octets, chemin des ouvertures) désignera la suite. (Fait : [les secteurs en mémoire et le cluster
  libre](#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10).)
- Chaque ouverture relit les secteurs des répertoires de son chemin, puis l'entrée du fichier (`still_names`,
  `current`) : un cache des secteurs de répertoire les ôterait. À la fin de Dev-C++, NtCreateFile coûte 3,2 ms
  (600 appels). (Fait : [les secteurs en mémoire](#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10).)
- Au premier lancement du banc (la configuration du premier démarrage), Dev-C++ vit encore 15 s après WM_CLOSE
  sur l'hôte sur batterie, avec l'entrée gardée aussi. Le plancher ne l'attend pas.

### Les secteurs en mémoire et le cluster libre : Dev-C++ sur un hôte chargé, le 2026-12-10

**Le constat.** Avec [l'entrée gardée](#lentrée-gardée-en-mémoire--la-fin-de-dev-c-sur-un-hôte-lent-le-2026-12-06),
Dev-C++ finissait en 11 s environ sur l'hôte au repos, et `app-devcpp` échouait dès que l'hôte était 1,4 fois plus
lent (« route program still running 15 s after WM_CLOSE »). À sa fin, Dev-C++ réécrit ses INI clé par clé : pour
chaque clé, `profile.c` de `kernel32` ouvre l'INI, le lit, le vide (CREATE_ALWAYS) et le réécrit ligne à ligne.

**Les transferts, par cause.** Des compteurs temporaires (jamais commités) classent chaque secteur que Io lit ou
écrit, par sa cause et par l'opération de `FatMount` qui l'a demandé. Run profilé sur AMD, avec l'Io de `main` et
l'hôte chargé (la compilation en 14 s, NtQueryDebugFilterState à 2,6 µs). Dans les 15 s qui suivent WM_CLOSE, Io
lit 12 726 secteurs et en écrit 7 447 (2 052 NtWriteFile, 558 NtCreateFile, 335 NtReadFile) :

| Cause | Secteurs | Part |
|---|---|---|
| répertoires d'un chemin (`lookup` : 559 ouvertures, 8 secteurs chacune) | 4 472 lus | 22 % |
| entrée d'un fichier (`current` 1 661, `write` 873, `still_names` 558, `read` 335, `set_size` 222) | 3 649 lus | 18 % |
| secteur d'une entrée, relu pour l'écrire (`patch_entry`) | 1 095 lus | 5 % |
| secteur où va une écriture partielle | 1 608 lus | 8 % |
| données relues (l'INI) | 1 902 lus | 9 % |
| FAT, dans ses deux copies : 762 allocations de clusters de 512 octets (2 346), 222 fichiers vidés (1 268) | 3 614 écrits | 18 % |
| données | 2 738 écrits | 14 % |
| entrées | 1 095 écrits | 5 % |

Les lectures font 63 % des transferts, et chacune relit un secteur que Io venait de lire ou d'écrire.

**Première correction : les secteurs en mémoire** (`io::sector_cache`, sous `FatMount::mount`). Un volume FAT monté
garde les secteurs qu'il lit et écrit, comme vfatfs, qui passe par le gestionnaire de cache pour ses répertoires, sa
FAT et ses fichiers. Le cache est à écriture immédiate : chaque écriture va au disque dans l'appel même et dans le
même ordre, et ce que tient le disque après une coupure de courant ne change pas. Une écriture qui échoue retire son
secteur. Une lecture du disque qu'une écriture double ne remplit rien, une lecture de plus de 64 secteurs non
plus. Le cache garde 2 048 secteurs au plus, repris par l'horloge (pris à la demande jusqu'au 2026-12-24, au montage
depuis : [pourquoi](m6-logon.md#cent-onze-kilo-octets-dun-coup-le-2026-12-24)). La FAT se lit au montage par suites de
128 Kio : une commande ATA par suite au lieu d'une par secteur, et des suites trop longues pour remplir le cache.

Profilé, l'hôte proche du repos (NtQueryDebugFilterState à 1,1 µs), la fin de Dev-C++ ne lit plus un secteur du
disque : ses 13 808 lectures sont servies par la mémoire. NtCreateFile passe de 3,2 ms à 0,89 ms, NtReadFile à
0,08 ms. Mais NtWriteFile reste à 1,90 ms (2 276 appels), et la fin prend encore 9,6 s.

**Le temps des écritures.** Un second outil temporaire mesure, au TSC, le temps passé dans le pilote ATA et dans
chaque opération de `FatMount`. Avec les secteurs en mémoire, sur l'hôte chargé (NtQueryDebugFilterState à 2,4 µs),
les 2 039 `FatMount::write` prennent 7,2 s. Les écritures ATA n'en font que 1,8 s (0,28 ms par secteur ; le pilote n'a
rien lu) ; les 5,4 s restantes sont du calcul.

**Seconde correction : où chercher un cluster libre** (`FatVolume::allocate_cluster`). Un fichier qui grandit
cherchait après son dernier cluster ; un fichier sans cluster, après un indice de `FatMount` : le premier cluster du
dernier fichier changé. Un fichier vidé par CREATE_ALWAYS n'en a plus, et l'indice retombait à 2 : la recherche
suivante parcourait la FAT sur tous les clusters de l'arbre de ReactOS et des programmes installés, pour chaque INI
réécrit. Comme vfatfs (FAT32FindAndMarkAvailableCluster,
depuis LastAvailableCluster), un cluster libre se cherche maintenant après le dernier pris, puis depuis le début du
volume. Un fichier qui grandit prend le cluster qui suit son dernier s'il est libre, et reste contigu.

**Les tests** (`kernel/io/src/write_tests.rs`, `kernel/io/src/sector_cache.rs`), écrits avant les corrections :
- `an_ini_file_rewritten_for_each_key_reads_nothing_from_the_disk_again` : un INI de 41 lignes, dans un
  sous-répertoire, rouvert par son chemin, lu, vidé et réécrit ligne à ligne. Avec l'Io de `main`, sa seconde
  réécriture lisait 55 secteurs ; elle n'en lit plus. Le disque tient ensuite l'INI réécrit, et fsck trouve le volume
  propre.
- `a_file_emptied_then_written_again_takes_a_cluster_after_the_last_one_taken` : avec l'Io de `main`, l'INI vidé puis
  réécrit reprenait le cluster 3, libéré au début du volume, au lieu d'un cluster après le 104.
- Ceux du cache : une relecture servie par la mémoire, une écriture qui échoue, une lecture doublée par une
  écriture, les longues lectures, la capacité et l'horloge.
- `file_reads_take_runs_of_contiguous_clusters` lit par un second montage, dont la mémoire ne tient rien.
  `a_small_write_reads_its_entry_once_and_writes_its_data_alone` devient `a_small_write_writes_its_data_alone` :
  (0, 1) pour une ligne, (0, 3) pour le fichier vidé. Les écritures et la fermeture de
  `a_write_within_its_clusters_leaves_its_entry_in_memory_until_the_close` font (0, 1).

**L'effet**, profilé (le temps de chaque service de Dev-C++ au TSC, de RUN.TXT relu à sa fin). Les runs de `main`
sont terminés à 15 s : leurs temps ne couvrent que ce qui était fait (sur Intel, 1 349 des 2 276 NtWriteFile). La
ligne AMD de la correction complète vient d'un run qui mesurait aussi chaque opération de Io.

| Io | CPU | NtQueryDebugFilterState | fin | services | hors des services | NtWriteFile | NtCreateFile |
|---|---|---|---|---|---|---|---|
| `main` | AMD | 2,6 µs | plus de 15 s (terminé) | 12,8 s | 2,3 s | 3,92 ms | 5,23 ms |
| `main` | Intel | 1,6 µs | plus de 15 s (terminé) | 14,0 s | 1,0 s | 8,82 ms | 3,09 ms |
| secteurs en mémoire | AMD | 1,1 µs | 9,6 s | 5,1 s | 4,4 s | 1,90 ms | 0,89 ms |
| secteurs en mémoire, cluster libre | AMD | 1,6 µs | 6,3 s | 1,9 s | 4,3 s | 0,53 ms | 0,62 ms |
| secteurs en mémoire, cluster libre | Intel | 2,0 µs | 9,6 s | 2,2 s | 7,4 s | 0,60 ms | 0,74 ms |

Sur Intel, `main` échoue sur un hôte moins chargé (1,6 µs) que celui où la branche finit en 9,6 s (2,0 µs, 1,8 fois
l'hôte au repos). Sur AMD, la branche finit en 6,3 s sur un hôte 1,4 fois plus lent que l'hôte au repos.
`FatMount::write` y prend 1,14 s, dont 0,94 s environ d'écritures ATA (ses 5 562 secteurs écrits, à 0,17 ms, la
moyenne du run) : il reste 0,2 s de calcul, contre 5,4 s dans le run des secteurs en mémoire seuls. Ce run-là était
sur un hôte plus chargé : 2,4 µs contre 1,6, 1,5 fois, et un secteur écrit y prenait 0,28 ms, 1,6 fois plus. Cette
charge n'explique pas un calcul 27 fois plus court, mais le rapport des 7,2 s aux 1,14 s mêle la correction et la
charge. À charge défavorable, NtWriteFile coûtait 1,90 ms avec les secteurs en mémoire seuls sur un hôte moins chargé
(1,1 µs), et 0,53 ms ici : la correction le divise par 3,6 au moins. Les écritures de la FAT passent aussi de 3 916 à
2 178 secteurs : les clusters d'un INI réécrit se suivent, et tiennent dans moins de secteurs de la FAT.

Sans trace, par paires (la branche puis `main`, l'hôte partagé avec les QEMU d'autres sessions), `app-devcpp` passe à
chaque run de la branche. Les durées sont la fin de Dev-C++ (de « ran » à la fin du parcours), puis la compilation (de
« compiling » à « compiled ») :
- AMD : la branche 8 s (6 s) ; `main` 13 s (7 s), 15 s (10 s, échec) et 15 s (6 s). Avec les secteurs en mémoire
  seuls : 10 s (5 s).
- Intel : la branche 9 s (3 s) ; `main` 13 s (8 s), 8 s (5 s) et 7 s (5 s). Avec les secteurs en mémoire seuls :
  12 s (6 s).

Sans trace, ces fins varient du simple au double avec la charge de l'hôte, et se comptent en secondes entières. La
compilation, qui lit et écrit par Io, n'est pas un témoin indépendant de la correction. Sur Intel, ces paires ne
départagent pas les deux Io ; la paire profilée le fait.

**Pas encore.**
- Le temps hors des services fait l'essentiel de ce qui reste de la fin sur la branche : 4,3 s des 6,3 s sur AMD et
  7,4 s des 9,6 s sur Intel (4 327 ms sur 6 284 et 7 360 sur 9 613, 69 et 77 %). Le profileur temporaire y compte tout
  ce qui sépare deux services d'un thread de Dev-C++ : son code (`profile.c` de `kernel32` relit et analyse l'INI
  entier pour chaque clé), mais aussi les fautes de page, les interruptions et les autres threads. Sur `main`, il n'en
  compte que 1,0 à 2,3 s : 16 µs par appel sur Intel, contre 85 µs sur la branche. Une partie en est sans doute du
  temps (interruptions, autres threads) que les services de `main` absorbaient. Pas mesuré plus avant.
- Une allocation d'un cluster de 512 octets écrit encore un secteur de la FAT dans ses deux copies. Des clusters de
  4 Kio sur les grands disques (`libs/fatfs`) en écriraient huit fois moins pour un petit fichier qui grandit.
- Le cache des secteurs a une taille fixe (2 048 secteurs par volume) et reste à part de `io::section_cache`.
- Au premier lancement du banc (la configuration du premier démarrage), Dev-C++ vit encore 15 s après WM_CLOSE dans 5
  runs de `main` sur 7 ; sur la branche, dans 1 run sur 4 avec les deux corrections et dans 2 sur 3 avec les secteurs
  en mémoire seuls. Le plancher ne l'attend pas.
- `fsck.vfat` n'est pas installé sur l'hôte de ces mesures : `persistence` et `power-cut` y ont passé sans lui (la CI
  l'a).

### Le renommage des fichiers (FileRenameInformation), le 2026-12-12

**Le constat.** MoveFileWithProgressW de `kernel32` ouvre le fichier avec DELETE et demande
NtSetInformationFile(FileRenameInformation) avec le chemin NT complet du nouveau nom (`\??\C:\…`, sans
RootDirectory). La classe n'avait pas de handler : STATUS_NOT_IMPLEMENTED, sur quoi `kernel32` copie le fichier puis
l'efface (« Forcing copy, renaming not supported by FSD »). Inno Setup installe chaque fichier sous un nom temporaire
puis le renomme (l'item 4 de la liste plus haut) ; le moteur d'InstallShield 6 de *Ghost Recon* (M8) fait de même :
3 157 copies forcées dans ses 504 premiers Mio (un run du 2026-12-12 avec WHPX, coupé à 7 762 s par la mise en
veille de l'hôte). Avec le renommage, la même installation finit en 8 617 s (965 Mio, 5 686 renommages, aucun refusé,
aucune copie forcée ; le 2026-12-13, avec WHPX) ; vers 5 830 s, elle avait installé 600 Mio, contre 340 sans lui. Le
reste du temps est l'extraction des cabinets d'InstallShield.

**Ce qui est fait**, comme vfatfs (VfatSetRenameInformation, vfatPrepareTargetForRename), lu comme spécification :

- `sys::file::rename_file` : un nom seul reste dans le répertoire du fichier ; un nom complet va dans le répertoire
  qu'il désigne, ouvert par l'espace de noms ; un nom relatif à RootDirectory ne commence pas par `\`
  (STATUS_OBJECT_NAME_INVALID) ; un chemin relatif sans RootDirectory rend STATUS_OBJECT_PATH_SYNTAX_BAD ; un
  répertoire d'un autre volume, ou un tube, STATUS_NOT_SAME_DEVICE (MoveFileEx copie alors, avec
  MOVEFILE_COPY_ALLOWED). Le handle doit porter DELETE.
- `io_manager::Volume::rename`, sous le verrou des FCB comme les ouvertures (une ouverture cherchée avant le
  renommage trouve l'ancienne entrée effacée) : un nom pris, sans casse, est une collision sans ReplaceIfExists, et
  toujours pour un répertoire ou un fichier en lecture seule ; le fichier remplacé est effacé d'abord, et refusé
  (STATUS_ACCESS_DENIED) tant qu'un objet fichier le désigne ou qu'une section d'image le tient ; une autre casse du
  même nom renomme. Les ouvertures comptées, l'effacement en attente, les verrous de plages et l'objet fichier
  suivent le fichier à sa nouvelle entrée ; le cache des sections oublie l'ancienne.
- `FatVolume::move_entry` : les entrées du nouveau nom (noms longs, alias 8.3 et drapeaux de casse, comme une
  création) sont écrites d'abord, l'entrée 8.3 copiant l'ancienne (attributs, dates, premier cluster, taille, ce
  qu'une écriture garde en mémoire compris), puis l'ancienne entrée est effacée sans libérer sa chaîne. La nouvelle
  prend les premières places libres du répertoire, comme une création.
- `io_manager::File` : son chemin et son entrée changent avec le renommage.

**Pas encore** (STATUS_NOT_IMPLEMENTED : `kernel32` copie comme avant) : un répertoire (son `..`, les chemins de ce
qui est ouvert dessous) ; un fichier qu'un autre objet fichier désigne, une autre ouverture ou l'objet d'une section
de données dont le handle est fermé, qui nommerait encore l'ancienne entrée (`Volume` compte pour cela les objets
fichiers de chaque fichier) ; un fichier tenu par une section d'image.

**Les tests.** `kernel/io/src/rename_tests.rs` (cinq tests, vérifiés par `fsck.vfat` quand il est là) détecte chacune de
dix mutations (les ouvertures, les verrous ou l'objet fichier laissés à l'ancienne entrée, un autre objet fichier ou une
cible ouverte ignorés, le remplacement sans ReplaceIfExists, la cible remplacée gardée, l'entrée nouvelle sans taille ni
dates, l'ancienne gardée, l'entrée lue ou la place de l'objet fichier donnée hors du verrou des FCB : deux renommages en
même temps par un même objet fichier, 200 essais lancés par une barrière). Le scénario `file-rename`
(`tests/native/rename1.c`) passe par le vrai `kernel32` (MoveFileW, MoveFileExW avec et sans MOVEFILE_REPLACE_EXISTING)
et par NtSetInformationFile directement ; « Forcing copy » y est interdit.

### OleSetClipboard : `ole32` enregistré, le 2026-12-05

**Le constat.** Dans le parcours d'OpenOffice, Ctrl+A puis Ctrl+C dans Writer changent le numéro de séquence du
presse-papiers, mais le banc n'y trouve aucun texte (GetClipboardData de CF_UNICODETEXT rend NULL). Le journal du
run, sur le thread du presse-papiers de `soffice.bin` :
- « Failed to create ifstub, hr 0x80004002 » (`combase/marshal.c:2088`) ;
- « Failed to marshal the interface {0000010e-0000-0000-c000-000000000046}, hr 0x80004002 » (`marshal.c:551`) ;
- « SetClipboardData(49252, …) failed » (`user32`, `clipboard.c:372`).

**La cause.** OleSetClipboard d'`ole32` (`clipboard.c` de ReactOS 0.4.16) ouvre le presse-papiers, le vide (le
numéro de séquence change), puis marshale l'objet de données de l'application pour OleGetClipboard des autres
processus (CoMarshalInterface d'IDataObject). Le marshaleur standard de `combase` cherche le proxy et le stub de
l'interface : CoGetPSClsid lit `HKCR\Interface\{0000010E-…}\ProxyStubClsid32`, qu'`ole32` écrit à son
DllRegisterServer (sa PSFactoryBuffer, {00000320-…}). Sans cette clé, le marshaling échoue avec E_NOINTERFACE ;
OleSetClipboard ferme alors le presse-papiers, vide, et le SetClipboardData de sa remise à zéro échoue (le
presse-papiers est fermé). `syssetup` de ReactOS enregistre `ole32` dans EarlyRegisterDlls (EarlyPhaseSetup de
`syssetup.inf`, avant les serveurs d'OleControlDlls) ; `minoinit` ne faisait que les seconds.

Une seconde cause le cachait sur le disque des scénarios sans `app =` : le DllRegisterServer des DLL de Wine
(`__wine_register_resources` de `libwine`) charge `atl100.dll` par son nom pour exécuter leurs scripts
d'enregistrement (AtlCreateRegistrar), et rend E_NOINTERFACE sans elle. Les enregistrements d'`oleaut32` et
d'`urlmon` échouaient ainsi sur ce disque (`80004002` dans le journal de `minoinit`), et celui d'`ole32` aussi une
fois ajouté. Avec `atl100.dll`, `urlmon` va plus loin : son `register_inf` charge `advpack.dll` par son nom et appelle
RegInstall sans vérifier qu'elle est chargée, et `minoinit` mourait à l'adresse 0. Le disque complet des scénarios
`app-*` a les deux DLL : `urlmon` y rend 80004005 (RegInstall d'`advpack`), sans planter.

**La correction.** `minoinit` enregistre `ole32` d'abord, comme EarlyRegisterDlls (`register_the_dlls`) ; les deux
autres DLL d'EarlyRegisterDlls ne sont pas faites (le DllInstall de `comctl32`, `netcfgx`). `atl100.dll` et
`advpack.dll` vont sur le disque système (`xtask/src/userland.rs`), où personne ne les importe.

**Le test.** Scénario `ole-clipboard` (`tests/native/oleclip1.c`, le shell de la session, 93 s) :
1. OleInitialize ; CoGetPSClsid d'IDataObject : {00000320-0000-0000-c000-000000000046} ;
2. OleSetClipboard d'un objet de données qui a un texte (CF_UNICODETEXT) : 0 ;
3. le texte relu par GetClipboardData, rendu par le GetData de l'objet (WM_RENDERFORMAT à la fenêtre d'`ole32`, dans
   le même thread), une fois ;
4. OleFlushClipboard : l'objet lâché, le texte toujours là.

Vérifié par mutation : sans `ole32` dans la liste de `minoinit`, CoGetPSClsid rend REGDB_E_IIDNOTREG (80040155) et
OleSetClipboard 80004002, comme dans Writer ; sans `atl100.dll` sur le disque, le DllRegisterServer d'`ole32` rend
80004002 et le scénario échoue de même.

**Pas encore.** Les serveurs d'OleControlDlls absents du disque système (le disque `app-*` les a tous) ; parmi eux
`actxprxy.dll`, les proxys d'IServiceProvider et d'autres interfaces d'ActiveX, que `combase` ne trouve pas non plus
dans la boîte Enregistrer sous d'OpenOffice (« Failed to marshal the interface {6d5140c1-…} ») : sans effet visible
sur le parcours, pas enregistrés. Le DllInstall de `comctl32` et `netcfgx`. OleGetClipboard depuis un autre processus
(l'objet marshalé, « Wine Marshalled DataObject ») n'est pas vérifié par le scénario.

### Le parcours d'OpenOffice, le 2026-12-05

**Le banc et les processus d'OpenOffice.** `soffice.exe`, que le banc lance, démarre `soffice.bin` et l'attend ; les
fenêtres sont celles de `soffice.bin`. Le banc regarde maintenant les processus du programme : celui qu'il a lancé,
ceux que celui-ci a lancés, et les leurs (un instantané Toolhelp, CreateToolhelp32Snapshot et Process32FirstW/NextW
de `kernel32`, pris avant chaque regard sur les fenêtres). Il les termine tous quand il termine le programme
(`terminate_program`) : `soffice.bin` survit à un `soffice.exe` terminé, et le démarrage suivant d'OpenOffice lui
passerait sa demande. Un parent n'est qu'un PID, que le système redonne une fois l'objet de son processus détruit : le
banc est un enfant d'`userinit`, qui finit pendant l'installation, et `soffice.bin` a repris son PID (160). Dans un
run, la famille d'OpenOffice a donc compté le banc, qui s'est terminé avec elle. Un processus vivant avant le
démarrage du programme n'en fait plus jamais partie (`note_elders`), et le banc garde un handle sur chacun jusqu'au
démarrage suivant : aucun processus du programme ne peut prendre son PID. Sans ce handle, un run sur Intel a attendu
1 800 s une fenêtre de Writer déjà là. L'instantané (SystemProcessInformation, qui rend tout processus dont l'objet
vit, `ps::eprocess::snapshots`) comptait encore parmi les aînés le `soffice.bin` de la bienvenue, fini juste avant
mais dont l'objet vivait encore ; son PID (140) est ensuite allé au `soffice.bin` du parcours, pris pour un aîné. Un
processus fini, ou qui ne s'ouvre pas, n'est donc pas un aîné. L'étape du programme attend sa première fenêtre
jusqu'à 300 s : l'assistant de bienvenue du premier démarrage (« Welcome to OpenOffice 4.1.17 ») paraît entre 78 et
219 s.

**Le parcours** (« Writer : taper, enregistrer en `.odt`, rouvrir »), au clavier de QEMU (`steps` d'`apps::Route`,
les touches dans `tests/boot/app-openoffice/scenario.txt`) :
- `soffice.exe -writer -nofirststartwizard -norestore` : « Untitled 1 - OpenOffice Writer » paraît en 259 à 473 s
  (333 s au dernier run) ;
- « Mino writes in Writer » tapé, puis Ctrl+S : la boîte Enregistrer sous de `comdlg32`. Son champ du nom montre le
  nom proposé sans être sélectionné : Début, Maj+Fin, « ROUTE.odt », une pause de 3 s, Entrée ;
- le fichier va dans My Documents (le dossier par défaut d'OpenOffice), le titre devient « ROUTE.odt - OpenOffice
  Writer », et WM_CLOSE le ferme (code 0) ;
- relancé sur le fichier, Writer le montre à 467 s du début du parcours ; Ctrl+A, Ctrl+C : le banc lit « Mino writes in Writer » dans le
  presse-papiers ([OleSetClipboard](#olesetclipboard--ole32-enregistré-le-2026-12-05)) ; WM_CLOSE, code 0 ;
- `ROUTE.odt` a 8 763 octets et commence par « PK », 03 04 : un document ODF est un ZIP.

Le parcours prend 518 s, le run entier 1 934 s (l'installation 1 027 s). Le plancher d'`app-openoffice` va jusque-là
et interdit la fin du programme avant son fichier et un presse-papiers vide. Sur Intel (`--cpu intel`, à la main : le
scénario ne tourne que sur le CPU par défaut), le parcours passe aussi, en 518 s (le run en 2 425 s) ; le Writer
rouvert y vit encore 15 s après WM_CLOSE, et le banc le termine, son texte déjà relu.

**La boîte Enregistrer sous et la complétion de `browseui`.** Le nom tapé avec son chemin (`C:\APPS\ROUTE.odt`),
`soffice.bin` finissait juste après Entrée, sans fichier (« route program ended at "saved" before its file: exit code
0 »). Mesuré par une trace temporaire (jamais commitée) des exceptions et de NtTerminateProcess :
- le thread 260 de `soffice.bin` lit l'adresse 0 en `0x78db63f9`, soit `browseui.dll` (chargée en `0x78da0000`) +
  `0x163f9` : `mov 0x3c(%ebx),%eax`, `mov (%eax),%edx`, `call *0x24(%edx)`, l'appel de GetAttributesOf (entrée 9 de
  la vtable d'IShellFolder) de `CACListISF::Next` (`dll/win32/browseui/aclistisf.cpp:251`), sur un `m_pShellFolder`
  nul ;
- le gestionnaire d'OpenOffice termine ensuite le processus (NtTerminateProcess(-1, 0)), et `soffice.exe` finit avec
  le même code.

Dans les sources de ReactOS 0.4.16, `CAutoComplete::OnAutoCompStart` (`CAutoComplete.cpp`) s'exécute sur le thread de
la boîte quand la racine du texte tapé change, à chaque nouveau dossier d'un chemin (`C:\`, puis `C:\APPS\`). Il
appelle Reset de l'énumérateur et Expand de la liste, deux `CACListISF::SetLocation`, qui commencent par lâcher
`m_pShellFolder`. Pendant ce temps, le thread de travail de la complétion (`AutoCompThreadProc`, `ReLoadInnerList`)
appelle Next du même énumérateur, sans verrou. Le journal montre trois Reset (`aclistisf.cpp:301`) sur le thread de la
boîte avant la faute du thread de travail. Le destructeur de `CAutoComplete` ferme aussi le handle de ce thread sans
l'attendre. C'est un défaut du mode utilisateur de ReactOS, pas de Mino. Il est contourné, comme le `cmd` détaché de
PeaZip : le parcours tape un nom sans chemin, qui laisse la racine vide (le fichier va dans My Documents), et attend
3 s avant Entrée, que le thread de travail ait fini. Sous ReactOS, la même boîte levait une assertion d'ATL
(`atlcomcli.h:208`, un `CComPtr` nul ; [note 8](#les-dix-applications-sous-reactos-0416-le-2026-12-02)) : sans doute la
même course, pas vérifié.

**Pas encore.** Vus dans le journal du run, sans arrêter le parcours :
- la lenteur de Writer : de 259 à 473 s pour sa première fenêtre, et de 78 à 219 s pour l'assistant de bienvenue ;
  pas mesuré où (TCG, ou une attente) ;
- les chemins de GDI (NtGdiBeginPath, NtGdiEndPath, NtGdiPolyDraw, NtGdiSelectClipPath), NtGdiSetLayout,
  NtGdiGetTransform (« NtGdiGetTransform failed! » de `gdi32`, des dizaines de fois), NtGdiGetTextFaceW,
  NtGdiGetKerningPairs ;
- FileRenameInformation : `kernel32` fait ses MoveFile par copie (« Forcing copy, renaming not supported by FSD »,
  `move.c:955`) ;
- les proxys d'IServiceProvider (`actxprxy.dll`, pas sur le disque système ni enregistré) dans la boîte Enregistrer
  sous ;
- NtUserGetThreadState de la classe 0xb, NtUserAttachThreadInput, NtUserGetKeyNameText, NtUserMapVirtualKeyEx, la
  partie noyau de DefWindowProc pour WM_KEYDOWN ;
- la fin du Writer rouvert sur Intel, plus de 15 s après WM_CLOSE (sur AMD, il finit avec 0) : pas mesurée.

### Les dix applications sous ReactOS 0.4.16, le 2026-12-02

Pour séparer, dans l'état du banc, ce qui vient de Mino de ce qui vient du mode utilisateur de ReactOS, les dix
applications de la liste ont été installées et leurs parcours essayés sous ReactOS 0.4.16 lui-même, dans une machine
VirtualBox, avec les mêmes installeurs (`third_party/apps/`). Mino prend son mode utilisateur dans la même image
(`cargo xtask fetch-userland` extrait le `/reactos` de cette ISO) : `ntdll`, `kernel32`, `user32`, `gdi32`, `msiexec`
et `cmd.exe` sont les mêmes fichiers des deux côtés. Un écart vient donc du noyau (celui de Mino, ou `ntoskrnl` et
`win32k` de ReactOS), du disque, de la version annoncée (XP 5.1.2600 SP2 pour Mino, ADR-003 ; 5.2.3790 SP3 pour
ReactOS) ou du temps ; un défaut présent des deux côtés vient d'ordinaire du mode utilisateur ou de l'application.

**L'image.** L'archive est celle que `cargo xtask fetch-userland` avait vérifiée, sans nouveau téléchargement :
`ReactOS-0.4.16-i386.zip`, 198 087 895 octets, SHA-256
`e5851510cf5b79ef51a76b8155dd5ef7faca1155f44d0a1d41c35b77ece4ce2a` (la constante `SHA256` de `xtask/src/userland.rs`),
MD5 `5d9baf5bc26be90f90ad4dfff86bfff4` (celui que publie SourceForge). Elle ne tient que `ReactOS-0.4.16-i386.iso` :
406 847 488 octets, SHA-256 `6f15ca6e1edf5527b8489958d16c54f0da0e7948c305d7c89e74687c6cbf6855`. Le bureau de ReactOS
affiche « Build 20260829-0.4.16-release-0-g822e864.GNU_8.4.0 » et « Reporting NT 5.2 (Build 3790: Service Pack 3) » :
la publication est construite au commit `822e864`, alors que `tools/syscall-gen/reactos/0.4.16/README.md` épingle
l'étiquette `0.4.16` (`51bfc703`). L'écart entre les deux commits n'a pas été examiné ; les fichiers du mode
utilisateur sont, eux, ceux que Mino exécute.

**La machine.** VirtualBox 7.2.22 (r175245), sur l'hôte Windows 10 des scénarios. Type « Windows XP (32-bit) »,
BIOS, chipset PIIX3 ; un processeur, VT-x et pagination imbriquée ; 1 024 Mio ; ni I/O APIC ni PAE ; VBoxVGA de
32 Mio, sans 3D, l'écran en 800×600 et 32 bits ; contrôleur IDE PIIX4 : un VDI de 12 Gio au maître primaire, le CD au
maître secondaire ; clavier et souris PS/2 ; ni réseau, ni son, ni USB, ni presse-papiers ni glisser-déposer partagés.
COM1 (0x3F8, IRQ 4) est un serveur TCP, où sortent le journal de ReactOS et le `DbgPrint` du banc, comme le port série
de QEMU pour Mino.

**L'installation.** Le programme d'installation de l'ISO, en mode texte : une partition FAT32, `C:\ReactOS`, anglais
(États-Unis), clavier américain ; puis sa seconde phase : Administrator, ouverture de session automatique, thème
Lautus. Le démarrage prend l'entrée de débogage (DEBUG, DEBUGPORT=COM1, BAUDRATE=115200, SOS). Un `DbgPrompt` y
aurait reçu `i`, comme sous Mino, et une invite de KDBG `cont` ; aucun n'a paru. Deux instantanés : `installed`, puis
`bench-base` (la session ouverte, le bureau d'`explorer`, la machine en marche). Chaque application part de
`bench-base`, comme chaque scénario de Mino part d'un disque neuf.

**Le banc.** Le même `APPBENCH.EXE` (`tests/native/appbench.c`) et le même `PROBE.TXT` que le scénario `app-<id>`
(`probe_commands_for` de `xtask/src/apps.rs`, recopié), sauf `C:\ReactOS\system32` à la place de
`C:\WINDOWS\system32` dans les deux commandes qui le nomment (`msiexec`, `cmd.exe`). Un CD porte, par application,
l'installeur, les fichiers du parcours et un `PREP.CMD` qui remplit `C:\APPS` et lance `APPBENCH.EXE /session` dans
la session d'Administrator ; Win+R le lance. Un script de l'hôte lit le port série, tape les `keys = MARQUEUR =>
TOUCHES` du `scenario.txt` de l'application quand leur marqueur paraît (`VBoxManage controlvm keyboardputscancode`,
en codes du jeu 1) et fait une capture de l'écran à chaque étape. Les parcours que le banc ne fait pas encore
(SumatraPDF, Dev-C++, OpenOffice) ont été faits à la main, au même clavier. Les scripts restent hors du dépôt, dans les
notes de la session. Les durées ne se comparent pas : la machine a VT-x, le QEMU des scénarios émule le processeur
(TCG). La référence de Mino est le run des scénarios `app-*` du même jour, sur AMD, au commit de la PR 201 (le
parcours de WinMerge).

| Application | S'installe (code, durée) | Démarre | Parcours | Défauts visibles | Sous Mino | Écart, et d'où il vient |
|---|---|---|---|---|---|---|
| 7-Zip 9.20 | oui, 0, 0 s | oui (« 7-Zip File Manager », fermé, 0) | passe : `ROUTE.7Z` (2 202 octets), extrait, `fc /b` sans différence | aucun | pareil (installé en 10 s) | aucun |
| Notepad++ 7.9.2 | oui, 0, 4 s | oui (« new 1 - Notepad++ », fermé, 0) | passe : `ROUTE.TXT`, 37 octets, « the quick brown cat jumps » relu | une boîte de `gup.exe` : « The procedure entry point GetTickCount64 could not be located in the dynamic link library KERNEL32.dll. » | même parcours ; `gup.exe` pas lancé, pas de boîte | la version annoncée (note 1) |
| KeePass 1.18 | oui, 0, 1 s | oui (fermé, code 2, comme sous Mino) | base et entrée créées, enregistrées, rouvertes avec le mot de passe ; Ctrl+B ne copie le nom qu'après Tab | Ctrl+B sans effet sur la base rouverte | passe en 28 s, Ctrl+B copie « mino » | ReactOS, son noyau (note 2) |
| WinMerge 2.12.4 | oui, 0, 1 s | oui (« WinMerge », fermé, 0) | passe : la ligne fusionnée relue, « the line the merge copies » | dix échecs de StretchDIBits sur `0x04609250` ; menus remplis | mêmes échecs ; menus vides | StretchDIBits : MFC 7.1, des deux côtés ; les menus vides : Mino (note 3) |
| SumatraPDF 2.5.2 | oui, 0, 1 s | oui (« SumatraPDF », fermé, 0) | à la main : `ROUTE.PDF` ouvert (page 1/3), page suivante (2/3), zoom avant deux fois | aucun | code 0 en 4 s, mais rien d'installé (« C:\Program Files: nothing (error 3) ») | Mino, son disque (note 4) |
| AbiWord 2.4.1 | oui, 0, 5 s | oui (« Untitled1 - AbiWord », fermé, 0) | passe : `ROUTE.RTF`, 2 315 octets, « the quick brown fox jumps » relu ; la première fenêtre du parcours ne se ferme pas, le banc la termine (comme sous Mino) | la page reste blanche après Enregistrer sous | même parcours ; `ROUTE.RTF` de 2 309 octets, son texte en `\lang0` au lieu de `\lang1033` | `\lang0` : Mino ; la page blanche : pas comparée (note 5) |
| PeaZip 3.9.1 | oui, 0, 3 s | oui (« Computer's root », « PeaZip ») ; ne se ferme pas sur WM_CLOSE, le banc le termine | passe : `-ext2folder`, `ROUTE.TXT` de 66 octets ; le gestionnaire ne se ferme pas non plus | WM_CLOSE sans effet en 15 s | pareil | aucun : le `cmd.exe` détaché de `conutils`, défaut du mode utilisateur de ReactOS (note 6) |
| Dev-C++ 4.9.9.2 | oui, 0, 45 s (deux boîtes, le bouton par défaut) | oui (« Beta version Notice », la configuration du premier démarrage) ; fermé sur WM_CLOSE, 0 | à la main : `C:\Dev-Cpp\Examples\Hello\Hello.dev` compilé (Ctrl+F9 : 0 erreur, 0 avertissement), puis lancé (Ctrl+F10 : sa console) | aucun | installé en 462 s ; les mêmes fenêtres partent sur WM_CLOSE, mais le processus est encore là 15 s après : terminé ; parcours pas essayé | la fermeture : Mino (note 7) |
| GIMP 2.6.12 | oui, 0, 21 s | oui (« GIMP Startup », sa fenêtre principale à 42 s ; fermé, 0) | passe : `ROUTE.PNG`, 149 octets, le bord gris (142) | aucun | même résultat | aucun |
| Apache OpenOffice 4.1.17 | oui, 0, 236 s, après Entrée à la main dans l'assistant MSI | oui, mais dans un processus enfant (`soffice.bin`) : le banc ne voit pas de fenêtre en 90 s | à la main : Writer, une ligne tapée, `ROUTE.ODT` enregistré, rouvert | le texte tapé ne se repeint pas ; les icônes des barres disparaissent après Enregistrer sous ; une assertion d'ATL | le banc expire (1 500 s) avant la fin de l'installation ; dans l'image VirtualBox de Mino, installé et Start Center ouvert ; Writer pas essayé | le temps ; le reste pas comparé (note 8) |

1. **Notepad++ et `gup.exe`.** Des deux côtés, Notepad++ vérifie la signature de son outil de mise à jour
   (`updater\gup.exe` : « VerifyLibrary » de son journal, la même empreinte). Sous ReactOS, il le lance ensuite
   (ShellExecute de `shell32`), et `ntdll` ne trouve pas GetTickCount64 dans `kernel32` pour `libcurl.dll`, une DLL
   de `gup` (« Failed to snap KERNEL32.dll!GetTickCount64 ») : la boîte. Sous Mino, il ne le lance pas. Le mode
   utilisateur étant le même, l'écart tient sans doute à la version annoncée : Notepad++ ne lancerait `gup` qu'au-dessus
   d'XP (une condition de son `winmain.cpp`, de mémoire, pas relue). Rien à faire côté Mino : XP n'a pas
   GetTickCount64 non plus.
2. **KeePass et Ctrl+B.** Rouverte, la base montre son entrée choisie (« 1 of 1 selected »). Ctrl+B ne copie pas le
   nom d'utilisateur : le presse-papiers reste vide plusieurs minutes, un second Ctrl+B n'y fait rien, alors que le
   menu Edit donne bien Ctrl+B à « Copy User Name » et que cette commande copie « mino » (le premier run, par le menu,
   en 112 s). Après Tab, Ctrl+B copie (le second run, 233 s). Le focus, à la fin de la boîte du mot de passe, n'est
   pas là où Mino le met. Les DLL étant les mêmes, l'écart est dans le noyau de ReactOS (`win32k`, le focus rendu à la
   fin d'une boîte modale) ; pas diagnostiqué plus loin.
3. **WinMerge.** Les dix échecs de StretchDIBits (« StretchDIBits fail to read BitMapInfo: … or Bits: 04609250 &
   Size: 13680 ») paraissent aussi sous ReactOS : le diagnostic du [parcours de
   WinMerge](#le-parcours-de-winmerge-le-2026-12-02), un défaut de MFC 7.1, est confirmé. Ses menus, en revanche,
   s'ouvrent remplis sous ReactOS (Alt+M : les items du menu Merge, leurs icônes et leurs raccourcis, dessinés par
   `BCMenu`) et vides sous Mino. Ce défaut, qui restait à diagnostiquer, est de Mino : corrigé depuis
   (WM_MEASUREITEM et WM_DRAWITEM, PR 203, voir [le parcours de WinMerge](#le-parcours-de-winmerge-le-2026-12-02)).
4. **SumatraPDF et `C:\Program Files`.** Sous ReactOS, l'installeur met SumatraPDF dans `C:\Program
   Files\SumatraPDF`. Sous Mino, il rend 0 en 4 s, le disque perd 10 Mio, et `C:\Program Files` n'existe pas
   (erreur 3). Le disque des scénarios `app-*` n'a pas ce répertoire : `tools/mkhive/mino.inf` le nomme
   (`ProgramFilesDir`), mais ni `xtask` ni `tools/mkfat` ne le créent. Inno Setup le crée lui-même (« Creating
   directory: C:\Program Files » dans les journaux de KeePass, PeaZip et WinMerge), MSI et NSIS aussi ; l'installeur de
   SumatraPDF, non. Vérifié sous ReactOS : `C:\Program Files` renommé juste avant le banc, l'installeur rend 0 en 1 s,
   le disque perd 10 Mio, et le banc imprime les deux mêmes lignes que sous Mino (« C:\Program Files: nothing
   (error 3) », « not installed »). L'écart est du disque de Mino, pas de son noyau.
5. **AbiWord et `\lang`.** Le RTF de ReactOS marque le texte `\lang1033` (anglais des États-Unis), celui de Mino
   `\lang0`. Le journal de Mino dit, dans ce run, « NtUserCallOneParam class 0x28 is not implemented » ; 0x28 est
   ONEPARAM_ROUTINE_GETKEYBOARDLAYOUT (`win32ss/include/ntuser.h` de ReactOS 0.4.16, après GETCURSORPOS, 0x26, et
   GETINPUTEVENT, 0x27), et GetKeyboardLayout rend alors 0. AbiWord prend sans doute la langue du texte de la
   disposition du clavier (pas vérifié dans sa source) : écart de Mino. Sous ReactOS, la page d'AbiWord reste blanche
   après Enregistrer sous, le texte toujours dans le document (Ctrl+A et Ctrl+C le copient) ; sous Mino, pas regardé.
6. **PeaZip.** Les deux fermetures échouent comme sous Mino, et après le banc deux `cmd.exe` sans fenêtre restent
   (`tasklist` : PID 876 et 924, lancés juste après PeaZip, PID 868, et son parcours, PID 892) : un par WM_CLOSE. C'est
   le `cmd` détaché qui attend une section critique jamais initialisée de `conutils` ([la fenêtre de PeaZip et sa
   fermeture](#la-fenêtre-de-peazip-et-sa-fermeture-le-2026-11-23)) : ce que cette section supposait d'après les
   sources (« pas essayé ») est vu sous ReactOS. Défaut du mode utilisateur de ReactOS.
7. **Dev-C++.** Les deux systèmes montrent les mêmes fenêtres (la boîte « Beta version Notice », « Dev-C++ first time
   configuration », la fenêtre `TSplashForm` et celle de `TApplication`), et le banc poste WM_CLOSE à chacune. Sous
   ReactOS, le processus finit (code 0). Sous Mino, aucune fenêtre ne reste, mais le processus vit encore 15 s après :
   une attente ou de la lenteur (TCG), pas mesurée alors. Écart de Mino : Io écrivait deux fois l'entrée d'un
   fichier à chaque écriture ([la fin de Dev-C++ après WM_CLOSE](#la-fin-de-dev-c-après-wm_close-le-2026-12-06)). Le parcours, pas essayé alors sous Mino, y passe
   depuis ([le parcours de Dev-C++](#le-parcours-de-dev-c-le-2026-12-03) : un `.bat` refusé par Mm) ; la fin après
   WM_CLOSE reste variable.
8. **OpenOffice.** L'installeur NSIS, même avec `/S`, lance l'assistant MSI, qui attend Entrée : le banc ne répond
   qu'aux boîtes `#32770`, et l'assistant est une `MsiDialogCloseClass`. Sa fenêtre est celle de `soffice.bin`, un
   enfant de `soffice.exe`, alors que le banc cherche celle du processus qu'il a lancé. Ces deux points sont du banc et
   vaudront sous Mino. Le reste, vu sous ReactOS seul : le texte tapé dans Writer ne se repeint pas, les icônes des
   barres d'outils et du volet latéral disparaissent après Enregistrer sous (« GreDeleteObject: Trying to delete
   invalid object » et « Trying to delete system object » de `win32k` et `gdi32`), et la boîte Enregistrer sous lève
   une assertion d'ATL (`sdk/lib/atl/atlcomcli.h`, ligne 208, `p != 0`), puis « Exception when calling unicode
   WndProc … Msg 6 » de `user32`. Sous Mino, le parcours de Writer passe depuis ([le parcours
   d'OpenOffice](#le-parcours-dopenoffice-le-2026-12-05)) ; la même boîte y faisait finir `soffice.bin` par une
   lecture de l'adresse 0 dans la complétion de `browseui` (une course entre ses deux threads), que le parcours
   évite : l'assertion d'ATL vient sans doute de la même course.

Ce que Mino a à faire de ce bilan : `C:\Program Files` sur le disque des scénarios (SumatraPDF), NtUserCallOneParam
de GETKEYBOARDLAYOUT (AbiWord), les menus de WinMerge (faits depuis, PR 203), et la fin de Dev-C++ après WM_CLOSE. Rien ne vient de ReactOS
qu'il faille contourner : `conutils` (PeaZip) et MFC 7.1 (WinMerge) restent hors de Mino, et le Ctrl+B de KeePass
passe déjà sous Mino.

### La version de DirectX : l'installeur d'un jeu, le 2026-12-31

**Le constat.** L'installeur d'un jeu de 2005 que le mainteneur essaie s'arrête avant de rien installer : « Installation cannot
continue because this game requires DirectX 9.0c or higher ». Direct3D 9 marche pourtant dans Mino, et le registre donne la bonne
version (`SOFTWARE\Microsoft\DirectX`, `Version` = 4.09.00.0904, écrit par `hivesft.inf` de ReactOS). Cette valeur ne dit pas la
lettre. Un programme la demande à DxDiag, un serveur COM (`dxdiagn.dll`) : CoCreateInstance de DxDiagProvider, Initialize, puis
`dwDirectXVersionMajor`, `dwDirectXVersionMinor` et `szDirectXVersionLetter` de son conteneur `DxDiag_SystemInfo`.

**La cause.** Deux serveurs COM jamais enregistrés, l'un derrière l'autre :
1. `dxdiagn`. Sa classe est dans la ruche épinglée (`hivecls.inf`), mais le chemin de sa DLL y contient `%SystemRoot%` dans une
   valeur REG_SZ, que personne ne remplace : « couldn't load in-process dll L"%SystemRoot%\\system32\\dxdiagn.dll" », et
   CoCreateInstance rend 80070005. Le DllRegisterServer de `dxdiagn` écrit le vrai chemin ;
2. `wbemprox`. Initialize rassemble d'un coup tout ce que DxDiag sait, et échoue si une seule partie échoue. Il lit le nom du
   processeur par WMI (WbemLocator, `system32\wbem\wbemprox.dll`), dont la classe n'était pas dans le registre : 80040154
   (REGDB_E_CLASSNOTREG).

ReactOS les enregistre à l'installation (OleControlDlls de `syssetup.inf`). `minoinit`, qui tient ce rôle, ne faisait qu'une partie
de cette liste, et rien de DirectX.

**La correction.** `minoinit` enregistre aussi les serveurs de DirectX d'OleControlDlls, dans son ordre : `amstream`, `d3dxof`,
`ddraw`, `devenum`, `dinput`, `dinput8`, `dmusic`, `dplayx`, `dsound`, `dxdiagn`, `qedit`, `quartz`, puis `wbemprox`
(`register_the_dlls`). Le disque des scénarios reçoit ceux que le test demande (`xtask/src/userland.rs`), avec leurs imports ;
`amstream`, `d3dxof`, `dmusic`, `dplayx` et `qedit` ne sont que sur un disque qui porte tout ReactOS (`app-*`, l'image d'un PC), et
`minoinit` dit ailleurs qu'il ne les trouve pas.

Un Mino déjà installé garde son registre : `minoinit` n'y repasse pas. Là, une fois, par Win+R (essayé sur une copie de la machine
du mainteneur, `dxdiagn` d'abord, puis les autres) :

```
cmd /c for %i in (dxdiagn devenum quartz wbem\wbemprox ddraw dsound) do regsvr32 /s %i.dll
```

**Le test.** `tests/native/dxdiag1.c`, le shell de la session, dans deux scénarios :
- `dxdiag` : la classe de chacun de ces serveurs, par CoGetClassObject. Sans l'enregistrement, la première rend déjà 80040154 ;
- `dxdiag-version` (`requires = icd`, donc sur le PC du mainteneur) : la version que donne DxDiag, 9.0c.

Vérifié aussi à la main, dans VirtualBox, sur une copie de la machine du mainteneur : `dxdiagn` seul enregistré, Initialize rend
80040154 ; avec les autres, 0 et 9.0c, et le même installeur passe son contrôle et arrive à sa page de licence.

**Vu au passage : DxDiag plante sans l'ICD Mesa.** Le journal montre un appel à `NtGdiDdDDICreateDCFromMemory`, que Mino n'a pas,
puis wined3d_swapchain_decref qui reçoit NULL (c0000005), appelé par le chemin d'erreur de wined3d_device_init_gdi (8876086c).
D'après les sources de ReactOS, l'enchaînement est celui-ci : DxDiag crée un objet DirectDraw pour connaître la mémoire vidéo, puis
le libère, et `ddraw` crée alors une chaîne d'images ; sans pilote 3D, `wined3d` demande un DC pour chaque surface, et refuse celle
qui n'en a pas. Or la réponse par défaut du service, 0, veut dire « réussi », et le DC n'est pas écrit. Le faire échouer ne
changerait rien : `wined3d` refuserait de même. Le service est à écrire : un DC dont les pixels sont dans la mémoire du programme.
Avant l'enregistrement, un programme sans ICD n'avait pas de DxDiag du tout.

**Pas encore.** Les autres serveurs d'OleControlDlls que `minoinit` n'enregistre pas (`jscript`, `msxml3`, `mshtml`…).

La comparaison a été refaite le 2026-12-31, sur `main` (`bbebe299`) et les douze parcours, en trois tours de chaque côté, dans deux machines identiques : [mino-vs-reactos.md](mino-vs-reactos.md). Mino passe 35 runs sur 35, et ReactOS 30 sur 35 ; le Ctrl+B de KeePass échoue encore sous ReactOS.

### La suite

**Mise à jour du 2026-11-20 : ProcessDebugPort** (`fix/ps-process-debug-port`).
La classe 7 de NtQueryInformationProcess est maintenant servie : un HANDLE i386 nul,
aucun processus de Mino ne pouvant encore avoir de débogueur utilisateur attaché.
Le scénario `process-debug-port` vérifie le contrat mémoire, les handles, les droits
et CheckRemoteDebuggerPresent sur AMD et Intel ; retirer le handler le fait échouer.

Mesure sur le banc après le correctif (AMD) :

- AbiWord s'installe (code 0), démarre, puis finit encore sur 0xC0000005. Le journal
  donne maintenant le diagnostic de la faute : lecture de `0x3c`, EIP `0x102b119f`
  (`libAbiWord.dll+0x2b119f`), avec EAX et ESI nuls. Les cadres suivants sont dans
  `libAbiWord.dll` (`+0x2b5d3a`, `+0x2b522d`, …). **La correction du contrat n'a
  donc pas débloqué l'éditeur** : l'attribution précédente du plantage au seul
  ProcessDebugPort était insuffisante. Suite : retrouver l'objet nul et l'API qui
  devait le produire, à partir de cette instruction et de ses appelants.
- SumatraPDF : l'installeur rend toujours 1 ; `userenv/profile.c:1841` signale
  Error 2. Suite : tester sous une vraie session avec un profil utilisateur, au
  lieu du jeton System du banc. ProcessDebugPort n'est plus un service manquant.
- Les deux scénarios passent leurs planchers actuels et fsck.vfat déclare leurs
  volumes propres. Cela ne valide ni l'utilisation ni la fermeture des applications.

Corriger les blocages dans cet ordre, chacun avec un test, et remonter le plancher du scénario de chaque
application débloquée. Une fois une application installée : les DLL qu'elle importe (`userland::import_closure`), et
son parcours (`docs/compat/applications.md`, colonne « Parcours »), sur AMD et Intel.

## Bloc-notes

`tests/boot/notepad-save` lance `NOTEPAD2.EXE`, une sonde qui démarre le vrai
Bloc-notes. QEMU tape `Hello, Mino!`, une nouvelle ligne, puis `Line 2`, Ctrl+S
et le chemin `C:\MINO-NOTE.TXT`. Seul le Bloc-notes écrit le fichier ; la sonde
vérifie ses 20 octets, attend sa fermeture normale, lance un nouveau processus
sur ce fichier et les vérifications d'écran contrôlent le texte relu.

La sonde vérifie aussi le remplacement/restauration d'une procédure de fenêtre
Unicode (GWLP_WNDPROC), nécessaire aux fenêtres ATL utilisées par le shell.
Elle ne remplace ni `comdlg32`, ni `shell32`, et ne désactive pas l'autocomplétion.

Reproduction avant la PR #127 (main `3942dd5`) : fenêtre Save As visible, puis assertion
`atlwin.h:1118`, `::IsWindow(m_hWnd)`. Le fichier n'est pas créé et le nouveau
scénario échoue sur `[apps] FAIL: saved file contents`. L'ancien scénario
`notepad` valide uniquement la saisie et Ctrl+G, pas l'enregistrement.

Correctifs : GWLP_WNDPROC remplace/restaure une procédure cliente dans le
processus propriétaire, publie le nouveau pointeur dans WND et rend l'ancien.
Les conversions ANSI/Unicode et les procédures serveur nécessitent encore
des thunks ; ces cas rendent explicitement ERROR_CALL_NOT_IMPLEMENTED.
Alt+F4 poste SC_CLOSE à la fenêtre de premier niveau (sauf CS_NOCLOSE), puis
laisse l'application traiter normalement WM_CLOSE. Aucun processus n'est tué.

Validation : `notepad-save` passe sur AMD (`int 2Eh`) et Intel (`SYSENTER`),
y compris CS_NOCLOSE et le refus du subclassing interprocessus. Le fichier est sur le volume de démarrage
en RAM de ce scénario : ce test ne prouve pas la persistance après reboot.
Reprise : `cargo xtask test --boot --scenario notepad-save`.

## Calculatrice

`CALC1.EXE` lance `calc.exe` ; les touches viennent de QEMU. Le contrôle
statique de sortie doit contenir exactement `42.` après chaque calcul. La
capture vérifie les glyphes `42.` du second processus. Le premier processus
doit avoir quitté normalement, code 0, avant la relance.

Cause de l'échec initial (affichage bloqué à `0.`) : `post_key_press` appelle
GetClassName avant de transmettre un clic au bouton ; le service absent
renvoyait 0. NtUserGetClassName lit maintenant le nom non versionné de la
classe dans la table des atomes, respecte la capacité en UTF-16, termine par
NUL et rend le nombre d'unités copiées. Les accès passent par les helpers de
mémoire utilisateur. La sonde couvre GetClassNameW/A, troncature sans écrire
au-delà, capacité d'un seul NUL, pointeur et HWND invalides. La résolution des
superclasses de RealGetWindowClass reste à faire.

MapVirtualKeyEx reste absent ; ce n'est pas le blocage observé ici : ToAsciiEx
peut encore traduire ces touches par la disposition chargée. Pas de
validation des fonctions scientifiques, de l'aide HTML ou du presse-papiers.

La sonde attend l'existence de l'afficheur **et** sa valeur, puis une réponse
à WM_NULL avec délai maximal. L'existence du titre seul ne garantit pas que
les contrôles du dialogue sont créés : une course à la relance, détectée lors
du passage sur le nouveau main, faisait échouer la première version de la sonde.

## Démineur

`MINE1.EXE` lance `winmine.exe` (titre WineMine). La sonde lit les 256 pixels
de la première case, sans écrire dans le jeu. Un clic droit PS/2 doit faire
apparaître le rouge du drapeau et changer la case. F2 doit restituer les
256 pixels de la case couverte. Alt+F4 doit terminer le processus normalement ;
la relance doit afficher une case identique. La capture contrôle le relief
de la case et le visage. La souris est déplacée hors de la case après le
clic. Une partie gagnée/perdue et le son ne sont pas validés.

## Portée

Ces parcours portent sur les binaires x86 épinglés, pas sur toute application
XP. Les images de test incluent désormais `calc.exe`, `winmine.exe` et leurs
imports. La CI exécute les trois nouveaux scénarios et `desktop-launch` sur
les deux chemins d'appels système, ainsi que le lancement du Bloc-notes et
les clics du menu du bureau. `desktop-click` sélectionne désormais Settings :
depuis la PR #129, Text Editor lance réellement une application et ferme le
menu, contrairement à l'hypothèse de l'ancien test. Commande de la campagne :

```sh
cargo xtask test --boot --scenario notepad-save --scenario calculator --scenario minesweeper --scenario desktop-launch --scenario desktop-notepad --scenario desktop-click
```

Bilan sur la base `abfe106` : 1 098 tests hôte réussis, `cargo xtask lint`
propre ; 59 scénarios QEMU AMD distincts validés après reprises ciblées.
Les deux scénarios `rostests` et `rostests-kernel32` sont sautés, sans leur
arbre ReactOS de tests. Les six scénarios applications/bureau passent aussi en local sur Intel :
12 parcours AMD/Intel au total. La campagne applications est également verte en CI.

Le passage général a détecté les deux anciens défauts de sondes décrits
ci-dessus. `installed-boot` a été repris avec OVMF CODE/VARS en pflash :
le firmware combiné ajoutait `NVVARS` dans l'ESP. Les contrôles GPT, FAT et
des fichiers copiés n'ont pas été assouplis. Les derniers scénarios, interrompus
par un disque de travail plein, ont été repris après libération des images
temporaires ; l'union des passages réussis couvre les 59 scénarios.
Pas de validation VirtualBox dans cette campagne.

Captures QEMU réelles : [Bloc-notes rouvert](../images/notepad-save.png),
[Calculatrice après relance](../images/calculator.png),
[Démineur après relance](../images/minesweeper.png).

Pour un essai manuel dans une image reconstruite avec cette branche : ouvrir
le bureau live puis Terminal et lancer `C:\WINDOWS\SYSTEM32\CALC.EXE` ou
`C:\WINDOWS\SYSTEM32\WINMINE.EXE`. Le menu Text Editor lance déjà le Bloc-notes
depuis la PR #129. Ces commandes manuelles ne constituent pas une validation
supplémentaire VirtualBox.
