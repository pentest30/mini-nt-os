# Mino face à ReactOS 0.4.16, sous le même mode utilisateur

Le 2026-12-31, le mainteneur a demandé de « mesurer d'abord la valeur du noyau Mino face à ReactOS ». Les deux systèmes
font tourner les mêmes binaires de l'espace utilisateur : ceux de ReactOS 0.4.16, épinglé (`ntdll`, `kernel32`, `user32`,
`gdi32`, `cmd.exe`…). Ce qui change, c'est le noyau : celui de Mino (`ntoskrnl` et `win32k` en Rust), ou `ntoskrnl` et
`win32k` de ReactOS. La mesure sépare deux choses :

- **la couverture** : ce que Mino ne fait pas encore. C'est une liste d'écarts, pas une note ;
- **la solidité** sur ce que les deux font déjà : écrans STOP, système figé, programmes qui plantent ou se figent sur le
  même parcours. Seule cette partie dit si un noyau en Rust est plus sûr.

C'est un point de départ, pas un verdict. Le projet ReactOS existe depuis 1998, et sa publication 0.4.16 est construite le
2026-08-29 (commit `822e864`). Le noyau de Mino a neuf mois et demi : son premier commit date du 2026-03-18, et `main`
comptait 2 347 commits au moment de la mesure (`bbebe299`, PR 416).

**Ce qui n'a pas été fait.** Il n'y a eu ni cycles d'endurance (des parcours en boucle, deux heures au plus par cycle), ni
mesure à quatre processeurs. Les trois tours des parcours ont pris 3 h 05 (de 20 h 52 à 23 h 57). Le mainteneur a jugé
la mesure trop longue (« it took too long », le 2026-12-31), et l'endurance n'a pas été lancée. Le volet solidité repose
donc sur les 35 runs comptés de chaque côté, chacun parti d'un instantané neuf. Les scripts de l'endurance et des quatre
processeurs sont prêts (voir [Refaire la mesure](#refaire-la-mesure)).

## Le montage

**Les machines.** Deux machines VirtualBox 7.2.22 sur le même hôte : un i7-1355U avec 32 Gio, sous Windows 11, sur
secteur. Elles ont la même configuration : un processeur, VT-x et pagination imbriquée, 1 024 Mio, chipset PIIX3, I/O
APIC, VBoxVGA de 32 Mio, écran en 1 024 × 768. La carte réseau est une Intel 82540EM en NAT. COM1 est un serveur TCP où
sortent le journal du noyau et le `DbgPrint` du banc. Les deux machines démarrent de la même façon :
`VBoxHeadless` lancé par `start /affinity F`, tenu sur les deux cœurs de performance de l'hôte. Elles tournent une à la
fois, et aucune autre machine ni aucun QEMU ne tourne pendant les runs (`calm.py` le vérifie avant chaque série, et le
banc s'arrête si une autre machine démarre).

- **Mino** : l'image de `cargo xtask image --apps` au commit `bbebe299`, en EFI. Le premier démarrage installe le système
  (`minoinit`), le second ouvre la session d'Administrator avec `explorer`. Son disque porte les fichiers de la même ISO
  de ReactOS, avec ce que Mino ajoute ou change :
  - la copie corrigée de `user32` (EnumDisplayDevicesA, [corrections-reactos.md](corrections-reactos.md)) ;
  - `MINOINIT.EXE` et `MINOTHEM.DLL` ;
  - la couche Mino des ruches (`tools/mkhive/mino.inf`).
- **ReactOS** : l'ISO de l'archive vérifiée par `cargo xtask fetch-userland`. L'archive a pour SHA-256
  `e5851510cf5b79ef51a76b8155dd5ef7faca1155f44d0a1d41c35b77ece4ce2a`, l'ISO
  `6f15ca6e1edf5527b8489958d16c54f0da0e7948c305d7c89e74687c6cbf6855`. ReactOS est installé en mode texte dans
  `C:\WINDOWS`, sur une partition FAT32 de 12 Gio, en BIOS, en anglais (États-Unis) avec le clavier américain. La session
  d'Administrator s'ouvre seule, sous le thème Classic. ReactOS a ses propres pilotes, dont `e1000.sys` pour la carte
  réseau, et démarre par son entrée de débogage (sortie sur COM1).

**Le banc.** Les deux côtés prennent le même `APPBENCH.EXE` (`tests/native/appbench.c`) et, par application, le même
`PROBE.TXT` et les mêmes fichiers de parcours que le scénario `app-<id>`, tirés de `xtask/src/apps.rs`. Un CD (`D:`) porte
les installeurs. Win+R lance `g APP`, qui remplit `C:\APPS` puis lance `APPBENCH.EXE /session`. Un script de l'hôte lit
COM1 et tape les touches `keys = MARQUEUR => TOUCHES` du `scenario.txt` quand leur marqueur paraît
(`VBoxManage controlvm keyboardputscancode`). Le verdict est celui du scénario : chaque `expect` présent, aucun `forbid`,
aucun STOP. Trois attentes propres à QEMU sont ajustées, de la même façon des deux côtés :

- la ligne de `minoinit` ;
- la liste de `C:\Program Files` ;
- le zoom de SumatraPDF : 66,67 % en 1 024 × 768 des deux côtés, contre 75 % dans QEMU.

Firefox 3.6.28 et 52.9 suivent le parcours de l'étape 7 de [m9-reseau.md](m9-reseau.md) : une page, un lien, puis le
téléchargement de 100 Mio et son SHA-256. Le serveur HTTP tourne sur l'hôte, et ReactOS passe par son propre pilote et sa
propre pile réseau.

**Trois contournements dans le banc**, appliqués des deux côtés et documentés :

1. Les `>nul` sont retirés des fichiers de commandes du CD : Mino n'avait pas de périphérique `NUL` (corrigé depuis, voir
   la couverture).
2. `CURSOR.EXE` place le pointeur au bord droit de l'écran avant chaque run. Ce contournement vient de ReactOS. Au tour
   d'essai, WinMerge échouait sous ReactOS : le menu Merge, ouvert au clavier par Alt+M, mettait en surbrillance l'item
   sous le pointeur immobile (« Copy to Left »). Entrée choisissait alors cet item, et non le premier. Sous Mino, le
   même parcours passait sans `CURSOR.EXE`. Mino, de son côté, refusait SetCursorPos (corrigé depuis, voir la couverture) : son pointeur
   restait au milieu de l'écran. Les deux côtés n'ont donc pas tourné avec le pointeur au même
   endroit.
3. Le titre de la fenêtre de téléchargement de Firefox 52 est en français (« Ouverture de MINO.BIN ») : le banc
   l'attendait en anglais, des deux côtés.

`ALIVE.EXE` (l'heure et la mémoire, à chaque changement de CD) et `CURSOR.EXE` sont des outils du banc, présents des deux
côtés. Les scripts et les journaux bruts restent hors du dépôt, dans `E:\mino-vs-reactos` (voir son `README.md`).

## Les parcours, trois tours

Il y a eu trois tours, chacun avec les douze applications : les dix du banc, plus les deux Firefox. Chaque run part de
l'instantané `bench-base` (la session ouverte, le CD du banc dans `D:`), Mino puis ReactOS pour chaque application. Deux
runs sont écartés : SumatraPDF au troisième tour, des deux côtés, car l'hôte est passé sur batterie de 22 h 11 min 34 s à
22 h 12 min 42 s. Cela fait 35 runs comptés de chaque côté. Le tour d'essai d'avant, qui a révélé les contournements 2
et 3, n'est pas compté.

| Application | Mino | ReactOS | Écart, et d'où il vient |
|---|---|---|---|
| 7-Zip | 3/3 (13 s) | 3/3 (14 s) | aucun |
| Notepad++ | 3/3 (21 s) | 3/3 (23 s) | aucun |
| KeePass | 3/3 (21 s) | 0/3 | Le noyau de ReactOS (note 1) |
| WinMerge | 3/3 (18 s) | 3/3 (20 s) | Aucun avec `CURSOR.EXE` ; sans lui, le menu de ReactOS (contournement 2) |
| SumatraPDF | 2/2 (16 s) | 2/2 (18 s) | aucun |
| AbiWord | 3/3 (39 s) | 3/3 (29 s) | aucun |
| PeaZip | 3/3 (31 s) | 3/3 (49 s) | aucun |
| Dev-C++ | 3/3 (118 s) | 3/3 (58 s) | aucun |
| GIMP | 3/3 (42 s) | 3/3 (80 s) | aucun |
| OpenOffice | 3/3 (65 s) | 1/3 (129 s) | Le noyau de ReactOS (note 2) ; une lettre tapée en majuscule, d'origine pas établie (note 3) |
| Firefox 3.6.28 | 3/3 (73 s) | 3/3 (232 s) | aucun : la page, le lien et les 100 Mio, au bon SHA-256 des deux côtés |
| Firefox 52.9 | 3/3 (109 s) | 3/3 (187 s) | aucun : la même chose |

Chaque case donne les runs passés sur les runs comptés, puis la médiane des durées des runs passés. Les durées viennent
de la même machine et du même hôte, mais d'un seul run par tour, et l'hôte n'est pas isolé. La mesure ne conclut rien
sur la vitesse.

Quatre programmes sont encore là 15 s après WM_CLOSE, et le banc les termine : AbiWord, PeaZip et les deux Firefox, des
deux côtés, 13 fois sur 35 de chaque côté. Le mode utilisateur est le même : ce n'est pas un gel, et il n'est pas compté
comme tel (pour PeaZip, voir la note 6 de [la mesure du 2026-12-02](applications.md#les-dix-applications-sous-reactos-0416-le-2026-12-02)).

1. **KeePass, Ctrl+B après la réouverture de la base.** La fenêtre « ROUTE.KDB - KeePass Password Safe » est là et répond
   (Tab passe au champ de recherche), mais Ctrl+B ne copie pas le nom d'utilisateur. Le parcours attend 300 s, puis le
   banc le termine. C'est le défaut de la note 2 du
   [2026-12-02](applications.md#les-dix-applications-sous-reactos-0416-le-2026-12-02) : à la fin de la boîte du mot de
   passe, le focus de ReactOS n'est pas là où Mino le met. Les DLL sont les mêmes, donc l'écart est dans le `win32k` de
   ReactOS. Le programme ne se fige pas : ce n'est pas compté dans la solidité.
2. **OpenOffice, troisième tour : ReactOS s'arrête dans son débogueur noyau** pendant l'installeur. Le journal de COM1
   donne « Assertion failed: KeGetCurrentIrql() == APC_LEVEL », dans `ntoskrnl/include/internal/ex.h`, ligne 1403, puis
   l'invite « (boipt) » et `kdb:>`. Le banc répond `i` à la première invite et `cont` à `kdb:>`, comme pour un
   `DbgPrompt` sous Mino. L'assertion revient, et l'écran reste figé jusqu'à la limite du run (4 800 s). Cela s'est produit
   une fois sur trois installations, sous l'entrée de débogage de ReactOS. Le démarrage sans débogueur n'a pas été essayé.
3. **OpenOffice, premier tour : « Mino writes iN Writer ».** Le texte relu du presse-papiers a une majuscule de trop. Le
   parcours va au bout (enregistré, rouvert, copié), seul le texte diffère. Cela s'est produit une fois sur trois, sous
   ReactOS seulement. L'origine n'est pas établie : le clavier tapé par l'hôte, ou le traitement de Maj par ReactOS.

## La couverture : ce que Mino ne fait pas encore

Aucun de ces écarts n'a fait échouer un parcours sous Mino. Chacun est une tâche à part, qui n'est pas corrigée ici.

Corrigés depuis la mesure, et retirés de la liste :

- SetCursorPos (PR 420, [m6-fenetres.md](m6-fenetres.md#étape-68--setcursorpos)).

Ce qui reste :

- **Le périphérique `NUL`** (`\Device\Null`) : `cmd.exe` répond « Can't redirect to file nul » à toute redirection vers
  `nul`. Un fichier de commandes qui en contient échoue.
- le périphérique `NUL` (PR 419, [m5-console.md](m5-console.md#étape-9--le-périphérique-nul)).

Ce qui reste :

- **GlobalMemoryStatusEx** échoue avec l'erreur 24 (ERROR_BAD_LENGTH), alors qu'il répond sous ReactOS. Le service en
  cause n'a pas été identifié.
- **xHCI et NVMe** : la question est inverse, et c'est un fait vérifié. L'arbre épinglé de ReactOS 0.4.16 n'a ni pilote
  xHCI ni pilote NVMe (ni `storahci`). Ses pilotes USB et de stockage sont `usbehci`, `usbohci`, `usbuhci`, `usbhub`,
  `usbstor`, `atapi`, `uniata`, `scsiport` et `storport`. Mino a les deux (`drivers/usb/xhci`, `drivers/storage/nvme`).
  Cela n'a pas été essayé sur un vrai PC.

Services et classes sans handler atteints sur ces parcours. Le noyau de Mino les journalise au premier appel de chaque
démarrage. Entre parenthèses, les applications où ils paraissent :

- **GDI**
  - NtGdiAddFontMemResourceEx et NtGdiAddFontResourceW (Firefox 52)
  - NtGdiGetDCforBitmap (Firefox, GIMP, OpenOffice, PeaZip, WinMerge)
  - NtGdiMaskBlt (Firefox, GIMP, OpenOffice, PeaZip), NtGdiCreatePaletteInternal (Dev-C++), NtGdiGetAndSetDCDword
    (WinMerge)
  - NtGdiGetDCDword classe 6 (Dev-C++), NtGdiGetKerningPairs, NtGdiPolyDraw, NtGdiSelectClipPath (OpenOffice)
  - NtGdiGetTextFaceW (AbiWord, OpenOffice), NtGdiOffsetClipRgn (GIMP)
- **USER**
  - NtUserSelectPalette (Firefox, GIMP, OpenOffice, PeaZip), NtUserSetClassLong (Dev-C++, Firefox, PeaZip, SumatraPDF)
  - NtUserSetKeyboardState (AbiWord, Firefox), NtUserMapVirtualKeyEx (Dev-C++, GIMP, OpenOffice), NtUserVkKeyScanEx,
    NtUserAttachThreadInput (OpenOffice)
  - NtUserGetGUIThreadInfo, NtUserFlashWindowEx (Firefox), NtUserSetWinEventHook (Firefox 52)
  - NtUserChildWindowFromPointEx (GIMP, PeaZip), NtUserBuildPropList (PeaZip)
  - NtUserGetThreadDesktop (GIMP, WinMerge), NtUserQueryInputContext (WinMerge)
  - NtUserCreateWindowStation sans nom (Firefox 52)
- **Classes de USER**
  - NtUserCallOneParam 0x29 (Dev-C++) et 0xFFFE000D (GIMP, KeePass, PeaZip, WinMerge)
  - NtUserCallTwoParam 0x62 (Dev-C++, GIMP, KeePass, PeaZip, WinMerge)
  - NtUserGetThreadState 0x5 (KeePass) et 0xA (GIMP)
  - NtUserSystemParametersInfo 0x48 (GIMP, KeePass, PeaZip, WinMerge), 0x5F (Firefox), 0x68 (Dev-C++, Notepad++,
    OpenOffice, SumatraPDF), 0x6A (GIMP), 0x6C (OpenOffice)
- **Noyau**
  - NtGetContextThread, NtPowerInformation, NtYieldExecution (Firefox 52)
  - NtQueryInformationProcess classes 3 et 4 (Firefox 52), NtQuerySystemInformation classes 0x1C (Firefox) et 0x49
    (Firefox 52)
  - NtQueryInformationFile classe 0x1C (WinMerge), NtCreateMailslotFile (KeePass)
  - au premier démarrage, pendant l'installation : NtAreMappedFilesTheSame, NtFsControlFile d'un tube nommé (classe 7),
    NtQueryInformationThread classe 0x10

### Le triage des services sans handler les plus fréquents

Fait le 2027-01-01, sans rien implémenter. Trois sources : les arguments que le noyau a journalisés pendant les parcours, les
sources de ReactOS 0.4.16 pour l'appelant, et un programme de test lancé sous Windows 11 pour la réponse attendue. Le rang est
celui de l'effet pour l'utilisateur, pas du nombre d'applications. « Déduit » veut dire lu dans le code de l'appelant, et pas vu à
l'écran.

| Rang | Service | Applications | Qui l'appelle | Ce que perd l'application | Ce que répond Windows 11 |
|---|---|---|---|---|---|
| 1 | NtGdiMaskBlt avec un masque | Firefox, GIMP, OpenOffice, PeaZip | MaskBlt de `gdi32`, appelé par `shell32` (SIC_OverlayShortcutImage), qui pose la flèche sur l'icône d'un raccourci (32×32, ROP4 0xCCAA0000) | **Dessin faux.** `shell32` abandonne l'icône composée et garde l'icône nue : le raccourci n'a pas sa flèche (déduit). Toute application qui dessine par MaskBlt perd son dessin | TRUE : là où le masque vaut 1, la ROP du premier plan, ailleurs celle du fond. Masque trop petit : FALSE, erreur 87. Masque qui n'est pas monochrome : FALSE, erreur 6 |
| 2 | NtUserSetClassLong | Dev-C++, Firefox, PeaZip, SumatraPDF | SetClassLongA et SetClassLongW de `user32`. Vu : GCL_HCURSOR (SumatraPDF), GCL_HBRBACKGROUND (Firefox), GCL_HICON (Dev-C++), GCL_HICONSM (PeaZip) | **Dessin faux.** La classe garde son ancienne valeur : curseur, fond effacé et icône du titre ne changent pas (déduit). GCL_WNDPROC, pas vu ici, serait une fonction perdue | L'ancienne valeur, et GetClassLong rend la nouvelle. Une première icône rend 0 sans changer la dernière erreur, et la petite icône en est tirée |
| 3 | NtUserSystemParametersInfo 0x68, SPI_GETWHEELSCROLLLINES | Dev-C++, Notepad++, OpenOffice, SumatraPDF | l'application, par SystemParametersInfo | **Fonction manquante, à vérifier.** L'appel rend FALSE et n'écrit rien : la molette dépend de la valeur de repli de chaque programme, et ne défile pas si c'est 0 | TRUE, 3 lignes par défaut |
| 4 | NtUserCallTwoParam 0x62, SHOWOWNEDPOPUPS | Dev-C++, GIMP, KeePass, PeaZip, WinMerge | ShowOwnedPopups de `user32` | **Dessin faux, cas rare.** Les fenêtres possédées ne se cachent ni ne se remontrent à la demande. Mino le fait déjà quand la fenêtre est réduite (`win32k::winpos`) | TRUE, même sans fenêtre possédée. FALSE les cache, TRUE ne remontre que celles-là ; WM_SHOWWINDOW avec SW_PARENTCLOSING (1), puis SW_PARENTOPENING (3). Mauvais handle : FALSE, erreur 1400 |
| 5 | NtUserSystemParametersInfo 0x48, SPI_GETANIMATION | GIMP, KeePass, PeaZip, WinMerge | l'application, par SystemParametersInfo | **Rien de visible.** L'application ne sait pas si l'animation des fenêtres est active, et Mino n'en a pas | TRUE, `iMinAnimate` d'après le réglage. `cbSize` faux : FALSE |
| 6 | NtUserSelectPalette | Firefox, GIMP, OpenOffice, PeaZip | SelectPalette de `gdi32`, appelé par SetDIBits, lui-même par SIC_OverlayShortcutImage | **Rien** sur un écran de 32 bits : SetDIBits ignore le résultat. Un écran ou un bitmap de 8 bits à palette serait faux | L'ancienne palette (DEFAULT_PALETTE au départ) ; 0 pour une palette nulle, celle du DC restant |
| 7 | NtGdiGetDCforBitmap | Firefox, GIMP, OpenOffice, PeaZip, WinMerge | SetDIBits de `gdi32`, pour trouver le DC où le bitmap est choisi | **Rien** quand le bitmap n'est choisi nulle part : 0 est alors la bonne réponse, et `gdi32` prend un DC compatible. Choisi dans un DC, SetDIBits échouerait (déduit) | SetDIBits réussit même si le bitmap est choisi dans un autre DC |
| 8 | NtUserCallOneParam 0xFFFE000D, ENABLEPROCWNDGHSTING | GIMP, KeePass, PeaZip, WinMerge | DisableProcessWindowsGhosting de `user32` | **Rien.** Mino ne remplace pas une fenêtre qui ne répond plus par une fenêtre fantôme | rien à rendre, la dernière erreur inchangée |

Les rangs 1, 6 et 7 viennent d'un même endroit, la flèche des raccourcis : seul MaskBlt l'empêche.

Les trois premiers à faire, chacun dans sa tâche :

1. **`win32k` : MaskBlt avec un masque.** Critère : un scénario qui compare les pixels aux réponses de Windows 11, et la flèche
   visible sur un raccourci du bureau.
2. **`win32k` : SetClassLong** pour le curseur, le fond et les deux icônes, puis les autres index. Critère : GetClassLong rend la
   nouvelle valeur, l'ancienne est rendue, et la fenêtre s'en sert.
3. **`win32k` : les lectures de SystemParametersInfo**, SPI_GETWHEELSCROLLLINES d'abord, avec SPI_GETANIMATION dans la même
   tâche. À vérifier avant : si la molette défile dans Notepad++ et Dev-C++.

Mino a déjà la réponse utile pour les rangs 6 à 8. Un handler n'y ferait que retirer une ligne du journal, sauf pour les
palettes de 8 bits et un bitmap choisi dans un autre DC.

## La solidité sur ce que les deux font déjà

Les 35 runs comptés de chaque côté, sur les mêmes parcours, chacun parti d'un instantané neuf :

| | Mino | ReactOS |
|---|---|---|
| runs comptés | 35 | 35 |
| arrêts du noyau (STOP, ou débogueur noyau sur une assertion) | 0 | 1 (note 2) |
| systèmes figés pour une autre raison | 0 | 0 |
| programmes qui plantent | 0 | 0 |
| programmes qui se figent | 0 | 0 |
| programmes lents à se fermer (plus de 15 s après WM_CLOSE, terminés par le banc) | 13 | 13 |

## Bilan, sur ces chiffres seulement

- **La couverture.** Mino passe 35 runs sur 35, et ReactOS 30 sur 35. Les cinq échecs de ReactOS viennent de son noyau
  (KeePass, trois fois ; l'assertion, une fois) ou ont une origine pas établie (une lettre, une fois). Mino atteint
  pourtant plus de quarante services ou classes sans handler, et il lui manque `NUL`, GlobalMemoryStatusEx et SetCursorPos.
  Aucun n'a coûté un parcours : les applications du banc s'en passent.
- **La solidité.** Mino n'a aucun arrêt, aucun gel et aucun plantage sur 35 runs ; ReactOS a un arrêt du noyau, sous son
  entrée de débogage. Un seul événement sur 35 runs ne suffit pas à dire que Mino est meilleur : la différence n'est pas
  établie. Il faudrait des cycles d'endurance, à un puis à quatre processeurs, qui n'ont pas été faits.

## Refaire la mesure

Les scripts sont dans `E:\mino-vs-reactos`, hors du dépôt, et son `README.md` dit comment les reprendre à chaque jalon :

- `series.sh routes 1 3 APP…` lance les tours des parcours ;
- `rejudge.py` rejuge un tour avec les règles du moment ;
- `report.py --routes … --endurance …` fait les tableaux ;
- `endurance.sh PRÉFIXE CYCLES MINUTES APPS` lance des cycles d'endurance alternés, avec la vérification de l'hôte avant
  chaque cycle et l'arrêt par un fichier `STOP` ou si une autre machine démarre.

Pour quatre processeurs, il faut :

- l'entrée `ReactOS_MP_Debug` de `freeldr.ini` (`ntkrnlmp.exe` et `halmacpi.dll`), déjà ajoutée ;
- `mkvm.sh cpus NOM 4` ;
- de nouveaux instantanés.

Sous VirtualBox, Mino retire le dernier processeur s'il fige l'horloge ([vbox.md](vbox.md)) : il en reste trois.
