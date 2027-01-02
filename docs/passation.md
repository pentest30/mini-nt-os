# Notes de passation

- **L'écran d'un vrai PC ne se relit plus** (`claude/m9-ecran-rapide`, M9, `gopfb`, `hal`, `mm`, `win32k`, `ntoskrnl` ;
  [`compat/m9-ecran.md`](compat/m9-ecran.md)). Sur le Dell du mainteneur, une vidéo dans Firefox a figé tout le bureau. GDI
  dessinait directement dans la mémoire de la carte, pixel par pixel, et la relisait.
  - **Fait** : une image de l'écran en mémoire, dont seules les parties changées partent vers la carte ; le framebuffer projeté
    avec des écritures groupées (PAT).
  - **Vérifié** : `gop-screen` (nouveau, AMD et Intel), `vmsvga-2d`, `boot-splash`. **Pas sur le Dell** : que ce soit la cause du
    blocage n'est pas établi.
  - **Suite** : lire `gopfb: … written in N us` sur le Dell, par le journal du noyau sur la clé (à venir).
- **L'état d'une connexion s'ouvre, et l'horloge a ses icônes** (`claude/m9-etat-connexion`, M9, `minoinit`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#létat-dune-connexion-2027-01-02)). `stobject.dll` n'était pas enregistrée : pas
  d'icône pour le son ni pour la batterie, et un double-clic sur la connexion ne faisait rien.
  - **Vérifié** : `network-connections` ouvre « Status » ; rouge sans `stobject`. Les icônes vues à l'œil, dans QEMU.
  - **Reste** : l'icône de la batterie dit « inconnu », faute de NtPowerInformation ; une carte branchée après l'ouverture de la session n'a pas de « Status » (`netshell` ne fait sa liste qu'une
    fois).
  - **Après les PR 431 à 434**, dont elle contient les commits.
- **Les réglages de la carte réseau s'ouvrent** (`claude/m9-reglages-reseau`, M9, `mkhive`, `minoinit`, `ntoskrnl`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#les-réglages-de-la-carte-2027-01-02)). Demandé par le mainteneur après l'essai de
  la clé sur son Dell. Les propriétés de la connexion montraient une liste vide : `netcfgx` n'était pas enregistrée, et le
  composant TCP/IP n'était pas dans la ruche.
  - **Vérifié** : le scénario `network-settings` (AMD et Intel), qui passe par les vraies fenêtres ; rouge sur la version d'avant
    (« the list is empty »).
  - **Après les PR 431 et 432** : elle reprend `mkhive::setup` et `ntoskrnl::pnp`, et le bouton radio qui garde l'adresse à l'écran.
- **La barre d'outils du Gestionnaire de périphériques se peint** (`claude/m6-taille-nccreate`, M6, `win32k` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 70). Une fenêtre qui se donne sa taille pendant WM_NCCREATE gardait une zone
  cliente vide.
  - **Vérifié** : le scénario `size-in-nccreate` (AMD et Intel), rouge avant ; ses lignes attendues viennent de Windows 11.
- **Une boîte garde le bouton radio choisi à son ouverture** (`claude/m6-boutons-radio`, M6, `win32k` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 69). NtUserAlterWindowStyle manquait : une boîte ouverte avec un autre
  bouton radio que le premier revenait au premier. Vu dans les réglages de TCP/IP, qui perdaient l'adresse à l'écran.
  - **Vérifié** : le scénario `radio-buttons` (AMD et Intel) ; rouge sans le service.
- **Le Gestionnaire de périphériques montre le matériel** (`claude/pnp-liste-materiel`, M9, `ntoskrnl`, `io`, `hal`, `abi`,
  `mkhive`, `xtask` ; [`compat/m9-materiel.md`](compat/m9-materiel.md)). Demandé par le mainteneur après l'essai de la clé sur son
  Dell, où la liste était vide.
  - **Fait** : la liste des périphériques (`io_manager::devices`), que chaque pilote remplit et que le bus PCI complète ; un
    périphérique sans pilote porte le code 28 ; leurs classes, tirées des `.inf` de ReactOS ; l'état par NtPlugPlayControl.
  - **Vérifié** : `device-list` (nouveau) échoue sur le noyau d'avant (trois lignes sans groupe) et passe ici ; la vraie fenêtre, à
    l'œil, dans QEMU. Pas encore sur le Dell.
  - **Suite** : les réglages de la carte réseau ; l'arbre (« Devices by connection »), qui attend l'ADR-039 ; les changements
    annoncés à une fenêtre ouverte (NtGetPlugPlayEvent).
- **La fenêtre « Réseaux sans fil », avec des réseaux simulés** (`claude/m9-wifi-fenetre`, M9, `tests/native`, `xtask` ;
  [`compat/m9-wifi.md`](compat/m9-wifi.md), étape 5). D'après une maquette validée par le mainteneur.
  - **Fait** : `MINOWIFI.EXE` dans `system32`. Win+R, `minowifi /demo` la montre ; sans `/demo`, elle dit qu'il n'y a pas de carte.
  - **Vérifié** : `wifi-window` (nouveau), au clavier sur le bureau.
  - **Suite** : quand la carte émettra, lui donner une `struct station` qui parle au noyau, garder la clé, puis les accès (Panneau de
    configuration, « Connexions réseau », icône près de l'horloge, raccourci du bureau).
- **L'ADR-039, à décider** (`claude/adr-039-pilotes`, docs ; [`03-decisions.md`](03-decisions.md)). Le modèle des pilotes : le
  code s'est écarté de l'ADR-008 (ni table d'identifiants, ni IRP ; des démarrages écrits à la main dans `ntoskrnl`). Trois
  options : appliquer l'ADR-008, des contrats par classe et une table d'inscription (recommandée), ou rien avant le M10.
  - **À trancher par le mainteneur.** L'ADR-008 reste la règle jusque-là ; `02-architecture.md` et la feuille de route ne
    changent qu'avec la décision.
- **Internet par un téléphone** (`claude/usb-reseau`, M9, `xhci`, `usbnet`, `net`, `ntoskrnl`, `xtask` ;
  [`compat/m9-telephone.md`](compat/m9-telephone.md)). Un Android qui partage son Internet par USB devient la carte réseau : le PC
  du mainteneur n'a pas de prise réseau, et sa carte Wi-Fi n'émet rien encore.
  - **Fait** : les transferts en gros de xHCI, le protocole RNDIS (écrit d'après la documentation publiée), une carte qui arrive
    et repart sous la pile (`net::Stack::plug`, `unplug`), une seule à la fois.
  - **Vérifié** : `usb-network` et `usb-network-boot` (nouveaux, le `usb-net` de QEMU) ; les tests hôte ; à la main, Firefox sur
    le vrai Internet. **Pas encore avec un vrai téléphone.**
  - **Suite** : l'essai avec le téléphone du mainteneur ; CDC-NCM s'il ne parle pas RNDIS. Le Wi-Fi pourra prendre la même
    place dans la pile, et les transferts en gros serviront au stockage USB.
- **La radio de la RTL8852BE, en réception** (`claude/m9-wifi-radio`, M9, `rtw8852be`, `ntoskrnl` ;
  [`compat/m9-wifi.md`](compat/m9-wifi.md), étape 3, ADR-038 proposée). La carte n'émet rien encore.
  - **Fait** : la MAC, la bande de base et la radio réglées, les canaux 1 à 13 (2,4 GHz, 20 MHz), l'anneau de réception ;
    `ntoskrnl::wifi` écoute 4 s au démarrage et écrit les réseaux voisins dans `C:\WIFI.TXT`.
  - **Vérifié** : chaque écriture est celle de `rtw89` contre la même carte en mémoire, pour cinq cartes ; la réception contre
    la fausse carte. **Jamais la vraie** : aucune machine virtuelle ne l'a.
  - **Suite** : l'essai sur le PC ; puis émettre (calibrages `IQK`, `TSSI`, `DPK`, puissance, files d'envoi), rejoindre un réseau,
    `net::Link`. Il faudra alors une vraie source de hasard pour la station, et des pauses qui rendent le processeur.
- **Le protocole Wi-Fi** (`claude/m9-wifi-protocole`, M9, `wlan` ; [`compat/m9-wifi.md`](compat/m9-wifi.md), étape 2, ADR-038
  proposée). Une autre session a la clé USB et le réseau par le téléphone.
  - **Fait** : `libs/wlan`, la station d'un réseau ouvert ou WPA2, avec son chiffrement.
  - **Vérifié** : les exemples des normes, et un faux point d'accès. Jamais un vrai.
- **Le chargeur prend un disque RAM de 512 Mio** (`claude/disque-ram-applications`, le chargeur, `abi`, `xtask` ;
  `abi::RAMDISK_MAX_BYTES`). Mino ne lit pas encore une clé USB une fois démarré : sur un vrai PC, tout ce qu'une clé apporte doit
  tenir dans son disque RAM. À 128 Mio, le bureau y tenait, pas Firefox ni d'autres programmes.
  - **Fait** : 512 Mio, parce que le PC d'essai n'a que 1 484 Mio de mémoire sous 4 Gio, tout ce dont Mino se sert, et que le
    disque RAM la garde. Un scénario prend au plus la moitié de sa mémoire (`qemu::ramdisk_max_bytes`), donc 128 Mio comme avant.
  - **Vérifié** le 2027-01-01 : `larger-ramdisk` (nouveau : 512 Mio environ, 1 536 Mio de mémoire) et `large-ramdisk` ; à la
    main sous QEMU, une clé de 449 Mio avec huit programmes installés, chacun ouvert, à côté d'un disque NVMe resté intact.
  - **Suite** : le stockage USB (les transferts *bulk* de xHCI), pour lire la clé et garder ce qu'on y écrit.
- **Le pilote Wi-Fi de la RTL8852BE, étape 1** (`claude/m9-wifi-rtl8852be`, M9, `rtw8852be`, `ntoskrnl`, `xtask` ;
  [`compat/m9-wifi.md`](compat/m9-wifi.md), ADR-038 proposée). Le PC du mainteneur n'a que cette carte pour aller sur Internet.
  - **Fait** : au démarrage, un thread allume la carte, y démarre son firmware, lit son adresse et l'éteint. Le résultat est
    dans `C:\WIFI.TXT`. `cargo xtask fetch-wifi` prend le firmware, `cargo xtask image` le met sur le disque.
  - **Vérifié** : les tests hôte, contre une fausse carte. **Pas encore essayé sur la vraie carte.**
  - **Suite** : l'essai sur le PC ; puis la radio et la liste des réseaux, WPA2, et la pile réseau. Pas encore d'Internet.
- **Le triage des services sans handler** (`claude/triage-services-sans-handler`, M9, docs ;
  [`compat/mino-vs-reactos.md`](compat/mino-vs-reactos.md#le-triage-des-services-sans-handler-les-plus-fréquents)). Les huit plus
  fréquents de la comparaison avec ReactOS, rangés par ce que perd l'utilisateur. Rien n'est implémenté.
  - **Les trois premiers à faire**, chacun dans sa tâche : MaskBlt avec un masque (la flèche des raccourcis), SetClassLong,
    puis SPI_GETWHEELSCROLLLINES avec SPI_GETANIMATION.
  - **Sans effet visible** : NtUserSelectPalette, NtGdiGetDCforBitmap, DisableProcessWindowsGhosting.
- **Un programme sait combien il y a de mémoire : GlobalMemoryStatusEx** (`claude/etat-memoire-global`, M7, `mm`, `ps`,
  `ntoskrnl`, `abi` ; [`compat/memoire.md`](compat/memoire.md)). Deuxième des écarts trouvés par la comparaison avec ReactOS :
  l'appel échouait avec l'erreur 24.
  - **La cause** : ProcessQuotaLimits attendait 28 octets, QUOTA_LIMITS en a 32.
  - **Fait** : `mm::commit` compte le commit du système et la mémoire de chaque processus ; ProcessQuotaLimits,
    ProcessVmCounters et le commit de SystemPerformanceInformation rendent ces valeurs.
  - **Vérifié** le 2027-01-01 : `memory-status` (nouveau) échoue sur le noyau d'avant et passe ici ; les tests hôte de `mm`.
  - **Pas fait** : un commit qui dépasse la mémoire n'est pas refusé ; les approximations sont dans `memoire.md`.
- **Un programme peut placer le curseur : SetCursorPos** (`claude/win32k-set-cursor-pos`, M6, `win32k`, `ntoskrnl`, `abi` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 68). Troisième des écarts trouvés par la comparaison avec ReactOS.
  - **Fait** : la routine 0x6F de NtUserCallTwoParam (`win32k::mouse::move_cursor`), avec les réponses de Windows 11 : point ramené
    à l'écran, WM_MOUSEMOVE à la fenêtre, refus hors du bureau d'entrée.
  - **Vérifié** le 2027-01-01 : `set-cursor-pos` (nouveau) échoue sur le noyau d'avant et passe ici.
  - **Pas fait** : ClipCursor, qui n'a pas de handler. Le point n'est donc borné qu'à l'écran.
- **`>nul` marche : le périphérique `NUL`** (`claude/io-peripherique-nul`, M5, `io`, `ntoskrnl`, `abi` ;
  [`compat/m5-console.md`](compat/m5-console.md), étape 9). Premier des trois écarts trouvés par la comparaison avec ReactOS :
  `cmd.exe` refusait toute redirection vers `nul`, et un fichier de commandes qui en contient échouait.
  - **Fait** : `\Device\Null` (`io::null`), avec les réponses de Windows 11. Un pilote d'Io peut maintenant servir les lectures,
    les écritures, les verrous et les informations de ses fichiers.
  - **À savoir** : le lien `\??\NUL` vient de `smss`, qui le crée d'après la ruche SYSTEM. Le créer aussi dans le noyau ferait
    échouer `smss` avant `PIPE` et `PRN`.
  - **Vérifié** le 2027-01-01 : `null-device` (nouveau) échoue sur le noyau d'avant et passe ici ; les tests hôte d'`io`.
- **Le chargeur ne s'arrête plus quand le firmware refuse un texte** (`claude/loader-console`, le chargeur, `xtask` ;
  [`compat/vbox.md`](compat/vbox.md#corrigé--le-chargeur-sarrêtait-quand-le-firmware-refuse-un-texte)). Vu le 2027-01-01 dans
  VirtualBox, un démarrage sur trente environ : Mino restait sur le logo, son journal fini par une panique de la crate `uefi`.
  - **La cause** : la feature par défaut `panic-on-logger-errors` de cette crate fait d'une ligne perdue un arrêt.
  - **Fait** : le chargeur se construit sans elle ; `cargo xtask lint` refuse un chargeur qui l'a.
  - **Vérifié** sous QEMU avec une console rendue fautive pour l'essai : l'ancien chargeur s'arrête, le nouveau démarre le noyau.
  - **À savoir** : un système déjà installé garde son ancien chargeur (`EFI\BOOT\BOOTX64.EFI` de l'ESP) jusqu'à ce qu'on le remplace.
- **Mino face à ReactOS 0.4.16, sous le même mode utilisateur** (`claude/mino-vs-reactos-850750`, M9, docs ;
  [`compat/mino-vs-reactos.md`](compat/mino-vs-reactos.md)). Le mainteneur a demandé de mesurer d'abord la valeur du
  noyau de Mino face à celui de ReactOS.
  - **Fait** le 2026-12-31 : deux machines VirtualBox identiques sur le même hôte, et trois tours des douze parcours de
    chaque côté (les dix du banc et les deux Firefox). Mino passe 35 runs sur 35, et ReactOS 30 sur 35. ReactOS a une
    assertion de son noyau, qui l'arrête dans son débogueur pendant l'installeur d'OpenOffice ; Mino n'a ni arrêt, ni gel,
    ni plantage.
  - **Pas fait** : l'endurance et la mesure à quatre processeurs. Le mainteneur a trouvé la mesure trop longue. Un seul
    arrêt sur 35 runs ne dit pas que Mino est meilleur. Les scripts sont prêts, dans `E:\mino-vs-reactos`.
  - **Écarts de Mino trouvés en route**, chacun une tâche à part :
    - GlobalMemoryStatusEx rendait l'erreur 24 (corrigé depuis, ci-dessus) ;
    - le périphérique `NUL` : `>nul` échouait dans `cmd` (corrigé depuis, ci-dessus) ;
    - SetCursorPos était refusé (NtUserCallTwoParam 0x6F ; corrigé depuis, ci-dessus) ;
    - plus de quarante services ou classes sans handler, listés dans le document.
- **Un jeu qui dessine par petits morceaux n'attend plus la carte à chaque dessin** (`claude/icd-tampon-entier`, M8, l'ICD, `xtask`,
  `tests/native` ; [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#les-petits-dessins-et-deux-corrections-du-pilote)). Vu par le
  mainteneur le 2026-12-31 : une démo de jeu de course affichait une image par seconde.
  - **La cause**, dans le pilote `svga` de Mesa, réglé pour VMware : VirtualBox attend sa carte à chaque mise à jour partielle d'un
    tampon, que Mesa fait partielle en arrondissant sa taille ; et Mesa rendait ses tampons libres au bout de 0,1 s.
  - **Fait** : deux modifications de plus dans `icd::svga::PATCHES`. Un petit dessin passe de 470 à 107 µs.
  - **Vérifié** le 2026-12-31 dans VirtualBox : `D3D3.EXE`, qui mesure ces dessins et échoue avec l'ancien pilote ; la démo, de ses
    menus à la course, qui passe de 4 à 7 images par seconde à 15 à 18.
  - **Suite** : sans le second thread de wined3d (`csmt`), la même course va à 21 à 23 images par seconde sur un processeur. En faire
    le réglage de Mino sur une machine à un processeur reste à décider, une fois mesuré à plusieurs.
  - **À faire sur chaque PC qui a l'ICD** : `cargo xtask icd-build` (44 minutes ici), sinon les scénarios `requires = icd` sont sautés.
- **`app-gimp` échoue sur `main`, cause inconnue** (M7, à faire). Vu le 2026-12-31 : GIMP s'installe, s'ouvre, fait tout son
  parcours, mais sa boîte à outils (« Toolbox ») n'est pas encore là quand le banc relève les fenêtres, 10 s après la fenêtre
  principale. Une fois, elle ne l'était pas 25 s après.
  - **Mesuré** : quatre échecs sur quatre, dont un sur `d1ba6ce6`, avant NtRaiseHardError. La fenêtre principale paraît après 285 à
    560 s. Le 2026-12-26, tout le scénario prenait 243 s et passait. Fermé à ce moment, GIMP finit parfois en `c0000005`,
    à la même adresse avant et après NtRaiseHardError.
  - **La charge du PC** ne suffit pas à l'expliquer : le 2026-11-22, GIMP mettait 440 à 560 s et montrait sa boîte à outils.
  - **Suite** : chercher la PR en cause entre `c4cac06a` (le 2026-12-26) et `d1ba6ce6`.
- **`cd-rom` et `cd-rom-sata` repassent** (`claude/cd1-sans-boite`, M9, `tests/native/cd1.c`). Ils échouaient sur `main` depuis la
  boîte de message d'XP (NtRaiseHardError) : le programme lancé de l'ancien disque finit par une exception, comme prévu, et sa boîte
  attendait une réponse que personne ne donne dans ce test.
  - **Fait** : le programme du CD part sans boîte (`app_no_error_boxes`), comme ceux des bancs. Le noyau n'est pas en cause.
  - **Vérifié** le 2026-12-31 : les deux scénarios, AMD et Intel.
- **`installer-finish` repasse : la cible des scénarios ne débordera plus** (`claude/installeur-disque-cible`, M4, `xtask` ;
  [`compat/io-install.md`](compat/io-install.md#la-cible-des-scénarios-suit-la-limite-du-disque-ram-2026-12-31)). Le scénario échouait
  sur `main` depuis la PR 408 : le disque RAM, 2,8 Mio plus grand, va deux fois sur la cible (dans l'ESP, puis déballé), qui n'avait
  que 128 Mio.
  - **Fait** : la cible (`disk = target`) a 288 Mio, une seule constante (`xtask::partition::SETUP_TARGET_BYTES`) tirée du plus
    grand disque RAM que prend le chargeur ; un test hôte fait le compte.
  - **Vérifié** le 2026-12-31 : `installer-finish`, `installer-ui`, `installer-prepare` et `installed-boot` (AMD et Intel).
  - **Suite** : l'installateur ne vérifie pas que le disque tient tous les fichiers avant de le formater.
- **Mino a son propre thème, « Sillage »** (`claude/theme-sillage`, M6, `tools/mktheme`, `pe`, `xtask` ;
  [`compat/m6-affichage.md`](compat/m6-affichage.md#sillage-le-thème-de-mino)). Bleu nuit, avec l'arc de lumière du logo en haut
  de la fenêtre active et de la barre des tâches. Le mainteneur en a validé la maquette le 2026-12-31.
  - **Fait** : `tools/mktheme` dessine chaque image par du code et fait le `.msstyles` ; `xtask` le met sur les disques du bureau,
    à côté des quatre thèmes de ReactOS. Rien n'est repris d'un thème existant ni d'une police.
  - **Vérifié** le 2026-12-31 : `desktop-sillage` (nouveau, AMD et Intel) et `desktop-theme` ; les tests hôte de `mktheme` et de
    `pe` ; à la main, les fenêtres, les contrôles et le menu Démarrer, puis Lautus et le style classique dans la même session.
  - **À savoir** : il n'est pas choisi d'office. Le mot « Start » est dans l'image du bouton : une traduction ne le changera pas.
  - **À diagnostiquer** : le Bloc-notes agrandi garde son coin au lieu d'aller en haut à gauche, avec ou sans thème ; un dossier
    s'agrandit bien. Une piste : le Bloc-notes donne sa propre place comme place agrandie (`ptMaxPosition`).
  - **À diagnostiquer aussi** : une fois, deux minutes après « Apply », le bouton du panneau, pourtant actif, était dessiné
    comme inactif dans la barre des tâches.
  - **Suite** : le choisir par défaut, si le mainteneur le veut, dans sa propre PR. Une douzaine de scénarios du bureau lisent des
    couleurs à l'écran et seraient à revoir.
- **Un programme n'arrête plus le système avec un polygone** (`claude/unruffled-mccarthy-555fcf`, M6, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 67). GDI tient un dessin plein et une région comme une liste de
  rectangles, et un programme en choisissait le nombre sans limite : 2 048 points en faisaient 33 millions.
  - **Montré d'abord** : quatorze appels, chacun seul dans son démarrage, arrêtent le noyau d'avant (CreatePolygonRgn, Polygon,
    Ellipse, PolyBezier, CombineRgn, ExtSelectClipRgn, GetRegionData, et sept façons de garder des régions de 1 Mio).
  - **Fait** : les dessins se font par suites, sans changer un pixel ; une région faite par CreatePolygonRgn, CombineRgn ou
    ExtCreateRegion a 65 536 rectangles au plus ; ce qu'un programme garde demande qu'il reste 8 Mio. Au-delà, l'appel échoue (`ERROR_NOT_ENOUGH_MEMORY`).
  - **Vérifié** le 2026-12-31 : `polygon-big` (nouveau), `polygons`, `bitmap`, `bitmap-big`, `save-restore-dc` et `window-region` (AMD,
    Intel) ; les 605 tests hôte de `win32k`.
  - **Reste à corriger** : GetDC répété sur une fenêtre à très grande région, et une trentaine de fenêtres à très grande région à
    repeindre, arrêtent encore le système (`win32k::dce`, `win32k::paint` ; montré à la main).
  - **Pas fait** : combiner deux très grandes régions reste long (chaque rectangle de l'une comparé à tous ceux de l'autre), et
    win32k est tenu pendant ce temps.
- **Un programme qui s'arrête sur une exception montre la boîte de message d'XP** (PR 410, M9, `ex`, `lpc`,
  `ntoskrnl`, `win32k`, `abi`, `ps`, `xtask` ; [`compat/m9-erreurs-graves.md`](compat/m9-erreurs-graves.md)). Vu par le mainteneur le
  2026-12-31 : une démo de jeu disparaissait sans un mot.
  - **Fait** : NtRaiseHardError. Le noyau envoie l'erreur à `csrss`, dont `winsrv` montre la boîte ; le programme attend, et finit
    avec son exception une fois qu'on a répondu. Les paramètres d'un programme hostile sont refusés.
  - **Corrigé d'avance**, deux défauts de ReactOS par où un programme arrêtait le système : un thread que `csrss` ne connaît pas (il
    n'a pas de boîte) et une chaîne de `0xFFFE` octets, qui écrasait le tas de `csrss` (refusée).
  - **Corrigé aussi**, dans win32k : une fenêtre perdait le clavier quand son thread reprenait le premier plan sans avoir lu qu'il
    l'avait perdu. La deuxième boîte n'était pas devant ([`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 43).
  - **Un jeu en plein écran** cachait sa boîte sous sa fenêtre, et semblait figé. Les boîtes que `csrss` montre pour le système passent
    maintenant devant tout. L'écran ne revient au mode du bureau qu'une fois la réponse donnée.
  - **Les bancs** (`app-*`, `rostests`, *Ghost Recon*, Quake) lancent leurs programmes sans boîte (`app_no_error_boxes`) : personne ne la
    fermerait.
  - **Vérifié** le 2026-12-31, avant la fusion : `hard-error`, `full-screen-end`, `async-activate`, `shell-hooks`, `smss`,
    `session-shutdown` et `thread-kill` sur AMD et Intel ; `hard-error-stop`, `critical-process`, `critical-thread`, `logon`,
    `rostests`, `rostests-kernel32`, `app-7zip`, `app-keepass` et `app-notepadpp` sur AMD. `hard-error` échoue sans le service, et son
    étape du jeu sans la correction de win32k ; `hard-error-stop` n'a pas été vu en échec.
  - **Vérifié** ensuite sur `main` : `hard-error`, `logon`, et huit des neuf autres bancs d'applications (sauf `app-gimp`, ci-dessus),
    sans une boîte. La CI de `cd450d98` : 109 travaux sur 110.
  - **Cassé par cette PR**, puis réparé par la PR 414 : `cd-rom` et `cd-rom-sata`, dont un programme meurt exprès. Un scénario où un
    programme finit sur une exception doit appeler `app_no_error_boxes`, ou répondre à la boîte.
  - **Pas fait** : les services de débogage (« Cancel » lance `drwtsn32`, qui abandonne) ; un programme qui allonge sa chaîne
    après le contrôle du noyau peut encore écraser le tas de `csrss` ; la boîte `MB_SYSTEMMODAL` d'un programme ordinaire reste sous une
    fenêtre au-dessus de tout ; la boîte d'un programme terminé reste jusqu'à la réponse. Les bancs de *Ghost Recon* et de Quake sont
    seulement compilés.
- **L'installeur d'un jeu trouve DirectX 9.0c** (`claude/minoinit-directx`, M8, `minoinit`, `xtask` ;
  [`compat/applications.md`](compat/applications.md#la-version-de-directx--linstalleur-dun-jeu-le-2026-12-31)). Vu par le
  mainteneur le 2026-12-31 : l'installeur refusait, « this game requires DirectX 9.0c or higher », alors que Direct3D 9 marche.
  - **La cause** : il demande la version à DxDiag, un composant que l'installation de Mino n'enregistrait pas.
  - **Fait** : `minoinit` enregistre les serveurs COM de DirectX, comme l'installation de ReactOS.
  - **Vérifié** le 2026-12-31 : `dxdiag` (AMD, Intel), `dxdiag-version` (avec l'ICD), `app-7zip` (tous les fichiers de ReactOS) ; à la
    main, le même installeur passe son contrôle sur une copie de la machine du mainteneur.
  - **À savoir** : un Mino déjà installé garde son registre. Il lui faut une fois
    `cmd /c for %i in (dxdiagn devenum quartz wbem\wbemprox ddraw dsound) do regsvr32 /s %i.dll`.
  - **Suite** : NtGdiDdDDICreateDCFromMemory. DxDiag plante sans l'ICD Mesa, quand il libère un objet DirectDraw.
  - **Pas fait** : les autres serveurs d'OleControlDlls que `minoinit` n'enregistre pas (`jscript`, `msxml3`, `mshtml`…).
- **Un jeu qui meurt en plein écran rend l'écran** (`claude/quirky-roentgen-9574a8`, M6, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 44). Vu le 2026-12-31 : une démo passait l'écran en 640×480 puis
  mourait d'une exception. Le bureau restait en 640×480, la barre des tâches hors de l'écran, jusqu'au redémarrage.
  - **Fait** : Mino retient le processus qui a pris l'écran (CDS_FULLSCREEN). À sa fin, normale ou non, l'écran revient au
    mode du bureau, et chaque fenêtre l'apprend. Un mode choisi depuis par un autre programme reste.
  - **Vérifié** le 2026-12-31 : `full-screen-end` échoue sur le noyau d'avant et passe avec la correction, AMD et Intel, comme
    `display-mode`, `display-panel` et `destroy` ; onze mutations ; les tests unitaires de `win32k`. Un essai à part, depuis le
    bureau d'`explorer` : un programme meurt en plein écran, la barre des tâches revient en bas.
  - **Pas mesuré** : ce que fait Windows 11, dont l'essai aurait changé l'écran du mainteneur ; ReactOS sert de modèle.
  - **Pas fait** : ChangeDisplaySettings(NULL), qui rend l'écran, échoue quand le registre n'a pas de mode : un jeu qui quitte
    ainsi le plein écran sans finir reste en 640×480.
- **Un programme peut mettre son icône près de l'horloge** (`claude/gracious-swirles-6072fb`, M9, `win32k`, `ntoskrnl`, `abi` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 66). Shell_NotifyIcon échouait : ses données vont à `explorer` par
  WM_COPYDATA, que Mino ne passait pas d'un processus à l'autre.
  - **Fait** : WM_COPYDATA vers tout autre thread, 64 Mio au plus.
  - **Vérifié** le 2026-12-31 : `copy-data` et `tray-icon` (nouveaux, AMD et Intel), qui échouent sur le noyau d'avant ; le premier
    passe aussi sur Windows 11.
  - **Pas fait** : les autres messages à pointeur entre processus (WM_SETTEXT, WM_GETTEXT), HWND_BROADCAST envoyé par un
    programme, et SetCursorPos (fait depuis, ci-dessus).
- **Le scénario `logon` suit le nouveau bouton Démarrer** (`claude/logon-bouton-demarrer`, M6, tests ;
  [`compat/m6-affichage.md`](compat/m6-affichage.md#les-thèmes-visuels)). Il échouait dans la CI de `main` depuis les thèmes
  visuels (PR 399).
  - **La cause** : `comctl32` version 6, venu avec les thèmes, donne au bouton son logo et sa taille idéale ; il est plus étroit
    qu'avant. Mino le dessine bien : sa largeur et son logo sont ceux que donnent la source et l'image de ReactOS.
  - **Vérifié** le 2026-12-31 (AMD) : `logon` échoue sur `main` et passe avec les nouveaux pixels, dont deux du logo ;
    `folder-apps`, que la CI ne fait pas, passe sans changement.
- **« Afficher le Bureau » laisse la barre des tâches en place** (`claude/win32k-findwindow`, M9, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 65). Vu par le mainteneur le 2026-12-30 : un clic au bout de la barre la
  réduisait à une petite barre de titre, et un second clic ne ramenait rien.
  - **La cause** : `explorer` cherche sa barre et son bureau par FindWindow, que Mino n'avait pas.
  - **Fait** : FindWindow et FindWindowEx, aux réponses de Windows 11.
  - **Vérifié** le 2026-12-31 : `find-window` et `show-desktop`, qui échouent sur le noyau d'avant ; le premier passe aussi sur
    Windows 11.
- **Une démo de jeu ne fige plus Mino** (`claude/ex-minuteurs`, M9, `ex`, `ke`, `ntoskrnl`, `abi` ;
  [`compat/m8-timers.md`](compat/m8-timers.md#les-minuteurs-quon-attend-m9-le-2026-12-31)). Vu par le mainteneur le 2026-12-31. Le jeu
  se rythme avec un minuteur que Mino n'avait pas : son thread, de priorité élevée, tournait sans attendre et prenait tout le
  processeur.
  - **Fait** : les minuteurs qu'on attend, CreateWaitableTimer, OpenWaitableTimer, SetWaitableTimer, CancelWaitableTimer, et
    NtQueryTimer.
  - **Vérifié** le 2026-12-31 : `waitable-timer` échoue sur le noyau d'avant, où la boucle du jeu fait 18 691 tours en 300 ms au
    lieu de 30 ; les tests unitaires de `ex` et de `ke`.
  - **Pas fait** : la routine que SetWaitableTimer appellerait à l'échéance ; en demander une échoue, et le journal le dit.
- **Les quatre thèmes visuels de ReactOS marchent** (`claude/themes-visuels`, M6, `win32k`, `ntoskrnl`, `abi`, `xtask` ;
  [`compat/m6-affichage.md`](compat/m6-affichage.md#les-thèmes-visuels) et [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 64). On choisit Lautus, Lunar, Mizu ou Modern dans le panneau Affichage : les titres, les boutons et la barre des tâches
  changent aussitôt, et le thème est là après un redémarrage.
  - **Fait** : le crochet d'API de USER, par lequel `uxtheme` dessine dans chaque programme ; TrackMouseEvent, UnregisterClass,
    GetDIBColorTable, ExcludeClipRect, les pinceaux de tout bitmap.
  - **Décidé** : [ADR-037](03-decisions.md#adr-037--thèmes-visuels--le-crochet-duxtheme-est-enregistré-par-une-dll-de-mino-que-winlogon-charge-au-démarrage),
    acceptée par le mainteneur le 2026-12-30. Une petite DLL de Mino, `MINOTHEM.DLL`, enregistre `uxtheme` à la place du
    service Themes, que le `user32` de ReactOS refuse sous la version d'XP. Aucun binaire de ReactOS n'est modifié.
  - **Vérifié** le 2026-12-30 : `visual-styles`, `track-mouse`, `desktop-theme` (nouveaux), `bitmap`,
    `class-null-instance`, `desktop-appearance`, `callwndproc`, `caption`, `cbt-hook`, `close-button` et `cursor` (Intel, WHPX) ;
    les tests hôte de `win32k`, `abi` et `xtask` ; à la main, les quatre thèmes l'un après l'autre dans une même session, le
    menu Démarrer, l'explorateur, le Bloc-notes, puis le retour au classique.
  - **À savoir** : `uxtheme` entre maintenant dans chaque programme de la session, thème choisi ou non. Un programme figé
    bloque « Apply » quand on change de thème (un défaut de ReactOS, décrit dans `m6-affichage.md`).
  - **Pas fait** : une console garde son cadre classique, comme dans ReactOS ; les effets des menus (fondu, ombres).
- **Une fenêtre peut ne plus être un rectangle** (`claude/fenetres-decoupees`, M6, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 63). C'est la première moitié des thèmes visuels, qui arrondissent
  les coins des titres.
  - **Fait** : SetWindowRgn avec une région, GetWindowRgn, ExtCreateRegion. Dans un coin découpé, on voit la fenêtre de
    derrière, et le clic lui va.
  - **Vérifié** le 2026-12-30 : `window-region` (nouveau) et `defer-window-pos` (AMD, Intel) ; `gui`, `layered-window`,
    `minmax`, `scrollex`, `destroy`, `shell-hooks`, `window-menu` et `desktop-appearance` (Intel, WHPX) ; les tests hôte de `win32k`.
  - **Pas fait** : CreateEllipticRgn, CreateRoundRectRgn, PtInRegion, EqualRgn.
- **Un lecteur de CD SATA** (`claude/m9-cd-sata`, M9, `drivers/storage/ahci`, `ntoskrnl`, `xtask` ;
  [`compat/m9-cd.md`](compat/m9-cd.md)), celui de la plupart des PC et des machines virtuelles d'aujourd'hui. Mino le laissait.
  - **Fait** : `ahci::cd::CdDrive`, la commande PACKET derrière un contrôleur AHCI, les secteurs en DMA. La lettre, le changement de
    disque et les réponses sont ceux d'un lecteur IDE. Clé `cd = ahci` d'un scénario.
  - **Aussi** : le pilote sépare ce qui est commun à un disque et à un lecteur (`ahci::engine`). Un disque muet reste abandonné ;
    un lecteur, que Mino ne fait que lire, est repris si son port s'est arrêté.
  - **Corrigé, pour un lecteur IDE aussi** : un disque changé pendant qu'un échange avec le lecteur échouait pouvait être lu
    comme l'ancien. Tout échange raté fait maintenant vérifier le disque (`io::optical`), et toute réinitialisation du lecteur
    aussi, celle que demande le disque dur du même canal IDE comprise (`Sense::RESET`).
  - **Vérifié** le 2026-12-30 : `cd-rom-sata`, `cd-rom`, `ahci-system` (AMD, Intel), `foreign-disk-ahci` (AMD) ; à la main dans
    VirtualBox, à un et à quatre processeurs, `C:` et le lecteur sur le même contrôleur.
  - **Pas vérifié** : un vrai lecteur, dont le moteur peut mettre des secondes à répondre.
  - **Ensuite** : les concentrateurs USB ; et le premier critère du M9, deux vrais PC.
- **Un programme n'arrête plus le système avec un grand bitmap** (`claude/amazing-archimedes-76216d`, M6, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 62). GDI décodait tout le bitmap dans la mémoire du noyau à chaque
  appel, même pour un pixel.
  - **Fait** : GDI dessine et lit par tuiles, sur la seule partie touchée ; GetDIBits ne lit que les lignes demandées ;
    StretchBlt et AlphaBlend, que ce qui est sur le bitmap ; ce qui doit tenir d'un bloc échoue proprement
    (`gdi::tiles`).
  - **Vérifié** le 2026-12-30 : `bitmap-big` (nouveau) arrête le noyau d'avant dès l'étape 2, et passe avec la correction,
    comme `bitmap`, `bitmap-16`, `bitmap-24`, `cursor`, `icons` et `text`, sur AMD et Intel ; les 555 tests hôte de `win32k`.
  - **Pas fait** : un programme qui épuise la mémoire autrement (VirtualAlloc, des milliers d'objets) peut encore arrêter le
    système. Remplir un bitmap de 8 bits reste lent (9 s sous TCG pour 1024 × 1024, comme avant) : chaque pixel cherche sa
    couleur dans la table, et une tuile garde `DISPATCH_LEVEL` 140 ms environ.
- **Un programme figé ne bloque plus « Apply » du panneau Affichage** (`claude/panneau-affichage-suite`, M6, `win32k`,
  `ntoskrnl` ; [`compat/m6-affichage.md`](compat/m6-affichage.md#les-couleurs-les-tailles-et-les-polices)). Deux remarques de
  la revue de la PR 389, traitées après sa fusion.
  - **Fait** : la fenêtre d'un autre thread refait son cadre elle-même, quand il lit sa file, et se repeint. Un premier effet
    enregistré ne coupe plus les autres à la session suivante. « Font size » dit « Normal » (`themeui.dll` sur le disque).
  - **Vérifié** le 2026-12-30 (Intel, WHPX) : `system-colors`, avec un thread qui ne lit plus ses messages,
    `desktop-appearance`, `desktop-wallpaper` et `desktop-screensaver`. À la main, l'image de fond, les couleurs, la taille des
    titres et l'écran de veille changés ensemble sont tous là après un redémarrage.
  - **À savoir** : une image de fond demande 6 Mio libres sur `C:`, et le panneau ne dit rien quand ils manquent. Une image de
    `cargo xtask image` sans `--apps` n'en a que 4.
- **L'aperçu du panneau Affichage est complet** (`claude/apercu-apparence`, M6, `win32k`, `ntoskrnl`, `abi` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 62). L'onglet Appearance montrait ses fenêtres sans dégradé ni
  bords, et l'écran de veille « Circles » restait noir.
  - **Fait** : GradientFill (des rectangles), le stylo `DC_PEN` et sa couleur, Ellipse.
  - **Vérifié** le 2026-12-30 (Intel, WHPX) : `polygons`, qui relit les pixels de chaque dessin.
  - **Pas fait** : les triangles de GradientFill, Arc, Pie, Chord, RoundRect, `DC_BRUSH`.
- **Ctrl+C et Ctrl+V marchent dans un champ de saisie ordinaire** (`claude/funny-villani-0dd8cb`, M9, `win32k` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 61). Ctrl+C, V, X et Z n'y faisaient rien, dans « Create New
  Task » par exemple.
  - **Fait** : Ctrl et une lettre donnent leur caractère de contrôle (WM_CHAR 1 à 0x1A) quand la disposition n'en a pas, comme
    chez ReactOS ; `xtask` passe à `mkfat` les fichiers du disque RAM par une liste, trop longue pour une ligne de commande de
    Windows dans un worktree au nom long.
  - **Vérifié** le 2026-12-30 : `edit-keys` (nouveau, échoue sur le noyau d'avant), `keyboard`, `hotkey`, `cmd`, `console`,
    `notepad-clipboard` (AMD, Intel), et les tests hôte de `win32k`.
  - **À savoir** : le contrôle Edit de ReactOS n'a pas de Ctrl+A.
  - **Pas fait** : NtUserMapVirtualKeyEx et NtUserVkKeyScanEx.
- **L'écran de veille vient tout seul** (`claude/ecran-de-veille`, M6, `win32k`, `ntoskrnl`, `xtask`, `abi` ;
  [`compat/m6-affichage.md`](compat/m6-affichage.md#lécran-de-veille)). Le panneau Affichage le proposait, sans effet.
  - **Fait** : la liste, l'aperçu dans le panneau et en grand, le délai. Le délai passé sans touche ni souris, `winlogon`
    lance le programme choisi ; une touche le finit. Le choix revient après un redémarrage. Six économiseurs de ReactOS
    sont sur le disque.
  - **Vérifié** le 2026-12-30 (Intel, WHPX) : `screen-saver` et `desktop-screensaver` (le vrai panneau, au clavier, puis
    une coupure de courant après laquelle plus rien n'est tapé) ; à la main, l'aperçu en petit et en grand.
  - **À savoir** : `winlogon` lit toujours « éteint ». Il a son propre décompte, et lancerait un second écran de veille.
  - **Pas fait** : le mot de passe au retour, que le `msgina` de ReactOS ne demande jamais.

- **Un PC chargé n'arrête plus le démarrage sur l'auto-test du quantum** (`claude/dreamy-euclid-342b73`, M9, `ke`, `ntoskrnl`,
  `hal` ;
  [`compat/m8-timers.md`](compat/m8-timers.md#plusieurs-interruptions-pour-une-seule-imputation-du-quantum-m9-le-2026-12-30)).
  Deux STOP 0x1E dans VirtualBox le 2026-12-30 : l'auto-test se trompait, pas le noyau.
  - **La cause** : sur un hôte lent, jusqu'à douze interruptions de l'horloge viennent avant que Ke impute le quantum. Il les impute
    toutes d'un coup ; l'auto-test en attendait autant d'imputations.
  - **Fait** : Ke compte les imputations et les fins de quantum là où il les fait (`ke::sched::quantum_account`), et l'auto-test
    juge sur elles, sans marge. L'ordonnanceur ne change pas.
  - **Vérifié** le 2026-12-30 : tests hôte de `ke` et de `hal` ; `smoke` (AMD, Intel) ; dans VirtualBox sur un PC chargé, cinq
    démarrages sur cinq, et 60 passages de suite sans arrêt là où l'ancienne règle en aurait arrêté 14. Un quantum de 10 ou de 40 ms
    est rejeté à chaque fois, un de 30 ms cinq fois sur six sous charge.
  - **À trancher par le mainteneur** : un noyau `interactive` doit-il s'arrêter pour une mesure de temps, ou seulement l'écrire
    dans le journal ?
  - **Ensuite** : un timer d'une milliseconde retarde `schedule()` sur un hôte lent (les DPC s'enchaînent devant lui).
- **Les couleurs du panneau Affichage changent tout l'écran** (`claude/couleurs-apparence`, M6, `win32k`, `ntoskrnl`, `abi`,
  `xtask` ;
  [`compat/m6-affichage.md`](compat/m6-affichage.md#les-couleurs-les-tailles-et-les-polices)). L'onglet Appearance ne
  faisait rien.
  - **Fait** : une combinaison choisie recolore aussitôt le bureau, les fenêtres et la barre des tâches, et revient après un
    redémarrage. Les tailles et les polices des titres, des menus et des icônes suivent aussi. Le noyau lit le profil de
    l'utilisateur à l'ouverture de sa session.
  - **Vérifié** le 2026-12-30 (Intel, WHPX) : `system-colors` (couleurs, pinceaux, tailles, registre, pixels) et
    `desktop-appearance` (le vrai panneau, au clavier, puis une coupure de courant après laquelle plus rien n'est tapé).
  - **À savoir** : dans une session, la barre de titre a la taille du profil de ReactOS, 18 pixels au lieu de 19.
  - **Pas fait** : les effets (fondu des menus, ombres, lissage) sont gardés et relus, sans rien changer au dessin.

- **Ctrl et une lettre n'écrivent plus de caractère étrange dans Firefox 3.6** (`claude/clavier-disposition`, M9, `win32k`,
  `ntoskrnl`, `abi` ; [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 59). GetKeyboardLayout rendait 0.
  - **Fait** : chaque thread GUI a une disposition dès sa conversion ; GetKeyboardLayout, d'un autre thread aussi.
  - **Vérifié** le 2026-12-30 : `keyboard` (AMD, Intel) ; à la main dans VirtualBox, Firefox 3.6 : le premier Ctrl+A sélectionne,
    Ctrl+C et Ctrl+V copient et collent.
- **On choisit le fond d'écran dans le panneau Affichage** (`claude/fond-ecran`, M6, `win32k`, `ntoskrnl`, `xtask`,
  `mkhive` ; [`compat/m6-affichage.md`](compat/m6-affichage.md)). Demandé par le mainteneur le 2026-12-30, avec les
  autres onglets du panneau.
  - **Fait** : l'image choisie s'affiche sur le bureau, centrée, en mosaïque, étirée, ajustée ou remplie, et revient après un
    redémarrage. Trois images de ReactOS, aux licences libres, sont sur le disque. `sys::sysparams` a maintenant tout
    NtUserSystemParametersInfo.
  - **Vérifié** le 2026-12-30 (Intel, WHPX) : `wallpaper` (les cinq positions, les fichiers refusés) et `desktop-wallpaper` (le
    vrai panneau, à la souris, puis une coupure de courant).
  - **À savoir** : le panneau écrit un BMP de 6 Mio dans le profil. Un `C:` sans cette place, le disque RAM seul, garde son
    fond sans rien dire.
  - **Pas fait** : les BMP compressés (RLE).
- **Les pinceaux à motif se peignent** (`claude/pinceaux-a-motif`, M9, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 60). Le fond des barres de défilement de Firefox 52 était noir.
  - **Fait** : CreatePatternBrush d'un bitmap monochrome de 8 × 8 pixels ; SetBrushOrgEx, en lot et par NtGdiSetBrushOrg.
  - **Pas fait** : un motif en couleurs ou d'une autre taille (peint en noir, journalisé une fois).
  - **Vérifié** le 2026-12-30 : `bitmap` (AMD, Intel ; échoue si le motif n'est pas lu) ; à la main dans VirtualBox, la barre de
    défilement de Firefox 52.
- **Le clic droit de l'explorateur vise le bon fichier** (`claude/position-message`, M9, `win32k`, `ntoskrnl`, `abi` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 58). Il sélectionnait tous les fichiers, et son menu s'ouvrait
  dans le coin de l'écran : GetMessagePos rendait 0.
  - **Fait** : GetMessagePos et GetMessageTime ; la place du curseur dans les messages postés, les touches et WM_TIMER.
  - **Vérifié** le 2026-12-30 : `listview` (AMD, Intel ; échoue sur le noyau d'avant) ; à la main dans VirtualBox, un clic
    droit sur un dossier puis sur un fichier de `C:\` : un seul est choisi, et le menu est sous la souris.

- **Une attente jusqu'à une heure finit à cette heure** (`claude/delais-absolus-6f1a00`, M9, `ke`, `ntoskrnl` ;
  [`compat/m8-timers.md`](compat/m8-timers.md#attendre-jusquà-une-heure-m9-le-2026-12-30)). Elle ne finissait jamais : le
  noyau prenait une heure système pour un temps depuis le démarrage.
  - **Fait** : chaque service convertit l'heure là où il lit le délai (attentes, NtDelayExecution, ports de complétion,
    événements à clé, ports LPC, FSCTL_PIPE_WAIT). À l'intérieur de Ke, une échéance absolue reste un temps d'interruption.
  - **Vérifié** le 2026-12-30 : `absolute-timeout` (AMD ; ses quatorze attentes échouent sur le noyau d'avant),
    `timer-resolution`, `pipes`, `thread-kill` (AMD), et les tests hôte.
  - **À savoir** : vu en lisant le code, pas dans un programme. Ce n'est pas la cause des arrêts de Firefox 52.9.
- **Un thread suspendu garde le résultat de son attente** (`claude/ke-statut-attente`, M9, `ke` ;
  [`compat/m5-csrss.md`](compat/m5-csrss.md#un-thread-suspendu-garde-le-résultat-de-son-attente-m9-le-2026-12-29)). Une attente
  qu'une suspension rencontrait rendait 0, le premier objet, quoi qu'il arrive : Firefox 52.9 s'arrêtait parfois en démarrant.
  - **Fait** : Ke lit le résultat de l'attente avant de livrer l'APC de la suspension, qui attend lui-même ; relancée,
    l'attente garde son échéance.
  - **Vérifié** le 2026-12-29 : `suspend-wait` (nouveau, échoue sur le noyau d'avant), quatre tests unitaires de `ke` ; Firefox 52.9
    dans VirtualBox, 4 arrêts en 11 démarrages avant, aucun en 26 après (avec le correctif des voisins de la carte).

- **Firefox 52.9, le dernier pour XP, s'utilise** (`claude/m9-firefox-52`, M9, `win32k`, `ntoskrnl` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étapes 53 à 57). Il ouvre les sites `https` d'aujourd'hui, que
  Firefox 3.6 ne peut plus joindre.
  - **Fait** : son texte (SetWorldTransform qui déplace, GetCharWidthI) ; ses menus et ses panneaux, des fenêtres
    transparentes (UpdateLayeredWindow) ; sa barre de titre, que Mino recouvrait ; l'icône d'un programme dans la barre des
    tâches, que GetClassLong ne donnait pas ; ses menus encore, une fois réduit puis rétabli (`SWP_FRAMECHANGED`).
  - **Vérifié** le 2026-12-29 : `text`, `layered-window`, `caption`, `icons` (AMD, Intel), `minmax` (Intel) ; à la main dans
    VirtualBox, ses menus avant et après une réduction, son icône dans la barre des tâches, et un fichier de 45 626 280 octets
    téléchargé en `https` d'archive.mozilla.org, au SHA-256 juste.
  - **Défauts connus** : il s'arrête parfois en démarrant. Une attente qu'une suspension rencontre rend un résultat faux
    (`ke`, corrigé à part), et GetIpNetTable d'`iphlpapi` lisait trop loin dans une table des voisins toujours vide
    (corrigé, plus bas).
  - **Pas fait** : une échelle ou une rotation du monde ; SetLayeredWindowAttributes ; NtUserTrackMouseEvent. Firefox 52
    n'est pas dans le banc des applications.
  - **Ensuite** : les concentrateurs USB.

- **La fenêtre « Connexions réseau » s'ouvre et montre la carte** (`claude/m9-connexions-reseau`, M9, `ntoskrnl`, `xtask`,
  `minoinit` ; [`compat/m9-reseau.md`](compat/m9-reseau.md#la-fenêtre-connexions-réseau-2026-12-29)). Elle se refermait en
  s'ouvrant.
  - **Fait** : `minoinit` enregistre `netshell.dll` ; la carte est inscrite comme périphérique, comme la carte son.
  - **Vérifié** le 2026-12-29 : `network-connections` (AMD, Intel) ; à la main dans VirtualBox, sur un système déjà installé où
    `netshell` a été enregistrée à la main.
  - **À savoir** : un système déjà installé n'a pas la classe ; `regsvr32 netshell.dll` l'ajoute.

- **GetIpNetTable dit les voisins de la carte** (`claude/m9-voisins`, M9, `net`, `afd`, `abi` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#les-voisins-de-la-carte-2026-12-29)). Mino disait cette table vide, et
  l'`iphlpapi` de ReactOS lit alors 24 octets de trop : Firefox 52.9 en mourait parfois en démarrant.
  - **Fait** : la pile garde les 32 dernières machines entendues ; la passerelle est demandée dès qu'elle est donnée.
  - **Vérifié** le 2026-12-29 : `iphlpapi` (AMD, Intel), quatre tests unitaires de `net` et d'`afd`.
  - **Reste** : une table vraiment vide (pas de passerelle, ou muette) mène encore au défaut d'`iphlpapi`.

- **Le menu Démarrer s'ouvre au clavier** (`claude/menu-demarrer-clavier`, M9, `win32k`, `abi` ;
  [`compat/m6-logon.md`](compat/m6-logon.md), « Le menu Démarrer au clavier »). Ni Ctrl+Échap ni la touche Windows ne
  l'ouvraient : un PC sans souris reconnue semblait en panne.
  - **Fait** : les deux touches envoient HSHELL_TASKMAN, que la barre des tâches attend ; la touche Windows seule est un
    raccourci du système. Un crochet clavier qui les avale, celui d'un jeu en plein écran, les neutralise.
  - **Vérifié** le 2026-12-28 : `start-menu-keys` (nouveau, échoue sur le noyau d'avant), `shell-hooks` (AMD, Intel),
    `hotkey`, `ll-hooks` ; à la main sous QEMU, les flèches, un sous-menu et Entrée dans le menu.
  - **Pas vérifié** : un vrai PC ; Ctrl+Échap tenues, dont chaque répétition ouvre ou ferme le menu.
  - **Levé** le 2026-12-31 : `input::activate` gardait une désactivation dépassée, et une fenêtre perdait le clavier
    ([`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 43, « Défaut corrigé »).

- **Mino lit les CD et les DVD de données** (`claude/m9-cd`, M9, `libs/iso9660`, `hal`, `io`, `ntoskrnl`, `xtask` ;
  [`compat/m9-cd.md`](compat/m9-cd.md)).
  - **Fait** : le format ISO 9660 avec ses noms longs ; un lecteur IDE, sa lettre même sans disque, un disque qu'on change
    pendant que des fichiers sont ouverts. Clé `cd` d'un scénario, `cd:1`, `cd:2` et `cd:eject` dans `keys`.
  - **Aussi** : `STATUS_DEVICE_NOT_READY` et `STATUS_NO_SUCH_DEVICE` avaient la valeur d'un autre statut.
  - **Vérifié** le 2026-12-28 (AMD, Intel) : `cd-rom` ; un disque fait par d'autres, lu pareil par Windows et par Mino ;
    à la main dans VirtualBox, à un et à quatre processeurs.
  - **Pas vérifié** : un vrai lecteur, dont le moteur peut mettre des secondes à répondre.
  - **Ensuite** : un lecteur SATA (fait : l'entrée « Un lecteur de CD SATA », plus haut).

- **Un PC sans contrôleur PS/2 redémarre** (`claude/m9-redemarrage`, M9, `hal`, `ntoskrnl`, `xtask` ;
  [`compat/m6-logon.md`](compat/m6-logon.md#un-pc-sans-contrôleur-ps2-redémarre-m9-le-2026-12-28)). Il restait figé.
  - **Fait** : `hal::power::reset` passe par le registre de redémarrage de la FADT, sinon par le 8042 s'il existe, sinon par le port
    0xCF9 du chipset ; une machine qui tourne encore le dit à l'écran. Clé `machine = q35` d'un scénario.
  - **Vérifié** le 2026-12-28 : `restart-acpi` (AMD, Intel), `restart-no-ps2`, `persistence` (le 8042) ; à la main,
    « Restart » du menu Démarrer dans VirtualBox, puis « Shut Down » au démarrage suivant.
  - **Pas vérifié** : un vrai PC. Celui du mainteneur redémarre par son firmware (port 0xB2).
  - **Dépend** de la branche `claude/m9-extinction` (l'entrée suivante).
  - **Ensuite** : ISO 9660, virtio-net, les concentrateurs USB ; et le premier critère du M9, deux vrais PC.

- **« Shut Down » éteint la machine** (`claude/m9-extinction`, M9, `win32k`, `hal`, `ntoskrnl` ;
  [`compat/m6-logon.md`](compat/m6-logon.md#larrêt-du-menu-démarrer-éteint-le-pc-m9-le-2026-12-28)).
  - **Fait** : EWX_SHUTDOWN éteint une machine qui sait s'éteindre, comme XP depuis son SP1 ; les événements
    ACPI qui la rallumeraient aussitôt sont désarmés ; une machine qui reste allumée le dit à l'écran, et pourquoi.
  - **Vérifié** le 2026-12-28 (AMD, Intel) : `session-power-off`, `session-shutdown` ; à la main, Démarrer,
    « Shut Down », OK, dans QEMU (q35) et dans VirtualBox, l'image branchée comme une clé USB. L'analyseur de `hal::acpi` lit les vraies tables du PC du mainteneur (port 0x1804, type 7).
  - **Pas vérifié** : l'extinction d'un vrai PC. `\_PTS` n'est pas appelée (pas d'interpréteur AML).

- **`C:` peut être sur un disque NVMe** (`claude/m9-nvme-main`, M9, `drivers/storage/nvme`, `hal`, `ntoskrnl`, `xtask` ;
  [`compat/m9-disques.md`](compat/m9-disques.md#étape-2--nvme-2026-12-28)), le disque de la plupart des PC récents.
  - **Fait** : le pilote ; l'arrêt normal des disques par NtShutdownSystem. Clé `disk-bus = nvme` d'un scénario.
  - **Vérifié** le 2026-12-28 (AMD, Intel, WHPX) : `nvme-system`, `foreign-disk-nvme` ; à la main dans VirtualBox.
  - **En CI seulement** (`mkntfs`), son résultat est à lire : `ntfs-nvme`, un volume NTFS sur un disque NVMe, lu en `D:`.
  - **Vérifié** aussi, d'une clé USB dans QEMU (WHPX), à côté d'un disque de 1 To découpé comme celui d'un PC : 73 lectures
    par démarrage, aucune écriture, son SHA-256 inchangé après trois démarrages et un arrêt. Sa partition NTFS n'était qu'une
    marque, que Mino refuse.
  - **Pas vérifié** : sur un vrai PC.
  - **Ensuite** : l'essai du mainteneur sur son PC, dont le seul disque est un NVMe
    ([ce que Mino devrait en faire](compat/m9-disques.md#ce-qui-se-passera-sur-le-pc-du-mainteneur)).

- **Firefox 3.6.28 affiche une page et enregistre 100 Mio au SHA-256 juste** (`claude/m9-firefox`, M9, `xtask` et `tests` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-7--firefox-3628-2026-12-27)). **Le second critère du M9 est coché.**
  - **Fait** : Firefox dans le banc des applications (`cargo xtask fetch-apps --app firefox`) ; plusieurs serveurs `http` par
    scénario ; le banc attend un fichier entier (`size`) ou un pixel (`pixel`), et calcule un SHA-256.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs, sur le PC du mainteneur) : `app-firefox`.
  - **Pas vérifié** : HTTPS, un site d'Internet, le réseau dans VirtualBox. La CI ne lance pas ce scénario : l'installeur
    reste sur le PC du mainteneur.
  - **Dépend** de la branche `claude/m9-gdi-firefox` (l'entrée suivante).
  - **Ensuite** : le reste du M9, le matériel réel : AHCI, NVMe, USB (xHCI, clavier, souris), l'extinction par ACPI.

- **`C:` peut être sur un disque SATA** (`claude/m9-ahci`, M9, `drivers/storage/ahci`, `io`, `hal`, `ntoskrnl`, `xtask` ;
  [`compat/m9-disques.md`](compat/m9-disques.md)).
  - **Fait** : la règle d'écriture d'un disque de vrai PC (ADR-036, acceptée par le mainteneur le 2026-12-28) : seule la partition GPT
    nommée pour Mino s'écrit ; le pilote AHCI. Clés `disk-bus = ahci` et `disk = foreign` d'un scénario.
  - **Vérifié** le 2026-12-28 (AMD, Intel, WHPX) : `ahci-system`, `foreign-disk-ahci` ; à la main dans VirtualBox.
  - **Pas vérifié** : sur un vrai PC.
  - **Ensuite** : NVMe, le disque du PC du mainteneur.

- **Firefox dessine son texte** (`claude/m9-gdi-firefox`, M9, `win32k`, `ntoskrnl`, `libs/glyph`, `abi` ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md#étape-52--ce-que-firefox-demande-à-gdi-ntgdimodifyworldtransform-ntgdioffsetrgn-ntgdigetglyphoutline)).
  - **Fait** : la transformation du monde identité acceptée, OffsetRgn d'une région complexe, les mesures d'un glyphe.
  - **Vérifié** le 2026-12-27 (AMD, Intel) : `text`, et Firefox 3.6.28 sur une page (sa branche à part).
  - **Pas fait** : une transformation qui met à l'échelle ou qui tourne ; l'image et le contour d'un glyphe.

- **Un clavier et une souris USB marchent dans Mino** (`claude/m9-usb-clavier-souris`, M9, `drivers/usb/xhci`,
  `drivers/input/usbhid`, `ntoskrnl` ; [`compat/m9-usb.md`](compat/m9-usb.md#étape-3--ce-quon-branche-et-débranche-2026-12-27)).
  - **Fait** : reconnaître un périphérique, le brancher et le débrancher à tout moment ; un clavier, une souris avec sa
    molette, une tablette. Clés `plug:`, `unplug:` et `hold:` de `keys`, dans les scénarios.
  - **Vérifié** le 2026-12-27 (AMD, Intel, sans PS/2) : `usb-keyboard`, `usb-mouse`, `usb-plug` ; à la main dans VirtualBox.
  - **Pas vérifié** : sur un vrai PC.
  - **Dépend** de la PR [369](https://github.com/pentest30/mini-nt-os/pull/369) (le contrôleur), dont sa branche part.
  - **Ensuite** : les concentrateurs, puis un essai sur le PC du mainteneur, dont la souris USB est le seul pointeur
    possible. Le journal nomme chaque périphérique branché.

- **Mino met en route les contrôleurs USB** (`claude/m9-usb-controleur`, M9, `drivers/usb/xhci`, `hal`, `mm`, `ntoskrnl` ;
  [`compat/m9-usb.md`](compat/m9-usb.md)).
  - **Fait** : le pilote xHCI jusqu'à une commande qui interrompt ; les registres d'une carte projetés au-dessus de 4 Gio
    (`mm::io_space`) ; les interruptions par message, MSI et MSI-X (`hal::msi`). Clé `usb` d'un scénario.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs, deux contrôleurs) : `usb-controllers`.
  - **Pas vérifié** : dans VirtualBox, sur un vrai PC.
  - **Dépend** de la PR [368](https://github.com/pentest30/mini-nt-os/pull/368) (un PC sans PS/2), dont sa branche part.
  - **Ensuite** : reconnaître un périphérique et suivre ce qu'on branche et débranche, puis le clavier et la souris.

- **Un PC sans contrôleur PS/2 est reconnu** (`claude/m9-sans-ps2`, M9, `hal`, `xtask`), le premier pas de l'USB : beaucoup de
  PC récents n'ont plus que lui pour le clavier et la souris.
  - **Fait** : `hal::ps2::detect` (personne ne répond au port : il se lit `FF`) ; IRQ1 et IRQ12 restent alors fermées, et
    les commandes du 8042 n'attendent plus en vain. Clé `ps2 = off` d'un scénario.
  - **Vérifié** le 2026-12-27 (AMD, Intel) : `no-ps2`, `keyboard`, `mouse`, `smoke`.
  - **Ensuite** : le contrôleur xHCI. Vu dans QEMU : ses registres sont à 32 Gio, hors de la projection directe (4 Gio), et il
    partage la ligne d'interruption des autres cartes. Il lui faut donc une projection de Mm et une interruption par
    message (MSI).

- **Mino télécharge 100 Mio et leur SHA-256 est juste** (`claude/m9-telechargement`, M9, `xtask` et `tests`, sans changement du
  noyau ; [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-6--100-mio-par-http-et-leur-sha-256-2026-12-27)).
  - **Fait** : un serveur HTTP dans `xtask` (clé `http`), un disque système plus grand qu'un disque RAM (clé `disk-free`) ; le
    fichier pris par un socket, puis par `dwnl` (`urlmon`, `wininet`), relu de `C:`.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs) : `http`.
  - **Pas vérifié** : dans VirtualBox.
  - **Ensuite** : l'étape 7, le navigateur, au choix du mainteneur. Il ouvre plusieurs connexions à la fois, ce que le
    réseau coupé de QEMU ne porte pas vers un serveur de `xtask` : il faudra un autre chemin. Le critère du M9 ne se coche
    qu'après lui.

- **Une machine se trouve par son nom** (`claude/m9-dns`, M9, `tools/mkhive`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-5-troisième-pas--trouver-une-machine-par-son-nom-2026-12-27)).
  - **Fait** : le service DNS de ReactOS (Dnscache) démarre avec le système ; `gethostbyname`, `getaddrinfo`,
    `ipconfig /flushdns`. L'étape 5 est finie.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs) : `dns`. À la main, sur le réseau ouvert de QEMU : la page
    d'`example.com`, trouvé par son nom.
  - **Dépend** de la PR [362](https://github.com/pentest30/mini-nt-os/pull/362) (DHCP), dont sa branche part.
  - **Ensuite** : l'étape 6, 100 Mio d'un serveur HTTP de `xtask` et leur SHA-256.

- **La carte reçoit son adresse par DHCP** (`claude/m9-dhcp`, M9, `tools/mkhive`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-5-deuxième-pas--ladresse-vient-de-dhcp-2026-12-27)).
  - **Fait** : le service DHCP de ReactOS démarre avec le système ; `ipconfig /all`, `/renew` et `/release`.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs) : `dhcp`. À un processeur, AMD : `logon`,
    `session-work`, `session-services`, `session-shutdown`, `com-local-server`, où le service tourne sans carte.
  - **Vérifié à la main** : un bail qui donne une passerelle et un serveur de noms, sur le réseau ouvert de QEMU (il n'en met
    pas sur un réseau coupé, celui de la CI).
  - **Pas vérifié** : le renouvellement à la moitié du bail, VirtualBox.
  - **Dépend** des PR [354](https://github.com/pentest30/mini-nt-os/pull/354) à
    [361](https://github.com/pentest30/mini-nt-os/pull/361), dont sa branche part.

- **`iphlpapi` répond, et une carte sans adresse peut en demander une** (`claude/m9-iphlpapi`, M9, `kernel/net`,
  `kernel/afd`, `abi`, `ntoskrnl` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-5-premier-pas--iphlpapi-et-une-carte-sans-adresse-2026-12-27)).
  - **Fait** : les interfaces, leurs adresses et leurs routes par `\Device\Tcp` ; AddIPAddress, DeleteIPAddress, la
    passerelle ; la carte dans le registre ; les voisins des datagrammes demandés chacun à son tour.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs) : `iphlpapi`, et les tests d'hôte de `net` et d'`afd`.
  - **Dépend** des PR [354](https://github.com/pentest30/mini-nt-os/pull/354),
    [355](https://github.com/pentest30/mini-nt-os/pull/355) et [356](https://github.com/pentest30/mini-nt-os/pull/356),
    dont sa branche part.
  - **Ensuite** : le service DHCP de ReactOS (`dhcpcsvc.dll` sous `svchost`), puis Dnscache.

- **ConnectEx marche** (`claude/m9-connect-ex`, M9, `kernel/afd`, `abi` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-sixième-pas--connectex-2026-12-27)).
  - **Fait** : un appel et ses premiers octets en une E/S asynchrone, SO_UPDATE_CONNECT_CONTEXT.
  - **Vérifié** le 2026-12-27 (AMD, Intel, quatre processeurs) : `connect-ex`, `tcp`, `select`, `async-select`,
    `udp` ; `net-ping` et `thread-kill` à un processeur.
  - **Trouvé par sa sonde, corrigé à part** (`claude/m9-neighbours`) : un appel à une machine absente arrêtait les autres.
  - **Pas vérifié** : dans VirtualBox.
  - **Ensuite** : l'étape 5 (`iphlpapi`, les services DHCP et DNS), après avoir relevé la limite de 64 Mio du chargeur.

- **Une fenêtre reçoit les événements de ses sockets** (`claude/m9-async-select`, M9, `io`, `ntoskrnl`, `abi` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-cinquième-pas--wsaasyncselect-et-les-ports-de-complétion-2026-12-27)).
  - **Fait** : un port de complétion s'associe à un tube ou au fichier d'un pilote (CreateIoCompletionPort,
    BindIoCompletionCallback), et la fin de chaque E/S y met un paquet. `msafd` en fait WSAAsyncSelect.
  - **Vérifié** le 2026-12-27 (AMD, Intel) : `async-select`, `select`, `tcp` et `udp` à quatre processeurs, `pipes`,
    `session-services`, `com-local-server` (AMD), `thread-kill` (aussi à quatre processeurs), qui tue des threads dont une
    lecture finit dans un port.
  - **Pas vérifié** : dans VirtualBox.
  - **Défaut de ReactOS trouvé** : `msafd` lit un socket surveillé que `closesocket` vient de libérer. À plusieurs
    processeurs, le programme peut en mourir. Le noyau n'y peut rien. Une correction de `msafd` demande, selon l'ADR-032,
    un ticket chez ReactOS : aucun n'existe.
  - **Pas fait** : associer un fichier d'un volume, dont les E/S se font encore dans l'appel.

- **Un programme parle en TCP, en client et en serveur** (`claude/m9-tcp`, M9, `kernel/net`, `kernel/afd`, `abi`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-quatrième-pas--tcp-2026-12-27)).
  - **Fait** : `connect`, `listen`, `accept` et WSAAccept, `send`, `recv`, `shutdown`, `closesocket`, TCP_NODELAY, `select` et
    WSAEventSelect sur ces sockets. `xtask` a un serveur d'écho pour l'invité (`echo`).
  - **Corrigé depuis** (`claude/m9-neighbours`, `kernel/net`) : tant qu'un programme appelait une machine absente, aucun
    appel vers une autre machine encore inconnue ne partait. Mino pose lui-même les questions ARP de ses connexions.
  - **Vérifié** le 2026-12-27 (AMD, Intel) : `tcp`, `select` et `udp` à quatre processeurs, `winsock`, `net-ping`,
    `thread-kill` (aussi à quatre processeurs), qui tue des threads dans un `accept`, une réception et un envoi.
  - **Corrigé depuis** (`claude/m9-tcp-dernier-accuse`, `kernel/net`) : un appel pouvait rester 21 s sans réponse sur des
    extrémités qui venaient de servir (vu une fois en CI).
  - **Corrigé depuis** (`claude/m9-port-libre`, `kernel/afd`, `kernel/net`) : AFD ne donne plus à un appel le port d'une
    connexion qui finit, qui le faisait refuser (10048).
  - **Pas vérifié** : dans VirtualBox ; un appel venu de l'extérieur par la carte.
  - **Le disque de démarrage** : celui de `logon` fait 66,4 Mo, et l'étape 5 y ajoute des DLL. Le chargeur en prend 128 Mio
    depuis le 2026-12-27 (`abi::RAMDISK_MAX_BYTES`), au lieu de 64 ; au-delà, `xtask` le dit en construisant le disque
    (scénario `large-ramdisk`).

- **Un programme attend plusieurs sockets** (`claude/m9-afd-select`, M9, `kernel/afd`, `kernel/net`, `io`, `abi`,
  `ntoskrnl` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-troisième-pas--select-et-les-événements-2026-12-27)).
  - **Fait** : `select`, WSAEventSelect et WSAEnumNetworkEvents, sur les sockets UDP. Un contrôle d'Io trouve les fichiers
    et les événements que désignent les handles de son appelant : `accept` en aura besoin aussi.
  - **Vérifié** le 2026-12-27 (AMD, Intel) : `select` et `udp` à quatre processeurs, `winsock`, `net-ping`, `thread-kill`.
  - **Corrigé à la relecture** : l'événement était signalé une fois le verrou rendu, parfois après que
    WSAEnumNetworkEvents avait pris sa note.
  - **Pas vérifié** : dans VirtualBox.

- **Un disque ne démarre plus d'office les services dont il n'a pas les fichiers** (`claude/services-absents`, `xtask` et
  `tools/mkhive`, sans changement du noyau ;
  [`compat/m8-son.md`](compat/m8-son.md#servicesexe-peut-arrêter-deux-fois-un-svchost-2026-12-25)).
  - **Pourquoi** : ces services s'arrêtaient aussitôt, et une course de `services.exe` pouvait emporter le `svchost` qu'ils
    partagent avec le client DHCP (vu une fois, à quatre processeurs).
  - **Fait** : onze services passent au démarrage à la demande sur les petits disques ; un disque qui porte tout ReactOS
    garde sa ruche. `session-services` interdit de nouveau tout ordre de `services.exe` qui échoue.
  - **Pas fait** : la course de `services.exe` elle-même, qui n'est pas signalée à ReactOS.

- **Un programme envoie et reçoit en UDP** (`claude/m9-afd-udp`, M9, `kernel/net`, `kernel/afd`, `io`, `abi`,
  `ntoskrnl`, `xtask` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-deuxième-pas--udp-2026-12-26)).
  - **Fait** : `bind`, `connect`, `sendto`, `recvfrom` et leurs formes asynchrones, entre threads et par la carte ;
    `\Device\Tcp`, que `wshtcpip` lit à chaque `bind`. La pile est là sans carte aussi.
  - **Vérifié** le 2026-12-26 : `udp` (AMD, Intel, quatre processeurs), `winsock`, `net-ping`, `smoke`, `pipes` et `thread-kill`
    (AMD, Intel), ce dernier aussi à quatre processeurs.
  - **À retenir** : `bind` rend 0 dans le bloc d'état, sinon `msafd` ferme un handle au hasard.
  - **Pas vérifié** : dans VirtualBox.

- **Un programme ouvre des sockets** (`claude/m9-afd-ouverture`, M9, `kernel/afd`, `io`, `abi`, `ntoskrnl` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-4-premier-pas--ouvrir-un-socket-2026-12-26)).
  - **Fait** : NtCreateFile donne les attributs étendus d'une ouverture au fichier d'un pilote ; `\Device\Afd` ouvre un
    socket TCP, UDP ou ICMP, et garde ses tampons, son mode et le contexte de `msafd`.
  - **Le plancher** (scénario `winsock`) : le `bind` d'un socket ICMP rend 10045.

- **Un programme Winsock va jusqu'à `socket`** (`claude/m9-sonde-winsock`, M9, `xtask`, `tools/mkhive`, sans changement du
  noyau ; [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-3--jusquoù-va-un-programme-winsock-2026-12-26)).
  - **Fait** : les catalogues de Winsock, tirés du `nettcpip.inf` épinglé, sont dans la ruche SYSTEM de chaque disque ;
    WSAStartup, WSAEnumProtocols, `gethostname` et `getservbyname` répondent.
  - **Le plancher** (scénario `winsock`) : `gethostbyname` rend 11001, faute du service Dnscache.
  - **À savoir** : ces fichiers ajoutent 0,7 Mo au disque de démarrage.

- **La carte réseau interrompt, et un thread sert la pile** (`claude/m9-thread-reseau`, M9, `hal`, `drivers/net`,
  `kernel/net`, `ntoskrnl` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-2-bis--les-interruptions-de-la-carte-et-le-thread-du-réseau-2026-12-26)).
  - **Fait** : la carte est mise en route à chaque démarrage qui en trouve une, sans adresse pour l'instant. `hal::pic`
    tient les deux 8259 et ouvre la ligne d'une carte PCI (IRQ 5, 9, 10 ou 11), un pilote par ligne.
  - **Corrigé au passage** : l'IRQ 15 parasite n'avait pas de handler et arrêtait le système (STOP 0x7F) ; `smoke` la
    provoque.
  - **Vérifié** le 2026-12-26 : `net-ping` (AMD, Intel), 300 réponses par 300 interruptions, aucun passage du thread au
    repos, puis la ligne fermée et la carte scrutée ; `smoke`, `keyboard`, `cursor` (AMD, Intel) ; dans VirtualBox, une
    fois, à la main.
  - **Pas vérifié** : l'interruption et ce qui appelle la pile sur deux processeurs, une interruption prise en mode
    utilisateur (depuis, `udp` couvre les deux), deux cartes sur une même ligne.
  - **Provisoire** : le 8259, qui ne mène qu'au processeur de démarrage. L'I/O APIC demande l'AML de l'ACPI (`_PRT`).

- **Un audit de sécurité a trouvé de quoi arrêter le système depuis un programme** (M9, `io`, `hda`, `regf`, `cm`, `pe` ;
  [`revues/audit-opencode-2026-12-26.md`](revues/audit-opencode-2026-12-26.md) : chaque constat, vérifié ou non).
  - **La règle à retenir** : une allocation du noyau qui échoue l'arrête (STOP 0x1E). Une taille qui vient d'un programme,
    d'un fichier ou d'un disque se borne, ou se prend par `try_reserve`.
  - **Corrigé dans trois PR**, fusionnées le 2026-12-26 : les tailles qu'un programme donne
    ([PR 345](https://github.com/pentest30/mini-nt-os/pull/345), scénario `file-extend`), les files du son ([PR 346](https://github.com/pentest30/mini-nt-os/pull/346)), les volumes FAT32,
    les ruches et les PE piégés ([PR 347](https://github.com/pentest30/mini-nt-os/pull/347)).
  - **L'audit n'est pas fini** : `win32k`, les objets et les droits restent à relire ; deux pistes ne sont pas tranchées.
  - **Reste ouvert** : aucun quota de mémoire du noyau par processus. Beaucoup de petits objets (verrous de fichier,
    handles, APC) l'épuisent encore, lentement.

- **Mino fait un `ping`** (`claude/m9-ping`, M9, `kernel/net` ;
  [`compat/m9-reseau.md`](compat/m9-reseau.md#étape-2--la-pile-tcpip-et-un-ping-2026-12-26)).
  - **Fait** : la crate `kernel/net` autour de `smoltcp` 0.14.0 (ADR-035), avec la boucle locale. La feature `test-net`
    la met sur la carte ; le scénario `net-ping` remplace `net-arp`.
  - **`heapless` ne doit pas descendre sous la 0.9.4** : neuf avis de sécurité (RUSTSEC-2026-0574 à 0582).
  - **Vérifié** le 2026-12-26 : `net-ping` sur AMD et Intel, 300 réponses sur 300 de la passerelle de QEMU, vues dans la
    capture ; les tests de `kernel/net` sur l'hôte, dont 50 000 trames abîmées.

- **Le M9 commence par le réseau : la carte échange ses premières trames** (`claude/m9-carte-reseau`, M9, `drivers/net` et
  `xtask` ; [`compat/m9-reseau.md`](compat/m9-reseau.md)).
  - **Décidé** par le mainteneur le 2026-12-26 : l'ADR-035, la pile TCP/IP est `smoltcp`.
  - **Fait** : `drivers/net/e1000`, l'Intel 82540EM (remise à zéro, adresse, deux anneaux scrutés), trouvée au démarrage
    par `ntoskrnl::net` et mise en route par la feature `test-net` seulement. `hal::dma::Dma` vient du pilote du son, qui
    le partage. Dans `xtask`, `net = e1000` et `frame = …` : la capture de QEMU est lue après le run.
  - **Les autres scénarios n'ont plus de carte réseau** : QEMU en donnait une par défaut, ouverte sur le réseau de l'hôte.
    `cargo xtask run` la garde.
  - **Vérifié** le 2026-12-26 : `net-arp` sur AMD et Intel, 300 échanges ARP avec la passerelle de QEMU, vus dans la
    capture ; le même échange dans VirtualBox 7.2 (NAT), une fois, à la main ; les tests du pilote contre une fausse
    carte, sur l'hôte.
  - **Pas vérifié** : une vraie carte ; sans carte réseau, les scénarios que la CI ne fait pas (`app-*`,
    `d3d9-*`, `quake-timedemo`, `ghost-recon*`) n'ont pas été rejoués.
  - **Le PC du mainteneur n'a que du Wi-Fi** (Realtek RTL8852BE) : pas de réseau dessus par ce chemin.

- **Le M7 est terminé : les dix applications passent sur la même version** (`claude/m7-ten-apps`, M7, `tests` et docs ;
  [`compat/applications.md`](compat/applications.md#les-dix-sur-la-même-version-le-2026-12-26)).
  - **Fait** le 2026-12-26 : 7-Zip, Notepad++, KeePass, WinMerge, SumatraPDF, AbiWord, PeaZip, Dev-C++, GIMP et OpenOffice,
    installées et leur parcours fait, l'une après l'autre sur le PC au repos. SumatraPDF et Dev-C++ aussi sur Intel.
  - **Le banc attend que le presse-papiers se referme.** Writer le garde 2,9 s pendant sa copie ; le banc abandonnait au
    bout de 2 s, puis le run attendait sa limite de 4 800 s. Un presse-papiers jamais ouvert arrête maintenant le run.
  - **La CI ne les lance pas** : il leur faut les installeurs, qui restent sur le PC. À refaire à la main après un
    changement de win32k, d'Io ou de Ps.
  - **Pas vérifié** : GIMP, OpenOffice et Dev-C++ sur un hôte chargé, où ils ont déjà échoué.
  - **Ensuite** : le M9 (démarrer sur deux PC réels, le réseau).

- **L'ADR-002 est acceptée** par le mainteneur le 2026-12-26 (`claude/adr-002-acceptee`, docs seules) : l'espace
  utilisateur est celui de ReactOS épinglé, la frontière du noyau est son ABI. Ses spikes S1, S2 et S3 avaient réussi
  aux M3, M5 et M6. Le même jour, une ADR qui ouvrirait le noyau à plusieurs ABI utilisateur a été déconseillée, et
  pas proposée : les services `Nt*` sont déjà l'interface native du noyau, une seconde ABI serait faite d'appels
  système privés (règle 6), et un espace utilisateur en Rust viendrait par `userland/`, sur la même ABI (02 §10).
  L'ADR-021 attendait aussi le spike S3 : elle reste proposée, à trancher.

- **Une touche va à la fenêtre qui a le clavier quand le programme la lit** (`claude/type-ahead`, M7, win32k ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md#étape-51--les-touches-tapées-davance-la-fenêtre-dune-touche-à-la-sortie-de-la-file)).
  - **Avant.** Une touche recevait sa fenêtre à la frappe, comme dans ReactOS. Ce qui était tapé pendant qu'un programme
    était occupé allait à la fenêtre qui avait le clavier à ce moment, même détruite depuis.
  - **Maintenant**, la file la donne à la sortie (`queue::QueueState::key_target`), comme Wine. C'est un écart
    voulu avec ReactOS.
  - **C'était la cause des échecs d'`app-notepadpp`.** Le scénario tape « fox », Tab, « cat ». Sur un hôte lent, « cat »
    était tapé avant que Notepad++ lise Tab, et allait encore au champ Rechercher, qui cherchait « foxcat ». Une trace
    temporaire des touches le montre.
  - **Vérifié** le 2026-12-26 : `type-ahead`, nouveau, échoue sur le noyau d'avant et passe sur AMD et Intel.
    `app-notepadpp` sur un hôte ralenti exprès (QEMU sur les cœurs lents, 16 boucles à côté), les deux noyaux en même
    temps : celui d'avant échoue deux fois sur deux, celui-ci passe deux fois sur deux. `cargo xtask
    lint` et les tests hôte de win32k. Le reste en CI.
- **La fenêtre de VirtualBox montre le jeu dessiné par la carte 3D** : elle était brouillée, puis noire
  (`claude/vmsvga-line-size`, `drivers/video/vmsvga` ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#la-fenêtre-brouillée-puis-noire-le-2026-12-26-corrigé)).
  - VirtualBox verrouille la taille de ligne qu'il trouve quand la carte s'allume. Le pilote ne donnait pas la nouvelle
    au changement de mode ; il la donne maintenant avant la largeur (`Card::show`).
  - La carte, allumée, ne surveille la mémoire de l'écran que si on le lui demande (`REG_TRACES`, dans `Card::start`) :
    sans cela, la fenêtre ne suivait plus win32k.
  - **À savoir pour les essais** : `screenshotpng` ne voit aucun des deux défauts. Lire « Scanline » et « Traces » dans
    `VBoxManage debugvm MACHINE info vmsvga`, et comparer la fenêtre à la capture plusieurs fois.
  - Le mainteneur y a joué la mission 2 de sa campagne : image, souris, son et vitesse bons, selon lui.
  - **Reste à mesurer** : le débit du jeu avec cette surveillance. Si elle coûte trop, dire à la carte les rectangles
    dessinés (`SVGA_CMD_UPDATE`) la remplacerait.

- **`session-services` n'échoue plus au hasard en CI** (`claude/elated-roentgen-268685`, M8, `tests/boot` et `xtask`, sans
  changement du noyau ;
  [`compat/m8-son.md`](compat/m8-son.md#servicesexe-peut-arrêter-deux-fois-un-svchost-2026-12-25)).
  - **Avant.** 2 runs de CI sur 76 échouaient sur « TransactNamedPipe(, 1) failed (Error 230) », alors que les services
    vérifiés tournaient.
  - **La cause est dans `services.exe` de ReactOS.** Il compte les services d'un `svchost` sans verrou et peut lui envoyer
    deux fois l'ordre de s'arrêter. Le premier ordre fait fermer le tube, le second le trouve fermé. NPFS répond comme
    celui de ReactOS.
  - **Ce qui change.** Le scénario interdisait toute ligne « TransactNamedPipe( ». Il interdit maintenant un service qui ne
    démarre pas (codes 80 et 81), quelle que soit l'erreur. Un test de `xtask` lit le vrai `scenario.txt`.
  - **Vérifié** le 2026-12-25, sur le PC : 216 runs sur 216 sans rien forcer (186 sur Intel, 30 sur AMD ; 165 avec un noyau
    qui trace), dont 9 où la course a eu lieu et que l'ancien marqueur aurait fait échouer ; 15 runs sur 15 avec l'ordre
    forcé, dont 14 avec la course. Une autre cause d'échec toucherait moins de 1,4 % des runs sur ce PC (95 % de sûreté).
    Avec FSCTL_PIPE_TRANSCEIVE cassé dans le noyau, le scénario échoue encore. `cargo xtask lint`, les tests hôte de
    `xtask` et d'Io.
  - **Pas vérifié en CI** : ses runs attendaient tous, ceux de `main` compris, quand cette branche a été poussée.
  - **Pas corrigé, au choix du mainteneur** : signaler la course à ReactOS (l'ADR-032 le demande avant toute correction de
    sa copie). Aucune application connue n'en souffre.
  - **Vu en chemin, pas corrigé** :
    - la même course fait parfois mourir le `svchost` (0xC0000005 dans `advapi32`, l'adresse 0x20) : 9 fois sur le PC,
      une fois en CI. Le scénario ne le dit pas ;
    - ExitThread de `kernel32` arrive parfois à « It should not happen », et le processus meurt en 0xC0000005 au lieu de
      sortir : une fois sur le PC, une fois en CI. Cause pas établie. Une piste : si les deux derniers threads finissent
      ensemble, chacun se croit suivi d'un autre (ThreadAmILastThread), puis NtTerminateThread refuse au dernier
      (STATUS_CANT_TERMINATE_SELF). Le code de ReactOS laisse la même fenêtre.
- **`thread-kill` à quatre processeurs n'échoue plus au hasard** (`claude/angry-payne-4c3fc6`, Ps, Lpc, Ob et `hal` ;
  [`compat/m8-smp.md`](compat/m8-smp.md#thread-kill-échouait-parfois-à-quatre-processeurs-2026-12-25-corrigé)).
  - **Avant.** Deux runs de CI sur seize échouaient : un système figé sans message, et « 136 octets » perdus après
    quatre fins de processus. Deux causes sans rapport.
  - **Le blocage était un défaut du noyau.** Répondre à un client LPC dont le thread venait de finir pouvait lâcher la
    dernière référence à ce thread sous le verrou de la table des CID, que sa destruction prend aussi. Le processeur
    s'attendait lui-même, pour toujours. La liste des processus (SystemProcessInformation) avait le même défaut.
  - **La fuite n'en était pas une.** `csrss`, vivant, garde ce qu'il crée en nettoyant des morts : un événement à la
    première dispute d'une section critique, l'état d'un thread qui devient GUI. `KILLTHR1.EXE` compte maintenant ces
    objets des vivants et les retire de la mesure. La limite n'a pas changé. Deux petites retenues du noyau (la liste du
    *reaper*, la file d'un port LPC), qui donnaient le même message, sont corrigées.
  - **Ce qui change aussi** : SystemHandleInformation rend les vrais handles. Tout run qui expire relève chaque
    processeur, même quand un verrou ou l'horloge est bloqué (`hal::nmi`).
  - **À savoir pour écrire du noyau** : dans `match TABLE.lock().get(…) { … }`, le verrou tient jusqu'à la fin du
    `match`. Une référence obtenue là par `Weak::upgrade` peut être la dernière : la lâcher une fois le verrou rendu.
  - **Vérifié** le 2026-12-25 : 100 runs de CI sur 100 à quatre processeurs (au rythme d'avant, 2 chances sur un million) ;
    90 démarrages sur 90 du cas `TerminateProcess` en boucle, dont 29 où l'ancienne mesure aurait échoué ; `thread-kill`,
    `tasklist` et `thread-report` à un processeur ; `cargo xtask lint` et les tests hôte des crates touchées. Le reste en
    CI.
  - **Vu en chemin, pas corrigé.**
    - `QS_ALLINPUT` dépend des en-têtes de MinGW : sur Ubuntu il contient des drapeaux qu'XP ne connaît pas, et
      `GetQueueStatus` de `user32` refuse alors l'appel. `cwphook1.c` et `llhook1.c` prennent encore sa valeur des
      en-têtes ; fixer `_WIN32_WINNT` dans `xtask/src/native.rs` réglerait tous les programmes.
    - `KSpinLock` ne voit pas qu'un processeur reprend un verrou qu'il tient déjà. Un STOP à cet endroit aurait nommé ce
      défaut au premier run.
    - Un APC noyau inséré pour un thread qui va attendre sur un autre processeur n'est livré qu'à la fin de son attente :
      une suspension peut tarder (`ke::apc`, lu dans le code).
    - L'auto-test du relèvement (`boost_self_test`, au démarrage) laisse 10 ms à un thread pour atteindre son attente. Un
      hôte chargé peut le faire échouer (STOP 0x1E, vu une fois sur le PC avec trois QEMU et une compilation).
- ***Ghost Recon* par la carte 3D de VirtualBox** (`claude/ghost-recon-svga-d54ac0`, M8, étape 5 du
  [plan](compat/m8-carte-3d.md#la-suite-un-plan-chiffré), des mesures et de la documentation, sans code ;
  [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#ghost-recon-par-la-carte)).
  - **Avant.** Aucun jeu n'avait été lancé par la carte.
  - **Le résultat.** Le jeu y dessine juste, sans correction de Mino. À un processeur, la machine démarrée directement et
    tenue sur les cœurs rapides de l'hôte : 43 à 45 images par seconde contre 33 à 37 par llvmpipe, l'image la plus longue
    de 51 ms contre 108 à 128. Par `VBoxManage startvm` : 29 à 32 contre 6 à 10. Dix minutes de jeu, puis une sortie propre.
  - **Une réserve sur les chiffres de l'étape 4** : ils passaient par `startvm`, où llvmpipe est bien plus lent, sans que
    la cause soit établie.
  - **Où va le temps** : dans le processeur (wined3d et le jeu), pas dans la carte, d'après un seul essai compté. L'étape 6
    (montrer sans relire) ne semble pas demandée.
  - **Vérifié** le 2026-12-25 dans VirtualBox (les tableaux de la page) ; `cargo xtask lint`.
  - **La suite, au choix du mainteneur** : sa mission par la carte, puis la démo de Quake.
  - **Pas vérifié** : la campagne, une autre résolution que 640×480, le débit de la machine dans sa fenêtre, le son pendant
    ces essais ; les deux sondes de l'étape 4 par la carte sur les cœurs rapides ; `VBoxHeadless` sans choisir les cœurs.
- **Un auto-test de Ke arrêtait un démarrage sain** (`claude/ecstatic-liskov-c7883f`, M1, `ntoskrnl` et `ke::sched`).
  - **Avant.** `boost_self_test` arrêtait parfois la phase 1 dans VirtualBox : STOP 0x1E, « the boost did not decay by
    one level at the end of the quantum », la priorité à 7 au lieu de 8. Environ un démarrage sur quarante pendant les
    mesures de *Ghost Recon* du 2026-12-25 ; trois journaux gardés, des 24 et 25 décembre.
  - **La cause est dans le test, pas dans l'ordonnanceur.** Le thread réveillé, à 9, perd un niveau à la fin de son
    quantum et rend le processeur au thread de démarrage, à 8 comme lui. Si un tick finit le quantum de celui-ci avant
    qu'il lise la priorité, le thread réveillé fait un second quantum et descend à 7, comme il le doit. Le test
    exigeait 8.
  - **Ce qui change.** Le test ne compte plus sur une durée. 8 est toujours juste ; 7 ne l'est qu'après trois fins de
    quantum (le thread réveillé, le thread de démarrage, encore le premier), donc trois interruptions d'horloge au
    moins depuis le réveil, même si une interruption tardive impute plusieurs ticks (`ke::sched::decayed_boost`). Le
    thread de démarrage perd d'abord ses propres relèvements, et la priorité relevée se lit à DISPATCH_LEVEL.
  - **Écarté** : faire noter au thread réveillé la première priorité qu'il se voit. Une interruption qui impute deux
    ticks avant son premier tour de boucle lui montrerait 7 d'emblée.
  - **Vérifié** le 2026-12-25.
    - Un test hôte de Ke rejoue toutes les suites de six interruptions d'un à trois ticks : l'ordonnanceur sain y donne
      bien 7 au retour du thread de démarrage, jamais avant la troisième.
    - En CI, `smoke` sur AMD et Intel passe, et cinq mutations de l'ordonnanceur l'arrêtent dans ce test avec le bon
      message : aucun relèvement ne descend ; celui d'un thread sous la priorité normale ne descend pas ; une fin de
      quantum retire deux niveaux ; un quantum finit deux fois ; un réveil ne relève pas.
    - Dans VirtualBox, où le défaut a été vu, un noyau de mesure (pas gardé) a refait ce réveil 600 fois : l'ancien
      jugement s'est trompé une fois (7 après cinq interruptions), la nouvelle règle jamais. Avec 30 ms d'attente avant la
      lecture : l'ancien 20 fois sur 20, la nouvelle jamais.
  - **Les autres auto-tests de la phase 1**, relus, sans les changer : aucun n'échoue pour un tick mal placé. Il leur
    faudrait une pause de l'hôte à un instant précis, jamais vue dans les journaux : 30 à 100 ms (`copy_race_self_test`,
    `address_space_self_test`, `suspend_self_test`, les attentes de 50 ms des ports, des événements et des APC), une
    seconde pour `ke_self_test`.
  - **Ce qui reste.** Une pause de l'hôte de 4 s pendant ce test ferait encore relever le thread réveillé contre la
    famine, et le test échouerait.
- **L'horloge de VirtualBox à plusieurs processeurs : contournée** (`claude/gracious-benz-014c67`, M8, `hal::smp` et
  `ntoskrnl::smp` ;
  [`compat/vbox.md`](compat/vbox.md#contourné--lhorloge-virtuelle-sarrête-quand-un-thread-occupe-le-dernier-processeur-hyper-v)).
  - **Avant.** À travers Hyper-V, l'horloge d'une machine à plusieurs processeurs s'arrêtait tant qu'un thread occupait le
    dernier, jusqu'à 2 000 ms sur 2 000.
  - **Ce qui change.** Au démarrage, dans VirtualBox seulement, le dernier processeur calcule et regarde l'horloge ; si
    elle s'arrête trois fois de suite, il est retiré. Rien ne change ailleurs, ni dans l'ordonnanceur.
  - **Le prix.** Un processeur virtuel, et 0,3 à 0,7 s au démarrage. Rien par appel système.
  - **Les autres voies, mesurées** : une lecture de l'APIC au retour en mode utilisateur coûte 3 à 7 % d'un appel court et
    laisse un calcul arrêter l'horloge ; une horloge propre au dernier processeur n'y fait rien ; un processeur qui guette
    marche, mais occupe un cœur de l'hôte ; aucun réglage essayé de VirtualBox n'y fait rien.
  - **Vérifié** le 2026-12-25 : dans VirtualBox, `SMPCLK1.EXE` passe à quatre processeurs (trois utilisés) et à cinq
    (quatre) ; à quatre, `D3D2.EXE` et `D3D3.EXE` vont enfin au bout par la carte. Sous QEMU :
    `retire-processor` (nouveau) et `smp-boot`. `cargo xtask lint` et les tests hôte de `hal`. Le reste en CI.
  - **Pas vérifié** : un VirtualBox qui a VT-x pour lui, où l'essai doit garder tous les processeurs ; l'écran STOP et
    l'extinction après un retrait, lus dans le code seulement.
  - **Au choix du mainteneur** : garder ce contournement ou s'en tenir à un processeur, et signaler le défaut à VirtualBox
    (la cause et la sonde sont dans la page).
- **Direct3D 9 par la carte 3D de VirtualBox, comparé à llvmpipe** (`claude/wined3d-svga-d54ac0`, M8, étape 4 du
  [plan](compat/m8-carte-3d.md#la-suite-un-plan-chiffré) ;
  [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#wined3d-par-la-carte)).
  - **Avant.** wined3d avait dessiné un triangle par la carte ; ni sa vitesse, ni une vraie scène n'étaient mesurées.
  - **Le résultat, à un processeur**, trois runs de chaque : 49 à 54 images par seconde contre 18 à 19 dans la scène de
    `d3d9-fps` ; 18 à 20 contre 3,4 à 7,2 dans une scène de 340 dessins, dont la plus longue trame passe de 769–899 ms à
    70–84. Aucun défaut de Mino n'était à corriger.
  - **À plusieurs processeurs**, l'horloge de VirtualBox s'arrête tant qu'un programme occupe le dernier
    ([`compat/vbox.md`](compat/vbox.md#contourné--lhorloge-virtuelle-sarrête-quand-un-thread-occupe-le-dernier-processeur-hyper-v)).
    Contourné depuis (l'entrée au-dessus).
  - **Ce qui change.** `D3D3.EXE` (`tests/native/d3d3.c`, scénario `d3d9-draws`, sauté sans l'ICD) mesure le premier
    dessin d'un shader ou d'un état, et une scène de jeu. `D3D2.EXE` dit quel pilote dessine et sa plus longue trame ; sa
    borne de 500 tours ne vaut plus qu'à un processeur par llvmpipe. `SMPCLK1.EXE` (`tests/native/smpclk1.c`, scénario
    `smp-clock`, en CI) vérifie que l'horloge avance quel que soit le processeur occupé.
  - **Aussi** : `opengl-software` attend maintenant que la fenêtre montre l'image. Les PR 326 et 329 fusionnées, il
    faisait échouer la CI de `main`.
  - **Vérifié** le 2026-12-25 : `cargo xtask lint` et les tests hôte ; dans VirtualBox par la carte, `D3D2.EXE` et
    `D3D3.EXE` à un processeur, `D3D1.EXE` à quatre, aucune commande refusée par le noyau ; `SMPCLK1.EXE` y échoue à
    quatre processeurs, comme prévu, et passe à un. Sous QEMU : `d3d9-triangle` (AMD et Intel), `d3d9-fps`,
    `d3d9-draws`, `opengl-triangle`, `opengl-software` et `smp-clock`.
  - **La suite, au choix du mainteneur** : la mesure recommande l'étape 5, par *Ghost Recon*, à un processeur. L'étape 6
    (montrer sans relire) n'y gagnerait qu'un quart au plus. *Ghost Recon* est fait depuis
    (l'entrée au-dessus).
  - **Pas vérifié** : trois runs à quatre processeurs étaient sur batterie (marqués dans le tableau), comme les relevés de
    « Où va le temps ». Un run de llvmpipe s'est figé à la création du device, sans explication.
- **SetDIBitsToDevice** (`claude/set-dibits-to-device`, win32k ;
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 50).
  - **Avant.** Sans l'ICD Mesa, un programme OpenGL dessinait mais sa fenêtre restait vide : le SwapBuffers du rendu
    logiciel d'`opengl32` échouait avec l'erreur 120. SetDIBits échouait de même.
  - **Ce qui change.** `NtGdiSetDIBitsToDeviceInternal` peint les lignes données d'une DIB, par les chemins de
    StretchDIBits. Un index qui sort de la table d'une DIB se lit en noir ; la DIB était refusée.
  - **Écart voulu avec ReactOS.** Son noyau décale les lignes d'une partie d'image ou d'une bande. Mino les met où
    l'API les veut, d'après ce que `gdi32` passe.
  - **Vérifié** le 2026-12-25 : les tests hôte de win32k, et quatorze mutations du calcul, toutes vues ; `bitmap`,
    étendu, sur AMD et Intel. Avec la [PR 326](https://github.com/pentest30/mini-nt-os/pull/326) fusionnée
    dans un worktree jetable, `GL1.EXE` montre son triangle sans ICD, et chaque image à temps.
  - **Fait depuis** : les PR 326 et 329 fusionnées, la CI de `main` échouait sur `opengl-software`, qui attendait encore
    « `BLOCKED: SwapBuffers fails, error 120` ». Il attend maintenant « `SCREEN: the window shows it` », et `gl1.c` n'a
    plus ce cas.
  - **Vu en chemin, pas corrigé** : le `gdi32` de ReactOS perd des lignes sans appeler le noyau (une bande qui n'est pas
    celle du haut, une image plus basse que le rectangle demandé, plus de 6 000 lignes). Une correction de sa copie
    (ADR-032) les rendrait ; aucune application connue n'en a besoin.
  - **À savoir** : le commit épinglé `51bfc703` est le tag `0.4.16` de ReactOS ; le tag `0.4.16-release` (`822e8647`) a
    144 commits de plus. Le `gdi32` de l'archive suit le second : sa limite est de 6 000 lignes, pas 1 000. Un détail lu
    dans la source épinglée se vérifie donc sur la DLL.
- **Les 111 Ko de `session-work` : un cache qui se remplit, pas une fuite** (`claude/session-work-pools`, Io et la
  sonde ; [`compat/m6-logon.md`](compat/m6-logon.md#cent-onze-kilo-octets-dun-coup-le-2026-12-24)).
  - **Avant.** `session-work` échouait sur `main`, sur AMD et Intel : les pools prenaient 111 Ko au tour 3. La CI ne le
    lançait pas.
  - **La cause.** Le cache des secteurs de `C:` (`io::sector_cache`) prenait ses 2 048 secteurs un par un. La réécriture
    des ruches en prenait les 190 derniers d'un coup. En 40 tours, le saut ne revient pas. Il date de `6e7f14aa` (PR 232,
    2026-12-10) : le commit d'avant ne l'a pas.
  - **Un second palier.** Depuis la PR 247, cinq threads de 2 Ko démarrent dans `svchost`, un toutes les 5 s, puis plus
    aucun.
  - **Ce qui change.**
    - Le cache prend toute sa mémoire au montage du volume (1,1 Mio), et n'alloue plus sous son verrou.
    - `work1.c` ne compare plus les tours 2 et 4. Il travaille jusqu'à ce que les pools tiennent dans 384 octets pendant
      six tours, en 48 tours au plus.
    - La CI lance `session-work` sur AMD et Intel.
  - **Vérifié** le 2026-12-24 et le 25, sur le PC du mainteneur : `session-work` passe trois fois sur AMD et trois
    fois sur Intel, dont deux avec la limite retenue. Trois fuites remises exprès : les deux du M7 échouent ; une de 96
    octets par tour échappait à une première limite de 512 octets, et échoue avec 384. Tests hôte d'Io,
    `cargo xtask lint`.
  - **À lire sur la PR** : `session-work` en CI, et le reste de ses scénarios. Ils n'avaient pas tourné quand cette
    entrée a été écrite.
  - **Vu en chemin, pas corrigé** ([le détail](compat/m6-logon.md#cent-onze-kilo-octets-dun-coup-le-2026-12-24)) :
    NPFS n'a pas FSCTL_PIPE_IMPERSONATE. `userinit` recommence donc 30 fois son annonce à PlugPlay, toutes les 5 s.
- **L'ICD OpenGL dessine par la carte 3D de VirtualBox** (`claude/icd-svga-ae3a9d`, M8, étape 3 du
  [plan](compat/m8-carte-3d.md#la-suite-un-plan-chiffré) ;
  [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#licd--svga-si-la-carte-dessine-llvmpipe-sinon), ADR-033).
  - **Avant.** Un programme pouvait donner des commandes à la carte par `\Device\Svga0`, mais l'ICD n'avait que
    llvmpipe : aucun programme OpenGL ne s'en servait.
  - **Ce qui change.** `mesaicd.dll` a deux pilotes de Mesa 21.3.9. `svga` dessine si le périphérique s'ouvre,
    llvmpipe sinon ; `GALLIUM_DRIVER=llvmpipe` force le second, `MINO_SVGA_WAIT=1` attend chaque exécution. Sa couche
    système est de Mino (`xtask/icd-src/svga-winsys/`), le reste vient de VMware (MIT), avec quinze modifications
    (`icd::svga`). Le noyau ne change pas.
  - **Aussi.** `cargo xtask image --icd` met l'ICD sur le disque d'une image, qui reçoit aussi les DLL qu'importent ses
    programmes. `GL1.EXE` (`tests/native/gl1.c`) dessine un triangle en OpenGL, le vérifie pixel par pixel et dit quel
    pilote l'a dessiné ; scénarios `opengl-triangle` (llvmpipe, sauté sans l'ICD) et `opengl-software` (le rendu
    d'`opengl32`, en CI).
  - **Vérifié** le 2026-12-25 dans VirtualBox 7.2.22, à un et à quatre processeurs : `GL1.EXE` dessine le triangle par
    `svga` (« SVGA3D »), à 0 près, puis par llvmpipe. Sous QEMU, `opengl-triangle` et `d3d9-triangle` passent par
    llvmpipe avec le même ICD, sur AMD et Intel. La CI, qui n'a pas l'ICD, ne vérifie ni l'un ni l'autre.
  - **Trouvé en l'essayant**, et corrigé :
    - une image de fenêtre se lisait avant que la carte l'ait finie (399 lectures fausses sur 400) ; le code de VMware
      ne fait pas attendre une surface partagée, et Mino n'en partage pas ;
    - un programme qui effaçait toutes ses textures pour en charger d'autres n'en obtenait plus une seule ;
    - un lot de commandes refusé figeait un programme à deux contextes. Il perd maintenant la carte : le port série dit
      « `the card is lost` », et plus rien n'est dessiné. Vérifié par une panne simulée ; aucun test du dépôt ne le
      rejoue.
  - **Corrigé à la lecture, sans essai** : quatre défauts des chemins d'erreur de la couche système (la liste est dans
    `compat/m8-carte-3d.md`).
  - **À faire après la fusion** : `cargo xtask icd-build` dans le checkout principal. Le tampon de l'ICD a changé ;
    jusque-là, les scénarios `requires = icd` (`d3d9-triangle`, `d3d9-fps`, `quake-timedemo`, `ghost-recon-gog`) sont
    sautés. LLVM ne se refait pas, Mesa si.
  - **La suite** : l'étape 4, wined3d sur la carte (`d3d9-fps`, puis la comparaison de vitesse). La sonde de
    `d3d9-triangle` y dessine déjà son triangle, au premier essai. Aucun jeu ne s'en sert encore.
  - **Vu en chemin, pas corrigé** :
    - deux défauts de Mesa sans effet visible : une double destruction dans `vmw_mob_pools_init` si une petite
      allocation échoue, et quelques octets perdus dans `wgl.c` quand `svga` est choisi.
- **La CI lance tout scénario qui n'a pas besoin du PC du mainteneur** (PR 324, `xtask` et Mm).
  - **Avant.** Sur 167 scénarios, 91 que la CI pouvait lancer n'y étaient pas. Deux échouaient sur `main` sans que
    rien ne le signale : `section-cache` et `session-work`.
  - **Ce qui change.** 90 de ces scénarios sont dans 22 nouveaux jobs de `ci.yml`, groupés par sujet, `rostests` et
    `rostests-kernel32` compris. Dans un job, un scénario qui échoue n'arrête plus les suivants. La CI passe `--no-skip`
    à `cargo xtask test` : un scénario sauté, faute d'un outil dans le job, y est un échec.
  - **La garde.** `cargo xtask lint` (`xtask/src/ci.rs`) refuse un scénario qui n'est ni dans `ci.yml`, ni lié à un
    fichier du PC du mainteneur (installeurs du banc, ICD, jeux) ou à un accélérateur, ni dans `LEFT_OUT` avec sa raison.
  - **`section-cache`** jugeait le partage des sections par des durées, trop courtes sur les machines de la CI. Il
    compte maintenant les pages lues du fichier, que le noyau donne dans `SystemPerformanceInformation`
    (`PageReadCount`, `PageReadIoCount`, et `AvailablePages`). Une troisième section, après une écriture, doit relire
    tout le fichier : la preuve que le compteur voit bien une lecture.
  - **Vérifié** le 2026-12-24 : les tests unitaires de la garde, et un nom retiré puis mal écrit dans `ci.yml`, que
    `cargo xtask lint` signale tous les deux. À l'essai fait en CI avant ce changement, 87 des 89 scénarios essayés
    passaient ; `interactive` et `d3d9-spike` n'y étaient pas. La PR 324 a été fusionnée avant la fin de sa CI : les
    nouveaux jobs se jugent sur les runs de `main` et de la PR de cette entrée.
  - **`session-work`**, seul dans `LEFT_OUT` à ce moment, est réparé et lancé par la CI (l'entrée au-dessus).
  - **À savoir** : chaque push d'une branche qui a une PR lance la CI deux fois (`push` et `pull_request`).
- **Un thread tué rend ce que tient sa pile noyau** (`claude/thread-end-unwind`, Ps et Ke ;
  [ADR-034](03-decisions.md#adr-034--la-fin-dun-thread-est-livrée-à-son-retour-en-mode-utilisateur--un-service-en-cours-rend-toujours-la-main),
  proposée).
  - **Avant.** La fin d'un thread tombait au milieu de n'importe quel service, qui ne rendait jamais la main : 27 sortes
    de fins sur 33 laissaient de la mémoire dans le noyau, de 60 octets à 8,6 Kio par fin.
  - **Ce qui change.** La fin est demandée par un drapeau du thread de Ke, qui interrompt ses attentes en mode
    utilisateur ; le service rend la main, puis le thread se termine juste avant de revenir en mode utilisateur. Un
    rappel de win32k finit d'abord. Une attente en mode noyau va à son terme.
  - **À savoir pour écrire un service.** Une attente en mode utilisateur peut finir par `STATUS_THREAD_IS_TERMINATING`
    : le service défait alors ce qu'il a commencé. Une attente en mode noyau doit être bornée par le noyau.
  - **Les régions critiques** de `sys/device.rs`, `sys/file.rs` et `vmsvga` sont retirées. Celle de
    `io::request::Deferred` reste, contre la suspension d'un thread qui doit finir les demandes des autres.
  - **Vérifié** le 2026-12-24 :
    - `thread-kill`, nouveau, échoue sur l'ancien noyau et passe sur AMD et Intel (0 octet de plus après 432 fins de
      threads et 16 de processus). Sur quatre processeurs, trois runs : 0, 0 et 32 octets. Ces 32 octets sont
      la liste du *reaper* qui passe de 4 à 8 places (prouvé et corrigé depuis, l'entrée en tête de ces notes).
    - `SVGA1.EXE` dans VirtualBox, sans les régions critiques d'avant (un run) : treize processus tués pendant qu'ils
      dessinent, pas une page perdue.
    - Les tests hôte de Ke et de Lpc : les attentes interrompues, le client parti en pleine connexion.
    - La CI, et 89 scénarios qu'elle ne lance pas, sur une branche jetable : 87 passent, dont `logon`, `rostests` et
      `rostests-kernel32`. `session-work` et `section-cache` échouent, et de même sur `main` (plus bas).
    - Sur le PC du mainteneur (AMD) : `app-7zip`, `app-keepass`, `app-winmerge`, `app-peazip` et `app-sumatrapdf`
      passent. `app-notepadpp` échoue comme déjà noté plus bas pour `main` : la boîte Remplacer perd ses touches.
  - **Pas vérifié** : `app-devcpp`, `app-gimp`, `app-abiword`, `app-openoffice` (le PC était pris par une autre session).
  - **À trancher par le mainteneur** : l'ADR-034.
  - **Vu en chemin, pas corrigé.**
    - Un mutex dont le dernier handle est fermé pendant qu'un thread le possède laisse 56 octets (`ex::mutant`, `Drop`,
      déjà documenté dans le code).
    - Un serveur LPC qui lâche le port d'un client accepté sans NtCompleteConnectPort laisse ce client attendre.
    - Un thread suspendu par un programme pendant qu'il accède à un autre processus peut retarder la fin de celui-ci.
    - `session-work` échoue sur `main` (`1732a67e`), sur AMD et Intel : les pools grandissent de 111 Ko au tour 3, puis
      ne bougent plus. Expliqué et corrigé depuis (l'entrée au-dessus).
    - `section-cache` échoue sur `main` : il veut que la seconde section se lise dix fois plus vite que la première, et
      mesure 3 ms contre 10. La CI ne le lance pas non plus.
- **`\Device\Svga0` : un programme dessine par la carte 3D de VirtualBox** (`claude/svga0-device`, M8, étape 1 du
  [plan](compat/m8-carte-3d.md#la-suite-un-plan-chiffré) ;
  [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#le-fichier-de-périphérique), ADR-033).
  - **Avant.** Le vérificateur savait juger les commandes d'un processus, mais aucun ne pouvait lui en donner.
  - **Ce qui change.** Si la carte dessine, le noyau inscrit `\Device\Svga0`. Un fichier ouvert a ses contextes, ses
    tampons (des sections de Mm) et ses surfaces ; ses commandes sont copiées une fois, vérifiées, puis mises en file.
    Les pages d'un tampon ne reviennent à Mm qu'une fois que la carte les a oubliées. La fermeture du fichier, donc la
    mort du processus, rend tout. La carte s'allume au premier fichier et s'éteint deux secondes après le dernier.
  - **Aussi.** Io ouvre le périphérique d'un pilote par son seul nom (`Device::open_itself`).
  - **Vérifié** le 2026-12-24 dans VirtualBox 7.2.22, à un et à quatre processeurs : `SVGA1.EXE` dessine le triangle, le
    compare pixel par pixel (à 0 près), se fait refuser sept demandes hostiles, change le mode de l'écran, puis tue
    treize fois un processus qui dessine ; le nombre de pages prises ne bouge pas. En CI : 32 tests sur une fausse
    carte, et le scénario `svga-device` (QEMU, dont la carte ne dessine pas, n'a pas le périphérique).
  - **La suite** : l'étape 3, l'ICD `svga` sur cette interface
    ([ce qui manque pour elle](compat/m8-carte-3d.md#le-fichier-de-périphérique)). Aucun jeu ne se sert encore de la
    carte.
  - **Vu en chemin, corrigé depuis** : un thread tué au milieu d'un service perdait ce que tenait sa pile noyau, un
    tampon de 1 Mio à deux morts sur trois (l'entrée au-dessus).
- **Le vérificateur des commandes 3D d'un processus** (`claude/svga0-verifier`, M8, étape 2 du
  [plan](compat/m8-carte-3d.md#la-suite-un-plan-chiffré) ; [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md#le-vérificateur),
  ADR-033).
  - **Avant.** Le noyau savait transporter des commandes jusqu'à la carte SVGA II, sans les juger : aucun programme ne
    pouvait donc lui en donner.
  - **Ce qui change.** `vmsvga::verifier` prend la copie des commandes, n'en laisse passer qu'une liste fermée de 68,
    contrôle chaque numéro et chaque taille, et met les numéros de la carte à la place des handles du fichier.
    `vmsvga::shape` calcule ce qu'une surface occupe, `vmsvga::objects` tient les objets d'un fichier.
  - **Vérifié** : les tests hostiles, tirés de la liste elle-même ; trente fautes introduites une à une, toutes vues
    sauf une, sans effet ; les tailles comparées aux en-têtes de Mesa.
- **La carte 3D de VirtualBox dessine un triangle pour Mino, un spike** (`claude/vmsvga-spike`, M8 ;
  [`compat/m8-carte-3d.md`](compat/m8-carte-3d.md), ADR-033 acceptée).
  - **Avant.** Toute la 3D se calcule sur le processeur, par llvmpipe.
  - **Ce qui change.** `drivers/video/vmsvga` trouve la carte SVGA II de VMware, négocie sa version et journalise son
    offre au démarrage. Il ne l'active pas : l'affichage ne change pas. La feature `test-vmsvga` ajoute un auto-test qui
    copie un rectangle, efface une surface, y dessine un triangle et compare chaque pixel. Nouvelle clé de scénario
    `vga = vmware`, et scénario `vmsvga-2d`.
  - **Vérifié** le 2026-12-24 : le triangle dans VirtualBox 7.2.22, à chacun des six runs où l'auto-test a eu lieu ; le
    même noyau sans la commande de dessin échoue. `vmsvga-2d` sous QEMU 11.1. Le contrôleur `vmsvga` de VirtualBox et
    VMware ne sont pas essayés.
  - **Mesuré** en trois runs : 52 à 101 µs (médianes) pour une soumission en un accès aux ports, 320 à 327 en quatre ;
    1 ms environ pour relire une image de 800×600.
  - **La décision.** Le mainteneur a accepté l'ADR-033 le 2026-12-24 : l'ICD joint le noyau par `\Device\Svga0`, et le
    noyau vérifie chaque tampon de commandes, sans quoi un programme lirait toute la mémoire physique.
  - **La suite** : les étapes 1 et 2 du [plan chiffré](compat/m8-carte-3d.md#la-suite-un-plan-chiffré), ensemble (le
    fichier de périphérique et le vérificateur). Aucun jeu ne se sert encore de la carte. Le critère du M10 se mesure
    sous QEMU, dont la carte `vmware` n'a pas de 3D.
  - **Vu en chemin, pas corrigé.**
    - `bochs-dispi` ne propose que trois modes sous VirtualBox : il y lit mal la taille de la mémoire vidéo
      ([pourquoi](compat/m8-carte-3d.md#pourquoi-trois-modes-seulement)).
    - Un démarrage sur neuf dans VirtualBox s'est arrêté avant l'auto-test de la carte, sur celui de Ke
      (`boost_self_test`, STOP 0x1E, « the boost did not decay by one level at the end of the quantum », la priorité à
      7 au lieu de 8). C'était le test, corrigé depuis (« Un auto-test de Ke arrêtait un démarrage sain », plus haut).
- **Le nouveau logo au démarrage, et la fin du vieux lanceur** (`claude/boot-logo`, HAL et ntoskrnl ; demandé par le
  mainteneur le 2026-12-24).
  - **Avant.** Le rideau de démarrage montrait un carré bleu et un « M » sur fond noir. Quand win32k n'avait pas pris
    l'écran à la fin de la phase 1 (sans espace utilisateur), le lanceur de jeux de l'ancienne architecture
    s'affichait, avec un shell du noyau derrière sa touche D.
  - **Ce qui change.**
    - `hal::splash` : le logo donné par le mainteneur (`splash/logo.qoi`, lu par `splash::logo` sans allocation), sur
      son fond (un dégradé et une vague calculés, à la taille de l'écran), la barre aux coins ronds, la licence Apache
      en deux lignes. Rien ne s'affiche sous 640×480.
    - `launcher.rs`, le shell du noyau, `ke::sched::terminate_user_threads` et les fonctions de `hal::fb` qui ne
      servaient qu'à eux n'existent plus. Le thread de démarrage reste au repos dans tous les cas.
    - Sans dessin de win32k, le rideau se lève à la fin de la phase 1 et le journal prend l'écran
      (`hal::fb::show_console`) : un système qui n'arrive pas au bureau montre pourquoi.
  - **Vérifié** : les tests hôte du rideau ; en QEMU, `boot-splash` (les couleurs du logo dans une capture), `smoke`
    sur AMD et Intel, `smss` sur AMD ; `cargo xtask lint`. Le reste passe en CI.
  - **Ce qui reste.** L'installateur (`tests/native/theme.c`) garde l'ancien logo ; le site avait déjà le nouveau.
- **Le second critère du M8 changé, et coché : Quake joue sa démo jusqu'au bout** (`claude/m8-quake-demo-end`, M8 ;
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)).
  - **La décision.** Le 2026-12-24, le mainteneur a changé le critère des 20 images par seconde (« Le changer »). Quake
    doit jouer sa démo jusqu'au bout en 800×600, avec un accélérateur, sur 4 cœurs de l'hôte, sans plantage, et sa
    vitesse est notée. Les 20 images par seconde deviennent un critère du M10, à côté des verrous plus fins : le jalon
    proposé au mainteneur, qui ne l'a pas nommé. Les ADR ne changent pas.
  - **Fait.** La sonde (`tests/native/quake1.c`) attend le résultat du moteur 2 400 s au plus après le début de la démo
    (1,9 image par seconde), et 2 700 s au plus en tout ; une image qui ne change plus pendant 120 s reste un échec. Le
    scénario donne quatre processeurs, attend PASS, la ligne du moteur et le débit, interdit BELOW, et se lance avec
    un accélérateur ; sans lui, il est sauté (`requires = accelerator`, `Scenario::missing_accelerator` : sous TCG,
    il finirait sur BELOW après 40 minutes). La CI le saute aussi, faute du jeu.
  - **Vérifié** : un run avec WHPX, quatre processeurs, QEMU tenu sur les cœurs de performance de l'hôte, sur `main`
    fe83857e et la sonde, sans correctif temporaire, sur un hôte au repos (les autres processus à 2 %) : « 4527 frames
    479.2 seconds 9.4 fps », « [quake] PASS », « xtask: PASS quake-timedemo (default, 4 CPUs) in 500.8 s » ; ni
    erreur ATA ni STOP. La case est cochée : les deux critères du M8 le sont.
  - **La vitesse.** 9,4 images par seconde, la moyenne du moteur sur toute la démo (au moins 9,0 à l'horloge de
    l'hôte). Elle ne se compare pas aux 4,7 à 6,4 des runs de mesure, comptés sur les 120 premières secondes : le
    débit y montait au fil des minutes (de 6,5 à 9,0 dans p5-4s). Ces runs avaient aussi les traces du moteur et
    un `main` plus ancien ; la part de chaque différence n'est pas mesurée, et c'est un seul run. Les 182 derniers
    blocs de `demo1.dem` (4 %) répètent une même image : l'image immobile des 31 dernières secondes.
  - **Ce qui reste.** KVM sous Linux, pas essayé. Le seuil de 20 images par seconde, au M10.
- **Mino est sous licence Apache 2.0** (`claude/licence-apache`, des docs ; l'ADR-007 acceptée par le mainteneur le
  2026-12-24, « Accepter Apache »).
  - **Avant.** Le mainteneur a mis `LICENSE` (Apache 2.0) dans le dépôt le 2026-12-24 ; le README, le site et
    `Cargo.toml` disaient encore MIT.
  - **Ce qui change.** Les trois disent Apache 2.0, et le README ce qu'elle permet, ce qu'elle demande et ce qu'elle ne
    couvre pas. ReactOS reste une spécification : son code ne se porte pas dans le noyau (ADR-007, règle 1 de
    `CLAUDE.md`). Le spike S4 du M9 doit prendre des sources permissives.
  - **Ce qui reste.** Avant de publier une version, relire win32k, qui suit souvent ReactOS (GPL) fonction par fonction :
    une partie en est-elle une traduction ? Ce qui le serait est à réécrire.
- **Quake avec les threads GUI libres, et l'horloge à la demande avec WHPX** (`claude/docs-m8-quake-p5`, M8, des
  docs ; [`compat/m8-smp.md`](compat/m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)).
  - **Mesuré** le 2026-12-23 (le point 4) et dans la nuit du 24 (p5, puis deux runs avec la PR 305), avec WHPX, QEMU
    tenu sur les cœurs de l'hôte, sur secteur, sans autre QEMU, les autres processus à 6 % de l'hôte au plus :
    quinze runs de `quake-timedemo`.
  - **Quatre processeurs ne font pas mieux qu'un.** Sur les cœurs de performance : de 5,0 à 6,7 images par seconde à
    un processeur, de 4,7 à 6,4 à quatre. Deux runs identiques diffèrent de 20 à 30 %. Le second critère du M8 n'est
    pas atteint.
  - **Deux lectures de « 4 cœurs de l'hôte ».** `--host-cores performance` (le masque 0xf) donne deux cœurs physiques
    à deux threads ; le masque 0x35, quatre cœurs distincts de deux classes (un run : 5,4, dans l'écart).
  - **Où va le temps.** À un processeur, le code de llvmpipe compilé à la volée prend environ 70 % du processeur ; à
    quatre, chaque processeur est inactif 35 à 38 % du temps, et ce code prend environ 1,8 fois plus de processeur
    par image (sans doute deux processeurs virtuels par cœur, une inférence). Le
    thread du moteur attend wined3d à chaque Lock et Unlock (des Sleep(0) dans `wined3d_resource_map` et
    `wined3d_resource_unmap`) : environ 120 ms par image, à un processeur comme à quatre.
  - **Estimé** : même répartie sans aucun coût, la rastérisation donnerait au plus 14 images par seconde sur quatre
    cœurs entiers, 10 sur les deux cœurs de performance.
  - **La PR 305 avec WHPX** ([`compat/m8-timers.md`](compat/m8-timers.md#lhorloge-à-la-demande-2026-12-23)) :
    environ 100 interruptions d'horloge par seconde et par processeur au lieu de 1 000 ; le débit dans l'écart (−2 %
    à un processeur, +6 % à quatre).
  - **Corrigé.** Sous WHPX, le drapeau HLT du moniteur de QEMU dit chaque AP arrêté et le processeur 0 actif, quoi
    qu'ils fassent. Les conclusions de l'étape 7 de `m8-smp.md`, relues par l'adresse : les AP inactifs des runs 4s et
    4p du 2026-12-18 et du troisième run de `d3d9-fps` tiennent ; l'estimation de 11 à 13 images par seconde est
    réfutée. `CLAUDE.md`, `m8-direct3d.md`, cette page et la feuille de route (la mesure du
    second critère seulement : la case reste vide, le seuil de 20 aussi) suivent.
  - **Vérifié** : les traces du moteur, les compteurs du noyau et le masque 0x35 étaient des correctifs temporaires,
    jamais commités ; la PR ne change que des docs.
  - **Ce qui reste.** Le critère est au mainteneur.
- **L'horloge n'interrompt que quand il le faut** (`claude/clock-one-shot`, M8, HAL et Ke ; ADR-028,
  acceptée le 2026-12-23 ; [`compat/m8-timers.md`](compat/m8-timers.md#lhorloge-à-la-demande-2026-12-23)).
  - **Avant.** 1 000 interruptions par seconde, même au repos. Pendant *Ghost Recon*, VirtualBox n'en livrait que 780 :
    son horloge prenait 28 s de retard en 97 s, et le son jouait à 78 % de sa vitesse.
  - **Ce qui change.**
    - Le minuteur de l'APIC est armé pour une interruption à la fois : le prochain tick de 10 ms, ou avant le premier
      timer de Ke (`hal::clock`, `ke::timer::TimerTable::next_due`), à une milliseconde au moins de la cible
      précédente. Un timer inséré avant la cible le réarme, par une IPI depuis un autre processeur.
    - Une échéance part de l'heure du TSC (`hal::timer::precise_time`). `interrupt_time`, GetTickCount et
      `KUSER_SHARED_DATA` donnent l'heure de la dernière interruption, qui a jusqu'à 10 ms : **ne pas en tirer un
      délai**.
    - Les autres processeurs interrompent à chaque tick de 10 ms. `set_resolution` et `CLOCK_INTERVAL_MS` n'existent
      plus.
  - **Vérifié** : les tests hôte de `hal` et `ke`, dont une simulation de l'horloge sur la roue ; dix-huit
    défauts plantés y sont tous trouvés, huit autres au démarrage. En CI, `smoke` et `smp-boot` comptent les
    interruptions au repos (31 en 300 ms au lieu de 300) et mesurent des attentes d'une milliseconde.
    `timer-resolution`, qui entre dans la matrice, voit Sleep(1) en 1,2 ms. `clock-rtc`, `smp-threads`, `wave-out` et
    `dsound` passent.
  - **Sous VirtualBox** (2026-12-23) : le mainteneur a joué une mission de *Ghost Recon*, le son est normal. La carte
    est à 100 % de sa vitesse, l'horloge virtuelle sans retard, pour 542 à 668 interruptions par seconde. C'est une
    seule mission, de cinq minutes environ.
  - **Ce qui reste.** Un programme qui dort une milliseconde en boucle demande encore près de 1 000 interruptions
    par seconde. Mesuré avec WHPX le 2026-12-24, sur Quake (l'entrée au-dessus).
- **Un son sans trou** (`claude/hda-steady-stream`, M8, `hda`, Io, Ke, Ps).
  - **Avant.** Le son de *Ghost Recon* était haché sous VirtualBox : 107 silences en 19 s.
  - **Ce qui change.** Une voix continue tant qu'il reste 1 Kio devant la lecture ; 32 descripteurs de 4 Kio ; la
    position lue en mémoire (*DMA position buffer*) ; `Requester::deliver`, `Request::finish` et
    `EThread::queue_user_apc` prennent le supplément de priorité d'IoCompleteRequest, 8 pour le son. Les causes :
    [`compat/m8-son.md`](compat/m8-son.md#un-son-sans-trou).
  - **Vérifié.** Les tests de `hda`, `io-manager` et `ke`, en local ; le jeu sous VirtualBox. En CI : `sound-busy`.
  - **Ce qui reste.** Les autres pilotes ne donnent pas de supplément. L'horloge à 1 000 Hz ralentit VirtualBox quand
    le jeu occupe le processeur : c'est l'entrée au-dessus.
- ***Ghost Recon* (GOG) au menu et en mission** (`claude/docs-ghost-recon-play`, M8 ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-jeu-gog-installé-au-menu-puis-en-mission-le-2026-12-23)).
  - **Fait.** Le 2026-12-23, sous VirtualBox : installé (1 772 s), menu principal, une mission jouée par le
    mainteneur, avec le son. SafeDisc n'intervient pas.
  - **Le premier critère du M8 est coché.** Le même jour, le mainteneur a rejoué une mission avec l'horloge à la demande
    (ADR-028), au son normal : la carte son à 100 %, aucun retard de l'horloge
    ([la partie](compat/ghost-recon.md#la-mission-rejouée-avec-lhorloge-à-la-demande-le-2026-12-23)). Il a ensuite
    fini la première mission, la souris corrigée
    ([le récit](compat/ghost-recon.md#la-première-mission-finie-la-souris-corrigée-le-2026-12-23)).
  - **Ce qui reste.** Le second critère du M8 (Quake à 20 images par seconde). Le banc `grgog.c` : l'installation
    visible, le mode silencieux étant refusé par l'installeur.
- **La souris de DirectInput au-delà du bord de l'écran** (`claude/win32k-mouse-past-edge`, M8, win32k).
  - **Avant.** La vue de *Ghost Recon* cessait de tourner quand le curseur, que le jeu ne montre pas, arrivait au
    bord : les crochets WH_MOUSE_LL recevaient un point borné à l'écran, dont `dinput` tire le mouvement.
  - **Ce qui change.** Ils reçoivent le point d'avant la borne (`win32k::mouse::Motion` ;
    [`compat/m8-directinput.md`](compat/m8-directinput.md#ce-que-fait-mino)).
  - **Vérifié.** Les tests de `win32k`, en local ; le jeu, sur une copie de la VM VirtualBox : la souris poussée
    24 fois de 60 pixels vers la droite, dans la même mission, tournait la vue 2 fois avant, 23 fois après. En CI :
    `dinput` (1200 pixels au-delà du bord).
  - **Ce qui reste.** ClipCursor, la souris exclusive.
- **Le son dans tous les formats** (`claude/hda-sample-rates`, M8, pilote `hda`).
  - **Avant.** Le pin de rendu ne prenait que 44,1 et 48 kHz en 16 bits. *Ghost Recon* demande 22 050 Hz : le
    SetFormat de son tampon primaire échouait et le jeu restait muet.
  - **Ce qui change.** Une voix prend 4 000 à 96 000 Hz, 8 ou 16 bits, mono ou stéréo, convertie au mélange par
    interpolation linéaire (`hda::stream` ; [`compat/m8-son.md`](compat/m8-son.md#les-formats-dune-voix)).
  - **Vérifié.** Les tests de `hda`, en local ; le jeu sous VirtualBox a du son. En CI : `wave-out` (22 050 Hz, et
    11 025 Hz en 8 bits mono, retrouvés dans `sound.wav`) et `dsound` (tampon primaire à 22 050 Hz).
  - **Ce qui reste.** Un filtre avant de baisser une fréquence ; le volume du mixer.
- **Toute la souris pour un jeu en plein écran sous VirtualBox** (`claude/vbox-mouse-full-screen`, M8, `vboxmouse`,
  win32k, le thread d'entrée brute).
  - **Avant.** L'intégration de la souris donne la place du pointeur de l'hôte, qui s'arrête au bord de la fenêtre :
    la vue de *Ghost Recon* aussi.
  - **Ce qui change.** Mino ne lit plus de positions absolues tant qu'un programme tient l'écran en plein écran :
    VirtualBox capture la souris au premier clic
    ([`compat/vbox.md`](compat/vbox.md#résolu--le-curseur-qui-bute-avant-le-haut-de-lécran-la-souris-absolue)).
  - **Vérifié.** Les tests hôte ; le jeu, sur une copie de la VM VirtualBox : `IMouse.AbsoluteSupported` passe à 0 avec
    son mode de 640×480, et revient à 1 quand il se ferme. Puis dans la fenêtre du mainteneur, une mission entière.
    La CI n'a pas de VMMDev.
  - **Ce qui reste.** Un programme en plein écran au mode du bureau n'est pas reconnu.
- **Les défauts de ReactOS corrigés sur une copie, `user32` d'abord** (`claude/xtask-reactos-fixes`, M8, xtask ;
  ADR-032 acceptée ; [`compat/corrections-reactos.md`](compat/corrections-reactos.md)).
  - **Avant.** *Ghost Recon* (GOG), installé, mourait avant de créer son moteur 3D : EnumDisplayDevicesA de ReactOS ne lit
    pas `cb` et écrit 256 octets après la structure de NT 4 que le jeu lui passe, sur sa pile.
  - **Ce qui change.** `xtask/src/reactos_fixes.rs` met sur les disques système une copie corrigée de `user32.dll` ;
    `third_party/` ne change pas. Un autre SHA-256, une relocalisation dans le code remplacé ou un code trop long
    arrête la construction.
  - **Vérifié** : cinq tests hôte d'`xtask`, dont un sur le fichier épinglé (sa somme de contrôle est celle que le
    calcul donne). `display-mode` appelle la fonction avec 168, 296 et 424 octets ; il entre dans la matrice de la CI.
    Relancé avec la copie corrigée (VirtualBox, 2026-12-23), le jeu arrive à son **menu principal**. Son noyau portait
    aussi les PR 289, 290 et 292, pas fusionnées ce jour-là, et un relevé temporaire des exceptions.
  - **Ce qui reste.** La cause est à ajouter au ticket CORE-12989 de ReactOS : le mainteneur s'en charge, le texte est
    prêt. Une mission jouable, l'autre moitié du premier critère du M8.
- **Les suites de pages d'une réservation cherchées, plus parcourues** (`claude/mm-vad-runs-lookup`, M8, `mm::vad`).
  - **Avant.** Chaque faute de page, chaque commit et chaque décommit parcourait les suites de la réservation depuis
    la première. En mission dans *Ghost Recon* (VirtualBox, 3 612 relevés en 195 s), ce parcours prenait environ
    17 % du processeur, pour 7 à 19 images par seconde.
  - **Ce qui change.** Les suites sont dans un `BTreeMap` clé sur leur début.
  - **Vérifié.** Les 190 tests de `mm` ; à part, sur l'hôte, un décommit, un commit et une recherche parmi 4 000 suites
    passent de 67 à 2,3 µs.
  - **Dans le jeu** (2026-12-24, trois essais de chaque noyau) : la part de `mm::vad` passe de 5 à 0,3 %, mais les images
    par seconde ne changent pas de façon mesurable (4,9 et 5,1), et les arrêts brefs restent
    ([la mesure](compat/ghost-recon.md#la-première-mission-finie-la-souris-corrigée-le-2026-12-23)).
  - **Les longs arrêts du jeu** (400 ms ou plus) sont ceux de Mesa, qui compile ses shaders à leur premier usage. Sa
    compilation rapide (`GALLIVM_PERF=nopt`) les raccourcit, mais coûte 16 % des images : pas retenue.
  - **Ce qui reste.** Mesurer dans Quake. Dans le jeu, sous VirtualBox, l'armement du minuteur de l'horloge
    (`hal::timer::arm`) prend 11 à 13 % des relevés.
- **Le DMA des disques ATA** (`claude/hal-ata-dma`, M8, HAL).
  - **Avant.** Même par blocs de 16 secteurs, 128 Kio prenaient 45 accès aux ports, et chacun arrête un processeur
    virtuel (0,2 ms sous VirtualBox à travers Hyper-V) : il restait arrêté les deux tiers du temps pendant
    l'installation de *Ghost Recon*.
  - **Ce qui change.**
    - `hal::ata::bus_master` : le contrôleur IDE (trouvé par sa classe PCI, `hal::pci::find_class`) lit et écrit la
      mémoire lui-même (READ DMA, WRITE DMA). 15 accès pour un secteur, 17 pour 128 Kio. Les secteurs passent par un
      tampon de 128 Kio par canal, que `ntoskrnl::disk` prend à Mm sous 4 Gio, avec la table des descripteurs, avant
      l'identification des disques.
    - `AtaDrive::identify` choisit le mode : DMA si le canal a un bus master et si le disque l'offre, un mode choisi ;
      sinon le PIO, comme avant. Le journal du démarrage le dit (« ATA secondary master: DMA »).
    - Un DMA qui échoue est refait en PIO sous le même verrou (l'ordre des écritures ne change pas), après une
      réinitialisation du canal si le disque attend encore son transfert, et le disque reste en PIO (« these sectors
      by PIO, and the next ones »). Un secteur illisible, que le PIO refuse aussi, garde le DMA.
    - Deux défauts corrigés au passage : une commande n'est plus refusée parce que la précédente avait échoué (ERR
      reste levé jusqu'à la suivante), et l'attente de 400 ns après le choix d'un disque se fait au TSC au lieu de
      quatre lectures de l'état.
    - Les scénarios `power-cut` et `sequential-file` tournent en CI.
  - **Vérifié** : les tests hôte de `hal::ata` conduisent le pilote sur un canal IDE modélisé (`ata::model` : les
    règles où QEMU, VirtualBox et la fiche du PIIX4 diffèrent). VirtualBox arrête la machine si le sens du
    contrôleur n'est pas celui de la commande, et QEMU l'ignore : seul un test hôte le voit. Quarante-quatre défauts
    plantés dans le pilote en CI, tous trouvés. Dans QEMU, avec les écritures par suites de secteurs : les quatre
    scénarios de persistance et `power-cut` passent en DMA ; un contrôleur qui ne démarre jamais son transfert donne
    le retour au PIO et les mêmes fichiers au second démarrage ; `persistence` échoue si le disque n'est pas en DMA
    ou s'il y renonce en route. `sequential-file` passe aussi, mais sur le disque RAM : il ne dit rien du DMA.
  - **Sous VirtualBox** (2026-12-23) : le DMA marche et lit environ deux fois plus vite, sur un seul essai de `main`
    ([la mesure](compat/ghost-recon.md#la-mission-rejouée-avec-lhorloge-à-la-demande-le-2026-12-23)).
  - **Ce qui reste.** Pas d'interruption : l'appelant tient
    le verrou du canal à DISPATCH_LEVEL ; il faudrait des demandes en file.
- **NtGdiGetTransform** (`claude/gdi-get-transform`, M8, win32k).
  - **Avant.** Sans ce service, GetOutlineTextMetricsW de `gdi32` rendait 0 (« NtGdiGetTransform failed! » au journal
    de plusieurs applications), et `gdiplus` ne créait aucune police. C'était aussi la cause du quatrième blocage de
    l'installeur GOG de *Ghost Recon*, l'exception flottante de l'entrée suivante.
  - **Ce qui change.** Les quatre matrices d'un DC (`win32k::gdi::dc::transform`), d'après la translation de ses
    origines, celle que suit le dessin.
  - **Vérifié en CI** : un test hôte de `win32k` ; le scénario `text` (GetTransform, GetOutlineTextMetricsW).
  - **Ce qui reste.** Les transformations du monde (NtGdiModifyWorldTransform) et les étendues d'un mode d'échelle.
- **Les exceptions flottantes du mode utilisateur** (`claude/ke-float-exceptions`, M8, HAL, Ke et `sys` ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-quatrième-blocage--une-exception-flottante-le-2026-12-23)).
  - **Avant.** Un programme qui démasque les exceptions x87 ou SSE se terminait à la première, avec
    `STATUS_ACCESS_VIOLATION`. L'installeur GOG de *Ghost Recon* s'arrêtait là, sous VirtualBox.
  - **Ce qui change.** #MF et #XM passent par la trame de trap (`hal::trap::USER_EXCEPTIONS`) et deviennent des
    exceptions `STATUS_FLOAT_*` (`ke::fpu::x87_exception`, `simd_exception`). Les seize premières vont au journal, avec
    FCW, FSW et MXCSR.
  - **Vérifié en CI** : les tests hôte de `ke::fpu` ; `S1FLT.EXE` (`tests/native/s1flt.c`, scénario `native`) ;
    l'auto-test de `smoke` (`x87_exception_self_test`), où un processus sans répartiteur finit avec
    `STATUS_FLOAT_DIVIDE_BY_ZERO`. Il ne couvre plus l'entrée des exceptions sans retour depuis le mode utilisateur
    (`hal::trap::entry_stub`) : plus aucun programme de test ne peut la prendre.
  - **La cause** était NtGdiGetTransform, sans handler (ci-dessus) : avec les deux corrections, sous VirtualBox,
    l'installeur ne lève plus d'exception flottante.
  - **Ce qui reste.** L'état x87 et SSE dans le `CONTEXT` livré, que lit un gestionnaire qui reprend le calcul.
- **`MEM_TOP_DOWN`, le premier blocage de *Ghost Recon* de GOG** (`claude/mm-mem-top-down`, M8, Mm et Ps ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-premier-blocage--mem_top_down-le-2026-12-23)).
  - **Avant.** Le premier run (WHPX) a montré l'installeur arrêté en 4 s sur « Out of memory. ». Le gestionnaire de
    mémoire de Delphi prend un bloc de plus de 264 Kio par VirtualAlloc(MEM_COMMIT | MEM_TOP_DOWN), et
    NtAllocateVirtualMemory refusait ce drapeau (STATUS_INVALID_PARAMETER).
  - **Ce qui change.**
    - `mm::virtual_alloc` : `AllocType::MEM_TOP_DOWN`, une plage sans base à la plus haute place libre ;
      `allocate_below` borne la recherche, dans les deux sens, par le `ZeroBits` de l'appelant (il était vérifié
      après coup, la plage rendue si elle dépassait).
    - `ps::ethread::create_teb` : un TEB va dans la plus haute page libre sous le PEB
      (`AddressSpace::allocate_highest_page`), où qu'elle soit. Il ne se cherchait que dans 16 Mio, que les blocs
      d'un programme peuvent maintenant remplir.
    - L'ancien chargeur ignore toujours le drapeau.
  - **Vérifié** en local : `cargo xtask lint`, les tests de `mm`, `ps` et `xtask` ; quatre mutations de Mm font échouer
    ses tests. Le scénario `mem-top-down` (`tests/native/topdown1.c`, AMD et Intel) tourne en CI seulement.
  - **Ce qui reste.** Le banc `grgog.c` attend des heures devant la boîte d'erreur d'un installeur : il doit
    s'arrêter aussitôt (la PR suivante). Puis un nouveau run, l'hôte sur secteur et libre : la cause est lue dans le
    code de l'installeur, pas encore confirmée par une installation qui passe ce point.
- **Les fichiers s'écrivent par suites de secteurs** (`claude/io-write-runs`, M8, Io).
  - **Avant.** Chaque secteur de 512 octets écrit était une commande ATA : 128 pour les 64 Kio d'un NtWriteFile. Sous
    VirtualBox, l'installeur de *Ghost Recon* écrivait 370 Kio par seconde. Le processeur virtuel y passait 78 % du
    temps arrêté, 7 100 fois par seconde, dont 6 100 pour les ports du disque.
  - **Ce qui change.** `BlockDevice::write_sectors`, que chaque couche transmet (`PartitionDevice`, `SectorCache`,
    `AtaDisk`, 256 secteurs par commande au plus) ; `FatVolume::write_into` écrit d'un coup les clusters qui se
    suivent. Les secteurs vont au disque dans le même ordre. Une suite qui échoue quitte toute la mémoire du cache.
  - **Vérifié** : tests hôte d'Io, dont un de `File` jusqu'au disque (64 Kio en une commande).
  - Avec les blocs de 16 secteurs de `hal::ata` (l'entrée suivante), c'est le premier des deux remèdes à la lenteur de
    l'installation de *Ghost Recon* sous VirtualBox. Avec les deux, 328 Mio copiés en 600 s au lieu de 3 048.
- **Le disque lu et écrit par blocs de 16 secteurs** (`claude/hal-ata-multiple`, M8, HAL).
  - **Avant.** Le pilote attendait chaque secteur, puis en passait les mots : deux accès aux ports par 512 octets, et
    chacun arrête un processeur virtuel.
  - **Ce qui change.** `hal::ata` passe par READ MULTIPLE et WRITE MULTIPLE : une attente et une chaîne de mots par
    bloc (`MAX_BLOCK_SECTORS`, 8 Kio). `identify` règle les blocs par SET MULTIPLE MODE, d'après ce que le disque
    annonce (le mot 47) ; un disque qui ne sait pas le faire, ou le refuse, garde les commandes d'un secteur à la fois.
  - **Vérifié** : tests hôte de `hal::ata` ; `persistence` demande des blocs de 16 secteurs, relit ses fichiers au
    second démarrage, puis `fsck.vfat`.
  - Avec les écritures par suites de secteurs (`claude/io-write-runs`), c'est le second des deux remèdes à la lenteur
    de l'installation de *Ghost Recon* sous VirtualBox.
- **Sleep(0) coûte le relèvement** (`claude/ke-yield-boost`, M8, Ke ;
  [`compat/m8-smp.md`](compat/m8-smp.md#un-thread-qui-cède-le-processeur-gardait-son-relèvement-2026-12-22-corrigé)).
  - **Le défaut.** `smp-count` expirait de temps en temps, avant la PR 273 comme après. Un thread relevé qui cédait
    le processeur à un pair (`Scheduler::yield_to_equal`) repartait avec un quantum neuf et gardait sa priorité.
    Des pairs qui se cédaient le processeur gardaient donc leur relèvement, et un thread prêt de leur base attendait
    le relèvement contre la famine, 4 à 5 s.
  - **Ce qui change.** Le thread qui cède finit son quantum (`end_quantum`), comme NtYieldExecution de ReactOS
    recalcule sa priorité. `tests/native/ncpu1.c` échoue sur un tour de 2 s ou plus.
  - **Vérifié** : trois tests hôte de `ke::sched` échouent sans la correction et passent avec. Les tests de `ke`
    passent, clippy et le noyau sans warning. En CI, `smp-count` passe dans 24 runs sur 24, le tour le plus long en
    3 ms ; sans la correction, 7 runs sur 24 avaient un tour de 4,3 à 5,0 s.
- **Un nom d'objet vide est l'absence de nom** (`claude/ob-empty-name`, M8, Ob ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-deuxième-blocage--un-nom-dobjet-vide-le-2026-12-23)).
  - **Le défaut.** `CreateEventW(L"")` échouait avec ERROR_INVALID_HANDLE : le nom vide désignait `\BaseNamedObjects`
    lui-même. Le second étage de l'installeur de *Ghost Recon* (GOG) en mourait à son démarrage.
  - **Ce qui change.** `ob::insert_object` crée l'objet sans nom, comme ReactOS, pour tous les types d'objets.
  - **Vérifié** : un test hôte d'Ob, qui échoue sans la correction ; le scénario `empty-object-name`
    (`tests/native/noname1.c`) attend la CI.
- **GetRegionData** (`claude/gdi-region-data`, M8, win32k ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-troisième-blocage--getregiondata-le-2026-12-23)).
  - **Le défaut.** NtGdiGetRegionData n'avait pas de handler et rendait 0. `gdiplus`, qui dessine un bitmap à travers
    une région de découpage, lisait au-delà d'un bloc vide ; l'installeur de *Ghost Recon* (GOG) en mourait.
  - **Ce qui change.** `rgnobj::data` rend l'en-tête et les rectangles de la région, rangés en bandes par
    `Region::bands` : une région garde ses rectangles dans un ordre quelconque, les programmes attendent des bandes.
  - **Vérifié** : les tests hôte des bandes ; quatre mutations les font échouer. En CI, le scénario `region-data`
    (`tests/native/rgndata1.c`).
- **Le journal d'une lecture du disque qui échoue** (`claude/ata-failure-log`, M8, HAL et Io ;
  [`compat/m8-smp.md`](compat/m8-smp.md#une-lecture-du-disque-qui-échoue-sous-whpx-2026-12-22-ouvert)).
  - **Avant.** Une lecture du disque système a échoué une fois sous WHPX dans un run de Quake (« READ SECTORS …
    device error (status 0x50, error 0x00) ») : le disque avait fini la commande avant le pilote. Le journal ne disait
    ni le secteur où en était le pilote, ni ce que le disque en disait.
  - **Ce qui change.** Une commande de données arrêtée en route rend `AtaError::Transfer` : le secteur attendu, le
    compte et le LBA du disque, son état relu huit fois en 1 ms, la commande précédente du canal, et une lecture de
    ces registres d'après le disque de QEMU (`TransferError::reading`). Io l'écrit dans sa ligne. Rien de plus sur
    le chemin du succès que l'inscription de la commande précédente ; aucune relance.
  - **Vérifié.** Les tests hôte de `hal::ata` (13) et d'Io ; deux mutations de la lecture les font échouer ; le noyau
    se construit sans avertissement. Deux runs d'une boucle de lecture sous WHPX (192 Mio) n'ont rien reproduit.
  - **Ce qui reste.** La cause, au prochain échec : le rejeu de `rep insw` que le code de QEMU permet, après l'échec
    de l'écriture des registres, est écarté pour ce run (la sortie de QEMU n'a pas l'erreur qu'il laisserait) ; un
    disque en avance pour une autre cause, une commande ignorée derrière un DRQ laissé levé, ou un compte plus court,
    restent ouverts. Des données fausses sans erreur sont possibles d'après QEMU, pas vues. La lecture par DMA est
    une question au mainteneur.

- **La capture** (`claude/hda-capture-main`, M8, le son ; ADR-030 acceptée, sans nouvelle ADR ;
  [`compat/m8-son.md`](compat/m8-son.md#la-capture-le-sixième-pas)).
  - **Avant.** La PR 274 (`claude/hda-capture`) visait `claude/hda-mixing` ; elle y a été fusionnée après la PR 272
    dans `main`, et la capture n'est pas arrivée dans `main`. Cette branche, partie de `main`, la reprend telle
    quelle.
  - **Ce qui change.**
    - Ce que l'espace utilisateur épinglé demande (`wdmaud.drv`, `mmixer`, `mmebuddy`) et ce que QEMU donne en
      entrée (le pilote `wav` n'en a pas, `none` donne du silence au rythme du flux) écrits d'abord, dans
      `compat/m8-son.md`.
    - `hda::codec::find_input`, `configure_input` ; `hda::controller::Direction` (les flux d'entrée sont les
      premiers descripteurs) ; `hda::device` (ancien `hda::output`) amène la sortie et l'entrée, sur un contrôleur
      commun ; l'anneau d'entrée rempli de 0xA5 avant chaque départ (`UNWRITTEN`).
    - `hda::capture` : le pin de capture (une instance), ses lectures IOCTL_KS_READ_STREAM finies pleines ; l'anneau
      donne des trames entières, une lecture qui coupe une trame laisse la suite à la suivante ; états, KSRESET,
      annulation, fermeture ; `hda::CapturePinFile`.
    - `ks::audio::duplex_filter` (pins 3 et 4, nœud ADC), `abi::ks` (KSCATEGORY_CAPTURE, KSNODETYPE_ADC,
      KSNODETYPE_LINE_CONNECTOR) ; `ntoskrnl::sound` inscrit l'interface de capture et pompe les deux flux.
    - Io : `io::request::Completed::writes`, des octets écrits à une autre adresse que le tampon de sortie (le `Data`
      d'un KSSTREAM_HEADER), par `sys::io_call` ; les fins existantes passent par `Completed::new`.
    - `xtask` : `audio = hda-duplex` (`-audiodev none`, le codec `hda-duplex`) ; `xtask/src/qemu.rs` touché pour la
      carte son seulement (la session SMP prévenue).
    - Le scénario `wave-in` (`tests/native/wavein1.c`), dans la matrice de la CI.
  - **Vérifié** en local : fmt, le noyau et son clippy sans warning, les tests et le clippy de `hda`, `ks`,
    `io-manager`, `abi` et `xtask` ; `wavein1.c` compilé par MinGW avec `-Werror`. Le scénario tourne en CI
    seulement.
  - **Limites dites.** La CI ne vérifie pas le contenu d'un son capté (QEMU ne donne que du silence sans l'hôte) :
    le rythme, les tailles, la copie et la fin des tampons, oui. waveInGetPosition n'est pas servi par le
    `mmebuddy` épinglé. Le mixer n'a pas de sources d'enregistrement (une limite de `mmixer` sur un seul filtre).
  - **Ce qui reste.** Deux fréquences à la fois (le rééchantillonnage) ; le volume du mixer appliqué aux données ;
    un MUX et des sources d'enregistrement.
- **QEMU tenu sur une classe de cœurs de l'hôte** (`claude/m8-host-cores`, M8, `xtask`).
  - **Avant.** Sur l'hôte du mainteneur (2 cœurs de performance, 8 d'efficacité), une mesure sans affinité a le temps
    des uns ou des autres : Quake de 2,5 à 5,4 images par seconde. Les runs du 2026-12-18 posaient l'affinité à la
    main, juste après le démarrage de QEMU.
  - **Ce qui change.** `--host-cores performance|efficiency` (`run`, `test`), sous Windows : la classe d'efficacité
    de chaque cœur (GetLogicalProcessorInformationEx), l'affinité de QEMU posée juste après son démarrage, relue,
    et dite dans la sortie (« QEMU held on the host's performance cores: logical processors 0-3 (mask 0xf) »).
    Un hôte d'une seule classe la refuse ; un QEMU qui n'a pas pu être tenu est arrêté. Ailleurs que sous Windows,
    l'option est refusée.
  - **Vérifié** : les tests de `xtask` (la classe la plus haute et la plus basse, les plages, le tampon de Windows, les
    processeurs de cet hôte comptés une fois) ; deux `smoke` avec WHPX, tenus sur l'une et l'autre classe.
- **Le verrou de USER, les threads GUI libres** (`claude/m8-gui-smp`, M8, win32k et Ke ; ADR-031 acceptée ;
  [`compat/m8-smp.md`](compat/m8-smp.md#étape-8--le-verrou-de-user-les-threads-gui-libres-adr-031)).
  - **Avant.** Un thread GUI restait sur le processeur de démarrage (ADR-029). Le `DllMain` de l'ICD fait de chaque
    thread un thread GUI, et llvmpipe rastérisait donc sur le seul processeur 0.
  - **Ce qui change.**
    - `win32k::user_lock` : un `KGuardedMutex` qui retient son propriétaire, pris par `sys::dispatch` pour chaque
      service de win32k, par les rappels de fin de thread et de processus, par le thread d'entrée brute et par le
      vidage du lot de GDI après un rappel.
    - Il est rendu le temps d'un rappel en mode utilisateur (`callback::user_mode_callback`) et des deux attentes
      de win32k (`queue::wait`, la réponse d'un envoi dans `sent`).
    - `ke::sched::pin_current_thread` et `Thread::pinned` sont retirés. Le rappel de fin d'un processus ne change
      plus de processeur.
  - **Vérifié** : le scénario `gui-smp` (dans la CI, avec quatre scénarios GUI à `--smp 4`) échoue sur `main`
    (« not parallel ») ; les tests hôte de `ke`, `win32k` et `ps` passent. Sans le verrou à l'entrée des services
    (une mutation jetable), chaque scénario s'arrête au premier service qui rend le verrou (STOP 0x1E). Le reste est
    dans la CI.
  - **Pas encore** : la mesure de Quake avec le verrou, à 1 et 4 processeurs, sur les cœurs de performance de
    l'hôte et avec un modèle de CPU qui a SSSE3 et SSE4 ; l'attente du verrou y sera comptée.
- **Le détecteur des voix de `sound-mix`** (`claude/sound-mix-cut`, M8, le son, `xtask` ;
  [`compat/m8-son.md`](compat/m8-son.md#le-mélange-le-cinquième-pas)).
  - **Avant.** Un run de la CI (Intel, le 2026-12-22) a échoué : « voice 660 Hz: one run expected, 2 found: 80–1100
    ms, 1290–1300 ms ». La seconde suite est la fenêtre de la remise à zéro de la voix (106 490 octets, 1 287 ms
    dans le fichier) : le flanc du 770 Hz coupé, qui monte vers 770 Hz, passait 2 000 à 660 Hz. Un son juste,
    synthétisé, en donne autant à 16 % des coupures. La PR de ce run ne change que le compte rendu des échecs de
    WHPX ; le pilote est mis hors de cause par déduction (la fenêtre tombe à la remise à zéro), le `sound.wav` de ce
    run n'ayant pas été gardé.
  - **Ce qui change.** `xtask::wav::holds` : une fenêtre tient une voix quand l'amplitude de sa fréquence dépasse
    2 000 et celle des fréquences à 66,7 Hz de part et d'autre (les premiers zéros de la fenêtre de Hann de 30 ms).
    La CI garde `sound.wav` avec les journaux.
  - **Vérifié** : les tests de `xtask::wav` ; `a_voice_reset_leaves_no_stray_window` échoue avec l'ancien détecteur
    (le message du run), `a_replay_after_a_voice_reset_is_found` (10 ms de 660 Hz rejoués, retrouvés à leur place)
    passe avec les deux. En balayage, sans les garder en tests : 0 fenêtre parasite sur 1 323 coupures (216 avant),
    0 reprise manquée sur 3 087. Le scénario tourne en CI ; un `sound-mix` vert n'y prouve rien (l'échec venait une
    fois sur six).
  - **La limite.** Une voix qui joue avec une plus forte à 110 Hz d'elle ne compte qu'au-dessus de 30 % environ de
    celle-ci (le cas ne se présente pas dans `sound-mix`, où 660 et 770 Hz se suivent).
- **Le mélange de plusieurs flux** (`claude/hda-mixing`, M8, le son ; ADR-030 acceptée, sans nouvelle ADR ;
  [`compat/m8-son.md`](compat/m8-son.md#le-mélange-le-cinquième-pas)).
  - **Ce qui change.**
    - Le pin du flux a huit instances (`hda::STREAMS`, `ks::audio::render_filter`) ; chacune est une voix de
      `hda::stream::Playback`, avec sa file, son état KS, ses positions, sa remise à zéro et ses annulations.
    - Le bus : 16 bits stéréo à la fréquence du premier pin ouvert ; un pin d'une autre fréquence est refusé à sa
      création (`STATUS_NO_MATCH`), un pin mono est joué sur les deux canaux. Le DMA tourne tant qu'une voix est à
      RUN, sans redémarrer pour la seconde.
    - La somme en 32 bits par échantillon, l'anneau tenu aux bornes de 16 bits ; la part non jouée d'une voix qui
      s'arrête, se remet à zéro, est annulée ou se ferme est retirée exactement, les autres voix intactes.
    - Une écriture qui finit au milieu d'une trame est complétée de silence (les positions comptent ces octets).
    - `xtask` : la clé `voice = HZ MS` (ou `HZ MIN-MAX`), des tons superposés retrouvés par une DFT de Hann par
      fenêtre (`xtask::wav::voices`), les voix suivantes pendant la première, aucune somme qui fait le tour. Deux
      lignes de `xtask/src/qemu.rs` (la session SMP prévenue).
    - Le scénario `sound-mix` (`tests/native/mix1.c`, deux processus), dans la matrice de la CI.
  - **Vérifié** en local : fmt, le noyau sans warning, les tests de `hda`, `ks` et `xtask` (wav, scenario) ; deux
    mutations du mélange (une somme qui écrase, un retrait qui ne retire rien) font échouer 9 et 7 tests de
    `hda::stream`. Le scénario tourne en CI seulement.
  - **Ce qui reste.** La capture (`waveIn`, la PR suivante) ; deux fréquences à la fois (le rééchantillonnage) ;
    le volume du mixer appliqué aux données.
- ***Ghost Recon* 1.4 de GOG, le premier critère du M8** (`claude/m8-ghost-recon-gog`, M8, `xtask` et un banc ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#la-version-gog-14-du-mainteneur-le-2026-12-22)).
  - **Avant.** Le mainteneur a l'installeur GOG 1.4 depuis le 2026-12-22 (Inno Setup 5.5.7, signé par GOG) et a
    demandé de lancer ce qui reste du M8 : le menu principal, puis une mission jouable.
  - **Ce qui change.**
    - `cargo xtask fetch-ghost-recon-gog --from FICHIER` (`xtask/src/ghost_recon_gog.rs`) : l'installeur vérifié
      (taille, SHA-256) et copié dans `third_party/ghost-recon/gog/` ; `requires = ghost-recon-gog` (avec `icd`)
      le met dans `C:\GOG` du disque de l'ICD, avec tout l'arbre de ReactOS et 1 400 Mio libres.
    - Le banc `tests/native/grgog.c` : l'installation en silence (`/VERYSILENT`), son journal imprimé, les sections
      de `GhostRecon.exe` (aucune `stxt`), le service `secdrv` (absent seulement sur l'erreur 1060), les fichiers
      de SafeDisc signalés et laissés, `GhostRecon.exe` comparé à celui de l'installeur (taille, MD5),
      `dbghelp.dll` renommé, puis le jeu avec `-nointro`, regardé 600 s ; `secdrv` et `drvmgt.dll` surveillés
      pendant le jeu.
    - Le scénario `ghost-recon-gog`, hors CI, à part du plancher du CD ; la carte son (`audio = hda`), le jeu
      important `dsound`. Ses marqueurs s'arrêtent à l'installation jusqu'au premier run.
    - Le contenu de l'installeur, lu dans son index sans rien exécuter (`compat/ghost-recon.md`) : aucun
      redistribuable de Microsoft ; `drvmgt.dll` et `secdrv.sys` vont dans le répertoire du jeu.
  - **Ce qui reste.**
    - `drvmgt.dll` et `secdrv.sys` restent dans le répertoire du jeu, tels que GOG les livre (la décision de la
      session du M8, le 2026-12-22) ; le banc vérifie que `GhostRecon.exe` est celui de l'installeur (taille, MD5),
      puis, pendant le jeu, que `secdrv` reste absent et `drvmgt.dll` non chargé : sinon, le run échoue.
    - Une lecture du disque a échoué sous WHPX dans un run de Quake (« io: ATA … device error ») : le scénario
      interdit ces lignes (le run se refait, et la session du multiprocesseur en est avertie), et le banc compare
      aussi aux hachages de l'installeur ses quatre plus gros fichiers et une carte.
    - Le premier run (WHPX), quand l'hôte est libre ; puis les blocages un à un, chacun dans sa PR avec son test.
    - Fait le 2026-12-23 (`claude/bench-stuck-dialog`) : le banc arrête l'installeur, et fait échouer le run, devant
      un dialogue resté 30 s, ou si rien n'est installé (`tests/native/dialog_watch.h`, scénario `stuck-dialog` dans
      la CI) ; il attendait la fin du délai, 4 heures.
  - **Vérifié.** Les tests de `xtask` (116) et son clippy ; trois mutations (la taille du fichier copié, `icd`
    exigé, un seul jeu sur le disque de l'ICD) font échouer les tests ; `grgog.c` compile sous `-Werror` (GCC 16 de
    MSYS2). Sur l'hôte, un harnais hors du dépôt a passé au MD5 du banc les vecteurs de la RFC 1321, un fichier de
    200 000 octets (comme `hashlib`) et le `GhostRecon.exe` décompressé de l'installeur, et a vu un `DRVMGT.DLL`
    factice chargé ; trois mutations (une constante, le bourrage, la comparaison du nom) le font échouer. Les imports
    de `GhostRecon.exe` sont tous exportés par les DLL de ReactOS. Aucun run encore.
- **Les mesures à quatre processeurs** (`claude/m8-smp-measure`, M8, des docs ; ADR-029 acceptée ;
  [`compat/m8-smp.md`](compat/m8-smp.md#étape-7--les-mesures-à-quatre-processeurs)).
  - **Mesuré** les 2026-12-17 et 18 avec WHPX, sur `main` 68c0078d (puis 89da71a6 pour les runs tenus sur une
    classe de cœurs), sur secteur, sans autre QEMU. La charge des autres processus était relevée, et un run chargé
    était refait.
    - `d3d9-fps` : à quatre processeurs, la scène fait 39,6 et 40,5 images par seconde (5,2 et 5,5 avant le lot
      de shootdowns) et StretchDIBits de 800×600 prend 3,4 et 4,9 ms (119 et 125 avant). À un seul processeur, la
      scène fait 44 et 51 images par seconde.
    - `quake-timedemo` : 2,2 à 2,3 images par seconde à quatre processeurs (trois runs), 2,3 à un seul. Un run à
      quatre processeurs a fait 3,7.
    - Les cœurs de l'hôte (2 de performance, 8 d'efficacité) : avec QEMU tenu sur les cœurs de performance, Quake
      fait 5,4 images par seconde à quatre processeurs et 5,0 à un seul ; sur les cœurs d'efficacité, 2,5. Sans
      affinité, les runs ont le temps des cœurs d'efficacité ; le run à 3,7 a eu les cœurs de performance pendant
      une partie du run. Aucun thread ne tourne sur les AP dans les runs relevés (600 relevés chacun).
  - **Le second critère du M8 n'est pas atteint.** Les threads de llvmpipe sont des threads GUI : le `DllMain` de
    l'ICD pose un crochet WH_CALLWNDPROC sur chaque thread qui démarre (`stw_tls_data_create` de Mesa), et Mino
    garde les threads GUI sur le processeur de démarrage. Les relevés du processeur 0 par le moniteur de QEMU, les
    trois AP restant inactifs (par leur adresse ; corrigé le 2026-12-24) :
    - la rastérisation de llvmpipe, 66 % ;
    - le thread de wined3d, 24,8 % ;
    - les fautes de pages à zéro, 5,3 % ;
    - StretchDIBits, moins de 1 % ;
    - les vidages de la scène, rien de visible (ni les fonctions qui vident, ni le travail par scène des threads de
      rastérisation ; le nombre de scènes par image n'est pas compté) ;
    - les traces, environ 8 %.
  - **Vérifié** : les traces (`r_speeds` et `host_speeds` du moteur, la conversion de chaque thread GUI) étaient
    temporaires et sont retirées ; la PR ne change que des docs.
  - **Au mainteneur**, trois suites possibles :
    - libérer les threads GUI, par un verrou global de USER, ou en ne menant un thread GUI au processeur de
      démarrage que le temps d'un appel à win32k ;
    - un correctif de l'ICD, qui serait un contournement ;
    - revoir le critère : même répartie, la rastérisation ne donnerait que 4,5 à 5,4 images par seconde sur les
      cœurs d'efficacité, 11 à 13 sur les deux cœurs de performance (estimé). Corrigé le 2026-12-24 : réfuté par
      la mesure (l'entrée « Quake avec les threads GUI libres »).
- ***Ghost Recon* depuis le CD du mainteneur, jusqu'au contrôle de SafeDisc** (`claude/m8-ghost-recon-safedisc`,
  M8, `xtask` et un banc ;
  [`compat/ghost-recon.md`](compat/ghost-recon.md#le-cd-du-mainteneur-safedisc-v2-le-2026-12-12)).
  - **Avant.** Le premier critère du M8 vise la version GOG 1.4. Le mainteneur n'a que le CD de 2001, protégé par
    SafeDisc v2 : il a choisi le 2026-12-12 de l'essayer jusqu'au contrôle de SafeDisc, sans le contourner.
  - **Ce qui change.**
    - `cargo xtask fetch-ghost-recon --from DIR` (`xtask/src/ghost_recon.rs`) : 35 fichiers vérifiés (taille,
      SHA-256) et copiés dans `third_party/ghost-recon/`, sans `directx8\` ni `ubicom\` ; `requires = ghost-recon`
      les met dans `C:\GRECON`. `data2.cab` va tel quel (le choix du mainteneur, le précédent d'OpenOffice).
    - Le banc `tests/native/grbench.c` : l'InstallShield 6 du CD au bout (le bouton par défaut ; No aux dialogues
      de DirectX ou d'ubi.com), `dbghelp.dll` renommé puis vérifié absent, le jeu lancé avec `-nointro` et regardé
      240 s.
    - Le scénario `ghost-recon`, hors CI, est un plancher au blocage : la faute RPC 0x3e6 du gestionnaire des
      services, aucune fenêtre en 240 s, puis la fin des deux processus du jeu, que le banc termine. Le NMI à ce
      marqueur relève les threads sous TCG ou KVM, pas sous WHPX : le plancher ne l'attend pas.
    - Les corrections de Mino que l'installation demandait sont dans leurs PR : 247 (ses tests dans la 256), 259,
      262 et 263.
  - **Ce qui reste.**
    - Le blocage est un défaut du `services.exe` de ReactOS : un service de pilote n'a pas de descripteur de
      sécurité, et QueryServiceObjectSecurity le passe NULL à `ntdll`. Rien à faire dans Mino. L'étape suivante
      serait NtLoadDriver pour `secdrv.sys`, que Mino n'a pas.
    - L'invité s'arrête plusieurs secondes au démarrage d'un processus sous WHPX (la boucle du banc muette pendant
      4,4 s au run 8), d'où l'échec du run 6 : à diagnostiquer, dans une tâche à part.
    - Le critère du M8 attend toujours la version GOG 1.4.
  - **Vérifié** (WHPX).
    - Le run 11 (2026-12-18, seul sur l'hôte, la tête de la branche : `main` avec les PR 259 et 263) : le scénario
      tel qu'il est commité passe en 3 754 s. L'installation finit avec le code 0 en 3 279 s (l'horloge de
      l'invité ; 955 Mio, 5 578 fichiers, aucune copie forcée), puis la faute 0x3e6 et aucune fenêtre du jeu en
      240 s.
    - Le run 10 (2026-12-17, 186d7f85, sans la PR 259, l'hôte chargé par d'autres sessions) a échoué sur le
      temps : `Setup.exe` tournait encore à la limite du banc (11 000 s), avec 724 Mio et 4 168 fichiers
      installés, 4 249 copies forcées. Le run 11 l'a refait sans rien changer au scénario.
    - Le run 9b (2026-12-17, sans traces, la branche avec `main` et la PR 263, sans la PR 259, l'hôte chargé par
      d'autres QEMU) : chaque marqueur du plancher, dans l'ordre ; l'installation finit avec le code 0 en 8 115 s,
      avec 5 668 copies forcées faute de renommage, puis la faute 0x3e6 et aucune fenêtre en 240 s. Le NMI n'y a
      rien relevé (WHPX), et le scénario l'attendait : il ne l'attend plus.
    - Les runs 7 et 8 passaient la même route, le run 8 avec des traces temporaires (jamais commitées) qui ont
      montré la faute dans `services.exe` et la course du run 6.
- **La fin d'un thread annule ses E/S** (`claude/io-cancel-thread-end`, Io et Ps ; IoCancelThreadIo ;
  [`compat/m5-csrss.md`](compat/m5-csrss.md), écarts des tubes nommés).
  - **Avant.** Une demande en attente d'un thread qui se termine restait dans la file de son pilote. Une lecture de
    tube ne finissait qu'à l'arrivée de données, qu'elle ne prenait pas, sans rien écrire dans le processus : un autre
    thread qui attendait son événement ou son OVERLAPPED attendait jusque-là (`STATUS_PENDING`, ERROR_IO_INCOMPLETE).
  - **Ce qui change.**
    - Ps tient les E/S de chaque thread (`ps::thread_io::ThreadIo`, la IrpList) ; `exit_thread` les annule après le
      rappel de win32k, comme PspExitThread (`ThreadIo::cancel_all`).
    - `sys::io_call` inscrit chaque demande dans la liste de son thread (`ThreadRequest` : des références faibles,
      la demande annulée par le `cancel` de son fichier, celui de NtCancelIoFile).
    - Une demande finie après le début de la fin de son thread écrit encore son bloc d'état et signale ses
      événements, sans APC de fin (ses APC sont déjà vidées). Un espace d'adresses rendu n'est pas touché : la
      copie passe par le rundown du processus.
    - Scénario `pipes` : un thread qui se termine pendant une lecture asynchrone ; l'événement est signalé, l'OVERLAPPED
      dit ERROR_OPERATION_ABORTED (995), et l'écriture suivante va à la lecture suivante.
  - **Vérifié** (2026-12-17) : `kernel/ps` (2 tests de `thread_io`), `io-manager` ; noyau construit. Le scénario
    `pipes` tourne en CI (AMD et Intel), pas sur ce PC. Une mutation en CI (le 2026-12-17, sur une branche jetable :
    `exit_thread` sans `cancel_all`) le fait échouer sur AMD et Intel : « thread 0, event 258, result 0, error 996 »,
    l'écriture suivante allant quand même à la lecture suivante.
  - **Pas encore** : l'attente d'IoCancelThreadIo que les pilotes finissent les demandes annulées (ceux de Mino les
    finissent dans l'appel) ; les routines d'annulation (IoSetCancelRoutine).

- **Le renommage des fichiers** (`claude/io-fat-rename`, M8, Io ;
  [`compat/applications.md`](compat/applications.md#le-renommage-des-fichiers-filerenameinformation-le-2026-12-12)).
  - **Avant** : NtSetInformationFile(FileRenameInformation) rendait STATUS_NOT_IMPLEMENTED, et MoveFileEx de
    `kernel32` copiait puis effaçait chaque fichier. L'installeur InstallShield 6 de *Ghost Recon* a fait 3 157 copies
    forcées dans ses 504 premiers Mio (run du 2026-12-12 avec WHPX, coupé à 7 762 s par la mise en veille de l'hôte).
    Avec le renommage, il finit en 8 617 s (965 Mio, 5 686 renommages, aucune copie forcée).
  - **Ce qui change** : `sys::file::rename_file` (un nom seul, un chemin complet, un nom relatif à RootDirectory) ;
    `io_manager::Volume::rename` sous le verrou des FCB (collision, remplacement, cible ouverte refusée ; ouvertures,
    effacement en attente, verrous et objet fichier qui suivent) ; `Volume` compte les objets fichiers de chaque
    fichier ; `FatVolume::move_entry` (les entrées du nouveau nom, puis l'ancienne effacée sans sa chaîne) ;
    `io_manager::File` change de chemin et d'entrée.
  - **Vérifié** : `kernel/io/src/rename_tests.rs` (cinq tests, dont deux renommages en même temps par un même objet
    fichier ; dix mutations détectées) ; scénario
    `file-rename` (`tests/native/rename1.c` : MoveFileW, MoveFileExW, NtSetInformationFile directement).
  - **Pas encore** : un répertoire, un fichier qu'un autre objet fichier désigne, un fichier tenu par une section
    d'image (STATUS_NOT_IMPLEMENTED : `kernel32` copie comme avant).

- **Une suite de pages en un seul shootdown** (`claude/m8-smp-tlb-batch`, M8, Mm, HAL ; ADR-029 acceptée ; au-dessus
  de la PR des processeurs annoncés ; [`compat/m8-smp.md`](compat/m8-smp.md#étape-4--ipi-et-tlb-shootdown)).
  - **Avant.** Chaque page retirée des tables demandait son shootdown. Sous WHPX, une IPI à un AP arrêté coûte
    250 µs environ : le StretchDIBits de 800×600 de `d3d9-fps` prenait 120 ms à quatre processeurs, contre 7 à un
    seul, le pool rendant une à une les pages de la copie de l'image.
  - **Ce qui change.**
    - `mm::TlbBatch`, comme la liste de vidage de NT : l'étendue touchée dans un répertoire et 64 pages physiques
      au plus, rendues à la base PFN après l'invalidation (`MmPageTables::unmap_page_batched`). Le pool, les piles
      noyau, les vues du système, le décommit, la libération et la protection d'une plage, le retrait d'une vue
      passent par lui.
    - `hal::tlb::Scope::Range` : une cible invalide la suite page par page jusqu'à 32 pages (`RANGE_PAGES`), tout
      son TLB au-delà ; `hal::tlb::shootdowns` les compte.
    - `ntoskrnl::smp::check_batched_shootdown` : 4 Mio du pool rendus, au plus un shootdown par lot ; la moitié
      haute de `check_shootdown` change la seconde page d'une suite. Scénario `tlb-shootdown`.
  - **Vérifié** (2026-12-12, TCG).
    - `tlb-shootdown` : 16 shootdowns pour 1 009 pages rendues.
    - Mutations : un lot d'une page (1 009 shootdowns, `tlb-shootdown` échoue) ; une cible qui n'invalide que la
      première page de la suite (l'AP lit l'ancienne seconde page).
    - Le 2026-12-13, après la fusion de la pile : `cargo fmt`, clippy du noyau, tests hôte de `hal` et `mm` ;
      `tlb-shootdown` tourne dans la CI.
  - **Depuis** : les mesures à quatre processeurs, faites le 2026-12-18 (plus haut).
- **Les programmes voient les processeurs** (`claude/m8-smp-processors`, M8, Ps, Ke, Cm ; ADR-029 acceptée ;
  au-dessus de la PR de Ke sur tous les processeurs ;
  [`compat/m8-smp.md`](compat/m8-smp.md#étape-6--le-nombre-annoncé)).
  - **Avant.** Ke ordonnançait sur tous les processeurs, mais SystemBasicInformation et le PEB disaient 1 : le
    `kernel32` de ReactOS rendait un processeur à GetSystemInfo et le masque 1, et llvmpipe ne prenait pas de
    threads.
  - **Ce qui change.**
    - SystemBasicInformation et le PEB (`NumberOfProcessors`) disent les processeurs démarrés
      (`hal::pcr::active_mask`) ; la ruche HARDWARE reçoit `CentralProcessor\N` et `FloatingPointProcessor\N`
      des AP (`ntoskrnl::hardware::add_processors`, `processor_values`).
    - Ps : l'affinité d'un processus (`EProcess::affinity`, `set_affinity`, héritée de son créateur) et d'un
      thread (`EThread::affinity`, `set_affinity`, `apply_affinity`), le processeur préféré
      (`set_ideal_processor`, `next_ideal_processor`) ; ProcessBasicInformation et ThreadBasicInformation les
      rendent ; NtSetInformationProcess(`ProcessAffinityMask`), NtSetInformationThread(`ThreadAffinityMask`,
      `ThreadIdealProcessor`) ; `abi::process` (classes 21, 4, 13, MAXIMUM_PROCESSORS).
    - Ke : `set_thread_affinity` (un autre thread changé sous le verrou, le thread courant par
      `set_current_affinity`), `pin_current_thread` (`Thread::pinned` : un thread GUI reste sur le processeur de
      démarrage, son affinité gardée par Ps).
    - Scénario `smp-count` (`tests/native/ncpu1.c`) ; l'autotest de SystemBasicInformation suit les processeurs
      démarrés.
  - **Vérifié** (2026-12-12, TCG, sur secteur).
    - `smp-count` passe sur AMD et Intel (APIC IDs 0 1 2 3).
    - Mutations : SystemBasicInformation qui dit 1, `smp-count` échoue (GetSystemInfo, GetProcessAffinityMask) ;
      Ke qui ne suit pas l'affinité du thread courant, `smp-count` échoue (le même APIC ID sur chaque
      processeur) ; un thread épinglé qui suivrait son affinité, le test hôte
      `a_pinned_thread_keeps_the_boot_processor_whatever_its_affinity` échoue.
    - `cargo xtask lint` ; `cargo test --release --workspace` (1 418 tests), puis les 126 de Ke avec le test du thread épinglé.
  - **Depuis** : les mesures à quatre processeurs, faites le 2026-12-18 (plus haut).
- **Ke ordonnance sur tous les processeurs** (`claude/m8-smp-ke`, M8, Ke, HAL, Mm ; ADR-029 acceptée ; au-dessus de
  la PR 250, IPI et TLB shootdown ; [`compat/m8-smp.md`](compat/m8-smp.md#étape-5--ke-sur-n-processeurs)).
  - **Avant.** Les AP démarrés restaient inactifs : seul le processeur de démarrage exécutait des threads.
  - **Ce qui change.**
    - `ke::sched` : files prêtes communes sous le verrou dispatcher, un thread courant et un thread idle par
      processeur (`Scheduler::current`, `idle`, `idle_set`) ; `Scheduler::target` désigne le processeur d'un thread
      prêt (inactif de son affinité, sinon le thread courant le moins prioritaire sous lui), qui reçoit une IPI de
      réordonnancement (`pokes`, `send_pokes`, `hal::ipi::request_dispatch_on`). Affinités (`Thread::affinity`,
      `set_current_affinity`, `scheduling_processors`) ; un thread courant que son affinité exclut part à l'examen
      suivant. `run_processor` : un AP prend un thread idle et entre dans l'ordonnancement.
    - Le thread courant, le TEB et le numéro du processeur dans le KPCR, lus en une instruction
      (`hal::pcr::current_thread`, `current_teb`, `current_number`) ; un KPRCB par processeur (`ke::prcb::of`) ;
      l'état de la faute de page en cours dans le KPCR (`in_page_fault`).
    - SwapBusy (`KContext::swap_busy`, remis à 0 par `context_switch_raw` une fois la pile quittée) : attendu avant
      de restaurer l'état FPU d'un thread repris, par `delete_thread` et par le reaper de Ps
      (`wait_until_switched_out`) avant de rendre sa pile.
    - L'horloge d'un AP impute ses ticks (`hal::timer::processor_ticks`, `set_processor_clock_hook`) ; DPC dans la
      file du processeur qui les insère (`KDpc::queue`) ; APC noyau d'un thread qui s'exécute ailleurs par une IPI
      (`Platform::request_remote_apc_interrupt`) ; STOP et extinction arrêtent les autres processeurs
      (`hal::ipi::freeze_others`, un seul écran).
    - Restent sur le processeur de démarrage : les threads noyau, l'ancien chargeur, les threads GUI (convertis :
      `win32k::convert_current_thread`) et le rappel de fin d'un processus GUI (`ps::exit`) — `win32k` n'a pas de
      verrou global de USER.
    - Mm : `fault::Resolution::Retry` (une faute sur une page résolue entre-temps reprend, l'entrée du TLB local
      invalidée, `hal::tlb::flush_local_page`) ; les tables de la moitié haute sous `paging::KERNEL_TABLES` ; le
      verrou du pool sert les IPI. Ke : barrière complète à l'insertion d'un timer.
    - `ntoskrnl::smp::check_scheduling` (un thread noyau par AP, que son affinité y mène, tous à la fois) dans
      `smp-boot` ; scénario `smp-threads` (`tests/native/smpthr1.c`, `smp = 4` : une boucle sur un thread, puis sur
      quatre lâchés ensemble ; l'accélération doit atteindre 1,5). Huit tests hôte de l'ordonnanceur à plusieurs
      processeurs.
  - **Vérifié** (2026-12-12, TCG, sur secteur, l'hôte chargé par d'autres sessions).
    - `smoke` (un processeur), `smp-boot`, `tlb-shootdown` et `smp-threads` passent sur AMD et Intel.
      `smp-threads` : accélération de 2,64 à 3,15 avec quatre threads.
    - Mutations : les threads des processus tous sur le processeur de démarrage, `smp-threads` échoue (0,58 à
      1,04) ; les AP qui n'entrent pas dans l'ordonnancement, `smp-boot` échoue (« processors 0b1 schedule »).
    - `cargo xtask lint` ; `cargo test --release --workspace` (1 418 tests).
    - La suite des scénarios à quatre processeurs (`--smp 4`), arrêtée après 39 runs (l'hôte chargé par une
      installation sous WHPX d'une autre session) : 37 passent. `app-gimp` (AMD : `gimp-2.6.exe` meurt d'une
      violation d'accès dans le `strchr` de `msvcrt`, appelé par GLib, juste après sa fenêtre principale, à
      622 s) et `app-notepadpp` (AMD : le remplacement n'est pas fait) échouent. À un processeur, sur le même
      code et l'hôte aussi chargé, `app-gimp` échoue aussi (pas de boîte à outils en 944 s, sans exception),
      et `app-devcpp` (encore vivant 15 s après WM_CLOSE).
  - **Pas encore** : le nombre de processeurs et les affinités annoncés aux programmes (SystemBasicInformation,
    PEB, `CentralProcessor\N`, Get/SetProcessAffinityMask) : llvmpipe n'a ses threads qu'avec eux. Puis les
    mesures à 4 processeurs avec WHPX (faites depuis, plus haut). Un verrou global de USER libérerait les
    threads GUI du processeur de démarrage (une tâche à part).

- **IPI et TLB shootdown** (`claude/m8-smp-tlb`, M8, HAL, Mm ; ADR-029 acceptée ; au-dessus de la PR 248, les AP
  démarrés ; [`compat/m8-smp.md`](compat/m8-smp.md#étape-4--ipi-et-tlb-shootdown)).
  - **Avant.** Un processeur qui changeait une entrée présente des tables de pages n'invalidait que son propre
    TLB : un autre processeur pouvait garder l'ancienne traduction, et lire une page rendue.
  - **Ce qui change.**
    - `hal::ipi` : le vecteur 0xE1 à IPI_LEVEL, des demandes en bits dans le KPCR (`ipi_requests`), servies par
      l'ISR, et aussi par qui attend un verrou interruptions masquées (`hal::ipi::poll` dans `KSpinLock`, `IrqLock`
      et le verrou dispatcher).
    - `hal::tlb` : chaque KPCR tient le répertoire chargé (`load_directory`, enregistré avant CR3) ;
      `invalidate(directory, scope)` invalide localement puis vise les processeurs du même répertoire (moitié
      basse) ou tous (moitié haute), un shootdown à la fois, réponses attendues deux secondes au plus (au-delà,
      STOP). Une feuille qui devient présente sous des entrées inchangées n'invalide rien (une entrée au-dessus
      des feuilles qui gagne des droits, ou une grande page découpée, si).
    - Mm : `MmPageTables::invalidate`, `invalidate_all` ; `unmap_page`, `update_flags` et l'élargissement d'une
      table intermédiaire passent par lui ; `AddressSpace::destroy` vérifie qu'aucun processeur n'est dans
      l'espace. Ke charge CR3 par `hal::tlb::load_directory`.
    - `ntoskrnl::smp::check_shootdown` : un AP lit une page, le BSP en projette une autre à sa place, l'AP lit la
      nouvelle, dans les deux moitiés. Scénario `tlb-shootdown` (`smp = 3`).
  - **Vérifié** (2026-12-12, TCG, sur secteur, hôte chargé par d'autres sessions).
    - `tlb-shootdown` passe sur AMD et Intel.
    - Mutation : sans le shootdown vers les autres processeurs (`hal::tlb::invalidate`), il échoue (« TLB
      shootdown failed » dans les deux moitiés : l'AP relit l'ancienne page).
    - `cargo xtask lint` et les tests hôte passent.
  - **Pas encore** : Ke sur N processeurs (files prêtes communes, IPI de réordonnancement, affinités,
    `claude/m8-smp-ke`), le nombre de processeurs annoncé, et les mesures de Quake.

- **Le son, quatrième pas : DirectSound** (`claude/dsound`, M8, ADR-030 ;
  [`compat/m8-son.md`](compat/m8-son.md#directsound-le-quatrième-pas)).
  - **Avant.** `waveOut` jouait, mais aucun programme n'avait essayé DirectSound : `dsound.dll` et le *wave mapper*
    n'étaient pas sur le disque.
  - **Ce qui change.**
    - Aucun changement du noyau : le `dsound` de Wine mélange lui-même et joue par `waveOut`.
    - `xtask` : `msacm32.drv` sur les disques de l'espace utilisateur (le *wave mapper*, chargé par son nom ;
      `msacm32.dll` par ses imports ; le scénario n'en dépend pas, voir « Vérifié ») ; `tests/native/dsound.def` ; `sound-gap = MS` (`xtask::wav::join` : un ton
      coupé par un silence de MS au plus compte pour un, ses durées ajoutées ; deux fréquences ne se joignent
      jamais).
    - Scénario `dsound` (`tests/native/dsound1.c` : un tampon secondaire en boucle, deux moitiés de 250 ms
      remplies à chaque notification, 440 Hz puis 660 Hz).
  - **Vérifié** (2026-12-13, sur ce PC, avant la consigne de tout passer en CI) : `dsound` passe sur Intel
    (152,3 s : 440,5 Hz pendant 970 ms, 660,0 Hz pendant 510 ms, les huit notifications de 224 à 2 280 ms) et sur
    AMD (225,3 s, avec la trace temporaire). Les disques de l'espace utilisateur et des programmes natifs font
    58,1 Mio (le chargeur en prend 64). Tests de `xtask` (`join`, `sound-gap`). Deux mutations en CI, sur des
    branches jetables (le 2026-12-13, AMD et Intel) :
    - sans le remplissage à chaque notification, le scénario échoue : « 2 tone(s) expected, 1 found: 440.0 Hz for
      1970 ms » ;
    - sans `msacm32.drv`, il passe encore, les deux tons justes : sans mappeur chargé, `winmm` ouvre la sortie 0
      lui-même (MMDRV_Open), et le format du tampon primaire est celui du pin. Le *wave mapper* ne sert qu'aux
      formats que le pin refuse, un chemin qu'aucun scénario n'essaie.
  - **À surveiller.**
    - Deux runs sur AMD ont échoué avant `sound-gap` : un silence d'environ 220 ms dans le ton de 440 Hz. Le
      processeur virtuel s'arrêtait 232 à 300 ms, sans interruption d'horloge, sous un hôte à 65 % : la cause est
      la même que l'échec du quantum de `smoke` sous charge, une tâche de diagnostic à part.
    - Le tout premier run a perdu du son : 440 Hz pendant 680 ms au lieu de 1 000, 660 Hz pendant 340 ms, sans
      silence, et `sound.wav` plus court que le temps du programme (1,35 s pour 3,2 s). Il n'était pas tracé, et
      la cause n'est pas connue : peut-être la boucle principale de QEMU arrêtée, qui saute du son quand elle
      reprend. `sound-gap` ne le couvre pas : s'il revient, le scénario échoue.
    - Les notifications viennent quand `dsound` mélange, environ 116 ms avant que le son soit joué.
  - **La course de PlugPlay** (2026-12-17, CI de la PR 260 à `734de1c`, `dsound` sur Intel) : DirectSoundCreate a
    rendu DSERR_NODRIVER, `wdmaud.drv` n'ayant trouvé aucun filtre. `services.exe` épinglé laisse ouvrir la session
    avant de démarrer PlugPlay, et `setupapi` demande chaque périphérique à PlugPlay par RPC. Les programmes `sound1.c`,
    `wave1.c` et `dsound1.c` attendent que PlugPlay réponde (`tests/native/plugplay.h`) avant de charger `winmm` ou
    `dsound` ; `dsound.dll` va sur le disque par son nom. Les indices et ce qui confirmera la cause :
    [`compat/m8-son.md`](compat/m8-son.md#le-service-plugplay-sous-mino-le-premier-pas).
  - **Pas encore** : un `dsound` matériel (DRV_QUERYDSOUNDIFACE, que `wdmaud.drv` ignore) ; la capture
    (DirectSoundCapture, `waveIn`) ; le son 3D ; le mélange de plusieurs flux dans le noyau (un pin à la fois :
    `dsound` en ouvre un seul pour tous ses tampons).

- **`ke-starvation` borne ce que le balance set manager garantit** (`claude/ke-starvation-ticks`, M1, un défaut du
  test).
  - **Avant.** Le scénario voulait que le thread affamé tourne 4 à 6 s après `START`. Il a échoué une fois en CI,
    sur AMD (PR 253, job 151040703422, un commit qui ne touche pas le noyau) : « ran after 3998 ms ».
  - **Cause.** Le balance set manager compte les frontières de tick de 10 ms, comme KiScanReadyQueues compte
    `KeTickCount` (ReactOS 0.4.16, `ke/balmgr.c` : `WaitLimit = KeTickCount - 300`, relevé si
    `WaitLimit >= WaitTime` ; `WaitTime = KeTickCount` à la mise en file, `ke/thrdschd.c`). `ready_since` prend
    l'horloge de l'ordonnanceur, qui avance des ticks que `hal::timer::ticks_completed` tire du temps
    d'interruption (ADR-026, ADR-028). Un thread mis en file à la fin d'un tick est donc daté du début de ce tick,
    et relevé dès le passage qui suit sa 400e frontière : plus de 3 990 ms de temps d'interruption, pas 4 s. Depuis
    l'ADR-028, `START` tombe n'importe où dans son tick ; les passages, une fois par seconde, gardent la même place
    dans le leur. Le relèvement vient avant 4 s quand le passage qui suit la 400e frontière tombe plus tôt dans son
    tick que `START` dans le sien, soit environ une fois sur 200 (le décalage moyen de `START`, 5 ms, sur la
    période d'une seconde).
  - **Ce qui change.** Le scénario vérifie la garantie de la conception, celle de ReactOS : au moins
    `STARVATION_TICKS` frontières de `START` à `RAN_AT` (`hal::timer::ticks_completed`, rendue publique), et moins
    de 6 s ; le raisonnement est en commentaire. `STARVATION_TICKS` documente cette garantie. Test hôte
    `a_starved_thread_is_raised_once_its_tick_boundaries_are_passed_not_after_four_seconds` (`ke::sched`) : mis en
    file à la dernière milliseconde d'un tick, le thread est relevé 3 991 ms plus tard, après sa 400e frontière,
    jamais avant. Le balance set manager ne change pas.
  - **Vérifié** : tests de `ke` et `hal` (`cargo test --release`), `cargo check` du noyau avec
    `test-ke-starvation`.
  - **Reproduit** (2026-12-13, en CI, sur une branche jetable supprimée depuis) : la sonde attendait un passage du
    balance set manager et prenait `START` juste après, dans le même tick (de 0,4 à 6,8 ms dans le tick). Sur les
    six démarrages, trois sur AMD et trois sur Intel, le thread affamé a tourné au bout de 3 998 à 3 999 ms, après
    400 frontières : l'ancienne borne échouait à chaque fois, la nouvelle passait.

- **Les auto-tests de l'horloge de `smoke` sous un hôte chargé** (`claude/smoke-host-stop`, M8, HAL et Ke, au-dessus
  de la PR 258 ;
  [`compat/m8-timers.md`](compat/m8-timers.md#les-auto-tests-de-lhorloge-sous-un-hôte-chargé-2026-12-13)).
  - **Avant** : sous TCG, avec 16 processus de calcul sur les 12 cœurs de l'hôte, sept `smoke` sur douze
    échouaient ou auraient échoué à `tpr_self_test`, un à `quantum_self_test`. QEMU lève l'interruption du timer
    depuis un autre thread que celui du processeur, et l'hôte chargé la laissait venir toutes les 30 à 110 ms. Le
    processeur, lui, voyait le compte de l'APIC se recharger chaque milliseconde. 30 périodes sans interruption
    passaient pour un TPR qui masque l'horloge. Une interruption qui finit dix ticks d'un coup ne fait qu'une fin
    de quantum, et 200 ms en donnaient 2.
  - **Ce qui change** :
    - `hal::timer::watch_clock_interrupt` ne compte que les périodes où l'IRR tient l'interruption
      (`clock_interrupt_pending`) ;
    - `hal::timer::tick_interrupts` et `ke::sched::spinning_quantum_ends` : les commutations jugées sur les
      interruptions qui ont imputé le quantum, sur une fenêtre de 20 de ces interruptions (200 ms à 2 s) ;
    - `tpr_self_test`, `clock_self_test` et `quantum_self_test` ;
    - des tests hôte qui rejouent l'interruption tardive et « 2 switches in 200 ms ».
  - **Ce qui ne change pas** : l'ordonnanceur, qui impute ce que décide l'ADR-028.
  - **Vérifié** :
    - les tests hôte, dont les trois nouveaux (la mutation qui compte toutes les périodes, comme avant, fait
      échouer le premier), et `cargo xtask lint` ;
    - `smoke` sous TCG au repos : AMD 2 runs sur 2, Intel 1 sur 2 (l'autre s'est arrêté sur le STOP
      « replied once » de Lpc, que corrige la PR 251) ;
    - `smoke` sous 16 processus de calcul : AMD 6 sur 6, Intel 5 sur 6, puis 1 sur 1 refait seul sur le code
      final. Aucun auto-test de l'horloge n'a échoué.

    Le run Intel qui échoue dépasse les 120 s : QEMU n'a eu que 24 % d'un cœur. La durée des runs chargés suit
    cette part (voir `compat/m8-timers.md`), et le temps limite ne change pas. `smoke` au repos sur le code
    final : par la CI.

- **Les attentes d'ATA bornées par le temps** (`claude/ata-flush-timeout`, HAL ; le second échec de `persistence` en
  CI, [`compat/m8-timers.md`](compat/m8-timers.md#le-second-échec--un-vidage-plus-long-que-la-borne-2026-12-13)).
  - **Avant.** `hal::ata` bornait chaque attente du disque à dix millions de lectures de l'état (`SPINS`), environ
    10 s sur une machine réelle mais 1,2 s sous TCG. Le 2026-12-13, en CI (PR 264, job 151073884131),
    `registry-persistence` a échoué au premier démarrage : « FLUSH CACHE: timeout (status 0xC0) », puis la ruche
    SYSTEM non vidée (0xc0000185). Le `fsync` de l'image par QEMU, de 8 à 17 ms d'habitude, a dépassé 1,2 s sur le
    runner chargé.
  - **Ce qui change.** Les attentes sont bornées par le compteur de performance (le TSC) : 10 s chacune
    (`READY_TIMEOUT_MS`), 30 s pour la fin de FLUSH CACHE (`FLUSH_TIMEOUT_MS` : « peut prendre plus de 30 secondes »,
    dit l'`atapi` de ReactOS 0.4.16). Sans le TSC, une attente cesse aussi après dix millions de lectures sans que
    le compteur avance (`FROZEN_CLOCK_READS`). Un vidage lent tient le processeur à DISPATCH_LEVEL, 30 s au plus.
  - **Vérifié** : trois tests hôte de `hal::ata` (`poll_not_busy`, un disque et un compteur factices) ; remettre la
    borne de dix millions de lectures fait échouer celui du vidage. Tests de `hal` (`cargo test --release`), clippy de
    `hal`, `cargo check` du noyau.
  - **Pas encore** : un disque servi par interruption, qui laisserait le processeur aux autres threads pendant un
    vidage.

- **La calibration du timer sous un hôte chargé** (`claude/timer-calibration`, M8, HAL ;
  [`compat/m8-timers.md`](compat/m8-timers.md#la-calibration-sous-un-hôte-chargé-2026-12-13)).
  - **Avant** : `hal::timer::init` mesurait l'APIC et le TSC sur 10 ms de PIT, une fenêtre close quand le
    processeur voyait le compte s'épuiser. Un arrêt du processeur par l'hôte à ce moment allongeait la fenêtre.
    Sur six `smoke`, l'APIC sortait de 63 466 à 102 487 ticks/ms (62 500 en vrai) et le TSC de 2,606 à 4,248 GHz
    (2,6112), même au repos ; GetTickCount allait jusqu'à 39 % trop lentement.
  - **Ce qui change** : `hal::timer::calibrate`.
    - Des lectures du PIT verrouillé, de l'APIC et du TSC prises ensemble, la plus étroite de cinq à chaque bout
      d'une fenêtre de 25 ms.
    - Les rythmes tirés des seules lectures, trois fenêtres et leurs médianes.
    - Une fenêtre où le compte s'est épuisé recommence.
    - `hal::rtc::next_second` et `drift_ppm`, le scénario `clock-rtc` (feature `test-clock-rtc`), des tests hôte
      qui simulent un arrêt.
  - **Vérifié** :
    - six `smoke`, au repos et sous 16 processus de calcul : APIC de 62 499 à 62 513, TSC de 2,61117 à 2,61146 GHz ;
    - `clock-rtc` de 0 à −72 ppm sous TCG et WHPX, sur AMD et Intel ;
    - la mutation d'un TSC 0,4 % trop haut échoue à −3 997 ppm ;
    - `cargo xtask lint`, 1 411 tests hôte ;
    - `clock-rtc`, `smoke`, `timer-resolution` (Sleep(1) en 1,8 ms en moyenne), `timers` et `ke-starvation`
      passent sur AMD et Intel ;
    - `d3d9-fps` est sauté : l'ICD des sources épinglées n'est pas construit dans ce worktree.
  - **À surveiller** : sous 16 processus de calcul, `smoke` échouait encore une fois sur trois, avant comme après :
    `tpr_self_test` sur `main`, `quantum_self_test` (« 2 switches in 200 ms ») ici, et un run au-delà des 120 s.
    Les deux auto-tests sont corrigés par `claude/smoke-host-stop` (l'entrée au-dessus).
  - **Pas encore** : VirtualBox (de 0,4 à 3,3 % d'erreur sur l'ancienne fenêtre) n'a pas été remesuré.
  - **VirtualBox redémarre** (`claude/hal-late-clock-interrupt`, 2026-12-23) : sur un hôte où Hyper-V garde VT-x,
    l'interruption d'horloge arrive de 1 à 14 ms après la baisse de l'IRQL, et deux auto-tests qui l'attendaient
    aussitôt arrêtaient le démarrage. Ils attendent maintenant sa livraison (`clock_interrupt_unmasked`,
    [`compat/vbox.md`](compat/vbox.md)). L'erreur d'étalonnage n'y est toujours pas remesurée.
- **Le son, troisième pas : le pilote HD Audio et la lecture** (`claude/hda-playback`, M8, ADR-030, au-dessus de la
  PR 252 ; [`compat/m8-son.md`](compat/m8-son.md#le-pilote-hd-audio-et-la-lecture-le-troisième-pas)).
  - **Avant.** `winmm` voyait une sortie et un mixer, mais waveOutOpen échouait : un nom relatif au handle du filtre
    (KsCreatePin) rendait `STATUS_OBJECT_NAME_INVALID`, le contrôleur n'était pas mis en route, et
    NtDeviceIoControlFile finissait tout tout de suite.
  - **Ce qui change.**
    - `abi::ks` : KSPIN_CONNECT, KSDATAFORMAT_WAVEFORMATEX, KSSTREAM_HEADER, les états et KSRESET ;
      `STATUS_NO_MATCH`.
    - `ks::Filter::connect` et `release` : la demande d'un pin vérifiée (puits, format dans les plages, une
      instance).
    - Io : un nom ouvert relativement au handle d'un fichier de pilote va à ce fichier
      (`DeviceControl::create`, `sys::device::open_relative`) ; les contrôles d'un pilote peuvent attendre
      (`io::request::Io::Pending`), lire la mémoire du processus pendant l'appel (`io::device_file::UserMemory`) et
      être annulés ; la fin d'une E/S est commune aux tubes et aux pilotes (`sys::io_call`).
    - `drivers/audio/hda` : le contrôleur (`controller` : remise à zéro, CORB et RIRB, le flux de sortie, avec un
      faux contrôleur pour les tests hôte), le codec (`codec` : la première sortie, son format, ses commandes),
      l'anneau de 128 Kio (`output`), le flux du pin (`stream::Playback` : écritures en file, finies une fois
      jouées ; états, position, remise à zéro, annulation) ; le pin (`PinFile`).
    - `ntoskrnl::sound` : la mise en route au démarrage (la barre 0 par la projection directe, la maîtrise du bus,
      la mémoire du DMA sous 4 Gio) et le thread du son.
    - `xtask` : `sound = HZ MS` (`xtask/src/wav.rs` : les tons de `sound.wav`, fréquence à 2 % et durée à 10 %) ;
      scénario `wave-out` (`tests/native/wave1.c`) ; `waveOut*` dans `tests/native/winmm.def`.
  - **Vérifié** (2026-12-12) : `wave-out` passe sur AMD (75,7 s) et Intel (68,3 s) : la position vaut 317 520
    octets, waveOutReset rend le tampon aussitôt, et `sound.wav` contient 440,0 Hz pendant 1 010 ms puis 660,0 Hz
    pendant 510 ms (une fenêtre de 10 ms de plus que le ton). Mutation : un anneau laissé silencieux
    (`HdaOutput::write` sans copie) fait passer tous les marqueurs du programme, et `xtask` échoue (« sound.wav:
    2 tone(s) expected, 0 found »). La fréquence se comptait d'abord sur la durée des fenêtres bruyantes : 647,1 Hz
    pour 660, à la limite des 2 % ; elle se tire maintenant des périodes (test
    `a_tone_off_the_windows_keeps_its_frequency`). `sound-devices` (137,7 s), `pipes` (36,5 s) et
    `timer-resolution` (34,0 s) passent ; `cargo xtask lint` ; `cargo test --release --workspace` (1 446 tests).
  - **À surveiller** : le thread du son doit passer au moins toutes les 743 ms (la longueur de l'anneau), sinon la
    lecture fait un tour sans qu'il le voie et des écritures finissent trop tard ; il est à la priorité 24. QEMU lit
    l'anneau en temps réel même quand le système est en retard : un hôte très chargé peut faire entendre du
    silence entre deux écritures, sans faire échouer `waveOut` (la position suit le DMA). Un seul pin à la fois :
    un second waveOutOpen échoue (`STATUS_INSUFFICIENT_RESOURCES`, MMSYSERR_ALLOCATED pour `winmm`). Un démarrage
    sur un hôte chargé (`cargo xtask lint` en même temps) a calibré le timer de l'APIC 7,7 % trop haut et le TSC
    2,2 % trop haut (68 771 ticks par ms et 2 684 MHz, contre 63 876 et 2 626 au repos) : le temps du système
    retardait de 8 %, et 1 800 ms de son revenaient en 1 646 ms de GetTickCount. `wave1.c` demande donc les trois
    quarts de la durée. La calibration sous charge est un défaut à part (`hal::timer`), pas encore suivi. Sur cinq
    runs, les 36 tampons sont revenus en 1 796 à 1 907 ms, une fois en 2 335 ms, son `sound.wav` à l'heure : le
    retard est dans le retour du tampon (la fin de l'écriture, l'APC de `mmebuddy`, le thread du programme), pas
    dans le son ; à mesurer avec DirectSound, dont les notifications en dépendent.
  - **Pas encore** : DirectSound (le `dsound` de Wine joue par `waveOut` : la PR suivante, avec son scénario), le
    mélange de plusieurs flux, le volume du mixer appliqué aux données, les registres du contrôleur projetés sans
    cache, ses interruptions.

- **Les docs qu'une fusion abîme sans conflit, vérifiées par `cargo xtask lint`** (`claude/lint-docs` ;
  `xtask/src/docs.rs`).
  - **Avant** : des PR parallèles qui ajoutaient au même tableau ou au même paragraphe fusionnaient sans conflit,
    et `main` gardait les deux copies : deux lignes **Total** au bilan de Vortex (les PR 232 et 233), deux ADR-027
    proposées en même temps (les PR 238 et 239), l'ADR-030 avant l'ADR-029 (les PR 243 et 244), une fin de phrase
    copiée devant deux autres dans CLAUDE.md. Rien ne le vérifiait. Le 2026-12-13 encore, les PR 249 et 251 ont
    laissé deux bilans dans `main` (totaux 160 et 147), recomposés à la fusion de `main` dans cette branche (162).
  - **Fait** : `cargo xtask lint` commence par trois contrôles. Le bilan de
    [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md) : une ligne par PR, dans l'ordre, dont les
    remarques sont la somme des cinq verdicts, une seule ligne **Total**, la somme de chaque colonne. Les ADR de
    [`03-decisions.md`](03-decisions.md) : l'index et les sections donnent les mêmes numéros, une fois chacun,
    dans l'ordre. CLAUDE.md : aucune suite de 8 mots n'y paraît deux fois (la fin de phrase copiée en avait 9).
    Toute ligne du bilan qui n'est ni une PR ni le total est signalée (la remarque de Vortex sur la PR 253).
    L'ADR-029 remise avant l'ADR-030 (index et sections, texte inchangé) ; une phrase de CLAUDE.md, qui annonçait
    dans les mêmes mots ce qu'en dit l'étape 25, reformulée.
  - **Vérifié** : 14 tests de `xtask` (`docs::tests`), dont un par dégât vu dans `main` ; le contrôle signale les
    deux défauts de `main` du 2026-12-12, le bilan doublé de `f1ca52b7` et la fin de phrase copiée de `3987c3ab` ;
    `cargo xtask lint`, `cargo test --release --workspace`.
- **Le son, deuxième pas : le filtre du noyau et ses interfaces** (`claude/ks-audio-devices`, M8, ADR-030, au-dessus
  de la PR 247 ; [`compat/m8-son.md`](compat/m8-son.md#le-filtre-du-noyau-et-ses-interfaces-le-deuxième-pas)).
  - **Avant.** PlugPlay répondait, mais aucun périphérique de son n'existait : ni pilote, ni clés, ni interface, et
    NtDeviceIoControlFile ne servait que l'installateur.
  - **Ce qui change.**
    - `kernel/ks` : un filtre (`ks::Filter`) et ses réponses à IOCTL_KS_PROPERTY (pins, topologie, nœuds, volume
      par canal et sourdine, support de base ; tailles par `STATUS_BUFFER_OVERFLOW`) ; le filtre de rendu que
      `mmixer` lit sur un seul filtre (`ks::audio`). Sept tests rejouent les requêtes de `mmixer`.
    - `drivers/audio/hda` : le contrôleur trouvé sur le PCI (ICH6, ICH9), ses identifiants, son filtre ouvert par
      la référence `\Wave`.
    - Io : les fichiers d'un pilote (`io::device_file`, `Device::with_driver`) ; `sys::device` : NtCreateFile,
      NtDeviceIoControlFile (tampons copiés ; une erreur n'écrit rien ; un succès ou un avertissement écrit les
      données, le bloc d'état, les événements, l'APC) ; l'attente sur un tel fichier (`sys::wait`).
    - `ntoskrnl::pnp` et `ntoskrnl::sound` : l'instance sous `Enum` (avec sa `Class`), les interfaces de
      KSCATEGORY_AUDIO et KSCATEGORY_RENDER sous `DeviceClasses`, leurs liens dans `\GLOBAL??`, volatils.
    - `mino.inf` : `Drivers32`, `wave` = `wdmaud.drv` ; `wdmaud.drv` sur les disques de l'espace utilisateur, avec
      `ksuser.dll` : la fermeture des imports de `xtask` suit les `.drv` (test `a_driver_of_winmm_is_followed`).
    - `xtask` : `audio = hda` (la carte de QEMU, `sound.wav` du run) ; scénario `sound-devices`
      (`tests/native/sound1.c`).
  - **Vérifié** (2026-12-12) : `sound-devices` passe sur AMD (138,3 s) et Intel (253,0 s) ; sans `audio = hda`
    (mutation), il échoue : ni ligne `[boot] sound`, ni interface, ni sortie, ni mixer. Avant que la fermeture des
    imports suive les `.drv`, l'interface et le filtre répondaient, mais `winmm` ne voyait aucune sortie
    (`ksuser.dll` absent, `wdmaud.drv` pas chargé). `timer-resolution` (41,7 s : `winmm` charge `wdmaud.drv` sans
    carte ni PlugPlay, Sleep(1) de 2,0 ms en moyenne comme avant) et `logon` (119,4 s) passent ; `cargo xtask
    lint` ; `cargo test --release --workspace` (1 420 tests).
  - **À surveiller** : tout processus qui charge `winmm` charge `wdmaud.drv` (à DLL_PROCESS_ATTACH), qui cherche
    les interfaces de son (rien sans carte). Les disques grandissent de 1,8 Mo (`wdmaud.drv`, `ksuser.dll`) :
    l'ESP de `logon` fait 64,5 Mo, et le chargeur lit un disque RAM de 64 Mio au plus (environ 5 Mio de marge).
  - **Pas encore** : le contrôleur (CORB et RIRB, le codec, le flux de sortie), les pins (KsCreatePin), les données
    (IOCTL_KS_WRITE_STREAM, asynchrone), les scénarios qui jouent un WAV (waveOut, puis DirectSound), vérifiés
    dans le `sound.wav` de QEMU.

- **La revue de la PR 245 : ce que montrent les relevés des fautes à zéro** (`claude/m8-quake-review-240`, M8, des
  docs seules ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md#pr-245--les-fautes-de-pages-à-zéro-du-thread-de-wined3d)).
  - **Avant.** La PR 245 a été fusionnée avant l'évaluation des trois remarques de Vortex. Les docs donnaient
    environ 15 000 fautes à zéro par seconde, le haut des relevés ; elles prêtaient aux sommets de `draw` des fautes du
    code compilé à la volée, qui n'a pas de symboles ; elles disaient que l'essai de la TLB ne voyait rien, sans dire
    ce qu'il pouvait voir.
  - **Ce qui change.** `compat/m8-direct3d.md` et l'entrée de la PR 245, plus bas.
    - 13 300 fautes par seconde en moyenne sur les douze relevés de la démo, de 9 300 à 15 200 selon le relevé.
    - La part des sommets est supposée, pas mesurée ; la moitié des fautes écrit dans la scène.
    - Chaque run de l'essai de la TLB a son intervalle (de 0,76 à 1,28, et de 0,80 à 1,20) : le premier exclut
      qu'une image raccourcisse de plus d'un quart environ, le second de plus d'un cinquième, pas moins. La plage
      recommitée fait 86 Kio, pas 88.
    - Les remarques évaluées dans `revues/mergestorm-vortex.md`, puis les cinq de Vortex sur la PR 249 elle-même :
      la durée de chaque relevé dite, le gain de l'essai compté en temps d'une image ; les deux remarques sur
      la sonde sont inatteignables (un échec isolé de `GetDC` n'a pas de cause sur la fenêtre d'un moteur vivant,
      et une fenêtre toute illisible donne FAIL). Puis les deux de sa passe suivante : les bornes des deux runs.
  - **Vérifié** : les chiffres recalculés à partir des journaux série des runs du diagnostic (des fichiers de la
    session, jamais commités) ; `cargo xtask lint`.

- **La revue de la PR 240 : le plancher de Quake demande une démo qui avance** (`claude/m8-quake-review-240`, M8,
  après la fusion de la PR 240 ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md#pr-240--quake-sous-mesa-2139-une-image-par-seconde)).
  - **Avant.** La sonde de `quake-timedemo` disait BELOW 300 s après « Playing demo », sans preuve que la démo
    avançait : un moteur figé faisait passer le scénario (Codex, P2). La phrase sur le sommeil de l'hôte laissait
    croire faussés les débits du tableau (Vortex).
  - **Ce qui change.**
    - La sonde (`tests/native/quake1.c`) lit 16 × 16 pixels de la fenêtre du moteur toutes les 2 s une fois la démo
      commencée (GetPixel sur le DC de la fenêtre). Une image qui ne change pas pendant 120 s donne FAIL (« the demo
      stopped moving ») ; BELOW dit combien de fois elle a changé (« the demo moves: … »), ce que le scénario attend.
    - `compat/m8-direct3d.md` : le plancher le dit ; la phrase sur le sommeil dit quel run l'a subi, et que les
      débits du tableau n'en sont pas faussés (le saut vient 49 s après la dernière image comptée).
    - Les trois remarques évaluées dans `revues/mergestorm-vortex.md` (une seule table de bilan, un seul total).
  - **Vérifié** (WHPX, un hôte chargé par d'autres QEMU).
    - `quake-timedemo` passe en 920 s : l'image change 105 fois pendant les 300 s de la démo.
    - Un run où la sonde suspend le fil principal du moteur une fois la démo en mouvement (un essai temporaire,
      jamais commité) finit en FAIL, l'image figée depuis 120 s. Avec 60 s, un run a échoué pendant le chargement
      du niveau, plus d'une minute sur cet hôte : d'où 120 s.
    - `cargo xtask lint` ; `cargo test --release --workspace`.
- **Les autres processeurs démarrent** (`claude/m8-smp-boot`, M8, HAL, Mm ; ADR-029 acceptée, PR 243 ;
  après la PR 246, `smp = N` ; [`compat/m8-smp.md`](compat/m8-smp.md)).
  - **Avant.** Mino ne démarrait que le processeur du firmware ; les autres attendaient INIT.
  - **Ce qui change.**
    - `hal::acpi::processors` lit la MADT (Local APIC et Local x2APIC actifs, sans doublon, 32 au plus).
    - `mm::init` réserve quatre pages sous 1 Mio, hors de la page 0 (`mm::trampoline_pages`,
      `PageUsage::Trampoline`).
    - `hal::smp` : le trampoline (mode réel → mode long d'un coup, saut lointain écrit en octets), INIT-SIPI-SIPI,
      `ap_entry`. Par processeur : KPCR (`hal::pcr`, tableau statique), GDT et TSS (`hal::gdt::init_processor`),
      MSR de SYSENTER, APIC à 1 ms (`hal::timer::init_processor` : LINT0 masqué, LINT1 en NMI).
    - Seule l'horloge du BSP fait le temps et appelle Ke (`hal::idt::boot_processor_clock`) ; celle d'un AP
      compte ses interruptions.
    - `ntoskrnl::smp::start`, au bout de la phase 1 : les AP un à un (deux piles de `mm::kstack` chacun), puis la
      vérification de leurs horloges (dix interruptions au moins chacune, attendues deux secondes au plus : QEMU
      sans accélérateur, sur un hôte chargé, en fondait jusqu'à n'en compter que 4 en 100 ms). Les AP restent inactifs.
    - Scénario `smp-boot` (`smp = 4`).
  - **Vérifié** (2026-12-12, TCG, sur secteur, d'autres sessions compilant et faisant tourner QEMU sur l'hôte).
    - `smp-boot` passe sur AMD et Intel (10 à 24 interruptions par processeur, en 20 à 200 ms selon la charge).
    - Mutation : sans `hal::timer::init_processor` sur les AP, `smp-boot` échoue (« a clock stopped »).
    - `smoke` à un processeur passe. Un premier `smp-boot` sur AMD s'était arrêté dans `boost_self_test` (test de
      temps de la phase 1, d'avant les AP, hôte chargé) : relancé seul, il passe. Ce test est corrigé depuis le
      2026-12-25 (« Un auto-test de Ke arrêtait un démarrage sain », plus haut).
  - **Pas encore** : IPI et TLB shootdown (la PR suivante, `claude/m8-smp-tlb`), puis Ke sur N processeurs, les
    affinités, le nombre de processeurs annoncé, et les mesures de Quake.
- **Une course de Lpc : une seconde réponse au même message réussissait** (`claude/lpc-reply-race`, M5, étape 7,
  [`compat/m5-csrss.md`](compat/m5-csrss.md#étape-13--la-connexion-lpc--csrss-et-smss-se-connectent)).
  - **Vu deux fois**, sur Intel : le 2026-11-25 dans `installed-persistence` (noté plus bas, « à corriger à part »),
    puis le 2026-12-11 dans `session-shutdown`, sur un hôte chargé, sur `claude/timer-1ms` (le code de
    `lpc::conversation` est le même sur `main`). STOP 0x1E dans `lpc_connection_self_test`, « replied once » : la
    seconde NtReplyPort du serveur au même message (`statuses[9]`) rendait STATUS_SUCCESS au lieu de
    STATUS_REPLY_MESSAGE_MISMATCH.
  - **La cause.** `reply` cherche le thread qui attend (sous le verrou `WAITERS`), puis prend le verrou de son état.
    Réveillé, le client se désinscrivait et remettait son état à `Waiting::Reply(None)`, celui d'une requête qui
    attend encore. Un serveur préempté entre les deux verrous à sa seconde réponse trouvait donc un état « en
    attente » : il réussissait, et posait sa réponse dans un `Waiter` que plus personne n'attendait. Une réponse au
    message d'une connexion déjà reprise (`connect` faisait de même) réussissait aussi.
  - **Ce qui change.**
    - Le client laisse `Waiting::Done` quand il reprend sa réponse ou sa connexion (`finish`, `take_reply`,
      `take_connection`), et aussi quand son message n'a pu partir ou que son attente finit autrement. `reply` et
      `accept` y rendent STATUS_REPLY_MESSAGE_MISMATCH.
    - `reply` et `accept` sont séparés en une recherche (`waiter`) et une réponse (`answer_request`,
      `answer_connection`) : un test hôte peut ainsi rejouer l'entrelacement sans fil d'exécution.
  - **Vérifié.**
    - Deux tests hôte (`a_reply_after_the_client_took_its_reply_is_refused`,
      `a_connection_taken_takes_no_other_answer`) : le serveur trouve le client, le client reprend sa réponse ou sa
      connexion, puis le serveur répond, ou accepte : refusé. Vérifiés par mutation : avec `Reply(None)` remis dans
      `finish`, les deux échouent (« replied once », « a reply to a connection »).
    - `cargo xtask lint` ; `cargo test --release --workspace`.
    - `cargo xtask test --boot` (l'autotest LPC tourne à chaque démarrage) : 238 runs sur 244 passent, dont
      `session-shutdown` sur AMD et Intel ; `ntfs-readonly` sauté (pas de `mkntfs`). L'hôte était chargé par les
      QEMU et les compilations d'autres sessions, et le portable s'est mis deux fois en veille pendant la suite.
      Relancés seuls : `smoke` (Intel, un STOP de `tpr_self_test`), `cmd` (coupé par la veille) et `app-gimp` (son
      installeur à 900 s) passent. `app-notepadpp` échoue aussi sur `main`, deux runs sur deux : la boîte Remplacer
      perd ses touches. `app-openoffice` dépasse ses 4 800 s : Writer s'ouvre en 1 248 s (259 à 473 d'habitude) et
      le parcours s'arrête à « save as ».
    - `session-work` sur Intel a échoué trois fois. La première, les pools ont grandi de 269 536 octets au tour 3 ;
      la deuxième, l'autotest de pile s'est arrêté (`overflow.exe` pas fini en 3 s) ; la troisième, les pools ont
      grandi de 480 octets au tour 4.
      Quatre runs alternés passent ensuite, deux de `main` et deux de la branche, avec seul `conversation.rs`
      permuté. Des deux côtés, le total bouge de 192 octets d'une lecture à l'autre. Pas une fuite de la branche.
    - Après la fusion de `main` (l'horloge à 1 ms, `--smp`) : `cargo xtask lint`, les tests hôte, et `smoke`,
      `session-shutdown`, `console` (AMD et Intel) et `logon` passent.
  - **Revue de Vortex** (`dc96578`) : une remarque, inatteignable. Le client qui attend sa connexion ne se réveille
    que par un refus ou par `complete` : le second verrou d'`answer_connection` trouve toujours `Connection`. Un
    commentaire le dit ; l'évaluation est dans
    [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md#pr-251--la-course-de-ntreplyport-waitingdone).
  - **Expliqué depuis** (le 2026-12-24) : la croissance de 269 536 octets au tour 3 de `session-work`, vue une fois sur
    un hôte chargé, a la taille, le tour et la date du remplissage du cache des secteurs
    ([pourquoi](compat/m6-logon.md#cent-onze-kilo-octets-dun-coup-le-2026-12-24)). C'est une déduction : son journal
    n'existe plus.

- **Le son, premier pas : les services démarrent, PlugPlay répond** (`claude/npfs-transceive`, M8, ADR-030 ;
  [`compat/m8-son.md`](compat/m8-son.md#le-service-plugplay-sous-mino-le-premier-pas)).
  - **Avant.** `mmixer` trouve les filtres de son par `setupapi`, qui demande chaque périphérique au service
    PlugPlay par RPC. Aucun service ne démarrait : `services.exe` leur parle par TransactNamedPipe
    (FSCTL_PIPE_TRANSCEIVE), que NPFS n'avait pas (« TransactNamedPipe(DcomLaunch, 80) failed (Error 1) »).
  - **Ce qui change.**
    - `io::npfs::PipeFile::transceive` (NpTransceive) et sa branche dans `sys::pipe` (METHOD_NEITHER : le message
      est le tampon d'entrée, la réponse va au tampon de sortie) ; deux tests de NPFS.
    - `minoinit` passe PlugPlay en démarrage automatique et le démarre, en premier (CommonInstall de `syssetup`) ;
      `svchost.exe`, `dcomlaunch.dll` et `umpnpmgr.dll` vont sur les disques de l'espace utilisateur.
    - `mino.inf` : `ConfigFlags` = `CONFIGFLAG_FAILEDINSTALL` sur `Enum\HTREE\ROOT\0`. Sans lui, `umpnpmgr`
      installait la racine à chaque démarrage par `rundll32 newdev.dll`, absent, qui restait sur une boîte d'erreur.
    - Scénario `session-services` (`tests/native/pnp1.c`) : DcomLaunch et PlugPlay tournent, CM_Locate_DevNodeW
      trouve la racine, CM_Get_Device_IDW rend `HTREE\ROOT\0`.
  - **Vérifié** (2026-12-12, sur `main` fusionné) : `session-services` passe sur AMD (325,7 s) et Intel (236,5 s),
    sans « Installing: » de `umpnpmgr` ni boîte de `rundll32` ; `logon` passe (161,4 s : la barre des tâches et le
    menu Démarrer, `svchost` et PlugPlay lancés) ; `cargo xtask lint`, tests de NPFS. Avant le marquage de la
    racine, `session-services` passait déjà, mais `rundll32` restait sur sa boîte.
  - **Conséquence à surveiller** : les services en démarrage automatique des ruches démarrent désormais sur les
    disques qui les ont (tout l'arbre de ReactOS : les scénarios `app-*`, pas relancés ici).
  - **Pas encore** : NtGetPlugPlayEvent (le thread d'événements de `umpnpmgr` s'arrête à son premier appel) ; la
    suite du son, l'interface `KSCATEGORY_AUDIO` d'un filtre servi par le noyau.

- **Les fautes de pages à zéro du thread de wined3d, diagnostiquées** (`claude/m8-wined3d-faults`, M8, des docs
  seules, au-dessus de la PR 238 ;
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#les-fautes-de-pages-à-zéro-du-thread-de-wined3d)).
  - **Avant** : le thread de wined3d passait 14 % du processeur en fautes de pages à zéro (relevés à l'anisotropie
    1), et on ne savait pas qui allouait et rendait cette mémoire.
  - **Trouvé** (2026-12-12, WHPX ; une trace du noyau temporaire, jamais commitée).
    - Le tas de `ntdll` (ReactOS 0.4.16) décommite tout bloc libre d'une page ou plus : RtlFreeHeap décommite si le
      bloc atteint `DeCommitFreeBlockThreshold` **ou** si le total libre atteint `DeCommitTotalFreeThreshold`, et
      RtlCreateHeap ramène le premier seuil à une page. llvmpipe rend et reprend les blocs de données de ses scènes
      (64 Kio), où écrit la moitié des fautes, et sans doute les sommets transformés de chaque dessin (supposé : le
      code compilé à la volée, un quart des fautes, n'a pas de symboles). D'où environ 13 300 fautes à zéro par
      seconde en moyenne (9 300 à 15 200 selon le relevé), 1,2 Go commités et autant décommités en 20 s, la même
      plage recommitée 849 fois.
    - Ce que coûte Mm : une faute 3,2 à 4,7 µs (dont 1,4 µs à parcourir les suites du nœud de la VAD), un commit
      11 µs, un décommit 21 µs ; environ 7,5 % du temps, à l'anisotropie 2.
    - `try_map_page` vide toute la TLB à chaque projection. Sans ce vidage pour une page non présente (un essai
      temporaire), l'essai ne voit pas d'effet : 0,98 dans chacun de deux runs où les deux noyaux alternent toutes les
      10 s d'un même démarrage (de 0,76 à 1,28 à 95 % sur 323 images, de 0,80 à 1,20 sur 79). Le premier exclut
      qu'une image raccourcisse de plus d'un quart environ, le second de plus d'un cinquième, pas moins.
    - Avec l'horloge d'une milliseconde (la PR 239), Quake fait de 0,5 à 2,4 images par seconde selon la charge de
      l'hôte (six runs) : la mesure d'une image par seconde tient.
  - **Vérifié** : des docs seules ; `cargo xtask lint` et `cargo test --release --workspace` sur la fusion de `main`
    dans la PR 238, au-dessous.
  - **À trancher par le mainteneur** : les pistes de la section (Mm : l'état d'une page sans parcourir les suites,
    un décommit moins cher ; l'ICD : garder les blocs de scène de llvmpipe, un contournement à documenter). Le gain
    est borné par les 7,5 %.
  - **Pas encore** : pourquoi la même plage tourne 40 fois par seconde, bien plus vite que les images (les sommets
    de chaque dessin, ou des scènes vidées en cours d'image).
- **Le son : l'ADR-030, acceptée** (`claude/adr-030-son`, M8 ;
  [`compat/m8-son.md`](compat/m8-son.md)).
  - **Avant.** La feuille de route demandait une ADR sur l'interface de `winmm` et `dsound` (*kernel streaming* ou
    interface simplifiée). Aucun pilote de son ne se charge : la ruche SOFTWARE épinglée n'a pas de valeur `wave`
    dans `Drivers32`.
  - **Ce qui change** (docs seulement).
    - [`compat/m8-son.md`](compat/m8-son.md) : ce que l'espace utilisateur épinglé demande, lu dans les sources de
      ReactOS 0.4.16 comme spécification. `wdmaud.drv` est compilé avec `USE_MMIXER_LIB` : `mmixer`, en mode
      utilisateur, trouve les filtres KS par `setupapi` (registre et service PlugPlay), les interroge par une
      douzaine de propriétés, crée un pin par KsCreatePin et écrit par IOCTL_KS_WRITE_STREAM asynchrone. Le `dsound`
      de Wine mélange lui-même et joue par `waveOut`. `sndblst.dll` (NT4) n'a ni pause, ni position, ni mixer.
      QEMU 11.1 : `intel-hda`, `hda-output`, `-audiodev wav`.
    - ADR-030 : préparée avec trois options (un sous-ensemble de KS servi à `mmixer`, l'interface de NT4 servie à
      `sndblst.dll`, un pilote de `winmm` propre à Mino). Le mainteneur a pris la première le 2026-12-12 (« A,
      kernel streaming ») ; le pilote propre à Mino reste le repli si le service PlugPlay coûte trop.
  - **Suite** : le premier pas (une interface `KSCATEGORY_AUDIO` enregistrée par le noyau, rendue par
    SetupDiGetClassDevs, et waveOutGetNumDevs à 1), puis le pilote `drivers/audio/hda`, une option de scénario qui
    donne à QEMU le périphérique et un fichier WAV, et les scénarios `waveOut` et DirectSound vérifiés dans ce WAV.
  - **Pas encore** : rien n'a tourné sous Mino. Que PlugPlay (`umpnpmgr` sous `svchost -k DcomLaunch`) réponde
    n'est pas vérifié ; que le *wave mapper* convertisse un format qu'un pin refuse non plus.
- **Le SMP avancé au M8 : l'ADR-029** (`claude/m8-smp-adr`, M8, Ke, Mm, HAL ; ADR-029 acceptée, qui remplace
  l'ADR-015).
  - **Avant.** Mino n'a qu'un processeur actif ; llvmpipe n'a alors pas de threads de rastérisation, et Quake fait
    1 à 1,85 image par seconde (l'entrée du dessous). Le 2026-12-12, le mainteneur a avancé le SMP du M10 au M8.
  - **Ce qui change** : la conception seule, dans l'ADR-029 (les processeurs de la MADT, INIT-SIPI-SIPI, une GDT,
    un TSS et un thread idle par CPU, files prêtes communes sous le verrou dispatcher global, un thread marqué occupé
    tant que sa commutation n'a pas sauvé son contexte, IPI, TLB shootdown, l'horloge de chaque CPU, le nombre de
    processeurs annoncé) ;
    la feuille de route (le SMP au M8, les verrous par objet restent au M10), `02-architecture.md`.
  - **La suite**, une PR par étape : `smp = N` dans `xtask` ; le démarrage des AP (`smp-boot`) ; les IPI et le TLB
    shootdown (`tlb-shootdown`), avant que deux CPU exécutent les threads d'un même processus ; l'ordonnanceur sur N
    CPU (`smp-threads`) ; puis `quake-timedemo` et `d3d9-fps` mesurés à 4 CPU avec WHPX.

- **Quake sous Mesa 21.3.9 : une image par seconde, le blocage suivant** (`claude/m8-quake-2139`, M8, au-dessus de
  la PR 238 ;
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#quake-sous-mesa-2139--une-image-par-seconde-le-blocage-suivant)).
  - **Avant** (la PR 238) : avec Mesa 21.3.9, Mark V passe la boucle de l'anisotropie et commence la démo, mais son
    `timedemo` ne finit pas en 30 minutes, et le plancher de `quake-timedemo` (le débordement de pile) ne tient plus.
  - **Ce qui change.**
    - La sonde (`tests/native/quake1.c`) compte 300 s depuis « Playing demo » : sans résultat, elle dit BELOW (le
      débit est sous le critère : les 4 533 images de `demo1.dem` en prennent 227 à 20 images par seconde) et termine
      le moteur.
    - `quake-timedemo` : un plancher à ce blocage (la démo jouée, puis BELOW). Il interdit le blocage d'avant
      (« anisotropic filtering locked by driver »), BLOCKED et FAIL.
  - **Mesuré** (2026-12-11, WHPX, sur secteur, un autre QEMU sur l'hôte ; des traces temporaires, `r_speeds` et
    `host_speeds`, et 400 relevés des registres par le moniteur de QEMU).
    - Le moteur joue la démo à 0,98 image par seconde pendant ses deux premières minutes, avec l'anisotropie à 2 (le
      `default.cfg` de LibreQuake), et à 1,85 avec l'anisotropie à 1. Un run de chaque.
    - Le thread de wined3d prend 83 % du processeur : le code de llvmpipe 43 %, le noyau 26 % (dont 14 % de fautes de
      pages à zéro), `ntdll` 9,5 %. Mino n'a qu'un processeur actif, et llvmpipe n'a alors pas de threads.
  - **Vérifié** (2026-12-12).
    - `quake-timedemo` passe avec WHPX, sur secteur, seul sur l'hôte, en 407 s (la démo à +71 s, BELOW à +371 s).
      Pas essayé sous TCG, pas plus que son plancher d'avant.
    - `cargo xtask lint` ; `cargo test --release --workspace`.
  - **Tranché par le mainteneur le 2026-12-12** : le critère demande 20 images par seconde, llvmpipe en fait une
    sur un seul processeur. Des suites possibles (le multiprocesseur avant le second critère ; les fautes de pages à
    zéro et les commutations, un quart d'images en plus au mieux ; un autre jeu ou d'autres réglages), il a pris le
    multiprocesseur, avancé du M10 au M8 (ADR-029, l'entrée du dessus).
  - **Pas encore.**
    - Le `timedemo` entier n'est pas mesuré (75 minutes à ce débit).
    - Qui fait les fautes de pages à zéro du thread de wined3d (14 % du processeur) : diagnostiqué depuis (l'entrée
      du dessus).
    - Le relevé des threads (`nmi`) ne vient pas avec WHPX : pas diagnostiqué.
- **Mesa 21.3.9, le premier llvmpipe qui filtre de façon anisotrope** (`claude/m8-mesa-21.3`, M8, ADR-027 acceptée ;
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#mesa-2139--le-filtrage-anisotrope-de-llvmpipe-adr-027)).
  - **Avant.** L'ICD était construit de Mesa 20.3.5 (ADR-025). Son llvmpipe n'a pas de filtrage anisotrope, et la
    version Direct3D 8 de Mark V mourait d'un débordement de pile (plus bas). Le mainteneur a pris « Mesa plus
    récent » le 2026-12-10.
  - **Ce qui change.**
    - `icd::MESA` : Mesa 21.3.9 (taille, SHA-256 ; la signature de l'archive vérifiée à l'épinglage, clé de Dylan
      Baker). La série 21.3 est la première dont llvmpipe annonce GL_ARB_texture_filter_anisotropic (notes de 21.3.0).
    - `icd::PATCHES` : les variables de condition d'XP de Mesa 20.3.5 remises dans `include/c11/threads_win32.h`
      (Mesa 21 prend celles de Vista) ; `qsort_s` plus cherché par `meson.build` (le `msvcrt.dll` d'XP ne l'a pas).
    - L'ICD est le pilote WGL de Mesa 21, `libgallium_wgl.dll` (les `Drv` y sont passées).
    - Un répertoire de construction par version ; `-Dosmesa=false`.
    - Le tampon de `mesaicd.dll` nomme aussi les sources (`icd::stamp_text`) : l'ICD de 20.3.5 d'un checkout ne va
      plus sur le disque, et les scénarios `requires = icd` sont sautés jusqu'au prochain `cargo xtask icd-build`.
    - `icd-build` résout le chemin de `third_party/mesa-icd` (`icd::real_path`) : par la jonction d'un autre
      worktree, CMake régénérait LLVM et Ninja le refaisait en entier.
  - **Vérifié** (2026-12-11).
    - `cargo xtask icd-build` : l'ICD (52 Mio) passe `icd::check`, sous-système 5.1, 284 imports trouvés, un modèle de
      TLS de 4 octets.
    - `d3d9-triangle` passe (AMD, Intel) ; `d3d9-fps` passe avec WHPX.
    - `cargo xtask lint` ; `cargo test --release --workspace`.
  - **Mesuré, pas tranché** : le débit de `d3d9-fps` comparé à 20.3.5 avec WHPX, trois paires alternées sur secteur,
    l'hôte chargé par deux QEMU d'une autre session. Le bruit domine (le témoin StretchDIBits va de 3,3 à 10,5 ms) :
    trois paires ne disent ni une régression ni son absence.
  - **Après la fusion** : `cargo xtask icd-build` dans le checkout principal (LLVM refait une fois s'il avait été
    construit par une jonction, puis Mesa : une heure ou deux) ; sans lui, `requires = icd` est sauté.
  - **Pas encore.**
    - `quake-timedemo` ne passe pas avec cet ICD. Mark V passe la boucle de l'anisotropie et commence la démo, mais son
      `timedemo` n'a pas fini en 30 minutes sur l'hôte chargé, et le plancher du scénario (le débordement de pile) ne
      tient plus : la mesure suivante, à part (l'entrée du dessus).
    - Ce que Present ajoute à une trame varie plus avec 21.3.9 (7 à 76 ms) qu'avec 20.3.5 (2 à 10 ms) : à mesurer sur
      un hôte au repos.

- **Io met au journal les erreurs d'ATA** (`claude/ata-error-log`, Io ; l'échec de `persistence` vu en CI sur la PR
  239, [`compat/m8-timers.md`](compat/m8-timers.md#un-échec-de-persistence-en-ci)).
  - **Avant.** `io::disk::AtaDisk` jetait l'erreur de `hal::ata` (`map_err(|_| FatError::Io)`) : un échec du disque
    devenait STATUS_IO_DEVICE_ERROR sans rien de plus. Le 2026-12-11, `persistence` a échoué ainsi une fois en CI
    (le run `push` de `0a58ac3`, job 150062321982 : « [m4] persistence: failed: first boot: 0xc0000185 »), et le
    journal ne disait ni la commande, ni le LBA, ni s'il s'agissait d'un délai dépassé (`AtaError::Timeout`, plus de
    `hal::ata::SPINS` lectures de l'état) ou d'une erreur signalée par le disque (`AtaError::Device`).
  - **Ce qui change.**
    - Une commande qui échoue est mise au journal, sur le chemin d'erreur seul :
      « [WARN] io: ATA secondary master: WRITE SECTORS at LBA 123, 1 sector: timeout (status 0xD0) »,
      « … device error (status 0x51, error 0x04) », « … FLUSH CACHE: … ». Une lecture de plusieurs commandes donne
      le LBA et le nombre de secteurs de celle qui échoue ; une demande hors du disque est mise au journal aussi
      (« out of range (disk of N sectors) »).
    - Les 16 premières erreurs du démarrage (`io::disk::REPORTED_ERRORS`), puis une ligne dit que les suivantes sont
      tues : un disque qui ne répond plus ferait échouer chaque passage de l'écrivain paresseux.
    - `hal::ata::AtaDrive` se nomme par sa place (« secondary master ») ; `AtaDisk` prend son disque par le trait
      `io::disk::Drive` (`AtaDrive`, ou dans les tests un disque qui échoue).
  - **Vérifié.** Le test hôte `disk::tests::a_failed_command_is_logged_with_its_lba_and_error` (un disque factice, le
    journal capturé) ; six mutations le font échouer : pas de journal, l'ancien `map_err` sur l'écriture ou sur le
    vidage, le premier LBA d'une lecture au lieu de celui de la commande, pas de borne, l'état en décimal.
    Un run de `persistence` dont la première écriture d'ATA rendait un délai dépassé (une injection temporaire,
    jamais commitée) refait le symptôme de la CI, la ligne juste avant : « [WARN] io: ATA secondary master: WRITE
    SECTORS at LBA 1108, 1 sector: timeout (status 0xD0) », puis « [m4] persistence: failed: first boot: 0xc0000185 ».
    Sur `main` après la fusion de la PR 239 : `cargo xtask lint`, `cargo test --release --workspace` (1 404 tests) ;
    `persistence` (AMD), `section-cache` et `sequential-file` (AMD et Intel) passent, sans ligne d'erreur d'ATA.
  - **Pas changé** : la borne `hal::ata::SPINS`, sans mesure qui le demande (la PR 239 l'a mesurée : au moins 72 fois
    la plus longue attente de `persistence` sous TCG). La cause de l'échec reste inconnue ; au prochain, le journal
    dira la commande, le LBA et la variante.

- **Les timers d'une milliseconde : timeBeginPeriod(1)** (`claude/timer-1ms`, M8, ADR-028 proposée,
  [`compat/m8-timers.md`](compat/m8-timers.md) ; l'ADR-027 est celle de la PR 238, l'ICD Mesa en 21.3.9).
  - **Le défaut.** Le `winmm` de ReactOS épinglé (celui de Wine) n'appelle pas le noyau : son timeBeginPeriod de
    5 ms ou moins fait seulement lire le compteur de performance à timeGetTime. Personne dans l'espace utilisateur
    épinglé n'appelle NtSetTimerResolution. L'horloge de Mino interrompait toutes les 10 ms : Sleep(1) durait
    10,1 ms en moyenne sous TCG, et une minuterie multimédia d'une milliseconde rappelait par salves.
  - **Ce qui change.**
    - L'horloge interrompt toutes les millisecondes dès le démarrage (`hal::timer::CLOCK_INTERVAL_MS`). La roue
      des timers a déjà des emplacements d'une milliseconde.
    - Le quantum, les boosts et la famine restent comptés en ticks de 10 ms (`hal::timer::TICK_INTERVAL_MS`).
      `hal::timer::tick` rend les frontières de 10 ms qu'une interruption passe, tirées du temps d'interruption
      (ADR-026, `ticks_completed`), et `ke::clock::ki_clock_interrupt` les impute (`ke::sched::clock_tick`).
      L'écran de démarrage bat au même rythme.
    - NtQueryTimerResolution rend 15 ms, 1 ms et 1 ms. NtSetTimerResolution rend la résolution courante, sans
      reprogrammer l'APIC. `TICK_INTERVAL_100NS` s'appelle `CLOCK_INTERVAL_100NS`.
    - Scénario `timer-resolution` (`tests/native/timeres1.c`, `tests/native/winmm.def`) ; `quantum_self_test`
      dans `smoke`.
    - `tpr_self_test` et `clock_self_test` comptent leurs attentes en périodes : elles gardent la durée qu'elles
      avaient à 10 ms, 30 et 100 ms (`clock_periods`). Trois périodes de 1 ms ne suffisaient pas sur un hôte
      chargé (STOP dans `minmax`, Intel).
    - Le scénario `timers` veut le troisième WM_TIMER d'une minuterie de 100 ms 290 ms au moins après SetTimer,
      et non plus 90 ms entre deux : une minuterie repart de son expiration, et un message pris en retard
      rapproche le suivant ; sans les pas de 10 ms de GetTickCount, le test a échoué une fois sur un hôte
      chargé.
  - **Vérifié.**
    - `timer-resolution` passe sur AMD et Intel : Sleep(1) et une attente d'une milliseconde en 1,8 ms en moyenne,
      et la minuterie d'une milliseconde rappelle 1 001 à 1 005 fois par seconde, avec 2 à 8 écarts de plus de
      5 ms. Avec WHPX, Sleep(1) prend 1,5 ms.
    - Mutations : l'horloge à 10 ms fait échouer la sonde, et chacun de ses trois contrôles échoue seul. Le quantum
      compté par interruption fait échouer `smoke` (62 commutations en 200 ms au lieu de 10).
    - `cargo xtask lint` ; `cargo test --release --workspace` ; la suite des scénarios de démarrage (voir la PR).
  - **Pas encore** :
    - ce que coûte au processeur de l'hôte une machine virtuelle au repos (le calcul avec WHPX n'a pas ralenti de
      façon mesurable ; le GIMP du banc sous TCG, deux ou trois runs par horloge, ne montre pas d'écart hors de sa
      variation, sans pouvoir en exclure un de 20 %) ;
    - *Ghost Recon* lui-même ;
    - un blocage vu une fois, à diagnostiquer : `minesweeper` figé au démarrage sur Intel, sur un hôte chargé,
      le thread idle courant et trois threads prêts que l'ordonnanceur ne trouve pas
      ([`compat/m8-timers.md`](compat/m8-timers.md#un-blocage-vu-une-fois)). Seize runs ensuite passent, sur
      les deux noyaux ;
    - un échec de `persistence` vu une fois en CI (STATUS_IO_DEVICE_ERROR au premier démarrage), le seul en 316
      runs de ce job, trois sur quatre pour la branche ; l'horloge à 1 ms ne raccourcit pas la borne des attentes
      d'ATA. Io met maintenant l'erreur du disque au journal (l'entrée précédente) : diagnostiquer au prochain
      échec ([`compat/m8-timers.md`](compat/m8-timers.md#un-échec-de-persistence-en-ci)).

- **Le jeu de référence du M8 en Direct3D 8 : le blocage suivant** (`claude/m8-quake-dx8`, M8, après la PR 234 ;
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#la-version-direct3d-8--le-filtrage-anisotrope-de-llvmpipe)).
  - **Avant** (la PR 234, fusionnée) : `cargo xtask fetch-game` (`xtask/src/game.rs`) épingle le moteur Mark V
    (build 1028, GPL v2) et les données de LibreQuake (v0.09-beta, lite), et `requires = game` les met dans
    `C:\QUAKE` du disque de l'ICD. `tests/native/quake1.c` (`QUAKE1.EXE`, commande initiale) donne APPDATA au
    moteur, comme `winlogon` aux programmes d'une session (sans lui, Mark V copie un NULL et meurt, dans ses deux
    versions), le lance en fenêtre à 800×600 sur le `timedemo` de `demo1` avec `-condebug` et relaie `qconsole.log`
    au port série. Le plancher `quake-timedemo` était au blocage HLSL de la version Direct3D 9.
  - **Ce qui change.**
    - `fetch-game` déballe `dx8_mark_v.exe` au lieu de `dx9_mark_v.exe` : la décision du mainteneur, le 2026-12-10.
      L'archive épinglée ne change pas.
    - `quake1.c` lance la version Direct3D 8. Un moteur qui meurt d'une exception (un code NTSTATUS d'erreur) finit
      sur BLOCKED, comme sa boîte d'erreur ; FAIL reste au lanceur qui échoue, au moteur qui finit sans `timedemo`
      ni exception, et à la limite de temps.
    - Le plancher `quake-timedemo` suit le premier blocage de la version Direct3D 8.
    - Le second critère du M8 reformulé (`05-feuille-de-route.md`) : un jeu Direct3D 9 ou 8 (`d3d8` passe par le
      même wined3d et le même llvmpipe, et c'est le chemin de *Ghost Recon*).
  - **La version Direct3D 9**, une limite connue de la pile épinglée : son wrapper compile un vertex shader HLSL par
    `D3DCompile`, et le `d3dcompiler_43` épinglé (WineStaging-4.18) n'écrit pas de bytecode. Les deux autres voies
    (un compilateur HLSL, une ADR ; un autre jeu D3D9) sont écartées pour l'instant.
  - **Le blocage de la version Direct3D 8.** La fenêtre de 800×600 vient à +17 à +26 s, le device Direct3D 8 sur wined3d
    et llvmpipe 70 à 126 s plus tard. Puis le moteur meurt de STATUS_STACK_OVERFLOW : le rappel de
    `gl_texture_anisotropy` borne la variable entre 1 et le maximum du matériel par Cvar_SetValue, qui le rappelle,
    et ce maximum vaut 0 (1, 0, 1… 9 304 fois, jusqu'au bout de la pile de 1 Mio). Le llvmpipe de Mesa 20.3.5 n'a
    pas de filtrage anisotrope, wined3d donne alors MaxAnisotropy = 0, et Mark V ne le borne pas. Rien de Mino ne
    manque sur ce chemin.
  - **Vérifié.**
    - Cinq runs de la version Direct3D 8 avec WHPX, sur secteur (quatre où l'hôte faisait tourner les QEMU d'une autre
      session) : la même faute à chaque fois. Dans trois d'entre eux, une aide temporaire, jamais commitée, a relevé
      la pile à l'exception, le maximum d'anisotropie (0,0) et la variable (« 0 »).
    - `quake-timedemo` passe avec WHPX, sur secteur, en 158 s, seul sur l'hôte (la fenêtre à +17 s, le device à
      +93 s).
    - Le source de la pile épinglée : `lp_screen.c`, `u_screen.c` et `st_extensions.c` de Mesa 20.3.5, `directx.c`
      du wined3d de ReactOS 0.4.16. Le code de Mark V désassemblé (Cvar_Set, Cvar_SetValue, le rappel, la lecture
      du maximum).
    - `cargo xtask fetch-game` déballe la version Direct3D 8 de l'archive vérifiée ; `cargo xtask lint` ;
      `cargo test --release --workspace`.
  - **Tranché par le mainteneur** (2026-12-10) : un Mesa plus récent, Mesa 21.3.9 (plus haut).
  - **Pas encore** : où vont les 80 à 108 s entre le tas et la fenêtre de la version Direct3D 9, et les 70 à 126 s
    entre la fenêtre et le device de la version Direct3D 8.
  - **Vu en chemin** : `clock_self_test` (ADR-026) a arrêté un démarrage avec WHPX sur l'hôte chargé, avant tout
    processus (STOP 0x1E : « 10 periods masked advanced the interrupt time by 952609 x 100 ns », 95,3 ms au lieu
    d'au moins 100) ; le run suivant a passé. Pas cherché plus avant.
- **Les secteurs en mémoire et le cluster libre : Dev-C++ sur un hôte chargé** (`claude/devcpp-transfers`, M7,
  [`compat/applications.md`](compat/applications.md#les-secteurs-en-mémoire-et-le-cluster-libre--dev-c-sur-un-hôte-chargé-le-2026-12-10)).
  - **Avant.** Sur `main`, la fin de Dev-C++ prenait 11 s sur l'hôte au repos et plus de 15 s sur un hôte 1,4 fois
    plus lent : `app-devcpp` y échouait, sur AMD et Intel.
  - **Mesuré**, par des compteurs et le TSC (outils temporaires, jamais commités), l'hôte chargé.
    - Io relisait 12 726 secteurs, 63 % de ses transferts, qu'il venait de lire ou d'écrire : répertoires d'un
      chemin, entrées des fichiers, secteurs des écritures partielles.
    - Ces lectures ôtées, les écritures prenaient encore 7,2 s, dont 1,8 s d'ATA. Le reste était la recherche d'un
      cluster libre, repartie du cluster 2 pour chaque INI vidé.
  - **Ce qui change.**
    - `io::sector_cache` : un volume FAT monté garde 2 048 secteurs lus et écrits. Le cache est à écriture
      immédiate : le disque reçoit les mêmes écritures, dans le même ordre.
    - La FAT se lit au montage par suites de 128 Kio.
    - `FatVolume::allocate_cluster` cherche après le dernier cluster pris, comme vfatfs (LastAvailableCluster) ;
      `FatMount` n'a plus d'indice, et `Backend::Fat` tient son `FatMount` dans une boîte.
  - **Vérifié.**
    - Deux tests hôte nouveaux qui échouent avec l'Io de `main` : un INI réécrit clé par clé (55 secteurs lus), un
      INI vidé qui reprenait le cluster 3. Cinq tests du cache, trois tests mis à jour. 1 396 tests hôte, lint.
    - Scénarios `sequential-file`, `persistence`, `registry-persistence`, `power-cut`, `section-cache`.
      `fsck.vfat` n'est pas installé ici : `persistence` et `power-cut` ne l'ont pas lancé (la CI l'a).
    - `app-devcpp` profilé sur AMD : la fin passe de plus de 15 s à 6,3 s, le temps des services de 12,8 s à
      1,9 s, NtWriteFile de 3,9 ms à 0,53 ms. Elle ne lit plus un secteur du disque.
    - `app-devcpp` profilé sur Intel : la branche finit en 9,6 s sur un hôte 1,8 fois plus lent que l'hôte au
      repos ; `main` échoue sur un hôte moins chargé (14,0 s de services, NtWriteFile à 8,8 ms).
    - `app-devcpp` sans trace, par paires branche/`main`, passe à chaque run de la branche. AMD : la fin en 8 s,
      contre 13 s, 15 s (échec) et 15 s pour `main`. Intel : 9 s, contre 13, 8 et 7 s ; sans trace, la charge de
      l'hôte fait varier ces fins du simple au double.
  - **Pas encore** :
    - le temps hors des services, 4,3 à 7,4 s de la fin de Dev-C++ (69 et 77 % de ce qui reste, sur AMD et
      Intel) : le code de Dev-C++ et de `profile.c`, mais aussi fautes de page, interruptions et autres threads ;
      pas mesuré plus avant ;
    - au premier lancement du banc, Dev-C++ vit encore 15 s après WM_CLOSE dans 5 runs de `main` sur 7, dans 1 sur 4
      avec les deux corrections et 2 sur 3 avec les secteurs en mémoire seuls (le plancher ne l'attend pas).

- **La boucle d'attente de `d3d9-fps` et QueryPerformanceCounter** (`claude/qpc-polling`, M8,
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#vu-en-chemin)).
  - **Mesuré** avec WHPX, par des mesures temporaires jamais commitées, sur un portable sur batterie qui faisait
    tourner les QEMU d'autres sessions.
    - La PR 224 disait qu'une boucle d'attente qui appelle QueryPerformanceCounter à chaque tour divise le débit
      par cinq : c'est faux. Ses deux chiffres venaient de deux runs.
    - Dans un même run, quatre boucles alternées en trois tours donnent la scène à 11,2 à 13,0 images par seconde,
      QueryPerformanceCounter compris, à quatre tours par trame.
    - L'appel coûte 0,5 à 2,2 µs avec WHPX, 5,3 µs sous TCG. GetTickCount coûte 2 à 14 ns.
    - Sleep(0) laisse le processeur au thread de wined3d, où llvmpipe rastérise (llvmpipe n'a pas de threads sur
      un seul processeur) : un tour de la boucle dure un quantum de ce thread.
  - **Ce qui change.**
    - `tests/native/d3d2.c` imprime ce que coûte un appel à QueryPerformanceCounter, GetTickCount et Sleep(0)
      (« a call: », que `d3d9-fps` attend). Pour chaque mesure, elle imprime les tours de l'attente par trame.
      Plus de 500 tours par trame la font échouer.
    - La suite de la revue de Vortex sur la PR 224, corrigée (`f14764a`) et évaluée. Ses trois remarques portent
      sur le délai d'une trame (en temps du compte de ticks), l'accord du compteur avec l'hôte (trois
      intervalles, que la phrase faisait lire comme un seul) et le texte du bilan des revues.
  - **Vérifié.**
    - Avec un noyau dont Sleep(0) ne cède rien (une mutation), on compte 5 805 tours par trame vide, et la sonde
      finit sur « FAIL Sleep(0) does not leave the processor to wined3d's thread ».
    - `d3d9-fps` passe avec WHPX : la scène à 29 images par seconde, 0,8 à 1,9 tour par trame. Il passe aussi sous
      TCG, avec 12 à 56 tours par trame.
    - `cargo xtask lint` ; `cargo test --release --workspace`.
  - **Pas encore** : voir sur un hôte calme si les chutes du débit d'un même code viennent de l'hôte (3,5 puis
    11,4 images par seconde dans un même run, avec 11 puis 4 tours par trame).

- **L'entrée d'un fichier gardée en mémoire : la fin de Dev-C++ sur un hôte lent** (`claude/held-entries`, M7,
  [`compat/applications.md`](compat/applications.md#lentrée-gardée-en-mémoire--la-fin-de-dev-c-sur-un-hôte-lent-le-2026-12-06)).
  - **Avant.** Une ligne écrite dans un INI faisait cinq transferts ATA, dont trois pour l'entrée du fichier. Sur
    `main`, l'hôte sur batterie, `app-devcpp` échouait encore sur AMD : Dev-C++ vivait plus de 15 s après
    WM_CLOSE, NtWriteFile à 9,3 ms.
  - **Le choix, mesuré sur l'hôte** (un cycle de `profile.c` : vider l'INI, 30 lignes, fermer). Un cache des
    secteurs de répertoire n'ôterait que les lectures de l'entrée. La garder en mémoire, comme le FCB de vfatfs,
    ôte aussi son écriture : 175 transferts par cycle sur `main`, 85 après.
  - **Ce qui change.**
    - `FatMount::change` garde l'entrée en mémoire (`FatVolume::hold_change`) si l'écriture laisse au fichier son
      premier cluster et leur nombre ; sinon il l'écrit tout de suite, après la FAT. L'entrée du disque nomme
      toujours la chaîne du fichier.
    - `read_entry` et `read_cluster` voient les entrées gardées. Elles vont au disque à la prochaine écriture de
      leur secteur, à la dernière fermeture du fichier (`Volume::cleanup`, `FatMount::write_entry_of`), au vidage
      et par l'écrivain paresseux.
    - Un secteur d'un cluster qu'une écriture ajoute est fait de zéros au lieu d'être lu.
  - **Vérifié.**
    - Trois tests hôte nouveaux et un renommé, qui échouent tous avec l'Io de `main` : ce que voient un autre
      handle, l'énumération et une coupure de courant, puis `fsck.vfat`. 1 380 tests hôte, lint.
    - Scénarios `sequential-file`, `persistence`, `registry-persistence`, `power-cut`, `section-cache`.
    - Le banc A/B temporaire, trois runs consécutifs à vitesse d'hôte égale : une réécriture de 11 octets en
      0,40 et 0,51 ms contre 1,26 ms, un tour CREATE_ALWAYS et 8 lignes en 10,4 et 12,7 ms contre 20,8 ms.
    - `app-devcpp` profilé, l'hôte sur batterie, dos à dos : `main` échoue, l'entrée gardée passe (la fin en
      10,7 s, NtWriteFile à 1,97 ms ; les témoins différaient d'un facteur 4).
    - **`app-devcpp` sans trace échoue encore**, sur AMD et Intel, l'hôte 1,4 à 1,9 fois plus lent que pour les
      runs profilés (la compilation en 10 s contre 6 et 7 s). La fin de Dev-C++ prend 11 s sur l'hôte au repos :
      le scénario passe là, et pas sur un hôte chargé.
  - **Pas encore** :
    - la suite de `app-devcpp` : à sa fin, Dev-C++ fait 9 transferts ATA par NtWriteFile (12 071 secteurs lus,
      6 542 écrits pour 2 002 écritures), une ligne du banc 2. Répartir ces transferts (écritures partielles,
      allocations des clusters de 512 octets, chemin des ouvertures) avant de choisir (fait : les secteurs en
      mémoire et le cluster libre) ;
    - un cache des secteurs de répertoire (chaque ouverture relit son chemin et l'entrée : NtCreateFile à 3,2 ms
      à la fin de Dev-C++) (fait : les secteurs en mémoire) ;
    - au premier lancement du banc, Dev-C++ vit encore 15 s après WM_CLOSE sur batterie (le plancher ne l'attend
      pas).

- **Le StretchDIBits direct** (`claude/stretch-dibits-direct`, M8, « Optimisation du moteur DIB et de
  `StretchDIBits` » ; [`compat/m8-direct3d.md`](compat/m8-direct3d.md#le-chemin-direct-de-stretchdibits)).
  - **Avant.** Le SwapBuffers de l'ICD peint chaque trame par StretchDIBits (32 bits, BI_RGB, descendante, 1:1,
    SRCCOPY). win32k décodait toute la DIB en couleurs, puis faisait pour chaque pixel une division, deux lectures et
    une écriture bornées.
  - **Ce qui change.**
    - Une DIB de 32 bits sans compression (ou avec les masques de BI_RGB) reste telle que le processus l'a donnée
      (`Dib::from_bits`, appelé par `sys::gdi::nt_gdi_stretch_dibits_internal`).
    - Peinte 1:1 sur une surface qui n'est pas monochrome, chaque ligne de la destination prend une suite de ses mots
      (`gdi::dibits::paint_direct`, `Bitmap::copy_bgra_row`) ; le reste passe par le cas général (`paint_stretched`).
    - `Dib::alpha` rend 0 hors de la DIB (une DIB décodée rendait l'alpha de la ligne suivante).
  - **Mesuré**, par paires avant → après (le tableau est dans `compat/m8-direct3d.md`) : StretchDIBits 800×600 de
    6,9–12,6 à 2,7–4,0 ms avec WHPX, 1,5 à 4 fois plus vite sous TCG (77 à 50 ms sur un hôte calme) ; les trames
    vides plus rapides dans chaque paire. La scène ne change pas de façon visible : sa dispersion d'un run à l'autre
    (15 à 58 images par seconde avec WHPX, pour les deux noyaux) couvre les millisecondes gagnées.
    - Sous TCG, le chemin direct coûte encore 44 à 50 ms (3 avec WHPX) : ses copies de mémoire, pas encore mesurées à
      part.
  - **Vérifié.**
    - Tests hôte : les deux chemins peignent les mêmes pixels (DIB montante, descendante, masques de BI_RGB ;
      découpée, à cheval sur les bords de la surface et de la DIB ; alpha gardé ou non ; Bgrx, Rgbx, surface
      montante) ; douze mutations du chemin direct sont prises chacune.
    - `d3d9-fps` sous TCG et WHPX (seize runs, huit de chaque noyau, tous passés), `d3d9-triangle` AMD et Intel.
  - **Pas encore** :
    - ce que coûte chaque part du StretchDIBits direct (le tampon mis à zéro, la copie du processus, l'écriture
      dans la mémoire vidéo) ;
    - le cas étiré, et les autres profondeurs, restent pixel par pixel ;
    - une mesure de la scène qui ne dépende pas de la charge de l'hôte.
  - **Suite** : mesurer ce que Present coûte au-delà de StretchDIBits, ou ce que coûtent les copies du chemin
    direct sous TCG.

- **L'horloge suit le TSC** (PR 227 fusionnée ; les mesures sous VirtualBox : `claude/clock-virtualbox` ; M8,
  ADR-026 acceptée, [`compat/m8-direct3d.md`](compat/m8-direct3d.md#vu-en-chemin)).
  - **Pourquoi le compte de ticks retardait** (une trace temporaire de `hal::timer::tick`, jamais commitée) :
    - l'hôte : Windows 11 ignore le timeBeginPeriod de QEMU sans fenêtre quand il économise l'énergie (vu sur
      batterie) ; l'APIC de QEMU sous TCG n'interrompt que toutes les 15,6 ms. Le temps d'interruption, qui comptait
      les interruptions, avançait de 51 à 64 % du TSC dans `smoke`, GetTickCount de 64 à 65 % du compteur de
      performance dans `d3d9-fps` ;
    - l'étalonnage : la période de l'APIC dure de 10,1 à 10,45 ms sous TCG (il compte aussi la programmation du PIT) ;
    - pas le noyau : aucun trou pendant les mesures de `d3d9-fps`.
  - **Ce qui change.**
    - `hal::timer::tick` met le temps d'interruption au temps du TSC depuis l'étalonnage (jamais en arrière ; sans
      TSC, un intervalle de plus) : `KUSER_SHARED_DATA`, GetTickCount, le temps système et les échéances de Ke le
      suivent. Le quantum reste compté par interruption ; `KUSER_SHARED_DATA` garde ses champs (ADR-003).
    - `xtask/src/timer_resolution.rs` : chaque QEMU sort du bridage de la résolution des minuteries
      (`PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION` ; Windows 10 devrait refuser ce drapeau, qu'il ne
      connaît pas : l'appel sans lui le distingue d'un appel mal formé, pas vu).
    - Le battement (`heartbeat`) s'imprime à chaque nouvelle seconde : les pas ne sont plus des multiples de 10 ms.
  - **Vérifié.**
    - Tests hôte : `a_tick_catches_up_with_the_counter`, `counter_ticks_become_100ns_units` ; sous Windows,
      `a_child_keeps_its_timer_resolution` (`xtask`), qu'un état de la mauvaise taille fait échouer.
    - `smoke` (AMD et Intel) : dix périodes masquées à HIGH_LEVEL ne coûtent pas de temps (`clock_self_test`) ;
      avec l'ancien `tick`, le noyau s'arrête sur cette assertion.
    - `d3d9-fps` : le compte de ticks de chaque mesure à 0,4 % du compteur de performance, sous TCG avec QEMU bridé ou
      non et avec WHPX ; la sonde échoue au-delà de 5 % et 100 ms, ce qu'elle fait avec l'ancienne horloge et QEMU
      bridé (2 810 ms contre 4 159).
    - VirtualBox 7.2 : une image de `cargo xtask image --app 7zip` va jusqu'au bureau d'`explorer` ; le temps de
      l'invité avance de 98,4 puis 96,8 % de l'hôte, ce que prédit l'erreur d'étalonnage du TSC de chaque démarrage.
      L'ancienne horloge y perdait peu d'interruptions (97,6 et 99,1 %).
  - **Pas encore** :
    - l'étalonnage : la période de l'APIC (1 à 4,5 % de trop sous TCG ; dater ensemble les lectures de l'APIC et du
      TSC la corrige à 0,4 % près sous TCG, mais avec WHPX, où chaque lecture de l'APIC sort vers l'hôte, l'écart
      restait de 1,2 %) et le TSC (0,2 à 0,6 % d'erreur sous QEMU, une fois 2 % avec WHPX, de 0,4 à 3,3 % sous
      VirtualBox : c'est maintenant la dérive de l'horloge) ; une fenêtre plus longue que 10 ms, ou la fréquence que
      donne l'hyperviseur ;
    - le bridage d'énergie de QEMU sur batterie au-delà des minuteries (EcoQoS : la vitesse d'exécution), pas mesuré.

- **Le débit de Direct3D 9 à 800×600** (`claude/d3d9-fps`, M8,
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#le-débit-à-800600-scénario-d3d9-fps)).
  - **Ce qui change.**
    - Sonde `tests/native/d3d2.c` (`D3D2.EXE`), scénario `d3d9-fps` (`requires = icd`). Quatre mesures par le
      compteur de performance : StretchDIBits de 800×600 seul, des trames vides, la scène (un quad et 2 400 triangles
      en damier) sans Present, puis avec. Chaque mesure dure 8 s (4 pour StretchDIBits), chaque trame est attendue
      par une requête d'événement, 120 s du compte de ticks au plus ; quatre cases du damier sont vérifiées dans la
      capture ; aucun plancher.
    - `cargo xtask run|test --accel ACCEL` (ou `QEMU_ACCEL`) : `-accel` pour QEMU (`whpx`, `kvm`). Sans lui, TCG,
      comme avant.
  - **Mesuré** (Core i7-1355U, QEMU 11.1, Mino monoprocesseur), en images par seconde :

    | Mesure | TCG | WHPX |
    |---|---|---|
    | La scène | 0,5 à 1,3 | 27 à 35 |
    | Sans Present | 0,6 à 1,5 | 59 à 78 |
    | Trames vides | 2,4 à 4,7 | 59 à 80 |
    | StretchDIBits 800×600 | 116 à 182 ms | 4,5 à 13 ms |

    Sous TCG, le critère est hors de portée. Avec WHPX, la scène simple le passe ; Present y ajoute 13 à 25 ms par
    trame.
  - **Vérifié.**
    - `d3d9-fps` passe sous TCG et sous WHPX ; `d3d9-triangle` aussi, AMD et Intel.
    - StretchDIBits arrêté à 400 lignes dans win32k : le scénario échoue sur ses pixels du bas, que
      `d3d9-triangle` (320×240) ne voit pas.
    - Le test hôte de `--accel` est pris par sa mutation, celui d'un `QEMU_ACCEL` vide aussi.
    - L'échéance de `wait_frame` à 0 : la sonde finit sur « FAIL a frame not done in time ».
  - **Vu, à diagnostiquer** :
    - GetTickCount avançait de 65 % du temps réel quand le système calcule : diagnostiqué et corrigé (l'horloge
      suit le TSC, ci-dessus) ;
    - ~~une boucle d'attente qui appelle QueryPerformanceCounter à chaque tour divise le débit par cinq avec
      WHPX~~ : faux, mesuré par `claude/qpc-polling` (ci-dessus) ; les deux chiffres venaient de deux runs.
  - **Pas encore** :
    - mesurer ce que Present coûte au-delà de StretchDIBits ;
    - une scène de jeu (textures, shaders) : le jeu de référence est choisi le 2026-12-10 (Quake, LibreQuake sous
      Mark V, [`compat/m8-direct3d.md`](compat/m8-direct3d.md#le-jeu-de-référence-du-second-critère-choisi-le-2026-12-10)),
      essayé le même jour (PR 234 et `claude/m8-quake-dx8`, plus haut) : en Direct3D 9, il s'arrête au compilateur HLSL
      de la pile épinglée ; en Direct3D 8 (la décision du mainteneur), après la création du device, sur le filtrage
      anisotrope que llvmpipe n'a pas ;
    - ~~préciser l'accélérateur du critère (le mainteneur)~~ : WHPX ou KVM, précisé par le mainteneur le 2026-12-10.
  - **Suite** : faits, le StretchDIBits direct et le compte de ticks (les entrées ci-dessus).

- **WH_CALLWNDPROC et WH_CALLWNDPROCRET : le premier plan de DirectInput** (`claude/callwndproc`, M8, empilée sur
  `claude/ll-hooks-review`, PR 214 ; [`compat/m8-directinput.md`](compat/m8-directinput.md#le-premier-plan-wh_callwndproc)).
  - **Avant la correction.** Le `dinput` de Wine pose un crochet WH_CALLWNDPROC pour relâcher un périphérique
    DISCL_FOREGROUND quand sa fenêtre perd le premier plan. Mino posait ces crochets sans jamais les appeler.
    Mesuré par deux scénarios, AMD et Intel : `callwndproc` (« a hook of type 4 is set, but hooks of that type are
    not called yet », puis le type 12 ; la procédure seule voit chaque message) et `dinput` (le même marqueur).
  - **Ce qui change.**
    - `window::send_message` appelle, dans le thread de la fenêtre, WH_CALLWNDPROC avant la procédure et
      WH_CALLWNDPROCRET après celle du client, avec sa valeur (`window::WndProcHooks`, `hook::call_wnd_proc`,
      `call_wnd_proc_ret`).
    - L'appel a la forme de `CWP_Struct` de ReactOS : la copie de ce que désigne `lParam` après la structure.
    - WM_NCCREATE et WM_CREATE donnent un CREATESTRUCTW dont les noms sont copiés dans le tas du bureau
      (`window::hook_create_struct`, `unpack_create_struct`).
    - CallNextHookEx de ces crochets passe par NtUserMessageCall(FNID_CALLWNDPROC, FNID_CALLWNDPROCRET)
      (`hook::call_next_wnd_proc`).
    - IntDispatchMessage ne les appelle pas (`window::call_window`), comme ReactOS. Sans crochet de ces types, un
      message envoyé ne prend aucun verrou (`hook::is_set`).
  - **Vérifié.**
    - Tests hôte : la forme de l'appel, et le CREATESTRUCT emballé relu. Neuf mutations sont prises chacune par un
      test (dont `lParamSize` oublié, la copie avant `Extra`, un type de crochet qui n'est plus appelé, la classe par
      atome mal lue, une chaîne sans NUL acceptée).
    - `callwndproc` et `dinput`, AMD et Intel. `dinput` relâche le clavier et la souris quand une autre fenêtre
      passe au premier plan, et les reprend au retour.
  - **Écarts** : le `lParam` d'un SendMessage du thread va sans copie ; ReactOS rappelle le crochet courant au lieu
    du suivant dans CallNextHookEx, Mino appelle le suivant.
  - **La revue de Codex** (PR 217) : un crochet WH_CALLWNDPROC qui détruit la fenêtre laissait le message aller à
    la procédure, après WM_NCDESTROY, et au crochet WH_CALLWNDPROCRET. Reproduit par `callwndproc` (« called apr,
    result 77 ») ; le message s'arrête là et rend 0 (`window::call_window`), comme chez Wine. ReactOS appelle la
    procédure : l'écart est dans `compat/m8-directinput.md`.
  - **Pas encore** :
    - les noms en ANSI d'une fenêtre créée en ANSI ;
    - le `lppos` de NCCALCSIZE_PARAMS dans la copie ;
    - le message d'un autre thread à une fenêtre à procédure de win32k ;
    - et, du M8 : GetKeyboardType, SendInput, la souris exclusive, WH_KEYBOARD, WH_MOUSE.

- **La revue de Vortex de la PR 211 : l'attente des crochets de bas niveau** (`claude/ll-hooks-review`, M8, sur
  `mg-stack-3` ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md#pr-211--les-crochets-de-bas-niveau-wh_keyboard_ll-wh_mouse_ll)).
  Deux remarques, vérifiées contre ReactOS épinglé ; aucun comportement ne change.
  - Le point d'un mouvement, rangé après les crochets, recouvre un SetCursorPos fait pendant leur attente. ReactOS
    fait de même ; c'est écrit dans `mouse::process_mouse_input` et dans `compat/m8-directinput.md`. À revoir avec
    la souris exclusive de `dinput`, dont le retour au centre peut tomber pendant l'attente.
  - Un appel de crochet échu que son thread a déjà pris va au bout, et sa valeur est perdue, comme dans ReactOS. La
    documentation de `sent::send_hook` disait le contraire.
  - Vérifié : `cargo xtask lint` et les tests hôte. Aucun scénario, puisque seuls des commentaires changent.

- **La fin de Dev-C++ après WM_CLOSE : Io écrivait l'entrée d'un fichier deux fois par écriture**
  (`claude/devcpp-exit`, M7,
  [`compat/applications.md`](compat/applications.md#la-fin-de-dev-c-après-wm_close-le-2026-12-06) ; le diagnostic
  de l'échec de `app-devcpp` sur AMD, sur `main`).
  - **Mesuré** (outils temporaires, jamais commités) :
    - `int 2Eh` coûte 0,43 µs de plus par appel que SYSENTER (2,06 µs contre 1,64), soit 24 ms sur la fin de
      Dev-C++ : pas la cause ;
    - l'échec suit la charge de l'hôte : au repos, la fin prend 9 à 10 s sur AMD et Intel ; sur batterie, Intel
      échoue aussi (15,1 s) ;
    - sur la fin qui échouait, 13,9 s des 15,1 s passent dans les services : NtWriteFile (1 947 appels, 5,45 ms
      chacun), NtCreateFile (543, 4,4 ms). Le `profile.c` de `kernel32` réécrit l'INI en entier pour chaque clé ;
    - une petite écriture faisait dix transferts de secteurs ATA (sept lectures, trois écritures), de 175 à 240 µs
      chacun sous TCG.
  - **Ce qui change.** `io::fat::FatVolume::patch_entry` change une entrée en une lecture et une écriture de son
    secteur, toujours après les secteurs sales de la FAT. `record_change` y met le premier cluster, la taille et
    les dates d'une écriture ; `FatMount::change` rend le nœud tiré des octets écrits. Une petite écriture fait cinq
    transferts, un fichier vidé aussi.
  - **Vérifié.**
    - Test hôte `a_small_write_reads_and_writes_the_entry_once`, qui échoue sans la correction (sept lectures et
      trois écritures au lieu de trois et deux) ; 1 372 tests hôte, lint.
    - Un banc A/B temporaire, l'ancien et le nouvel Io dos à dos sur le disque ATA : 100 fois CREATE_ALWAYS et
      huit petits WriteFile, 43 % de transferts en moins, 38 % de temps en moins à vitesse d'hôte égale.
    - `app-devcpp` sans trace, l'hôte sur secteur : AMD (357 s) et Intel (259 s) passent ; Dev-C++ finit en 8 s
      et 7 s après WM_CLOSE. Profilé sur batterie, il passait aussi (13,7 s et 12,1 s, contre 15,1 s et l'échec
      d'Intel avant).
  - **Pas encore** :
    - l'entrée est écrite à chaque écriture (vfatfs : au changement d'allocation, au cleanup, au flush) ;
    - pas de cache des secteurs de répertoire ;
    - la réécriture de l'INI par clé est celle de ReactOS.
  - **Après la fusion de `main`** (le soir du 2026-12-06) : `app-devcpp` échouait de nouveau sur AMD, trois runs
    sur trois, dont deux l'hôte seul et sur secteur ; Intel passait. Profilée, la fin du parcours faisait le même
    travail (2 276 écritures, 600 créations), mais l'hôte était plus lent : NtQueryDebugFilterState à 2,16 µs au
    lieu de 1,24 µs, une écriture à 3,9 ms au lieu de 3,0. Rien de la fusion n'y ajoutait.
  - **Suite** : faite. L'entrée gardée en mémoire (`claude/held-entries`), puis les secteurs en mémoire et le
    cluster libre (`claude/devcpp-transfers`, PR 232) : leurs entrées plus haut.

- **Le triangle de Direct3D 9 par l'ICD Mesa (étape 3 du spike « ICD XP »)** (`claude/d3d9-triangle`, M8,
  [`compat/m8-direct3d.md`](compat/m8-direct3d.md#le-triangle-étape-3-du-spike--icd-xp-) ; ADR-025).
  - **Avant.** L'ICD (50 Mio) ne tenait pas sur le disque RAM (64 Mio au plus pour le chargeur) et aucun scénario ne
    l'avait. Un disque système sans la DLL : « Could not load the ICD DLL: mesaicd.dll. », 36 formats, tous
    génériques.
  - **Ce qui change.**
    - `requires = icd` (`xtask/src/scenario.rs`) : la DLL vérifiée par `icd-build` (son tampon égal à l'empreinte de
      ses octets, `icd::disk_files`) et ses trois licences vont sur un disque système `C:` à part (`icd_disk` de
      `xtask/src/main.rs`, par `tools/mkfat`, 32 Mio libres) ; sans eux, le scénario est sauté.
    - Scénario `d3d9-triangle` : la sonde de `d3d9-spike` (`tests/native/d3d1.c`) attend maintenant la trame
      présentée par une requête d'événement, car wined3d rend dans son propre thread ; quatre pixels de la capture.
    - `icd::PATCHES` : la vérification de Mako sans `distutils` (Python 3.12 et plus).
  - **Vérifié.**
    - L'ICD reconstruit sur cet hôte : GCC 14.3.0 de winlibs (i686, TLS émulée), Python 3.15 et Meson dans un
      environnement à part, `/c/msys64/usr/bin` juste après ses `Scripts` dans le `PATH` (le `yacc` de MSYS2) ;
      Mesa en 19 min une fois LLVM construit.
    - `d3d9-triangle`, AMD et Intel : 132 formats (36 génériques), llvmpipe, la trame à l'écran après 1,9 à 2,6 s, le
      triangle rouge pointe en haut sur le bleu. `d3d9-spike` inchangé.
    - Tests hôte de `xtask` (le disque de l'ICD, `disk_files` : pas construite, sans tampon, tampon faux, une
      licence absente ; l'analyse de `requires = icd`) ; six mutations prises chacune par un test.
  - **Pas encore** : NtGdiGetDeviceGammaRamp (wined3d s'en passe) ; mesurer les images par seconde (le second
    critère du M8 : 20 en 800×600) ; un hôte Linux pour `icd-build`.
  - **Suite** : le son ou les timers du M8, ou une mesure de débit de llvmpipe sous QEMU.

- **Le parcours d'OpenOffice : le dixième du M7** (`claude/openoffice-route`, M7, sur `claude/ole32-register`,
  [`compat/applications.md`](compat/applications.md#le-parcours-dopenoffice-le-2026-12-05)). Writer, au clavier de
  QEMU : une ligne tapée, Ctrl+S, « ROUTE.odt » dans My Documents (8 763 octets, un ZIP), fermé ; rouvert sur le
  fichier, Ctrl+A, Ctrl+C : « Mino writes in Writer » relu dans le presse-papiers. Le banc suit les processus du
  programme (`soffice.bin`, enfant de `soffice.exe` : Toolhelp, `take_family`, `terminate_program`), sauf ceux qui
  vivaient avant lui (`note_elders` : `soffice.bin` reprenait le PID d'`userinit`, parent du banc, qui se terminait
  avec OpenOffice), sur lesquels il garde un handle (sur Intel, le `soffice.bin` du parcours reprenait le PID de celui
  de la bienvenue, fini mais encore dans l'instantané, et le banc ne voyait pas sa fenêtre) ; l'étape du programme
  attend 300 s sa première fenêtre. **Contourné, défaut de ReactOS** : un
  chemin tapé dans la boîte Enregistrer sous faisait mourir `soffice.bin` (lecture de 0 en `browseui.dll+0x163f9`,
  `CACListISF::Next`) : la complétion de `browseui` remet sa liste à zéro sur le thread de la boîte pendant que son
  thread de travail l'énumère, sans verrou ; le parcours tape un nom sans chemin et attend 3 s avant Entrée. Mesuré par
  une trace temporaire, jamais commitée. Scénario `app-openoffice` : plancher relevé au parcours entier (1 934 s, AMD ;
  passé aussi sur Intel à la main, 2 425 s). Dix parcours sur dix ; les neuf autres scénarios `app-*` repassés sur la
  pile, sauf `app-devcpp` sur AMD (ci-dessous). **Pas encore** : la lenteur de Writer (259 à 473 s pour sa première
  fenêtre) ; les chemins de GDI, NtGdiSetLayout, NtGdiGetTransform ; FileRenameInformation ; `actxprxy` ; la fin du
  Writer rouvert sur Intel (plus de 15 s après WM_CLOSE). **`app-devcpp` échoue sur AMD sur cet hôte** (4 runs sur 4
  le 2026-12-05, Intel passe) : « route program still running 15 s after WM_CLOSE ». Ce n'est pas cette pile : le même
  échec avec le banc de `main` et sans l'enregistrement d'`ole32`. Mesuré (NMI, et un compteur temporaire de
  NtQueryDebugFilterState, jamais commité) : `devcpp.exe` n'attend pas, il calcule ; il fait 1,27 million d'appels
  NtQueryDebugFilterState dans sa vie, niveau TRACE, des canaux de `kernel32` (`kernel32.h` de ReactOS : 200
  `kernel32file`, 203 `resource`, 206 `profile`, 207 `nls`) ; pendant sa fin, surtout `profile` : il écrit sa
  configuration clé par clé dans le `devcpp.ini` de 4 lignes que lui donne le banc, et `profile.c` de ReactOS relit
  puis réécrit tout le fichier pour chaque clé écrite moins de 2,1 s après la précédente (`is_not_current`), chaque
  ligne coûtant un TRACE (un appel système dans cette version DBG) et un WriteFile. Les dates de FAT d'Io sont bien en
  UTC, comme l'heure du système : le cache sert les lectures. **Suite** : mesurer la part de Mino dans cette fin
  (appels système, écritures FAT), puis décider ; le premier critère du M7 (les dix applications installées et leurs
  parcours faits) attend ce plancher ; puis le M8.
- **OleSetClipboard : `minoinit` enregistre `ole32`** (`claude/ole32-register`, M7,
  [`compat/applications.md`](compat/applications.md#olesetclipboard--ole32-enregistré-le-2026-12-05) ; ce qui
  arrêtait le parcours d'OpenOffice à son Ctrl+C). Mesuré avant de corriger : le Ctrl+C de Writer vidait le
  presse-papiers sans rien y mettre ; `combase` ne trouvait pas le proxy d'IDataObject (« Failed to marshal the
  interface {0000010e-…}, hr 0x80004002 »), qu'`ole32` enregistre et que `syssetup.inf` enregistre avant les autres
  serveurs (EarlyRegisterDlls). `minoinit` enregistre maintenant `ole32` d'abord. Sur le disque système sans
  `app =`, le DllRegisterServer des DLL de Wine charge `atl100.dll` par son nom (AtlCreateRegistrar) : sans elle,
  `ole32`, `oleaut32` et `urlmon` rendaient E_NOINTERFACE ; et `urlmon` appelle ensuite RegInstall d'`advpack.dll`
  sans vérifier qu'elle est chargée (`minoinit` mourait à l'adresse 0) : les deux vont sur le disque
  (`xtask/src/userland.rs`). Scénario `ole-clipboard` (`tests/native/oleclip1.c` : OleSetClipboard, le texte relu et
  rendu par l'objet, OleFlushClipboard), vérifié par mutation (sans `ole32` dans la liste : REGDB_E_IIDNOTREG puis
  E_NOINTERFACE ; sans `atl100.dll` : E_NOINTERFACE). **Pas encore** : `actxprxy.dll` et les autres serveurs
  d'OleControlDlls absents du disque système ; le DllInstall de `comctl32` et `netcfgx` ; OleGetClipboard d'un autre
  processus, pas vérifié. **Suite** : le parcours d'OpenOffice (`claude/openoffice-route`).
- **Le nom des touches (NtUserGetKeyNameText) : le clavier de DirectInput** (`claude/key-name-text`, M8, empilée
  sur `claude/ll-hooks`, PR 211 ;
  [`compat/m8-directinput.md`](compat/m8-directinput.md#le-nom-des-touches-ntusergetkeynametext) ; la suite de la
  note des crochets de bas niveau).
  - **Avant la correction.** Le clavier de `dinput8` nomme ses touches par GetKeyNameTextA à sa création et ne garde
    que celles qui ont un nom. Le service manquait : le clavier n'avait aucun objet et jetait chaque touche. Mesuré
    par deux scénarios : dans `keyboard`, huit appels à GetKeyNameTextW rendaient 0 avec l'erreur 120 ; dans
    `dinput`, son clavier rendu, le service manquait.
  - **Ce qui change.** `win32k::kbdtables::Tables::parse` lit les listes `pKeyNames` et `pKeyNamesExt` de la
    disposition : des VSC_LPWSTR, `abi::kbd::VscLpwstr32`, aux chaînes de 64 caractères au plus. Une liste ou une
    chaîne sans fin fait refuser la disposition. `Tables::key_name` suit les règles de ReactOS :
    - le scan code, le bit 24 pour la liste étendue, le bit 25 pour ignorer le côté de Shift, Ctrl et Alt ;
    - sans nom, le caractère sans modificateur de la touche (« a » pour A) ;
    - le nom coupé au tampon.
  - **Vérifié.**
    - Tests hôte, dont la vraie disposition `kbdus.dll` (52 noms, 23 étendus). Quatre mutations sont prises chacune
      par un test : la liste étendue ignorée, le bit 25 ignoré, un caractère de moins permis, les drapeaux d'une
      touche virtuelle oubliés.
    - `keyboard` et `dinput`, AMD et Intel. `dinput` lit « Esc, a, Right Ctrl » et reçoit DIK_A et DIK_B enfoncées
      et relâchées.
  - **À vérifier sous XP** : le nom d'une touche de lettre y est peut-être la majuscule.
  - **Pas encore** :
    - `pKeyNamesDead`, que ReactOS ne lit pas non plus ;
    - GetKeyboardType rend 0 ;
    - WH_CALLWNDPROC n'est pas appelé (DISCL_FOREGROUND) ;
    - SendInput ;
    - la souris exclusive.
  - **Suite** : WH_CALLWNDPROC, puis les timers ou le son du M8.

- **Les crochets de bas niveau (WH_KEYBOARD_LL, WH_MOUSE_LL) : la souris de DirectInput** (`claude/ll-hooks`, M8,
  [`compat/m8-directinput.md`](compat/m8-directinput.md) ; la première tâche du M8 qui n'attend pas OpenOffice). Le
  `dinput` de Wine épinglé prend son clavier et sa souris de crochets de bas niveau posés par un thread à lui ;
  Mino les acceptait sans jamais les appeler. Mesuré avant de corriger, AMD et Intel : `ll-hooks`
  (`tests/native/llhook1.c`) échouait sur « a hook of type 13 is set, but hooks of that type are not called yet »
  (`keyboard hook: 0 calls`, et la fenêtre recevait X que le crochet avalait) ; `dinput` (`tests/native/dinput1.c`)
  acquérait clavier et souris sans recevoir aucune donnée. Le thread d'entrée brute appelle maintenant les crochets
  du bureau d'entrée (`win32k::hook::call_low_level`) : chaque appel est un message envoyé sans fenêtre au thread
  du crochet (`sent::SentMessage::hook`, `send_hook`, traité par `sent::dispatch_one` et `hook::call_sent`),
  attendu au plus 300 ms puis retiré de la file. Une touche : après l'état du clavier, avant les raccourcis
  (`input::low_level_key` : WM_KEYDOWN, WM_SYSKEYDOWN ou WM_KEYUP, LLKHF_EXTENDED, ALTDOWN, UP). Un mouvement :
  avant que le curseur bouge, car Wine tire l'écart de GetCursorPos ; un bouton après son état ; la molette
  (`mouse::low_level_mouse`). CallNextHookEx d'un crochet de bas niveau rend 0. Tests hôte (`hook`, `input`,
  `mouse`, `sent`), vérifiés par mutation (appeler tous les crochets au lieu de s'arrêter au premier qui avale,
  oublier LLKHF_ALTDOWN : deux tests échouent) ; scénarios `ll-hooks` et `dinput`, AMD et Intel (le curseur déplacé
  avant le crochet, les deux échouent : `dinput` lit `lX 0 lY 0`). **Écarts** : les
  crochets sont appelés du dernier posé au premier jusqu'à ce que l'un avale (ReactOS les appelle tous) ; un
  mouvement avalé ne déplace pas le curseur. **Pas encore** : le clavier de `dinput`, qui nomme ses touches par
  GetKeyNameTextA à sa création : NtUserGetKeyNameText manque, le clavier n'a aucun objet et jette chaque touche
  (le scénario `dinput` n'essaie que la souris) ; GetKeyboardType rend 0 ; WH_CALLWNDPROC (DISCL_FOREGROUND) pas
  appelé ; SendInput et les drapeaux INJECTED ; les boutons X, ClipCursor, la souris exclusive. **Suite** :
  NtUserGetKeyNameText (les tables `pKeyNames`, `pKeyNamesExt`, `pKeyNamesDead` de la disposition), puis DIK_A et
  DIK_B dans le scénario `dinput`.

- **Io suit les chaînes de clusters par des curseurs : les gros fichiers lus et écrits par morceaux**
  (`claude/fat-chain-cursor`, M7,
  [`compat/applications.md`](compat/applications.md#les-gros-fichiers-par-morceaux--la-vérification-dopenoffice-le-2026-12-04) ;
  le point 6 du bilan de départ, et ce qui arrêtait l'installation d'OpenOffice). Mesuré avant de corriger :
  - la vérification de l'installeur NSIS (143 Mo) ralentissait à mesure qu'elle avançait dans le fichier
    (72 % à 300 s) ;
  - son `setup.exe` ne partait qu'après 2 580 s ;
  - le MSI n'avait copié qu'une soixantaine de fichiers à 3 600 s.

  Io (`io::fat`) suivait la chaîne depuis le premier cluster à chaque lecture, et deux fois la chaîne entière à
  chaque écriture. Le cache de la FAT garde maintenant le dernier point atteint de huit chaînes
  (`FatCache::cursors`, comme `LastCluster` et `LastOffset` d'un FCB de vfatfs) : `cluster_at`, `chain_len`,
  `set_chain_length`. Toute écriture de la FAT qui change un lien ou libère un cluster les efface. Tests hôte qui
  comptent les entrées de la FAT lues (`FatVolume::lookups`) et un curseur périmé, vérifiés par mutation ; scénario
  `sequential-file` (`tests/native/seqfile1.c`, AMD et Intel), qui sans la correction ne finit pas sa première
  étape en 300 s. Sur le banc, l'installation d'OpenOffice finit seule en 1 404 s, son `setup.exe` lancé à 390 s
  au lieu de 2 580 s. **Pas encore** : le compte des clusters libres parcourt toute la FAT ; les clusters de 512
  octets des disques de `libs/fatfs`.

- **Le parcours de Dev-C++ : le neuvième du M7** (`claude/devcpp-route`, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-dev-c-le-2026-12-03) ; la suite que donnait la
  note du parcours de SumatraPDF). Ctrl+F9 ne construisait rien : `mingw32-make` passe chaque commande par un
  `%TEMP%\makN.tmp.bat`, et Mm refusait sa section d'image avec STATUS_INVALID_IMAGE_FORMAT, alors que `kernel32` ne
  donne un `.bat` à « cmd /c » que sur STATUS_INVALID_IMAGE_NOT_MZ (« Failed to create section: c000007b »,
  ERROR_BAD_EXE_FORMAT ; mesuré par une trace temporaire, jamais commitée, des sections refusées). Mm rend maintenant
  NOT_MZ pour un fichier plus court qu'un en-tête DOS ou sans « MZ », comme l'attend l'apitest `NtMapViewOfSection`
  de ReactOS ; un « MZ » sans PE reste INVALID_IMAGE_FORMAT. Test hôte
  `a_file_that_is_not_mz_is_an_invalid_image_not_mz` et scénario `batch-file` (`tests/native/batch1.c`, AMD et
  Intel), vérifiés par mutation (sans la correction : le test hôte échoue, le scénario échoue avec l'erreur 193). Le
  parcours, au clavier de QEMU : `devcpp.exe -c C:\APPS C:\APPS\route.dev` (une configuration où le premier démarrage
  est fait : ni « Beta version Notice » ni assistant), Ctrl+F9 (gcc 3.4.2 sous Mino, `route.exe`), Entrée sur le
  « &Close » de « Compile Progress », Ctrl+F10 : le programme écrit `RUN.TXT`, que le banc relit (« built by gcc
  3.4.2, 6 * 7 = 42 »). Scénario `app-devcpp` : plancher relevé au parcours entier, AMD et Intel. Neuf parcours sur
  dix ; reste OpenOffice. **Contourné, à diagnostiquer** : la création du cache de la complétion du code par
  l'assistant du premier démarrage (pas finie en 550 s sous QEMU ; le parcours l'évite par sa configuration). **Pas
  encore** : la fin de Dev-C++ après WM_CLOSE au premier lancement du banc reste variable (0, ou encore vivant 15 s
  après) ; NtGdiGetTransform, NtUserAlterWindowStyle. **Suite** : le parcours d'OpenOffice (Writer), ou les messages
  à pointeur vers un autre processus (WM_GETTEXT).
- **`app-npp-interactive` vérifie la page de progression au lieu d'un pixel qui ne devait pas passer**
  (`claude/npp-interactive-checks`, M7,
  [`compat/applications.md`](compat/applications.md#la-page-de-progression-des-nsis-le-2026-11-21) ; tâche de
  diagnostic demandée le 2026-12-03 par la session qui suivait les échecs de `main`). Pas une régression :
  son `screen = 0 0 000000` était un repère de diagnostic (« never match yet »), et ses clics de souris visaient le
  wizard à (0, 0), que NSIS centre depuis `24faa307` (SPI_GETWORKAREA) : (0, 0) est le bureau, 5A7EDC, et le banc
  mène seul le wizard par ses réponses. Plus de clics ; le scénario attend `[appbench]    control: Installing` et
  vérifie l'en-tête, son image, le titre et la face de la page. Pas le remplissage de la barre : l'extraction est
  lente sous QEMU et le banc termine l'installateur une vingtaine de secondes après la page. Vérifié : lint ; trois
  runs, le premier avec le pixel de la barre (échoué), les deux suivants sans (passés : la barre remplie à x = 440
  dans l'un, vide dans l'autre). **Suite** : le défaut autour de la page (l'image et le fond blanc de la page
  d'accueil restent à gauche et à droite sous l'en-tête), pas encore vérifié par le scénario.
- **L'ESP du plan suit les fichiers de boot du média : `installer-finish` repasse** (`claude/installer-esp-boot-files`,
  M7, [`compat/io-install.md`](compat/io-install.md#lesp-suit-les-fichiers-de-boot-2026-12-03) ; tâche de
  diagnostic demandée le 2026-12-03 par la session qui suivait les échecs de `main`). `[setup] copy failed: c0000185`
  n'était pas l'hôte (6,5 Gio libres, la panne se reproduisait seule) : l'ESP fixe de 56 Mio ne tenait plus les
  fichiers de boot du média, dont le ramdisk a grandi (117 507 clusters pour 112 892), et le volume plein rendait
  `STATUS_DISK_FULL`, changé en erreur d'E/S. Le plan guidé mesure maintenant ces fichiers
  (`io_manager::install::boot_clusters`, `boot_need`) et prend la plus petite ESP qui les tient, d'au moins 56 Mio
  (`esp_sectors_for`) ; le système a le reste ; un volume cible plein rend `STATUS_DISK_FULL`
  (`PrepareError::DiskFull`). Deux tests hôte, qui échouent avec l'ESP fixe ; `installer-finish` et `installed-boot`
  n'attendent plus de LBA fixe, `verify_setup_target` accepte une ESP de Mio entiers d'au moins 56 Mio.
  `installer-finish`, `installed-boot`, `installer-prepare` et `installer-ui` passent sur AMD et Intel.
  **Suite** : le plan ne vérifie pas encore la place de l'arbre système (environ 8 Mio de croissance avant que la
  cible de 128 Mio des scénarios ne déborde).
- **Le parcours de SumatraPDF : le huitième du M7** (`claude/sumatrapdf-route2`, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-sumatrapdf-le-2026-12-03) ; demandé le 2026-12-02
  par la session de la comparaison sous ReactOS, PR 204). L'installeur ne créait pas `C:\Program Files`, que le
  registre nommait sans que personne le crée (Inno Setup, MSI et NSIS le créent eux-mêmes) : il rendait 0 sans rien
  installer. `minoinit` le crée maintenant, avec `Common Files`, d'après `ProgramFilesDir` et `CommonFilesDir`, avant
  les profils, comme InitializeProgramFilesDir de `syssetup` (pas le constructeur du disque : le répertoire vient de
  l'installation, et le registre reste le seul à le nommer). Scénario `program-files` (`tests/native/progdir1.c` :
  `%ProgramFiles%` et `%CommonProgramFiles%` sont des répertoires, un répertoire s'y crée), vérifié par mutation
  (sans l'étape : erreurs 2 et 3). Le parcours, par la fenêtre, au clavier de QEMU : `ROUTE.PDF` (trois pages,
  `apps::route_pdf`) ouvert par sa ligne de commande, « / 3 » dans la barre d'outils (`child / 3`), `n`, `+` deux
  fois, Ctrl+Y dont la boîte « Zoom factor » paraît une fois les touches traitées, Échap, WM_CLOSE ; le banc relit ses
  réglages (`%APPDATA%\SumatraPDF\SumatraPDF-settings.txt`, dont il saute maintenant la marque UTF-8) :
  `PageNo = 2`, `Zoom = 75`. Scénario `app-sumatrapdf` : plancher relevé au parcours entier, AMD et Intel. Huit
  parcours sur dix ; restent Dev-C++ et OpenOffice. **Pas encore** : WM_GETTEXT envoyé à la fenêtre d'un autre
  processus (`win32k::sent` refuse un message à pointeur vers un autre processus) ; la case de la page, un Edit, ne
  se lit pas autrement. **Suite** : le parcours de Dev-C++ (ouvrir un projet, le compiler, lancer le programme), ou
  les messages à pointeur vers un autre processus (WM_GETTEXT d'abord).
- **Le `WND` écrit avant le crochet WH_CBT : plus d'assertion de `user32` à l'ouverture d'un menu de WinMerge**
  (`claude/cbt-wnd-early`, sur `claude/distracted-mclean-64339c` (PR 203), M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-winmerge-le-2026-12-02),
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md#étape-49--les-items-de-menu-dessinés-par-leur-propriétaire-wm_measureitem-wm_drawitem)
  ; tâche de diagnostic demandée le 2026-12-02 par la session des menus de WinMerge). Mesuré avant de corriger par
  une trace temporaire (jamais commitée) du `WND` lu dans le tas du bureau à chaque appel de WH_CBT : « Assertion
  failed: Ptr != NULL » (`user_x.h:20`) et « Outside Access and Denied! » (`class.c:1145`) paraissent pendant le
  crochet HCBT_CREATEWND de WinMerge pour la fenêtre #32768 du menu, dont le `WND` était à zéro (handle,
  `head.pti`, `pcls`, `PropListHead`). `window::create_window` n'écrivait le `WND` qu'à la première mise à jour (le
  nom, le menu de la classe, la place après le crochet) : toute fenêtre sans nom arrivait au crochet à zéro (325
  appels dans le parcours, presque tous ainsi). La ligne 20 est DesktopPtrToUser du `pcls` nul (GetClassLong…), pas
  IntGetProp (qui s'arrêterait à la ligne 6) comme le supposait la note d'avant. Le `WND` est maintenant écrit dès
  que la fenêtre est dans la table des handles, comme `create_desktop_window` le faisait déjà. Scénario
  `cbt-hook-wnd` (`tests/native/cbtwnd1.c`, AMD et Intel : GetWindowLong du style et de la procédure,
  GetClassLong(GCW_ATOM), GetWindowThreadProcessId et GetProp dans le crochet, pour une fenêtre sans nom puis le
  #32768 de TrackPopupMenuEx) ; sans la correction, tout y est nul et `user32` dit les deux messages : il échoue.
  `app-winmerge` interdit maintenant les deux messages. Vérifié : lint, 1 355 tests hôte, `cbt-hook-wnd` (AMD et
  Intel ; AMD sans la correction : il échoue), `cbt-hook`, `hooks`, `menu`, `owner-draw-menu`, `window-menu`,
  `next-menu` (AMD et Intel), `app-winmerge` (AMD, sans aucun des deux messages) ; pas la suite de démarrage
  entière. **Suite** : le parcours de SumatraPDF ou de Dev-C++.
- **Les dix applications du M7 sous ReactOS 0.4.16** (`claude/priceless-wright-7e9c13`, M7,
  [`compat/applications.md`](compat/applications.md#les-dix-applications-sous-reactos-0416-le-2026-12-02) ; demandé
  le 2026-12-02 par la session du parcours de WinMerge, pour séparer les défauts de Mino de ceux du mode utilisateur
  de ReactOS). Une machine VirtualBox installée depuis l'ISO de l'archive que `fetch-userland` avait vérifiée (même
  SHA-256), le même `APPBENCH.EXE` et les mêmes installeurs, les parcours manquants faits à la main. Sous ReactOS,
  les dix s'installent (code 0) et démarrent, et les dix parcours passent, SumatraPDF, Dev-C++ et OpenOffice compris.
  Écarts de Mino : SumatraPDF ne s'installe pas faute de `C:\Program Files` sur le disque des scénarios (vérifié en
  le renommant sous ReactOS : la même erreur 3), `\lang0` dans le RTF d'AbiWord (NtUserCallOneParam 0x28,
  GETKEYBOARDLAYOUT, sans handler), les menus vides de WinMerge (remplis sous ReactOS ; corrigés depuis, PR 203),
  Dev-C++ encore vivant 15 s
  après WM_CLOSE. Confirmés hors de Mino : la copie de MFC 7.1 de WinMerge, le `cmd.exe` de `conutils` qui fige la
  fermeture de PeaZip (deux `cmd` restent sous ReactOS aussi). Défauts de ReactOS seul : Ctrl+B de KeePass après la
  boîte du mot de passe, les repeints et l'assertion d'ATL d'OpenOffice. Version annoncée : Notepad++ lance `gup.exe`
  sous ReactOS (5.2), qui manque GetTickCount64. Docs seules ; les scripts de la machine sont dans les notes de la
  session, pas dans le dépôt. **Suite** : `C:\Program Files` sur le disque des scénarios `app-*`, puis le parcours de
  SumatraPDF ; GETKEYBOARDLAYOUT ; la fin de Dev-C++ après WM_CLOSE.

- **Les menus de WinMerge montrent leurs items : WM_MEASUREITEM et WM_DRAWITEM** (`claude/distracted-mclean-64339c`,
  M7, [`compat/applications.md`](compat/applications.md#le-parcours-de-winmerge-le-2026-12-02),
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md#étape-49--les-items-de-menu-dessinés-par-leur-propriétaire-wm_measureitem-wm_drawitem)
  ; tâche demandée le 2026-12-02 par la session du parcours de WinMerge : « ses menus s'ouvrent vides »). Mesuré avant
  de corriger, par une trace temporaire de la mise en page (jamais commitée) et un scénario temporaire (Alt+M après la
  comparaison, capture de l'écran) : les items des `BCMenu` sont MFT_OWNERDRAW, sans texte, et win32k ne demandait ni
  leur taille ni leur dessin (le menu Merge : 29 × 36, vide). Les messages journalisés autour ne le causaient pas
  (voir plus bas). win32k (`menupopup`) envoie maintenant WM_MEASUREITEM (MENU_CalcItemSize : la hauteur de
  GetDialogBaseUnits proposée, deux caractères de plus en largeur) et WM_DRAWITEM (MENU_DrawMenuItem : un DC de la
  zone cliente avec la police et les couleurs du menu, l'état en ODS_*, `hwndItem` le menu ; la flèche d'un sous-menu
  dessinée ensuite par le noyau) à la propriétaire du menu, retenue avec sa fenêtre #32768 ; `abi::user`
  (MEASUREITEMSTRUCT, DRAWITEMSTRUCT, ODT, ODA, ODS) ; la police des menus créée au démarrage
  (`gdi::fontobj::init_menu_font`, `menu_font`) et `dialog_base_height`. Scénario `owner-draw-menu`
  (`tests/native/odmenu1.c`, AMD et Intel) ; mutations : sans WM_MEASUREITEM, menu de 12 × 48, et sans WM_DRAWITEM,
  rien de peint : il échoue. Quatre tests hôte. Le menu Merge de WinMerge s'ouvre à 266 × 221 avec ses quinze items,
  leurs icônes, leurs textes et leurs raccourcis ; le parcours d'`app-winmerge` choisit sa différence par lui (Alt+M,
  Entrée : Next Difference) au lieu d'Alt+↓. Vérifié : lint, 1 355 tests hôte, `owner-draw-menu` (AMD, Intel),
  `app-winmerge` (AMD, 116 s), et `menu`, `window-menu`, `next-menu`, `close-button`, `keyboard-move`, `hooks`,
  `destroy`, `text`, `gui`, `notepad`, `notepad-clipboard`, `foreground-minimized` (AMD, Intel) ; pas la suite de
  démarrage entière. **Pas encore** : à Alt+M, l'assertion de `user32` (`user_x.h:20`, IntGetProp) et « Outside Access
  and Denied! » (`class.c:1145`, GetWindowLongPtr) ; hypothèse : le crochet WH_CBT de MFC voit la fenêtre #32768 avant
  que son `WND` soit écrit dans le tas du bureau (`window::create_window` ne l'écrit qu'à sa première mise à jour, et
  le #32768 n'a ni nom ni menu de classe). Aussi : les items dessinés par leur propriétaire dans une barre de menus,
  ODA_SELECT (tout le menu est repeint) ; NtGdiGetDCforBitmap et GetObject d'un pinceau, vus à la comparaison.
  **Suite** : le diagnostic de cette assertion, ou le parcours de SumatraPDF ou de Dev-C++.

- **WinMerge : la copie depuis `0x04609250` vient de MFC 7.1, pas de Mino** (`claude/winmerge-unmapped`, sur main,
  M7, [`compat/applications.md`](compat/applications.md#le-parcours-de-winmerge-le-2026-12-02) ; tâche de
  diagnostic demandée le 2026-12-02 par la session du parcours de WinMerge). Une trace temporaire (VAD et pile de
  WinMergeU.exe à la faute, ses vues et allocations), jamais commitée, et les ressources du WinMergeU.exe installé
  (lu sur le disque du run) le montrent. Les dix fautes du `memcpy` de `ntdll` sont les échecs de StretchDIBits de
  `gdi32` (`0x7c37939f`), qui copie les bits sous SEH. `MFC71U.DLL` (`0x7c25e247`) charge le bitmap de la barre
  d'outils, la ressource 100 (304×15, 24 bits, sans table de couleurs, en `0x00609228`), pour la barre du cadre
  principal et pour chaque `BCMenu`. Il passe ses bits avec `0x04000000` de trop : une table de 2^24 couleurs. La
  ressource est trouvée à la bonne adresse, rien n'est projeté là, et le décalage ne dépend que du fichier. Pas
  d'effet visible : WinMerge remplace les images de sa barre par ses propres listes d'images, dont les icônes
  s'affichent. Rien à corriger dans Mino ; docs seules. Vu en passant, non diagnostiqué : les menus de WinMerge
  (`BCMenu`, dessinés par leur propriétaire) s'ouvrent vides (NtGdiGetDCforBitmap sans handler, GetObject d'un
  pinceau, d'un stylo, d'une région ou d'un DC pas encore, puis une assertion de `user32`, `user_x.h:20`).
  **Suite** : ces menus vides, ou le parcours de SumatraPDF ou de Dev-C++.

- **Le parcours de WinMerge : le septième du M7** (`claude/winmerge-route2`, sur main, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-winmerge-le-2026-12-02) ; demandé le 2026-12-02 :
  « WinMerge route »). Par ses fenêtres, au clavier de QEMU : ses deux fichiers sur sa ligne de commande, la
  comparaison dans une fille MDI « ROUTE-L.TXT - ROUTE-R.TXT » (l'étape `child TEXT` du banc, nouvelle :
  `find_child_window` d'`appbench.c`), Alt+↓ puis Alt+→ fusionnent la différence, « The selected files are
  identical. » fermée par Entrée (`new-window WinMerge`), Ctrl+S, puis Ctrl+A et Ctrl+C ; le banc relit
  `ROUTE-R.TXT` : « the line the merge copies », la ligne de gauche. Deux défauts mesurés puis corrigés, chacun avec
  son test vérifié par mutation : FileInternalInformation (Io : `Node::index_number`, premier cluster fois la
  taille d'un cluster comme vfatfs, 0 pour un tube ; le `fstat` du runtime C la demande par
  GetFileInformationByHandle : sans elle, « An error occurred while comparing the files » ; test hôte, scénario
  `file-index`, `tests/native/finfo1.c`) ; `DC_DIBSECTION` dit seulement d'une DIB section (win32k :
  `Surface::is_dib_section`, `Pixels::Section::dib` ; un bitmap du noyau, dans une section aussi, le disait :
  CreateCompatibleBitmap de `gdi32` rendait NULL dans un DC qui le tient, et le volet de position de WinMerge
  assombrissait un bitmap nul de taille quelconque, 0xC0000005 dans son WM_PAINT ; une étape du scénario `bitmap`).
  Scénario `app-winmerge` : plancher relevé au parcours entier (87 s). Sept parcours sur dix ; restent SumatraPDF,
  Dev-C++, OpenOffice. Vérifié : lint, 1 351 tests hôte, `file-index` et `bitmap` (AMD, Intel), la suite de
  démarrage (219 runs passent) sauf `installer-finish` (« copy failed: c0000185 », AMD et Intel) et
  `app-npp-interactive` (pixel (0, 0)), qui échouent de même sur main `28e633fd` ; `ntfs-readonly` sauté (pas de
  `mkntfs`). Le disque D: de l'hôte, plein à mi-suite, donnait aussi des c0000185 et un STOP 0x1E aux scénarios
  d'installation : relancés après nettoyage, ils passent. La copie de 0x3570 octets depuis `0x04609250`, non
  projeté, est diagnostiquée depuis (l'entrée ci-dessus : MFC 7.1). **Pas encore** : NtGdiGetTransform,
  NtUserQueryInputContext, NtUserCallOneParam 0x31, SystemParametersInfo 0x26 ; le nom illisible de sa DLL de langue. **Suite** : le parcours de SumatraPDF (ouvrir
  un PDF fourni, page suivante, zoom) ou de Dev-C++ (ouvrir un projet, le compiler, lancer le programme).

- **Le parcours d'AbiWord : le sixième du M7** (`claude/abiword-route`, sur main, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-dabiword-le-2026-11-27) ; demandé le 2026-11-27 :
  « entame le jalon M7 » — il restait les parcours d'AbiWord, WinMerge, SumatraPDF, Dev-C++ et OpenOffice). Par la
  fenêtre, au clavier de QEMU (`steps` d'`apps::Route`, `run_window_route` du banc, comme Notepad++ et KeePass) :
  une ligne tapée (le titre prend son `*`), tout en gras (Ctrl+A, Ctrl+B), Ctrl+S ouvre « Save File As », le nom
  tapé dans le champ qui a le focus, la liste des types sautée à son entrée `r` (*Rich Text Format*) par Alt+T `r`
  — ses crans comptaient .abw, .awt, .doc, HTML : le saut par la lettre évite de compter —, Entrée écrit le fichier
  dans *My Documents* (le dossier par défaut de la boîte, pas `C:\APPS`), rouvert par sa ligne de commande, son
  texte revient au presse-papiers : « the quick brown fox jumps », la ligne tapée, relue du `.rtf`. AbiWord ne se
  ferme pas sur WM_CLOSE en 15 s (comme KeePass) : le banc le termine. Scénario `app-abiword` (plancher relevé au
  parcours entier). Six parcours sur dix ; restent WinMerge, SumatraPDF, Dev-C++, OpenOffice. **Suite** : le
  parcours de WinMerge (comparer deux fichiers, fusionner — il a une ligne de commande pour les deux fichiers), ou
  celui de SumatraPDF (ouvrir un PDF fourni, page suivante, zoom).

- **Les sections d'image paginées, leur fichier tenu** (`claude/image-read`, sur `main` ; M8, avant l'étape 3 du
  spike « ICD XP » ; [ADR-024](03-decisions.md#adr-024--sections-de-fichiers--les-pages-lues-à-la-faute-partagées-par-le-segment-du-fichier--le-fichier-dune-image-tenu)
  précisée, encore proposée). NtCreateSection(`SEC_IMAGE`) lisait l'image d'un seul bloc dans le tas du noyau
  (`io::File::image_contents`) : l'ICD Mesa (50 Mio) faisait un STOP avec 256 Mio. Une section d'image ne lit plus
  que ses 64 premiers Kio (`File::image_head`, `ImageLayout::parse_head`) ; une page de l'image se remplit à sa
  faute des pages du fichier qu'elle demande (`ImageLayout::file_pages`), lues dans le segment du fichier
  (`Source::PagedImage`, `Section::create_paged_image` ; partagé avec ses sections de données), verrou de la VAD
  relâché comme pour les données. Comme MmFlushImageSection de NT, tant qu'une section d'image vit, son fichier ne
  s'ouvre pas pour être écrit (`STATUS_SHARING_VIOLATION`, nouveau dans `abi`) et ne s'efface pas
  (`STATUS_CANNOT_DELETE`) : `io::section_cache::ImageHold`, que la section garde ; `ImageLayout::extent` et le cache
  des octets d'image sont retirés. Tests hôte (Mm : une faute ne lit que les pages du fichier qu'il faut, les données
  d'un installeur au-delà ne sont pas lues ; Io : écriture et effacement refusés puis permis). Scénario
  `section-cache` : `SECTION1.EXE` réécrit `C:\SECTION.BIN` en PE de 3 Mio et le projette en image (création en
  ~10 ms, une faute en ~15 ms, la vue entière en ~650 ms ; erreurs 32 et 5 tant qu'elle vit, l'écriture permise
  ensuite). Avec le noyau de `main`, le scénario échoue (création en 498 ms, écriture et effacement permis :
  vérifié). L'ICD essayé avec les crochets d'essai, sans `memory = 1024` : 256 Mio suffisent, le triangle s'affiche.
  Suite de démarrage (2026-11-25) : tout passe sauf `installer-finish` (« copy failed: c0000185 ») et
  `app-npp-interactive` (pixel (0, 0)), qui échouent aussi sur la base `b397ebfe`. Vu une fois : `app-openoffice`
  figé après « verifying installer: 96% » (le journal s'arrête à 600 s, ni `hang.txt` ni relevé) ; relancé, il
  passe comme sur la base (1583 s contre 1635 s). Tâche de diagnostic s'il revient. Vu aussi une fois : le STOP de
  l'autotest LPC sur Intel (« replied once ») dans `installed-persistence`, une course préexistante de
  `lpc::conversation::reply` : le serveur trouve le waiter, relâche `WAITERS`, le client réveillé par la première
  réponse le préempte, remet son état à `Reply(None)` et part ; la seconde réponse « réussit ». À corriger à part
  (un état « répondu » que `request_wait_reply` laisse au lieu de `Reply(None)`, et un test hôte). Corrigé depuis
  (`Waiting::Done`, `claude/lpc-reply-race` : « Une course de Lpc », en tête de ces notes).
- **Le relevé des threads, pour le blocage d'Intel** (`claude/intel-hang`, sur la PR 193 ; demandé le 2026-11-24 :
  diagnostiquer le blocage vu une fois sous Intel dans `display-desktop`, après la commande de la boîte Exécuter).
  Le blocage ne s'est pas reproduit : 18 runs Intel de plus, dont 10 avec 8 cœurs de l'hôte occupés, tous réussis
  (1 blocage sur 19 runs en tout). Les deux journaux, figé et réussi, sont identiques jusqu'à la FIXME
  d'`UrlIsW` (`shlwapi`, URLIS_APPLIABLE), appelée par ShellExecCmdLine (`shlexec.cpp`) ; ensuite viennent
  SearchPathW, GetBinaryTypeW (Io, sections) et les crochets de ShellExecute, avant la FIXME « flags ignored »
  qui n'est jamais venue. Le journal seul ne dit pas si tout est figé ou si un thread d'`explorer` attend.
  Fait, pour que la prochaine fois le dise : **le relevé des threads** (`ke::report`) : un NMI (`hal::idt`, qui
  ne fait que compter ; `take_nmi_request`) le demande, le balance set manager le fait à son passage suivant.
  Une ligne par thread de Ke : état, priorité, propriétaire (PID, TID, image : `ps::ethread::describe_owner`),
  objets attendus (type, adresse, état, propriétaire d'un mutant), le service système en cours d'après la trame
  de trap (EAX d'une entrée par `int 2Eh` ou SYSENTER), et la pile noyau symbolisée depuis le contexte de sa
  dernière commutation (`hal::bugcheck::kernel_backtrace`, `read_mapped_word` : lue par les tables de pages,
  sans faute possible) ; copié sous le verrou dispatcher, sans allocation (`sched::record`). XP s'arrête sur
  NMI_HARDWARE_FAILURE : sous une machine virtuelle, le NMI vient de son moniteur. **`xtask`** : un run qui
  expire relève les registres (`hang.txt` : cinq échantillons, les instructions et la pile) puis envoie un NMI,
  dont le relevé finit le journal série ; `nmi` dans `keys`. Scénario `thread-report` (`KEYS1.EXE` dans
  GetMessage quand le NMI vient : sa ligne, NtUserGetMessage, `win32k::queue::get` dans sa pile, puis il va au
  bout). Tests hôte : `ke::report` (les lignes), `xtask::screen` (les réponses du moniteur). **Suite** : le
  blocage d'Intel, quand un run le refera — `hang.txt` et le relevé diront où.
- **Les scénarios `keyboard` et `display-desktop` réparés** (`claude/boot-scenarios`, sur `main` ; ils
  échouaient sur `main` aussi, vus par la suite de démarrage de la PR 191). Rien à corriger dans le noyau.
  `keyboard` figeait le PID de `KEYS1.EXE` à 28 : la table des CID redonne d'abord le dernier ID libéré
  (`ps::cid`), et le thread initial de `csrss` se termine après avoir lancé ses threads serveurs (`csrss.c` de
  ReactOS : « CSRSRV keeps us going ») : le programme reçoit son CID, 8. Le marqueur ne garde que le nom et le
  code de fin. `display-desktop` attendait la ligne TRACE du listage du bureau (`Desktop\*.*`), que le filtre de
  débogage n'imprime plus depuis la PR 155 (seul le niveau ERROR passe) : il prend la ligne de ReadDirectoryChangesW,
  comme `logon` et `folder-view`. Vérifié : lint, les tests de `xtask`, `keyboard` (AMD, Intel),
  `display-desktop` (AMD ; Intel au second run). Au premier run sous Intel, le journal s'arrête net après la commande
  de la boîte Exécuter (`UrlApplySchemeW` de `shlwapi`, « stub ») : `control.exe` ne part pas, plus une ligne jusqu'au
  délai. Sous AMD, la ligne suivante est ShellExecute (`shlexec.cpp`, « flags ignored »). **Suite** : ce blocage
  d'Intel, une fois sur deux runs, à diagnostiquer (l'état des threads d'`explorer` à ce moment).
- **Les polygones : les traînées d'OpenOffice** (`claude/polygons`, sur `main`, M7, GDI,
  [`compat/applications.md`](compat/applications.md#les-polygones--les-traînées-dopenoffice-le-2026-11-24) ; demandé le
  2026-11-24 : déplacer une fenêtre d'OpenOffice laisse des traînées, un menu fermé reste à l'écran). VCL peint ses
  fonds et ses dégradés par Polygon avec NULL_PEN : NtGdiPolyPolyDraw n'avait pas de handler et GetStockObject ne
  donnait aucun stylo, rien n'était peint. Fait : NtGdiPolyPolyDraw (`win32k::gdi::shape` : Polygon, PolyPolygon,
  Polyline, PolylineTo, PolyBezier, PolyBezierTo, CreatePolyPolygonRgn ; `win32k::gdi::polyfill` : lignes de
  balayage, règle des centres, ALTERNATE et WINDING, Bézier en segments) ; les stylos de stock (`pen::STOCK_PENS`,
  BLACK_PEN dans un DC neuf) ; le stylo des attributs du DC (`dc::line_pen`, DC_vUpdateLineBrush : `gdi32` le
  choisit sans appeler le noyau, et LineTo traçait toujours en noir) ; le mode de mélange (`dc::draw_modes`, R2_NOT) ;
  LineTo et Rectangle comme ReactOS (sans le dernier pixel, le stylo nul) ; la couleur d'un trait dans l'ordre
  d'octets de la surface (un stylo rouge traçait en bleu) ; NtGdiSetPixel. Scénario `polygons`
  (`tests/native/poly1.c`). Le DC propre (CS_OWNDC) n'y était pour rien ; deux Échap pour quitter le menu de la
  fenêtre ouvert au clavier, c'est XP (MENU_KeyEscape). **Pas encore** : ExtCreateRegion (VCL se replie sur
  CombineRgn), les chemins (BeginPath, PathToRegion), les ellipses, SetDIBitsToDevice, le DC propre d'une fenêtre.
  Vérifié : lint, 1 300 tests hôte, `polygons` (AMD, Intel ; avec le noyau de `main`, il échoue), la suite de
  démarrage (190 réussis sur 196 : `app-peazip` a fini sur le STOP du test du TPR, l'hôte chargé, puis passe seul ;
  `app-npp-interactive` ne vérifie pas encore son écran ; `keyboard` et `display-desktop` échouent aussi avec le
  noyau de `main` : `winlogon` reçoit le PID 8 au lieu de 28, et le marqueur `Desktop\*.*` ne paraît plus), la
  machine VirtualBox (le dégradé du centre de démarrage, plus de reste du menu de la fenêtre ni de traînées après
  un déplacement au clavier). **Suite** : les deux scénarios cassés sur `main`.
- **La barre des tâches : les crochets du shell, les fenêtres réduites, SwitchToThisWindow** (`claude/shell-hooks`,
  M6/M7, [`compat/m6-fenetres.md`](compat/m6-fenetres.md) étape 48 ; demandé le 2026-11-24, dans la machine
  VirtualBox). La barre d'`explorer` n'avait aucun bouton et une fenêtre réduite « disparaissait » (sous la barre, en
  bas à gauche). Comme ReactOS : RegisterShellHookWindow et DeregisterShellHookWindow (NtUserCallHwnd 0x48, 0x45),
  SetTaskmanWindow et SetProgmanWindow (NtUserCallHwndOpt 0x4B, 0x4A ; NtUserGetThreadState 0x14, 0x13), le message
  « SHELLHOOK » posté aux fenêtres inscrites quand une fenêtre de premier niveau est montrée, cachée, détruite,
  renommée ou activée (`win32k::shellhook`) ; SPI_GET/SETMINIMIZEDMETRICS (`explorer` demande `ARW_HIDE` : réduite,
  la fenêtre sort de l'écran) ; SwitchToThisWindow (NtUserCallTwoParam 0x63 : un clic sur le bouton la rétablit) ;
  ShowWindowAsync d'une fenêtre d'un autre thread (WM_ASYNC_SHOWWINDOW, traité par win32k dans son thread : un clic
  sur le bouton de la fenêtre active la réduit).
  Scénario `shell-hooks` (`tests/native/shellhk1.c`, AMD et Intel). Vérifié : lint, tests hôte, `shell-hooks`,
  `minmax`, `window-menu`, `hotkey`, `async-activate` (AMD, Intel), `logon`, `folder-view` ; dans la machine, le bouton
  d'une fenêtre de dossier, la réduction et le rétablissement par le bouton, dans les deux sens. **Suite** : les
  traînées en déplaçant une
  fenêtre d'OpenOffice (le DC propre de ses fenêtres, CS_OWNDC, pas encore : un DC du cache à la place) ; WH_SHELL.
- **Une session sans fuite de pool : le second critère du M7** (`claude/pool-measure`, sur la PR 186, la pile d'un
  thread fini ; [`compat/m6-logon.md`](compat/m6-logon.md#une-session-sans-fuite-de-pool-m7-le-2026-11-24) ; demandé
  le 2026-11-23). NtQuerySystemInformation(SystemPoolTagInformation, 22) : ce que chaque étiquette tient dans les
  pools (`mm::pool::Pool::tag_records`, les totaux alloués et rendus ; `mm::pool::merged_tags`). Scénario
  `session-work` (`tests/native/work1.c`) : quatre tours de travail (un fichier, `cmd /c copy`, le Bloc-notes),
  les pools lus quand ils ne bougent plus, au plus 256 octets de plus du tour 2 au tour 4, puis l'arrêt. Corrigé :
  la sonde de `smss` (`interactive`) ne garde plus que ses propres enfants (elle gardait chaque processus de la
  session, avec son jeton) ; la vue de la section d'un client chez `csrss` est défaite avec le port du serveur
  (`lpc::Port::set_view_release`). Résultat : 0 octet du tour 2 au tour 4, AMD et Intel. **Le second critère du M7
  est coché.** Vu, comme ReactOS : un handle de bureau laissé chez `csrss` par console (NtUserCloseDesktop refuse le
  bureau du thread qui le ferme).
- **La pile d'un thread fini** (`claude/thread-stack`, sur la PR 184, M7, Ps ;
  [`compat/m6-logon.md`](compat/m6-logon.md#la-pile-dun-thread-fini-m7-le-2026-11-24) ; trouvé en mesurant le pool
  d'une session). PspExitThread rend la pile d'un thread qui l'a demandé (`FreeStackOnTermination` du TEB : ExitThread,
  RtlExitUserThread), de `DeallocationStack`, avant le TEB (`ps::ethread::delete_teb`). Chaque thread fini d'un
  processus qui dure laissait sa réservation, ses pages et un nœud de VAD (le thread d'entrée de chaque console chez
  `csrss`). Scénario `thread-stack` (`tests/native/thrstk1.c`, AMD et Intel ; sans le correctif, il échoue).
- **SPI_GETWORKAREA et SPI_SETWORKAREA : OpenOffice ouvre son Start Center** (`claude/spi-work-area`, M7,
  [`compat/applications.md`](compat/applications.md#spi_getworkarea-openoffice-ouvrait-ses-fenêtres-hors-de-lécran-le-2026-11-23) ;
  demandé le 2026-11-23, après les PR 181 et 182). Dans l'image VirtualBox, OpenOffice s'installe mais ne montre
  rien, et chaque lancement reste vivant. Une trace temporaire de `soffice.bin` (noyau remplacé dans la partition EFI
  du disque de la machine, jamais commitée) : SPI_GETWORKAREA (0x30) rendait FALSE, VCL centrait l'écran d'accueil
  et l'assistant du premier démarrage dans un RECT non initialisé (x = 0x4E4F43C0) ; l'assistant attendait hors de
  l'écran, et le lancement suivant attendait sa réponse par le tube d'OpenOffice. Fait comme ReactOS (SpiGet du
  `rcWork` du moniteur principal) : `sys::user::nt_user_system_parameters_info`, `abi::user::SPI_GETWORKAREA`. Seul,
  il faisait disparaître la barre des tâches (`logon` échouait) : le bureau du shell prenait tout l'écran, et le
  détecteur d'applications en plein écran d'`explorer` passait la barre au fond de l'ordre Z. SPI_SETWORKAREA
  (`win32k::monitor::set_work_area`, comme SpiSet) : la barre y réserve sa place ; avec SPIF_SENDCHANGE,
  WM_SETTINGCHANGE aux fenêtres de premier niveau (`win32k::sent::broadcast`, 100 ms chacune, `lParam` nul ; le
  bureau s'y redimensionne après un changement de résolution). Scénario `work-area` (`tests/native/workarea1.c`, AMD
  et Intel) : sans le correctif, FALSE et le RECT intact ; sans l'envoi, la fenêtre d'un autre thread ne reçoit rien.
  `folder-view` suit la zone de travail (la barre d'état remonte), `display-desktop` attend la ligne de
  ReadDirectoryChangesW (il expirait sur main depuis la PR 155). Dans la machine (noyau des PR 181, 182 et de cette
  branche), l'assistant puis le Start Center d'OpenOffice s'ouvrent, la barre des tâches visible. Vérifié : lint,
  tests hôte, `work-area`, `display-desktop`, `display-mode`, `display-panel`, `logon`, `folder-view`. **Dettes** :
  le `lParam` de WM_SETTINGCHANGE est nul (ReactOS passe « Control Panel\Desktop »). **Suite** : le bouton
  d'OpenOffice dans la barre des tâches ; RpcSs, que `services.exe` ne démarre pas (FSCTL_PIPE_TRANSCEIVE manque) ; le
  parcours d'OpenOffice (Writer).
- **La fin de session et l'arrêt** (`claude/session-shutdown`, sur la PR 183, M7, second critère ;
  [`compat/m6-logon.md`](compat/m6-logon.md#la-fin-de-session-et-larrêt-m7-le-2026-11-23) ; demandé le 2026-11-23).
  Un programme de la session arrête le système par ExitWindowsEx. NtUserSetInformationThread a les classes de
  `csrss` pour la fin d'une session : `UserThreadUseActiveDesktop`, `UserThreadRestoreDesktop`,
  `UserThreadInitiateShutdown` et `UserThreadEndShutdown`. Elles passent par `win32k::shutdown` : la décision
  d'UserInitiateShutdown et WM_LOGONNOTIFY à la fenêtre SAS de `winlogon`. Le bureau d'entrée passe par
  `ob::HandleTable::find_object`. `ntmarta.dll` est sur le disque (le thread de fin de session de `winlogon`).
  WM_CLIENTSHUTDOWN devient WM_QUERYENDSESSION, puis WM_ENDSESSION dans DefWindowProc
  (`defwnd::end_session_messages`). Scénario `session-shutdown` (`tests/native/shutdn1.c`, AMD et Intel) : jusqu'à
  NtShutdownSystem(power off). **Suite** pour le critère : du travail dans la session (une application, un fichier
  enregistré) et la mesure du pool (avant et après, à l'arrêt), sans fuite.
- **Les droits des comptes** (`claude/account-privileges`, sur la PR 180, M7, second critère ;
  [`compat/m6-logon.md`](compat/m6-logon.md#les-droits-des-comptes-m7-le-2026-11-23) ; demandé le 2026-11-23 : une
  session qui s'arrête). Le jeton d'`Administrator` n'avait aucun privilège, donc pas `SeShutdownPrivilege`
  qu'ExitWindowsEx demande : la base de la LSA n'avait aucun compte, que `syssetup` crée à l'installation
  (InstallPrivileges). `minoinit` donne maintenant les droits de `[Privilege Rights]` de `defltwk.inf` (sur le disque
  dans `WINDOWS\INF`) par LsaAddAccountRights : 51 droits, 20 privilèges pour les Administrateurs. Scénario
  `session-privileges` (`tests/native/priv1.c`). **Suite**, mesurée : csrss s'arrête ensuite à
  NtUserSetInformationThread classe 7 (`UserThreadUseActiveDesktop`) ; puis `UserThreadInitiateShutdown`,
  `UserThreadEndShutdown`, WM_LOGONNOTIFY à `winlogon`, la fin des processus de la session, NtShutdownSystem
  (le travail en cours est gardé hors de la branche : `tests/native/shutdn1.c`, scénario `session-shutdown`).
- **Plus de 64 threads : la limite de Ke levée** (`claude/ke-thread-limit`, M7,
  [`compat/applications.md`](compat/applications.md#plus-de-64-threads-les-runtimes-de-visual-c-dopenoffice-le-2026-11-23) ;
  demandé le 2026-11-23, le blocage d'OpenOffice après la PR 181). Dans l'image VirtualBox, `install.exe` (les
  runtimes de Visual C++) ne pouvait mettre un travail en file : « couldn't queue work item for worker thread, error
  was 1450 » (`rpcrt4`, RtlCreateUserThread : `STATUS_INSUFFICIENT_RESOURCES`). Ke n'avait que 64 threads pour tout le
  système, threads noyau compris (`ke::sched::MAX_THREADS` : la table des TID et les 32 files prêtes, des anneaux).
  Comme ReactOS (KxQueueReadyThread : le `WaitListEntry` dans `DispatcherReadyListHead`) : files prêtes chaînées par
  des liens dans chaque thread (`ReadyLink`, sans capacité ; un thread mis deux fois en file arrête le système,
  `delete_thread` refuse un thread encore en file) ; la table des threads grandit hors du verrou dispatcher
  (`register_locked`, `ThreadTable::storage`, `grow` : rien n'est alloué ni libéré sous le verrou). `MAX_THREADS`
  disparaît ; restent 4 096 TEB par processus et 4 096 piles noyau. Scénario `many-threads`
  (`tests/native/manythr1.c`, 200 threads qui attendent un événement) : sans le changement, « thread 41 not created
  (error 1450) » ; avec, 200 créés, en attente, puis finis. Tests hôte : une file de 300 threads, 200 threads prêts de
  même priorité à tour de rôle, une table qui grandit trois fois. Vérifié : lint, 1 292 tests hôte,
  `many-threads`, `ke-events`, `ke-starvation`, `fpu`, `smoke` (AMD, Intel), `bugcheck` (AMD, son seul processeur).
  **Suite** : remesurer OpenOffice (l'image VirtualBox avec la PR 181, ou `app-openoffice`) ; le noyau ne journalise
  ni la fin des threads ni leur nombre vivant.
- **Le répertoire de msi.dll : l'installeur d'OpenOffice** (`claude/installer-location`, sur `main`, M7 ; demandé
  le 2026-11-23 : dans VirtualBox, « This package requires at least the version '2.0' of the Windows Installer. You
  have Windows Installer '0.1244568.1244716' »). Le `setup.exe` d'Apache OpenOffice ne charge `msi.dll` que du
  répertoire que nomme `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\InstallerLocation`
  (`aoo_msi_load`) ; sans la valeur, `aoo_MsiDllGetVersion` rend `HRESULT_FROM_WIN32(GetLastError())`, 0 sans
  erreur en cours, et CheckVersion affiche sa DLLVERSIONINFO jamais remplie (des adresses de la pile). syssetup.inf
  l'écrit à l'installation de ReactOS ([Classes], AddReg de RegistrationPhase2 : `%11%`) ; la clé manquait aux
  ruches du LiveCD. `tools/mkhive/mino.inf` l'écrit (`C:\WINDOWS\system32`). Test hôte
  `the_mino_layer_installs_a_system_that_logs_on` ; scénario `installer-location` (`tests/native/msiver1.c`, en
  session sur le disque de 7-Zip, qui a `msi.dll` : la recherche de `setup.exe`, DllGetVersion rend 4.5.6001), qui
  échoue sans la valeur (vérifié).
- **Les DIB sections de 16 bits** (`claude/surface-16bit`, sur la PR 176, M7, GDI,
  [`compat/applications.md`](compat/applications.md#les-dib-sections-de-16-bits-le-2026-11-23) ; demandé le
  2026-11-23). `surface::Format::Rgb16` (5-5-5 en BI_RGB, les masques de BI_BITFIELDS sinon : `masks_fit_16`,
  `decode_rgb16`, `encode_rgb16`, `pack_rgb16`) ; les formats convertis par un même chemin (`Format::decode`,
  `Format::encode`, aussi pour les bitmaps du noyau) ; le DIBSECTION de GetObject (BI_BITFIELDS hors de 5-5-5, ses
  masques) ; GetDIBits de 16 bits (5-5-5, ou en BI_BITFIELDS les masques de la DIB section de 16 bits, 5-6-5
  sinon). Aucune application du banc ne les demandait encore. Scénario `bitmap-16` (`tests/native/bmp16.c`, AMD et
  Intel ; sans la modification, il échoue à l'étape 1). Vérifié : lint, 1 294 tests hôte, `bitmap-16`, et sans
  régression `bitmap-24`, `bitmap`, `icons`, `cursor`, `notepad-saveas` (AMD et Intel), `folder-view` et
  `app-peazip` (AMD).
  **Pas encore** : CreateBitmap de 16 bits ; en 32 bits, d'autres masques que ceux de BI_RGB.
- **Les revues des bots des PR 173 à 178** (`claude/reviews-173-178`, sur `main` ; demandé le 2026-11-23 ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md)). Six remarques sur les PR 174, 176 et 177 ; rien à
  corriger sur les PR 173, 175 et 178. Corrigé sur la PR 174 (`0179f84`, fusionné dans la PR 176 par `22d4048`) :
  GetDIBits de 1 bit prend l'index de la table rendue (`dibits::encode_lines`, test hôte
  `a_one_bit_dib_takes_the_index_of_its_table`), et les temps du parcours de PeaZip viennent d'un même run. Sans
  suite, comme ReactOS : le DC du parent n'est pas coupé au rectangle de la fenêtre (PR 177). Faux : le test de
  RestoreDC existe, le scénario `save-restore-dc` (PR 176).
- **Les images des boîtes de msiexec** (`claude/msi-picture`, sur `main` ; trouvé le 2026-11-23 en cherchant
  pourquoi la page d'accueil du MSI de 7-Zip restait vide, qui était le DC du parent, PR 177 : ce MSI n'a pas
  d'image, et « Failed to load bitmap "WixUI_Bmp_Dialog" » y reste).
  `msi.dll` charge ses images par OleLoadPicture, et l'`oleaut32` de ReactOS 0.4.16 décode tout, un BMP aussi,
  par WIC (`OLEPictureImpl_LoadWICDecoder`, CLSID_WICImagingFactory et CLSID_WICBmpDecoder) : `windowscodecs.dll`
  doit être enregistré. syssetup.inf l'enregistre (OleControlDlls), `minoinit` non : REGDB_E_CLASSNOTREG.
  `minoinit` l'enregistre maintenant, à sa place dans l'ordre de syssetup.inf. Scénario `ole-picture`
  (`tests/native/olepic1.c`, en session après `minoinit`, avec les bibliothèques d'import d'`ole32` et
  d'`oleaut32`) : un BMP de 24 bits chargé et copié comme le fait `load_picture` ; sans l'enregistrement,
  OleLoadPicture rend 80040154 (vérifié).
- **Les textes de la page d'accueil de msiexec** (`claude/parent-clip-dc`, sur `main` ; demandé le 2026-11-23 :
  l'installation du MSI de 7-Zip va au bout, mais sa première page ne montre que ses boutons). `msi.dll` crée le
  titre et la description en Static transparents, puis le Static de l'image (SS_BITMAP, sans image : le MSI n'en a
  pas), et `dialog_set_tab_order` met l'image au-dessus des textes dans l'ordre Z. La classe Static a
  `CS_PARENTDC` : UserGetDCEx y ajoute `DCX_CLIPSIBLINGS` pour les sœurs du **parent** (la boîte, de premier
  niveau), et DceUpdateVisRgn prend la région visible du parent ; `win32k::dce::visible` coupait la fenêtre
  elle-même par ses sœurs au-dessus d'elle : le DC des textes perdait toute la zone de l'image, et ils ne
  dessinaient rien. Le DC du parent est fait (`dce::visible_of`, `dce::parent_clip_flags`) ; une fenêtre cachée
  n'en voit rien, comme Wine (ReactOS lui donnerait la région du parent). Test hôte
  `the_parent_dc_sees_what_the_parent_sees` ; scénario `msi-dialog-text` (`tests/native/msidlg1.c` : la page
  comme `msi.dll` la bâtit, les pixels des textes relus à l'écran), qui échoue sans le correctif (vérifié). La
  page de progression de l'installeur NSIS de Notepad++ (scénario `app-npp-interactive`) gagne aussi son en-tête
  (« Installing », son sous-titre, son image) et sa ligne de marque, qui manquaient. Les 39 scénarios qui vérifient
  des pixels : 36 runs passent ; `desktop-launch`, `display-desktop` (AMD et Intel) et `app-npp-interactive`
  (diagnostic, qui n'est pas fait pour passer) échouent de la même façon sans le correctif (vérifié le
  2026-11-23 : la liste des processus du gestionnaire des tâches vide ; `explorer` qui n'énumère pas son bureau).
- **L'interface de msiexec ne s'ouvrait pas** (`claude/null-instance-class`, sur `main` ; demandé le 2026-11-23 :
  le MSI de 7-Zip ouvert depuis l'explorateur dans VirtualBox ne montrait rien). `msiexec` (interface complète,
  niveau 5) échouait à chaque boîte (« Failed to create dialog "PrepareDlg" », `dll/win32/msi/dialog.c`) puis
  s'arrêtait : `msi.dll` enregistre sa classe `MsiDialogCloseClass` avec une instance nulle, que `user32` fait celle
  du programme (RegisterClassExWOWW : GetModuleHandleW(NULL)), et crée ses boîtes avec une instance nulle ;
  IntFindClass de ReactOS prend une instance nulle pour toute instance, `win32k::class::ClassLists::find` cherchait
  une classe de l'instance 0 (ERROR_CANNOT_FIND_WND_CLASS). Test hôte
  `a_null_instance_finds_a_private_class_of_any_instance` ; scénario `class-null-instance`
  (`tests/native/nullinst1.c`, AMD et Intel), qui échoue sans le correctif (vérifié). Le banc du M7 ne le voyait
  pas : il installe les MSI sans interface (`/qn`).
- **La fenêtre de PeaZip et sa fermeture** (`claude/peazip-window`, sur la PR 174, M7, le banc,
  [`compat/applications.md`](compat/applications.md#la-fenêtre-de-peazip-et-sa-fermeture-le-2026-11-23) ; demandé le
  2026-11-23). Rien à corriger dans Mino. Le gestionnaire se peint : la capture d'un scénario vient quand tous ses
  marqueurs ont paru, après la fin du parcours. Il ne se ferme pas sur WM_CLOSE parce qu'il attend son second
  `cmd.exe /c rmdir … /s /q`, lancé avec DETACHED_PROCESS sans handles standard : le répertoire déjà effacé, le `cmd`
  de ReactOS écrit son erreur et attend pour toujours une section critique jamais initialisée (`conutils` :
  ConStreamInitEx n'initialise pas le verrou d'un flux au handle nul, CON_STREAM_WRITE2 le prend quand même ;
  0.4.16 et `master`). Mesuré par des traces temporaires (paramètres du processus, appels de `cmd` et de `csrss`) et
  reproduit sans PeaZip (un `cmd` détaché : sans rien à écrire, fini ; avec une erreur, encore là au bout de 20 s ;
  avec un handle d'erreur, fini avec 2). Le banc continue de terminer PeaZip 15 s après WM_CLOSE, maintenant
  documenté ; `show` imprime aussi le style étendu et la partie visible de chaque fenêtre (GetClipBox de son DC de
  fenêtre). Vérifié : `app-peazip` (AMD). **Suite** : le défaut à signaler à ReactOS ; les DIB sections de 16 bits.
- **Les bitmaps de 24 bits** (`claude/surface-24bit`, sur les PR 172 et 173, M7, GDI,
  [`compat/applications.md`](compat/applications.md#les-bitmaps-de-24-bits--peazip-ouvre-son-gestionnaire-le-2026-11-23) ;
  demandé le 2026-11-23 après le diagnostic de PeaZip). `surface::Format::Bgr` (DIB sections et CreateBitmap de 24
  bits, `decode_bgr`, `encode_bgr`), GetDIBits de 24 bits, les DIB sections de 1 bit (indexées). Scénario `bitmap-24`
  (`tests/native/bmp24.c`). PeaZip ouvre son gestionnaire et une archive (son titre la liste : l'étape « opened » du
  parcours) ; la course d'une étape `file` corrigée dans le banc. Vérifié : lint, tests hôte, `bitmap-24` (AMD,
  Intel ; sans la modification, il échoue), `app-peazip` (l'archive ouverte à 21 s du parcours, extraite à 63 s ;
  306 s en tout, AMD), `bitmap`, `icons`, `cursor`, `notepad-saveas`, `folder-view` (AMD). Revue des bots : GetDIBits
  de 1 bit prend l'index de la couleur la plus proche dans la table rendue (`dibits::encode_lines`), comme en 4 et 8
  bits : une DIB section de 1 bit à table inversée (blanc, puis noir) revenait inversée (test hôte
  `a_one_bit_dib_takes_the_index_of_its_table`, qui échoue sans le correctif) ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md). Sur la pile qui a reçu la PR 160, PeaZip figeait tout
  le système au premier RestoreDC de son DC (le verrou repris de la PR 160, corrigé par la PR 173, fusionnée ici).
  **Pas encore** : le gestionnaire
  de PeaZip n'apparaît pas sur l'écran et ne se ferme pas sur WM_CLOSE (mesurés ensuite : l'entrée au-dessus) ; les
  DIB sections de 16 bits.
- **RestoreDC figeait tout le système** (`claude/restore-dc-deadlock`, sur `main` ; demandé le 2026-11-23 :
  Notepad++ « totalement freezé » dans VirtualBox). Toute la machine était arrêtée (l'horloge et le journal série
  aussi), le processeur dans `nt_gdi_restore_dc` sur un `lock cmpxchg` / `pause` (VBoxManage `debugvm
  getregisters`, `stack`, symbolisé par `llvm-symbolizer` sur le noyau de l'image). `Dc::restore_state`
  (`win32k::gdi::dc`, depuis f623515, les revues de la PR 160) lisait le propriétaire du DC dans un `if let` sur
  `self.state.lock()` : le verrou vit jusqu'à la fin du bloc, où un second `self.state.lock()` tournait pour
  toujours à DISPATCH_LEVEL (et la mémoire du propriétaire s'y écrivait verrou tenu). Le propriétaire et la
  région visible se lisent maintenant dans leur propre instruction. Scénario `save-restore-dc`
  (`tests/native/savedc1.c`, AMD et Intel : SaveDC et RestoreDC sur un DC de fenêtre et un DC en mémoire), qui
  se fige sans le correctif (vérifié). Aucun test n'appelait SaveDC ni RestoreDC.
- **Les revues des bots des PR 158 et 159** (`claude/reviews-158-159`, sur `main` ; demandé le 2026-11-22 ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md)). Les deux PR étaient fusionnées. Corrigé : SetParent
  ne lie plus une fenêtre ni sous un parent détruits pendant son SW_HIDE, et une chaîne de parents plus longue que la
  limite est refusée (`e0b1b85`, `win32k::winpos::set_parent`, `chain_reaches` ; scénario `set-parent`,
  `tests/native/setpar1.c`) ; une faute qui reprend après avoir lu la page d'un fichier réussit si une autre faute
  l'a projetée entre-temps (`23db3d6`, `mm::fault::pte_allows`, MmIsPagePresent) ; deux sections de données du même
  fichier faites en même temps prennent le même segment (`36611e1`, `io::section_cache::Cache::insert`). Sans suite,
  comme ReactOS : SetParent sous la fenêtre d'un autre bureau ; une lecture courte du fichier complétée de zéros.
  **Pas testé** : la course de deux fautes sur une page (il faudrait une lecture qui bloque au bon moment).
- **Le parcours de PeaZip** (`claude/peazip-route`, sur la PR 171, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-peazip-le-2026-11-23) ; demandé le 2026-11-23).
  L'extraction : `peazip.exe -ext2folder C:\APPS\ROUTE.ZIP` (`zip::stored` écrit l'archive), l'étape `file CHEMIN`
  attend `C:\APPS\ROUTE\ROUTE.TXT` (PeaZip finit avant son 7-Zip), ses deux lignes imprimées. `show` imprime aussi les
  contrôles ; un fichier attendu qui manque fait lister `C:\APPS`. Tests hôte `peazip_has_an_archive_to_extract`,
  `a_stored_archive_reads_back`. Vérifié : lint, tests hôte, `app-peazip` (AMD, 177 s, l'extraction en 14 s ; une
  archive dont un octet est changé le fait échouer). **Pas encore** : l'ouverture dans le gestionnaire de PeaZip, qui
  s'arrête sur la boîte de la LCL « Failed to get raw image description from bitmap » (NtGdiCreateBitmap de 24 bits,
  NtGdiCreateDIBSection de 24 bits refusés : `gdi::surface`) ; la « fenêtre du programme » du plancher était cette
  boîte. **Suite** : les surfaces de 24 bits, près du travail GDI d'une autre session (à convenir).
- **Le parcours de KeePass** (`claude/keepass-route`, sur la PR 170, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-keepass-le-2026-11-22) ; demandé le 2026-11-22).
  Au clavier de QEMU, par étapes : une base (le mot de passe deux fois), une entrée, `ROUTE.KDB` enregistré, fermé ;
  rouvert avec le mot de passe, le nom d'utilisateur copié (Ctrl+B) lu dans le presse-papiers. Le banc a
  `show SECONDES` (pour explorer les fenêtres d'un parcours), `start ARGUMENTS`, `new-window TEXTE`, 24 étapes (il en
  laissait au-delà de 16 sans le dire). Le correctif du noyau qu'il a demandé est la PR 170 (WH_CBT). Tests hôte
  `keepass_has_a_route_through_its_windows`, `the_steps_of_each_route_go_to_the_probe`. Vérifié : lint, tests hôte,
  `app-keepass` (AMD, 146 s, le parcours en 25 s ; un mauvais mot de passe à la réouverture le fait échouer).
  **Suite** : les parcours d'AbiWord et de PeaZip par la même voie ; `show` y trouve les fenêtres.
- **WH_CBT à la création d'une fenêtre** (`claude/cbt-hook`, sur la PR 169, M7, USER,
  [`compat/applications.md`](compat/applications.md#wh_cbt--keepass-nexécutait-pas-son-oninitdialog-le-2026-11-22) ;
  trouvé par le parcours de KeePass, le 2026-11-22). HCBT_CREATEWND appelé dans `win32k::window::create_window`
  (`win32k::hook::create_window`, `HookParam`, `abi::user::CbtCreateWndExtra32` ; NtUserCallNextHookEx lit et réécrit le
  CBT_CREATEWND) : MFC y attache son `CWnd` ; sans lui, KeePass ne faisait jamais son OnInitDialog (ni accélérateurs, ni
  fermeture) ; WinMerge, MFC aussi, finissait sur 0xC0000005 à son lancement : il montre sa fenêtre et se ferme avec
  0. Scénario `cbt-hook` (`tests/native/cbt1.c`). Vérifié : lint, 1 263 tests hôte, `cbt-hook` (AMD, Intel ; il échoue
  si le crochet est appelé pour une autre fenêtre et son résultat ignoré), `hooks` (AMD, Intel), `app-keepass` (titre,
  fermeture avec 2), `app-winmerge` (fenêtre, fermeture avec 0) ; planchers relevés. **Pas encore** : les autres codes
  de HCBT, la fenêtre d'avant que rend le crochet ; les autres scénarios `app-*` non relancés.
- **La langue de l'interface** (`claude/ui-language`, sur la PR 167, M7, Ex,
  [`compat/applications.md`](compat/applications.md#la-langue-de-linterface--notepad-en-néerlandais-le-2026-11-22) ;
  trouvé par le parcours de Notepad++, le 2026-11-22). NtQueryInstallUILanguage et NtQueryDefaultUILanguage
  (`sys::locale`, `ex::locale::install_ui_language`, `parse_ui_language`) : `InstallLanguage` de `Nls\Language`,
  puis `MultiUILanguageId` de `HKCU\Control Panel\Desktop`. Sans eux, GetUserDefaultUILanguage de `kernel32` rendait
  sa pile, et Notepad++ s'installait en néerlandais ou en anglais selon le run. Scénario `ui-language`
  (`tests/native/uilang1.c`). Vérifié : lint, 1 261 tests hôte, `ui-language` (AMD, Intel ; sans les handlers, il
  échoue). Pas encore relancé : les scénarios `app-*` des autres installeurs NSIS.
- **Le parcours de Notepad++** (`claude/notepadpp-route`, sur la PR 168, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-notepad-le-2026-11-22) ; demandé le 2026-11-22).
  Le banc a des parcours par étapes (`steps` d'`apps::Route`, `route-step=`, `run_window_route` d'`appbench.c` :
  `start`, `close`, `window TEXTE`, `no-window TEXTE`, `clipboard`, chaque attente imprime son étiquette, à laquelle
  les `keys` du scénario s'accrochent ; le fichier fait est imprimé ligne à ligne s'il est un texte court).
  Notepad++ (`-nosession` : sinon la session remettait, après le Ctrl+A, la sélection du mot que Ctrl+H avait
  prise) ouvre `ROUTE.TXT`, une ligne tapée, « fox » remplacé par « cat » (Ctrl+H, Alt+A), Ctrl+S ; rouvert, son
  texte copié dans le presse-papiers, que le banc lit. Le correctif du noyau qu'il a demandé est la PR 168 (la langue
  de l'interface : Notepad++ s'installait en néerlandais) ; le parcours en 23 s ; le parcours de la liste est fait.
  Test hôte `notepadpp_has_a_route_through_its_windows`. Vérifié : lint, tests hôte, `app-notepadpp` (AMD, 246 s ;
  deux runs avec `-nosession`, dont la mutation sans Alt+A, qui échoue sur « fox »). Pas relancé : `app-7zip`,
  `app-gimp` (leur ligne du fichier fait est inchangée ; un texte court en a de plus). **Dette** : le
  texte d'une fenêtre d'un autre processus ne se lit pas par WM_GETTEXT (`win32k::sent::unmarshalled`). **Suite** :
  les parcours de KeePass, AbiWord, PeaZip par la même voie.
- **Le parcours de 7-Zip** (`claude/7zip-route`, sur la PR 165, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-de-7-zip-le-2026-11-22) ; demandé le 2026-11-22).
  Par sa ligne de commande : `cmd.exe /c C:\APPS\ROUTE.CMD`, un fichier de commandes que `xtask` écrit avec le texte
  à archiver (`apps::route_text`) : `7z a`, `7z t`, `7z x`, puis `fc /b` ; chaque étape qui échoue a son code (`exit 1` à `exit 4` : le `cmd` de
  ReactOS 0.4.16 ne transmet pas `exit /b N`, un fichier de commandes y rend le code de sa dernière commande).
  Le banc décrit le fichier que fait un parcours, quel qu'il soit (`route-output=`, `apps::Route::output` : taille,
  PNG ou non, premiers octets). Aucun correctif du noyau : code 0 en 2 à 12 s, « FC: no differences encountered »,
  `ROUTE.7Z` de 2 202 octets à la signature de 7z ; le parcours de la liste est fait. Test hôte
  `seven_zip_has_a_route_by_its_command_line`. Vérifié : lint, tests hôte, `app-7zip` (AMD, 73 s) ; par mutation
  (`fc` contre un autre fichier : code 4, le scénario échoue). Pas relancé : `app-gimp` (sa ligne de sortie garde
  « ROUTE.PNG, » et « a PNG 1 », que son plancher attend), Intel (les scénarios `app-*` ne tournent que sur AMD). **Suite** : les parcours de Notepad++, KeePass,
  AbiWord, PeaZip, par la même voie quand ils ont une ligne de commande, sinon par `keys` et la souris de QEMU.
- **Le parcours du GIMP** (`claude/gimp-route`, sur la PR 164, M7,
  [`compat/applications.md`](compat/applications.md#le-parcours-du-gimp-le-2026-11-22) ; demandé le 2026-11-22).
  Le banc a une commande de parcours par application (`route` de `xtask/src/apps.rs` : commande, délai, fichiers mis
  dans `C:\APPS` ; `route=`, `route-seconds=` de `PROBE.TXT` ; `run_route` d'`appbench.c` : sortie et erreurs dans
  `C:\APPS\ROUTE.LOG`, imprimées avec le code de fin et ce qu'est `ROUTE.PNG`). Le GIMP, en Script-Fu par
  `gimp-console` : ouvre `ROUTE.BMP` (noir et blanc, `apps::half_black_bmp`), le floute, exporte `ROUTE.PNG`, le
  rouvre : le pixel de la frontière est gris (142) ; code 0 en 144 s ; le parcours de la liste est fait. L'attente
  du programme ne dépend plus de l'heure : jusqu'à une autre fenêtre que la première (puis 10 s), au plus
  `program_seconds` (900 s pour le GIMP ; scénario de 2 400 s au plus). Test hôte
  `gimp_has_a_route_with_its_image_and_script`. Vérifié : lint, 1 256 tests hôte, `app-gimp` (1 466 s : la fenêtre de l'image
  après 514 s, le parcours en 94 s), `app-keepass` (le délai de 5 s, inchangé). **Suite** : les parcours de 7-Zip, Notepad++,
  KeePass, AbiWord, PeaZip par la même voie quand ils ont un mode en ligne de commande, sinon par `keys` et la souris
  de QEMU.
- **Les revues des bots des PR 161 à 164** (demandé le 2026-11-22 ;
  [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md), une section par PR, chacune sur la branche de sa
  PR, remontées par merge : 161 → 162 → 163 → 164). Onze remarques. Corrigé : le cache des procédures d'appel
  compare le processus et le bureau, SetWindowLong rend l'ancienne procédure dans le jeu de l'appelant (`48460d8`,
  PR 161 ; étapes 5 et 7 de `ansictl1.c`) ; la phrase de l'alias 8.3 dans `compat/applications.md` (PR 162) ;
  ProcessBasePriority décale chaque thread comme KeSetPriorityAndQuantumProcess, saturés compris (`e484a94`, PR 164 ;
  étape 4 de `prio1.c`). Sans suite, comme ReactOS : l'origine du DC d'EnumDisplayMonitors (la borne de `prgnVis`) ;
  une classe enregistrée avec une procédure d'appel de l'autre jeu (ses fenêtres prennent le jeu de la classe ; ce
  que fait XP reste à confirmer). Vérifié : lint, tests hôte, `ansi-controls` (AMD, Intel), `scroll-control`,
  `notepad`, `thread-priority` (AMD, Intel) ; chaque correctif par mutation. **Reste à évaluer** : les remarques des
  bots des PR 158 et 159 (fusionnées), et celles de Vortex sur la PR 160 à `f623515` et `dd65dcd` (sa section ne couvre que
  `9997c91` ; la branche est à une autre session).
- **SetThreadPriority : le GIMP démarre** (`claude/thread-base-priority`, sur la PR 163, M7,
  [`compat/applications.md`](compat/applications.md#setthreadpriority-le-gimp-interroge-ses-greffons-le-2026-11-22) ;
  demandé le 2026-11-22). Laissé plus de 16 s, le GIMP montrait la boîte fatale de GLib « error Incorrect function.
  during SetThreadPriority » : NtSetInformationThread(ThreadBasePriority, classe 3) manquait. Fait comme ReactOS
  (`ps/query.c`, KeSetBasePriorityThread, KeQueryBasePriorityThread) : `sys::process::nt_set_information_thread`,
  `ps::ethread::base_priority_of` (la classe du processus gardée), `EThread::set_base_increment`, `base_increment`
  (la saturation ±16 de TIME_CRITICAL et IDLE rendue par ThreadBasicInformation). Scénario `thread-priority`
  (`tests/native/prio1.c`, AMD et Intel) ; deux mutations le font échouer ; test hôte
  `a_thread_base_priority_stays_in_its_process_class`. Le banc laisse à un programme le temps de démarrer
  (`program_seconds` de `xtask/src/apps.rs`, `settle=` de `PROBE.TXT`, 600 s pour le GIMP qui interroge ses
  150 greffons, un processus chacun, à son premier démarrage) : le GIMP ouvre sa boîte à outils et la fenêtre de
  l'image vers 500 s, puis se ferme avec 0 ; plancher relevé (scénario de 1 800 s au plus). Vérifié : lint,
  1 255 tests hôte, `thread-priority` (AMD, Intel), `app-gimp`, `app-keepass`. **Dettes** : ThreadPriority
  (classe 2, la priorité absolue) n'est pas faite. ProcessBasePriority garde maintenant l'incrément de chaque
  thread et sa saturation (`e484a94`, revue de la PR 164). **Suite** : les services
  qui manquent au démarrage du GIMP, puis son parcours.
- **EnumDisplayMonitors : le GIMP s'ouvre** (`claude/enum-display-monitors`, sur la PR 162, M7,
  [`compat/applications.md`](compat/applications.md#enumdisplaymonitors-le-gimp-souvre-le-2026-11-22) ; demandé le
  2026-11-22). `gimp-2.6.exe` lisait `0xC` dans `libgdk` après NtUserEnumDisplayMonitors, sans handler (0 : aucun
  moniteur). Fait comme `monitor.c` de ReactOS (`sys::monitor::nt_user_enum_display_monitors`,
  `win32k::monitor::search_area`, `intersecting`, `enumerate` ; la borne de la région visible d'un DC lue dans son
  état, sans rien y changer). Scénario `enum-monitors` (`tests/native/enummon1.c`, AMD et Intel) ; deux mutations le
  font échouer ; test hôte `monitors_are_enumerated_where_the_area_crosses_them`. Sans la PR 162, le GIMP finissait
  sur `STATUS_DLL_NOT_FOUND` (`libgimpbase-2.0-0.dll` au nom long coupé par un trou) : la branche part donc d'elle. Sur
  elle, le GIMP s'installe et ouvre « GIMP Startup » ; il ne se ferme pas sur WM_CLOSE en 15 s ; plancher relevé.
  Vérifié : lint, 1 253 tests hôte, `enum-monitors` (AMD, Intel), `app-gimp`. **Suite** : ce qui manque à son
  démarrage (NtUserGetThreadDesktop, NtUserGetObjectInformation, NtUserFindWindowEx, NtUserGetDoubleClickTime,
  NtUserMapVirtualKeyEx, NtGdiModifyWorldTransform, la DIB section de 1 bit ; SaveDC et RestoreDC sont à une autre
  session), puis son parcours (ouvrir une image, un filtre, l'export PNG).
- **Un nom long dans un trou d'un répertoire FAT : PeaZip** (`claude/fat-long-dir-name`, sur la PR 161, M7,
  [`compat/applications.md`](compat/applications.md#un-nom-long-dans-un-trou-le-2026-11-21) ; demandé le
  2026-11-21, la suite de la PR 161). PeaZip ne pouvait créer `res\themes\nographic-embedded\fm-theme.bmp` (« The
  system cannot find the path specified »). Les emplacements du répertoire `themes` sur le disque du run : les deux
  entrées de nom long de `nographic-embedded` dans les emplacements 2 et 3, son entrée 8.3 `NOGRAP~1` dans le 10 —
  un trou laissé par une entrée effacée : Inno déplace chaque fichier par MoveFile, que `kernel32` fait par une copie
  puis un effacement (FileRenameInformation manque). `io::fat::add_named_entry` mettait chaque entrée dans le premier
  emplacement libre, une à une ; le nom long, séparé de son entrée 8.3, n'était plus reconnu. Comme
  `vfatFindDirSpace` de `vfatfs` (FATAddEntry) : les entrées d'un nom prennent une suite d'emplacements libres
  consécutifs (`FatVolume::add_entries`, d'un cluster au suivant au besoin), le répertoire grandit sinon, avant que
  rien ne soit écrit. Test hôte `a_long_name_takes_a_run_of_free_slots_past_a_short_hole` (qui échoue sans le
  correctif : l'entrée 8.3 à l'emplacement 7, comme sur le disque de PeaZip) ;
  `a_long_name_that_cannot_be_written_leaves_no_entry` adapté (rien n'est plus écrit). PeaZip s'installe (code 0
  en 91 s) et `peazip.exe` ouvre sa fenêtre et se ferme avec 0 ; plancher relevé. Vérifié : lint, 1 253 tests hôte ; `app-peazip`, `app-keepass`, `logon`,
  `persistence`, `power-cut`, `installer-finish` et `notepad-save` (ces quatre derniers sur AMD et Intel) passent ;
  `fsck.vfat` manque sur l'hôte Windows. **Suite** :
  le parcours de PeaZip (ouvrir une archive, l'extraire) ; à son lancement, NtUserSetClassLong,
  NtUserChildWindowFromPointEx et les DIB sections de 24 bits manquent ; FileRenameInformation (chaque MoveFile des
  Inno est une copie et un effacement, ce qui fait ces trous).
- **CALLPROCDATA : Inno Setup 5.4 installe** (`claude/callprocdata`, sur la PR 158, M7,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md) étape 47,
  [`compat/applications.md`](compat/applications.md#callprocdata-inno-setup-54-installe-le-2026-11-21) ; demandé le
  2026-11-21, premier point de la liste : PeaZip et GIMP). L'hypothèse de la passation (une page du tas que Mino ne
  projette pas) était fausse. Mesuré (trace temporaire des services et des exceptions du `setup.tmp`, jamais
  commitée ; le `setup.tmp` récupéré d'une image de disque et désassemblé) : la faute est dans `InsertFree` du
  gestionnaire de mémoire de Delphi, et la liste libre du tas contient du texte UTF-16. Le TEdit de Delphi prend la
  procédure d'Edit par GetClassInfoA et l'appelle par CallWindowProcA ; le manifeste de `setup.tmp` fait d'« Edit »
  celui de `comctl32` 6, Unicode et sans FNID, et win32k rendait sa procédure à l'appelant ANSI : le WM_GETTEXT du
  contrôle écrivait deux octets par caractère dans un tampon ANSI. Fait comme ReactOS : les procédures d'appel
  (`win32k::callproc`, `abi::user::CallProcData32`, objets `TYPE_CALLPROC` dans le tas du bureau, NtUserGetCPD),
  rendues par `Class::procedure` (IntGetClassWndProc) et `window::seen_by_client` (IntGetWindowProc) pour une
  procédure de l'autre jeu de caractères, reconnues par SetWindowLong(GWLP_WNDPROC) et à la création d'une fenêtre ;
  et deux écarts trouvés en route par le banc : la classe d'un contrôle de `user32` se voit par la procédure du
  client du jeu demandé (GetClassInfoA d'« Edit » rendait EditWndProcW), et un contrôle créé en ANSI est une
  fenêtre ANSI (`window::creation_procedure`, IntCreateWindow : un Edit de CreateWindowExA ne gardait que la
  première lettre de son texte). Scénario `ansi-controls` (`tests/native/ansictl1.c`, AMD et Intel) ; six
  mutations le font échouer chacune. PeaZip : `setup.tmp` ne plante plus, il copie 78 fichiers dans
  `C:\Program Files\PeaZip`, puis ne peut créer `res\themes\nographic-embedded\fm-theme.bmp` (« The system cannot
  find the path specified ») et revient en arrière (code 5) ; plancher relevé. **GIMP s'installe** (code 0 en
  558 s ; `gimp-2.6.exe` lit `0xC` dans `libgdk` juste après NtUserEnumDisplayMonitors, sans handler) ; plancher
  relevé aux lignes de la fin de son journal (le banc n'imprime que les 64 derniers Kio d'un journal plus long :
  le début, la version d'Inno, n'y est plus — à corriger dans `appbench.c`). KeePass se lit « KeePass » (« K »
  avant) ; AbiWord ouvre « Untitled1 - AbiWord » et se ferme avec 0, déjà sur la base (pas cette branche).
  Vérifié : lint,
  1 252 tests hôte, la suite de démarrage sans `app-openoffice` (172 runs passés sur 177) ; échecs
  `display-desktop` (AMD, Intel) : son marqueur `…\Desktop\*.*` est une ligne de listage que le filtre de débogage
  de la PR 155 n'imprime plus (comme `logon` et `folder-view`, adaptés), et `keyboard` (AMD, Intel) : le
  programme va au bout, mais sous le PID 8 quand le marqueur fige le 28 — les deux échouent de même sur la base
  (`9014bc5`, la PR 158), à corriger à part ; et `app-gimp`, dont l'ancien plancher attendait le début du journal. **Suite** :
  NtUserEnumDisplayMonitors (GIMP) ; ce répertoire à nom
  long de 18 caractères est écrit sans son nom long (seule l'entrée 8.3 `NOGRAP~1` est sur le disque, alors que
  `firecrystal.theme.7z`, 20 caractères, a le sien) — Io, le prochain blocage de PeaZip ; FileRenameInformation
  (`kernel32` copie puis efface à chaque MoveFile : « Forcing copy, renaming not supported by FSD »). **Revue des
  bots** (le 2026-11-22, [`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md#pr-161--les-procédures-de-lautre-jeu-de-caractères-callprocdata)) :
  `48460d8` ; une procédure d'appel déjà faite n'est rendue qu'à son processus, sur son bureau (`callproc::get` :
  GetClassLong d'une fenêtre d'un autre processus y mettait à la classe un handle que `user32` refuse ensuite à son
  propre processus ; un thread d'un autre bureau recevait un handle de tas qu'il ne lit pas), et SetWindowLong
  d'une procédure d'appel rend l'ancienne procédure dans le jeu de l'appelant (IntSetWindowProc) ; étapes 5 et 7 de
  `ansictl1.c`, vérifiées par mutation. Reste, comme ReactOS : une classe enregistrée avec une procédure d'appel de
  l'autre jeu fait des fenêtres du jeu de la classe.
- **Les sections de fichiers paginées à la demande** (`claude/demand-paged-sections`, sur la PR 158, M7 ;
  [ADR-024](03-decisions.md#adr-024--sections-de-fichiers--les-pages-lues-à-la-faute-partagées-par-le-segment-du-fichier--le-fichier-dune-image-tenu),
  proposée ; [`compat/m6-logon.md`](compat/m6-logon.md) ; demandé le 2026-11-21 après la mesure de l'entrée
  suivante). NtCreateSection ne lit plus rien pour une section de données : ses pages sont celles du segment du
  fichier (`mm::section::FileSegment`, partagé par toutes les sections du fichier inchangé, `io::section_cache::DATA`),
  que la première faute lit par Io, verrou de la VAD relâché, 64 Kio alignés à la fois, puis la faute reprend
  (MmNotPresentFaultSectionView et MmMakeSegmentResident de ReactOS ; `AddressSpace::access_fault` et la copie de
  MmCopyVirtualMemory). La faute est une région critique (`sys::exceptions::page_fault_hook`, branché aussi dans
  `hal::idt`), le lecteur (`sys::section::FilePages`) permet les interruptions le temps de la lecture, `hal::idt` ne
  prend plus la faute d'un autre thread pendant ce temps pour une faute imbriquée ; `STATUS_IN_PAGE_ERROR` (nouveau
  dans `abi`) si la lecture échoue ou si le fichier est effacé. Une section d'image ne lit que ses en-têtes et les
  données de ses sections (`ImageLayout::extent`, `io::File::image_contents`), pas les données ajoutées d'un
  installeur ; `ImageLayout` refuse un fichier coupé dans ses en-têtes au lieu de paniquer dans `Pe32`. La génération
  du cache est celle de chaque volume (le test hôte qui échouait parfois sous charge, noté plus bas). **Mesure**
  (trace temporaire de NtCreateSection, jamais commitée ; `app = openoffice`, Win+R `C:\APPS`) : les trois sections
  de l'installeur (143 Mo) prennent 0, 10 et 0 ms (99 s, 84 s, 86 s avant) et leurs fautes lisent 80 pages (320 Kio) ; l'icône est à
  l'écran dans les 60 s de `screen-wait` (scénario entier : 127 s pour deux démarrages). `shell32.dll` en données :
  ~112 pages par extraction au lieu de 10,9 Mo. Scénarios : `section-cache` récrit (`SECTION1.EXE` : 3 Mio, la
  section et la faute d'une page en moins du quart de la lecture du reste, le partage entre sections, la copie sur
  écriture, l'écriture partagée vue d'une autre section, un fichier de 5000 octets ; une mutation qui relit le
  fichier entier le fait échouer), `folder-apps` (nouveau : l'icône de l'installeur dans `C:\APPS`, ses pixels ; la
  même mutation le fait échouer : l'icône n'est pas là 60 s après l'ouverture du dossier). Tests hôte : `section::tests` (sur une base PFN de l'hôte,
  `pfn::init_for_host_tests`), `section_cache::tests`, `write_tests` (segments, octets d'image). Vérifié : lint,
  1 263 tests hôte (`cargo test --release --workspace`) ; `section-cache`, `smoke`, `smss`, `native`, `gui`,
  `notepad`, `notepad-save` (AMD et Intel), `folder-apps`, `logon`, `start-programs`, `app-7zip`, `app-notepadpp`,
  `rostests` (AMD) passent. **Dettes** :
  cohérence avec les écritures du fichier (une page déjà lue garde l'ancien contenu, une page lue après voit le
  nouveau ; NT est cohérent), pas de retour au fichier des pages modifiées, pages d'image toujours copiées à la
  création (sans le refus d'écrire une image chargée, MmFlushImageSection, une DLL paginée changerait sous ses vues),
  les pages d'un segment ne se libèrent qu'avec lui, un segment non tenu entre deux extractions est relu (le cache
  ne retient rien : `shell32` relit ~112 pages par icône), la pile noyau (24 Kio) porte la lecture d'Io quand un
  appel système touche une vue d'un fichier. **Suite** : NtGdiSetDIBitsToDeviceInternal (le cache d'icônes de
  `shell32`).

- **La page de progression des installeurs NSIS : SaveDC/RestoreDC, ExtCreatePen, l'effacement parent**
  (`claude/dc-save-restore`, sur la PR 158, M7,
  [`compat/applications.md`](compat/applications.md#la-page-de-progression-des-nsis-le-2026-11-21) ; demandé le
  2026-11-21 après un essai sous VirtualBox : « la page de progression est abîmée : l'en-tête blanc vide, des
  restes de l'image de la page d'accueil à gauche, la barre de progression au début »). Reproduit dans un
  scénario : `app-npp-interactive` (la clé `interactive = yes` de `xtask` : le PROBE.TXT de l'installeur sans
  `/S`, l'installateur visible dans la session, son wizard poussé par la souris de QEMU jusqu'à la page de
  progression ; les captures en screen.ppm, lues comme PNG par un petit convertisseur). La mesure (la trace
  temporaire des services win32k, 52 526 appels journalisés) montre les dessins qui passent par les services
  déjà faits (BitBlt 398, StretchDIBits 149, IntersectClipRect 717) et les services manquants du symptôme :
  SaveDC, RestoreDC, ExtCreatePen, GetTransform, SetLayout, SetClassLong… Win32k : **NtGdiSaveDC et
  NtGdiRestoreDC** (`gdi::dc::save_state`/`restore_state` : la pile d'états du DC sur `Vec<DcState>`, les
  niveaux relatifs comme DC_vRestoreDC, la région visible hors de l'état sauvé, le bitmap seulement pour un DC
  en mémoire) et **NtGdiExtCreatePen** (`Pen::ext_create` : PS_NULL et BS_NULL rendent le stylo nul, un
  cosmétique d'un pinceau non plein refusé, les longs de style d'utilisateur lus puis jetés — les pointillés
  se dessinent en approximations). **L'effacement parent** (`paint::expose`) : ce qu'un enfant découvre dans
  son parent s'efface avec le fond de sa classe (`paint::expose` ne le faisait que pour le bureau — le
  « erasing what a child window uncovers in its parent » tirait à chaque wizard). **La page de progression
  reste abîmée après tout cela** (l'en-tête vide, la barre au début) : les captures et la trace sont
  consignées ; la suite du diagnostic (les coordonnées des exposes de l'installeur, les restes du bitmap hors
  du rectangle de la page) passe à la session suivante. Tests hôte : `a_saved_state_comes_back_and_drops_the_
  later_saves` (la pile : les niveaux relatifs, les poses d'après effacées, la région visible jamais rendue).
  Scénario `app-npp-interactive`. Les revues (Vortex, Codex — six remarques, toutes fondées, évaluées dans
[`revues/mergestorm-vortex.md`](revues/mergestorm-vortex.md)) : le style d'un stylo étendu ne garde que ses
quatre bits (PS_GEOMETRIC | PS_SOLID se dessinait pointillé) ; une pose emporte aussi les octets des attributs
du propriétaire (la position courante et les origines se lisent chez lui) ; la pile se vide quand le DC change
de mains (take, disown) ; le bitmap d'un DC en mémoire revient par la sélection ; la doc de `paint::expose`
revenait sur la fonction ; et les clics du scénario ne répètent plus le même déplacement relatif.

- **Les sous-menus du menu Démarrer : NtUserSetParent** (`claude/start-menu-speed`, sur la PR 157, M7,
  [`compat/m6-logon.md`](compat/m6-logon.md) ; demandé le 2026-11-21 après un essai sous VirtualBox : « l'affichage
  des sous-menus Programs prend du temps et affiche parfois une liste vide figée »). La liste vide : NtUserSetParent
  sans handler, la barre d'outils du sous-menu restait sous le pager qui devait la contenir
  (`win32k::winpos::set_parent`, co_IntSetParent ; `sys::window::nt_user_set_parent`). Scénario `start-programs`.
  **La lenteur de l'explorateur, mesurée** (2026-11-21, trace temporaire de NtCreateSection, jamais commitée ; disque
  d'`app = openoffice`, Win+R `C:\APPS`) : pour l'icône de l'installeur d'OpenOffice (143 Mo), `explorer` crée trois
  sections de données sur le fichier, et chacune le relit en entier (`File::contents`) : 99 s, 84 s, 86 s, 4 min 30
  pour une icône. `io::section_cache` ne sert pas : il ne retient rien (`Weak`), et aucune section ne tient le
  fichier entre deux extractions (`shell32.dll`, chargé, sort du cache en 0 ms). Le cache d'icônes de `shell32`
  échoue aussi (NtGdiSetDIBitsToDeviceInternal sans handler : « SetBIBits failed!, 120 ») : il réextrait. **Suite** :
  les sections de fichiers paginées à la demande (une faute de page lit la page du fichier ; NtCreateSection ne lit
  plus rien) — un changement de Mm et d'Io, voir s'il demande une ADR ; NtGdiSetDIBitsToDeviceInternal (le cache
  d'icônes : une extraction au lieu de trois). Les autres pistes (NtNotifyChangeDirectoryFile, RpcSs) n'ont pas pesé
  dans cette mesure.

- **Authenticode : le banc dans une vraie session ; Notepad++ ouvre sa fenêtre** (`claude/authenticode`, M7,
  [`compat/applications.md`](compat/applications.md#authenticode-le-banc-dans-une-session-le-2026-11-21) ;
  demandé le 2026-11-20). Notepad++ montrait « DLL signature verification failed », puis « Authenticode check
  failed ». Cause (une sonde, `tests/native/auth1.c`, et une trace temporaire jamais commitée) : le banc remplaçait
  `winlogon` ; sans `lsass`, GetUserNameW échoue (1722), `rsaenh` refuse CryptAcquireContext même en
  CRYPT_VERIFYCONTEXT, `crypt32` ne décode pas le PKCS#7 de la DLL (CRYPT_E_NO_MATCH), et Notepad++ plante sur le
  message d'erreur (FormatMessage de ReactOS ne connaît pas `0x80092009` : un tampon nul, attrapé par son
  `catch (...)`). Et la ruche SOFTWARE épinglée n'a aucune clé `Cryptography` : `minoinit` enregistre maintenant
  aussi les DLL cryptographiques de `syssetup.inf` (cryptnet, mscat32, msisip, rsabase, rsaenh, softpub,
  wintrust). Choix du mainteneur : le banc tourne dans une vraie session. Clé de scénario `session = PROGRAMME.EXE`
  (`xtask` : le vrai `winlogon`, `minoinit` au premier démarrage, l'ouverture de session automatique au second, et
  `Winlogon\Shell = C:\PROGRAMME.EXE /session` dans la ruche SOFTWARE du scénario, que `userinit` lance sous le jeton
  d'Administrator) ; `APPBENCH.EXE /session` ne se crée pas de bureau. Les scénarios `app-*` passent en session
  (deux démarrages, 300 s de plus au délai) ; la branche part de la PR 156 (`ProgramFilesDir`, NtLockFile).
  Notepad++ s'arrêtait ensuite sur « Exception On WM_CREATE » : NtQuerySystemInformation(SystemNumaProcessorMap,
  55) manquait (GetNumaHighestNodeNumber de `kernel32`), fait comme `ex/sysinfo.c` de ReactOS (un nœud ;
  `abi::system_information::numa_processor_map`). Notepad++ ouvre « new 1 - Notepad++ » et se ferme avec 0 ;
  plancher relevé. Scénario `authenticode` (AUTH1.EXE en session : utilisateur, fournisseur par défaut,
  WinVerifyTrust, CryptQueryObject, signataire « Notepad++ »). Tests hôte : `numa_tests`,
  `a_session_program_is_the_shell_of_the_layered_software_hive`, `scenario` (clé `session`). **Suite** : le
  parcours de Notepad++ ; SumatraPDF en session : son installeur rend 0 et écrit ~10 Mio, mais ni dans
  `C:\Program Files` (absent) ni où le banc le cherche (à trouver) ; GIMP en session : l'échec d'Inno 5.4 est une
  boîte de Delphi que le banc ferme après 900 s (le seuil n'interdit plus « still running »).
- **NtLockFile : 7-Zip s'installe et s'ouvre** (`claude/nt-lock-file`, M7, troisième point du bilan ;
  [`compat/applications.md`](compat/applications.md#ntlockfile-7-zip-sinstalle-le-2026-11-20) ; demandé le
  2026-11-20). Io : `io::file_lock` (le FILE_LOCK du FCB, d'après FsRtl de ReactOS : un verrou exclusif ne chevauche
  rien, un partagé aucun exclusif, quel que soit le propriétaire ; plage vide ; déverrouillage exact du même
  processus et de la même clé ; lecture refusée sur un exclusif d'un autre, écriture sur tout partagé et sur un
  exclusif d'un autre : `STATUS_FILE_LOCK_CONFLICT`) ; `Volume::lock`, `unlock`, `unlock_all` à la fermeture du
  dernier handle d'un objet fichier, `check_read`, `check_write` ; NtLockFile (événement, bloc d'état ; pas d'APC,
  journalisée), NtUnlockFile, et NtReadFile, NtWriteFile qui respectent les verrous (`sys::file`). Deux autres
  blocages de `msiexec`, trouvés par une trace temporaire des services de `MSIEXEC.EXE` (jamais commitée) : NtCreateFile
  refusait le `\` final d'un répertoire à créer (CreateDirectoryW de `C:\WINDOWS\Installer\`), maintenant permis
  à FILE_DIRECTORY_FILE seul, comme vfatfs (`io_manager::split_to_create`) ; et `ProgramFilesDir`,
  `CommonFilesDir`, que syssetup écrit à l'installation de ReactOS, manquaient à `mino.inf` : `msi` installait
  dans son répertoire courant (`System32`). 7-Zip s'installe dans `C:\Program Files\7-Zip`, `7zFM.exe` ouvre sa
  fenêtre et se ferme avec 0 ; plancher de `app-7zip` relevé. Scénario `file-lock` (`tests/native/lock1.c` : LockFile,
  LockFileEx, UnlockFile, les services, les E/S refusées, les verrous partis avec le handle, CreateDirectoryW avec
  `\` final, le stockage structuré d'`ole32` qui partage et refuse par ses verrous), AMD et Intel ; il échoue sans le
  handler de NtLockFile. Tests hôte : `file_lock::tests`,
  `write_tests::the_locks_of_a_file_are_seen_by_each_of_its_opens_and_go_with_the_last_handle`,
  `file::name_tests::a_trailing_backslash_names_a_directory_to_create_only`, `mkhive` (ProgramFilesDir). **Dettes** :
  un verrou refusé sans FailImmediately rend le conflit au lieu d'attendre la plage (STATUS_PENDING de FsRtl,
  journalisé une fois) ; le mode de partage de CreateFile n'est toujours pas vérifié (IoCheckShareAccess) : un
  lecteur `ole32` en « deny write » ne prend aucun verrou et ne protège rien ; `C:\WINDOWS\TEMP` manque au disque
  des scénarios sans le banc (le mode transacté d'`ole32` y échoue : GetTempFileNameW). Les tests de
  `ntoskrnl` ne tournent pas (`test = false`) : le module `tests` de `sys::display` est lettre morte. **Suite** :
  le parcours de 7-Zip (archiver, extraire, comparer), OpenOffice (son MSI), Authenticode (Notepad++).

- **L'ordre d'écriture de la FAT** (`claude/fat-write-order`, 2026-11-20 ; vu sur la PR 153). Le scénario
  `logon` finissait parfois avec une chaîne FAT incomplète dans `C:\RECYCLED` (fsck.vfat) : QEMU est tué dès les
  marqueurs, et `explorer` venait d'écrire sa corbeille. Depuis l'écrivain paresseux (PR 151), les entrées des
  répertoires allaient au disque tout de suite et la FAT restait en mémoire jusqu'au passage suivant, une seconde
  plus tard : une coupure entre les deux laissait une entrée dont la chaîne finissait sur un cluster libre (le test
  de la PR 151 l'admettait). Ce n'est pas lié à ProcessDebugPort : `logon` passe propre avec son gestionnaire, et
  l'échec dépend du moment de la coupure (la comparaison sans le gestionnaire n'a pas été faite : sur une course,
  un run de plus ne prouve rien). Corrigé (`io::fat`) : les secteurs modifiés de la FAT sont écrits avant chaque
  entrée (`write_entry`), et après la chaîne libérée d'une entrée effacée (`delete_entry`) ; l'écrivain paresseux
  ne vide plus que le cache du disque et ce qu'aucune entrée n'a fait écrire. Test hôte
  `a_power_cut_between_two_passes_of_the_lazy_writer_leaves_a_clean_volume` (un fichier et un répertoire qui
  grandissent, une troncature, un effacement), qui échoue sans le correctif. Vérifié sur la PR 153 plus ce
  correctif : lint, 1 239 tests hôte ; `logon`, `power-cut` (AMD, Intel), `persistence`, `registry-persistence`,
  `installer-finish` (AMD, Intel), `cmd` et `notepad-save` (AMD, Intel) passent. `fsck.vfat` manque sur l'hôte
  Windows : leurs disques ont été vérifiés par un script (taille et chaîne de chaque entrée, les deux FAT, les
  clusters perdus), tous propres. Reste : l'instant entre un secteur de la FAT et celui de l'entrée (un
  raccourcissement libère les clusters avant d'écrire la nouvelle taille). Vu en chemin, déjà sur `main` : le
  test hôte `sections_share_the_bytes_of_an_unchanged_file` échoue parfois sous charge (3 fois sur 48, quatre
  binaires de test à la fois). `section_cache::CACHE` est global au processus, et `insert` ne garde rien si la
  génération globale a changé depuis la lecture : l'écriture d'un autre test parallèle, sur un autre volume, suffit.
  Diagnostic fait, correction à faire (une génération par volume, ou par fichier).

- **ProcessDebugPort : le contrat i386 sans débogueur** (`fix/ps-process-debug-port`, M7,
  2026-11-20). `NtQueryInformationProcess` classe 7 vérifie la taille exacte (4), les pointeurs,
  le type du handle et PROCESS_QUERY_INFORMATION, puis écrit zéro : Mino refuse encore les ports
  de débogage à la création et n'implémente pas l'attachement. La mauvaise taille laisse les
  sorties intactes ; ReturnLength est sondé avant le handle et reçoit 4 après cette vérification,
  même en cas d'erreur du handle ou du tampon. Spécification : ReactOS 0.4.16, `ps/query.c`,
  `internal/ps_i.h`, `internal/probe.h` (pas de portage de code).
  Scénario `process-debug-port` (`debugport1.c`) : AMD et Intel passent ; sans le handler,
  le scénario échoue sur le premier appel. Il vérifie aussi CheckRemoteDebuggerPresent de kernel32,
  les tailles, pointeurs, alignements, handles et droits. Lint propre.
  1 238 tests hôte passent. **Mesure applicative (AMD)** : AbiWord s'installe mais termine encore
  sur 0xC0000005 ; son rapport d'exception donne maintenant EIP 0x102b119f
  (`libAbiWord.dll+0x2b119f`), lecture de 0x3c, EAX et ESI nuls. L'attribution du plantage au seul
  ProcessDebugPort était insuffisante : diagnostiquer l'objet nul dans libAbiWord. SumatraPDF
  rend toujours 1, `userenv/profile.c:1841` Error 2 : essayer sous une vraie session avec profil.
  Les scénarios applicatifs passent leurs planchers (pas les parcours complets) ; fsck.vfat
  trouve les deux volumes propres. Les scénarios interdisent désormais la classe 7 sans handler.
  **Suite** : diagnostic AbiWord, profil SumatraPDF, puis les autres blocages M7 déjà listés.

- **STATUS_BAD_STACK d'Inno Setup 5.4 : la pile et le filtre de débogage** (`claude/inno-bad-stack`, M7,
  deuxième point du bilan ;
  [`compat/applications.md`](compat/applications.md#status_bad_stack-dinno-setup-54-le-2026-11-20) ; demandé
  le 2026-11-20). Mm : `fault::stack_extension` récrit — la limite (`StackLimit`) suit toujours la page
  touchée, la garde ne descend que s'il lui reste une page (la première de la réserve ne se commite jamais),
  et une violation d'accès dans la réserve étend la pile aussi (`page_fault_hook` appelle l'extension des
  deux) : `RtlUnwind` ne voit plus de pile utilisable sous sa limite (`STATUS_BAD_STACK` disparu), le smoke
  attend `STATUS_STACK_OVERFLOW` à la première page de la réserve. Ntoskrnl :
  `NtQueryDebugFilterState` suit XP (`Kd_WIN2000_Mask = 1` de ReactOS : le niveau ERROR seul passe, celui du
  `DbgPrint` sans composant et de `DPRINT1`) — le `DbgPrintEx` de `ntdll` formate son message chez l'appelant
  seulement si le filtre le laisse, et le TRACE de `LCMapStringW` du payload (locale.c:3812, qui pousse
  `srclen` à la place du pointeur de `debugstr_wn`) ne lisait plus `strlen(0x100)` à chaque appel : l'accès
  mémoire qui alimentait la boucle imbriquée du gestionnaire de Delphi a disparu. Scénarios réajustés pour
  les lignes de TRACE que le filtre ne laisse plus imprimer : `logon` (le listage du bureau prend la ligne
  ReadDirectoryChangesW d'explorer), `power-cut` (sa chaîne `expect-last` et le déclencheur de la coupure),
  `smss` (les trois `Pipe name` de npipe.c, dont la preuve est dans les sondes `[m4]`). Les installeurs Inno
  5.4 finissent toujours sur `STATUS_STACK_OVERFLOW`, mais sans plus aucune exception de débogage dans la
  boucle : leur propre code recurse en refautant sur la page `0xf46f61` de son tas, non projetée chez Mino —
  le blocage suivant du bilan. **Suite** : pourquoi la page du tas n'est pas projetée (le commit du tas ou un
  pointeur au-delà du bloc), Authenticode, ProcessDebugPort.

- **Les métriques des polices de GDI** (`claude/font-metrics`, M7, premier point du bilan ;
  [`compat/applications.md`](compat/applications.md#les-métriques-des-polices-le-2026-11-20) ; demandé le
  2026-11-20). NtGdiGetCharWidthW (les largeurs de caractères, l'avance de chaque glyphe arrondie au pixel :
  `win32k::gdi::fontobj::char_widths` par `font::advances`) et NtGdiGetOutlineTextMetricsInternalW
  (l'OUTLINETEXTMETRICW : partie fixe de 216 octets, la structure de ReactOS s'arrête au quatrième nom —
  `abi::gdi::OutlineTextMetricW32` — puis les quatre noms
  en chaînes larges, leurs positions dans `otmp*` ; `glyph::Font::outline_numbers` lit `OS/2`, `hhea`, `head`
  et `post`, `win32k::font::outline` met les nombres mesurés à la hauteur du LOGFONT,
  `fontobj::outline_metrics` assemble ; la `gdi32` de ReactOS relit ces noms en chaînes larges et son
  GetOutlineTextMetricsA les convertit ; `pTmd` n'est pas écrit, comme le noyau de ReactOS 0.4.16). 218
  services de win32k. AbiWord passe `libAbiWord.dll` — ses cadres de faute — et sa faute monte dans
  `AbiWord.exe`, sur le ProcessDebugPort (NtQueryInformationProcess classe 7, le suivant du bilan). Le
  scénario `app-abiword` interdit les deux services non faits ; tests hôtes
  `char_widths_are_the_advances_of_the_glyphs`, `an_outline_text_metric_carries_its_names_and_numbers`.
  **Suite** : STATUS_BAD_STACK d'Inno 5.4 (PeaZip, GIMP), Authenticode (Notepad++), ProcessDebugPort (AbiWord,
  SumatraPDF).

- **Ce qu'une session écrit survit à l'arrêt : l'écrivain paresseux** (`claude/lazy-writer`, sur
  `claude/relaxed-wilson-e4616f` et `claude/inspiring-allen-8bb1b7`, M7,
  [`compat/applications.md`](compat/applications.md#les-essayer-à-la-main--cargo-xtask-image---apps) ; demandé le
  2026-11-19, suite de l'entrée suivante). Ntoskrnl : un thread système (`lazy_writer`, priorité 12) fait un passage
  par seconde : les ruches dues, puis les volumes. Cm : chaque ruche date ses changements (`HiveFile::touch`, après le
  changement : NtSetValueKey et NtDeleteKey marquaient la ruche avant, et une réécriture prise entre les deux pouvait
  laisser le changement en mémoire, la ruche propre ; une course, sans test) ; `cm::lazy_flush` réécrit celles qui
  n'ont pas changé depuis 5 s (CmpLazyFlushIntervalInSeconds) ou attendent depuis 30 s, `cm::flush_all` toutes,
  `hives_waiting` ; une réécriture à la fois par ruche (`HiveFile::writing`, `ke::KGuardedMutex`). Io :
  `lazy_writer::MOUNTED` (les volumes montés au démarrage), `Volume::write_behind`, `FatVolume::is_dirty` (secteurs de
  la FAT en mémoire, ou écritures depuis le dernier vidage du disque, `written`) ; `flush_fats` remet enfin les
  marques à zéro (chaque vidage réécrivait tout secteur jamais changé) et le vidage du disque ne se fait que s'il a
  reçu quelque chose. NtShutdownSystem : ShutdownNoReboot (le processeur s'arrête), ShutdownReboot, ShutdownPowerOff
  (`hal::power::power_off` : l'état S5 de `hal::acpi`, RSDP du chargeur, FADT, `\_S5_` de la DSDT sans interpréteur
  AML ; sous QEMU, PM1a_CNT 0xB004 : essayé par un `minoinit` modifié pour l'occasion, QEMU s'arrête ; pas encore
  essayé sous VirtualBox), SeShutdownPrivilege exigé (`minoinit`, `setup1.c` l'activent par RtlAdjustPrivilege, comme
  `winlogon`), ruches puis volumes vidés avant. Le système installé réécrit désormais ses ruches (l'environnement de
  `smss` dans SYSTEM) : la vérification de la cible de l'installeur (`xtask/src/partition.rs`,
  `rewritten_by_the_system`) n'exige plus les octets de la source pour les ruches de `CONFIG`, seulement leur présence
  (la marche vérifie leur `regf`) ; `installer-finish` échouait sur `CONFIG/SYSTEM`. xtask : `power-cut = N => …` (le
  démarrage N finit par une coupure de courant, QEMU tué) et `expect-last` (des marqueurs du dernier démarrage
  lui-même, dans leur ordre). Scénario `power-cut` (trois démarrages sur le disque de `logon`, feature
  `trace-lazy-writer`) : AMD 137 s, Intel 122 s ; sans l'écriture différée des ruches (une mutation), le troisième
  démarrage s'arrête sur « IncrementRefCount() failed (Error 2) » ; la FAT du disque après lui n'a aucune chaîne
  coupée (vérifiée par un script de l'hôte : pas de `fsck.vfat` sur cette machine Windows), celle de l'ancien `logon`
  en avait trois (`RECYCLED`, `RECYCLED\DESKTOP.INI`, `RECYCLED\INFO2`). Tests hôte :
  `a_flush_writes_each_dirty_fat_sector_once`, `after_a_pass_of_the_lazy_writer_a_power_cut_loses_nothing`,
  `the_shutdown_flushes_every_volume_past_an_error` (io), `a_hive_is_due_once_quiet_or_after_waiting_long_enough`,
  `the_lazy_flush_writes_back_the_due_hives_and_the_shutdown_every_changed_one` (cm, par Ob et Io sur une image FAT de
  `fatfs`), `the_s5_package_of_qemu_and_virtualbox_is_found`, `what_cannot_power_off_is_none` (hal),
  `a_boot_can_end_with_a_power_cut_and_the_last_one_show_its_own_markers`, `only_the_hives_may_differ_from_the_source`
  (xtask). Passent aussi (AMD) : `smoke`, `persistence`, `registry-persistence`, `logon`, `folder-view`,
  `display-desktop`, `installed-boot`, `installer-finish` (et Intel) ; pas la suite complète. **Suite** : le bouton
  ACPI (SCI, l'arrêt demandé par VirtualBox), l'arrêt par le menu Démarrer (`ExitWindowsEx`) à essayer, le journal
  `.LOG` des ruches ; une ruche se réécrit en entier sous le verrou tournant du volume (10 à 210 ms sur le disque ATA
  de QEMU, à `DISPATCH_LEVEL`) : un verrou qui peut attendre pour les volumes.

- **Une image pour essayer à la main les applications du banc** (`claude/relaxed-wilson-e4616f`, sur
  `claude/inspiring-allen-8bb1b7`, M7, [`compat/applications.md`](compat/applications.md#les-essayer-à-la-main--cargo-xtask-image---apps) ;
  demandé le 2026-11-19 : utiliser les applications dans une image sous VirtualBox). `cargo xtask image --apps`
  (les dix) ou `--app ID` (répétable) : le vrai `winlogon` (`system`, seule commande initiale permise), `explorer`
  et ses imports sur le disque RAM, et `C:` à part (`apps_disk`, que les scénarios `app = ID` partagent) : l'arbre
  de ReactOS, les installeurs dans `C:\APPS`, la somme de leurs `free_mib` libres (2 048 Mio pour les dix, image de
  2 602 Mio). Un installeur absent de `third_party/apps` est signalé et sauté (`apps::fetched`). `install::create`
  prend le volume système à part et le copie par flux. Tests hôte : `an_image_with_the_bench_has_each_fetched_installer_in_apps`
  (le disque GPT relu : `C:\APPS\<fichier>` octet pour octet, l'absent sauté), `an_image_with_the_bench_keeps_the_real_winlogon`,
  `the_applications_are_selected_by_id_in_the_order_of_the_bench`. VirtualBox : `VBoxManage convertfromraw --format VDI`
  (VDI dynamique de 520 Mio). Essai QEMU (AMD, 768 Mio) : l'installation en 133 s, puis la session et le bureau
  d'`explorer` ; Win+R lance l'installeur de KeePass, dont la boîte de langue montre des carrés (Inno Setup 5.3 est
  ANSI : pas encore de CALLPROCDATA). Trouvé en passant : **ce qu'une session écrit est perdu à l'arrêt de la
  machine** (FAT de `C:` en mémoire, écrite seulement par NtFlushBuffersFile ou l'écriture d'une ruche ; ruches
  seulement par NtFlushKey et NtUnloadKey ; NtShutdownSystem ne fait que le redémarrage, sans rien vider) : au troisième démarrage du même disque,
  le profil d'`Administrator` du second ne se charge plus (sa clé de `ProfileList`, dans la ruche SOFTWARE jamais
  réécrite : Error 2 de `userenv`) et trois fichiers ont une chaîne qui
  finit sur 0 dans la FAT. D'où la marche à suivre documentée : un démarrage pour l'installation, puis un disque
  immuable sous VirtualBox (l'entrée précédente, l'écrivain paresseux, l'a rendu inutile). **Suite** :
  CALLPROCDATA pour les programmes ANSI ; essayer le parcours sous VirtualBox.

- **Revue de la PR 149 : l'ouverture et l'effacement mis en ordre** (`claude/inspiring-allen-8bb1b7`, M7 ; demandé
  le 2026-11-19). Ke : `ke::KGuardedMutex` (`guarded_mutex`), un verrou qui peut attendre (région gardée, événement
  de synchronisation du dispatcher ; il tourne sur place sans thread de Ke, avant `ke::init` et dans les tests
  hôte). Io : le FCB de `Volume` (`fcb`, ce verrou) met en ordre les ouvertures, vérifiées et comptées d'un coup
  (`Volume::begin_open`, `File::begin_open` avant `check_open` dans NtCreateFile, `File::abandon_open` si la suite
  échoue avant le handle), et les derniers cleanups avec leur effacement : une ouverture trouvée avant un
  effacement trouve l'entrée partie (`FatMount::still_names` : le nom 8.3 de l'entrée, que garde le `Node`) et rend
  `STATUS_OBJECT_NAME_NOT_FOUND`. L'effacement écrit le volume sous ce verrou, plus sous le verrou tournant de la
  table (`opened`). FILE_DELETE_ON_CLOSE : `delete_on_close_allowed` (volume en lecture seule, racine, fichier en
  lecture seule) ; le commentaire de NtCreateFile dit pourquoi DELETE est exigé (CreateFileW l'ajoute). Le banc
  demande le bouton par défaut par SendMessageTimeoutW (2 s, IDOK sinon). Tests hôte : `guarded_mutex::tests`,
  `an_open_looked_up_before_the_deletion_finds_the_file_gone`, `delete_on_close_is_refused_where_nothing_can_be_deleted`.

- **Le plantage des programmes installés : le PEB de ReactOS** (`claude/inspiring-allen-8bb1b7`, M7,
  [`compat/applications.md`](compat/applications.md#le-plantage-des-programmes-installés-le-2026-11-19) ;
  demandé le 2026-11-18, suite de l'entrée suivante). KeePass finissait sur 0xC0000005 dans FlsAlloc (tracé) : la
  liste des tas suivait le PEB à 0x210 (XP), sur les champs FLS du PEB de Server 2003 pour lequel le mode
  utilisateur de ReactOS est construit (`FlsBitmap` en 0x218), et le quatrième tas d'un processus y remplaçait le
  bitmap. Avec le correctif, Notepad++ et l'installeur de SumatraPDF ne plantent plus non plus. `abi::peb32` : les champs FLS, 0x230,
  `PROCESS_HEAPS_OFFSET` (test `the_heap_list_leaves_the_fls_fields_alone`) ; `ps::eprocess` place la liste après.
  KeePass ouvre sa fenêtre principale, Notepad++ s'arrête sur sa vérification Authenticode, AbiWord plante dans
  `libAbiWord.dll` après NtGdiGetCharWidthW et NtGdiGetOutlineTextMetricsInternalW, l'installeur de SumatraPDF rend
  1 (un profil introuvable). Trouvé par une trace temporaire de `sys::exceptions` (jamais commitée). **Suite** :
  les métriques des polices de GDI, STATUS_BAD_STACK d'Inno 5.4, Authenticode, le profil de SumatraPDF.

- **NtAccessCheck et l'effacement : quatre applications s'installent** (`claude/inspiring-allen-8bb1b7`, sur
  `claude/m7-test-bench`, M7, [`compat/applications.md`](compat/applications.md#ntaccesscheck-et-leffacement-le-2026-11-18) ;
  demandé le 2026-11-18, suite de l'entrée suivante). Se : `se::access` (SeAccessCheck : privilèges, propriétaire,
  DACL absente, nulle ou vide, ACE dans l'ordre, `MAXIMUM_ALLOWED`), NtAccessCheck (`sys::security`, le vrai
  résultat : `CheckTokenMembership` d'Inno trouve Administrators). Io : l'effacement, FileDispositionInformation et
  FILE_DELETE_ON_CLOSE (`Volume::handle_opened`, `set_delete_pending`, `cleanup` : le FCB d'un fichier ouvert, ses
  objets fichiers qui ont un handle ; `File::handle_opened` après le handle de NtCreateFile, la procédure de
  fermeture du type `File`), `STATUS_DELETE_PENDING` à l'ouverture ; FAT : `FatVolume::delete_entry` (l'entrée, son
  nom long même sur deux clusters, la chaîne), `FatMount::delete`, `is_empty_directory`. Le banc imprime le début du
  journal de l'installeur et ses lignes d'erreur, et répond par le bouton par défaut (DM_GETDEFID). KeePass,
  Notepad++, AbiWord et Dev-C++ s'installent, leurs programmes démarrent ; WinMerge revient en arrière (RegSvr32
  rend 3), PeaZip et GIMP (Inno 5.4) finissent sur STATUS_BAD_STACK ; planchers des sept scénarios relevés. Tests
  hôte : `access::tests` (se), `write_tests::a_deleted_entry_takes_its_long_name_across_clusters`,
  `a_file_goes_with_the_last_handle_once_its_deletion_is_pending`. **Suite** : l'accès mémoire (0xC0000005) des
  programmes installés (une trace de `sys::exceptions`), STATUS_BAD_STACK d'Inno 5.4, l'enregistrement de DLL de
  WinMerge, le renommage (FileRenameInformation), EReadError de Dev-C++.

- **Les quatre Inno Setup du banc passent leur fichier temporaire** (`claude/inspiring-allen-8bb1b7`, sur
  `claude/m7-test-bench`, M7, [`compat/applications.md`](compat/applications.md#les-quatre-inno-setup-le-2026-11-18) ;
  demandé le 2026-11-18, premier point du bilan). KeePass, WinMerge, PeaZip et GIMP s'arrêtaient sur « Unable to
  create a temporary file » : `SetEndOfFile` envoie FileAllocationInformation après FileEndOfFileInformation, sans
  handler. Io : `File::set_allocation_size` (sous la fin, le fichier est coupé ; au-dessus, la place est vérifiée,
  pas gardée) et `File::attribute_tag_information` (FileAttributeTagInformation, l'étiquette 0), dans
  NtSetInformationFile et NtQueryInformationFile (`sys::file`) ; `abi::file::FileAttributeTagInformation`. Le
  chargeur d'Inno attendait ensuite sans fin, après `setup.tmp` : `win32k::queue` gardait le bit de changement de
  `QS_SENDMESSAGE` après le dernier message envoyé, et `MsgWaitForMultipleObjects(QS_ALLINPUT)` rendait sans
  attendre ; il tombe maintenant avec son bit de réveil (ClearMsgBitsMask). Les quatre écrivent leur journal et
  s'arrêtent sur les droits d'administrateur (`CheckTokenMembership` : NtAccessCheck), le chargeur rend 1 en 11 à
  27 s ; planchers relevés (version d'Inno, installeur d'origine, fin du chargeur ; « Unable to create a temporary
  file » et l'arrêt par le banc interdits). Tests hôte : `write_tests::set_end_of_file_sets_the_allocation_too`,
  `queue::tests::the_last_sent_message_taken_clears_its_change_bit`, le NTFS en lecture seule. **Suite** :
  NtAccessCheck (les quatre Inno, Notepad++), puis la suppression (FileDispositionInformation, classe 0xd : le
  `setup.tmp` reste dans `C:\WINDOWS\TEMP` ; NSIS en a besoin pour son dossier de plugins).

- **Le banc d'essai des applications du M7** (`claude/m7-test-bench`, M7,
  [`compat/applications.md`](compat/applications.md#le-banc-dessai) ; demandé le 2026-11-17, sur la PR 142).
  `cargo xtask fetch-apps` (`xtask/src/apps.rs` : les dix installeurs épinglés, vérifiés par taille et SHA-256,
  estampillés) ; la clé de scénario `app = ID` : un disque système plus grand (`mkfat --free-mib` et `@LISTE`,
  `fatfs::build_with_free`) avec tout l'arbre de ReactOS (`userland::whole_tree`), l'installeur et
  `C:\APPS\PROBE.TXT`, la mémoire de QEMU de l'application ; `APPBENCH.EXE` (`tests/native/appbench.c`) installe
  en silencieux, répond aux boîtes figées, relance visible un NSIS qui échoue, imprime fenêtres, journal et
  fichiers, puis lance le programme installé. Dix scénarios `app-<id>` (AMD), sautés sans les installeurs ; leur
  plancher : l'installeur démarre (Dev-C++ : ses fichiers et son programme). Bilan : aucune application ne
  s'installe ; NtSetInformationFile classe 0x13 (les quatre Inno Setup), le dossier de plugins de NSIS
  (NtQueryInformationFile classe 0x23 ?), NtLockFile (`msiexec`), SumatraPDF (accès mémoire après
  ProcessDebugPort), Dev-C++ (EReadError, GDI et USER manquants), la lenteur des gros fichiers. Tests hôte :
  `apps`, `mkfat`, `fatfs` (`build_with_free`), `scenario` (clé `app`). Suite complète (2026-11-18, en trois
  passages, coupés par des redémarrages de l'hôte) : 154 passages ; `rostests` à 43/84 sous son plancher de 44
  (la vitesse de cet hôte, déjà connu), `ntfs-readonly` sauté (pas de `mkntfs`) ; `folder-view` et `minmax`
  (Intel) ne passent que lancés seuls, hors de la charge d'autres QEMU. **Suite** : corriger ces blocages dans
  l'ordre du bilan, en remontant le plancher de chaque application débloquée.

- **Démarrer sur un vrai PC** (`claude/real-hardware-boot` ; demandé le 2026-11-18). Une clé USB écrite par Rufus
  (image du bureau de ReactOS, partition EFI saine) s'arrêtait au chargeur sur un Dell Inspiron 15 3530 (i7-1355U,
  32 Gio, Iris Xe, Secure Boot désactivé). Cause : le chargeur a pour base préférée `0x1_4000_0000` ; avec de la RAM
  à cette adresse, le firmware l'y charge, hors de la projection identité [0, 4 Gio) : au changement de CR3, son code
  disparaît et le firmware s'arrête sur l'exception. Corrigé (`boot/loader`) : CR3 est changé par un tremplin copié
  sous 4 Gio (`TRAMPOLINE`) ; tout ce que le noyau atteint par la HHDM (tables des pages, `BootInfo`, pile,
  disque RAM, image du noyau, symboles) est alloué sous 4 Gio (`memory::allocate_low`) ; le framebuffer est projeté à
  `HHDM_OFFSET + base` quand il est au-delà (`paging::map_framebuffer` : celui de l'Iris Xe est à 256 Gio) ; la
  console du firmware reste ouverte (GOP sans ouverture exclusive) et le chargeur y écrit où il est chargé, le mode
  de l'APIC, la RAM, puis un message de panique. Scénario `high-memory` (8 Gio, clé `memory = MiB` de `xtask`) :
  l'ancien chargeur s'y arrête dans le firmware, le nouveau va au bout. Côté HAL (`hal::timer`), deux différences
  d'un vrai PC, sans test dans QEMU (OVMF laisse l'xAPIC, le PIT compte) : l'APIC en mode x2APIC laissé par le
  firmware (registres en MSR, `x2apic_msr`) et un PIT arrêté par le chipset (les fréquences du cristal de CPUID
  0x15, `crystal_rates`, avec un avertissement) ; LINT0 en ExtINT et LINT1 en NMI sont programmés (le 8259 du clavier
  passe par LINT0). Sur ce Dell : clavier interne en PS/2 (il doit marcher), pavé tactile Goodix en I2C et souris
  USB sans pilote (pas de pointeur), NVMe sans pilote (Mino tourne en mémoire, depuis la clé). Essayé le
  2026-11-18 : le Dell démarre normalement depuis la clé. **Suite** : un pilote du pavé tactile (I2C HID) ou de
  l'USB pour avoir un pointeur ; un STOP sur un autre PC se photographie (pas de port série).

- **SetActiveWindow** (`claude/new-session-696xfc`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 46 ;
  demandé après la PR 143). Mes étapes 44 et 45 (ChangeDisplaySettings, EnableWindow, le panneau Affichage)
  doublaient la PR 143, fusionnée pendant qu'elles étaient en cours : abandonnées. Reste ce que `main` n'avait pas :
  NtUserSetActiveWindow (`input::set_active`, UserSetActiveWindow ; une dette de l'entrée de la résolution), qu'EndDialog
  appelle pour rendre l'activation au propriétaire d'une boîte modale. Scénario `enable-window`
  (`tests/native/enable1.c`, huit étapes, AMD et Intel), qui met aussi à l'épreuve l'EnableWindow de la PR 143.
  **Écarts** : SetActiveWindow prend toujours le premier plan (IsAllowedFGActive) ; `spwndActivePrev` pas gardé.
  Huit mutations détectées (cinq de SetActiveWindow, trois de l'EnableWindow de la PR 143). Suite complète sur
  `main` après les PR 144 et 147 (14a5836) : 1202 tests hôte, 158 runs de démarrage, tous passés (`rostests` 44/84,
  `rostests-kernel32` 16/29, à leurs planchers).

- **Le presse-papiers** (`claude/practical-lumiere-ac5a26`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 45 ; demandé : il est dans la portée du M6 et c'est un préalable au M7 ; l'étape 44 est celle de la
  résolution, sur `claude/display-resolution`). `win32k::clipboard` (un presse-papiers par station,
  `WindowStation::with_clipboard`, les stations vivantes dans `winsta::stations` ; ses données dans des objets
  `TYPE_CLIPDATA` de la table des handles USER) et `sys::clipboard` : NtUserOpenClipboard, NtUserCloseClipboard,
  NtUserEmptyClipboard, NtUserSetClipboardData, NtUserGetClipboardData, NtUserIsClipboardFormatAvailable,
  NtUserCountClipboardFormats, NtUserGetClipboardOwner, NtUserGetOpenClipboardWindow, NtUserGetClipboardViewer,
  NtUserGetClipboardSequenceNumber, NtUserGetClipboardFormatName, NtUserGetPriorityClipboardFormat,
  NtUserSetClipboardViewer, NtUserChangeClipboardChain, NtUserConvertMemHandle, NtUserCreateLocalMemHandle,
  EnumClipboardFormats (ONEPARAM_ROUTINE_ENUMCLIPBOARDFORMATS, 0x25) ; CF_LOCALE fait par le noyau, CF_TEXT,
  CF_OEMTEXT et CF_UNICODETEXT synthétisés par `user32` ; WM_DESTROYCLIPBOARD, WM_RENDERFORMAT (d'un processus à
  l'autre), WM_RENDERALLFORMATS, WM_DRAWCLIPBOARD, WM_CHANGECBCHAIN ; les rappels de `win32k::destroy`
  (`clipboard::release_owner`, `forget_window`, `thread_exit`, et les `TYPE_CLIPDATA` d'un processus fini). ReactOS
  sert de spécification ; là où il s'écarte d'XP, le test `clipboard.c` de Wine (vérifié sous Windows) : ouverture
  par fenêtre, WM_DESTROYCLIPBOARD avant le vidage, numéros de séquence, qui peut appeler SetClipboardData, la fin
  d'un thread qui ferme ce qu'il a ouvert (les écarts sont dans l'étape 45). **Choix** : les données posées
  survivent à la fin de leur processus (XP : on colle ce qu'a copié un programme fermé) ; seuls les formats encore
  différés partent avec leur propriétaire. Vu en chemin, corrigé : `QS_SENDMESSAGE` restait levé parmi les bits de
  changement après le dernier message envoyé (`queue::QueueState::refresh`) : MsgWaitForMultipleObjects de `user32`
  rendait aussitôt chez tout thread qui avait reçu un message d'un autre thread, sans jamais attendre ; et
  `TEB.CurrentLocale` restait à 0 (`ps::ethread::create_teb` : GetThreadLocale rendait 0 ; l'auto-test des processus
  de Ps le vérifie). Tests : hôte (`clipboard`, 14 ; `queue::the_last_sent_message_out_clears_its_change_bit` ;
  `abi`) ; scénarios `clipboard` (`tests/native/clip1.c`, l'écrivain et le lecteur, deux processus) et
  `notepad-clipboard` (`tests/native/npclip1.c` : « Mino », Ctrl+A, Ctrl+C, Fin, Ctrl+V deux fois, Ctrl+A, Ctrl+C :
  « MinoMinoMino »), AMD et Intel. Vingt mutations détectées (liste dans l'étape 45). Lint propre ; toute la
  suite : 1192 tests hôte, 147 runs de démarrage sur 148 (`ntfs-readonly` sauté faute de `mkntfs`) : `rostests` à
  43/84 sous son plancher de 44, comme
  `main` sur cet hôte (l'apitest NtProtectVirtualMemory hors délai), `rostests-kernel32` à 16/29 ; `persistence`
  (AMD), arrêté avant la première ligne du noyau pendant la suite, passe relancé seul.
  **Suite** : CF_BITMAP, CF_DIB, CF_PALETTE et les métafichiers (objets de GDI rendus publics, synthèses de GDI),
  les auditeurs de Vista, les données dans le pool paginé ; mesurer si `explorer` et les autres programmes qui
  attendent par MsgWaitForMultipleObjects tournaient à vide avant le correctif de `QS_SENDMESSAGE` (sous
  VirtualBox, la charge du processeur).

- **Le changement de résolution : le troisième critère du M6 est coché** (`claude/display-resolution`, partie de
  `main` 93197f3 puis fusionnée avec `main` c16673b (PR 138 et 139), puis 5ca4cab (PR 140 et 141), puis ec13720 (PR 142) ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 44). Le pilote `drivers/video/bochs-dispi` (le VGA standard de QEMU, le VBoxVGA de VirtualBox : Bochs DISPI
  par `hal::bochs`, le framebuffer sur la barre 0 PCI par `hal::pci::memory_bar`, GETCAPS et la mémoire vidéo ; 19
  modes à 32 bits de 640×480 à 2560×1600 sous QEMU, plus celui du micrologiciel), préféré à `gopfb`, redevenu fixe
  (le `set_mode` qu'on lui avait ajouté pour `test-resolution` est passé à `bochs-dispi`) ; la console de démarrage
  suit le mode pour l'écran STOP. `abi::display` (`DEVMODEW` de 220 octets, `DISPLAY_DEVICEW`, CDS_*, DISP_CHANGE_*,
  DM_*). `win32k::display_settings` : `\\.\DISPLAY1` et son moniteur, les modes du pilote en `DEVMODEW`, `find_mode`
  (LDEVOBJ_bProbeAndCaptureDevmode), `switch` et `apply` (métriques par `metrics::write_screen`, moniteur, capacités
  de l'écran, pointeur, fenêtre de chaque bureau de la station interactive, DC du cache et DC ouverts sur l'écran ;
  WM_DISPLAYCHANGE aux fenêtres de premier niveau, 100 ms chacune ; tout repeint). `sys::display` :
  NtUserEnumDisplayDevices, NtUserEnumDisplaySettings (l'ancien rendait 1/0, deux succès pour `NT_SUCCESS`, et
  écrivait la largeur à l'octet 164), NtUserChangeDisplaySettings ; le registre (`Control\Video\{4D494E4F-…}\0000`,
  réécrit dans son fichier ; `HARDWARE\DEVICEMAP\VIDEO`) repris au démarrage. Pour le panneau : EnableWindow
  (NtUserCallTwoParam 0x60, `window::enable_window`) et NtGdiTransparentBlt (`gdi::bitblt::transparent_blt`,
  l'aperçu du moniteur) ; `desk.cpl` et `rundll32.exe` sur le disque des scénarios. `xtask` : `screen-size = L H`.
  Scénarios `display-mode` (`tests/native/display1.c` : énumération, refus, 800×600 par ChangeDisplaySettings avec
  métriques, WM_DISPLAYCHANGE à deux threads, moniteur, bureau, devcaps, pointeur, registre, capture 800×600) et
  `display-panel` (`tests/native/display2.c` : le vrai panneau Affichage, Alt+S, Origine, Entrée, puis Alt+Y dans
  « Display Settings » : 640×480, registre compris, capture 640×480), et le critère lui-même, `display-desktop`
  (depuis le bureau d'`explorer` après le logon : Win+R, « control desk.cpl,,3 » ; `control.exe` sur le disque ;
  la barre des tâches se replace d'elle-même au bas de l'écran de 640×480), AMD et Intel. Corrigé en chemin : le fond
  du bureau (`window::paint_desktop`) se peignait par-dessus les fenêtres et recouvrait parfois la barre des tâches
  qu'`explorer` venait de replacer (deux runs sur dix de `display-desktop`) : il est coupé aux fenêtres filles
  (WS_CLIPCHILDREN) ; WM_DISPLAYCHANGE resté sans réponse 100 ms est livré plus tard (comme Windows, pas ReactOS) ;
  Win+R attend 15 s après le bureau (une fois sur quatre, il arrivait trop tôt). Vingt mutations détectées (quatorze par
  `display-mode`, quatre par `display-panel`, deux par `display-desktop` : la liste dans l'étape 44).
  EnableWindow change les attentes de `desktop-launch` : End Task et Switch To du Gestionnaire des tâches sont
  maintenant activés pour la tâche sélectionnée (comme XP), l'icône sélectionnée mêlée au surlignage (8491B4, le
  blanc mêlé à moitié à 0A246A) ; le texte désactivé reste vérifié par `dialog`.
  Case cochée dans `05-feuille-de-route.md` : **les trois critères du M6 sont cochés**. Lint propre ;
  toute la suite : 1186 tests hôte, 149 runs de démarrage sur 150 (`rostests` à 43/84 sous son plancher de 44, l'écart
  connu de cet hôte, NtProtectVirtualMemory ; `rostests-kernel32` 16/29 ; `ntfs-readonly` sauté, sans `mkntfs`).
  **Tâche de diagnostic** (règle 9) : MsgWaitForMultipleObjects d'un thread qui a reçu un message envoyé rend
  aussitôt « entrée », sans fin (3,8 millions de tours en 180 s, même avec le seul QS_SENDMESSAGE) : l'événement de
  la file reste signalé. Piste, à vérifier : les bits « changés » de `win32k::queue`, que co_IntPeekMessage efface à
  chaque PeekMessage et co_MsqDispatchOneSentMessage pour QS_SENDMESSAGE quand la liste des envoyés se vide (et
  `queue::input_event` qui signale l'événement d'après eux). La sonde du
  panneau tournait ainsi et affamait `rundll32` (plus d'une minute avant le panneau) ; contournée dans
  `display2.c` (WaitForSingleObject, sa fenêtre dans un second thread). À corriger avec un test qui l'aurait vu
  (`msgwait`). Le correctif de `QS_SENDMESSAGE` de l'entrée du presse-papiers (`queue::QueueState::refresh`, test
  `queue::the_last_sent_message_out_clears_its_change_bit`) vise ce symptôme : vérifier que `display2.c` peut se
  passer de son contournement.
  **Dettes** : NtGdiPolyPolyDraw, NtGdiSetLayout, NtUserSetParent, SPI_GETKEYBOARDCUES (0x100A),
  NtUserSetThreadState, NtUserSetActiveWindow (vus dans le panneau, sans effet sur le
  parcours) ; ClipCursor ; le
  `VisRectRegion` chez le client d'un DC ouvert sur l'écran ; « Advanced… » du panneau ; essayer sous VirtualBox (VBoxVGA : la mémoire vidéo n'est pas lue,
  seuls les modes qui tiennent où celui du micrologiciel tient).

- **La liste des dix applications du M7** (`claude/m7-applications`, M7,
  [`compat/applications.md`](compat/applications.md#la-liste-du-m7-premier-critère) ; demandé le 2026-11-17).
  Le premier critère du M7 a sa liste : 7-Zip 9.20 (MSI), Notepad++ 7.9.2 (NSIS), KeePass 1.18, WinMerge 2.12.4,
  SumatraPDF 2.5.2, AbiWord 2.4.1 (NSIS), PeaZip 3.9.1, Dev-C++ 4.9.9.2 (NSIS), GIMP 2.6.12 (Inno Setup pour les
  quatre autres) et Apache OpenOffice 4.1.17. Chaque installeur vient de la source officielle de son projet, son
  type est lu dans le fichier, son SHA-256 est noté ; les fichiers sont dans `third_party/apps/` de la machine qui
  les a téléchargés (pas dans Git). Écarts : Notepad++ 7.9.2 et Apache OpenOffice 4.1.17 sont des versions
  récentes qui tournent sur XP (les versions de l'époque ne sont plus servies, ou trop lentement) ; aucune n'a
  d'installeur InstallShield, que la feuille de route nomme (à trancher). **Suite** : une commande `xtask` qui
  télécharge et vérifie les installeurs ; les DLL importées par chaque application installée ; un scénario par
  application, de 7-Zip (MSI) à OpenOffice.

- **Activer la fenêtre d'un autre thread (WM_ASYNC_SETACTIVEWINDOW)** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 43 ; demandé après l'étape 42). Activer la fenêtre d'un
  autre thread ne lui envoyait ni WM_NCACTIVATE, ni WM_ACTIVATE, ni WM_SETFOCUS (le noyau peignait son cadre), et le
  thread qui perdait le premier plan gardait sa fenêtre active, sans WM_ACTIVATE inactif ni WM_KILLFOCUS. Comme
  co_IntSetForegroundMessageQueue, la file tient des événements (`queue::QueueEvent` : `Activate`, POSTEVENT_SAW,
  et `Deactivate`, POSTEVENT_DAW), traités dans le thread par PeekMessage, GetMessage et WaitMessage après les
  messages postés et les entrées (`queue::process_events`) : `input::activate_event` (IntActivateWindow) et
  `input::deactivate_thread` (IntDeactivateWindow), tout de suite au thread courant ; `input::set_active_window`
  (co_IntSetActiveWindow) ; les désactivations attendues partent quand le thread regagne le premier plan, les
  activations attendues quand il s'active lui-même (FindRemoveEventMsg). WM_ACTIVATEAPP va à chaque thread dans son
  thread. **Écarts** : WM_ACTIVATEAPP (TRUE) porte le TID du thread qui perd le premier plan, et vient aussi quand la
  fenêtre était déjà active. Scénario `async-activate` (`tests/native/asyncact1.c`, AMD et Intel, cinq étapes dont
  les deux événements dépassés) ; tests hôte (`queue`, `input`). Avant le commit : `activate-app`,
  `foreground-minimized`, `window-menu`, `minmax`, `hotkey`, `destroy`, `logon`, `folder-view`, `console`, `cmd`,
  `notepad`, `keyboard` passent (AMD). Onze mutations détectées (dix par le scénario ; Ctrl, Alt et Maj par le test
  hôte seul). **Revue de la PR 140** (deux remarques de Codex sur `sizemove`, vérifiées et corrigées, étape 39 de
  `m6-fenetres.md`) : une flèche place la fenêtre tout de suite (avec Entrée déjà dans la file, le déplacement se
  perdait ; ReactOS a le même défaut) ; la boucle lit aussi WM_SYSKEYDOWN (`sizemove::loop_key` : une fenêtre
  réduite active n'a plus le clavier depuis l'étape 42 ; écart voulu avec ReactOS). `keyboard-move` a deux étapes
  de plus (8 : touches en file pendant que le thread dort ; 9 : la barre d'une fenêtre réduite active), trois
  mutations détectées. Suite complète sur `main` après la fusion de la PR 140 (2b634b8) : 1176 tests hôte, 146 runs
  de démarrage, tous passés.
  **Suite** : SetForegroundWindow d'une fenêtre cachée ; la règle du premier plan (CanForceFG,
  LockSetForegroundWindow) ; AttachThreadInput ; DefWindowProc de WM_xBUTTONDOWN qui oublie Alt (QF_FMENUSTATUS) ;
  Maj+F10 (WM_CONTEXTMENU du clavier) ; MENU_SuspendPopup ; WM_MOVING, WM_SIZING, le cadre en pointillés,
  SetCursorPos (TWOPARAM_ROUTINE_SETCURSORPOS) ; RemoveMenu et DeleteMenu de Close qui repeignent le bouton ;
  vérifier sous VirtualBox avec le Bloc-notes.

- **SetForegroundWindow d'une fenêtre réduite ; Entrée la rétablit** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 42 ; demandé après l'étape 41). SetForegroundWindow suivait
  la règle de co_WinPosActivateOtherWindow (`input::can_activate`) et refusait une fenêtre réduite ; il prend
  désormais toute fenêtre de premier niveau visible (`input::can_set_foreground`), comme co_IntSetForegroundWindow.
  Activée, une fenêtre réduite n'a pas le clavier (`input::activation_takes_focus`, co_IntSetActiveWindow : personne
  ne l'a, aussi après un clic sur sa barre ou pour une fenêtre d'un autre thread) et ses touches lui vont en touches
  système (déjà fait : `input::send_key`) ; WM_ACTIVATE dit dans son mot haut si la fenêtre est réduite
  (`input::activate_wparam`, à l'activation comme à la désactivation). Entrée sur une fenêtre réduite (son
  WM_SYSCHAR) poste SC_RESTORE (`defwnd::key_menu`, `KeyMenu::Restore`, `defwnd::post_sys_command`). **Écart** :
  une fenêtre cachée reste refusée (ReactOS l'active). Scénario `foreground-minimized` (`tests/native/fgmin1.c`, AMD
  et Intel : SetForegroundWindow, a, Alt+Espace et r, Entrée) ; tests hôte (`input`, `defwnd`). Six mutations
  détectées (la règle, le clavier, le mot haut, Entrée, le message posté). Lint propre ; toute la suite : 1173 tests
  hôte, 142 runs sur 144, rostests 44/84 et 16/29. Les deux runs manquants, `minmax` (AMD et Intel), attendaient
  l'ancienne suite de SW_RESTORE : la fenêtre, activée réduite par le SW_RESTORE refusé, avait alors le clavier ;
  personne ne l'a plus, et SW_RESTORE envoie WM_SETFOCUS avant WM_ACTIVATE (co_WinPosShowWindow : co_UserSetFocus,
  puis WM_ACTIVATE). L'attente est corrigée (11 messages, `0007 0006`) ; `minmax` passe sur AMD et Intel.
  La suite : l'entrée de WM_ASYNC_SETACTIVEWINDOW, au-dessus.

- **Le bouton de fermeture grisé quand Close l'est** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 41 ; demandé après l'étape 40). `sysmenu::close_enabled`
  (`close_rule`) : Close actif pour une fenêtre WS_SYSMENU sans CS_NOCLOSE dont l'item Close n'est ni grisé, ni
  désactivé, ni absent ; le menu système pas créé pour le lire (le gabarit, actif, tant qu'il n'existe pas). Le
  dessin (`nonclient::caption_button_places`, `frame_ops`, `caption_button_ops` : un paramètre `close_enabled`), le
  clic (`sizemove::button_command` : rien sur un bouton grisé), le double-clic sur l'icône ; EnableMenuItem d'une
  commande du système dans le menu de GetSystemMenu repeint les boutons du titre (`menu::enable`,
  `changes_caption_buttons`, `Menus::system_owner`, `paint::draw_caption_buttons`). Alt+F4 ne regarde que
  CS_NOCLOSE, comme ReactOS. Scénario `close-button` (`tests/native/closebtn1.c`, AMD et Intel : les symboles lus par
  GetPixel) ; tests hôte. Huit mutations détectées. Lint propre ; toute la suite : 1171 tests hôte, 141 runs sur 142,
  rostests 44/84 et 16/29. Le run manquant, `installer-finish` (AMD), s'est arrêté sur `[setup] copy failed:
  c0000185` (STATUS_IO_DEVICE_ERROR à l'écriture du disque ATA) quand l'hôte n'avait plus que 4,5 Gio libres ; relancé
  seul après avoir libéré de la place (le `target/` d'un vieux worktree, `/home/user/wtc`), il passe. Le lien avec la
  place n'est pas prouvé : si l'erreur revient avec de la place, c'est à diagnostiquer.
  La suite : l'entrée de SetForegroundWindow d'une fenêtre réduite, au-dessus.

- **← et → entre le menu de la fenêtre et la barre** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 40 ; demandé après l'étape 39). `menutrack::do_next_menu`
  (MENU_DoNextMenu) : aux bouts du menu suivi (`menutrack::at_menu_end` : ← sur le premier item, → sur le dernier,
  les items de MDI sautés), WM_NEXTMENU à la propriétaire (`abi::menu::MdiNextMenu32`, `wm::NEXTMENU`) ; sans
  réponse, de la barre au menu de la fenêtre et retour (← arrive sur le dernier item de la barre) ; une réponse (la
  barre ou le menu de la fenêtre d'une autre fenêtre) y fait passer le suivi, cette fenêtre devenant la
  propriétaire. Branché dans `key_left` et `key_right` (MENU_KeyLeft, MENU_KeyRight). **Écart voulu** : une réponse
  par GetSystemMenu est acceptée (ReactOS la compare au menu d'un item). Scénario `next-menu`
  (`tests/native/nextmenu1.c`, AMD et Intel) ; tests hôte (`menutrack`). Sept mutations détectées ; une huitième a
  montré une ligne inutile, retirée (la barre a déjà sa fenêtre par SetMenu, `menu::attach`). Le scénario `menu`
  attendait encore que ← fasse le tour de la barre depuis File (étape 23, avant le menu de la fenêtre) : ses touches
  10 sont devenues `alt left left ret`. Lint propre ; toute la suite : 1169 tests hôte, 138 runs sur 140, les deux
  `menu` à l'ancienne attente, puis `menu` refait sur AMD et Intel avec la nouvelle ; rostests 44/84 et 16/29.
  La suite : l'entrée du bouton de fermeture, au-dessus.

- **Déplacer et redimensionner au clavier** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 39 ; demandé après l'étape 38). Move et Size du menu de la
  fenêtre (WM_SYSCOMMAND SC_MOVE, SC_SIZE sans endroit) : `sizemove::keyboard_start` (DefWndStartSizeMove : le
  curseur au milieu du titre pour déplacer ; pour redimensionner, une boucle attend une flèche, qui choisit un bord,
  ou la souris sur un bord ; Entrée, Échap ou un clic renoncent), puis la boucle de la souris (`sizemove::size_move`),
  où chaque flèche déplace le curseur de 8 pixels ; Entrée finit, Échap rend la place de départ ; les autres touches
  enfoncées sont mangées. `sizemove::can_size_move` : une fenêtre visible, pas agrandie, et pour Size un cadre épais et
  pas réduite. `mouse::set_cursor_pos` (UserSetCursorPos : le curseur placé et un WM_MOUSEMOVE brut, comme la souris).
  **Écart voulu** : la boucle de ReactOS finit sur un WM_MOUSEMOVE sans le bouton gauche, ce qui arrêterait le
  clavier au premier mouvement ; Mino ne finit qu'au relâchement, à Entrée ou à Échap. Scénario `keyboard-move`
  (`tests/native/kbdmove1.c`, AMD et Intel) ; tests hôte (`sizemove`). Sept mutations détectées (le curseur ailleurs
  qu'au titre, les flèches ignorées, Échap sans retour, Size d'un cadre fin ou une fenêtre cachée acceptés, aucun bord
  choisi, Échap sans renoncer, `set_cursor_pos` sans son mouvement). Trouvé en relisant, corrigé avant le commit :
  `i32::clamp` paniquait pour une fenêtre de largeur ou de hauteur nulle quand la souris cherche un bord
  (`sizemove::point_into`, comme ReactOS `min(max(..))` ; test hôte). Lint propre ; toute la suite : 1166 tests
  hôte, 137 runs de démarrage sur 138 : `rostests-kernel32` à 15/29 (l'apitest Pipes, ERROR_PIPE_LISTENING, la
  course notée par la PR 138), 16/29 relancé seul ; `keyboard-move` refait sur AMD et Intel après la correction.
  La suite : l'entrée de ← et →, au-dessus.

- **Le clic droit sur le titre** (`claude/new-session-696xfc`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 38 ; demandé après l'étape 37). Un clic droit sur le titre ou l'icône d'une fenêtre ouvre son menu système au
  point du relâchement : WM_NCRBUTTONDOWN (`sysmenu::nc_rbutton_down`, NC_HandleNCRButtonDown : la fenêtre prend la
  souris jusqu'au relâchement du bouton droit, puis WM_CONTEXTMENU si le bouton est relâché sur le titre, l'icône ou
  une barre de défilement) ; WM_CONTEXTMENU d'une fenêtre de premier niveau (`sysmenu::context_menu` : sur le titre ou
  l'icône, MENU_InitSysMenuPopup puis `menutrack::track_popup_menu` au point, les deux boutons depuis le titre, le
  gauche depuis l'icône ; une fenêtre fille le passe à son parent, ce que `user32` fait déjà) ; TrackPopupMenu d'un
  menu MNF_SYSMENU le met à l'état de sa fenêtre comme ouvert de l'icône (Close par défaut). `user32` fait lui-même
  WM_RBUTTONUP → WM_CONTEXTMENU dans la zone cliente. Constantes : `WM_CONTEXTMENU`, `MSGF_MAX`, `TPM_LEFTBUTTON`.
  Scénario `window-menu` étendu (étapes 7 à 9 de `tests/native/sysmenu1.c` : la zone cliente sans menu, le titre de
  la fenêtre agrandie puis r, le titre de la fenêtre rétablie puis le bouton droit sur Maximize ; la place du menu par
  WM_ENTERIDLE et GetMenuItemRect sans fenêtre), AMD et Intel ; test hôte `sysmenu`. Six mutations détectées (WM_NCRBUTTONDOWN ignoré, le relâchement sur le titre, le menu
  depuis la zone cliente, le menu ailleurs qu'au point, le bouton droit refusé, TrackPopupMenu sans l'état de la
  fenêtre). Lint propre ; toute la suite : 1160 tests hôte, 131 runs de démarrage sur 131 (rostests 44/84 et 16/29,
  aux planchers). `main` fusionné ensuite (PR 138, la fenêtre de dossier, qui a pris l'étape 36 : nos étapes sont
  devenues 37 et 38) : lint propre, 1162 tests hôte, 136 runs sur 136 (`rebar`, `caption`, `folder-view` compris),
  rostests 44/84 et 16/29.
  La suite : l'entrée du clavier, au-dessus.

- **Le menu de la fenêtre ; cacher la fenêtre active cède l'activation** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 37 ; demandé après la PR 131, la suite qu'elle annonçait).
  SW_HIDE de la fenêtre active passe l'activation et le clavier comme SW_MINIMIZE (`winpos::show_window`,
  co_WinPosShowWindow). Le menu système (`win32k::sysmenu` : IntGetSystemMenu, MENU_GetSystemMenu,
  IntSetSystemMenu, MENU_InitSysMenuPopup) : un menu d'un item dans `WND.SystemMenu`, son sous-menu le gabarit
  SYSMENU de `user32` (rappel LoadMenu) avec les glyphes HBMMENU_POPUP_*, MNS_CHECKORBMP, Close par défaut ;
  NtUserGetSystemMenu, NtUserSetSystemMenu ; HTSYSMENU (l'icône du titre, `defwnd::nc_hit_test`) ; le suivi
  (`menutrack` : le clic sur l'icône, SC_MOUSEMENU + HTSYSMENU ; Alt+Espace et une fenêtre réduite ou sans barre,
  SC_KEYMENU ; le menu sous l'icône, NC_GetSysPopupPos ; un second clic le referme ; le double-clic ferme la
  fenêtre) ; les glyphes de Marlett dans le menu (`menupopup`, `cxTextAlign`). Écarts voulus (créé au premier
  besoin, pas cloné, WM_INITMENU, le double-clic dans la boucle) dans l'étape 37. Scénario `window-menu`
  (`tests/native/sysmenu1.c`, AMD et Intel ; cinq mutations détectées) ; tests hôte (`sysmenu`, `menupopup`,
  `defwnd`). `gui` attend maintenant la désactivation de sa fenêtre cachée (seule de son thread : WM_NCACTIVATE,
  WM_ACTIVATE inactif, WM_KILLFOCUS). Lint propre ; toute la suite : 1159 tests hôte, 131 runs de démarrage sur 131
  (rostests 44/84 et 16/29, aux planchers). La suite : l'entrée du clic droit sur le titre, au-dessus.
- **La fenêtre de dossier montre ses fichiers** (`claude/folder-view`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 36 ; demandé : « sa barre d'adresse et sa liste de
  fichiers sont vides (NtUserLockWindowUpdate et NtUserDrawCaption manquent) »). La cause n'était ni l'un ni
  l'autre. Le `comctl32` de ReactOS demande SPI_GETNONCLIENTMETRICS avec la NONCLIENTMETRICSW de Vista (504 octets),
  que Mino refusait comme XP. Le ReBar de la barre d'adresse se faisait alors une police de n'importe quoi :
  l'en-tête de sa bande était large de millions de pixels, le ReBar haut de 32767, et la vue (SHELLDLL_DefView)
  était placée hors de la fenêtre. **Écart voulu avec XP** : 500 et 504 octets acceptés, comme ReactOS, qui ne lit
  pas `cbSize` (`sys::user`, `give_non_client_metrics`). Faits en chemin : NtUserGetComboBoxInfo (CB_GETCOMBOBOXINFO
  envoyé même à un ComboBox du système, un écart voulu), NtUserLockWindowUpdate (`win32k::dce::lock_window_update` :
  une fenêtre à la fois, DC et cadre sans rien à peindre, la fenêtre invalidée en entier au déverrouillage ; ReactOS
  n'a qu'un stub), NtUserDrawCaption (`win32k::paint::draw_caption`, `nonclient::caption_ops` : `DC_DRAWCAPTIONMD`
  repeint le cadre après WM_SETTEXT ; un titre dans un rectangle). `xtask` : le jeton `pause:MS` des `keys`.
  Tests : scénarios `rebar` (`tests/native/rebar1.c`), `caption` (`tests/native/caption1.c`), AMD et Intel ;
  `folder-view` (Win+R, `C:\WINDOWS` après le logon : barre d'adresse et vue blanches, barre d'état) ; hôte
  (`nonclient::caption_ops`, `xtask` : `pause_ms`) ; neuf mutations (détail dans l'étape 36). La barre d'état de
  `comctl32` a maintenant sa vraie police (`lfStatusFont`) : les pixels attendus de `notepad` sont refaits d'après
  les avances de Tahoma. Suite de démarrage : 128 runs sur 132 ; `rostests` 43/84 et `rostests-kernel32` 15/29
  sous leurs planchers, comme `main` sur cette machine (l'apitest Pipes est une course : ERROR_PIPE_LISTENING),
  `ntfs-readonly` sauté. **Suite** : ce que la
  fenêtre de dossier demande encore (NtUserSetActiveWindow, EnableWindow, NtUserSetParent, NtUserEnumDisplayMonitors,
  les chemins de GDI, NtNotifyChangeDirectoryFile), NtUserDrawCaptionTemp.

- **Réduire, agrandir, rétablir** (`claude/stoic-margulis-2f5356`, PR 131, partie de `claude/new-session-696xfc`
  `509ad05`, puis fusionnée avec la PR 134 le 2026-11-15 ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 35 ; demandé parce que sous VirtualBox les boutons Réduire
  et Agrandir du Bloc-notes et du gestionnaire des tâches étaient sans effet) : co_WinPosMinMaximize
  (`win32k::winpos::min_maximize`), la place gardée de chaque fenêtre (`winpos::InternalPos`, WinPosInitInternalPos),
  dont GetWindowPlacement et SetWindowPlacement tiennent compte (les écarts de l'étape 24 levés), ShowWindow de toutes
  ses commandes (`winpos::show_command`, `MinMax { cmd, swp }`), une fenêtre créée réduite ou agrandie
  (`window::create_window`), WM_QUERYOPEN, la place agrandie gardée comme `ptMaxPosition` de WM_GETMINMAXINFO
  (`window::min_max_info`) ; la fenêtre active réduite cède l'activation (`input::activate_other_min`,
  ActivateOtherWindowMin) et le clavier. Le cadre : le bouton du titre peint enfoncé pendant son suivi
  (`nonclient::caption_button_ops`, `paint::draw_caption_button`, `sizemove::track_button`), le bouton Réduire d'une
  fenêtre réduite la rétablit, le double-clic sur le titre (`defwnd::double_click`), les boutons d'une fenêtre réduite
  répondent à WM_NCHITTEST. **Choix sans shell** : MINIMIZEDMETRICS `iArrange` vaut `ARW_BOTTOMLEFT | ARW_RIGHT`
  (SM_ARRANGE 0, `metrics::Parameters::DEFAULT`), pas ARW_HIDE comme ReactOS : une fenêtre réduite devient une barre
  de titre à la première case libre en bas à gauche (`winpos::icon_slot`) au lieu de partir en (−32000, −32000) ;
  ARW_HIDE reste suivi pour quand un shell le demandera (SPI_SETMINIMIZEDMETRICS, pas encore). Les autres écarts
  voulus (SW_FORCEMINIMIZE réduit, (−1, −1) n'est pas une place pour SetWindowPlacement, le rectangle de
  co_WinPosMinMaximize, la première case libre) sont dans l'étape 35. Tests : hôte (`winpos`, `defwnd`, `sizemove`,
  `nonclient`) ; scénario `minmax` (`tests/native/minmax1.c` : ShowWindow, placements, puis la souris de QEMU sur
  les boutons et le titre ; pixels du cadre hors de l'écran, du bouton Rétablir enfoncé, de la barre réduite) sur
  AMD et Intel, que vingt mutations (une par comportement, liste dans l'étape 35) font échouer chacune ; `menu`,
  `notepad`, `desktop-launch` passent sur AMD et Intel ; lint propre, 1082 tests hôte. `gui` échouait à la base
  `509ad05` (l'ordre des WM_PAINT des sœurs) ; il passe une fois fusionnée avec la PR 134, qui a revu cet ordre.
  **Fusion avec la PR 134** (`a480aa0`) : conflits de documentation seuls (l'étape 26 devient la 35) ;
  `window::report_missing` retiré, sans appelant après la fusion (la PR 134 a fait HWND_MESSAGE, celle-ci les
  fenêtres créées réduites ou agrandies). Lint propre, 1154 tests hôte ; la suite de démarrage : 126 runs sur 127
  (`ntfs-readonly` sauté faute de `mkntfs`), seul `rostests` échoue, 43/84 sous son plancher de 44 (voir l'entrée
  des crochets plus bas : déjà vu sur la PR 134). **Vu, pas fait** : `window::link` place une fenêtre
  HWND_TOP au-dessus de la dernière de ses sœurs quand toutes sont WS_EX_TOPMOST (comme IntLinkHwnd de ReactOS) ;
  SW_HIDE de la fenêtre active ne cède toujours pas l'activation ; IntShowOwnedPopups (les fenêtres possédées d'une
  fenêtre réduite restent montrées), le crochet HCBT_MINMAX, `spwndActivePrev`, le menu de la fenêtre. **Suite** :
  vérifier sous VirtualBox avec le Bloc-notes et le gestionnaire des tâches (refaire l'image), puis le menu de la
  fenêtre (SC_MINIMIZE, SC_MAXIMIZE, SC_RESTORE par lui).

- **Le nom 8.3 de toute entrée FAT dans FileBothDirectoryInformation** (`claude/new-session-696xfc`, PR 134, suite des
  entrées ci-dessous ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 34). Comme `vfatfs`,
  `FatMount::entries` donne le nom 8.3 de chaque entrée (drapeaux de casse appliqués, `.` et `..` compris), pas
  seulement à côté d'un nom long : le choix du 2026-11-06 (`8e5103f`, nom vide pour un nom déjà en 8.3) est
  abandonné à la demande du mainteneur. La sonde de `dir` attend `alternate NTDLL.DLL`, crée `readme.txt` et `Recent`
  et les relit par FindFirstFileW (`CreateDirectoryW` ajouté à `tests/native/kernel32.def`). Tests : hôte
  (`a_directory_is_enumerated`, `a_volume_creates_a_mixed_case_name_in_its_case`) ; une mutation (l'ancienne règle :
  les deux tests hôte et `dir`). Les trois commits de la casse des noms 8.3 (écrits sur
  `claude/blissful-herschel-4bf0cc`) rejoués sur la PR 134 (`b2c89ef`), leur étape devenue la 34 : 1146 tests hôte,
  `cargo xtask lint` propre ; `smoke`, `dir`, `cmd`, `notepad-save`, `notepad-saveas`, `section-cache`,
  `installer-finish`, `installed-boot`, `gpt-persistence` (AMD et Intel), `logon`, `persistence`,
  `registry-persistence` passent. `fsck.vfat` n'est pas sur l'hôte Windows (la CI le passe).

- **La même casse dans les images des outils** (`claude/new-session-696xfc`, PR 134, suite de l'entrée ci-dessous ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 34). `libs/fatfs` (ADR-022) tient maintenant la règle de
  `vfatfs` (`fatfs::image::case_flags`, `CASE_LOWER_BASE`, `CASE_LOWER_EXT`), qu'Io réexporte au lieu de la copier ;
  `fatfs::build` écrit les drapeaux de casse ou le nom long d'un nom que le 8.3 tient. `xtask` donne déjà en
  majuscules les noms de l'espace utilisateur ; l'ESP de l'image GPT tient `kernel.elf` et `fat.img` avec les
  drapeaux 0x18 (le micrologiciel et Io les ouvrent sans casse ; l'installateur les recopie tels quels). Tests : hôte
  (`fatfs` : les sept règles dans une image relue par le lecteur du noyau ; `xtask/src/fat32.rs` parcourt `Recent`
  et `readme.txt`) ; trois mutations (règle réduite à l'entrée seule : les tests de `fatfs` et d'Io ; octet 12 non
  écrit ; casse mixte sans nom long). 1121 tests hôte, lint propre ; `smoke`, `dir`, `cmd`, `notepad-saveas`,
  `installer-finish`, `installed-boot`, `installed-persistence`, `gpt-persistence` (AMD et Intel), `persistence`,
  `registry-persistence`, `logon` passent.

- **La casse des noms que le format 8.3 tient** (`claude/new-session-696xfc`, PR 134 ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 34). La
  barre des emplacements de la boîte Enregistrer sous montrait « RECENT » : Io créait tout nom que le 8.3 tient avec
  sa seule entrée 8.3. Comme `vfatfs` de ReactOS (FATAddEntry ; le `fastfat` de l'arbre de ReactOS est l'exemple du
  WDK de Microsoft, à ne pas lire), `FatVolume::add_entry_long` garde la casse : entrée seule pour un nom tout en
  majuscules ; drapeaux de casse de NT (octet 12 : 0x08 base, 0x10 extension) pour une partie toute en minuscules,
  relus par `dir_entries` ; entrées de nom long devant l'entrée 8.3 en majuscules pour une casse mixte. Tests : deux
  tests hôte (`io` : les règles, l'octet 12, les entrées de nom long, `Recent` par `Volume::create` relu après un
  nouveau montage) ; `notepad-saveas` (deux pixels du texte « Recent » de la barre des emplacements) ; deux mutations
  (règle réduite à l'entrée seule : les deux tests hôte et `notepad-saveas` ; drapeaux non relus : les deux tests
  hôte). 1120 tests hôte ; `cargo xtask lint` propre ; `notepad-saveas`, `dir`, `cmd`, `installer-finish` (AMD et
  Intel), `persistence`, `registry-persistence`, `logon` passent. `fsck.vfat` n'est pas sur l'hôte Windows : les
  images n'y sont pas vérifiées par lui ; un lecteur à part (Python, hors dépôt) a relu celle de `logon` : 66 noms
  longs aux sommes justes, aucun nom 8.3 en double, les dossiers du profil dans leur casse. **Vu, pas fait** :
  `libs/fatfs` (l'image de `tools/mkfat`) écrivait aussi en majuscules tout nom que le 8.3 tient ; une entrée sans
  nom long ne rendait pas son nom 8.3 dans FileBothDirectoryInformation (faits : les deux entrées ci-dessus).

- **Ctrl+Alt+Suppr arrive à `winlogon` : les raccourcis clavier** (`claude/new-session-696xfc`, M6,
  [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe), « Ctrl+Alt+Suppr »). L'écran de ReactOS qui
  demande Ctrl+Alt+Suppr (après une fermeture de session, l'autologon ne servant qu'une fois, Maj enfoncée, ou un
  poste verrouillé) ne réagissait pas : `winlogon` attend la SAS comme un raccourci de sa fenêtre SAS, et
  NtUserRegisterHotKey manquait (« WL: Unable to register Ctrl+Alt+Del hotkey »). `win32k::hotkey` : RegisterHotKey,
  UnregisterHotKey, WM_HOTKEY au clavier (`input::send_key`), raccourcis retirés avec leur fenêtre et leur thread,
  Ctrl+Échap de la fenêtre du shell (SC_TASKLIST). Ctrl+Alt+Suppr ouvre « Security » ; verrouillé, « Unlock
  Computer » ; Win+R ouvre « Run ». Scénario `hotkey` (`tests/native/hotkey1.c`, AMD et Intel ; une mutation
  détectée) ; « WL: Unable to register Ctrl+Alt+Del hotkey » interdit dans `logon`. **Suite** : les fenêtres de
  crochet du shell (RegisterShellHookWindow : les boutons de la barre des tâches, HSHELL_TASKMAN pour que Ctrl+Échap
  ouvre le menu Démarrer), EnableWindow (TwoParam 0x60), Tab dans les boîtes de `msgina`.

- **La fenêtre de dossier d'`explorer` s'ouvre : SB_CTL et le sous-classement des contrôles du serveur**
  (`claude/new-session-696xfc`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 33 ;
  [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). Les PR 136 (les crochets) et 137 (le partage
  des octets d'un fichier entre ses sections) fusionnées ici. Un item de dossier du menu Démarrer tuait `explorer`
  (`int 3` dans `browseui`) : la liste de l'autocomplétion de la barre d'adresse (CAutoComplete) crée deux contrôles
  ScrollBar et ATL sous-classe sa poignée de taille ; win32k refusait SB_CTL et GWLP_WNDPROC d'une fenêtre à
  procédure du serveur, la liste n'était pas créée, CAutoComplete se relâchait une fois de trop et SHAutoComplete
  appelait une méthode virtuelle pure de l'objet détruit (diagnostic : la vtable de l'objet dans `EDX`, ses trois
  premiers emplacements `__cxa_pure_virtual` ; un journal temporaire de CreateWindowEx, retiré). Faits : SB_CTL
  (`win32k::scroll`, `abi::user::SbWndExtra32`) et IntGetWindowProc, IntSetWindowProc
  (`win32k::window::window_procedure`, `replace_procedure` ; sans CALLPROCDATA, toujours refusé pour une procédure du
  client dans l'autre jeu de caractères). Scénario `scroll-control` (`tests/native/sbctl1.c`, AMD et Intel) ; deux
  mutations détectées (SB_CTL refusé, procédure du serveur refusée). « My Documents » s'ouvre (titre, menus, barre
  d'outils). **Suite** : sa barre d'adresse et sa vue des fichiers, vides (NtUserLockWindowUpdate, NtUserDrawCaption
  manquent) ; le logon de ReactOS qui demande Ctrl+Alt+Suppr (NtUserRegisterHotKey absent : la SAS de `winlogon`).

- **Le menu Démarrer s'ouvre : le premier critère du M6 est atteint** (`claude/new-session-696xfc`, M6,
  [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). La branche des icônes
  (`claude/blissful-herschel-4bf0cc`) fusionnée ici : NtUserGetIconInfo, GetDIBits, StretchBlt, les images de
  `comctl32`, `shell32` enregistré ; les trois correctifs faits des deux côtés (NtUserGetAtomName, le ResultInfo de
  SendMessage, FileBasicInformation) gardent la version de cette branche ; `minoinit` enregistre en une étape, avant la
  ruche de Default User, les serveurs COM du disque (browseui et shell32 réussissent) ; ses étapes 29 à 31 de
  `m6-fenetres.md` deviennent 30 à 32. Avec la liste d'images du système, `explorer` crée son menu Démarrer et toute sa
  barre (zone de notification, horloge), son bureau montre ses icônes, et un clic sur Démarrer ouvre le menu (« BaseBar »,
  (2, 498)-(175, 776), Programs… Shut Down…). `xtask` : `screen-wait = SECONDES`, l'écran capturé de nouveau chaque
  seconde jusqu'à montrer les pixels. Scénario `logon` : le clic (`keys`), le menu ouvert et le bouton enfoncé
  (`screen-wait = 120`). Case cochée dans `05-feuille-de-route.md`. Capture `target/screenshots/menu-demarrer.png`.
  `cargo xtask lint` propre ; toute la suite : 1126 tests hôte, 119 runs de démarrage sur 119 (rostests 44/84 et
  16/29, aux planchers).
  **Dette** : le menu met 15 à 30 s à paraître la première fois, chaque icône copiant `shell32.dll` (10,9 Mo) dans une
  section de données (`sys::section`, `File::read_all`). **Suite** : partager les sections d'un même fichier (une
  copie par fichier) ; les crochets WH_GETMESSAGE et WH_MSGFILTER (le menu suivi) ; puis le troisième critère, la
  résolution (`bochs-dispi`, ChangeDisplaySettings, le panneau Affichage).

- **Le menu Démarrer suit la souris : les crochets** (`claude/start-menu-hooks`, sur la fusion locale des PR 134 et
  135 ; M6, premier critère, [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). Avec les icônes, un
  clic sur Démarrer ouvre le menu, mais il restait inerte : CMenuFocusManager de `shell32` le suit par un crochet
  WH_GETMESSAGE. `win32k::hook` (hook.c, callback.c) : objets `TYPE_HOOK` dans le tas du bureau
  (`abi::user::Hook32`, lu par CallNextHookEx de `user32`), chaînes par thread et par type, chaînes globales du
  bureau, `fsHooks` du `CLIENTINFO` et du `DESKTOPINFO` ; NtUserSetWindowsHookEx, NtUserSetWindowsHookAW,
  NtUserUnhookWindowsHookEx, NtUserCallNextHookEx (`phkCurrent`), NtUserCallMsgFilter ; USER32_CALLBACK_HOOKPROC ;
  WH_GETMESSAGE dans `queue::peek`, WH_SYSMSGFILTER puis WH_MSGFILTER dans la boucle des menus (MSGF_MENU) ; les
  autres types posés, pas appelés (journalisé). Et NtUserWindowFromPoint (co_WinPosSearchChildren), NtUserGetAncestor,
  NtUserGetForegroundWindow, SetForegroundWindow (NtUserCallHwndLock 0x5B). Dans VirtualBox : le menu s'ouvre, le
  survol ouvre les sous-menus, un clic exécute l'item (la première ouverture prenait 55 s : NtCreateSection relisait
  `shell32.dll` pour chaque icône ; 75 ms avec `claude/file-read-speed`) ; un item de dossier tue `explorer` (la fenêtre de dossier de
  `browseui` échoue après une barre de défilement contrôle, SB_CTL ; assertion, `int 3`). Scénario `hooks`
  (`tests/native/hook1.c`, AMD et Intel) ; sept mutations détectées (WH_GETMESSAGE ou MSGF_MENU retiré, crochets
  gardés à la fin du thread, ordre de la chaîne, `fsHooks` non publié, HTTRANSPARENT ignoré, SetForegroundWindow
  sans la fenêtre de premier niveau). Hôte : `win32k::hook` (chaînes, suivant, `fsHooks`, arguments du rappel).
  `cargo xtask lint` propre, 1130 tests hôte ; la suite de démarrage : `rostests` 43/84 sous son plancher (44), le
  même verdict, apitest par apitest, que la branche de la PR 135 seule.
  **Suite** : la fenêtre de dossier (SB_CTL, puis `browseui`) ; TrackMouseEvent, SPI_GETMENUSHOWDELAY,
  GetDoubleClickTime ; Ctrl+Échap (RegisterHotKey). La branche dépend des PR 134 et 135 (à rebaser une fois
  fusionnées).

- **Le bouton Démarrer d'`explorer` placé ; son menu attend les icônes** (`claude/new-session-696xfc`, M6, premier
  critère, [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). La barre des tâches place ses contrôles
  par DeferWindowPos, absent (« BeginDeferWindowPos failed », traywnd.cpp:1705) : le bouton gardait une taille nulle.
  `win32k::deferpos` (simplecall.c, winpos.c) : BeginDeferWindowPos (NtUserCallOneParam 0x1E, un lot
  `TYPE_SETWINDOWPOS` du processus, rendu à sa fin), NtUserDeferWindowPos (un déplacement par fenêtre, le second fondu
  dans le premier), NtUserEndDeferWindowPosEx (l'un après l'autre par SetWindowPos ; `bAsync` pas encore) ;
  NtUserSetWindowRgn sans région (SetWindowPos HWND_TOP, SWP_FRAMECHANGED ; une vraie région refusée, journalisée) ;
  NtUserRemoveProp. Le bouton « Start » s'affiche (celui de `user32` : pas de logo ni de comctl32 6, l'assemblage
  côte à côte manque). **Le menu Démarrer ne s'ouvre pas encore** : sa création (dans OnCreate de la barre) meurt dans
  SHGetImageList de `shell32` (CMenuToolbars.cpp:356), la liste d'images du système étant NULL faute des icônes
  (NtUserGetIconInfo, NtGdiCreateDIBitmapInternal, NtGdiGetDIBitsInternal, le travail d'une autre session) ; OnCreate
  s'arrête là (ni site de bandes ni zone de notification). Un clic sur Démarrer (essayé au moniteur de QEMU) donne
  traywnd.cpp:2997 (E_FAIL) et l'assertion d'ATL atlwin.h:1124 ; captures `target/screenshots/demarrer-bouton.png`
  et `demarrer-clic.png`. Tests : `defer-window-pos` (`defer1.c`, AMD et Intel, quatre mutations détectées), hôte
  (`win32k::deferpos`), `logon` (deux pixels du bouton, « BeginDeferWindowPos failed » interdit). `cargo xtask
  lint` propre ; toute la suite (`cargo xtask test`) : 1107 tests hôte, 117 runs de démarrage sur 117 (rostests 44/84
  et 16/29, aux planchers).
  **Suite** : les icônes d'abord (l'autre session), puis le menu Démarrer d'un clic : les crochets WH_GETMESSAGE et
  WH_MSGFILTER (CMenuFocusManager), SPI_SETWORKAREA, RegisterHotKey, FindWindowEx, SetParent.

- **La PR 133 (`claude/logon-explorer`) fusionnée dans `claude/new-session-696xfc`** (M6, premier critère,
  [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). Elle apporte les fenêtres message seul
  (`win32k::window::create_message_window`, `HWND_MESSAGE` ; scénario `gui`), DllRegisterServer des serveurs COM du
  disque dans `minoinit` (`browseui` et `rpcrt4` réussissent : CLSID_StartMenu et CLSID_RebarBandSite, qu'`explorer`
  crée ; `oleaut32`, `shdocvw`, `urlmon`, `shell32` échouent, à diagnostiquer) et FILE_BASIC_INFORMATION pris sur une
  limite de 4 octets (scénario `cmd`). Sa façon de mettre `explorer.exe` sur le disque (`WINDOWS_PROGRAMS`, sur tous
  les disques) cède la place à `shell = explorer` (`SHELL_FILES`), qui garde la copie de l'installateur sur sa cible ;
  son correctif attendu de NtUserGetAtomName est déjà ici. Le scénario `logon` garde les attendus des deux côtés.

- **explorer peint le fond de son bureau ; sa station ; les DC pris** (`claude/new-session-696xfc`, M6, premier
  critère, [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). NtUserPaintDesktop
  (`win32k::desktop::paint_desktop`, IntPaintDesktop sans papier peint : la boîte de découpage du DC prend le pinceau
  de la classe du bureau, COLOR_BACKGROUND, par PATCOPY ; `gdi::dc::fill_with_brush`). Le fond peint couvrait la
  barre des tâches : NtUserSetShellWindowEx échouait, le processus d'`explorer` n'ayant pas de station, parce que le
  chemin de bureau que `msgina` donne (`Default`) n'en nomme pas ; `win32k::startup::resolve_desktop` prend
  maintenant, comme IntResolveDesktop, la station héritée (ObFindHandleForObject : `ob::HandleTable::find_by_type`)
  ou WinSta0 selon le droit du processus (`default_station`) ; la station des services (`Service-0x…$`) reste à
  faire (`services.exe`, `lsass.exe`). Et un DC pris gardait la région de sa prise : `win32k::dce::reset_active_dcs`
  (DceResetActiveDCEs) la refait après chaque SetWindowPos, l'origine suivant la fenêtre déplacée. Tests :
  `paint-desktop` (`paintdsk1.c`), `dc-reset` (`dcreset1.c`, le programme lit l'écran), `logon` (« no startup
  desktop » interdit pour `userinit` et `explorer`, la barre visible au-dessus du fond peint), hôte (`ob`,
  `win32k::startup`, `win32k::desktop`) ; chacun échoue sans sa correction. `cargo xtask lint` propre, 1104 tests
  hôte ; toute la suite sur AMD : 65 sur 65 (rostests 44/84 et 16/29, aux planchers) ; sur Intel, `msg-wait`,
  `send-messages`, `activate-app`, `notepad-save`, `gui`, `menu` passent.
  **Suite** : les icônes du bureau (NtUserGetIconInfo, les détails des éléments), le papier peint
  (SPI_SETDESKWALLPAPER), la taille de « Progman » (1, 0)-(32768, 32767) à vérifier, la station des services ; le
  bouton Démarrer et ce que la barre demande.

- **La barre des emplacements de la boîte Enregistrer sous** (`claude/blissful-herschel-4bf0cc`, suite de l'entrée
  ci-dessous ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 32). « My Documents » et « My Computer »
  avaient le papier blanc : leurs CLSID manquaient sous HKCR, que DllRegisterServer de `shell32` écrit et que
  l'installation de ReactOS appelle (RegistrationPhase2). `minoinit.exe` enregistre maintenant `shell32` ; il fallait
  pour cela que NtQueryKey(KeyNameInformation) accepte un handle sans KEY_QUERY_VALUE (un droit quelconque, comme
  ReactOS : `ob::HandleTable::reference_as_with_any_access`), et que NtSetInformationFile(FileBasicInformation)
  accepte un tampon aligné sur 4 (CopyFileW du `NTUSER.DAT` de `Default User` échouait une fois les cadres de
  `minoinit` déplacés). La barre montre les cinq emplacements de ReactOS avec leurs icônes ; la boîte s'ouvre dans
  « My Documents », créé par l'enregistrement. Tests : hôte (`ob`) ; `dir` (les dates d'un fichier depuis un tampon
  aligné sur 4) ; `notepad-saveas` (sa sonde enregistre `shell32`, tape `C:\` ; un pixel de chaque icône) ; `logon`
  (`[minoinit] shell32.dll registered`) ; quatre mutations. **Vu, pas fait** : « Recent » s'affichait « RECENT » (Io créait un nom 8.3
  sans nom long : fait, étape 34 de `m6-fenetres.md`) ; les autres DLL de RegistrationPhase2.

- **Les images de `comctl32`** (`claude/blissful-herschel-4bf0cc`, suite de l'entrée ci-dessous ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 31). La barre d'outils de la boîte Enregistrer sous, sa
  barre des emplacements et les icônes des tâches du gestionnaire des tâches s'affichent justes : BitBlt et
  StretchBlt convertissent entre monochrome et couleurs (`gdi::bitblt::Convert`, la source monochrome lue au plus
  proche du noir ou du blanc : le texte lissé de DrawState) ; l'alpha des images de 32 bits passe (StretchDIBits le
  garde, les ROP avec source portent sur 32 bits, NtGdiCreateDIBitmapInternal, NtGdiAlphaBlend, `Pixel::Blend`
  prémultiplié) ; les DIB sections de 4 et 8 bits (`gdi::surface::Format::Indexed`) et GetDIBits de 4 et 8 bits
  (`gdi::dibits::default_palette`). Avec CreateDIBitmap, `user32` fait enfin le bitmap d'alpha des curseurs et icônes
  de 32 bits, qui se mélangent par leur alpha au lieu de leurs masques : les pixels des icônes des titres de `gui` et
  d'`icons` ont changé (recalculés à part depuis les ressources de `user32.dll`, identiques). Tests : hôte ; la sonde de `bitmap` (BitBlt monochrome, DIB section de 4 bits,
  CreateDIBitmap, GdiAlphaBlend) ; des pixels de `notepad-saveas` (la barre d'outils, l'icône « Desktop ») et de
  `desktop-launch` (l'icône de `cmd`). Douze mutations font chacune échouer un test (sans DIB section indexée, index réécrits à 0, table par défaut dans l'ancien ordre, sans conversion monochrome, source monochrome lue au noir exact, couleur de fond comparée avec son octet haut, StretchDIBits sans alpha, sans CreateDIBitmap, sans AlphaBlend, AlphaBlend sans l'alpha des pixels, ROP qui effacent l'alpha, alpha d'icône non prémultiplié). **Vu, pas fait** : les DIB sections de 1, 16 et 24 bits,
  DIB_PAL_COLORS, SetDIBits, MaskBlt ; « My Documents » et « My Computer » de la barre des emplacements montraient
  l'icône de document par défaut (fait : l'entrée ci-dessus).

- **La vue des fichiers de la boîte Enregistrer sous** (`claude/blissful-herschel-4bf0cc`, partie de `origin/main`
  `a4fa4c3` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 30). Sous VirtualBox la boîte « Save As »
  du Bloc-notes restait vide et son thread bouclait sur le cache d'icônes de `shell32`. Fait, dans l'ordre où la
  boîte bloquait : NtUserGetIconInfo (`win32k::cursor::icon_info`, copies des bitmaps par
  `gdi::surface::copy_bitmap`, module et ressource pour CopyImage(LR_COPYFROMRESOURCE)) ; NtUserGetAtomName écrit
  dans le tampon du UNICODE_STRING de l'appelant (il écrasait la pile de `user32` : exception dans le WM_INITDIALOG
  de la boîte ; à la fusion, la correction de `main` reste) ; un SendMessage qui échoue rend 0 dans `ResultInfo` (`user32` rendait sa variable non initialisée :
  CDefView croyait sa liste pleine de colonnes et s'arrêtait sur une assertion) ; GetDIBits (1 et 32 bits),
  StretchBlt, GetNearestColor, BI_BITFIELDS de StretchDIBits (la barre d'outils). La boîte montre `C:\` et ses
  icônes ; `notepad-save` attend la vue avant de taper. Tests : 1107 tests hôte ; nouveau scénario `notepad-saveas` (pixels des icônes) ; `icons`, `bitmap`, `listview` vérifient chaque correction ; quatorze mutations font chacune échouer un test ; `notepad`, `notepad-save`, `notepad-saveas`, `gui`, `icons`, `cursor`, `bitmap`, `desktop-launch`, `listview` passent sur AMD et Intel ; `cargo xtask lint` propre. `desktop-launch` vérifie la ligne choisie du gestionnaire des tâches après son texte : ses tâches ont maintenant des icônes (noires : sa liste d'images est de 4 bits par pixel), qui décalent le texte. **Vu, pas fait** (les images faites à l'étape 31, entrée
  ci-dessus) : NtUserGetClassName ;
  NtUserSetWindowsHookEx ; NtQueryDebugFilterState rend TRUE (les TRACE de ReactOS évalués).
- **Les lectures de fichiers accélérées : le menu Démarrer s'ouvre en 75 ms au lieu de 55 s**
  (`claude/file-read-speed`, depuis `main`). Mesuré dans VirtualBox (un profileur temporaire, jamais committé, qui
  compte le temps de chaque service d'`explorer` du clic à la pose du crochet du menu) : 55,2 des 55,3 s passaient
  dans 14 NtCreateSection, `shell32` ouvrant `shell32.dll` (11 Mio) comme fichier de données pour chaque icône, et
  NtCreateSection relisant le fichier entier (`File::read_all`), une commande ATA par secteur. Deux corrections :
  `BlockDevice::read_sectors` (une suite de secteurs en un appel : 256 secteurs par commande pour `io::disk::AtaDisk`,
  une copie pour le disque RAM, bornée par `PartitionDevice`) et `FatVolume::read` qui lit chaque suite de clusters
  contigus d'un coup (128 Kio au plus, droit dans le tampon de l'appelant) ; `io::section_cache` (le rôle des
  SECTION_OBJECT_POINTERS : `File::contents` reprend les octets qu'une section du même fichier inchangé tient encore,
  clés volume, entrée, taille, premier cluster ; sans référence forte ; `Volume::write` et `Volume::set_size`
  invalident avant et après, et ce qui est lu pendant un changement n'est pas gardé). Mesures du scénario
  `section-cache` (QEMU, Intel, avant / après) : une section de 2 Mio 524 / 504 ms (le transfert PIO domine dans
  QEMU, ~125 µs par secteur), une seconde section du même fichier 505 / 0 ms, `shell32.dll` en données 4853 / 1 ms ;
  dans VirtualBox, avec la branche des crochets (`claude/start-menu-hooks`), du clic au menu 55,3 s / 75 ms
  (NtCreateSection : 55,2 s / 2 ms). Tests hôte (`io::section_cache`, suites contiguës et fragmentées, appels comptés,
  partition), scénario `section-cache` (AMD et Intel) ; huit mutations détectées (contiguïté ignorée, décalage dans
  le cluster ignoré, invalidation retirée, lecture pendant un changement gardée, suite de partition non bornée,
  suites d'un cluster, cache jamais consulté ; une seule des deux invalidations retirée reste sans effet, voulu).
  **Suite** : le verrou du volume FAT est un `KSpinLock` tenu pendant toute la lecture (DISPATCH_LEVEL : une lecture
  longue gèle la machine, le pointeur compris) ; la pagination à la demande des sections (lire à la faute les seules
  pages touchées) ; le DMA ATA (bus master), le transfert PIO restant le coût de chaque secteur ; la suppression et
  le renommage, quand les volumes les feront, devront invalider le cache.

- **Le bureau d'`explorer` est créé, sous sa barre des tâches** (`claude/new-session-696xfc`, M6, premier critère,
  [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). Trois écarts : (1) MsgWaitForMultipleObjects
  échouait (WAIT_FAILED) faute de NtUserCallOneParam(ONEPARAM_ROUTINE_GETINPUTEVENT, 0x27) : chaque thread GUI reçoit
  à sa conversion un handle sur l'événement de sa file (`hEventQueueClient`, fermé à sa fin),
  `win32k::queue::input_event` (IntMsqSetWakeMask) le rend, NOPARAM_ROUTINE_MSQCLEARWAKEMASK rend TRUE (pas de masque
  de réveil à effacer ; les bits de réveil ne sont pas remis à zéro comme le fait ReactOS) ; `explorer` ne s'arrête
  plus à `desktop.cpp:193`, son thread du bureau crée le bureau ; (2) NtUserSetShellWindowEx (`win32k::shell`) : la
  fenêtre du shell et celle de son fond dans la station et le `DESKTOPINFO`, la première au bas de l'ordre Z, que
  SetWindowPos ne lui fait plus quitter, oubliées à leur destruction ; (3) SetWindowPos tenait pour découvert l'ancien
  rectangle moins le nouveau, rien quand seul l'ordre Z change : il compare maintenant les régions visibles avant et
  après (VisBefore moins VisAfter), la barre des tâches se repeint. Tests : `msg-wait` (`msgwait1.c` ; WAIT_FAILED
  sans la routine), `zorder` (`zorder1.c`, trois pixels ; l'ancien calcul laisse la fenêtre du dessous recouverte),
  `logon` (le Bureau de l'utilisateur parcouru, `desktop.cpp:193` et `atlcomcli.h` interdits, la barre visible :
  sans SetShellWindowEx le bureau la recouvre), hôte (`win32k::winsta`, un seul shell par station). Captures avant
  et après dans `target/screenshots/` (régénérées par `logon`). `cargo xtask lint` propre, 1101 tests hôte ; la suite
  complète a tourné avec le point suivant.
  **Suite** : faite au point précédent (le fond, la station) ; restent les icônes et le bouton Démarrer.

- **`explorer.exe` démarre ; NtUserGetAtomName écrasait la pile de `user32`** (`claude/new-session-696xfc`, M6,
  premier critère, [`compat/m6-logon.md`](compat/m6-logon.md#le-shell--explorerexe)). `explorer.exe` est sur le
  disque des scénarios qui le demandent (`shell = explorer`, `xtask/src/scenario.rs` ; `SHELL_FILES`,
  `xtask/src/userland.rs`, avec la fermeture de ses imports, `browseui` et `shdocvw`) : sur tous les disques, la
  copie de l'installateur ne tenait plus sur sa cible (`installer-finish`). `userinit` le lance. Il mourait dans la
  création de sa barre des tâches, « Shell_TrayWnd » dans ses registres sauvés et son adresse de retour :
  NtUserGetAtomName prend une UNICODE_STRING (useratom.c) que `user32` pose sur sa pile (ClassNameToVersion), et Mino
  y écrivait le nom entier, comme dans un tampon. Corrigé selon useratom.c (`win32k::atom::query_name`,
  `copied_name_units` : 255 caractères au plus, « #n » pour un atome entier, tronqué à `MaximumLength` avec son nul,
  0 pour un thread sans bureau) ; NtQueryInformationAtom rend aussi « #n ». `explorer` affiche maintenant sa barre
  des tâches (vide), puis s'arrête à son bureau (`desktop.cpp:193` : CDesktopThread::Initialize attend le thread du
  bureau par MsgWaitForMultipleObjects, dont l'événement de file, NtUserCallOneParam(GETINPUTEVENT, 0x27), manque :
  WAIT_FAILED, E_FAIL, puis le thread du bureau déréférence `m_Tray` remis à NULL, l'assertion d'ATL atlcomcli.h:208).
  La correction a montré deux écarts, par la boîte Enregistrer sous du Bloc-notes, dont la vue de dossier (CDefView)
  n'était jamais créée tant que la pile de `user32` était écrasée : (1) NtUserMessageCall(FNID_SENDMESSAGE) rendait
  FALSE sans écrire `ResultInfo` pour une fenêtre inconnue, et `user32` rendait alors sa variable non initialisée
  (CDefView comptait des colonnes dans un en-tête absent, CDefView.cpp:1178) : TRUE et 0 avec l'erreur, comme
  ReactOS (`sys::message::send_message_result`) ; (2) `win32k::input::activate` réactivait une fenêtre déjà active
  dont une fille avait le focus (SetWindowPos de comdlg32 sans SWP_NOACTIVATE : le focus passait à la liste
  « Enregistrer dans ») : rien pour une fenêtre déjà active, et le focus à la fenêtre activée seulement s'il n'est pas
  dans l'une de ses filles, comme co_IntSetActiveWindow (`focus_is_in`). Tests : hôte (`win32k::atom`, deux tests ;
  `xtask`, la clé `shell`) ; `logon` (`explorer` converti, `desktop.cpp:193`, deux pixels de la barre ; « Failed to
  start default shell » et la fin d'`explorer` interdits), qui échoue avec l'ancien `atom.rs` ; `send-messages`
  (SendMessageW(NULL) après la pile salie : 0 et 1400 ; l'ancien service rend le motif) ; `activate-app`, étapes 4 et
  5 (l'ancien `activate` échoue aux deux) ; `notepad-save` de nouveau au bout. `cargo xtask lint` propre ; la suite
  complète a tourné avec le point suivant.
  **Suite** : faite au point précédent (MsgWaitForMultipleObjects, la fenêtre du shell).

- **Le dernier critère du M5 : les apitests passent le seuil** (`claude/new-session-696xfc`, sur main `6f60178` ;
  [`compat/m5-rostests.md`](compat/m5-rostests.md)). Sous Ubuntu 24.04 (mingw-w64 11, GCC 13), le banc n'avait plus
  rien à mesurer : `_Ret_opt_z_` (SAL 1, `rtlfuncs.h`) manquait au `sal.h` de ce MinGW, et GCC 13 laissait compiler
  des tests qui appellent ce que le banc ne déclare pas, puis le lien du module échouait. Le banc définit
  `_Ret_opt_z_` et impose les quatre erreurs de GCC 14 (`GCC14_ERRORS`, sans `-w` ; diagnostics dans
  `target/xtask/rostests/<module>/<test>.log`) : les mêmes tests tournent sous GCC 13 et 14 (84 et 29). Puis trois
  tests kernel32 passent par ce qui manquait à un système installé : les pages de code 936, 949, 950 et
  `dnsapi.dll` sur le disque (`xtask/src/userland.rs`), le nom DNS (`Services\Tcpip\Parameters` : `NV Hostname`,
  `Hostname`, `NV Domain`, `Domain`) dans `tools/mkhive/mino.inf`. **ntdll 44/84 (52 %), kernel32 16/29 (55 %)** :
  planchers relevés (44 et 16), critère coché, **le M5 est terminé** ; S1, S2 et S3 ont réussi, l'ADR-002 est à
  confirmer (décision du mainteneur, skill `mino-adr`). `cargo xtask lint` propre, tests hôte de `xtask` (37) ; toute la suite sur AMD (le disque de chaque scénario a
  changé) : 61 sur 61, les deux rostests compris. **Suite** : le bureau d'`explorer`
  (M6), puis les tests kernel32 les moins coûteux (FindFiles et `\Device\Mup`, l'exception SSE #XM pour
  SetUnhandledExceptionFilter, JapaneseCalendar ; liste dans le document).

- **Applications Win32 x86 validées** (`feat/m7-classic-apps`, PR #130, base main `abfe106`, suite de #127) :
  Calculatrice (`12+30=42`, fermeture, relance, `6*7=42`), Démineur (drapeau au clic droit, F2, fermeture/relance),
  Bloc-notes (saisie, sauvegarde, fermeture/réouverture), bureau et Gestionnaire des tâches : les six scénarios passent
  sur AMD et Intel (12 parcours). NtUserGetClassName débloque les boutons de la Calculatrice ; copie UTF-16 bornée,
  tests W/A, troncature, NUL seul, pointeur/HWND invalides. NOTEPAD2 vérifie aussi CS_NOCLOSE et le refus du
  subclassing interprocessus. La sonde attend les contrôles et un aller-retour WM_NULL ; `desktop-click` sélectionne
  Settings pour rester un test de menu depuis le lancement réel de Text Editor (#129).
  **Validation** : lint propre, 1 098 tests hôte ; 59 scénarios AMD distincts réussis après reprises ciblées, 6 scénarios
  applicatifs Intel réussis ; CI applications AMD/Intel verte. Deux rostests sautés faute d'arbre de tests.
  `installed-boot` repris avec OVMF pflash (le firmware combiné écrivait NVVARS dans l'ESP) ; aucune vérification de
  disque assouplie. Suite terminée après libération des images temporaires ayant rempli le disque de travail.
  Captures dans `docs/images`, commandes et limites dans `docs/compat/applications.md`. Pas de validation VirtualBox,
  ni de sauvegarde du document après reboot dans le scénario RAM. Reprise : revue de #130 ; conserver les scénarios
  dans la CI, puis étendre la matrice avec un parcours précis par application.

- **Text Editor du bureau lance le Bloc-notes** (`claude/desktop-notepad`, sur main `a4fa4c3`) : l'entrée « Text
  Editor » du menu Démarrer de `tests/native/desktop1.c` ne lançait rien (seuls Terminal et Task Manager avaient un
  programme) ; elle lance `NOTEPAD.EXE`. Scénario `desktop-notepad` (Bas, Entrée : « launched Text Editor », le
  thread de `NOTEPAD.EXE` converti) sur AMD et Intel ; la mutation (l'entrée vide) le fait échouer.
- **Parcours Bloc-notes et applications x86** (`feat/m7-notepad-app-validation`, PR #127, base main `3942dd5`) : `notepad-save` passe sur AMD et Intel : saisie QEMU, vrai Save As, vérification des 20 octets, Alt+F4, sortie normale, nouveau processus et texte relu à l'écran. GWLP_WNDPROC client de même encodage débloque ATL ; Alt+F4 poste SC_CLOSE au premier niveau, sauf CS_NOCLOSE. Conversions ANSI/Unicode et procédures serveur refusées explicitement (thunks à faire). 322 tests hôte win32k passent. Critère Bloc-notes de M6 coché ; pas de reboot/persistance dans ce scénario RAM. Campagne et reprise : `docs/compat/applications.md`. Calculatrice et Démineur à exercer, `desktop-launch` et lint global à rejouer.

- **Le logon jusqu'à `userinit`** (`claude/logon-token`, tirée de `claude/new-session-696xfc` à `509ad05`, qui y
  a été fusionnée ensuite à `b9b46c6` ; worktree `.claude/worktrees/logon-token` ; M6, premier critère,
  [`compat/m6-logon.md`](compat/m6-logon.md)). Le second
  démarrage du scénario `logon` s'arrêtait à NtCreateToken ; il va maintenant jusqu'à `userinit.exe`, lancé par
  `msgina` sous le jeton d'`Administrator`, qui cherche `C:\WINDOWS\explorer.exe` (absent du disque) et affiche
  « Userinit failed to start the shell! ». Fait, dans l'ordre où le logon le demandait : NtCreateToken
  (`se::Token::create`, `se::capture_sid`/`capture_acl` publics), FileEaInformation (la copie du profil),
  NtLoadKey et NtUnloadKey (`cm::load_hive`, `cm::unload_hive`), NtDuplicateToken (`Token::duplicate_as` ; un
  `DesiredAccess` nul prend les droits du handle copié), `Locale` dans `HKCU\Control Panel\International` (couche Mino)
  et NtSetDefaultLocale de l'utilisateur (`ex::locale::user_locale`), `ProcessAccessToken`
  (`ps::EProcess::set_primary_token`) ; `userinit.exe` sur le disque. Tests : hôte (`se`, `cm`, `ex`, 1081) ; `logon`
  passe, et neuf mutations le font échouer (voir le document) ; `smss`, `console`, `cmd` (AMD et Intel),
  `persistence`, `registry-persistence`, `rostests-kernel32` passent ; `rostests` reste à 43 (NtDuplicateToken et
  NtOpenThreadToken gagnés, NtAccessCheck et NtAccessCheckByTypeResultList perdus : ils se sautaient et vont
  maintenant jusqu'à NtAccessCheck, absent). **Vu, pas fait** : NtAccessCheck (SeAccessCheck, ADR-011) ; le thread de `userinit` sans
  bureau de démarrage (`win32k::startup`, STATUS_NOT_IMPLEMENTED) ; NtDeleteKey ; la parenté des jetons ; NtUnloadKey
  ne refuse pas une ruche dont des clés sont ouvertes. **Suite** : `explorer.exe` sur le disque, et ce qu'il demande.

- **SetWindowLong du style ; l'ordre de peinture de ReactOS rétabli** (`claude/new-session-696xfc`, M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 28 ; choix du mainteneur : revenir à l'ordre de ReactOS
  et trouver la vraie cause de la page grise du gestionnaire des tâches). La cause : NtUserSetWindowLong refusait
  GWL_STYLE, et le contrôle d'onglets de `comctl32` se donne `WS_CLIPSIBLINGS` ainsi à sa création (TAB_Create) ;
  sans lui, son effacement (COLOR_BTNFACE) passait sur la page peinte avant lui. `win32k::window::set_style`
  (co_IntSetWindowLongPtr : WM_STYLECHANGING, `restyle`, `restyle_ex`, WM_STYLECHANGED ; `abi::user::StyleStruct32`)
  fait GWL_STYLE et GWL_EXSTYLE ; `paint::find_window_to_repaint` va de nouveau de haut en bas de l'ordre Z, comme
  ReactOS (l'écart retiré). Tests : hôte (`window`, quatre tests) ; `desktop-launch` échoue avec l'ordre de ReactOS
  sans GWL_STYLE (mutation : la page grise) et passe avec, sur AMD et Intel ; `gui` passe de nouveau sur AMD et
  Intel ; toute la suite sur AMD : 55 sur 55 (les rostests sautés, sans leur arbre) ; `cargo xtask lint` propre, 1087
  tests hôte. Pas encore : GWLP_WNDPROC,
  GWLP_HWNDPARENT, WS_EX_TOPMOST ôté à la fenêtre du shell, les fenêtres en couches.

- **La boîte Enregistrer sous du Bloc-notes** (`claude/new-session-696xfc`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 27) : NtQueryKey(KeyNameInformation) (`cm::Key::full_name`), NtQueryObject(ObjectBasicInformation),
  NtQueryInformationProcess(ProcessDeviceMap) (`io_manager::device::dos_drive_type`) : HKEY_CLASSES_ROOT marche,
  GetLogicalDrives voit `C:`, le shell parcourt `C:\`. Tests : hôte (`cm`) ; la sonde de `notepad` (carte des
  lecteurs, nom d'une clé, droits d'un handle ; mutation de la carte) sur AMD et Intel ; toute la suite sur AMD : 54
  sur 55 (`gui` échouait par l'ordre de peinture des sœurs : corrigé, entrée ci-dessus). **Suite** pour enregistrer : l'assertion
  d'ATL du shell (`::IsWindow(m_hWnd)`, une fenêtre ATL non créée), les fenêtres message seul, NtUserSetParent,
  NtUserGetIconInfo, les DIB à palette de StretchDIBits, NtUserGetClassName, SB_CTL (liste dans l'étape 27).

- **Les listes libres du buddy, sans limite** (`claude/new-session-696xfc`, vu en enregistrant dans le Bloc-notes) :
  les listes de `mm::buddy` étaient des tableaux fixes de 512 blocs par ordre ; un processus qui laisse plus de 512
  pages libres dont le buddy est encore pris (ses tables de pages, rendues une à une à sa fin) arrêtait le système
  (`buddy free list overflow`, STOP 0x1E, vu à la fin du Bloc-notes après la boîte Enregistrer sous). Chaque liste
  est maintenant chaînée dans les deux sens à travers une table de `FreeLink` (une par page, 12 octets : prise dans
  la carte mémoire avec la base PFN, `BuddyAllocator::set_links`) : prendre, rendre et trouver un buddy libre sont en
  O(1), sans capacité. Tests : hôte (`buddy` : 4 096 pages isolées puis refusionnées en deux blocs de 16 Mio, un
  buddy retiré du milieu de sa liste, de la mémoire au-delà des liens refusée).

- **Revue de la PR 125 : NtUserCreateAcceleratorTable** (`claude/new-session-696xfc`) : le compte de l'appelant
  allouait `count × 6` octets avant toute validation (0xFFFFFFFF : 24 Gio, l'échec de l'allocation arrêtait le
  système depuis un appel système). Le compte est borné à 65 536 entrées (au-delà : NULL et
  ERROR_NOT_ENOUGH_MEMORY), la plage sondée avant d'allouer, les allocations faillibles (`try_reserve_exact`). Test :
  la sonde de `notepad` appelle CreateAcceleratorTableW avec 0xFFFFFFFF (STOP sans le correctif) et fait, copie,
  détruit une table d'une entrée ; `notepad` sur AMD et Intel. À regarder de même : NtGdiGetCharABCWidthsW sans
  `pwch` alloue jusqu'à ~90 Mio pour un compte borné seulement par MAX_TEXT_BUFFER.

- **Le Bloc-notes s'affiche** (`claude/new-session-696xfc`, M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 24 ; le critère « Bloc-notes s'ouvre, on y tape du texte, on l'enregistre puis on le rouvre » commence) :
  scénario `notepad` (`tests/native/notepad1.c` à la place de `winlogon.exe` lance le vrai `notepad.exe`, que
  `xtask` met sur le disque avec ses imports). Le Bloc-notes montre sa fenêtre par SetWindowPlacement, avec la place
  de GetWindowPlacement : `win32k::winpos::placement` et `set_placement` (IntGetWindowPlacement,
  make_rect_onscreen, IntSetWindowPlacement), NtUserGetWindowPlacement, NtUserSetWindowPlacement,
  `abi::user::WindowPlacement32`. La fenêtre s'affiche entière : titre, barre de menus, contrôle Edit avec ses
  barres de défilement, barre d'état de `comctl32`. Pas encore : `InternalPos` (rien à garder sans réduire ni
  agrandir), WPF_ASYNCWINDOWPLACEMENT (fait tout de suite). Tests : hôte (`winpos`) ; `notepad` sur AMD et Intel,
  qu'une mutation (SetWindowPlacement sans ShowWindow) fait échouer. Puis (étape 25) : NtUserRegisterWindowMessage
  (la table des atomes de USER), NtUserQueryWindow (`win32k::window::query` : GetWindowThreadProcessId, le meneur
  d'une console de `csrss`, fenêtres active et focalisée, premier plan), les accélérateurs (`win32k::accel`,
  `sys::accel` : Create, Copy, Destroy, TranslateAccelerator ; l'item cherché par identifiant comme Wine et la
  documentation, pas par position comme ReactOS) ; Ctrl+G tapé par QEMU ouvre « Goto line », Échap la ferme. Le
  « SendMessageW Error » venait du Bloc-notes (WM_SETFONT à son Edit pas encore créé) : rien à corriger. Tests : hôte
  (`accel`) ; `notepad` (mutation : sans WM_COMMAND), `cmd`, `desktop-launch`, `console` sur AMD et Intel. Puis
  (étape 26) : le texte tapé dans le contrôle Edit passe par Uniscribe (`usp10`) : GetFontData (`glyph::Font::table`,
  `font::font_data`), GetGlyphIndicesW, GetCharABCWidths(I) (`glyph::Font::abc`), ExtTextOut ETO_GLYPH_INDEX
  (`font::glyph_run`) ; sans eux, les caractères d'une ligne se superposaient. Le scénario `notepad` tape deux lignes
  et vérifie leurs pixels et « Line 2, column 7 » dans la barre d'état. **Suite** : NtUserSetActiveWindow et
  NtUserSetThreadState (la fin d'une boîte), NtUserGetAncestor, NtUserIsClipboardFormatAvailable,
  GetOutlineTextMetricsW, puis enregistrer (Ctrl+S : la boîte Enregistrer sous de `comdlg32`) et rouvrir le fichier.

- **Le gestionnaire des tâches : page grise, onglets, relance** (`claude/new-session-696xfc`, worktree
  `.claude/worktrees/pr122` ; demandé le 2026-11-11, testé sous VirtualBox). Trois défauts :
  1. La page Applications repeinte en gris : son contrôle d'onglets (sœur d'en dessous, sans WS_CLIPSIBLINGS,
     effacé de COLOR_BTNFACE par DefWindowProc) peignait après elle. `paint::find_window_to_repaint` allait alors
     des sœurs du bas de l'ordre Z vers le haut (écart avec ReactOS ; ReactOS 0.4.16, vérifié dans la VM `reactos`
     de VirtualBox, affiche bien la page, avec son thème). **Remplacé** : l'ordre de ReactOS est rétabli et la cause
     corrigée (GWL_STYLE, première entrée).
  2. Plus aucune application après un passage par un autre onglet : la même cause.
  3. Le gestionnaire ne se rouvrait plus : NtUserGetWindowPlacement manquait, il gardait pour sa place (WM_DESTROY,
     puis MoveWindow au lancement suivant) des octets de sa pile. Le service a été écrit deux fois, ici et pour le
     Bloc-notes (entrée ci-dessus) ; à la fusion, **la version du Bloc-notes est gardée** (`winpos::placement`,
     `sys::window::nt_user_get_window_placement` : longueur mise à 44 quelle qu'elle soit, comme ReactOS ;
     `abi::user::WindowPlacement32`), la nôtre retirée.
  Scénario `desktop-launch` étendu : le gestionnaire fermé par sa croix, relancé du menu Démarrer, Processus puis
  Applications ; quatre pixels (la première ligne choisie, le N souligné de New Task..., le relief sous le S de
  Switch To et le E de End Task). Passait sur AMD et Intel avec notre GetWindowPlacement ; les deux mutations
  (l'ordre de haut en bas, le service retiré) le faisaient échouer. `cargo xtask lint` propre, 1064 tests hôte.
  Scénarios GUI avec le nouvel ordre de peinture (avant la fusion) : `text` et `bitmap` passent. Après la fusion :
  lint propre, 1074 tests hôte ; `desktop-launch` (avec le GetWindowPlacement du Bloc-notes) et `notepad` (avec les
  accélérateurs, `b8f8642`) passent sur AMD et Intel. **Course de la sonde de `notepad`, corrigée** : un run sur
  AMD et Intel avait échoué (« Untitled - Notepad » jamais vu). `tests/native/notepad1.c` ne relisait les titres que
  quand la liste des fenêtres changeait : s'il voyait la fenêtre avant que le Bloc-notes y mette « Untitled -
  Notepad » (elle s'appelle « Notepad » depuis sa création), il ne la reconnaissait plus, et les touches ne venaient
  pas. Il relit maintenant les titres à chaque passage et reliste quand l'un change. Reproduit en sondant toutes
  les 1 ms (l'ancienne sonde échoue ainsi à coup sûr ; la nouvelle voit « Notepad » puis « Untitled - Notepad » et
  va jusqu'au « Goto line » fermé, seul « probe done » manque : 8000 passages d'un tick dépassent 120 s) ; à
  250 ms, `notepad` passe sur AMD et Intel. (L'ordre de peinture du bas vers le haut et ses vérifications sont
  sans objet : l'ordre de ReactOS est rétabli, première entrée.) Puis pousser, refaire l'image VirtualBox (`cargo xtask image --output
  target/vbox/pr122-4.img`, `VBoxManage convertfromraw --format VHD`, l'attacher à la VM `Mino` à la place de
  `pr122-3.vhd`, supprimer l'ancienne par `closemedium --delete`).
  **Vu, pas fait** : LineTo dessine toujours du stylo noir par défaut. `gdi32` choisit les stylos dans DC_ATTR sans
  appeler le noyau (`hpen`, DC_PEN_DIRTY) et SetDCPenColor y écrit `crPenClr` (le DC_PEN de stock) ; DrawEdge de
  `user32` (BF_DIAGONAL) trace ainsi en noir les coins des onglets. NtUserFindWindowEx manque (le gestionnaire
  déjà ouvert n'est pas ramené devant).

- **GetObject, et la position courante de LineTo** (`claude/new-session-696xfc`, demandé pour le texte des boutons
  du gestionnaire des tâches) : NtGdiExtGetObjectW (`win32k::gdi::object`, GreGetObject) : une police rend son
  LOGFONTW puis le reste d'un ENUMLOGFONTEXDVW sans axes, à zéro (356 octets au plus ; 92 sans tampon), un bitmap
  son BITMAP (lignes alignées sur 16 bits, sur 32 pour une DIB section, `bmBits` d'une DIB section seule) ou le
  DIBSECTION d'une DIB section qui a la place ; une DIB section est le bitmap dont le processus voit les pixels
  (`Surface::user_bits` : ceux de CreateBitmap sont aussi dans une section, que le noyau seul voit). `abi::gdi` :
  BITMAP, DIBSECTION. Pas encore : pinceaux, stylos, palettes (0, journalisé une fois). LineTo part de la position
  que MoveToEx de `gdi32` écrit dans DC_ATTR (`ptlCurrent`, sans appel au noyau) et l'y remet, ses bits de
  changement retirés (IntGdiLineTo, IntGdiMoveToEx) : le soulignement du préfixe d'un bouton désactivé était une
  diagonale depuis la dernière position du noyau. Tests : hôte (`object`) ; `text` (GetObjectW d'une police créée
  et de DEFAULT_GUI_FONT), `bitmap` (DIBSECTION, BITMAP, un bitmap monochrome), `dialog` (un bouton désactivé
  « &Switch To » : trois pixels de son soulignement et de son relief, qu'une mutation de LineTo fait échouer).
  **Reste, vu au gestionnaire des tâches** : la page Applications est repeinte en gris par le contrôle d'onglets,
  son frère d'en dessous sans WS_CLIPSIBLINGS, peint après elle (l'ordre : la fenêtre, la page, la liste, les
  boutons, puis l'onglet, puis la barre d'état ; DefWindowProc efface l'onglet de COLOR_BTNFACE, sa classe le
  demande) ; ReactOS l'affiche bien avec le même comctl32 : à comprendre (l'ordre des WM_PAINT, les régions
  invalidées à l'affichage). La liste et les boutons se voient un instant avant.

- **La barre de menus suivie** (`claude/new-session-696xfc`, repartie de `main` après la PR 122 ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 23) : HTMENU dans `defwnd::nc_hit_test` (paramètre
  `has_menu`, `window_hit_test` pour une fenêtre) ; WM_NCLBUTTONDOWN sur HTMENU donne SC_MOUSEMENU, et DefWindowProc
  suit la barre (`menutrack::track_mouse_menu_bar` : TPM_BUTTONDOWN, `TimeToHide` pour le second clic) ;
  DefWindowProc de WM_SYSKEYDOWN, WM_KEYUP, WM_SYSKEYUP, WM_SYSCHAR (`defwnd::key_menu`, l'état dans
  `queue.menu_keys`) donne SC_KEYMENU (`menutrack::track_kbd_menu_bar` : premier item, ou l'item de la lettre et un
  VK_RETURN posté, TF_ENDMENU sans item) ; ←/→ passent d'un item de la barre à l'autre ; WM_CANCELMODE finit le
  suivi (`end_menu_of`) ; GetMenuBarInfo rend fBarFocused, fFocused et `hwndMenu`. Tests : hôte (`defwnd`) ;
  scénario `menu` (clics postés, touches de QEMU, vrai clic sur la barre, capture) sur AMD et Intel ; quatorze
  mutations le font toutes échouer (HTMENU, SC_MOUSEMENU, Alt ou F10 relâché, WM_SYSCHAR, `TimeToHide`, ← et → sur
  la barre, le VK_RETURN d'une lettre, TF_ENDMENU, WM_CANCELMODE, fBarFocused, le premier item sans lettre,
  `menu_owner` pour la barre) ; 21 autres scénarios GUI et `cmd` passent sur AMD et Intel. WM_CANCELMODE n'oublie
  qu'Alt (QF_FMENUSTATUS), comme ReactOS : F10 enfoncé reste retenu (la revue de la PR 125 proposait de tout
  oublier ; on garde la spécification).
  Pas encore : le menu de la fenêtre (HTSYSMENU, Alt+Espace, WM_NEXTMENU : la sélection fait le tour aux bouts de
  la barre), MENU_SuspendPopup, Alt+F4 et Alt+Tab. Suite proposée : le menu de la fenêtre (GetSystemMenu), ou
  réduire et agrandir, ou un scénario du Bloc-notes.

- **LineTo et des coordonnées absurdes** (`claude/new-session-696xfc`, vu sous VirtualBox : le gestionnaire des
  tâches figé, plus de curseur) : `Bitmap::draw_line` parcourait chaque point du trait, sous le verrou de la surface
  (DISPATCH_LEVEL) ; un trait de (0x56FBAE85, 0x28F81DE0) gelait tout le système. Ces coordonnées viennent du
  soulignement du préfixe d'un bouton (« &Switch To ») dessiné par `user32` dans une police créée d'un LOGFONT jamais
  rempli : **NtGdiExtGetObjectW n'est pas implémenté** (GetObject d'une police rend 0, le texte des boutons du
  gestionnaire des tâches reste blanc) — la suite. D'un trait plus long que 16 384 pas, seuls sont parcourus ceux
  qui peuvent atteindre sa région (`dib::cut_steps`, Liang–Barsky en rationnels exacts), depuis l'état que la marche
  entière y a (`LineWalk::at`, forme close de la variante de Bresenham : l'axe court avance de k·court/long arrondi) ;
  la revue de la PR avait vu que repartir des bouts arrondis du trait coupé changeait ses pixels et la phase de ses
  pointillés ; LineTo sature ses coordonnées. Trouvé par bissection (`desktop-launch`, un pixel de la liste : 9a03386, la barre de menus,
  rend le blocage visible avant la capture) puis une trace temporaire des appels du thread de l'interface. Tests :
  hôte (`dib`) ; `desktop-launch` (onglets et barre d'état dessinés, la boucle de messages vivante 110 s), et les
  scénarios GUI sur AMD et Intel.

- **Revue de la PR #122** (`claude/new-session-696xfc`) : une branche de menus reste sous MAX_DEPTH quel que soit
  l'ordre où on l'accroche (les menus au-dessus de celui qui reçoit le sous-menu comptent, `Menus::depth_above`,
  niveau par niveau ; sinon des arbres de 30 accrochés l'un sous l'autre grandissaient sans fin, et les parcours
  récursifs avec eux sur la pile du noyau) ; MAX_ITEMS vaut pour le menu qui reçoit l'item (un sous-menu trouvé par
  identifiant), pas pour celui qu'on nomme ; une fenêtre WS_POPUP à menu sans titre peint sa barre (nc_calc_size lui
  faisait sa place) ; un BeginPaint qui ne peut écrire son PAINTSTRUCT remontre le caret. Laissé : MF_DISABLED seul
  n'est pas grisé, c'est le sens de l'API (MF_GRAYED grise). Tests : hôte (`menu`, `nonclient`) ; scénario `caret`
  (BeginPaint sur une adresse invalide).

- **Les menus déroulants** (`claude/new-session-696xfc` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 22) : `win32k::menupopup` (la fenêtre #32768 : mise en page MENU_PopupMenuCalcSize avec coches, raccourcis
  alignés et flèches, dessin, procédure du serveur, que `window::server_window_proc` reconnaît à sa classe et à qui
  il passe le `lParam` emballé) ; `win32k::menutrack` (IntTrackPopupMenuEx et MENU_TrackMenu dans le service : place
  sur le moniteur et rectangle évité, souris capturée, clavier, mnémoniques et WM_MENUCHAR, sous-menus, toutes les
  notifications, WM_COMMAND posté ou TPM_RETURNCMD, WM_ENTERIDLE, EndMenu par WM_CANCELMODE). La file porte la
  fenêtre qui suit un menu (`queue.menu_owner`, MSQ_STATE_MENUOWNER) : ses messages de la souris gardent leur place à
  l'écran (`mouse::resolve`), comme ReactOS, et la boucle la lit dans `lParam`. Services : NtUserTrackPopupMenuEx,
  NtUserEndMenu. Tests : hôte (`menutrack`, `menupopup`, `menu`) ; scénario `menu` étendu (touches et souris de QEMU,
  messages postés, huit pixels du menu ouvert) sur AMD et Intel ; dix-huit mutations (séparateurs non sautés,
  WM_COMMAND malgré TPM_RETURNCMD, sans WM_MENUCHAR, sans mnémonique, coordonnées de la souris ramenées à la zone
  cliente, point du message plutôt que `lParam`, rectangle à éviter ignoré, EndMenu sans effet, TPM_NONOTIFY ignoré,
  sans WM_UNINITMENUPOPUP, WM_ENTERIDLE une seule fois, sous-menu non ouvert à la souris, premier item non
  sélectionné, Échap qui finit, ← sans effet, sans le WM_MENUSELECT final, sans `menu_owner`, sélection non
  repeinte) le font toutes échouer. Vu en chemin : un WM_NCPAINT partiel
  repeint tout le cadre (limite connue de `paint::nc_paint`), la barre de W montre donc son état réel quand un menu se
  ferme au-dessus ; `menu1.c` doit charger la disposition de clavier pour recevoir les touches. Suite : le suivi de
  la barre (HTMENU, SC_MOUSEMENU, MENU_TrackMouseMenuBar ; F10, Alt, SC_KEYMENU, MENU_TrackKbdMenuBar), puis le
  menu système.

- **La barre de menus** (`claude/new-session-696xfc` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape
  21) : `win32k::menubar` : mise en page (MENU_MenuBarCalcSize : texte sans ses `&` plus MenuCharSize de chaque côté,
  SM_CYMENU - 1 de haut au moins, lignes, MF_HELP à droite) faite par WM_NCCALCSIZE (`defwnd::nc_calc_size` prend une
  fonction de mise en page au lieu de SM_CYMENU) et gardée dans les items du tas ; dessin dans le cadre (`frame_ops`
  reçoit la barre mise en page) : fond COLOR_MENU, texte centré, lettre préfixée soulignée, surligné enfoncé, grisé
  en relief. Services : NtUserGetMenuBarInfo (OBJID_MENU), NtUserGetMenuItemRect, NtUserMenuItemFromPoint,
  NtUserHiliteMenuItem ; DrawMenuBar (HWNDLOCK_ROUTINE_DRAWMENUBAR = 0x55, SWP_FRAMECHANGED). Écarts voulus :
  HiliteMenuItem selon la documentation, MenuItemFromPoint rend -1 hors des items, une barre vide n'a pas de place.
  Tests : hôte (`menubar`, `menu`) ; scénario `menu` étendu (GetPixel de la barre, six pixels de la capture) sur AMD
  et Intel ; quatre mutations (soulignement, Help à droite, DrawMenuBar, repeint du surlignage) le font échouer.
  Pratique : un script de mutation qui restaure un fichier doit remettre sa date à jour (`os.utime`), sinon cargo
  garde le binaire muté pour les runs suivants. Suite : TrackPopupMenuEx (fenêtre #32768, boucle du menu), puis
  le clic dans la barre (HTMENU, SC_MOUSEMENU) et le clavier.

- **Les menus dans le tas du bureau** (`claude/new-session-696xfc` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 20) : `abi::menu` (`MENU`, `ITEM` de ReactOS, MENUITEMINFOW, MENUINFO, les drapeaux) ; `win32k::menu` réécrit :
  une table (`Menus`) sous un seul verrou, republiée dans le tas du bureau après chaque changement (textes, tableau
  des items par 8, `MENU`) ; l'entrée de la table des handles porte l'adresse du serveur du `MENU`, `user32` lit
  donc IsMenu, GetMenuItemCount, GetSubMenu, GetMenuItemID, GetMenuState, GetMenuString, GetMenuItemInfo,
  GetMenuDefaultItem, GetMenuInfo ; AppendMenu(MF_POPUP) attache le sous-menu. Services : NtUserThunkedMenuItemInfo
  (IntSetMenuItemInfo complet, insertion par position ou identifiant), NtUserCheckMenuItem, NtUserDeleteMenu,
  NtUserSetMenuDefaultItem, NtUserThunkedMenuInfo, NtUserSetMenuContextHelpId, NtUserSetMenuFlagRtoL ; SetMenu
  (IntSetMenu : une barre par fenêtre, pas de fille) et `WND.IDMenu` (GetMenu). `DesktopHeap::alloc` va jusqu'à
  DISPATCH_LEVEL. Écarts voulus : un sous-menu détruit quitte ses parents, un menu ne s'ouvre pas lui-même,
  InsertMenuItem garde les coches. Tests : hôte (`menu`, `abi::menu`) ; scénario `menu` (`tests/native/menu1.c`)
  sur AMD et Intel ; trois mutations (texte non publié, sans `IDMenu`, recherche qui ne descend pas) le font
  échouer. Suite : la barre (taille et place des items, dessin, sélection, GetMenuBarInfo, DrawMenuBar), puis
  TrackPopupMenuEx, puis le clic dans la barre et le clavier.

- **Le caret** (`claude/new-session-696xfc` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 19) :
  `win32k::caret` (un par thread, dans sa file : fenêtre, forme pleine, grise ou bitmap, position, niveau de masquage ;
  dessiné en inversant l'écran dans la partie visible de la zone cliente) ; NtUserCreateCaret, NtUserShowCaret,
  NtUserHideCaret, NtUserGetCaretPos, NtUserGetCaretBlinkTime (`sys::caret`), DESTROY_CARET, SETCARETBLINKTIME,
  SETCARETPOS ; le clignotement par une minuterie du système (IDCARETTIMER) à procédure du noyau
  (`timer::set_kernel_timer` : WM_SYSTIMER porte KERNEL_PROCEDURE, `user32` le rend à NtUserDispatchMessage) ;
  BeginPaint le cache, EndPaint le remontre, ScrollWindowEx le cache puis le décale (co_IntFixCaret), la destruction
  de sa fenêtre le détruit ; NtGdiGetPixel (`gdi::dc::get_pixel`). Écarts voulus avec ReactOS : le masquage se
  compte, dessin aussitôt visible, pas de clignotement caché. Tests : hôte (`caret`, `timer`, `gdi::dc`) ; scénario `caret`
  (`tests/native/caret1.c`, chaque pas relu par GetPixel, cinq pixels de la capture) sur AMD et Intel ; trois
  mutations (BeginPaint sans masquage, booléen, sans co_IntFixCaret) le font échouer ; `scrollex`, `scroll`, `gui`,
  `text`, `console`, `destroy`, `keyboard`. Pas encore : EVENT_OBJECT_* du caret, GetGUIThreadInfo,
  `CursorBlinkRate` du registre. Suite proposée : les menus (clic dans la barre, TrackPopupMenu), puis réduire et
  agrandir, puis un scénario du Bloc-notes.

- **Le défilement d'une fenêtre ou d'un DC** (`claude/new-session-696xfc` ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 18) : `win32k::scrollex` (ScrollDC : la copie dans la surface
  du DC et la région découverte, `plan` ; ScrollWindowEx : par un DC du cache, la région déjà à repeindre décalée,
  SW_SCROLLCHILDREN, SW_INVALIDATE, SW_ERASE), NtUserScrollWindowEx et NtUserScrollDC (`sys::scroll`) ; BitBlt dans
  une même surface copie les rectangles d'une région dans le sens du décalage (`gdi::bitblt::overlap_order`). Tests :
  hôte (`scrollex`, `gdi::bitblt`) ; scénario `scrollex` (`tests/native/scrollx1.c`) sur AMD et Intel. Pas encore :
  le DC propre de ScrollWindow (le caret : l'entrée au-dessus).

- **La couche Mino des ruches, le premier démarrage, le logon** (`claude/hive-layer`, sur main `38d86a7` ; ADR-023
  proposée, choix du mainteneur du 2026-11-10 ; [`compat/m5-csrss.md`](compat/m5-csrss.md), étape 27) :
  `tools/mkhive` applique `tools/mkhive/mino.inf` (syntaxe des couches de ReactOS) aux ruches épinglées à la
  construction du disque (`regf::builder::KeyNode::read`, `xtask::userland::layer_hives`) : système installé,
  ouverture de session automatique d'`Administrator`, premier démarrage en mode installation, où `winlogon` lance
  `minoinit.exe` (`tests/native/minoinit.c`, dans `WINDOWS\SYSTEM32`) : comptes de `samsrv` attendus, profils
  (InitializeProfiles), `NTUSER.DAT` de `Default User`, `SetupType` = 0, ruches réécrites, redémarrage. Noyau : les
  ports de complétion d'E/S (`io_manager::completion`, `sys::completion` : sans eux, le pool de `ntdll` ne démarre
  pas et le serveur RPC de `lsass` perd chaque requête), DEFAULT montée en `\REGISTRY\USER\.DEFAULT`, `SystemDrive`
  donné à `smss` (oublié), les répertoires FAT à nom long, NtAllocateLocallyUniqueId ; `secur32.dll` sur le disque.
  `cargo xtask image --initial-command system` met aussi `MINOINIT.EXE` sur le disque (`add_image_programs`, vu à la
  revue : le `winlogon` de ReactOS l'aurait cherché en vain). Sans MinGW, et dans les scénarios sans `requires =
  native`, la ruche nomme un `minoinit.exe` absent : `winlogon` ne le lance pas et reste dans sa boucle.
  Scénario `logon` (deux démarrages, `disk = system`) : le premier va au bout ; au second, `winlogon` va au logon,
  `msgina` ouvre la session d'`Administrator`, `msv1_0` valide le compte, et **`lsasrv` s'arrête à NtCreateToken** :
  la suite (Se : un jeton construit de l'utilisateur, de ses groupes, de ses privilèges, de son DACL par défaut).
  Vu en chemin, pas encore : NtUserRegisterHotKey, le contrôle d'édition (NtUserCreateCaret ; les barres de
  défilement sont venues de main), FSCTL_PIPE_TRANSCEIVE (`services.exe`). Des lignes du journal série coupées par un
  autre thread faisaient échouer des marqueurs, d'où peu de marqueurs dans `logon` ; main l'a corrigé (4bac731, une
  ligne en une seule prise du verrou), venu par la fusion. Le disque de démarrage a grossi (`secur32.dll` et ses
  imports) : l'ESP du plan de l'installateur ne tenait plus ses fichiers ; elle passe à 56 Mio, la cible de test à
  128 Mio ([`compat/io-install.md`](compat/io-install.md), « Le plan agrandi », le compte en clusters ; sous
  VirtualBox, la cible vierge est à refaire en 128 Mio). Revue de la PR #123 : un nom de plus de 255 unités UTF-16
  est refusé (`STATUS_OBJECT_NAME_INVALID` ; `FatError::PathFormat` avant toute écriture : au-delà de 63 entrées,
  l'ordre se lisait comme le drapeau de la dernière), et les entrées de nom long déjà écrites sont effacées quand
  l'entrée 8.3 ne peut pas suivre (disque plein). Laissé : les ruches réécrites par `mkhive` portent un seul
  descripteur, sans DACL, comme celles que NtFlushKey réécrit depuis le M4 ; sans effet tant que le contrôle d'accès
  reste permissif (M5, étape 2), à reprendre avec lui. Fusion de main (0574fcd) : `SystemFirmware` (kernel32)
  tombait, la classe 76 de NtQuerySystemInformation rendant STATUS_INVALID_INFO_CLASS ; elle rend
  STATUS_NOT_IMPLEMENTED, comme ReactOS. Après elle, ntdll 43/84 (51 %, plancher 43), kernel32 12/29 : le
  critère du M5 attend 3 tests de kernel32 ([`compat/m5-rostests.md`](compat/m5-rostests.md)). Avant elle, les
  apitests montaient à ntdll 34/84, kernel32 12/29 (planchers relevés). Validation sur l'hôte Windows, avant la
  fusion : `cargo xtask lint` propre, 987 tests hôte (`--release`), 81 démarrages sur 86 dans la suite entière,
  puis les cinq autres repassés : `gpt-persistence` (Intel, QEMU muet dès le firmware : l'hôte), les deux rostests
  (l'arbre manquait au worktree), et après le plan agrandi `installed-boot`, `installer-finish`,
  `installer-prepare`, `installer-ui` sur AMD et Intel ; vu une fois : `installer-finish` sur Intel, le second
  démarrage muet après le lancement de `smss`, puis passé seul en 98 s. Après la fusion et la revue : lint
  propre, 1012 tests hôte ; 15 scénarios (25 démarrages, AMD et Intel là où le scénario les demande ; seul
  `rostests-kernel32` est tombé, voir plus haut) : `smoke`,
  `logon`, les quatre de l'installateur, les deux rostests, `scroll`, `icons`, `persistence`,
  `registry-persistence`, `gpt-persistence`, `smss`, `console` ; puis `logon`, `installer-finish` et les deux
  rostests repassés sur le code FAT et NtQuerySystemInformation corrigés.

- **Le nom d'un volume en UTF-16 tel quel** (`claude/new-session-696xfc`, après les barres de défilement) :
  `io::VolumeLabel.label` devient un `Vec<u16>` ; NTFS rend `$VOLUME_NAME` sans le convertir (un surrogate isolé
  faisait échouer FileFsVolumeInformation en `STATUS_FILE_CORRUPT_ERROR`, donc `vol` et l'en-tête de `dir`), FAT
  donne chaque octet de son entrée de volume comme avant, `sys::file` recopie. Test hôte sur une image NTFS construite
  par le test ([`compat/ntfs.md`](compat/ntfs.md)).

- **Les barres de défilement des fenêtres** (`claude/new-session-696xfc`, sur main `b95a011` ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 17) : `win32k::scroll` (l'état des deux barres d'une
  fenêtre et leur `SBINFO` dans le tas du bureau, où `user32` lit GetScrollPos et GetScrollRange ; SetScrollInfo,
  SBGetParms, Get/SetScrollBarInfo, ShowScrollBar, EnableScrollBar, `sys::scroll`) ; le cadre dessine les barres
  (flèches de Marlett, fond en damier `Op::Mono`, curseur, coin, poignée de taille ; `BF_FLAT` de DrawEdge) ;
  HTVSCROLL, HTHSCROLL, HTSIZE ; un clic devient WM_SYSCOMMAND SC_VSCROLL, que `user32` suit. Tests : hôte (`scroll`,
  `nonclient`, `defwnd`, `gdi::draw`) ; scénario `scroll` (`tests/native/scroll1.c`, quatorze pixels, un clic) sur AMD
  et Intel ; `console`, `cmd`, `listview`, `desktop-launch`, `gui`, `mouse`, `cursor` sur AMD. Pas encore : SB_CTL (la
  classe ScrollBar), **ScrollWindowEx et ScrollDC** (le prochain manque de `consrv` et de la listview), HideCaret,
  ShowCaret.

- **Les icônes** (`claude/new-session-696xfc`, sur main `ea66c30` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md),
  étape 16) : les icônes du système chargées par `user32` au premier NtUserSwitchDesktop (rappel SETWNDICONS, n° 11)
  et rendues globales ; l'icône du titre (`cursor::caption_icon` : WM_SETICON, puis la classe, puis la petite
  IDI_WINLOGO) dessinée par le cadre (`Op::Icon`), le texte décalé ; WM_SETICON et WM_GETICON (propriétés du système
  `SysICS`, `SysIC`, atomes publiés dans le `SERVERINFO`) ; les propriétés des fenêtres copiées dans un tas à la fin
  de la section partagée (`shared::alloc`), où `user32` les lit (GetProp et WM_GETICON marchent côté client) ;
  NtUserDrawIconEx (`cursor::draw_icon_ex`). Tests : hôte (`nonclient`, `cursor`, `window`) ; scénario `icons`
  (`tests/native/icon1.c`, neuf pixels), sur AMD et Intel, et les scénarios GUI. Pas encore : le pinceau de
  DrawIconEx, ICON_SMALL2, GetIconInfo, CopyImage, CreateIconIndirect, NtUserRemoveProp, NtUserBuildPropList.

- **Le journal série écrit chaque ligne d'un coup** (`claude/new-session-696xfc`, sur main `38d86a7`) : `hal::serial`
  envoyait un enregistrement octet par octet, le verrou de COM1 pris pour chacun ; un thread préempté au milieu d'une
  ligne laissait un autre y glisser la sienne. `send-messages` a ainsi perdu un marqueur sur Intel (« [send] sent
  messa[INFO] win32k: thread 44 … ended »), la ligne de fin d'un thread GUI tombant dans un `DbgPrint`. Corrigé :
  l'enregistrement est formaté sur la pile (`serial::Chunks`, `LINE_CAPACITY` = 640 octets, plus qu'un `DbgPrint`)
  puis envoyé en une seule prise du verrou ; un enregistrement plus long part par morceaux entiers de cette taille.
  Les interruptions restent masquées le temps d'une ligne (immédiat sur l'UART de QEMU et de VirtualBox, environ
  87 µs par octet sur un 16550 réel). Tests : hôte (`hal::serial` : une ligne en un morceau, une longue en morceaux
  entiers sans perte) ; scénarios `smoke`, `send-messages`, `destroy`, `smss` sur AMD et Intel.

- **Les curseurs** (`claude/new-session-696xfc`, sur main `11a3464` et l'envoi d'un tampon du noyau ; M6,
  [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 15) : `user32` chargeait mal ses curseurs
  (NtUserFindExistingCursorIcon absent dans les 21 scénarios GUI, puis NtGdiCreateCompatibleDC refusait le DC de
  NtGdiOpenDCW, sans propriétaire). GDI : NtGdiOpenDCW donne un DC de l'écran au processus
  (`gdi::dc::open_display_dc`, DeleteDC le rend : `delete_dc`), CreateBitmap sans bits, NtGdiCreateCompatibleBitmap,
  NtGdiStretchDIBitsInternal (`gdi::dibits` : 1 à 32 bits sans compression, au plus proche, vers le monochrome), le
  drapeau monochrome des surfaces. USER (`win32k::cursor`) : objets `TYPE_CURSOR` (CREATEEMPTYCUROBJECT,
  NtUserSetCursorIconData : la forme tirée des masques, des couleurs et de l'alpha ; NtUserFindExistingCursorIcon :
  LR_SHARED du processus puis curseurs du système ; NtUserDestroyCursor ; NtUserGetIconSize) ; les 16 curseurs du
  système chargés par `user32` au premier NtUserSwitchDesktop (le rappel LOADDEFAULTCURSORS, n° 3) et posés par
  NtUserSetSystemCursor ; le curseur de chaque thread (NtUserSetCursor, GetCursor par NtUserGetThreadState) et celui
  de l'écran, du thread sous le pointeur ; WM_SETCURSOR à chaque message de la souris qui sort de la file (hors
  capture), et DefWindowProc (curseur de la classe, flèches doubles des bords, flèche) ; le curseur logiciel de
  `display` dessine toute forme à son point chaud. Tests : hôte (`abi::user`, `gdi::dibits`, `cursor`, `handles`) ;
  scénario `cursor` (`tests/native/cursor1.c`, la croix vérifiée à l'écran), `mouse` (un pixel de la flèche de
  `user32`), sur AMD et Intel, et les scénarios GUI. Pas encore : CreateCursor et CreateIconIndirect (GetObject,
  CopyImage, GetDIBits), GetIconInfo, DrawIconEx (l'icône du titre), les curseurs animés, ShowCursor, ClipCursor,
  GetClassLong(GCLP_HCURSOR).
- **M5, le dernier critère : les apitests de ReactOS** (`claude/apps-wave`,
  [`compat/m5-rostests.md`](compat/m5-rostests.md)). Le banc est fait : `cargo xtask rostests-fetch` (l'arbre
  0.4.16 par Git, dans `third_party/reactos-0.4.16/`), `xtask/src/rostests.rs` (winnt.h généré, SAL neutralisée,
  PSEH ; un pilote par module, commande initiale de `smss`, qui prend `WinSta0\Default` comme winlogon et lance
  chaque test détaché dans un coureur, sa sortie relayée par `DbgPrint`), scénarios `rostests` (ntdll) et
  `rostests-kernel32`, avec `interactive` (sans lui, la sonde termine `smss` 10 s après son début). Jugement :
  `apitests-floor` (un plancher qui ne baisse pas : le scénario échoue en dessous) et le seuil du M5 (50 %,
  rapporté). Sans l'arbre, les scénarios sont sautés, et `cargo xtask test` ne s'arrête plus. Le banc a mis au
  jour un manque de Ps : la fin d'un thread n'était pas annoncée (`LPC_CLIENT_DIED`), `csrss` gardait ses clients
  morts et la table des 64 threads de Ke se remplissait ; c'est fait (`ps::exit::notify_client_died`,
  `lpc::request_port`, `process_settings_self_test`). Le banc compile tests et PSEH avec les options i386 de
  ReactOS (`-fno-omit-frame-pointer`… : sans elles, chaque `__except` qui attrapait tuait le test,
  STATUS_UNWIND). **Mesure du 2026-11-10 : ntdll 33/84, kernel32 11/29, 39 % ; le seuil de 50 % n'est pas
  atteint** (il manque 9 tests ntdll et 4 kernel32), le critère reste décoché ; ce sont les planchers. La suite,
  vers le seuil : les tests qui meurent ou pendent, puis les assertions une à une (listes dans le document), en
  montant le plancher à chaque commit. Contournement à suivre : le pilote prend lui-même `WinSta0\Default` ; la
  station par défaut d'un chemin de bureau qui n'en nomme pas reste à faire dans `win32k::startup`
  (IntResolveDesktop). Aussi : `docs/compat/syscalls.md` régénéré et les tests de `win32k::defwnd` recompilés
  (`cargo xtask lint` échouait). Les scénarios `cmd` et `installer-finish` échouaient sur la branche : `main` les a
  réparés (a05f7dd, et la sonde qui compte la dernière étape de l'installateur), et la fusion e359af6 les apporte ;
  `installer-finish` repasse sur AMD et Intel après elle.

- **Revue NTFS : sérialisation ATA** (`feature/m9-ntfs-kernel-readonly`, PR #112) : lecteurs NTFS indépendants mais canal PIO partagé ; `hal::ata` possède désormais un KSpinLock par canal primaire/secondaire, commun aux copies de disque et au maître/esclave. IDENTIFY, lecture, écriture et FLUSH le tiennent de la sélection jusqu’à la fin de commande ; préemption différée à DISPATCH_LEVEL, aucune allocation de système de fichiers sous ce verrou. Ordre : volume éventuel puis canal. Test hôte de transactions concurrentes simulées, indépendance des canaux et libération après erreur. NTFS1 ouvre deux handles depuis deux threads, vérifie 256 lectures à offsets différents (2 Mio) et exige une progression entrelacée. Contrôle par mutation : retirer uniquement le garde de read_sectors fait échouer QEMU AMD sur `[ntfs] FAIL: concurrent read status` ; garde restauré. Lint et 959 tests hôte passent (4 ignorés) ; gpt-persistence passe, fsck.vfat propre. Relance finale NTFS réussie : AMD 14,3 s, Intel 14,0 s ; progression entrelacée des lecteurs vérifiée et SHA-256 du disque inchangé.

- **Synchronisation PR #112 / main `4af4787` (PR #116)** : conflit de passation résolu en conservant les notes NTFS/ATA et les notes d’envoi de tampons entre threads. Aucun conflit de code. Lint propre et 961 tests hôte réussis (4 ignorés).

- **M9 NTFS, montage noyau en lecture seule** (`feature/m9-ntfs-kernel-readonly`, depuis main `738b823`, synchronisée avec `11a3464`) : backend NTFS d'Io derrière Volume/File ; identification sur partition bornée, disque de données D: sans déplacer C:/SystemRoot du FAT. Lecture, chemins $UpCase, énumération et informations du volume ; mutations refusées avant toute écriture. Tailles de fichiers et compteurs de clusters en 64 bits. Un lecteur indépendant par opération évite de tenir un spinlock de volume pendant les allocations et E/S NTFS (PASSIVE_LEVEL). Les records internes 0..15 ne sont pas énumérés comme fichiers utilisateur. Tests Io/NTFS et test d'adaptateur sur image mkntfs passent, avec compteur de writes/flush à zéro. Scénario ntfs-readonly : appels système natifs sur une vraie image mkntfs/GPT, QEMU AMD 13,8 s et Intel 13,3 s après synchronisation ; contenu, Unicode, EOF, informations, énumération et refus des mutations vérifiés, SHA-256 du disque inchangé. PR #112. Revue corrigée : unités UTF-16 brutes conservées jusqu’à NtQueryDirectoryFile, y compris surrogate isolé ; GENERIC_READ/MAXIMUM_ALLOWED ouvrent en lecture, droits de mutation retirés avant insertion du handle, écritures refusées par STATUS_ACCESS_DENIED. Tests sur image et programme natif couvrent les deux cas. Lint propre, 958 tests hôte réussis après synchronisation avec main (4 ignorés), tests réels ntfs-3g explicitement exécutés et réussis. QEMU AMD/Intel passent après correction ; gpt-persistence passe en 22,1 s avec fsck.vfat propre. Les interdictions de fallback FAT des scénarios suivent le nouveau message de montage. Limite restante : ouverture par chemin d’un nom avec surrogate isolé non prise en charge par le gestionnaire d’objets UTF-8 (énumération sans perte fonctionnelle).

- **Un tampon du noyau envoyé à la fenêtre d'un autre thread** (`claude/winlogon-sendmessage` repris sur main
  `11a3464`, après la destruction de la PR #114 ; M5 étape 9, [`compat/m5-csrss.md`](compat/m5-csrss.md), étape 26) :
  `win32k::sent::send_buffer` ; le message emporte la copie du tampon (WM_WINDOWPOSCHANGING et son WINDOWPOS…), le
  thread de la fenêtre l'emballe vers son mode utilisateur, et ce que la procédure y écrit revient à l'envoyeur. Avec
  la destruction : un tel message rendu à son envoyeur (la fin du thread de la fenêtre, `sent::abandon_all`, ou sa
  destruction) fait échouer l'envoi sans rien recopier. Tests : hôte (`win32k::sent`), scénario `send-messages`
  (SetWindowPos de la fenêtre d'un autre thread ; mutation du retour détectée), `smss`, `destroy`. **`winlogon` et la
  ruche du LiveCD** : la ruche SYSTEM épinglée dit une installation en cours (`Setup\SetupType` non nul, `CmdLine` =
  `setup -mini`) ; `winlogon` lance l'installation de ReactOS (absente du disque) au lieu du logon, et attend.
  **Décision à prendre** : la couche Mino des ruches (ADR-012 : un système installé, `SetupType` = 0, et l'ouverture
  de session automatique), en attendant ou par `tools/mkhive`, pour que `winlogon` aille au logon (`msgina`,
  `userinit`, `explorer`).

- **DestroyWindow, DestroyMenu, et la fin d'un thread ou d'un processus GUI** (`claude/win32k-destroy`, sur
  main `a6fc45d` ; M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md), étape 14) : `win32k::destroy`
  (co_UserDestroyWindow, IntSendDestroyMsg, co_UserFreeWindow de ReactOS comme spécification) ; NtUserDestroyWindow
  (refusé pour la fenêtre d'un autre thread ou d'un bureau : 5 ; WM_PARENTNOTIFY, cachée, fenêtres possédées
  d'abord, une autre fenêtre activée, `input::activate_other`, le clavier rendu, WM_DESTROY de haut en bas,
  WM_NCDESTROY de bas en haut ; minuteries, messages de la file, envoyeurs réveillés, région à peindre, capture,
  menu de la barre, DC du cache, propriétés, ordre Z, puis le handle) ; une création qui échoue détruit sa fenêtre ;
  NtUserDestroyMenu. Les rappels de Ps à la fin d'un thread GUI puis d'un processus GUI (`ps::set_win32_callouts`,
  documentés avec leur IRQL) : le thread quitte le premier plan, ses fenêtres sont détruites sans message, ses
  minuteries partent, sa file est vidée, les messages qu'on lui avait envoyés reviennent à leurs envoyeurs, il quitte
  son bureau ; le processus rend ses menus, les DC du cache qu'il tenait, ses objets GDI, ses classes, ses bureaux et
  sa station. La table des handles USER retient le processus et le type de chaque objet : GetGuiResources compte les
  fenêtres. Corrigé : NtUserGetGuiResources prenait 1 pour GDI et 2 pour USER (le SDK : 0 et 1). Tests : hôte
  (`handles`, `queue`, `sent`, `gdi::handles`, `gui`), scénario `destroy` (`tests/native/destroy1.c`, un processus
  fils compris), sur AMD et Intel, et les scénarios GUI touchés. Les fenêtres partant avec leur processus, les
  programmes de `gui`, `text`, `bitmap`, `mouse` et `mouse-windows` attendent 5 s après leur dernier marqueur, le
  temps de la capture d'écran (`gui`, `text` et `bitmap` n'attendent plus leur statut de sortie). Vu en chemin :
  `user32` ne sait pas lire nos menus (IsMenu toujours FALSE ; AppendMenu(MF_POPUP) n'attache pas le sous-menu,
  faute de `MIIM_SUBMENU`) : à reprendre avec les menus. Pas encore : WM_ASYNC_DESTROYWINDOW aux enfants d'un autre thread, les crochets, le
  WM_MOUSEMOVE après une destruction, le menu système, `spwndLastActive`.

- **M9 NTFS, bootstrap de MFT répartie** (`feature/m9-ntfs-mft-bootstrap`, PR #111, depuis main `605ae94`) : résolution progressive des extensions DATA de la MFT, uniquement à travers les mappings déjà validés ; bornes et validations partagées avec le lecteur ATTRIBUTE_LIST. 39 tests unitaires passent, dont dépendances hors ordre VCN, records chevauchant deux runs, erreurs d'E/S, corruptions et limite de 64 records ; refus des cycles ou records partiellement mappés sans E/S spéculatives. Validation locale : cargo xtask lint, tests hôte (949 réussis, 3 ignorés), images ntfs-3g (512/4096/8192) et cible no_std passent. La MFT répartie est couverte par les images synthétiques ; les images ntfs-3g vérifient les régressions générales. Aucun branchement noyau. Limites : liste elle-même entièrement décrite en base, pas de récupération par miroir. Contrat et reprise : `docs/compat/ntfs.md`. Suite : adaptateur de partition et montage Io en lecture seule dans une PR coordonnée avec le chantier noyau.

- **Une fenêtre créée avec un menu** (`claude/desktop-launch-menu`) : `desktop-launch` échouait sur `main` depuis les
  menus de la PR #107 (`d4d2231`). Tant que CreateMenu n'existait pas, LoadMenu rendait NULL et le dialogue de
  `taskmgr` se créait sans barre. Depuis, LoadMenu rend un vrai menu, que NtUserCreateWindowEx refusait encore
  (« no menus yet », `ERROR_INVALID_MENU_HANDLE`) : le dialogue n'était pas créé, et la liste des processus jamais
  lue. C'est aussi ce qui terminait `taskmgr` dans `claude/apps-wave` (l'assertion `pdi != NULL` de `user32` suit
  l'échec du dialogue), que `d4d2231` attribuait aux tubes nommés. Corrigé : `win32k::window::create_window`
  donne à une fenêtre qui n'est pas fille sa barre `hMenu` dès sa création, avant WM_NCCALCSIZE ; un menu qui
  n'existe pas rend `ERROR_INVALID_MENU_HANDLE` (`creation_menu`). Tests : hôte (`creation_menu`), scénario `gui`
  (zone cliente plus basse de SM_CYMENU, menu invalide refusé), `desktop-launch` sur AMD et Intel. **Le menu de la
  classe** (`lpszMenuName`) : `user32` le charge lui-même avant NtUserCreateWindowEx pour un style qui a WS_POPUP ou un
  bit de WS_OVERLAPPEDWINDOW (vu dans son code : GetClassInfoExW puis LoadMenuW), et il passe donc par `hMenu` ;
  pour les autres (WS_OVERLAPPED seul…), win32k le demande à `user32` par le rappel LoadMenu (n° 6,
  `win32k::callback::load_menu`, co_IntCallLoadMenu), du module de la classe ; le nom est copié dans le noyau à
  l'enregistrement (`MenuName::name`). Tests : hôte (les arguments du rappel), scénario `gui` (classes de module
  `shell32`, dont les menus `MENU_001` et 206 : `user32` refuse une classe de son propre module ; mutation du rappel
  détectée). Pas encore : `user32` lit GetMenu dans `IDMenu` du `WND`, que le noyau n'écrit pas pour une barre (le
  handle de la table USER ne désigne pas un `MENU` que `user32` sache lire).

- **M9 NTFS, ATTRIBUTE_LIST** (`feature/m9-ntfs-attribute-list`, PR #103) : listes résidentes/non résidentes bornées, références/instances vérifiées et assemblage des extents DATA ou index. Validation indépendante ntfs-3g : trois images (clusters 512/4096/8192), 162 fichiers chacune, listes forcées par 40 flux nommés ; comparaison des contenus sans nom avec ntfscat. Tests synthétiques des extents, index déplacés, références invalides et bornes. MFT avec liste au bootstrap encore refusée ; aucun montage noyau. Limites et reprise : `docs/compat/ntfs.md`. Validation locale : 28 tests NTFS, 906 tests hôte (3 ignorés), images ntfs-3g, Clippy hôte/noyau/loader et cible no_std passent. Le rapport syscalls.md périmé sur main b7d41ff a été régénéré dans un commit séparé (8 services win32k déjà implémentés) ; cargo xtask lint passe intégralement. Synchronisation avec main 68e8f9a : notes des deux branches conservées et rapport des services régénéré ; sept appels de test nc_calc_size hérités de main ont été adaptés au paramètre has_menu=false dans un commit séparé. Après synchronisation, cargo xtask lint et les tests hôte passent (937 réussis, 3 ignorés). Suite : bootstrap MFT en PR séparée.

- **`services.exe` et `lsass.exe` ; `winlogon` va jusqu'à sa fenêtre SAS** (`claude/winlogon-services`, par-dessus
  `claude/sharp-davinci-37d7d9` (NPFS), `main` et `claude/fpu-double-fault` ; M5 étape 9,
  [`compat/m5-csrss.md`](compat/m5-csrss.md), étape 25) : sur le disque, `services.exe`, `lsass.exe`, `msv1_0.dll`,
  `msgina.dll` et les ruches SECURITY et SAM (montées comme SOFTWARE). Se : le serveur de commandes du moniteur de
  références (`ntoskrnl::srm` : `\Security`, `\SeRmCommandPort`, `\SeLsaInitEvent`, un thread noyau qui accepte `lsass`
  et se connecte à son `\SeLsaCommandPort` ; `se::logon` pour ses sessions) ; Ps : un TID réservé au thread du SRM
  (`reserve_system_thread_id`, que Lpc accepte par `client_exists`) ; NtQueryInformationThread(ThreadAmILastThread),
  NtSetDefaultLocale (locale du système), NtUserSetLogonNotifyWindow. Corrigé en chemin : l'horloge écrivait la page
  `KUSER_SHARED_DATA` de l'ancien chargeur par `0x7FFE0000` dans l'espace courant ; un thread de `services.exe`
  courant à un tick y avait sa page en lecture seule (STOP 0x0A) ; elle passe par l'alias du noyau. `winlogon` ne
  s'arrête plus : il change de bureau et reste dans sa boucle ; il ira plus loin par USER (un message envoyé à la
  fenêtre d'un autre thread, celle de l'état de `msgina` : M6). Tests : hôte (`abi::security`, `se::logon`), scénario
  `smss` (AMD et Intel ; ses comptes d'appels qui dépendent de jusqu'où vont les processus sont devenus des préfixes).
  Suite : les messages envoyés entre threads (M6) ; NtCreateIoCompletion (le pool de threads de `rpcrt4` dans
  `lsass`) ; `svchost.exe` et les services ; FSCTL_PIPE_IMPERSONATE ; la sonde qui terminerait aussi les
  petits-enfants de `smss`.

- **Le scénario `cmd` ne compte plus les fichiers** (`claude/pensive-goldstine-131ffb`) : il échouait sur `main`, sur
  AMD et Intel. `dir /b C:\*.TXT` listait aussi `A long name.txt` (self-test VFAT du démarrage), la racine de `C:`
  comptait 34 fichiers et non 22 (les programmes de `tests/native/`), ce qui décalait les lignes attendues de
  `OUT.TXT` et de `DIR.TXT` ; `forbid = 0 bytes free` attrapait « 4,180,480 bytes free ». `dir /b` écrit maintenant
  `C:\LIST.TXT`, imprimé sans numéros, dont `CONCMD1.EXE` vérifie qu'il ne tient que des `.TXT` ; pour `dir C:\`,
  il vérifie que le résumé compte les fichiers et répertoires listés ; le motif interdit vise `Dir(s)` suivi d'une
  place nulle. Détail : [`compat/m5-console.md`](compat/m5-console.md), étape 8.

- **La TSS tient dans une seule page** (`claude/fpu-double-fault`) : le scénario `fpu` s'arrêtait (STOP 0x7F, double
  faute, `RIP 0x401000`) sur l'hôte Windows, AMD et Intel, sur `main` aussi. La trace `-d int` de QEMU montre le
  #PF de la première instruction d'un thread i386 qui faute à nouveau pendant sa livraison, sur `0x8017f000` : la
  lecture de RSP0 (TSS+4, 8 octets alignés sur 4) chevauchait une page dans ce binaire, et QEMU 11.1 tronque à 32 bits
  l'adresse de la seconde page d'une telle lecture implicite quand l'interruption vient du mode compatibilité (TR
  tient bien `0xffffffff8017eff8`). `hal::gdt` met la TSS dans un bloc aligné sur 128 octets (`TssBlock`) et
  `gdt::init` vérifie qu'elle ne franchit pas de page ; contournement documenté dans le module. Le défaut de QEMU
  n'est pas encore signalé en amont ni réduit à un cas minimal : tâche de diagnostic ouverte (06, règle 9). Tests :
  hôte (`the_tss_never_crosses_a_page`), mutation (sans l'alignement, `fpu` s'arrête au démarrage sur « the TSS
  crosses a page ») ; `fpu` AMD et Intel, `smoke`.

- **Les tubes nommés d'Io (NPFS) ; `winlogon` démarre son serveur RPC** (`claude/sharp-davinci-37d7d9`, M5 étape 9,
  [`compat/m5-csrss.md`](compat/m5-csrss.md), étape 24) : `io::npfs` (`\Device\NamedPipe`, créé au démarrage ;
  `\??\PIPE` vient de `smss`) tient les tubes, leurs instances, leurs états et leurs files de données (messages et
  octets, lectures partielles, quotas et écritures qui attendent, aperçu, attente d'instance) ; `io::request` garde les
  demandes en attente et les termine hors du verrou ; `sys::pipe` : NtCreateNamedPipeFile, NtFsControlFile
  (FSCTL_PIPE_LISTEN, DISCONNECT, PEEK, WAIT), NtCancelIoFile, et les tubes dans NtCreateFile, NtOpenFile, NtReadFile,
  NtWriteFile, NtQuery/SetInformationFile (FilePipe, FilePipeLocal, FileName), NtQueryVolumeInformationFile
  (FileFsDeviceInformation) et les attentes (l'événement du fichier). Les E/S asynchrones des tubes sont faites : sur
  un fichier asynchrone, `STATUS_PENDING`, puis le thread qui termine la demande écrit les données et le bloc d'état
  dans le processus du demandeur, signale ses événements et met en file son APC de fin. Le vrai `winlogon` crée
  `\pipe\winreg`, le thread serveur de `rpcrt4` l'écoute (`STATUS_PENDING`), puis `winlogon` s'arrête à
  `services.exe`, absent du disque (« WL: Could not start services.exe »). Tests : hôte (`abi::pipe`, 22 de
  `io::npfs`), scénario `pipes` (`tests/native/pipe1.c` : un tube de messages au serveur asynchrone comme celui de
  `rpcrt4`, un tube anonyme d'octets ; AMD 21 s, Intel 20 s), scénario `smss`. Suite : `services.exe` sur le disque
  (puis `lsass.exe`, `msgina`) ; FSCTL_PIPE_IMPERSONATE, que le serveur de `rpcrt4` demandera au premier appel ;
  la fin d'un thread qui annule ses demandes (IoCancelThreadIo). Limites dans l'étape 24. Suite de démarrage sur
  l'hôte Windows : 75 runs sur 80 passent ; `smss` Intel a échoué une fois puis repassé (instabilité) ; `fpu` (STOP
  0x7F, double faute à l'entrée d'un thread de l'ancien chargeur) et `cmd` échouent aussi sur `main` (`103b381`,
  vérifié) : les marqueurs de `cmd` sont périmés (`A long name.txt`, que crée l'autotest VFAT de `36b6714`, s'ajoute
  à `dir /b`, et la racine a 34 fichiers, ligne 42 du listing, au lieu de 22, ligne 30 ; `PIPE1.EXE` en ajoute un ; et
  `forbid = 0 bytes free` attrape une place libre qui finit par 0).

- **Le moteur de l'installateur va au bout malgré la fin de son thread** (`claude/install-critical-region`, par-dessus
  la PR #97) : préparation, formatage et copie passent par `io::install::run_exclusive`, qui tient le verrou exclusif
  du moteur dans une région critique (`ke_enter_critical_region`) ; la fin du thread (APC noyau normal) attend que le
  travail soit fini et le verrou rendu. Avant, un thread terminé pendant l'IOCTL de copie sortait au milieu, le
  verrou pris pour de bon et le volume à moitié écrit. Test : `install_lock_self_test` en phase 1 (scénario `smoke`,
  marqueur `[smoke] Io: the installer's engine holds back a thread's termination`) ; sans la région, il arrête le
  système sur son assertion (vérifié par mutation).

- **La sonde de `smss` laisse finir la copie de l'installateur** (`claude/relaxed-lewin-04078b`) : `installer-ui`
  et `installer-finish` ne finissaient plus sur `main`, sur AMD comme sur Intel. La sonde de `test-smss`
  (`ntoskrnl::userland::run_native`) termine son programme 10 s après sa dernière touche, et la copie du système
  (`io::install::copy_files` : l'arbre du ramdisk, 44 Mo, et pour `installer-finish` les fichiers de boot, 44 Mo
  encore) dure plus longtemps sous QEMU : `SMSS.EXE`, `csrss` et `SETUP1.EXE` étaient terminés en pleine copie
  (« did not end within 10 s »), et le délai du scénario expirait. Le moteur publie maintenant sa dernière étape
  (`io::install::last_step_time` : le début de chaque préparation, formatage, volume formaté et copie, puis chaque
  répertoire créé et chaque morceau d'au plus 1 Mio copié, `copy_file_data`, qui copie aussi les fichiers de boot
  et le shell installé) ; la sonde la compte comme une touche. Les deux scénarios sont le test : `installer-ui`
  interdit aussi « did not end within 10 s » (sans la correction de la sonde, il y échoue en pleine copie, vérifié
  par mutation, au lieu d'attendre ses 900 s) ; `installer-ui` (47 s, 44 s) et `installer-finish` (125 s, 118 s)
  passent sur AMD et Intel. Au second démarrage d'`installer-finish`, la sonde termine encore `smss` : le système
  installé n'a pas de touche, c'est la fin attendue. Vu en chemin : le thread de `SETUP1.EXE` terminé pendant
  l'IOCTL de copie sortait au milieu de la copie (un APC noyau normal), en laissant `PREPARE_LOCK` pris et le volume
  à moitié écrit (corrigé : la région critique de l'entrée précédente).

- **M9 NTFS, parcours des répertoires** (`feature/m9-ntfs-paths`) : lecture de `$I30` (INDEX_ROOT, INDEX_ALLOCATION, BITMAP), fixups INDX et parcours borné avec détection des cycles. Comparaison des entrées avec ntfsls sur images mkntfs ; résolution des chemins imbriqués avec références séquencées et `$UpCase`, normalisation bornée et refus des noms ambigus. 19 tests unitaires et comparaison de 162 fichiers par image ntfs-3g (clusters 512/4096/8192) passent. Limites et reprise : `docs/compat/ntfs.md`. Suite : ATTRIBUTE_LIST et extents, puis montage noyau séparé. PR #95.

- **M9 anticipé, lecteur NTFS isolé** (`feature/m9-ntfs-readonly`) : `libs/ntfs`, interface de lecture seule bornée à une partition, validation du secteur de démarrage. Aucun branchement au noyau ou à M6. FILE et fixups, attributs résidents/non résidents et lecture par numéro MFT (MFT et fichiers fragmentés) sont implémentés ; Tests hôte de corruption et validation croisée mkntfs/ntfscat (clusters 512 et 4096) ; limites et reprise dans [compat/ntfs.md](compat/ntfs.md). PR #94 fusionnée ; les index et chemins sont traités dans le lot PR #95 ci-dessus, le montage noyau reste séparé.

Où en est le travail, ce qui vient ensuite, et comment le reprendre. Ces notes ne font pas foi (les documents 01 à
06 et `docs/compat/` font foi) ; elles servent à reprendre une session, depuis n'importe quel compte. Les mettre à
jour à chaque commit qui change l'état.

## État

- Jalon courant : **M5** ([05](05-feuille-de-route.md#m5--mode-console-puis-spike-s2)) ; **M4 terminé** : ses trois
  critères de sortie sont cochés (`smss` crée ses variables d'environnement et `\KnownDlls` ; un fichier de `C:` et une
  valeur du registre se relisent après un redémarrage, scénarios `persistence` et `registry-persistence`, `fsck.vfat`
  propre). Ce que le M4 laisse à faire est listé ci-dessous (« Dettes du M4 »). Au M5, `smss` crée sa session et
  lance `csrss.exe`, qui protège son processus (Se), crée sa section partagée (Mm), charge `basesrv`, puis `winsrv`
  (USER sur le win32k minimal, puis la console `consrv`), se connecte à `smss` par LPC (et `smss` à lui) : **`csrss`
  est démarré**. `smss` lance ensuite sa commande initiale, `winlogon.exe` (étape 9, en cours), garde un handle
  sur son processus (NtDuplicateObject) et le confie à `csrss`, qui en fait un processus CSR ; `winlogon` se
  connecte à `csrss` (vue `SEC_NO_CHANGE` de sa section partagée) et à win32k, s'inscrit comme processus de logon,
  crée la station interactive `WinSta0` et ses bureaux, s'y place (la fenêtre du bureau d'entrée est montrée et peinte
  par WM_PAINT : premier affichage, GDI et `gopfb`), charge sa disposition de clavier (dont la page de code vient
  d'un rappel de `user32` : KeUserModeCallback), démarre son serveur RPC (le tube nommé `\pipe\winreg` : NPFS,
  Io), lance `services.exe` et `lsass.exe` (qui se connecte au moniteur de références de Se), charge `msgina`, crée
  sa fenêtre SAS et reste dans sa boucle, où il attend USER (M6) : [`compat/m5-csrss.md`](compat/m5-csrss.md),
  étapes 15 à 25.
- La sonde console, étape 8 (M5, [`compat/m5-console.md`](compat/m5-console.md)) : ce que `dir` affiche autour des
  noms (en-tête du volume, dates, place libre ; NtQueryDefaultLocale, FileFsVolume/Size/FullSizeInformation,
  FileNameInformation, FileBasicInformation en écriture ; dates de FAT) : **le critère de `cmd.exe` interactif du M5
  est coché**. Sur `claude/new-session-696xfc`, par-dessus l'étape 7 (`claude/m5-cmd`, PR #66). L'étape 6 (le clavier
  jusqu'aux fenêtres) est la PR #65, l'étape 5 (le texte de la console peint) la PR #64 ; les étapes 3 (Sleep(0) :
  **le critère des 8 threads du M5 est coché**) et 4 (la fenêtre console montrée) sont les PR #62 et #63. Une branche
  locale `backup/thread-is-terminated-stale` garde un travail périmé d'une session antérieure (remplacé par `main`) :
  à supprimer.
- Branches de travail : `claude/m5-se` (l'étape 2 du M5, PR à ouvrir), partie de `main` après la fusion de #35, puis,
  chacune par-dessus la précédente, `claude/m5-mm` (l'étape 3), `claude/m5-boot` (l'étape 4), `claude/m5-services`
  (l'étape 5), `claude/m5-ex` (l'étape 8), `claude/m5-win32k` (l'étape 6) et `claude/m5-lpc` (l'étape 7) ;
  l'étape 9 sur `claude/new-session-696xfc`, partie de `main` après la fusion de #43. Les PR se fusionnent dans `main` ; après une fusion, repartir de `origin/main` (avance rapide si la
  branche y est déjà incluse : `git merge-base --is-ancestor HEAD origin/main`).
- Chantier « installation et formatage » (parallèle à la ligne GUI, crates disjointes ; plan en F1–F7, ADR-022) :
  `claude/libs-fatfs`, par-dessus `claude/new-session-696xfc` puis `main` (après la fusion de #57), en fait les
  étapes F2 et F1 — la crate `libs/fatfs` (`no_std`, avec `alloc`) tient la construction d'image FAT32 déplacée de
  `tools/mkfat` sans un changement d'octet (seul changement : les `use` de `alloc`, le `no_std` l'exigeant) ;
  `mkfat` ne garde que ses arguments et ses programmes de test, et les tests croisés (`fatfs` construit,
  `io-manager` relit, `fsck.vfat` valide) ont suivi la crate ; **F1, `NtQueryDirectoryFile`** (le `FindFirstFile`
  du vrai kernel32, scénario `dir` : motif `?`/`*` et méta-caractères de DOS, reprise du scan, motif que le file
  object garde, ordre des arguments de ReactOS, `ShortNameLength` en octets — détails dans
  [`compat/io-install.md`](compat/io-install.md)).
  Vérifié sur un hôte **Windows** (rustup, nightly épinglé, Build Tools VS, QEMU 11, MSYS2) : **tous les scénarios
  boot passent**, `gui` compris (22 boot runs) ; `cargo check -p fatfs -p mkfat` et `cargo test --release -p fatfs
  -p mkfat` verts (10/10 ; `fsck.vfat` absent de l'hôte : sauté, comme prévu) ; le noyau et le chargeur y compilent
  (`cargo build -p ntoskrnl -p mino-loader --profile kernel`) ; l'userland ReactOS 0.4.16 y est en place
  (`third_party/reactos/0.4.16` : l'ISO vient de l'archive au SHA-256 épinglé, le tampon `.fetched` écrit à la
  main). Pour cela, `xtask` tourne sous Windows : son monitor HMP passe par un port TCP de localhost (`Monitor`,
  `screen.rs`) là où les sockets Unix n'existent pas, et le chemin du `screendump` est quoté (un répertoire du run
  peut tenir un espace, sur tout hôte) ; les compilateurs natifs viennent de MSYS2 (`mingw-w64-i686-gcc`, et
  `clang`/`lld`/`llvm` en x86_64 — les paquets i686 ont disparu ; des copies `i686-w64-mingw32-dlltool` et
  `-as` sont posées à côté de `dlltool` et `as`, que le préfixe d'`argv[0]` fait chercher), et QEMU par la variable
  `QEMU`. Reste la limite de l'hôte : le profil dev de `hal` n'y compile pas (le
  `#[thread_local]` d'`irql.rs` et le codegen COFF/TLS du nightly : « offset is not a multiple of 16 » ; le profil
  release passe ; même racine que le commentaire de `.cargo/config.toml` pour le noyau).
  Reprise Linux sur **`claude/libs-fatf`** :
  `cargo check --workspace` et `cargo test --workspace` passent ; l'image du
  `mkfat` avant l'extraction (parent de `834686a`) et celle de la branche sont
  identiques octet par octet (SHA-256
  `8bd13156c1b240a4c888e8bee7a68d9cf7c5b81b1960ff561efe3af7e2dab095`, fichiers
  standard ; même comparaison réussie avec des sous-répertoires, noms longs,
  fichier vide et fichier de plusieurs clusters). **F3, la bibliothèque de formatage, est faite** : `fatfs::format`,
  `WriteSectors`, géométrie vérifiée avant écriture, formatage rapide en mémoire
  constante, en-têtes communs à l'image, erreurs d'E/S propagées ; tests hôte,
  relecture par Io et `fsck.vfat`, quatre mutations détectées (voir
  `compat/io-install.md`). Validation Linux : `cargo xtask lint` sans warning,
  721 tests hôte réussis et 28 démarrages QEMU réussis (les 6 avec captures
  relancés avec accès aux sockets locales du moniteur), aucun scénario sauté ;
  `cargo check -p fatfs --target x86_64-unknown-none` passe.
  F1 est déjà fait sur cette branche.
  **F4 est fait sur cette branche** : `libs/gpt` lit et écrit les tableaux,
  leurs CRC et le MBR protecteur ; récupération par une copie valide,
  conflits refusés. `io::partition` expose une vue bornée et monte la première
  partition Basic Data (EFI ignorée) ; les volumes FAT32 bruts restent pris
  en charge. `disk = system-gpt` et `gpt-persistence` testent la persistance
  après redémarrage, sur AMD et Intel, les deux GPT et la FAT vérifiées ;
  `sgdisk -v` indépendant valide les images. Tests unitaires et croisés
  FAT/GPT/Io, cinq mutations détectées ; `cargo xtask lint` propre et
  738 tests hôte et 30 scénarios QEMU réussis, aucun scénario sauté.
  Détails et limites dans
  `compat/io-install.md`. Aucun appel système ni IOCTL ajouté.
  Étape suivante réalisée : image de développement unique ESP + système,
  `cargo xtask image --output ...`, plan de disposition pur dans
  `xtask::install::Plan`, écriture dans un fichier neuf, puis
  `cargo xtask run --image ...`. Le noyau reconnaît aussi le GPT du disque
  primaire (sans confondre l'ancienne ESP FAT virtuelle avec `C:`), et le
  scénario `installed-persistence` démarre puis redémarre cette unique image.
  Le prompt UI/UX réutilisable est dans `design/installer-ui-prompt.md`.
  Validation Linux : lint propre, 740 tests hôte et 32 scénarios QEMU
  réussis (suite reprise après saturation de l’espace temporaire, sans
  scénario sauté). Les commandes publiques `image` et `run --image` ont
  été exécutées ; la seconde atteint la sonde SMSS sur le disque primaire.
  GPT vérifié par `sgdisk`, ESP et système par `fsck.vfat`, destination
  existante refusée sans altération.
  `main` est maintenant intégré à la branche : son pilote PS/2 et son chemin
  clavier jusqu'aux fenêtres donnent à l'installateur le focus, WM_KEYDOWN,
  WM_CHAR et la traduction de la disposition. La souris et les curseurs
  restent absents. **Premier jalon UI réalisé** : `SETUP1.EXE`, sonde Win32
  native à cinq écrans et contrôles GDI, navigation Tab/Retour/Espace/Échap,
  revue avant la limite d'écriture, cinq étapes de progression et écran de
  fin vérifié. Le scénario `installer-ui` exerce les retours et la progression
  au clavier et vérifie l'écran ; l'installation est explicitement simulée et
  le programme n'écrit aucun disque. **Premier contrat noyau branché** :
  `NtDeviceIoControlFile` et `IOCTL_MINO_SETUP_QUERY` rendent à l'UI la cible
  ATA secondaire de 96 Mio, un plan immuable (ESP 40 Mio, système 54 Mio) et
  son jeton. `io_manager::install` refuse le disque système et le média de
  démarrage, valide les deux géométries avec `fatfs::format`, et ne contient
  aucune commande d'écriture. Le scénario `disk = target` fournit un disque
  vierge distinct ; `installer-ui` passe sur AMD et Intel. Détails et plan dans
  [`compat/install-ui.md`](compat/install-ui.md).
  **Lot 2 du moteur fait** : `IOCTL_MINO_SETUP_PREPARE` (`abi::setup`,
  `SetupPrepare` de 16 octets) — le média de démarrage et le disque qui
  porte `C:` refusés avant toute écriture, le plan recalculé et le jeton
  reverifié (la capacité est dans son empreinte), un disque qui porte déjà
  des tables refusé sans être touché, puis `libs/gpt::write` (secours
  d'abord, flush entre copies) et la relecture `libs/gpt::read` exigeant
  les deux copies valides et les plages du plan ; GUID déterministes tirés
  du jeton (la même demande écrit les mêmes octets). Self-test noyau
  `install_prepare_self_test` sur chaque boot (refus du disque système
  vérifié dans les scénarios `disk = system`, chemin complet dans le
  scénario `installer-prepare`, AMD et Intel) ; cinq tests hôte de
  `prepare_disk` ; statuts NT de chaque refus. Détails dans
  [`compat/io-install.md`](compat/io-install.md), lot 2.
  **Lot 3 fait** : l'UI appelle la préparation réelle — `SETUP1.EXE`
  renvoie le jeton de l'aperçu par `IOCTL_MINO_SETUP_PREPARE` à
  l'activation d'« Install », journalise la réussite ou le refus, et
  l'écran final dit ce qui reste simulé ; le self-test noyau passe derrière
  la feature `test-install` (les autres scénarios gardent la cible vierge
  pour l'UI) ; **verrou exclusif du moteur** (`Exclusive`, Busy →
  `STATUS_DEVICE_BUSY`), une seule préparation à la fois ; chaque marqueur
  `[setup] screen …` part après le paint (le screendump du scénario
  prenait une fenêtre à moitié peinte sur SYSENTER). `installer-ui`,
  `installer-prepare` et `persistence` verts sur AMD et Intel ; 106 tests
  hôte ; lint propre. Détails dans [`compat/io-install.md`](compat/io-install.md),
  lot 3, et [`compat/install-ui.md`](compat/install-ui.md).
  Restent le formatage des deux vues bornées (`fatfs::format` est prêt),
  la copie des fichiers, la progression et la reprise du moteur (partie
  proposée de l'ADR-022), puis la souris.
- **Le choix avant installation est branché** : `cargo xtask image` place
  maintenant `BOOT1.EXE` à la place de `winlogon.exe`. Il propose
  **Install MinoOS** (`SETUP1.EXE`) ou **Try MinoOS** (`DESKTOP1.EXE`) sans
  appeler le moteur ni modifier les disques. Les scénarios
  `boot-menu-install` et `boot-menu-live` passent sur AMD et Intel. Utiliser
  `--initial-command system` pour conserver le `winlogon.exe` de ReactOS.
- **Le bureau lance `cmd` et `taskmgr`** (branche `claude/desktop-launch`) : dans le menu Démarrer de
  `DESKTOP1.EXE`, Terminal démarre `C:\WINDOWS\SYSTEM32\CMD.EXE` dans une console à lui (`CREATE_NEW_CONSOLE`),
  et l'entrée Software devient Task Manager (`TASKMGR.EXE`) ; un appui sur l'entrée ou Entrée dessus. Deux défauts
  vus en chemin : le bureau ne chargeait pas de disposition de clavier (aucune touche ne devenait une touche
  virtuelle : le menu n'a jamais répondu au clavier), et un appui sur Démarrer le remontait, plein écran, par-dessus
  les fenêtres lancées (il garde désormais sa place sous elles : `SWP_NOZORDER` à `WM_WINDOWPOSCHANGING`, comme le
  bureau d'un shell). Scénario `desktop-launch` (AMD et Intel) : Terminal au clavier, Task Manager à la souris, la
  liste des processus lue par le PID de Task Manager, la console toujours visible ; sans `SWP_NOZORDER`, il échoue
  (vérifié). Vérifié aussi sous VirtualBox (VM `Mino-main`) : `cmd` répond au clavier (`ver`). La fenêtre de
  `taskmgr` s'ouvre avec sa liste des applications, mais sans onglets, menu ni texte de boutons : la suite est sur
  `claude/apps-wave`. `consrv` y bute sur une assertion de ReactOS (`GuiData->hIcon && GuiData->hIconSm`), ignorée,
  comme dans `cmd` et `console`.
- **Le flux d'installation tourne sur VirtualBox** : avec un
  disque cible vierge de 96 Mio attaché en maître secondaire, l'assistant
  navigue et **la préparation réelle écrit le MBR protecteur et les deux
  copies GPT** sur le disque cible (relues), l'écran final dit
  « Partition table verified ». Capture dans l'hôte Windows :
  `installateur-wizard-sur-vbox.png`. Le formatage et la copie des
  fichiers restent au lot suivant.
- **VirtualBox** ([`compat/vbox.md`](compat/vbox.md)) : **le correctif DS/ES
  (855ea5a) est vérifié sur VBox** — les threads de `process_round`
  tournent, les seules terminaisons sont les fautes attendues des
  self-tests, les threads démarrent dans le vrai `ntdll`, et la faute
  volontaire d'écriture à `KUSER_SHARED_DATA` est capturée avec les bons
  paramètres. Le boot s'arrête maintenant à l'assert suivant : **le
  sélecteur GS de l'utilisateur revient à 0 après des interruptions
  d'horloge et un service** (le programme l'avait chargé à 0x2b ; sur
  QEMU le même test passe). La première analyse est corrigée : le «
  0xffffffff » des paramètres venait du #GP de segment (le hook
  `general_protection` rend des paramètres figés), pas d'un #PF. Faits,
  instrumentation (SGDT + descripteurs, vue du hook de faute — à reposer)
  et pistes dans le document. La VM « Mino » reste définie dans le
  VirtualBox de l'hôte Windows (VHD régénérable par `cargo xtask image` +
  `convertfromraw`).
- **La souris PS/2 (M6, branche `claude/ps2-mouse`)** : le port auxiliaire du 8042 et IRQ12 (`hal::ps2` :
  configuration lue une seule fois avec celle du clavier, séquence d'IntelliMouse pour la molette, anneau à
  part ; `hal::idt::irq_mouse` ne prend un octet que tampon plein — une IRQ12 gardée par le PIC pendant
  l'initialisation relisait l'ACK 0xFA, un clic droit fantôme) ; le décodeur des paquets de 3 et 4 octets
  (`i8042::MouseDecoder`, `abi::mou::MouseInputData`) ; le thread d'entrée brute lit les deux anneaux ;
  `win32k::mouse` : la place du curseur bornée à l'écran, la fenêtre sous lui (co_WinPosWindowFromPoint),
  WM_MOUSEMOVE (fusionnés dans la file), boutons, WM_*DBLCLK (CS_DBLCLKS, 500 ms, 4 px), WM_NC* avec
  HTCAPTION/HTBORDER, WM_MOUSEWHEEL au focus, l'état asynchrone des boutons ; les bits QS_MOUSEMOVE et
  QS_MOUSEBUTTON (le traitement clavier de la file réservé aux touches) ; le curseur logiciel
  (`win32k::display` : retiré avant chaque dessin de GDI, remis après ; montré au premier mouvement).
  `xtask` : `keys =` accepte `move:DX,DY`, `press:N`, `release`, `wheel:DZ` (la souris PS/2 de QEMU
  choisie, un mouvement nul d'amorce) ; scénario `mouse` (`MOUSE1.EXE`, les deux CPU). Pas encore : la
  capture, WM_NCHITTEST envoyé, l'activation par un clic, WM_SETCURSOR et les formes du curseur,
  GetCursorPos.
  Les clics dans l'assistant et le bureau (branche `claude/mouse-clicks`) : `SETUP1.EXE` fait de Back et
  du bouton principal ce que fait Entrée (un appui et un relâchement sur le même bouton, `nav_at`) ;
  `DESKTOP1.EXE` ouvre et ferme le menu Démarrer, le ferme par un appui hors de lui, en sélectionne une
  entrée (`desktop_hit`). Scénarios `installer-click` et `desktop-click`. La file PS/2 de QEMU ne tient
  que 16 octets : un `move:` de plus de 4 paquets (508 px) part en partie, le reste avec le clic
  suivant ; les scénarios découpent leurs grands mouvements.
  Vu en chemin, déjà sur `main` (sans la souris) : `installer-ui` ne finit plus (la sonde coupait la copie :
  corrigé, voir « La sonde de `smss` laisse finir la copie » en tête) et `cmd` attend des numéros de ligne de `dir` que
  les fichiers des self-tests ont décalés (corrigé, voir « Le scénario `cmd` ne compte plus les fichiers » en tête).
  La souris absolue de VirtualBox (branche `claude/vbox-mouse`, `docs/compat/vbox.md`) : `hal::pci`
  (mécanisme n° 1, recherche par fabricant et modèle, BAR d'E/S), `abi::vmmdev`, `hal::vmmdev`, pilote
  `vboxmouse` : VMMDev annoncé (`ReportGuestInfo`, `SetMouseStatus`), chaque paquet PS/2 prend la position
  de `GetMouseStatus` tant que l'hôte en envoie ; `MOUSE_MOVE_ABSOLUTE` dans `win32k::mouse`. Sans
  VirtualBox, rien ne change.
  La ListView de `comctl32` (branche `claude/listview`, partie de `main`) : `uxtheme` et `winmm` sur le disque
  (chargements différés de `comctl32` que la fermeture des imports ne voit pas : sans `uxtheme`, le WM_CREATE de
  la ListView, de l'en-tête, des onglets lève une exception), NtUserBuildHwndList (`window::children` :
  GetDlgItem, EnumChildWindows, EnumThreadWindows, EnumWindows), NtUserSystemParametersInfo
  (`SPI_GETNONCLIENTMETRICS`, `SPI_GETICONTITLELOGFONT`), NtGdiRectVisible (`gdi::dc::rect_visible` : l'en-tête ne
  peignait pas ses éléments). Scénario `listview` (`tests/native/listview1.c`). Pas encore : NtUserSetProp,
  NtUserSetScrollInfo, NtUserScrollWindowEx, la bordure WS_EX_CLIENTEDGE.
  Les fenêtres et la souris (branche `claude/mouse-windows`) : le thread d'entrée poste un message brut
  (le point à l'écran) à la fenêtre qui a la capture, sinon à celle sous le curseur ; le thread qui le
  retire en fait le message final (`win32k::mouse::finish`, co_IntProcessMouseMessage) : WM_NCHITTEST
  envoyé (HTTRANSPARENT passe au parent), WM_MOUSEACTIVATE à l'appui si la fenêtre de premier niveau n'est
  pas active, activation et passage devant (`activate_by_mouse`), zone cliente ou cadre, double-clic
  (CS_DBLCLKS, ou sur le cadre). Les filtres demandent un message brut sous toutes ses formes
  (`Filter::matches_mouse`). DefWindowProc : WM_NCHITTEST (`defwnd::nc_hit_test`, GetNCHitEx : bords,
  coins, titre, boutons), WM_MOUSEACTIVATE, WM_NCLBUTTONDOWN sur le titre (activation). Services :
  NtUserSetCapture, NtUserCallNoParam (RELEASECAPTURE, 0xD), NtUserGetThreadState (focus 0, active 1,
  capture 2), GETCURSORPOS (0x26) de NtUserCallOneParam ; numéros lus dans `user32` épinglé. Scénario
  `mouse-windows` (`MOUSE2.EXE`). Déplacer et redimensionner (branche `claude/window-sizemove`,
  `win32k::sizemove`) : WM_NCLBUTTONDOWN sur le titre (activation, SC_MOVE), sur un bord ou un coin (SC_SIZE
  et WMSZ_*), sur un bouton du titre (son suivi jusqu'au relâchement, NC_DoButton, puis WM_SYSCOMMAND) ;
  WM_SYSCOMMAND : SC_MOVE et SC_SIZE (la boucle de DefWndDoSizeMove : capture, WM_ENTERSIZEMOVE, la fenêtre
  placée à chaque mouvement, bornée par WM_GETMINMAXINFO ; relâchement ou Entrée, Échap rend la place ;
  WM_EXITSIZEMOVE), SC_CLOSE (WM_CLOSE), SC_MINIMIZE, SC_MAXIMIZE, SC_RESTORE (ShowWindow, qui ne réduit ni
  n'agrandit encore). Le cadre actif (branche `claude/ncactivate`) : à l'activation, l'ancienne fenêtre
  active du thread reçoit WM_NCACTIVATE et WM_ACTIVATE inactifs, la nouvelle WM_NCACTIVATE puis WM_ACTIVATE
  (l'ordre d'XP) ; DefWindowProc de WM_NCACTIVATE tient `WNDS_ACTIVEFRAME` et repeint le cadre
  (`paint::set_frame_active`), que `nc_paint` peint actif ou inactif. Une fenêtre d'un autre thread (la
  console de `consrv`, la fenêtre active du thread qui perd le premier plan) ne reçoit pas encore
  WM_NCACTIVATE ni WM_ACTIVATE : le noyau change et peint son cadre lui-même. WM_ACTIVATEAPP (branche
  `claude/activate-app`, `input::send_activate_app`) : quand le premier plan change de thread, chaque fenêtre
  de premier niveau, visible ou non, du thread qui le perd (FALSE, le TID de l'autre) puis du thread qui le
  gagne (TRUE, le TID de celui qui l'a perdu, 0 sans lui) le reçoit, avant les messages de la fenêtre
  activée ; par SendNotifyMessage (`sent::notify_window`) : tout de suite pour les fenêtres du thread courant,
  par sa file pour un autre thread. Scénario `activate-app` (`tests/native/activate1.c`). Pas encore (WM_CLOSE de
  DefWindowProc ferme maintenant la fenêtre : DestroyWindow, `win32k::destroy`) : WM_SETCURSOR, le déplacement au
  clavier, le bouton dessiné
  enfoncé, le double-clic sur le titre, SetForegroundWindow et SetActiveWindow.
  Les minuteries de USER (branche `claude/win32k-timers`, partie de `main` ; ce que `taskmgr` de la vague
  `claude/apps-wave` attendait pour relire ses processus chaque seconde) : `win32k::timer` (SetTimer,
  SetSystemTimer, KillTimer, KillSystemTimer par NtUserCallHwndParam, NtUserValidateTimerCallback ; délai
  borné comme XP, identifiants sans fenêtre de 32 768 vers 1, une minuterie de fenêtre au thread de sa
  fenêtre et à son processus seulement) ; le thread d'entrée brute les fait expirer, comme le RIT de ReactOS
  (attente jusqu'à l'échéance la plus proche, réveil à chaque SetTimer) : `QS_TIMER` et la file réveillée ;
  PeekMessage fabrique WM_TIMER ou WM_SYSTIMER quand rien d'autre ne sort (un message par minuterie prête).
  Scénario `timers` (`tests/native/timer1.c`). Pas encore : les minuteries du RIT (curseur, clavier),
  TMRF_ONESHOT. (La fin d'un thread GUI et DestroyWindow rendent maintenant leurs minuteries : `win32k::destroy`.)
  SendMessage entre threads (branche `claude/sent-messages`, par-dessus `claude/win32k-timers`) :
  `win32k::sent` (les messages envoyés dans la file du destinataire, `QS_SENDMESSAGE`, traités au début de
  PeekMessage et GetMessage, dans WaitMessage et pendant l'attente d'une réponse ; l'envoyeur regarde toutes les
  250 ms si le destinataire vit), NtUserMessageCall de types `FNID_SENDMESSAGE`, `FNID_SENDMESSAGEWTOOPTION`
  (SendMessageTimeout) et `FNID_SENDNOTIFYMESSAGE` ; les envois du noyau vers un autre thread passent par là.
  La revue de Codex sur #84 : la vie du destinataire regardée toutes les 250 ms quoi qui réveille l'envoyeur,
  WaitMessage qui traite les messages envoyés pendant l'attente, SendNotifyMessage qui refuse un pointeur
  (`ERROR_MESSAGE_SYNC_ONLY`).
  Scénario `send-messages` (`tests/native/send1.c`). Pas encore : InSendMessage, ReplyMessage,
  SendMessageCallback, les crochets, HWND_BROADCAST, les pointeurs vers un autre processus.
  Les dialogues et l'écran du shell (branche `claude/dialog-pointer`, partie de `main`) : SetDialogPointer
  (NtUserCallHwndParam 0x4F, `window::set_dialog_pointer` : le DIALOGINFO de `user32` dans le `WND`, FNID_DIALOG,
  `WNDS_DIALOGWINDOW` ; sans lui, CreateDialog détruit le dialogue qu'il vient de créer) ; le bureau Default que
  le noyau crée pour le shell de session prend l'écran (`startup::take_the_screen`). Scénario `dialog`
  (`tests/native/dialog1.c`, un modèle en mémoire, sans prendre de bureau).
  Les couleurs et les textes des contrôles (branche `claude/dialog-colors`, par-dessus `claude/dialog-pointer`) :
  NtUserGetControlColor et NtUserGetControlBrush (`defwnd::get_control_color` : WM_CTLCOLOR* au parent, sinon
  DefWndControlColor, `default_control_colors`, ses couleurs posées dans le DC par `gdi::dc::set_text_colors`,
  le pinceau du système de `gdi::brush::sys_color_brush`) ; WM_CTLCOLOR* dans la DefWindowProc du noyau ;
  NtUserInternalGetWindowText. Le fond d'un dialogue et le texte d'un statique sont peints.
  Les boutons (branche `claude/dialog-buttons`, par-dessus `claude/dialog-colors`) : les origines de la fenêtre
  et de la vue du DC (DC_ATTR, la translation MM_TEXT de `gdi::dc::logical_origin`, celle de la vue qu'apporte un
  lot) appliquées par PatBlt, Rectangle, ExtTextOut, BitBlt, GetAppClipBox, IntersectClipRect : DrawState de
  `user32` décale la vue pour le libellé d'un bouton, qui se peint centré ; NtGdiTransformPoints (DPtoLP,
  LPtoDP), NtGdiGetDCObject (GetCurrentObject), NtGdiRectangle (contour noir d'un pixel : pas encore de
  stylos). Pas encore : les étendues (seul MM_TEXT), les stylos.
  Les reliefs (branche `claude/button-reliefs`, par-dessus `claude/dialog-buttons` et `claude/listview`) : un
  PatBlt en lot prend l'origine des attributs du DC, pas le `ptlViewportOrg` du lot, que le PatBlt de `gdi32` ne
  remplit pas (le relief blanc d'un bouton se perdait) ; NtGdiRectVisible suit l'origine logique ; le pinceau
  gris (`hbrGray` du `SERVERINFO`, `gdi::brush::gray_brush`), un motif monochrome de 8 × 8 pixels
  (`Brush::mono`, `dib::Bitmap::pat_blt_mono`, `gdi::dc::Fill` : couleurs du texte et du fond, origine du
  pinceau), SPI_GETFOCUSBORDERWIDTH et HEIGHT : le rectangle de focus de DrawFocusRect ; le fond d'une barre
  de défilement en damier quand COLOR_3DHILIGHT est COLOR_WINDOW (`defwnd::control_brush`). Pas encore : le
  motif du bitmap d'un pinceau à motif d'un client, les pinceaux hachurés.
  taskmgr (essai local `claude/taskmgr-try2` : `main`, la ListView #89, #88, ces dialogues) ne plante plus : sa
  fenêtre, ses onglets et la ListView de la page Applications s'affichent sous VirtualBox, et il relit ses
  processus chaque seconde. Pas encore : les menus, SetProp, les barres de défilement, SetWindowLong du style.
- **Le disque installé démarre seul (lot 4-2)** ([`compat/io-install.md`](compat/io-install.md),
  [`compat/vbox.md`](compat/vbox.md)) : la copie (source montée une fois, noms longs VFAT, écriture d'un
  fichier neuf en un seul passage), les fichiers de boot (`EFI/BOOT/BOOTX64.EFI`, `kernel.elf`, `fat.img`)
  vers l'ESP cible, ESP du plan à 48 Mio ; scénario `installed-boot` (`reboot = target` : installe, puis
  démarre la cible seule) ; vérificateur hôte `xtask/src/fat32.rs` (arbre comparé au ramdisk, fichiers de
  boot à l'octet). Sous VirtualBox : feature `interactive` (la sonde de `test-smss` tuait l'installateur
  10 s après la dernière touche ; `cargo xtask image` la met par défaut, scénario `interactive`) et PIO
  par `rep insw`/`rep outsw` : copie en 17 s. Le média conserve maintenant le vrai Winlogon sous
  `WINLOGON.ORG`, le restaure sur la cible, et Finish appelle `NtShutdownSystem(ShutdownReboot)`. L'ESP cible reçoit
  `MINO.TAG` ; même si VirtualBox relance `BOOTX64.EFI` du média primaire, ce chargeur prend `kernel.elf` et
  `fat.img` sur l'ESP marquée et démarre le système installé au lieu de relancer l'assistant.
  VM `Mino` : `target/vbox/mino-vbox8.vhd` + cible vierge `target96-9.vhd`. Restent : `C:` reste sur le
  ramdisk quand une cible vierge est en secondaire ; l'ancien `CMD.EXE` lit le clavier PS/2 après la
  phase 1 ; `cargo xtask lint` bute sur `syscall-gen` sous Windows (fins de ligne CRLF, `core.autocrlf`).
- **Le STOP 0x1E intermittent de l'auto-test de Ps est corrigé** (branche `claude/vibrant-bell-a62f96`) :
  `read a process: NtStatus(0xc0000005)` dans `process_round`, vu sur Intel, sous charge, dans `keyboard` et
  `gui`. Ce n'était pas un processus fini (le rundown de `EProcess::with_space` rend alors
  `STATUS_PROCESS_IS_TERMINATING`) : `AddressSpace::copy` (MmCopyVirtualMemory : `read_memory`,
  `write_memory`, NtRead/WriteVirtualMemory, le TEB, le `CONTEXT`) regardait la page sous le verrou de la VAD, le
  relâchait, puis le reprenait pour la faute. La préemption différée tombe à ce relâchement (`hal::sync`) : le
  thread du processus (`grows.exe`, qui écrit sa page de données) la projetait entre les deux, et
  `fault::resolve`, trouvant une page présente qui permet déjà l'accès, rendait `STATUS_ACCESS_VIOLATION`.
  Regard, faute et copie sont maintenant sous une seule prise du verrou (`AddressSpace::resolve_fault`). Test :
  `copy_race_self_test` (marqueur `[smoke] Mm: copies against faults`, sur chaque démarrage, 100 ms) lit des pages
  neuves pendant qu'un thread plus prioritaire, réveillé à chaque tick (1 ms le temps du test), écrit la page lue ;
  l'ancien `copy` échoue à chaque démarrage (4 sur 4, AMD et Intel), dès les premières pages. Reste, pour le
  multiprocesseur : deux fautes matérielles sur une même page se heurteraient de même dans `fault::resolve`
  (commentaire de la branche `Present`). L'autre symptôme vu en même temps, QEMU sorti avec le code 1 sans message,
  est revenu sur la suite complète (Windows, d'autres sessions lançant QEMU en même temps, aucune VirtualBox) : 4
  runs sur 65 (`bitmap` AMD avant la première ligne série, `dir` Intel, `installed-persistence` Intel, `mouse` AMD en
  pleine phase 1), `qemu.log` vide, l'autre CPU passant ; relancés seuls, les 4 passent.
- **Les QEMU tués avec le code 1 : la cause est trouvée** (branche `claude/qemu-exit-1`). Un autre assistant
  (ZCode, qui travaille dans le checkout principal) préfixe chacun de ses lancements de scénarios par
  `taskkill //IM qemu-system-x86_64.exe //F`, qui tue tous les QEMU de la machine, ceux des autres sessions compris.
  Pris sur le fait le 2026-11-08 à 23:18:16 : une sonde des processus (une boucle PowerShell sur `Win32_Process`,
  avec un handle sur chaque QEMU pour son code de sortie) a vu ce `taskkill`, lancé par le bash de ZCode avant son
  `xtask test --boot --scenario tasklist …`, tuer à la même milliseconde trois QEMU témoins au repos et un run de
  `cmd`. QEMU écrit ses propres erreurs sur sa sortie avant de sortir avec 1, et un reset de l'invité sous
  `-no-reboot` comme un `quit` sortent avec 0 : le code 1 sans un mot vient de `TerminateProcess`. Le nettoyage
  par le nom s'explique : un `xtask` tué laissait son QEMU orphelin (vérifié). Désormais chaque QEMU d'un run est
  dans un objet job de son `xtask` (`xtask/src/job.rs`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) et meurt avec lui ;
  vérifié en tuant `xtask.exe` seul, avec la contre-épreuve sans le job (QEMU orphelin). `xtask` dit aussi d'un QEMU
  tué ainsi « QEMU ended by another process » au lieu de « QEMU exited (exit code: 1) » (`qemu::outside_end`, tests
  hôte). `CLAUDE.md` interdit d'arrêter QEMU par son nom ; ZCode doit en être averti (ses instructions ne sont pas
  dans le dépôt).
- PR fusionnées : #29, #30, #31 (spike S1), #32 à #34 (M4) et #35 (l'étape 1 du M5). Après chaque fusion, repartir de
  `origin/main` (`git fetch origin main && git merge --ff-only origin/main`, ou `git merge origin/main` si la branche a
  des commits non fusionnés : jamais de réécriture).
- Observations du spike : [`compat/s1-ntdll.md`](compat/s1-ntdll.md).

## Spike S1 : les étapes

Critères de sortie (05) : un programme natif compilé avec MinGW et lié au `ntdll` de ReactOS affiche par `DbgPrint`
et se termine ; un test SEH (`__try`/`__except` sur une écriture en 0) passe ; la liste des appels système
rencontrés est publiée.

1. [x] **Sonde** : `ntoskrnl::userland::run_native_probe` démarre une image native construite dans le noyau
   (`pe::builder`, imports `DbgPrint` et `NtTerminateProcess`) sous le vrai `ntdll`, et journalise sa fin et les
   appels système faits (`sys::service_calls`). Résultat : `LdrInitializeThunk` lit `Peb->ProcessParameters`,
   absent, et faute.
2. [x] **Paramètres du processus** : `abi::process_parameters` (`RTL_USER_PROCESS_PARAMETERS` 32 bits, 0x290
   octets, assertions de layout) ; `ps::process_parameters::write` les écrit dans un processus (bloc normalisé,
   chaînes UTF-16 à la suite, répertoire courant sur `MAX_PATH` caractères ; environnement dans une allocation à
   lui, car `RtlSetEnvironmentVariable` le réalloue et libère l'ancien) et met leur adresse dans le PEB ;
   `ProcessParameters::system` pour un programme du système (chemins sous `C:\WINDOWS`, la racine de
   `KUSER_SHARED_DATA`). Résultat : `ntdll` lit le registre, puis s'arrête à la création du tas
   (`NtQuerySystemInformation` absent) ; statut `STATUS_NO_MEMORY`.
3. [x] **Services du chargeur** : la sonde va au bout (statut `0x5151`, `DbgPrint ... [s1] hello from a native
   process`) ; le scénario `userland` l'attend. Faits, chacun révélé par la sonde : 
   `NtQuerySystemInformation(SystemBasicInformation)` (`sys::system` ; classes non implémentées journalisées une
   fois par `sys::ClassReport`, tailles fixes par `sys::return_information`), les **tables NLS** (`ps::nls`, une
   section en lecture seule projetée dans chaque processus, adresses dans le PEB ; fichiers mis sur le disque par
   `xtask`, chargés par `userland::install_nls_tables`), `NtProtectVirtualMemory` (`sys::memory`). Les cas sont
   testés dans `loader_services_self_test` (`kernel/ntoskrnl/src/main.rs`, marqueur
   `[smoke] sys: the loader's services:`).
   Encore absents mais tolérés par `ntdll` (liste et arguments dans `compat/s1-ntdll.md`, étape 3), à faire quand
   ils comptent, selon `mino-syscall-impl` :
   - justes sans Io ni Cm : `NtQueryInformationProcess(ProcessCookie)` (seulement `NtCurrentProcess()`, 4 octets,
     cookie non nul tiré au premier appel, gardé dans l'EPROCESS), `NtSetInformationProcess(ProcessExecuteFlags)`
     (sur `EProcess::set_execute_options`), `NtFlushInstructionCache` (rien à vider sur x86 : vérifier le handle),
     `NtOpenDirectoryObject` (par Ob : `\KnownDlls` n'existe pas, `STATUS_OBJECT_NAME_NOT_FOUND`),
     `NtQueryDefaultLocale` (0x0409 tant qu'il n'y a pas de registre, à documenter) ;
   - en attente de Cm (`NtOpenKey`, `NtQueryValueKey`), d'Io (`NtOpenFile`, `NtQueryAttributesFile`), des
     événements à clé d'Ex (`NtCreateKeyedEvent`).
4. [x] **Programme MinGW** : `tests/native/s1hello.c` (C sans bibliothèque, `NtProcessStartup(PPEB)`), lié à
   `ntdll` par `tests/native/ntdll.def` (`dlltool --kill-at` ; ajouter à ce fichier chaque export appelé, avec ses
   octets d'arguments `@N` pour un `stdcall`). `xtask/src/native.rs` compile `tests/native/*` quand MinGW est là
   (`i686-w64-mingw32-gcc`, paquet `gcc-mingw-w64-i686`) ; les scénarios `requires = native` reçoivent les
   programmes sur le disque, ou sont sautés sans MinGW (la CI l'installe, job `native`). Le noyau lance ceux de
   `BOOT_PROGRAMS` (`ntoskrnl::userland::run_boot_programs`) avec le PEB en argument
   (`ps::create_thread_with_parameter`). Scénario `native` : le `DbgPrint` du programme et son statut `0x5152`.
   Critère de sortie coché dans 05.
5. [x] **Test SEH** : `tests/native/s1seh.c`, compilé par clang (`i686-pc-windows-msvc`, `-fasync-exceptions`)
   et lié par `lld-link` avec `tests/native/seh3.c`, notre `_except_handler3` (le `ntdll` de ReactOS ne l'exporte
   pas) ; bibliothèque d'import par `llvm-dlltool` depuis `ntdll.def`. Écriture en 0, filtre intérieur qui décline,
   `__finally` exécuté au déroulement (`RtlUnwind`), `__except` extérieur ; statut `0x5153`. Outils : `clang`,
   `lld`, `llvm` (la CI les installe dans le job `native`). En chemin, course corrigée dans Ps/Ke : le TID Ke d'un
   thread est publié avant qu'il soit prêt (`UserThreadStart::tid`), test `early_exit_self_test`.
6. [x] Critères cochés dans 05 : **le M3 est terminé**. L'ADR-002 reste « Proposée » (S1 réussi, S2 et S3 à
   faire). CLAUDE.md : jalon courant M4.

## M4 (terminé) : E/S, registre, systèmes de fichiers

But (05) : lancer `smss.exe`. Critères : `smss` démarre, lit `Session Manager`, crée les variables d'environnement
et `\KnownDlls` ; une valeur du registre persiste après un redémarrage ; un fichier créé sur `C:` reste lisible après
un redémarrage, sans erreur de `fsck.vfat`. Travaux (05) : Io, pilotes (ATA, virtio-blk, partitions, FAT32 en
lecture et écriture, ADR-017), Cm et `libs/regf`, `tools/mkhive` (ADR-012), `\??\C:`, `\SystemRoot`,
`\KnownDlls`.

0. [x] **Sonde `smss.exe`** (`docs/compat/m4-smss.md`, scénario `smss`, feature `test-smss`,
   `userland::run_smss_probe`) : le noyau lance le `smss.exe` de ReactOS comme premier processus et journalise ses
   appels (préfixe `[m4]`). Ajouts pour la sonde : `DbgPrompt` reçoit `i` faute de débogueur (sans quoi `RtlAssert`
   boucle), `NtQueryVirtualMemory` (`MemoryBasicInformation`). Résultat : `smss` s'arrête au **registre**
   (`RtlQueryRegistryValues` sur `Session Manager`) ; avant, il demande `ThreadBreakOnTermination`, `NtCreatePort`
   (LPC), `NtCreateThread` et `NtWriteVirtualMemory`, `NtCreateEvent`, toutes en échec toléré.
1. [x] **Registre en lecture** (ordre choisi avec le mainteneur : le registre d'abord, LPC laissé au M5) :
   `libs/regf` (lecture d'une ruche en mémoire ; constructeur sous la feature `builder`), `kernel/cm` (type `Key`,
   `\REGISTRY` avec `MACHINE` et `USER`, ruches montées en lecture, lien `CurrentControlSet`, `cm::info` pour les
   classes d'information), Ob (nom relatif à une racine à procédure *parse*), `abi::object::ObjectAttributes32`,
   `abi::registry`, services `NtOpenKey`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`,
   `NtEnumerateValueKey` (`sys::registry`, capture dans `sys::object`). La ruche montée est celle que ReactOS a
   générée (`system32/config/system`, mise sur le disque par `xtask` ; `userland::mount_system_hive`) : `tools/mkhive`
   reste à faire (ADR-012), à partir des `.inf` de ReactOS, absents de l'arborescence extraite (à chercher dans
   l'ISO). Test : `registry_self_test` (une ruche construite et montée en `\REGISTRY\MACHINE\MinoTest`).
   Résultat : `smss` lit `Session Manager`, puis s'arrête à `\??` (`NtOpenDirectoryObject`).
2. [x] **Services de répertoires d'Ob** : `NtCreateDirectoryObject`, `NtOpenDirectoryObject`,
   `NtCreateSymbolicLinkObject`, `NtOpenSymbolicLinkObject` (`sys::object` : `open_by_name`, `create_named` ;
   un lien ouvert comme lien n'est pas suivi). Test : `object_directory_self_test`. Résultat : `smss` crée ses
   répertoires et ses liens de `DOS Devices`, puis s'arrête à `NtOpenFile` sur `C:\WINDOWS\system32` (KnownDlls) :
   **Io est le prochain mur**.
3. [ ] (reporté au M5, étapes 1 et 2) **Ex et Ps** que `smss` demande : `NtCreateEvent`, `NtCreateThread` et `NtWriteVirtualMemory`,
   `ThreadBreakOnTermination` (avec l'arrêt `CRITICAL_OBJECT_TERMINATION` : la sonde ne devra plus terminer `smss`).
4. [x] **Écriture dans le registre, en mémoire** (`docs/compat/m4-smss.md`, étape 5) : une ruche montée est un arbre de
   clés en mémoire (`cm::HiveKey`, chacune sous son verrou), lu du fichier regf à son montage, sans récursion, borné à
   512 niveaux ; `Key::set_value`, `delete_value`, `create_subkey` (volatile ou non,
   `STATUS_CHILD_MUST_BE_VOLATILE`). Services : NtCreateKey (ouvre ou crée, sous un parent qui existe ;
   `REG_OPTION_CREATE_LINK` : `STATUS_NOT_IMPLEMENTED`), NtSetValueKey, NtDeleteValueKey. Tests : hôte (`kernel/cm`),
   `registry_write_self_test` (mode utilisateur), vérifiés par mutation. La ruche HARDWARE (`ntoskrnl::hardware`),
   volatile, bâtie au démarrage. Résultat : `smss` écrit ses six variables, puis ne trouve pas `csrss.exe`.
   **Pas encore** : l'écriture des ruches sur disque (critère 2 : la ruche entière par `regf::builder`, sur FAT32 en
   écriture ; NtFlushKey, écriture différée), NtDeleteKey, `tools/mkhive` (ADR-012).
5. [x] **Io** (`docs/compat/m4-smss.md`, étape 3) : le disque RAM de démarrage tient lieu du volume système.
   `tools/mkfat` écrit des sous-répertoires (`HOTE:DIR/NOM.EXT`, composants 8.3) et des répertoires sur plusieurs
   clusters ; `cargo xtask` range l'espace utilisateur dans `WINDOWS/SYSTEM32` avec les 21 KnownDLLs
   (`xtask/src/userland.rs`, `KNOWN_DLLS`) ; le chargeur accepte 64 Mio de disque RAM. `kernel/io` : `io::volume`
   (FAT32 monté, résolution sans casse, erreurs d'un pilote d'XP, dates FAT en temps NT), type `Device` (procédure
   *parse* : IopParseDevice), type `File` (nom relatif à un répertoire ouvert : IopParseFile ; position, mode
   synchrone, informations), `check_open` (disposition et options) ; `mount_boot_volume` : `\Device\Ramdisk0`,
   `\GLOBAL??\C:`, `\SystemRoot`. Le noyau lit ntdll, les NLS, la ruche et `smss` par Io (`userland::read_boot_file`).
   Services (`sys::file`, `sys::section`) : NtCreateFile (ouverture seule), NtOpenFile, NtQueryAttributesFile,
   NtQueryFullAttributesFile, NtQueryInformationFile (Basic, Standard, Position, NetworkOpen),
   NtQueryVolumeInformationFile (FileFsDeviceInformation), NtCreateSection (fichier d'échange, données, image),
   NtOpenSection, NtMapViewOfSection, NtUnmapViewOfSection. Tests : `kernel/io/src/tests.rs` (hôte),
   `file_self_test` et `section_service_self_test` (depuis le mode utilisateur), vérifiés par mutation.
   Résultat : `smss` met 21 sections d'image dans `\KnownDlls`, puis s'arrête à
   `NtQuerySystemInformation(SystemProcessorInformation)` (étape 6).
   Pas encore : IRP et piles de périphériques (les lectures vont droit au volume), noms longs FAT, écriture FAT
   (critère 3), partage, création ; une section de fichier copie le fichier (deux copies de `shell32` quand deux
   sections le tiennent : à partager par fichier, comme les SectionObjectPointers d'XP).
6. [x] **`SystemProcessorInformation`** (`sys::system`, décodage de CPUID dans `hal::cpuid`, testé sur l'hôte ;
   `abi::system_information` : structure et `KF_*` d'XP SP2 ; test dans `loader_services_self_test`). Résultat : `smss`
   ouvre `Session Manager\Environment` en écriture et s'arrête à `NtSetValueKey` (`OS`) : **l'étape 4 (écriture dans
   le registre) est la prochaine**.
7. [x] **FAT32 en écriture, sur le disque RAM** (une partie du critère 3). `tools/mkfat` écrit un vrai volume FAT32
   (secteur d'amorçage, FSInfo et leurs copies, 32 secteurs réservés, deux FAT, au moins 65 525 clusters et 4 Mio
   libres : 33 Mio au moins) ; ses tests le passent à `fsck.vfat -n` (paquet `dosfstools`). `kernel/io` :
   `BlockDevice::write_sector`, `FatVolume` écrit (FAT dans chaque copie, clusters alloués à zéro et libérés, chaînes
   vérifiées, données à une position avec l'intervalle à zéro, taille, entrées ajoutées, répertoire qui grandit,
   sous-répertoires) ; `Volume` (un verrou ; `current` relit l'entrée : toutes les ouvertures voient la même taille ;
   `create`, `write`, `set_size`) ; `File` (`create_child`, `write`, `set_size`) ; `check_open` écrase ou refuse
   (lecture seule, répertoire). Services : NtCreateFile qui crée, NtReadFile, NtWriteFile (synchrones),
   NtSetInformationFile (position, fin de fichier), NtFlushBuffersFile. Tests : hôte (`kernel/io/src/write_tests.rs`,
   avec `fsck.vfat` sur ce que le pilote écrit), `file_write_self_test` (mode utilisateur), vérifiés par mutation.
   **Pas encore** : noms longs (un nom que le 8.3 ne tient pas : `STATUS_OBJECT_NAME_INVALID`), suppression et
   renommage, dates, partage, E/S asynchrones ; le compte de FSInfo reste « inconnu ».
8. [x] **Un vrai disque pour `C:`, le critère 3 coché**. `hal::ata` : `AtaDrive` (un disque d'un canal IDE, PIO sans
   interruption : IDENTIFY, READ et WRITE SECTORS, FLUSH CACHE) ; `hal::power::reset`. `io::disk::AtaDisk` ;
   `BlockDevice::flush` jusqu'à `File::flush` et NtFlushBuffersFile. `io_manager::mount_boot_volumes` : le disque RAM
   reste `\Device\Ramdisk0` ; un disque FAT32 au maître du canal secondaire devient `\Device\HarddiskVolume1`, et
   `\??\C:` et `\SystemRoot` y mènent (sans lui, au disque RAM, comme avant). `xtask` : `disk = system` (l'image du disque
   RAM devient aussi `c.img`, attachée au canal secondaire), `boots = N` (les démarrages sauf le dernier finissent par
   l'arrêt de QEMU, `-no-reboot`), puis `fsck.vfat -n` sur l'image. Scénario `persistence` (feature
   `test-persistence`) : le premier démarrage écrit `C:\PERSIST` et redémarre, le second relit et ajoute ; `fsck.vfat`
   propre. Le test d'écriture depuis le mode utilisateur (`file_write_self_test`) écrit sur le disque RAM, que chaque
   démarrage refait. **Pas encore** : table de partitions (le disque porte un seul volume), LBA 48 bits, DMA et
   interruptions, virtio-blk ; le verrou du volume est tournant (attentes actives à DISPATCH_LEVEL : un mutex avec les
   interruptions) ; un cache de secteurs (chaque cluster d'une chaîne relit un secteur de la FAT, lent en PIO).
9. [x] **Le critère 2 : une valeur du registre après un redémarrage.** `regf::builder` écrit les classes et les dates
   des clés. `cm::HiveFile` retient son fichier (`with_file`) et s'il a changé ; `to_regf` rend la ruche en entier, sans
   ses clés volatiles (au-delà de 64 niveaux : STATUS_REGISTRY_IO_FAILED, le constructeur est récursif) ; `flush` la
   récrit par Io et vide le cache du disque ; `Key::flush`, `Key::digest` (FNV-1a des noms, classes et valeurs).
   NtFlushKey. La ruche SYSTEM se récrit dans `\SystemRoot\System32\config\SYSTEM`. Tests : hôte (réécriture et relecture,
   la ruche SYSTEM de ReactOS comprise), `registry_write_self_test` (NtFlushKey sur une ruche du disque RAM, relue),
   scénario `registry-persistence` (`requires = userland`) ; vérifiés par mutation. Critère coché : le M4 est terminé.
## Dettes du M4

Ce que le M4 prévoyait (05) ou a laissé en chemin, à reprendre quand cela comptera :

- Io : IRP, piles de périphériques, E/S asynchrones (un événement ou une APC de fin : `STATUS_NOT_IMPLEMENTED`), ports
  de complétion, partage (IoCheckShareAccess), suppression et renommage de fichiers, énumération de répertoires
  (NtQueryDirectoryFile, que `cmd.exe` demandera), noms longs FAT, dates des fichiers.
- Disques : virtio-blk, gestionnaire de partitions complet (GPT et vue bornée faits au F4 ;
  une seule partition système montée, pas encore d’IOCTL), LBA 48 bits,
  DMA et interruptions ; le verrou d'un volume est tournant (attentes actives à DISPATCH_LEVEL : un mutex quand Ke en
  aura un) ; un cache de secteurs (en PIO, chaque pas d'une chaîne relit un secteur de la FAT).
- Registre : `tools/mkhive` (ADR-012 ; la ruche SYSTEM vient encore de ReactOS), écriture différée (rien ne va sur
  disque sans NtFlushKey), journal `.LOG`, NtDeleteKey, clés liens, notifications, ruches SOFTWARE et DEFAULT.

## Jalon courant : M5 (mode console, spike S2)

Étapes, dans l'ordre où `smss` et `csrss` les demandent (journal : [`compat/m5-csrss.md`](compat/m5-csrss.md)) :

1. [x] **`csrss.exe` sur le disque, et lancé par `smss`.** `xtask` met `csrss.exe`, `csrsrv.dll`, `basesrv.dll` et
   `winsrv.dll` dans `WINDOWS\SYSTEM32`. Pour que `smss` crée `csrss` (`RtlCreateUserProcess`) :
   - crate `ex` : le type `Event` ; NtCreateEvent (attributs facultatifs), NtOpenEvent, NtSetEvent, NtResetEvent,
     NtClearEvent, NtPulseEvent, NtQueryEvent ; NtWaitForSingleObject et NtWaitForMultipleObjects (processus,
     thread, événement) ;
   - Mm : une plage désignée sous 64 Kio (le premier Mio d'un sous-système, depuis l'adresse 4) ; les tables NLS au
     plus haut (`0x7FFB0000`, `map_view_top_down`, `MEM_TOP_DOWN`) ; NtReadVirtualMemory, NtWriteVirtualMemory
     (`STATUS_PARTIAL_COPY`) ; NtQuerySection (`SectionImageInformation`, `SectionBasicInformation`) ;
   - Ke et Ps : un thread créé sans être prêt (`UserThreadStart::ready`, `ready_new_thread`), le trampoline de
     `hal::ring3` qui livre les APC noyau avant le mode utilisateur, la suspension (APC qui attend l'événement de
     reprise, reprise forcée à la fin) ; NtCreateProcess(Ex), NtCreateThread (contexte assaini, `INITIAL_TEB`),
     NtSuspendThread, NtResumeThread, NtTerminateThread, NtQueryInformationProcess et NtSetInformationProcess
     (`ProcessBasicInformation`, `ProcessSessionInformation`) ; la session d'un processus ; son nom d'après son image ;
   - Ob : NtQuerySymbolicLinkObject ;
   - crate `lpc` : le type `Port`, NtCreatePort, NtReplyWaitReceivePort qui attend (le noyau peut envoyer un
     datagramme, LpcRequestPort) : les threads d'API de `smss` attendent sur `\SmApiPort` ;
   - la sonde journalise les processus que `smss` crée.
   Tests : `event_service_self_test`, `process_memory_self_test`, `suspend_self_test`, `process_creation_self_test`,
   `port_self_test`, `object_directory_self_test` étendu, tests hôte (ex, lpc, VAD, contexte) ; vérifiés par
   mutation. `csrss` démarre, charge `csrsrv`, entre dans `main`, puis `CsrServerInitialization` échoue à
   `CsrSetProcessSecurity` (NtOpenProcessToken).
2. [x] **Se : les jetons** (02 §5.8, ADR-011 ; `compat/m5-csrss.md`, étapes 6 et 7). `abi::security` (SID, ACL,
   descripteurs, enregistrements des jetons). Crate `se` : `Sid`, `Acl` (RtlValidAcl), `SecurityDescriptor` (capture
   absolue ou relative sur une fonction de lecture, forme relative, `select`, `merge`), `Token` (type `Token`, jeton
   de System, `duplicate_primary`, `adjust_privileges`, `query` des classes d'XP), `allocate_luid`. Ob : le
   descripteur (forme relative) dans l'en-tête, `update_security_descriptor`. Ps : un jeton primaire par processus
   (`EProcess::primary_token`, copie de celui du créateur), `ps::session` (SystemSessionCreate et Detach, le meneur
   `smss`). Services (`sys::security`, `sys::system`) : NtOpenProcessToken(Ex), NtOpenThreadToken(Ex)
   (`STATUS_NO_TOKEN`), NtQueryInformationToken, NtAdjustPrivilegesToken, NtSetSecurityObject,
   NtQuerySecurityObject ; NtSetSystemInformation (`SystemSessionCreate`, `SystemSessionDetach`,
   `SystemExtendServiceTableInformation` : win32k fait partie du noyau, rien n'est chargé), sous
   `SeLoadDriverPrivilege` (SeSinglePrivilegeCheck, appliqué). Tests : hôte (`se`, `ob`, `ps::session`),
   `security_self_test` ; vérifiés par mutation. `smss` obtient `SeLoadDriverPrivilege`, crée la session 0, lance
   `csrss`, qui passe `CsrSetProcessSecurity` et s'arrête à `CsrParseServerCommandLine`.
3. [x] **Mm : la section partagée de `csrss`** (`compat/m5-csrss.md`, étape 8). `mm::section` : `SEC_RESERVE`
   (`Section::create_shared`, l'engagement par page dans la section, `Section::commit`, `committed_run`) et
   `SEC_BASED` (une adresse prise à la création sous `HIGH_SECTION_BASE`, `0x7F7F0000`, parmi les sections basées,
   rendue à leur destruction) ; `VadNode::page_state` (la suite de la vue et l'engagement de la section), dont se
   servent la faute de page et NtQueryVirtualMemory ; MEM_COMMIT dans une vue commite la section ; une vue d'une
   section basée va à son adresse. `sys::section` : NtCreateSection avec ces attributs, NtQuerySection (adresse,
   `SEC_RESERVE`, `SEC_BASED`). Tests : hôte (`mm`), `shared_section_self_test` ; vérifiés par mutation. `csrss` met
   sa section en `0x7F6F0000`, y bâtit son tas, charge `basesrv`, puis échoue à charger `winsrv`.
4. [x] **Le disque de démarrage, fermé pour les imports** (`compat/m5-csrss.md`, étape 9). `xtask` :
   `userland::import_closure`, la fermeture des imports des programmes et DLL du disque, lue par `libs/pe` (16 DLL de
   plus), et la page de code 20127 (la locale C de `msvcrt`). Noms longs (VFAT) : `tools/mkfat` les écrit (alias
   `BASIS~N.EXT`), `io::fat` les lit (`find_entry` par nom long ou alias, sans casse ; pas encore de création). Tests :
   hôte (`io`, `mkfat` avec `fsck.vfat`, la fermeture) ; vérifiés par mutation. `smss` met 37 sections dans
   `\KnownDlls` ; `csrss` charge `winsrv` et ses imports, puis `user32` appelle `NtUserProcessConnect` (win32k).
5. [x] **Les services simples que `csrss` tolérait** (`compat/m5-csrss.md`, étape 10). `hal::rtc` (l'heure du
   démarrage, lue au CMOS ; le temps système, aussi dans `KUSER_SHARED_DATA`), le compteur de temps du processeur
   calibré (`hal::timer::performance_counter`). Services : NtQuerySystemTime, NtQueryPerformanceCounter,
   NtQuerySystemInformation(`SystemTimeOfDayInformation`, `SystemRangeStartInformation`), NtQueryDebugFilterState
   (tout passe), NtSetInformationObject (attributs d'un handle ; session d'un répertoire, `ob::Directory`, sous
   `SeTcbPrivilege`), NtQueryInformationProcess(`ProcessLUIDDeviceMapsEnabled`, `ProcessCookie`, `EProcess::cookie`),
   NtFlushInstructionCache. Tests : hôte (`hal::rtc`), `information_services_self_test` ; vérifiés par mutation.
   Les assertions de `basesrv` disparaissent ; `csrss` s'arrête toujours à `NtUserProcessConnect`.
6. [x] **win32k minimal** (02 §7.2, ADR-021 ; `compat/m5-csrss.md`, étape 12), décidé avec le mainteneur : le M5
   prend la partie minimale du M6, l'initialisation de `user32` (premier critère du spike S3). Crate `win32k` : la
   section partagée de USER (`shared` : `SERVERINFO`, table des handles, adresses du serveur en `0xBC000000`), les
   threads et processus GUI (`gui` : conversion au premier appel à win32k dans `sys::dispatch`, `CLIENTINFO` et
   `Win32ThreadInfo` dans le TEB, vue en lecture seule, `GdiDCAttributeList`), `client` (les procédures de `user32`),
   `csrss` (NtUserInitialize). `abi::user` ; Mm : `Section::write_kernel`, `read_kernel` ; Ps : emplacements Win32
   (`EProcess::win32_process`, `EThread::win32_thread`) ; Ex : les sémaphores (`ex::semaphore`). Services :
   NtUserProcessConnect, NtUserInitializeClientPfnArrays, NtGdiInit, NtUserInitialize, NtCreateSemaphore,
   NtOpenSemaphore, NtReleaseSemaphore, NtQuerySemaphore, NtQueryObject(`ObjectHandleFlagInformation`). `xtask` met
   `lpk.dll` sur le disque. Tests : hôte (`abi`, `win32k`, `ex`), `win32k_self_test`, le résumé `[m4] USER:` de la
   sonde ; vérifiés par mutation. `csrss` charge `winsrv` (USER, puis `consrv`) et s'arrête à `SmConnectToSm`
   (`NtConnectPort`).
7. [x] **La connexion LPC** (`compat/m5-csrss.md`, étape 13). `lpc` : trois sortes de ports (connexion, client,
   communication du serveur), routage des messages et contexte, threads en attente inscrits par TID
   (`lpc::conversation`), section partagée du client (projetée des deux côtés). Services : NtConnectPort,
   NtSecureConnectPort (SID du serveur), NtAcceptConnectPort, NtCompleteConnectPort, NtListenPort,
   NtRequestWaitReplyPort, NtRequestPort, NtReplyPort, NtReplyWaitReceivePort (avec réponse) et son Ex,
   NtSetDefaultHardErrorPort ; NtOpenProcess, NtOpenThread ; `SystemFlagsInformation`. La sonde laisse passer la fin
   d'un objet critique (`ps::set_critical_breaks_ignored`). `hal` : l'IRQL des tests hôte est propre à chaque thread.
   Tests : hôte (`lpc`, `hal`), `lpc_connection_self_test` ; vérifiés par mutation. `csrss` et `smss` se connectent
   dans les deux sens, `csrss` est démarré ; `smss` s'arrête à `winlogon.exe`, absent du disque.
8. [x] **Les événements à clé, les processus critiques** (`compat/m5-csrss.md`, étape 11). `ex::keyed_event` (le
   type `KeyedEvent`, le rendez-vous d'une clé dans un processus, `\KernelObjects\CritSecOutOfMemoryEvent` pour un
   handle nul) ; `ke::sched::set_base_priority` (KeSetBasePriorityThread) ; Ps : processus et threads critiques
   (`EProcess::set_critical`, `clear_critical`, `EThread::set_critical`), dont la fin arrête le système
   (`CRITICAL_OBJECT_TERMINATION`, `ps::exit`), la priorité de base du processus (ses threads, et ceux créés
   ensuite), le mode d'erreur grave (hérité). Services : NtCreateKeyedEvent, NtOpenKeyedEvent, NtWaitForKeyedEvent,
   NtReleaseKeyedEvent ; NtSetInformationProcess et NtQueryInformationProcess (`ProcessBasePriority`,
   `ProcessDefaultHardErrorMode`, `ProcessBreakOnTermination`) ; NtSetInformationThread
   (`ThreadBreakOnTermination`). La sonde retire ses drapeaux à `smss` avant de le terminer. Tests : hôte (`ex`,
   `ke`), `keyed_event_self_test`, `process_settings_self_test`, scénarios `critical-process` et `critical-thread` ;
   vérifiés par mutation. L'assertion de `smss` disparaît ; `csrss` s'arrête toujours à `NtUserProcessConnect`.

9. [ ] **`winlogon`** (`compat/m5-csrss.md`, étape 14). Fait : `winlogon.exe` sur le disque ; NtDuplicateObject
   (`ob::duplicate` : `DuplicateSource::Pseudo` pour `NtCurrentProcess()` et `NtCurrentThread()`, résolus par Ps ;
   sans cible, la source se ferme seulement ; `DUPLICATE_CLOSE_SOURCE` quel que soit le résultat), `OBJ_PROTECT_CLOSE`.
   Tests : hôte (`ob`), `duplicate_object_self_test`. `smss` confie `winlogon` à `csrss` (`SmExecPgm`) et attend ;
   `csrss` (`CsrSbCreateSession`) s'arrêtait à NtSetInformationProcess(`ProcessExceptionPort`). Fait ensuite :
   - [x] `ProcessExceptionPort` (8) : sous `SeTcbPrivilege`, un port LPC, une fois (`STATUS_PORT_ALREADY_SET`),
     `EProcess::set_exception_port` ; le noyau ne s'en sert pas encore (une exception non traitée en seconde chance
     devrait y aller, au lieu de terminer le processus) : dette ;
   - [x] NtQueryInformationThread : `ThreadBasicInformation`, `ThreadTimes` (`EThread::create_time`, `exit_time` ;
     les temps noyau et utilisateur restent nuls, Ke ne les compte pas encore : dette), `ThreadIsTerminated`
     (`EThread::is_terminating`, pour `CsrInsertThread`) ; vérifiés dans QEMU (`smoke`, `smss`) ;
   - [x] la connexion de `kernel32` à `csrss` : `csrss` la refusait (« CSRSS: Rejecting Connection Request »), car
     NtMapViewOfSection refusait `SEC_NO_CHANGE` (`CsrSrvAttachSharedSection`) ; une vue `SEC_NO_CHANGE` garde
     maintenant sa protection (`VadNode::no_change`, `AddressSpace::map_view_with`) ; `MEM_LARGE_PAGES` et
     `MEM_DOS_LIM` rendent `STATUS_NOT_IMPLEMENTED` (journalisé). Tests : hôte (`mm`), `shared_section_self_test`.
   - `ProcessForegroundInformation` (25, toléré par `csrss`) : le quantum de premier plan (PsPrioritySeparation)
     demande un quantum par thread dans Ke ;
   - [x] un service de win32k sans handler rend 0 et `ERROR_CALL_NOT_IMPLEMENTED` s'il rend une valeur
     (`Service::returns_status`, tiré des prototypes de ReactOS : `w32k-ntstatus.lst`) ; la dette de l'étape 6 est
     levée ;
   - [x] `RegisterLogonProcess` : NtUserCallTwoParam (`0x69`, `win32k::logon`), NtUserSetInformationThread
     (`UserThreadCsrApiPort`, le port d'API de `csrss` gardé par win32k) ;
   - [x] les stations de fenêtres (`win32k::winsta`, `sys::winsta`) : NtUserCreateWindowStation (la première du
     processus de logon est la station interactive), NtUserOpenWindowStation, NtUserCloseWindowStation,
     NtUserGetProcessWindowStation, NtUserSetProcessWindowStation, NtUserSetWindowStationUser ;
   - [x] les bureaux (`win32k::desktop`, `win32k::gui`, `sys::desktop`) : NtUserCreateDesktop (un tas par bureau,
     son `DESKTOPINFO`, adresses du serveur sur 32 bits), NtUserOpenDesktop, NtUserCloseDesktop,
     NtUserSetThreadDesktop (vue du tas, `CLIENTTHREADINFO`, `CLIENTINFO`), NtUserSwitchDesktop ;
   - [x] les dispositions de clavier (`win32k::keyboard`) : NtUserLoadKeyboardLayoutEx (le fichier lu par le noyau
     d'après le registre, les tables trouvées sans exécuter `KbdLayerDescriptor`), NtUserGetKeyboardLayoutList ;
   - [x] premier affichage (choisi avec le mainteneur avant les tubes nommés) : le pilote d'affichage
     (`win32k::display`, trait `DisplayDriver` ; `drivers/video/gopfb` sur le framebuffer UEFI), le moteur DIB
     (`win32k::gdi::dib` : surface de 32 bits, couleurs, `fill_rect`), `COLOR_BACKGROUND` ; NtUserSwitchDesktop peint
     le fond du bureau d'entrée ; l'ancien lanceur ne dessine plus sur un écran que win32k a pris ; `xtask` vérifie des
     pixels d'une capture de l'écran (`screen = X Y RRGGBB`) ;
   - [x] la fenêtre du bureau (`win32k::window`, `win32k::handles`) : la table des handles USER dans la section
     partagée, `WND` et `CLS` dans le tas du bureau, `spwnd` ; DesktopWindowProc côté serveur (WM_PAINT, BeginPaint,
     WM_ERASEBKGND, EndPaint) ; NtUserSwitchDesktop montre la fenêtre et la met à jour ;
   - [x] les files de messages (`win32k::queue`, `sys::message`) : NtUserPostThreadMessage, NtUserPostMessage (sans
     fenêtre), NtUserPeekMessage, NtUserGetMessage (attente), NtUserWaitMessage, NtUserCallOneParam
     (PostQuitMessage, GetQueueStatus), bits de réveil dans le `CLIENTTHREADINFO` ;
   - [x] les rappels en mode utilisateur (étape 23) : KeUserModeCallback (`ps::callback`, `ke::callout`,
     `hal::callout`), NtCallbackReturn et `int 2Bh`, la pile noyau qui grandit en place jusqu'à 72 Kio
     (`mm::kstack::grow`) ; win32k rappelle `user32` : ClientThreadSetup (conversion d'un thread client),
     GetCharsetInfo (la page de code d'une disposition de clavier, que `winlogon` obtient de `gdi32`) ;
   - [x] le banc d'essai des fenêtres ([`compat/m6-fenetres.md`](compat/m6-fenetres.md)) : le scénario `gui`
     met `tests/native/gui1.c` (MinGW, lié aux vrais `kernel32` et `user32`) à la place de `winlogon.exe`
     (`initial-command`) ; les classes de fenêtres (`win32k::atom`, `win32k::class`) : NtUserRegisterClassExWOW,
     NtUserGetClassInfo ;
   - [x] NtUserCreateWindowEx (`win32k::window::create_window`) : WM_NCCREATE, WM_NCCALCSIZE, WM_CREATE, WM_SIZE,
     WM_MOVE, WM_PARENTNOTIFY envoyés à la procédure du client par KeUserModeCallback
     (`USER32_CALLBACK_WINDOWPROC`, `lParam` emballé comme PackParam) ; le `WND` complet (liens, nom, procédure),
     que `user32` lit lui-même ; NtUserDefSetText ;
   - [x] les métriques et les couleurs du système (`win32k::metrics` : `aiSysMet` et `argbSystem` du `SERVERINFO`)
     et la partie noyau de DefWindowProc (`win32k::defwnd`, NtUserMessageCall avec FNID_DEFWINDOWPROC :
     WM_NCCALCSIZE, la zone cliente sans le cadre ni le titre) ; WM_GETMINMAXINFO à la création ; la capture d'un
     `LARGE_STRING` de NtUserCreateWindowEx ignore `bAnsi` (corrigé : une classe n'était parfois pas trouvée) ;
   - [x] le moniteur principal (`win32k::monitor`, NtUserMonitorFrom*, NtUserGetMonitorInfo : place par défaut en
     cascade, WM_GETMINMAXINFO adapté) et SetWindowPos (`win32k::winpos`, NtUserSetWindowPos, NtUserMoveWindow :
     WM_WINDOWPOSCHANGING, WM_NCCALCSIZE, ordre Z avec le premier plan, enfants déplacés, WM_WINDOWPOSCHANGED,
     WM_MOVE et WM_SIZE de DefWindowProc) ; `syscall-gen` suit la variante publiée (`DBG`) et vérifie les stubs
     de `ntdll`, `user32` et `gdi32` (corrigé : 26 numéros de win32k décalés) ;
   - [x] ShowWindow (`win32k::winpos::show_window`, NtUserShowWindow : WM_SHOWWINDOW, SetWindowPos, WM_SIZE et
     WM_MOVE différés, commande du `STARTUPINFO`, fenêtres créées visibles) ;
   - [x] le cadre des fenêtres peint par le noyau (`win32k::paint`, `win32k::nonclient`, `gdi::draw`,
     `gdi::region` : régions visibles, invalidation, WM_NCPAINT, bords, titre en dégradé, boutons ; le bureau
     repeint là où une fenêtre le découvre) : des fenêtres apparaissent à l'écran ;
   - [x] la zone cliente effacée (M6, étape 7) : la table des handles GDI partagée (`win32k::gdi::handles`,
     `PEB.GdiSharedHandleTable`), les pinceaux de stock et des couleurs du système (`ahbrSystem`), les DC de
     l'écran et leurs attributs dans la mémoire du client (`gdi::dc`), le cache des DC de fenêtres (`win32k::dce`),
     les appels de GDI en lot exécutés au retour d'un rappel et avant chaque service de win32k (`gdi::batch`) ;
     WM_ERASEBKGND après WM_NCPAINT, NtGdiPatBlt, NtGdiGetAppClipBox, NtGdiFlush ;
   - [x] WM_PAINT (M6, étape 8) : le compte des fenêtres à peindre de chaque thread (`QS_PAINT`, tenu à chaque
     changement d'une fenêtre), WM_PAINT tiré par PeekMessage et GetMessage, NtUserDispatchMessage, BeginPaint et
     EndPaint (NtUserBeginPaint, NtUserEndPaint ; DefWindowProc de WM_PAINT) : une fenêtre se peint et se valide ;
   - [x] InvalidateRect, ValidateRect, RedrawWindow, UpdateWindow, GetUpdateRect (M6, étape 9) : la région à
     mettre à jour est une région ; NtUserRedrawWindow, NtUserInvalidateRect, NtUserValidateRect,
     NtUserGetUpdateRect, NtUserCallHwndLock (UpdateWindow) ;
   - [x] GetDC et ReleaseDC, les régions de GDI (M6, étape 10) : les entrées de la table des handles rendues et
     reprises, les régions d'un client et leurs attributs (`RGN_ATTR`, `win32k::gdi::rgnobj`), la région de
     découpage d'un DC (SelectClipRgn, en lot ou non), DeleteObject en lot ; NtUserGetDC, NtUserGetDCEx,
     NtUserGetWindowDC, ReleaseDC (`ONEPARAM_ROUTINE_RELEASEDC`), DeleteDC, NtGdiCreateRectRgn, NtGdiCombineRgn,
     NtGdiGetRgnBox, NtGdiExtSelectClipRgn, NtUserInvalidateRgn, ValidateRgn (NtUserCallHwndParamLock),
     NtUserGetUpdateRgn, NtUserRedrawWindow avec une région ;
   - [x] le texte du titre et les symboles des boutons (M6, étape 11, ADR-013) : `libs/glyph` (`ttf-parser` 0.21,
     rastériseur en virgule fixe 16.16, niveaux de gris, sans hinting ; métriques de GDI), les polices sur le disque
     (`WINDOWS\FONTS` : Tahoma, Tahoma gras, Marlett ; `userland::install_fonts`), `win32k::font` (texte mis en
     glyphes, « ... », monochrome, cache), `Op::Glyph` et `Bitmap::blend_coverage`, le titre (UserDrawCaptionText) et
     les symboles Marlett des boutons (UITOOLS95_DrawFrameCaption, grisés sans leur style) dans `nonclient` ;
   - [x] le texte des clients (M6, étape 12) : `win32k::gdi::fontobj` (objet police, polices de stock, correspondance
     d'un LOGFONT avec Tahoma, Tahoma gras ou Marlett, TMW_INTERNAL, étendue), `win32k::gdi::text` (ExtTextOut :
     alignement, fond, ETO_OPAQUE, ETO_CLIPPED, `lpDx`), le lot (GdiBCTextOut, GdiBCExtTextOut, GdiBCSelObj),
     NtGdiGetStockObject, NtGdiHfontCreate, NtGdiSelectFont, NtGdiGetTextMetricsW, NtGdiGetTextExtent,
     NtGdiExtTextOutW ; le programme `tests/native/text1.c` et son scénario `text` ;
   - [x] DrawText (M6, étape 13) : NtGdiGetTextExtentExW (`win32k::font::advances`, `fontobj::text_extents`),
     NtGdiGetRandomRgn, NtGdiIntersectClipRect ; le `DrawTextW` de `user32` coupe des mots, centre, calcule son
     rectangle et rend la région de découpage du DC ;
   - [x] la sonde console, étape 1 (M5, `compat/m5-console.md`) : le PEB d'un processus créé rendu dans le TEB de
     son créateur (comme le noyau de ReactOS) ; l'emprunt d'identité (`ps::EThread::impersonate`,
     `se::client::client_security`, NtImpersonateThread, ThreadImpersonationToken, NtOpenThreadToken) ;
     NtUserConsoleControl et NtUserResolveDesktop (`win32k::console`, `sys::console`) ;
   - [x] la sonde console, étape 2 (les polices) : la ruche SOFTWARE montée (`userland::mount_software_hive`) ; les
     polices de `\SystemRoot\Fonts` installées (`io::Volume::list`, `win32k::font` : table de polices, noms, graisse,
     italique, pas, jeu de caractères ; `glyph::Names`) ; la correspondance d'un LOGFONT par substitut, famille,
     graisse, italique et pas (`fontobj::realize`) ; NtGdiGetFontFamilyInfo (`fontobj::family_info`) ;
   - [x] la sonde console, étape 3 : Sleep(0) cède le reste du quantum à un thread prêt de même priorité
     (`Scheduler::yield_to_equal`, `Platform::yield_execution`) ; le critère des 8 threads est coché ;
   - [x] la sonde console, étape 4 : la fenêtre console montrée (NtUserSetWindowLong : octets de plus, USERDATA ;
     NtUserShowWindowAsync ; NtUserPostMessage à une fenêtre ; le bureau de démarrage d'un thread converti,
     `win32k::startup`) ; `CONSHOW1.EXE` garde sa console à l'écran ;
   - [x] la sonde console, étape 5 : le texte de la console peint : les vues système de Mm (`mm::system_view`), les
     capacités de l'écran (`win32k::gdi::devcaps`), les DIB sections vues du processus et du noyau
     (`win32k::gdi::surface`), les DC en mémoire (NtGdiCreateCompatibleDC, NtGdiSelectBitmap), BitBlt
     (`win32k::gdi::bitblt`), les pinceaux d'un client (NtGdiCreateSolidBrush) ; `consrv` peint « Mino console » ;
     le banc `BITMAP1.EXE` (scénario `bitmap`) ;
   - [x] la sonde console, étape 6 : le clavier jusqu'aux fenêtres : le pilote `drivers/input/i8042`, le thread
     d'entrée brute (`ntoskrnl::input`), les tables de la disposition (`win32k::kbdtables`), `win32k::input`
     (ProcessKeyEvent, premier plan, activation, SetFocus, TranslateMessage), les touches dans la file
     (`QS_KEY`, état du clavier du thread) ; NtUserGetKeyState, NtUserGetAsyncKeyState, NtUserGetKeyboardState,
     NtUserToUnicodeEx, NtUserTranslateMessage, NtUserSetFocus ; `keys =` dans les scénarios ; le banc
     `KEYS1.EXE` (scénario `keyboard`) ;
   - [x] la sonde console, étape 7 : `cmd.exe` interactif : ReadConsoleW marchait déjà (rien ne manquait au noyau) ;
     NtQueryDirectoryFile (`abi::file` : les entrées des classes 1, 2, 3 et 12 ; `io::directory` : l'expression
     avec les jokers DOS, le tampon ; `io::File::query_directory` : l'état de l'énumération, l'expression de la
     première requête, nom long ou 8.3 ; `io::Volume::entries`) : `dir` et `copy` (FindFirstFile) ; `cmd.exe` sur le
     disque ; `keys =` accepte du texte entre guillemets ; la sonde attend 10 s après la dernière touche ; le banc
     `CONCMD1.EXE` et `READ1.EXE` (scénario `cmd`) ;
   - [x] la sonde console, étape 8 : ce que `dir` affiche autour des noms : FileNameInformation,
     FileFsVolumeInformation, FileFsAttributeInformation, FileFsSizeInformation, FileFsFullSizeInformation (le
     numéro de série du BPB, le nom de l'entrée de volume, les clusters libres comptés dans la FAT) ; les dates de FAT
     (`fat::FatTime`) écrites par Io (création, écriture) et par `tools/mkfat` (2004-08-04 12:00) ;
     NtSetInformationFile(FileBasicInformation) ; NtQueryDefaultLocale (`ex::locale`, `Nls\Language`) ; `xtask`
     attend qu'une touche soit relâchée avant la suivante (QEMU 8.2 perdait des relâchements) ; `hal::ps2` compte ce
     qu'il perd. **Le critère de `cmd.exe` interactif est coché** ;
   - **la suite, côté console** : les outils externes de ReactOS sur le disque (`find`, `sort`, `more`, `tree`,
     `fc`, `xcopy`, `attrib`) et un scénario qui les enchaîne par des tubes et des redirections ; `del`, `ren`, `md`,
     `rd` (suppression et renommage d'Io) ; plus tard `format` et `chkdsk` (`fmifs.dll`, `ufat.dll` : un volume
     ouvert comme périphérique, les IRP) ; les icônes de `consrv`, le défilement et les barres de
     défilement de la console (SetTimer et DestroyWindow sont faits) ; le dernier critère du M5, les `rostests`
     `ntdll` et `kernel32` : le banc est fait et mesure 39 % pour un seuil de 50 %
     ([`compat/m5-rostests.md`](compat/m5-rostests.md)) ;
   - **la suite, côté affichage** (le chemin critique du M5 et du M6) : les contrôles et
     l'entrée ; le chemin de la connexion (avis donné au mainteneur : après ceux-ci) passe par NPFS, les tubes
     nommés d'Io (faits : étape 24 de `compat/m5-csrss.md`), puis `services.exe`, où s'arrête le vrai `winlogon` ; la fenêtre active et le premier plan, réduire et agrandir (WINDOWPLACEMENT), DestroyWindow (fait),
     les messages envoyés (SendMessage entre threads) et postés aux fenêtres, le thread du bureau ;
     GDI : objets d'un client (CreateSolidBrush, NtGdiGetStockObject), DC en mémoire, BitBlt, texte et polices
     (ADR-013), icônes et curseurs ; l'entrée (i8042, souris, thread d'entrée) ;
   - [x] le serveur RPC de `winlogon` (étape 24) : le système de fichiers des tubes nommés d'Io (NPFS,
     `io::npfs`, `\Device\NamedPipe` : NtCreateNamedPipeFile, l'ouverture d'un client, NtFsControlFile :
     FSCTL_PIPE_LISTEN, DISCONNECT, PEEK, WAIT ; lectures et écritures, synchrones et asynchrones ; NtCancelIoFile) ;
     `rpcrt4` crée `\pipe\winreg` et l'écoute ; le scénario `pipes` ;
   - [x] `services.exe`, `lsass.exe` et `msgina` (étape 25) : le serveur de commandes du moniteur de références
     (`ntoskrnl::srm`, `se::logon`), les ruches SECURITY et SAM, NtSetDefaultLocale, NtUserSetLogonNotifyWindow ;
   - **la suite, côté `winlogon`** : les messages envoyés à la fenêtre d'un autre thread (la fenêtre d'état de
     `msgina`, M6) ; NtCreateIoCompletion ; `svchost.exe` ; FSCTL_PIPE_IMPERSONATE (ImpersonateNamedPipeClient) dès
     qu'un client RPC appellera un serveur ;
   - **USER (option 1, choisie avec le mainteneur : le win32k minimal, début du M6 et du spike S3)** :
     le `consrv` épinglé n'a que son frontal graphique (`winsrv.dll` : `frontends/gui`, pas de `tuiterm`) et `smss`
     lance `winlogon.exe` en dur ; `winlogon` sert donc de guide. Dans l'ordre où il les demande
     (`winlogon.c`) : après le clavier (NtUserLoadKeyboardLayoutEx), le serveur RPC, `services.exe`,
     `lsass.exe`, `msgina`. ReactOS crée aussi la fenêtre du bureau et la fenêtre des messages de chaque bureau
     (classes, fenêtres : plus tard) et, à la première station, le thread du bureau et le thread d'entrée (RIT).

Méthode (celle du M4) : après chaque composant, relancer `cargo xtask test --boot --scenario smss`, lire le journal
`[m4]`, mettre à jour `docs/compat/m5-csrss.md` et les marqueurs du scénario (`expect` de l'endroit où il s'arrête).

Questions ouvertes du M5 :
- ADR-021 (adresses du serveur sur 32 bits pour ce que USER partage) est proposée : à accepter avec le mainteneur,
  ou à revoir après le spike S3.
- NtUserInitialize réussit sans vidéo ni GDI (M6) : la console de `consrv` devra dire si son frontal texte s'en
  passe (ce que fait `consrv` sans `InitVideo`).
- Le contrôle des privilèges s'applique (SeSinglePrivilegeCheck), alors que l'ADR-011 laisse permissif le contrôle
  d'accès : à confirmer avec le mainteneur (une ADR si l'on veut aussi journaliser sans refuser).
- `SystemExtendServiceTableInformation` réussit sans rien charger (win32k fait partie du noyau, ses services rendent
  `STATUS_NOT_IMPLEMENTED`) : à revoir quand win32k sera un module à part (spike S3).
- `ProcessSessionInformation` demande `SeTcbPrivilege` dans ReactOS (NtSetInformationProcess) ; ici, pas encore.
- `ProcessExecuteFlags` : le `ntdll` de ReactOS y passe 0 sous `OptIn` ; la règle du M3
  (`ps::eprocess::changed_execute_options`, exactement `DISABLE` ou `ENABLE`) le refuse. Le service reste à faire,
  après avoir tranché (ADR-020).
- `ProcessUserModeIOPL` : `csrss` demande l'IOPL 3 pour les registres VGA ; le noyau garde IOPL 0 (`hal::ring3`).
  À décider avec la console (frontal texte de `consrv`).

Services vus pendant S1 et encore absents (tolérés par `ntdll`, détail dans `compat/s1-ntdll.md`, étape 3) : la
classe `ProcessExecuteFlags` de NtSetInformationProcess (le service est fait pour d'autres classes),
`NtQueryDefaultLocale`. `ProcessCookie` et `NtFlushInstructionCache` sont faits (M5, étape 5), `NtCreateKeyedEvent`
aussi (étape 8). `NtOpenKey`, `NtQueryValueKey`, `NtOpenDirectoryObject`, `NtOpenFile` et `NtQueryAttributesFile` sont faits.

## Dettes de l'étape 9 du M5 (`winlogon`)

- Classes de fenêtres (M6, [`compat/m6-fenetres.md`](compat/m6-fenetres.md)) : le refus d'un drapeau inconnu par
  NtUserRegisterClassExWOW n'a pas de test (`user32` n'en passe jamais ; une mutation qui le retire survit) ; ni
  curseurs, ni icônes, ni pinceaux, ni désenregistrement, ni procédures d'appel, ni `atomSysClass`.
- Fenêtres (M6, étape 2) : ni `HWND_MESSAGE`, ni crochets ; un texte ANSI n'est pas converti par la page de code
  (ASCII seul). (DestroyWindow, ShowWindow à la création, les menus et les messages à un autre thread sont faits
  depuis.)
- DefWindowProc du noyau (M6, étape 3) : WM_NCCALCSIZE seul (les autres messages attendent les contextes de
  périphérique, le positionnement et l'entrée : 0, journalisés une fois) ; les autres types de NtUserMessageCall
  rendent FALSE ; la fenêtre inconnue de NtUserMessageCall n'a pas de test (`user32` valide le handle avant) ; ni
  profil d'utilisateur pour les métriques, ni SystemParametersInfo.
- Sonde console (M5, étape 8) : ni dernier accès à la lecture, ni fuseau horaire
  (les dates de FAT passent pour de l'UTC) ; NtSetDefaultLocale absent (la locale de l'utilisateur est celle du
  système) ; ProcessDeviceMap (NtQueryInformationProcess, classe 0x17) absent ; FileFsVolumeInformation sans date de
  création du volume ; la place libre compte toute la FAT à chaque requête (le secteur FSInfo n'est ni cru ni tenu à
  jour) ; le scénario `cmd` dure 66 s.
- Sonde console (M5, étape 7) : NtQueryDirectoryFile sans les classes à identifiants (37, 38 :
  `STATUS_NOT_IMPLEMENTED`), sans événement ni APC de fin ; une copie vers l'utilisateur qui faute laisse
  l'énumération avancée ; ni noms longs créés ; `dir` sans en-tête du volume, sans place libre ni dates (faits à
  l'étape 8) ; `copy` ne garde pas la date de la source (sa date de création, depuis l'étape 8, comme le `copy` de
  ReactOS) ; le scénario `cmd` dure 45 s (les touches, une à une).
- Sonde console (M5, étape 6) : ni souris, ni WM_NCACTIVATE, ni WM_ACTIVATE inactif à l'ancienne fenêtre active,
  ni messages d'activation à un autre thread (le focus est pris sans eux) ; ni crochets, raccourcis, Alt + pavé
  numérique, Alt + Tab, changement de disposition au clavier, voyants, Impr. écran, SendInput ; pas d'IRP
  (kbdclass : win32k lit le pilote) ; ToUnicodeEx garde une touche morte pour tous les threads (`wchDead` global,
  comme ReactOS). (Un thread fini quitte le premier plan, et la destruction de la fenêtre active en active une
  autre : `win32k::destroy`.)
- Sonde console (M5, étape 5) : ni bitmaps compatibles (CreateBitmap, CreateCompatibleBitmap : le motif 8 × 8 de
  `consrv`), ni profondeurs autres que 32 bits, ni section d'une application pour une DIB section, ni palettes,
  GetObject, GetDIBits, SetDIBits, StretchBlt, MaskBlt avec un masque, NtGdiGetDeviceCaps ; un bitmap choisi n'est pas
  supprimé (la documentation ; ReactOS en diffère la suppression) ; le défilement de l'écran à travers plusieurs
  rectangles de la région copie l'un après l'autre ; les vues système ne vident pas la TLB des autres processeurs.
- Sonde console (M5, étape 4) : SetWindowLong de GWL_STYLE, GWL_EXSTYLE, GWLP_WNDPROC, GWLP_HWNDPARENT absent
  (journalisé) ; ShowWindowAsync d'une fenêtre d'un autre thread absent (messages envoyés entre threads) ; un message
  posté à la fenêtre du bureau perdu (pas de thread du bureau) ; un chemin de bureau sans station laisse le thread
  converti sans bureau (journalisé) ; barres de défilement absentes (DestroyWindow et SetTimer sont faits).
- Sonde console (M5, étape 3) : NtYieldExecution (SwitchToThread) absent ; un thread qui cède garde sa priorité et
  reçoit un quantum neuf (pas de décroissance).
- Sonde console (M5, étape 2) : polices bitmap (`.fon`), collections et polices privées absentes ; le jeu de caractères
  d'un substitut (`Nom,jeu`) ignoré ; la correspondance décide par le nom, sans les pénalités de GetFontPenalty ; ni
  gras ni italique synthétiques ; l'énumération donne le LOGFONT de la hauteur par défaut (cellule de 12 pixels).
- Sonde console (M5, étape 1) : SeTokenCanImpersonate absent (tout jeton s'emprunte), pas de DACL pour la copie à
  l'ouverture, OpenAsSelf sans effet, `IsImpersonating` du TEB non écrit ; NtUserResolveDesktop sans la station par
  défaut (`Service-0x0-3e7$`) d'un chemin qui n'en nomme pas ; ConsoleMakePalettePublic et
  ConsoleAcquireDisplayOwnership non faits ; l'assertion des icônes de `consrv` passée (« i ») ; le thread d'entrée
  retrouvé par une seconde console non testé.
- DrawText (M6, étape 13) : GTEF_INDICES (GetTextExtentExPointI) refusé ; ni préfixes soulignés vérifiés (le test
  met DT_NOPREFIX), ni DT_END_ELLIPSIS ou DT_PATH_ELLIPSIS côté client, ni région de méta (METARGN : 0).
- Texte des clients (M6, étape 12) : toute police autre que Marlett donne Tahoma ou Tahoma gras (nom, largeur,
  italique, soulignement et barré ignorés au dessin) ; TA_UPDATECP, ETO_GLYPH_INDEX, ETO_RTLREADING non suivis ;
  NtGdiSelectFont et NtGdiExtTextOutW appelés directement sans test de bout en bout ; NtGdiOpenDCW (`user32`, à la
  création d'une fenêtre) toujours absent.
- Texte du titre (M6, étape 11) : sans hinting (ADR-013 : niveaux de gris à la place) ; avances arrondies au pixel
  par glyphe, sans crénage ; le cache des glyphes se vide en entier au-delà de 1024 ; une police installée est lue
  (`Font::parse`) à chaque texte ; `DFCS_INACTIVE` du bouton fermer (`CS_NOCLOSE`, menu système) non suivi ; le titre
  n'a pas encore d'icône devant lui (il commencera plus à droite avec elle).
- Peinture du cadre (M6, étape 6) : pas de WM_PAINT du client (la zone cliente est effacée : étape 7), ni icône,
  ni barres de défilement ; tout cadre est inactif ; une sœur découverte attend sa prochaine invalidation ; pas de
  copie des bits valides (une fenêtre déplacée est repeinte entière) ; le dégradé n'a de spécification que ses
  bouts (le moteur de ReactOS n'est pas dans les sources épinglées) ; ôter le test de visibilité de WM_NCPAINT ne
  change rien (la région visible d'une fenêtre cachée est vide : mutation équivalente).
- GetDC et les régions de GDI (M6, étape 10) : ni NtGdiSetRectRgn (`gdi32` change lui-même une région qui a ses
  attributs), ni autres formes de région, OffsetRgn, EqualRgn, PtInRegion, RectInRegion, GetRegionData, GetClipRgn,
  ExcludeClipRect, IntersectClipRect, OffsetClipRgn, SetMetaRgn, `DCX_INTERSECTUPDATE` (journalisé) ; ni régions ni
  DC d'un processus rendus à sa fin, ni cache de handles du PEB ; sans test : NtGdiDeleteObjectApp d'un autre objet
  qu'un DC, le refus de rendre le DC d'un autre processus (un seul processus GUI dans `gui`), le libre des attributs
  d'une région supprimée. Écarts voulus avec ReactOS : un DC du cache sans `DCX_CACHE` pour une fenêtre sans DC à
  elle (XP, Wine ; ReactOS rend NULL), seul le preneur d'un DC le rend, `VisRectRegion` écrit à la prise du DC.
  Un `|` dans un marqueur `expect` en fait deux au choix : le marqueur `SEC_BASED | SEC_RESERVE` du scénario
  `smoke` ne vérifie que son début (tâche proposée à part).
- InvalidateRect et RedrawWindow (M6, étape 9) : pas de fond du bureau repeint à la demande (journalisé), ni
  WM_SYNCPAINT, ni `WNDS_SYNCPAINTPENDING` ; sans test : `WNDS_UPDATEDIRTY` (un seul thread GUI dans `gui`) ;
  mutation équivalente : l'effacement oublié quand la validation vide la région.
- WM_PAINT (M6, étape 8) : ni WM_SYNCPAINT ; DispatchMessage d'une procédure de minuterie (WM_TIMER) journalisé ;
  sans test (mutations qui survivent) : une procédure qui ne fait pas BeginPaint (repeinte par IntDispatchMessage),
  le cadre des enfants repeint par BeginPaint, le DC de BeginPaint coupé à la région à mettre à jour (toujours toute
  la zone cliente), WM_PAINT réservé aux fenêtres du thread (un seul thread GUI dans `gui`).
- Zone cliente (M6, étape 7, [`compat/m6-fenetres.md`](compat/m6-fenetres.md)) : ni DC d'une fenêtre ou d'une classe
  (`CS_OWNDC`, `CS_CLASSDC`), ni DC du parent (`CS_PARENTDC`) ; en lot, seuls PatBlt, SelectClipRgn et DeleteObject
  s'exécutent (les autres appels sont sautés, journalisés) ; pas de pinceaux créés par un client, de DC en mémoire,
  de stylos, de transformations, de `DevCaps` (à zéro) ni de ménage à la fin d'un processus (un DC pris par un
  processus qui finit pendant un rappel reste pris). Mutation équivalente :
  ôter `DCX_CLIPSIBLINGS` de la région d'un DC ne change rien tant que `DCX_CLIPSIBLINGS` ne vient que du style
  (VIS_ComputeVisibleRegion coupe déjà les sœurs d'une fenêtre à `WS_CLIPSIBLINGS`) ; le chemin de NtGdiPatBlt qui
  peint n'est pas atteint par `gdi32` (il met PatBlt en lot sauf sur une DIB section) : seul son refus a un test.
- ShowWindow (M6, étape 5) : ni réduire ni agrandir (FALSE, journalisé) ; ni fenêtre active ni focus ; les
  fenêtres possédées ne suivent pas leur propriétaire ; pas de ShowWindowAsync ; le `STARTUPINFO` n'a qu'un test
  hôte.
- SetWindowPos (M6, étape 4) : sans régions, une fenêtre est visible avant si elle et ses parents le sont ; rien
  n'est repeint ; ni activation ni premier plan ; les fenêtres possédées ne sont pas gardées au-dessus de leur
  propriétaire ; `SWP_ASYNCWINDOWPOS` est fait tout de suite ; un seul moniteur, sa zone de travail entière ; le
  `STARTUPINFO` d'une fenêtre recouvrante n'a qu'un test hôte.

- Rappels en mode utilisateur (étape 23) : un thread qui se termine pendant un rappel abandonne les trames des rappels
  en cours (comme NT), sans rendre ce qu'elles possèdent, et rien ne le teste ; `STATUS_CALLBACK_POP_STACK` n'a qu'un
  test hôte (ce que la trame reprend), pas de test de bout en bout ; un APC utilisateur n'est pas livré à l'entrée
  d'un rappel ; les appels GDI en lot du TEB ne sont pas exécutés après un rappel (journalisé une fois) ; un
  ClientThreadSetup qui échoue laisse le thread converti ; la pile noyau ne rapetisse pas. L'auto-test des rappels
  remplace le temps de l'essai le handler de l'`int 2Ah` (sans ntdll, aucun service ne rappelle le mode utilisateur).

- Le processus de logon n'est pas oublié à sa fin (pas de rappel de sortie d'un processus GUI) ; le port d'API de
  `csrss` gardé par win32k ne sert encore à rien (CsrClientCallServer du noyau : plus tard).
- NtUserSetInformationThread ne se teste que depuis `csrss` : le refus d'une longueur autre que 4
  (`STATUS_INFO_LENGTH_MISMATCH`) n'a pas de test (une mutation qui le retire survit).
- Clavier : l'activation d'une disposition (`hKL` et `CodePage` du `CLIENTINFO`) n'a pas de test (une mutation qui
  la retire survit) : il faudrait une station interactive et une vraie disposition, que seul le scénario `smss` a, sans
  rien qui lise ces champs avant `services.exe`.
- Tubes nommés (étape 24) : la sécurité des tubes (descripteur ignoré ; FSCTL_PIPE_IMPERSONATE,
  FSCTL_PIPE_TRANSCEIVE, les événements de tube : `STATUS_NOT_IMPLEMENTED`) ; FSCTL_PIPE_WAIT attend dans l'appel même
  sur un fichier asynchrone ; une attente synchrone ne s'interrompt pas pour une APC ; pas de ports de complétion ; les
  lectures en attente ne prennent pas de quota ; ni énumération de la racine ni FileBasic/FileStandard d'un tube ; les E/S des volumes restent
  synchrones (un événement ou une APC : `STATUS_NOT_IMPLEMENTED`).
- Files de messages : le masque de GetQueueStatus (`QS_ALLINPUT | QS_ALLPOSTMESSAGE | QS_SMRESULT`) ne filtre que des
  bits que la file ne produit pas encore (une mutation qui le retire survit).
- Fenêtres : NtUserSwitchDesktop cache la fenêtre du bureau d'entrée d'avant, ce que rien ne voit (`winlogon` ne
  change de bureau qu'une fois, le scénario `smoke` n'a pas de station interactive) : montrer et cacher ont un test
  direct ; WM_PAINT est envoyé directement (pas de file de messages), la région à mettre à jour est un rectangle,
  WM_ERASEBKGND n'a pas de contexte de périphérique.
- Bureaux : NtUserSwitchDesktop vérifie la session du bureau, que rien ne teste (une seule session) ; un bloc du tas
  rendu puis repris est remis à zéro, ce que rien n'observe encore (aucun bloc rendu ne tient autre chose que des
  zéros) ; le bureau de démarrage n'est donné que par un thread client, absent du scénario `smoke` (sans `csrss`,
  tout thread GUI est un thread de `csrss`) : sa règle a un test hôte. Un thread ou un processus GUI qui finit ne
  quitte pas son bureau (pas de rappel de sortie) : ses vues et son `CLIENTTHREADINFO` partent avec ses objets ;
  les adresses du serveur d'un tas reviennent à sa fin.
- Le port d'exception d'un processus est gardé sans servir (une exception non traitée en seconde chance devrait y
  aller) ; les temps noyau et utilisateur d'un thread restent nuls (Ke ne les compte pas).

## Dettes de Se (l'étape 2 du M5)

- SeAccessCheck et le mode permissif qui journalise les refus (ADR-011) ; le descripteur qu'un objet reçoit à sa
  création (SeAssignSecurity, d'après le jeton de son créateur : propriétaire, groupe, DACL par défaut) ; le
  propriétaire donné à NtSetSecurityObject n'est pas comparé au jeton ; les SACL (aucun handle n'a
  `ACCESS_SYSTEM_SECURITY`).
- L'emprunt d'identité (jetons de thread, NtImpersonate*, NtSetInformationThread(`ThreadImpersonationToken`)),
  NtDuplicateToken, NtAdjustGroupsToken, NtSetInformationToken, NtAccessCheck, NtPrivilegeCheck ; les classes
  `TokenGroupsAndPrivileges`, `TokenAuditPolicy`, `TokenOrigin` (journalisées). Le jeton garde la session de son
  créateur quand celle du processus change.
- Sessions : pas d'espace de session (Mm), ni de compte des processus d'une session ; un identifiant créé reste pris.

## Dettes de l'étape 7 du M5 (LPC)

- Pas encore : la section d'un serveur (`ServerView` de NtAcceptConnectPort, que ReactOS n'a pas non plus), les
  rappels (une requête envoyée en réponse), les données décrites par `DataInfoOffset` (NtReadRequestData,
  NtWriteRequestData), les messages `LPC_PORT_CLOSED` et `LPC_CLIENT_DIED`, les ports attendables
  (NtCreateWaitablePort), les quotas. Un thread qui se termine pendant qu'il attend une réponse laisse son inscription,
  qu'écrase la suivante de son TID ; un serveur qui accepte sans compléter laisse son client en attente.
- (Levée au M9 : NtRaiseHardError emploie le port des erreurs graves, [`compat/m9-erreurs-graves.md`](compat/m9-erreurs-graves.md).)
- La sonde rétablit l'arrêt sur la fin d'un objet critique à sa fin ; aucun scénario ne peut le voir (rien de critique
  ne finit après elle).

## Dettes de l'étape 6 du M5 (win32k minimal)

- USER : ni vidéo (InitVideo), ni GDI (`InitializeGreCSRSS`, `GdiSharedHandleTable` nul dans le PEB), ni paramètres
  système, ni pinceau gris, ni stations de fenêtres ou bureaux (seul leur répertoire existe), ni files de messages,
  ni pile noyau agrandie pour les threads GUI, ni disposition du clavier (`hKL`, `CodePage` nuls). Le `SERVERINFO`
  n'est écrit que jusqu'à `cbHandleTable` (le reste reste à zéro). Rien n'est rendu à la fin d'un processus GUI au-delà
  de ce que rend son objet (pas de rappel de sortie de win32k).
- Les refus de NtUserInitialize (USER déjà démarré, autre version : STOP `WIN32K_INIT_OR_RIT_FAILURE`) n'ont pas de
  test : un second appel ou un mauvais `csrss` changerait l'état global de USER pour le scénario `smss`.
- (Levée à l'étape 9 : un service de win32k sans handler qui rend une valeur rend 0 et `ERROR_CALL_NOT_IMPLEMENTED`.)
- Vu une fois, non reproduit (huit lancements ensuite) : le test Ps `process_round` a vu NtReadVirtualMemory (côté
  noyau, `read_memory`) rendre `STATUS_ACCESS_VIOLATION` en lisant `DATA + 8` de `grows.exe` (scénario `smss`, Intel),
  STOP 0x1E. À diagnostiquer s'il revient (une course entre la croissance de la pile et la lecture ?).

## Dettes de l'étape 8 du M5

- Les événements à clé : pas d'alerte par NtAlertThread pendant un rendez-vous (pas encore de service), pas de
  « Waiters » visibles (NtQueryKeyedEvent n'existe pas dans XP). NtSetInformationThread : seule
  `ThreadBreakOnTermination` ; `ThreadZeroTlsCell` (10, `kernel32`, `TlsFree`) est journalisée ;
  NtQueryInformationThread manque. `ProcessBasePriority` ignore la priorité mémoire (pas de pagination) et le quantum
  (KeSetPriorityAndQuantumProcess) ; `SEM_NOALIGNMENTFAULTEXCEPT` ne change pas le contrôle d'alignement.
- Deux chemins de l'arrêt n'ont pas de scénario à eux : NtTerminateThread sur un thread critique (« Terminating
  critical thread ») et la fin du dernier thread d'un processus critique (« Critical process exited ») ; leur code
  est celui des deux autres.
- (Levée au M9 : l'erreur que `csrss` lève au démarrage, `STATUS_IO_PRIVILEGE_FAILED`, est journalisée et lui rend la main,
  [`compat/m9-erreurs-graves.md`](compat/m9-erreurs-graves.md).)

## Dettes de l'étape 5 du M5

- Le temps : pas de fuseau horaire (le RTC est lu comme UTC, biais nul ; XP le tire du registre,
  `Control\TimeZoneInformation`), pas de NtSetSystemTime ni de NtQueryTimerResolution. NtQueryDebugFilterState laisse
  tout passer ; NtSetDebugFilterState manque. La session d'un répertoire n'est encore lue par rien.

## Dettes de l'étape 4 du M5

- Io : créer un nom long (aujourd'hui `STATUS_OBJECT_NAME_INVALID`). Le disque n'a qu'une page de code de plus (20127) :
  les autres tables NLS (118 dans la version épinglée) viendront quand un programme les demandera.

## Dettes de Mm (l'étape 3 du M5)

- Les pages d'une section `SEC_RESERVE` ne se décommitent pas (NtFreeVirtualMemory sur une vue :
  `STATUS_UNABLE_TO_DELETE_SECTION`) ; pas de compte d'engagement (quota) ; `SEC_BASED` pour un fichier.

## Ensuite (hors jalon)

- M8 préparé en parallèle du M7 : le spike Direct3D 9 (PR 188, [`compat/m8-direct3d.md`](compat/m8-direct3d.md))
  va jusqu'au triangle avec un ICD Mesa chargé au démarrage. L'ADR-025 (acceptée le 2026-11-24) dit d'où vient l'ICD :
  reste le spike « ICD XP ». Étape 1 faite : `cargo xtask icd-build` construit et vérifie `mesaicd.dll`
  (GCC i686 à TLS émulée, hôte Windows ; essayée sous Mino par LoadLibrary, le triangle s'affiche). Étape 2 faite
  (`claude/m8-ext-escape`, PR 198) : win32k annonce l'ICD (NtGdiExtEscape : QUERYESCSUPPORT, OPENGL_GETINFO `Mesa` 2/1,
  `win32k::gdi::escape`, `DisplayDriver::opengl_icd`), `mino.inf` écrit `OpenGLDrivers\Mesa` ; `opengl32` va
  jusqu'à LoadLibrary de `mesaicd.dll` (scénario `d3d9-spike`). Une image de 50 Mio se charge maintenant avec
  256 Mio (`claude/image-read`, sections d'image paginées). Étape 3 faite (`claude/d3d9-triangle`) : la DLL et
  ses licences sur le disque d'un scénario (`requires = icd`), le triangle à l'écran (scénario `d3d9-triangle`) ;
  le spike « ICD XP » est fini.
- Router #DB, #BR, #NP, #SS, #AC du mode utilisateur vers KiDispatchException (aujourd'hui seuls #DE, #BP, #UD,
  #GP, #PF et `int 2Ch`).
- KiDispatchException : si la pile utilisateur ne reçoit pas le contexte, le processus se termine avec le code de
  l'exception d'origine (XP lèverait plutôt l'exception de l'écriture sur la pile).
- Avant de supprimer l'ancien code (Win32 dans `syscall.rs`, stubs de `loader.rs`, `win32/*`, `directx/*`), extraire la connaissance utile dans `docs/compat/` (audit §5).
- Idée tracée, pas une décision : réutiliser des pilotes de Linux ou d'un BSD sous une couche d'émulation, pour le
  matériel qu'on n'écrira pas en Rust (Wi-Fi, GPU moderne). Spike S4, optionnel, au M9
  ([05](05-feuille-de-route.md#m9--matériel-réel-et-réseau)) : préalables (sources permissives, ADR-007 ; ADR qui remplace
  l'ADR-008 pour ces pilotes), licence, critères. Rien à faire avant le M9.

## Reprendre

```bash
cargo xtask fetch-userland                                  # ReactOS 0.4.16 (SourceForge), une fois
cargo xtask test --boot --scenario userland --cpu intel     # la sonde ; journal dans target/xtask/boot/userland-intel/
cargo xtask lint && cargo xtask test                        # avant chaque commit poussé
```

- Lire la sonde : `grep -h "\[s1\]\|sys: \|DbgPrint" target/xtask/boot/userland-intel/*.log`. Un service sans
  handler est journalisé à son premier appel avec l'appelant et les arguments ; une exception qui termine un
  processus, avec son adresse et ses paramètres.
- Situer une adresse de `ntdll` (base `0x7c920000`) :
  `llvm-objdump -d --no-show-raw-insn --start-address=0x... --stop-address=0x... third_party/reactos/0.4.16/reactos/system32/ntdll.dll`
  (le symbole affiché est l'export le plus proche, pas forcément la fonction) ; exports :
  `llvm-readobj --coff-exports ...`.
- Points d'entrée du `ntdll` épinglé : `LdrInitializeThunk` `0x7c92f358`, `KiUserExceptionDispatcher`
  `0x7c92f46e`, `KiUserApcDispatcher` `0x7c92f381`.
- Une exception que `ntdll` traite elle-même (SEH) ne laisse pas de trace : pour la voir, ajouter
  temporairement dans `raise` (`kernel/ntoskrnl/src/sys/exceptions.rs`) un
  `log::warn!("TEMP exception {code} at {:#x} esp {:#x} {parameters:x?}", frame.rip, frame.rsp);`, à retirer avant
  de committer.
- ReactOS sert de spécification (ses sources `ntdll`, `smss`, `csrsrv`, en lecture) ; on ne porte pas son code noyau.
  Jamais de code Microsoft. Les sources, hors du dépôt, par le proxy Git (sans l'API de GitHub) :
  `git clone --filter=blob:none --no-checkout --depth 1 --branch 0.4.16 https://github.com/reactos/reactos ../reactos-src`,
  puis `git sparse-checkout set --no-cone base/system/smss dll/ntdll sdk/lib/rtl subsystems/csr` et `git checkout`.
- Réseau : SourceForge et les clones Git de GitHub passent ; les pages de publication et l'API de GitHub, et
  reactos.org, sont bloquées.
- Le scénario `smss` : `cargo xtask test --boot --scenario smss --cpu intel`, journal `[m4]` dans
  `target/xtask/boot/smss-intel/serial.log` ; `[m4] \KnownDlls:` dit ce que `smss` a mis dans `\KnownDlls`.

## Pratiques de la session

- Commits en français, `<composant>: <résumé à l'impératif>`, un sujet chacun ; chaque commit intermédiaire compile
  sans warning (le vérifier dans un worktree :
  `git worktree add --detach target/work/wt <commit>` puis
  `CARGO_TARGET_DIR=../wt-target cargo build -p ntoskrnl --target x86_64-unknown-none --profile kernel`).
- Tests par mutation des nouveaux tests : casser à la main la ligne testée, relancer le scénario, vérifier qu'il
  échoue, rétablir. Un script le fait pour une liste de mutations JSON `[nom, [[chemin, ancien, nouveau], ...]]`
  (`target/work/mutate.py`, hors dépôt : à réécrire au besoin, une vingtaine de lignes autour de
  `cargo xtask test --boot --scenario NOM --cpu CPU`).
  Le fichier rétabli doit avoir une date plus récente que la compilation mutée (`touch`, ou une copie sans
  `cp -p`) : sinon cargo le croit à jour et les runs suivants gardent le binaire muté (vu à l'étape 26 du M6 :
  des largeurs ABC nulles « survivaient » à la restauration, et le scénario `notepad` échouait sans raison
  apparente).
- Un symptôme contourné est documenté ; un bogue corrigé vient avec le test qui l'aurait détecté.
