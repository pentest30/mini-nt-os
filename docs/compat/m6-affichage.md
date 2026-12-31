# Le panneau Affichage (`desk.cpl`)

« Display Properties » de ReactOS 0.4.16 a quatre onglets : Background, Screensaver, Appearance et Settings. Le dernier
change la résolution depuis l'étape 44 de [`m6-fenetres.md`](m6-fenetres.md). Le mainteneur a demandé les autres le
2026-12-30.

| Onglet | État |
|---|---|
| Settings (résolution) | fait ([étape 44](m6-fenetres.md)) |
| Background (papier peint) | fait ([ci-dessous](#le-papier-peint)) |
| Appearance (couleurs, tailles, polices) | fait ([ci-dessous](#les-couleurs-les-tailles-et-les-polices)) ; les effets sont gardés, pas dessinés |
| Screensaver (écran de veille) | fait ([ci-dessous](#lécran-de-veille)) ; pas le mot de passe au retour |
| Appearance, les thèmes visuels | fait ([ci-dessous](#les-thèmes-visuels)) : les quatre thèmes de ReactOS et [celui de Mino](#sillage-le-thème-de-mino) |

Les images et les thèmes viennent de ReactOS, ou sont faits par nous. Rien ne vient de Microsoft.

## Le papier peint

### Ce que fait le panneau, et ce qui arrive au noyau

`background.c` liste les images de `C:\WINDOWS` et du répertoire que nomme `WallPaperDir`
(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`, `%SystemRoot%\Web\Wallpaper`). « Apply » écrit la position dans
`TileWallpaper` et `WallpaperStyle` de `HKCU\Control Panel\Desktop`. Puis `gdiplus` convertit une image qui n'est pas un
BMP en `Wallpaper1.bmp`, dans les données locales du profil. Le noyau ne reçoit donc que le chemin d'un BMP, par
SystemParametersInfo(SPI_SETDESKWALLPAPER).

À chaque ouverture de session, `userinit` relit la valeur `Wallpaper` et refait le même appel. Le papier peint revient
ainsi après un redémarrage, sans rien de plus du noyau.

### Le noyau

| Quoi | Où |
|---|---|
| SPI_SETDESKWALLPAPER, SPI_GETDESKWALLPAPER | `sys::sysparams` (tout NtUserSystemParametersInfo y est maintenant) |
| Lire le BMP, garder l'image, la poser | `win32k::wallpaper` |
| La peindre dans le bureau d'`explorer` (PaintDesktop) | `win32k::desktop::paint_desktop`, par `wallpaper::paint_dc` |
| La peindre dans la fenêtre du bureau, sans shell | `win32k::window`, par `wallpaper::plan` |

L'image est lue par morceaux de 256 Kio dans une section à elle, à 32 bits par pixel. Elle n'est pas un objet de GDI :
le programme qui l'a choisie finit aussitôt après. Une image a 16 millions de pixels au plus (64 Mio).

Les cinq positions du panneau sont faites :

| Position | `TileWallpaper` | `WallpaperStyle` |
|---|---|---|
| Center | 0 | 0 |
| Tile | 1 | 0 |
| Stretch | 0 | 2 |
| Fit | 0 | 6 |
| Fill | 0 | 10 |

Une image agrandie ou réduite prend le pixel le plus proche, sans moyenne : une photo réduite montre un peu de grain.

### Le disque

- **La liste restait vide.** Le profil par défaut de la version publiée de ReactOS nomme `Web\Wallpaper\Nebula.bmp`. Le
  disque de Mino ne l'a pas, et le panneau abandonne toute sa liste quand l'image du profil manque (`AddListViewItems`).
  `tools/mkhive/mino.inf` vide cette valeur, comme le `hivedef.inf` de ReactOS.
- **Les images** : Grass et Polarlicht (domaine public, CC0-1.0) et Mizu (CC-BY-SA-4.0), avec le README de ReactOS qui
  donne leurs licences. Backwoods, Borealis et Deep Sea interdisent l'usage commercial : elles restent dehors.
- **`windowscodecs.dll`** : `gdiplus` s'en sert pour lire un JPEG ou un PNG. Il ne le charge qu'à ce moment-là, donc la
  liste des imports ne le donnait pas. `xtask` le met sur le disque.

- **La place libre.** Le BMP que fait le panneau d'une image de 1920 × 1080 prend 6 Mio dans le profil. Sur un disque
  plein, le panneau n'en dit rien : `SetWallpaper` de `background.c` revient quand `gdiplus` n'a pas pu tout écrire, et le
  bureau ne change pas. Un `C:` qui n'est que le disque RAM (4 Mio libres : `cargo xtask image` sans `--apps`) n'a pas
  cette place. Un `C:` à part l'a : `cargo xtask image --apps`.

### Le vérifier

- `wallpaper` (`tests/native/wallppr1.c`) : les cinq positions, pixel par pixel, le nom rendu, les fichiers refusés, puis
  PaintDesktop dans une fenêtre.
- `desktop-wallpaper` : le vrai panneau, ouvert depuis le bureau par Win+R et « control desk.cpl,,0 ». L'image Mizu y est
  choisie à la souris (la liste de ReactOS ne prend pas le clavier), étirée et validée. Le courant est coupé une fois
  tout écrit, et l'image est encore là au démarrage suivant.

### Écarts voulus avec ReactOS

- Une image qui ne se charge pas laisse le bureau, le nom et le registre comme avant. ReactOS retire l'image d'avant et
  garde le nom de celle qui manque.
- SPI_GETDESKWALLPAPER compte des caractères, comme le dit la documentation de l'API ; ReactOS copie autant d'octets.

### Pas encore

- Les BMP compressés (RLE) : SystemParametersInfo rend FALSE.
- Le texte de version sur le bureau (PaintDesktopVersion) et le fond noir du mode sans échec.

## Les couleurs, les tailles et les polices

### Ce que fait le panneau, et ce qui arrive au noyau

L'onglet Appearance liste les 23 combinaisons de couleurs de `HKCU\Control Panel\Appearance\New Schemes`, celles de
ReactOS. « Apply » (`ApplyScheme` de `theme.c`) donne les 31 couleurs à SetSysColors et les écrit lui-même dans
`HKCU\Control Panel\Colors`. Les tailles et les polices passent par SPI_SETNONCLIENTMETRICS et SPI_SETICONMETRICS, les
effets par une dizaine d'autres SPI_SET*. Là, c'est le noyau qui écrit le profil.

À l'ouverture d'une session, `winlogon` demande au noyau de lire le profil (UpdatePerUserSystemParameters), et `userinit`
redonne les 31 couleurs, une à une. Un profil neuf n'en a aucune : le bureau garde alors le bleu de Mino.

### Le noyau

| Quoi | Où |
|---|---|
| NtUserSetSysColors, NtUserUpdatePerUserSystemParameters, les SPI_* de l'apparence | `sys::appearance` |
| Les couleurs : table, pinceaux, `SERVERINFO`, WM_SYSCOLORCHANGE, tout repeindre | `win32k::gdi::syscolor` |
| Les tailles, les polices et les effets | `win32k::metrics` (`Parameters`) |
| Repeindre bureaux et cadres | `win32k::display_settings::redraw_desktops`, `win32k::winpos::frames_changed` |

- **Une couleur du système ne change pas de pinceau.** Les programmes gardent le handle que GetSysColorBrush leur a donné :
  le noyau remplace l'objet derrière ce handle.
- **Les titres, les menus et les barres d'état** prennent les polices du profil. Une taille de titre qui change refait le
  cadre de chaque fenêtre (SWP_FRAMECHANGED) et la repeint (ReactOS y laisse l'ancien titre). Celle d'un autre thread le
  refait elle-même, quand il lit sa file (`queue::QueueEvent::FrameChanged`) : ReactOS l'attend, et un programme qui ne
  répond plus y bloque « Apply ».
- **Un premier effet enregistré garde les autres.** Sans `UserPreferencesMask` dans le profil, le noyau part du masque par
  défaut ; ReactOS part de 0, et un seul réglage éteint tous les autres à la session suivante.
- **`userinit` redonne des couleurs déjà en place** : rien n'est repeint quand rien ne change.
- **`themeui.dll`** : le profil y prend le nom des combinaisons et de leur taille. Sans elle, « Font size » répétait le nom
  de la combinaison. `xtask` la met sur le disque.

### Ce que le profil change

Mino avait jusque-là ses propres tailles. Dans une session, il a maintenant celles du profil de ReactOS : une barre de
titre de 18 pixels au lieu de 19, et des icônes tous les 75 pixels au lieu de 64.

### Le vérifier

- `system-colors` (`tests/native/syscolr1.c`) : SetSysColors et les pinceaux, les tailles et les polices lues, écrites,
  relues du registre, puis les pixels du cadre d'une fenêtre. À la fin, une couleur et une taille changent et s'annoncent
  comme le fait « Apply », pendant qu'un thread ne lit pas ses messages : les appels reviennent sans l'attendre.
- `desktop-appearance` : le vrai panneau, ouvert depuis le bureau par Win+R et « control desk.cpl,,2 ». La combinaison
  Brick y est choisie au clavier. Le courant est coupé une fois tout écrit, et le bureau rouge et la barre des tâches beige
  sont encore là au démarrage suivant.

### Pas encore

- Les effets (animation et fondu des menus, ombres, contenu pendant un déplacement, lissage des polices, lettres
  soulignées) : le choix est gardé et relu, mais Mino dessine comme avant.

## L'écran de veille

### Ce que fait le panneau, et ce qui arrive au noyau

L'onglet Screensaver liste les `*.scr` de `system32`. Choisi, un programme se dessine aussitôt en petit dans l'écran du
panneau (`X.scr /p FENÊTRE`) ; « Preview » le lance en grand. « Apply » écrit son chemin dans `SCRNSAVE.EXE` de
`HKCU\Control Panel\Desktop`, puis donne le reste à SystemParametersInfo : en marche (SPI_SETSCREENSAVEACTIVE), et le
délai (SPI_SETSCREENSAVETIMEOUT). Le noyau écrit ces deux-là dans le profil.

### Qui le lance

1. Le thread d'entrée brute compte le temps depuis la dernière touche ou le dernier mouvement
   (`win32k::screensaver`).
2. Le délai passé, il demande à la fenêtre active : WM_SYSCOMMAND SC_SCREENSAVE. Un jeu ou un lecteur de films qui répond
   lui-même garde l'écran.
3. DefWindowProc transmet à `winlogon` : WM_LOGONNOTIFY LN_START_SCREENSAVE.
4. `winlogon` lance le programme de `SCRNSAVE.EXE` sous le jeton de l'utilisateur. Le programme finit de lui-même à la
   première touche ou au premier mouvement.

GetLastInputInfo donne aux programmes l'heure de la dernière entrée (`SERVERINFO`).

### Ce que `winlogon` lit

`winlogon` a aussi son propre décompte (`screensaver.c`), qu'il arme si l'écran de veille est en marche quand la session
s'ouvre. Sous ReactOS, le noyau lui répond toujours non à ce moment-là, et c'est le noyau qui compte. Avec la vraie
valeur, les deux demanderaient, et un second écran de veille suivrait le premier. Mino répond donc non à `winlogon`, et la
vraie valeur aux autres programmes.

### Le disque

Six des dix économiseurs de ReactOS sont sur chaque disque : `blankscr`, `circles`, `logon`, `matrix`, `mazescr` et
`starfield`. Les quatre autres dessinent par OpenGL (`3dtext`, `butterflies`, `cylfrac`, `ssstars`) ; ils sont sur les
disques qui portent tout l'arbre de ReactOS (`cargo xtask image --apps`).

### Le vérifier

- `screen-saver` (`tests/native/scrsave1.c`) : les réglages lus et écrits, la fenêtre active demandée une seule fois, une
  touche qui fait repartir le décompte, `winlogon` prévenu, puis rien une fois l'écran de veille éteint.
- `desktop-screensaver` : le vrai panneau, ouvert depuis le bureau par Win+R et « control desk.cpl,,1 ». « Blank screen »
  y est choisi au clavier, avec une minute de délai. L'écran de veille vient, une touche le finit, et le courant est
  coupé. Au démarrage suivant, personne ne touche à rien : il revient, et couvre tout l'écran, barre des tâches comprise.

### Pas encore

- **Le mot de passe au retour** (« Ask for password on resume ») : la case est gardée, sans effet. Le `msgina` de ReactOS ne
  verrouille jamais la session à la fin d'un écran de veille (WlxScreenSaverNotify), un manque de ReactOS.
- Le bouton « Power... » ouvre la gestion d'énergie, que Mino n'a pas.

## Les thèmes visuels

ReactOS 0.4.16 apporte quatre thèmes à lui : Lautus, Lunar, Mizu et Modern. L'onglet Appearance les liste sous « Visual
Style », à côté de « Classic Theme ». Le thème choisi se voit sur les titres, les boutons, la barre des tâches et le menu
Démarrer, et il est encore là après un redémarrage.

### Qui dessine

`uxtheme.dll` lit le thème et dessine tout, sans le noyau. Le noyau l'aide à prendre la place du cadre qu'il peint :

1. Au démarrage, `winlogon` charge `MINOTHEM.DLL`, qui enregistre `uxtheme` comme **crochet d'API** (RegisterUserApiHook).
   C'est une DLL de Mino ; la raison est ci-dessous.
2. Chaque programme qui a des fenêtres charge alors `uxtheme`, qui remplace des fonctions de `user32` : DefWindowProc,
   DrawFrameControl, les barres de défilement.
3. « Apply » écrit le thème dans le profil (`HKCU\…\ThemeManager`), l'annonce à toutes les fenêtres (WM_THEMECHANGED), puis
   change les couleurs et les tailles. Chaque fenêtre refait son cadre, et le thème y découpe ses coins.
4. À l'ouverture de session, `uxtheme` relit le profil dans chaque programme.

Sans thème choisi, `uxtheme` rend chaque appel à `user32` : les fenêtres gardent leur cadre classique.

### Pourquoi une DLL de Mino

Dans ReactOS, c'est le service Themes qui pose le crochet. RegisterUserApiHook a deux formes : celle d'XP (5.1) et celle de
Server 2003 (5.2). `uxtheme` choisit d'après la version du système, mais le `user32` de ReactOS n'a que la seconde. Mino
affiche 5.1 (ADR-003) : l'appel échoue, sans message, et aucun thème ne s'affiche. ReactOS affiche 5.2 et ne le voit pas.
`MINOTHEM.DLL` (`tests/native/minotheme.c`) fait donc l'appel attendu, et rien d'autre
([ADR-037](../03-decisions.md#adr-037--thèmes-visuels--le-crochet-duxtheme-est-enregistré-par-une-dll-de-mino-que-winlogon-charge-au-démarrage)).

### Le noyau

| Quoi | Où |
|---|---|
| Le crochet : qui l'a posé, `SRVINFO_APIHOOK`, la DLL chargée dans chaque programme | `win32k::apihook` |
| Le titre demandé à la fenêtre au lieu d'être peint (WM_NCUAHDRAWCAPTION) | `win32k::paint::repaint_caption` |
| La barre de menus, que `uxtheme` fait dessiner par le noyau (NtUserPaintMenuBar) | `win32k::menubar::paint_into` |
| Le bouton qui s'éclaire sous la souris et s'éteint quand elle part (TrackMouseEvent) | `win32k::trackmouse` |
| Les pinceaux de tout bitmap : le fond des pages d'un dialogue | `win32k::gdi::brush` |
| ExcludeClipRect : un contrôle peint son bord sans toucher à son contenu | `win32k::gdi::dc::exclude_clip_rect` |
| La classe de fenêtre que l'aperçu du panneau crée et retire à chaque thème (UnregisterClass) | `win32k::class` |
| La table des couleurs d'une image de 8 bits (GetDIBColorTable) | `win32k::gdi::dibits::color_table` |
| Les fenêtres découpées | [`m6-fenetres.md`](m6-fenetres.md), étape 63 |

### Le disque

- **Les thèmes** : `WINDOWS\Resources\Themes`, 1 à 3 Mio chacun. Chaque fichier porte sa licence : GPL 2.0 pour Lautus,
  Lunar et Mizu, GPL 3.0 pour Modern. Ce sont ceux que ReactOS publie. Leurs crédits nomment des modèles : « Luna Inspirat »,
  un thème d'amateur, pour Lautus dont Lunar et Mizu descendent, et l'allure de Windows 10 pour Modern.
- **`comctl32` versions 5.82 et 6** (`WINDOWS\winsxs`) : la 6 a les contrôles qu'un thème dessine. Sans elle, les boutons des
  dialogues et le bouton Démarrer restent classiques. La 5.82 va avec : un programme sans manifeste la demande dès que ce
  répertoire existe, et avec la 6 seule, `minoinit` s'arrêtait pendant l'installation. Sans thème choisi aussi, le bouton
  Démarrer a changé : `explorer` lui demande sa taille idéale (BCM_GETIDEALSIZE), que seule la 6 connaît, et lui donne le
  logo de ReactOS. Il fait 58 × 22 pixels : 20 de logo et 29 de « Start » en gras, deux de marges chacun, et cinq. Avant,
  `explorer` se rabattait sur quatre pixels et trois hauteurs de titre, sans logo ; le scénario `logon`, qui lit le bord droit
  du bouton, suit la nouvelle largeur et vérifie deux pixels du logo.
- **`MINOTHEM.DLL`** et son entrée `Winlogon\Notify` (`tools/mkhive/mino.inf`).

### Le vérifier

- `visual-styles` (`tests/native/theme1.c`) : le crochet posé, un thème appliqué comme le fait le panneau, la fenêtre
  découpée, une seconde fenêtre, puis le thème et le crochet retirés, avec les pixels à chaque pas.
- `desktop-theme` : le vrai panneau, ouvert depuis le bureau par Win+R. Lautus puis Lunar y sont choisis au clavier. Le
  courant est coupé une fois tout écrit, et Lunar est encore là au démarrage suivant.
- `track-mouse` (`tests/native/trackms1.c`) : TrackMouseEvent, dont les réponses sont celles mesurées sur Windows 11.

À la main, le 2026-12-30, dans une même session : les quatre thèmes l'un après l'autre par « Apply », leur aperçu dans le
panneau, la barre des tâches, le menu Démarrer, le Bloc-notes, puis le retour à « Classic Theme ».

### Pas encore

- WM_NCUAHDRAWFRAME, que le noyau n'envoie pas : ReactOS non plus.
- Le délai et la zone de WM_MOUSEHOVER dans le registre : 400 ms et 4 pixels, toujours.
- Une console garde son cadre classique : `csrss` ne charge pas le crochet, dans ReactOS non plus.
- **Un programme figé bloque « Apply »** quand on change de thème. `uxtheme` annonce le thème à chaque fenêtre par un
  SendMessage ordinaire, qui attend la réponse (`UXTHEME_broadcast_theme_changed`). C'est un défaut de ReactOS ; le noyau
  n'y peut rien. Les couleurs et les tailles, elles, n'attendent pas (plus haut).

## Sillage, le thème de Mino

Mino a son propre thème, dans la même liste que ceux de ReactOS : bleu nuit, avec un trait de lumière en haut de la fenêtre
active et de la barre des tâches, l'arc de son logo. Le mainteneur en a validé la maquette le 2026-12-31. Il n'est pas choisi
d'office : le système garde le style classique tant qu'on n'en prend pas un autre.

### Comment il est fait

Un thème est une DLL sans code, qui n'a que des ressources : des images, et un texte qui dit à quelle partie de quel contrôle
va chacune. Le dépôt n'en garde pas le fichier. `tools/mktheme` le fabrique, et `xtask` le met sur les disques du bureau
(`WINDOWS\Resources\Themes\Sillage`, 550 Kio) :

| Quoi | Où |
|---|---|
| Les images, dessinées par du code, à la taille où Mino les peint | `tools/mktheme/src/images.rs` |
| Les traits, les coins arrondis, les dégradés | `tools/mktheme/src/canvas.rs` |
| Les propriétés de chaque contrôle, les couleurs et les tailles du système | `tools/mktheme/src/sillage.ini` |
| Le répertoire de ressources d'une image PE | `libs/pe/src/resources.rs` |

- **Rien n'est repris** d'un thème de Microsoft ni de ReactOS, ni d'une police : le mot « Start » est tracé lettre à lettre. Les
  fichiers sont sous la licence de Mino (Apache 2.0).
- **Le calcul est entier** : les mêmes octets sortent sur chaque machine, et un scénario vérifie une couleur exacte.
- **Regarder les images** : `cargo run -p mktheme -- --images RÉPERTOIRE` les écrit en `.bmp`.

### Ce que `uxtheme` impose

Lu dans `uxtheme`, `comctl32` 6 et `explorer` de ReactOS 0.4.16 ; les tests de `mktheme` le vérifient sur le fichier produit.

- **Une faute ne se dit pas.** Une image mal nommée laisse un cadre noir, une partie inconnue est sautée. Une liste de couleurs
  vide ferait disparaître du panneau tous les thèmes, pas seulement celui-ci.
- **Les états d'une image** (au repos, survolé, enfoncé…) sont pris côte à côte, sauf si `ImageLayout=Vertical` le dit. Sans
  lui, les boutons étaient en miettes sur un bureau de la bonne couleur : le scénario regarde donc les images elles-mêmes.
- **Une ressource se cherche par dichotomie** : dans le désordre, elle est là et introuvable.
- **Le titre découpe la fenêtre** : ses pixels magenta sont les coins ôtés. Il est donc opaque, comme les boutons, que `uxtheme`
  repeint sans repeindre le titre dessous.
- **Une image s'étire sans être lissée** : le dégradé d'un titre est dans une image de 256 pixels de large.
- **Le bouton Démarrer** : `explorer` y pose le logo de ReactOS et un texte par-dessus l'image du thème. Les marges du thème
  mettent cette place hors du bouton. Le mot « Start » est donc dans l'image : une traduction ne le changera pas.

### Ce qu'un thème ne change pas

- Le menu Démarrer reste carré, avec sa bande « ReactOS » : `explorer` le peint sans thème, aux couleurs du système.
- Les icônes et les curseurs sont ceux de ReactOS.
- **Le texte des boutons de la barre des tâches est plus gros après « Apply »**, quand on vient du style classique, jusqu'à la
  session suivante. C'est un défaut d'`explorer` : son horloge détruit, au changement de thème, une police qu'elle partage avec
  ces boutons (`CTrayClockWnd::OnThemeChanged`), qui passent alors à la police « System ». Un thème ne l'évite qu'en ne disant
  rien de l'horloge, dont l'heure s'écrirait en noir. Les quatre thèmes de ReactOS en disent quelque chose aussi.

### Le vérifier

- `cargo test -p mktheme` : le fichier produit est relu comme `uxtheme` le lit. Chaque partie que les programmes de ReactOS
  dessinent a son image et son nombre d'états ; aucune propriété n'est inconnue ; un texte reste lisible sur son fond.
- `desktop-sillage` : le thème choisi dans le vrai panneau, puis les couleurs de la barre des tâches, du bouton Démarrer, du
  titre et de deux coins découpés.

À la main, le 2026-12-31 (Intel, WHPX) : les quatre onglets du panneau, le Bloc-notes, un dossier, le menu Démarrer, le bouton de
fermeture et le bouton Démarrer sous la souris ; un redémarrage, où le thème est encore là ; Lautus, puis « Classic Theme », puis
Sillage de nouveau.
