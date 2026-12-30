# Le panneau Affichage (`desk.cpl`)

« Display Properties » de ReactOS 0.4.16 a quatre onglets : Background, Screensaver, Appearance et Settings. Le dernier
change la résolution depuis l'étape 44 de [`m6-fenetres.md`](m6-fenetres.md). Le mainteneur a demandé les autres le
2026-12-30.

| Onglet | État |
|---|---|
| Settings (résolution) | fait ([étape 44](m6-fenetres.md)) |
| Background (papier peint) | fait ([ci-dessous](#le-papier-peint)) |
| Appearance (couleurs, tailles, polices) | fait ([ci-dessous](#les-couleurs-les-tailles-et-les-polices)) ; les effets sont gardés, pas dessinés |
| Screensaver (écran de veille) | pas encore : SPI_SETSCREENSAVE* et les messages que `winlogon` attend |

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
  cadre de chaque fenêtre (SWP_FRAMECHANGED) et la repeint (ReactOS y laisse l'ancien titre). Celle d'un autre thread le refait elle-même, quand il lit sa file
  (`queue::QueueEvent::FrameChanged`) : ReactOS l'attend, et un programme qui ne répond plus y bloque « Apply ».
- **Un premier effet enregistré garde les autres.** Sans `UserPreferencesMask` dans le profil, le noyau part du masque par
  défaut ; ReactOS part de 0, et un seul réglage éteint tous les autres à la session suivante.
- **`userinit` redonne des couleurs déjà en place** : rien n'est repeint quand rien ne change.

### Ce que le profil change

Mino avait jusque-là ses propres tailles. Dans une session, il a maintenant celles du profil de ReactOS : une barre de
titre de 18 pixels au lieu de 19, et des icônes tous les 75 pixels au lieu de 64.

### Le vérifier

- `system-colors` (`tests/native/syscolr1.c`) : SetSysColors et les pinceaux, les tailles et les polices lues, écrites,
  relues du registre, puis les pixels du cadre d'une fenêtre ; un thread qui ne lit plus ses messages ne retient rien.
- `desktop-appearance` : le vrai panneau, ouvert depuis le bureau par Win+R et « control desk.cpl,,2 ». La combinaison
  Brick y est choisie au clavier. Le courant est coupé une fois tout écrit, et le bureau rouge et la barre des tâches beige
  sont encore là au démarrage suivant.

### Pas encore

- Les effets (animation et fondu des menus, ombres, contenu pendant un déplacement, lissage des polices, lettres
  soulignées) : le choix est gardé et relu, mais Mino dessine comme avant.
- L'aperçu en petit de l'onglet n'a ni les dégradés des titres (NtGdiGradientFill), ni les bords des fenêtres et du bouton
  (`DC_PEN`, un stylo du système que Mino ne crée pas).
