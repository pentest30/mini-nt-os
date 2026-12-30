# Le panneau Affichage (`desk.cpl`)

« Display Properties » de ReactOS 0.4.16 a quatre onglets : Background, Screensaver, Appearance et Settings. Le dernier
change la résolution depuis l'étape 44 de [`m6-fenetres.md`](m6-fenetres.md). Le mainteneur a demandé les autres le
2026-12-30.

| Onglet | État |
|---|---|
| Settings (résolution) | fait ([étape 44](m6-fenetres.md)) |
| Background (papier peint) | fait (ci-dessous) |
| Appearance (couleurs, tailles, polices) | pas encore : NtUserSetSysColors et les SPI_SET* des métriques |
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
