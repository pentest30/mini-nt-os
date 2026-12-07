# M8 — Direct3D sous la pile de ReactOS épinglée (spike)

Le premier critère du M8 ([05](../05-feuille-de-route.md#m8--multimédia-et-jeux)) passe par Direct3D. L'ADR-006
prévoit la pile de la version épinglée : `d3d8`, `d3d9` et `ddraw` de Wine, wined3d, puis `opengl32` de Mesa en
rendu logiciel, puis GDI. Ce spike (2026-11-24) vérifie ce qu'elle donne sous Mino avec une sonde minimale.

## La sonde

`tests/native/d3d1.c` (`D3D1.EXE`, commande initiale du scénario `d3d9-spike`) : une fenêtre, Direct3DCreate9, les
formats de pixel de son DC, un device D3D9 en mode fenêtré, un effacement bleu, un triangle rouge, Present ; chaque
étape imprime son résultat. Elle importe `d3d9.dll` (`tests/native/d3d9.def`) : `xtask` met maintenant sur le disque
de démarrage les DLL que les programmes de `tests/native` importent au-delà de la fermeture de l'espace utilisateur
(`userland::program_imports`) — `d3d9`, `d3dwine` (le wined3d de ReactOS), `opengl32` — sans alourdir les autres
scénarios.

## Ce que la pile épinglée contient

| DLL | Ce que c'est |
|---|---|
| `d3d8.dll`, `d3d9.dll`, `ddraw.dll` | Wine, au-dessus de `d3dwine.dll` |
| `d3dwine.dll` | wined3d (Wine), qui importe `opengl32.dll` |
| `opengl32.dll` | l'`opengl32` de ReactOS avec Mesa intégré en rendu logiciel (« Mesa ReactOS SW Implementation ») |
| `d3dx9_*`, `d3dcompiler_43`, `dinput`, `dinput8`, `dsound`, `winmm`, `quartz` | présents |
| `drivers/`: `portcls.sys`, `ks.sys`, `sysaudio.sys`, `hdaudbus.sys`, `ac97.sys` | pilotes de ReactOS (le son passera par l'ADR à écrire, ADR-008 : pilotes en Rust) |

## Ce qui a bloqué, dans l'ordre

1. **La fenêtre cachée de wined3d** : il enregistre sa classe avec l'instance de sa DLL, puis la crée avec une
   instance nulle (« Failed to create a window »). Corrigé par la PR 175 (une instance nulle trouve la classe privée
   de toute instance), que cette branche fusionne.
2. **WindowFromDC et NtGdiGetDCDword(GdiGetIsMemDc)** : `opengl32` distingue le DC d'une fenêtre d'un DC en mémoire
   avant de proposer ses formats (« Failed to find a suitable pixel format »). Faits dans cette branche, comme ReactOS :
   `ONEPARAM_ROUTINE_WINDOWFROMDC` (0x1F : `win32k::dce::window_from_dc`, IntWindowFromDC) et NtGdiGetDCDword
   (`dcutil.c` : GdiGetJournal, GdiGetEMFRestorDc, GdiGetIsMemDc ; les autres index refusés et journalisés une fois).
   wined3d crée alors son contexte GL et lit `GL_RENDERER` « Mesa ReactOS SW Implementation ».
3. **Aucun format de pixel retenu — bloquant, par conception de la pile épinglée.** Sans l'extension
   WGL_ARB_pixel_format, wined3d énumère les formats par DescribePixelFormat et écarte tout format
   `PFD_GENERIC_FORMAT` (`wined3d_adapter_init_fb_cfgs`, `directx.c`) ; or les 36 formats de l'`opengl32` épinglé
   sont tous génériques (mesuré : drapeaux `0x7c`, `0x465`…, `PFD_GENERIC_FORMAT` partout). wined3d n'a aucun
   format (« No suitable pixel formats found », un WARN) et **Direct3DCreate9 rend NULL**. Ce n'est pas un manque de
   Mino : ReactOS lui-même a besoin d'un pilote OpenGL installable (ICD) pour Direct3D.

## La suite : un ICD Mesa (ADR-025)

L'`opengl32` de ReactOS (`dll/opengl/opengl32/icdload.c`) charge un ICD de deux façons :

- **par le registre, sans le noyau** : la valeur par défaut de `HKCU\SOFTWARE\ReactOS\OpenGL` nomme un pilote, décrit
  sous `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\OpenGLDrivers\<nom>` (`Dll`, `Version`, `DriverVersion`,
  `Flags`) — ce que règle `openglcfg.cpl` ;
- par le pilote d'affichage : ExtEscape(QUERYESCSUPPORT, puis OPENGL_GETINFO), NtGdiExtEscape côté noyau (pas fait).

Un ICD Mesa en rendu logiciel (Gallium llvmpipe, licence MIT), i386, donnerait des formats non génériques et
WGL_ARB_pixel_format : wined3d les retiendrait. C'est un binaire hors de ReactOS épinglé : l'ADR-025 (acceptée,
elle complète l'ADR-006) en décide — construit pour XP par `xtask` depuis des sources épinglées de Mesa, annoncé par
le pilote d'affichage (NtGdiExtEscape) et décrit dans `mino.inf`. Les autres pistes
écartées : remplacer l'`opengl32` de ReactOS (sort de la frontière de l'ADR-002) ; modifier wined3d pour garder les
formats génériques (binaire épinglé modifié, et GDI est la voie la plus lente) ; DXVK (écarté par l'ADR-006).

## L'essai d'un ICD Mesa (2026-11-24, rien de commité)

Un ICD Mesa llvmpipe i386 déjà construit (`opengl32sw.dll` de la publication 17.0.1.391-2 de `pal1000/mesa-dist-win`,
licence MIT, archive `mesa-17.0.1-391-x86.zip`, SHA-256
`ca04f7190b8c3bc3d9f1f206e9fcdb3c7886d2282bff93d20ecfe8c6b8ae7daa`), posé dans `C:\APPS` d'un disque du banc, la
sonde écrivant les clés de `openglcfg.cpl` (`HKCU\SOFTWARE\ReactOS\OpenGL` = `MesaSW` ;
`OpenGLDrivers\MesaSW` : `Dll`, `Version` 2, `DriverVersion` 1, `Flags` 1).

- La DLL vise Vista (sous-système 6.0) et importe deux fonctions que ReactOS épinglé n'a pas : SHGetKnownFolderPath
  (nulle part) et GetFinalPathNameByHandleW (dans `kernel32_vista.dll`, pas dans `kernel32`). Pour l'essai seulement,
  une copie renommait ces imports (SHGetFolderPathW, GetFullPathNameW).
- **La voie marche** : `opengl32` lit la clé (« Overriding the default OGL ICD with MesaSW »), charge l'ICD (ses
  `api-ms-win-*` redirigés vers `kernel32` par ApiSetResolveToHost), DescribePixelFormat donne 84 formats dont 48 non
  génériques, et wined3d lit `GL_RENDERER` « Gallium 0.4 on llvmpipe (LLVM 3.9, 128 bits) ».
- **Puis l'ICD lit un pointeur nul** (0xC0000005 en `opengl32sw+0x336414`, `[[ebx+0x10]+4]`), dans un parcours
  de l'arbre du compilateur GLSL de Mesa (un nœud dont le type est nul) que wined3d déclenche en préparant ses shaders.
  **Ce n'est pas un manque de Mino.** La DLL, construite par MSVC pour Vista, a une TLS implicite (section `.tls`,
  39 accès par `fs:[0x2C]` et `_tls_index`) : l'état de ses statiques locales initialisées une fois (« magic
  statics » de MSVC, dont les types GLSL) y vit. Le chargeur d'XP — et `ntdll` de ReactOS épinglé
  (`LdrpAllocateTls` seulement au démarrage du processus) — n'alloue pas de TLS implicite à une DLL chargée par
  LoadLibrary, ce que fait `opengl32` ; Vista le fait. `_tls_index` vaut 0, l'état lu est celui du bloc TLS de
  l'exécutable, une statique passe pour initialisée et reste nulle.
- **Vérifié** : quand la sonde importe l'ICD (chargé au démarrage du processus, sa TLS allouée par le chargeur, et
  `opengl32` le retrouvant par son nom), tout passe — Direct3DCreate9, GetDeviceCaps (shaders 3.0), CreateDevice(HAL),
  Clear, DrawPrimitiveUP, Present — et **le triangle rouge sur fond bleu s'affiche** (capture du 2026-11-24). Les
  seuls services sans handler sur ce chemin étaient NtGdiGetDeviceGammaRamp (wined3d s'en passe) et ceux du
  format de pixel, faits depuis (ci-dessous).
- **NtGdiDescribePixelFormat, NtGdiSetPixelFormat et NtGdiSwapBuffers** : `opengl32` demande à chaque ICD chargé
  (`IntGetIcdData`, `icdload.c`) si win32k fait l'OpenGL à sa place (GdiDescribePixelFormat). Chez ReactOS, ils
  passent au pilote d'affichage (DrvDescribePixelFormat…), que le framebuffer n'a pas : aucun format, rien à poser
  ni à échanger. Faits ainsi dans Mino (`sys::gdi`) ; le format de pixel d'une fenêtre est gardé par `opengl32`
  (`wgl_dc_data`) et par l'ICD, pas par win32k.

Ce que l'essai règle pour l'ADR : la voie du registre suffit (pas de NtGdiExtEscape), llvmpipe tient la pile jusqu'au
triangle, et Mino n'a rien d'autre à fournir pour lui. Ce qu'il laisse : l'ICD retenu doit se charger sous un
chargeur d'XP par LoadLibrary — sans imports de Vista et **sans TLS implicite** (Mesa construit pour XP depuis ses
sources épinglées : MinGW, dont `__thread` passe par TlsAlloc, ou MSVC avec `/Zc:threadSafeInit-` et sans
`__declspec(thread)`). Allouer la TLS implicite au chargement dynamique serait changer le `ntdll` épinglé, hors de la
frontière de l'ADR-002.

## L'ICD construit pour XP : `cargo xtask icd-build` (étape 1 du spike « ICD XP »)

`xtask/src/icd.rs` construit `third_party/mesa-icd/mesaicd.dll` depuis des sources épinglées (taille et SHA-256) :
Mesa 20.3.5 (la dernière version qui a les variables de condition d'XP ; la 21.0 prend celles des systèmes
suivants), LLVM 11.1.0 (bibliothèques X86 et `llvm-config` seulement : ses outils appellent des fonctions plus
récentes qu'XP) et zlib 1.2.11 (le wrap de Mesa, lié en statique, pris du cache de paquets de Meson, sans réseau).
Les archives `.tar.xz` passent par `xz -dc` (dans un fichier : un tube depuis le `xz` de MSYS2 se bloque) et un
lecteur tar de `xtask` (`xtask/src/tar.rs` : un lien devient la copie de sa cible, ce qui marche sous Windows sans
privilège ; le `tar` de Windows ne lit pas le xz).

- **La chaîne** : un GCC MinGW-w64 i686 dont `__thread` est émulé (`__emutls_get_address`, TlsAlloc). `xtask` le
  vérifie avant de construire : le GCC 16 de MSYS2, configuré `--enable-tls`, compile une TLS native (`%fs:44`,
  `__tls_index`), que le chargeur d'XP n'alloue pas à une DLL chargée par LoadLibrary ; il est refusé. Vérifié
  avec le GCC 14.3.0 de winlibs (i686, posix, dwarf, msvcrt). C'est la précision que l'ADR-025 laissait à la
  construction (« la chaîne MinGW-w64 i686 ») ; `--toolchain DIR` désigne son répertoire `bin`.
- **Les corrections de Mesa** (`icd::PATCHES`, chacune trouvée exactement le nombre de fois attendu, sinon la
  construction s'arrête) : en-têtes d'XP (`_WIN32_WINNT` et `WINVER` à 0x0501, au lieu de 0x0A00) ; pas de
  `dlopen` ni de `dladdr` sous Windows (une libdl sans `<dlfcn.h>` faisait compiler `dladdr`) ; pas de `dumpbin`
  exigé ; les types récents de `gldrv.h` compilés quel que soit `WINVER` (DrvSetCallbackProcs ne copie que les
  rappels que donne `opengl32`) ; la version de Mako vérifiée sans `distutils`, que Python n'a plus depuis la 3.12
  (« Python (3.x) mako module >= 0.8.0 required » avec tout Mako : trouvé à l'étape 3, avec Python 3.15).
- **Le `PATH` sous Windows** (trouvé à l'étape 3) : Meson prend `win_bison`, sinon le `yacc` de MSYS2, un script
  que seul le `sh` de MSYS2 lance (« /usr/bin/bison: No such file or directory » sinon). L'ordre qui marche : les
  `Scripts` de l'environnement Python de Meson et de Mako, puis `/c/msys64/usr/bin`, puis le reste ;
  `--toolchain` désigne le GCC.
- **Les fonctions récentes de LLVM** (`xtask/icd-src/xpcompat.c`) : GetFinalPathNameByHandleW,
  GetLogicalProcessorInformationEx, Get/SetThreadGroupAffinity, SetFileInformationByHandle, K32EnumProcessModules
  et K32GetProcessMemoryInfo (`psapi` sous XP), SHGetKnownFolderPath. Chacune est définie sous son nom et sous son
  slot d'import, appelle la vraie fonction quand le système l'a, et sinon échoue comme pour une demande non prise en
  charge.
- **LLVM vu de Mesa** : un sous-projet Meson (`subprojects/llvm`, écrit par `xtask` d'après `llvm-config`, comme
  `docs/meson.rst` de Mesa le décrit pour Windows) et pas `llvm-config` lui-même, dont Meson coupe la sortie aux
  espaces (le chemin du dépôt peut en avoir un) ; pour la même raison, `Remarks.dll` et `LTO.dll` de LLVM, inutiles
  à Mesa, ne sont pas construites (leur `.def` passe à l'éditeur de liens sans guillemets).
- **L'édition de liens** : tout en statique (ni `libgcc`, ni `libstdc++`, ni `libwinpthread` à côté), versions
  de sous-système et d'OS 5.1.
- **Les vérifications** (`icd::check`), avant le tampon : version de sous-système au plus 5.1 ; chaque import
  trouvé dans les exports de la DLL du même nom du `system32` épinglé ; pas de modèle de TLS au-delà des marqueurs
  du CRT de MinGW (8 octets au plus) ni de lecture de `fs:[2Ch]` dans le code. La DLL de 50 Mio passe :
  sous-système 5.1, 275 imports trouvés, un modèle de TLS de 4 octets, 0 lecture de `fs:[2Ch]` (construite en
  11 minutes une fois LLVM construit).
- **Essayée sous Mino** (le 2026-11-24, la DLL que `icd-build` a construite et vérifiée ; crochets d'essai non
  commités : `C:\APPS` d'un disque du banc, clés d'`openglcfg.cpl`) : `opengl32` la charge par LoadLibrary, sans
  import de la sonde, et **le triangle s'affiche**.

À faire avant d'en dépendre dans un scénario :
- ~~Le noyau lit une image en un seul bloc~~ : `io::File::image_contents` allouait la DLL (une cinquantaine de Mio)
  d'un tenant dans le tas du noyau, ce qui échouait avec les 256 Mio du banc (STOP, « memory allocation of 52755544
  bytes failed », depuis NtCreateSection) ; l'essai avait pris 1 Gio. **Corrigé** (`claude/image-read`, ADR-024
  précisée) : une section d'image ne lit que ses en-têtes, ses pages viennent du fichier à la faute, et son fichier
  ne s'écrit ni ne s'efface tant qu'elle vit. Vérifié le 2026-11-25 avec les mêmes crochets d'essai, sans
  `memory = 1024` : l'ICD se charge avec 256 Mio (143 Mio libres au démarrage) et le triangle s'affiche.
- ~~Le disque RAM de démarrage ne dépasse pas 64 Mio~~ : **fait** à l'étape 3, l'ICD va sur un disque système
  plus grand (`requires = icd`, comme `app =`).
- ~~Les avis de licence (Mesa, LLVM, zlib)~~, copiés dans `third_party/mesa-icd/licences/` : **fait** à l'étape 3,
  ils vont sur le disque avec la DLL (`WINDOWS\LICENCES`).
- Un hôte Linux demanderait une construction croisée de LLVM (`llvm-config` et `tblgen` de l'hôte) : pas encore,
  `icd-build` s'y arrête en le disant.

## L'ICD annoncé par le pilote d'affichage (étape 2 du spike « ICD XP »)

Le chemin ordinaire de l'`opengl32` épinglé (`icdload.c`, IntGetIcdData), sans la clé `HKCU` d'`openglcfg.cpl` :

- **NtGdiExtEscape** (`sys::gdi::nt_gdi_ext_escape`, comme NtGdiExtEscape de ReactOS) passe l'échappement au
  pilote d'affichage du DC (`win32k::gdi::escape`), qui en répond deux : QUERYESCSUPPORT d'OPENGL_GETINFO (1 si le
  pilote a un ICD), puis OPENGL_GETINFO (OPENGL_GETINFO_DRVNAME) : `Drv_Opengl_Info` (`abi::gdi::escape`, 532
  octets : deux ULONG et 261 WCHAR), soit `Mesa`, Version 2, DriverVersion 1. Tout autre échappement rend 0, comme
  une entrée trop courte ou une sortie trop petite. -1 sans DC, pour une taille négative ou un DC qui n'est pas au
  processus. Écart : ReactOS recopie toute la sortie (remise à zéro), Mino les seuls octets écrits.
- **L'ICD du pilote** : `DisplayDriver::opengl_icd` (`win32k::display`), par défaut `OpenglIcd::MESA` — llvmpipe
  rend en logiciel, sur toute surface : `gopfb` et `bochs-dispi` l'annoncent tous deux.
- **`tools/mkhive/mino.inf`** écrit `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\OpenGLDrivers\Mesa` :
  `Dll` = `mesaicd.dll`, `Version` 2, `DriverVersion` 1, `Flags` 1 (seulement tracé). `opengl32` refuse l'ICD si
  `Version` ou `DriverVersion` diffèrent de ce que dit le pilote (« Version mismatch between registry ») ; la
  `DriverVersion` va aussi à DrvValidateVersion de l'ICD.
- **Vérifié** (scénario `d3d9-spike`) : la sonde lit elle-même les deux échappements (1 ; `Mesa`, 2, 1 ;
  OPENGL_CMD : 0), puis `opengl32` va jusqu'à LoadLibrary de `mesaicd.dll`, absente du disque : « Could not load
  the ICD DLL: mesaicd.dll. », et il garde son rendu logiciel. Avec `Version` 3 dans `mino.inf`, le scénario
  échoue (« Version mismatch between registry (3) and display driver (2) », vérifié).

## Le triangle (étape 3 du spike « ICD XP »)

L'ICD va sur le disque d'un scénario, et la sonde de `d3d9-spike` va jusqu'au triangle (scénario `d3d9-triangle`,
le 2026-12-06).

- **`requires = icd`** (`xtask/src/scenario.rs`, avec `requires = userland`) : `icd::disk_files` donne la DLL que
  `icd-build` a vérifiée, si son tampon est encore l'empreinte de ses octets, et les trois avis de licence ; sinon
  le scénario est sauté (« needs the Mesa ICD »). `icd_disk` (`xtask/src/main.rs`) écrit un disque système `C:` à
  part par `tools/mkfat` : les fichiers du disque RAM, `WINDOWS\SYSTEM32\MESAICD.DLL`, `WINDOWS\LICENCES\MESA.TXT`,
  `LLVM.TXT`, `ZLIB.TXT`, et 32 Mio libres. `requires = icd` refuse `app =` et tout autre `disk` : il apporte le sien.
- **Avant** : le même scénario avec un disque système sans la DLL échoue sur « Could not load the ICD DLL:
  mesaicd.dll. » ; `opengl32` garde son rendu logiciel, la sonde voit 36 formats, tous génériques.
- **Avec l'ICD** : 132 formats de pixel, dont 36 génériques (les 96 autres sont ceux de l'ICD, sans
  PFD_GENERIC_FORMAT ; le premier a les drapeaux 0x8024, PFD_DRAW_TO_WINDOW, PFD_SUPPORT_OPENGL,
  PFD_SUPPORT_COMPOSITION) ; wined3d garde ceux de l'ICD et lit GL_RENDERER « llvmpipe (LLVM 11.1.0, 128 bits) » ;
  faute de fabricant connu, il annonce sa carte par défaut (« NVIDIA GeForce 8800 GTX », `nv4_disp.dll`), shaders
  3.0 (0xFFFE0300, 0xFFFF0300) ; CreateDevice(HAL), Clear, DrawPrimitiveUP et Present rendent 0.
- **Le flux de commandes de wined3d** : Clear, DrawPrimitiveUP et Present ne font que mettre leur travail en file ;
  un thread de wined3d le fait plus tard, et le SwapBuffers de l'ICD copie le tampon de llvmpipe (384×256 : la
  zone cliente de 320×240 arrondie à ses tuiles) dans la fenêtre par un seul StretchDIBits sur son DC, que win32k
  découpe à la zone cliente. Une capture prise à la fin de la sonde, juste après Present, montrait encore la
  couleur du bureau (5A7EDC) dans la zone cliente. La sonde émet donc une requête d'événement après Present
  (D3DQUERYTYPE_EVENT, D3DISSUE_END) et attend qu'elle rende S_OK (GetData, D3DGETDATA_FLUSH) : le StretchDIBits
  vient avant, et la trame est à l'écran après 1,9 à 2,6 s sous QEMU (une trace d'essai, non commitée, des services de
  win32k de la sonde).
- **Vérifié** : la capture montre le triangle rouge, pointe en haut, sur le bleu de la fenêtre ; quatre pixels :
  deux rouges près de la base, un bleu à côté de la pointe (pas retourné), un bleu dans le coin de la zone cliente.
  AMD et Intel.

## Le débit à 800×600 (scénario `d3d9-fps`)

Mesuré le 2026-12-06 pour le second critère du M8 (20 images par seconde en 800×600 sous QEMU). La sonde
`tests/native/d3d2.c` (`D3D2.EXE`, commande initiale à la place de `winlogon`) ouvre une fenêtre dont la zone cliente
fait 800×600 (AdjustWindowRectEx) et un device fenêtré de cette taille (D24S8, PRESENTATION_INTERVAL_IMMEDIATE,
sommets traités en logiciel). Elle prend quatre mesures, chacune une trame d'échauffement puis des trames jusqu'à 8 s
(4 s pour StretchDIBits ; 3 au moins, 120 au plus), chaque trame attendue par une requête d'événement, 120 s du
compte de ticks au plus (au-delà, la sonde échoue ; davantage en temps réel quand le compte de ticks retarde, voir
« Vu en chemin ») :

- **StretchDIBits** d'une DIB de 800×600 à 32 bits sur la fenêtre, 1:1 : la copie que fait le SwapBuffers de l'ICD,
  win32k seul ;
- **des trames vides** : Clear de la cible et de la profondeur, Present ;
- **la scène sans Present** : Clear, un quad qui couvre la fenêtre, puis une grille de 40×30 cases (2 400 triangles,
  DrawPrimitiveUP de sommets XYZRHW et DIFFUSE) en damier rouge et vert ;
- **la scène** avec Present : la trame d'un jeu, en très simple.

Elle mesure par le compteur de performance (QueryPerformanceCounter) et rend aussi le temps passé dans les appels de
Direct3D (le thread de la sonde) et dans l'attente de la requête (le thread de wined3d et llvmpipe), avec les tours
de la boucle d'attente par trame. Avant le device, elle imprime ce que coûte un appel à QueryPerformanceCounter, à
GetTickCount et à Sleep(0). Une trame dont l'attente tourne plus de 500 fois la fait échouer : Sleep(0) ne
laisserait plus le processeur au thread de wined3d (voir « Vu en chemin »).

Sur cet hôte (Core i7-1355U, 10 cœurs, QEMU 11.1 ; Mino est monoprocesseur), en images par seconde :

| Mesure | TCG (par défaut) | WHPX (`--accel whpx`) |
|---|---|---|
| StretchDIBits 800×600 | 116 à 182 ms | 4,5 à 13 ms |
| Trames vides | 2,4 à 4,7 | 59 à 80 |
| La scène sans Present | 0,6 à 1,5 | 59 à 78 |
| La scène | 0,5 à 1,3 | 27 à 35 |

- **`--accel ACCEL`** (ou `QEMU_ACCEL`) donne à QEMU son accélérateur (`-accel`) : `whpx` sous Windows, `kvm` sous
  Linux. Sans lui, QEMU émule le processeur (TCG), comme avant. Les mesures varient avec la charge de l'hôte : du
  simple au double sous TCG ; avec WHPX, le run le plus lent (372 s au lieu de 105) donne la scène à 26,7.
- **Sous TCG**, le critère est hors de portée : environ une image par seconde. Le code de llvmpipe, compilé à la volée
  par LLVM, est émulé avec le reste : StretchDIBits va 9 à 40 fois moins vite qu'avec WHPX, la scène 20 à 70 fois.
- **Avec WHPX**, la scène simple dépasse 20 images par seconde : 29 à 38 ms par trame, dont 6 à 8 ms dans les appels
  de Direct3D, le reste en attente. Present ajoute 13 à 25 ms à la scène, autant ou plus qu'une trame vide entière (12
  à 17 ms, Clear et Present) ; le StretchDIBits de 800×600 en coûte 4,5 à 13 seul. Le reste n'est pas encore mesuré à part : la
  fin de trame de llvmpipe, la copie de son tampon arrondi à ses tuiles.
- **Ce qui limite** :
  - Mino est monoprocesseur (le SMP est au M10) : llvmpipe n'y crée pas de threads de rastérisation
    (`num_threads` vaut 0 sur un seul processeur, `lp_screen.c`) et rastérise dans le thread de wined3d, qui
    partage le processeur avec celui du jeu ; le critère parle de 4 cœurs de l'hôte ;
  - la scène n'est pas celle d'un jeu (ni textures, ni shaders, ni sommets dans un tampon) ;
  - le critère ne dit pas l'accélérateur de QEMU : c'est au mainteneur de le préciser.
- **Le StretchDIBits de win32k** (`sys::gdi::nt_gdi_stretch_dibits_internal`, `gdi::dibits::stretch_dibits`) copie
  toute la DIB du processus dans un tampon mis à zéro, la décode en couleurs (`Dib::decode`), puis traite chaque pixel :
  `source_of` (une division), `Dib::pixel`, `layout.pixel`, `set_pixel`. Le cas de l'ICD (1:1, 32 bits vers une
  surface de 32 bits) pourrait copier des lignes. C'est la première optimisation : la feuille de route la nomme
  (« Optimisation du moteur DIB et de `StretchDIBits` »).

## Vu en chemin

- NtGdiGetDeviceGammaRamp (0x10ab) n'a pas de handler : wined3d le demande à la création du device et s'en passe.
- Avec l'ICD, wined3d écrit « PolygonOffset scale factor detection failed, using fallback value 2^23 » à la
  création du device : sans effet sur le triangle.
- NtGdiExtEscape (0x108e) n'avait pas de handler : `opengl32` demande QUERYESCSUPPORT pour OPENGL_GETINFO et, sans
  réponse, prend son rendu logiciel. Fait à l'étape 2 (ci-dessus).
- Un crochet de type 4 (WH_CALLWNDPROC) est posé par la pile sans être encore appelé par win32k.
- **Le compte de ticks retarde** quand le système calcule, selon l'hôte. Pendant les mesures de `d3d9-fps`, dans la
  plupart des runs sous TCG, GetTickCount avance de 64 à 65 % de ce qu'avance le compteur de performance (2 730 ms
  contre 4 191, 5 280 contre 8 173) ; dans le dernier, les deux sont d'accord à 1 % près (4 030 contre 4 073). Avec
  WHPX, ils sont d'accord, sauf dans le run où l'hôte était chargé : 81 % (1 140 ms contre 1 404, 3 650 contre
  4 499). C'est le compteur de performance (le TSC) qui suit l'heure de l'hôte : chaque ligne de la
  sonde horodatée par l'hôte (une aide temporaire, jamais commitée, qui relit le journal tous les dixièmes de
  seconde), trois intervalles entre deux lignes durent 10,30, 11,60 et 11,29 s d'hôte, et 10 334, 11 601 et
  11 340 ms du compteur : chacun à 0,5 % près. Le temps d'interruption (`hal::timer::tick`) avance
  d'un intervalle par interruption de l'horloge ; il en manque donc environ un tiers, des interruptions de l'APIC
  perdues ou fusionnées. GetTickCount, le temps système et les attentes à échéance (Sleep, minuteries) en
  dépendent. **À diagnostiquer** : où se perdent ces interruptions (l'hôte, ou le système qui les masque trop
  longtemps), et si le temps d'interruption doit suivre le TSC.
- ~~**Une boucle d'attente qui lit le compteur de performance à chaque tour** divise le débit par cinq avec WHPX~~ :
  **faux**, mesuré le 2026-12-07 (`claude/qpc-polling`). Les deux chiffres (la scène à 5,7 images par seconde avec
  QueryPerformanceCounter, 26,7 avec GetTickCount) venaient de deux runs. Dans un même run avec WHPX, des mesures
  temporaires (jamais commitées) ont alterné quatre boucles d'attente de la scène, en trois tours :
  - telle quelle : 11,4, 12,6 et 12,8 images par seconde ;
  - avec un QueryPerformanceCounter à chaque tour, comme l'échéance d'alors : 11,4, 12,3 et 12,8 ;
  - avec un GetThreadPriority, un autre appel système qui ne fait presque rien : 12,2, 11,2 et 13,0 ;
  - avec QueryPerformanceCounter, sans la file de messages : 12,9, 12,6 et 12,7.

  Chaque fois, quatre tours de la boucle par trame. Avec WHPX, un appel à QueryPerformanceCounter coûte 0,5 à
  2,2 µs selon les runs (GetThreadPriority 1,8 à 2,1 µs, GetTickCount 2 à 14 ns, Sleep(0) sans autre thread prêt
  0,5 à 2,6 µs) ; sous TCG, 5,3 µs (GetTickCount 55 ns, Sleep(0) 6 µs). Ce n'est rien sur une trame de 80 ms.
  Sleep(0) laisse le processeur au thread de wined3d (`ke::sched::Scheduler::yield_to_equal`, un thread prêt de
  même priorité), qui fait aussi le travail de llvmpipe : un tour dure environ un quantum de ce thread (deux ticks de
  10 ms). Une trame fait en moyenne 0,8 à 11 tours avec WHPX, jusqu'à 56 sous TCG (des trames de 1,8 s). Sans ce don (une
  mutation du noyau où Sleep(0) ne cède rien), la boucle tourne jusqu'à la fin de son propre quantum : 5 805 tours
  par trame vide avec WHPX.

  Le débit d'un même code varie pourtant d'un run à l'autre, et parfois dans un même run : la boucle sans la file de
  messages a donné 3,5 puis 11,4 images par seconde dans un premier run (11 puis 4 tours par trame), sur un portable
  sur batterie qui faisait tourner les QEMU d'autres sessions. Dans le run d'alors avec QueryPerformanceCounter,
  StretchDIBits allait vite (8,8 ms), mais toutes les mesures de Direct3D étaient lentes. **À voir** sur un hôte
  calme : si ces chutes viennent de l'hôte, qui prive le processeur virtuel de temps. La sonde compte désormais les
  tours de son attente, imprime le coût d'un appel, et échoue si une trame tourne plus de 500 fois.

## Le scénario

`d3d9-spike` est un plancher : la sonde démarre, lit l'ICD annoncé par le pilote (NtGdiExtEscape), `opengl32`
trouve sa clé et tente de charger `mesaicd.dll`, absente ; la sonde voit les 36 formats génériques, et wined3d lit le
renderer de Mesa ;
il vérifie ce que win32k dit des formats de pixel (aucun décrit, posé ni échangé ; un DC en mémoire et un handle
faux) et interdit les deux échecs corrigés, les six services sans handler et les refus d'`opengl32` (clé
absente, versions différentes, échappement promis sans réponse). Retirer WindowFromDC le fait échouer
(vérifié). Il reste le plancher sans l'ICD : `opengl32` y garde son rendu logiciel.

`d3d9-triangle` (`requires = icd`) lance la même sonde avec l'ICD sur le disque : il attend l'ICD annoncé,
llvmpipe comme renderer, chaque appel de la sonde à 0 jusqu'à la trame présentée, et interdit « Could not load
the ICD DLL », un refus de version et un STOP ; puis quatre pixels de la capture (`screen`).

`d3d9-fps` (`requires = icd`) lance `D3D2.EXE` : il attend la zone cliente de 800×600 en (4, 24), la fin de chacune
des quatre mesures et la réussite, interdit « [fps] FAIL » et un STOP, puis vérifie quatre cases du damier de la
dernière trame (deux rouges, deux vertes, aux deux coins opposés de la zone cliente). Il ne fixe aucun plancher au
débit, qui dépend de l'hôte et de l'accélérateur : on lit les mesures dans son journal série
(`cargo xtask test --boot --scenario d3d9-fps [--accel whpx]`). Le StretchDIBits de win32k arrêté à la ligne 400
le fait échouer sur ses deux cases du bas, restées de la couleur du bureau (vérifié) ; `d3d9-triangle` (320×240) ne
le voit pas.
