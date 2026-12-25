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
Mesa 21.3.9 depuis le 2026-12-11 (ADR-027, le premier llvmpipe qui filtre de façon anisotrope : voir
[plus bas](#mesa-2139--le-filtrage-anisotrope-de-llvmpipe-adr-027) ; avant, Mesa 20.3.5, la dernière version qui
avait les variables de condition d'XP), LLVM 11.1.0 (bibliothèques X86 et `llvm-config` seulement : ses outils appellent des fonctions plus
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
  (« Python (3.x) mako module >= 0.8.0 required » avec tout Mako : trouvé à l'étape 3, avec Python 3.15). Depuis
  Mesa 21.3.9 : les variables de condition d'XP remises dans les threads C11 de Mesa, et `qsort_s` (que le
  `msvcrt.dll` d'XP n'exporte pas) plus cherché ; l'ICD est son pilote WGL, `libgallium_wgl.dll`.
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
  11 minutes une fois LLVM construit). Celle de Mesa 21.3.9 (52 Mio) aussi : 284 imports trouvés, un modèle de TLS
  de 4 octets.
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
  `icd-build` a vérifiée, si son tampon est encore l'empreinte de ses octets, et ses avis de licence ; sinon
  le scénario est sauté (« needs the Mesa ICD »). `icd_disk` (`xtask/src/main.rs`) écrit un disque système `C:` à
  part par `tools/mkfat` : les fichiers du disque RAM, `WINDOWS\SYSTEM32\MESAICD.DLL`, `WINDOWS\LICENCES\MESA.TXT`,
  `LLVM.TXT`, `ZLIB.TXT` (et `SVGA.TXT` depuis que l'ICD a
  [un second pilote](m8-carte-3d.md#licd--svga-si-la-carte-dessine-llvmpipe-sinon)), et 32 Mio libres. `requires = icd` refuse `app =` et tout autre `disk` : il apporte le sien.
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
compte de ticks au plus (au-delà, la sonde échoue) :

- **StretchDIBits** d'une DIB de 800×600 à 32 bits sur la fenêtre, 1:1 : la copie que fait le SwapBuffers de l'ICD,
  win32k seul ;
- **des trames vides** : Clear de la cible et de la profondeur, Present ;
- **la scène sans Present** : Clear, un quad qui couvre la fenêtre, puis une grille de 40×30 cases (2 400 triangles,
  DrawPrimitiveUP de sommets XYZRHW et DIFFUSE) en damier rouge et vert ;
- **la scène** avec Present : la trame d'un jeu, en très simple.

Elle mesure par le compteur de performance (QueryPerformanceCounter) et rend aussi le temps passé dans les appels de
Direct3D (le thread de la sonde) et dans l'attente de la requête (le thread de wined3d et llvmpipe), avec les tours
de la boucle d'attente par trame. Avant le device, elle imprime ce que coûte un appel à QueryPerformanceCounter, à
GetTickCount et à Sleep(0). À un processeur et par llvmpipe, une trame dont l'attente tourne plus de 500 fois la fait
échouer : Sleep(0) ne laisserait plus le processeur au thread de wined3d (voir « Vu en chemin »). Par la carte 3D de
VirtualBox, ou à plusieurs processeurs, personne n'attend ce processeur, et la boucle tourne librement. La sonde dit
aussi quel pilote dessine (le nom de l'adaptateur) et la plus longue trame de chaque mesure
([les deux pilotes comparés](m8-carte-3d.md#wined3d-par-la-carte)).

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
- **`--host-cores performance`** (ou `efficiency`) tient QEMU sur une classe de cœurs de l'hôte, sous Windows
  (`xtask/src/host_cores.rs` : la classe d'efficacité de chaque cœur, lue par GetLogicalProcessorInformationEx ;
  l'affinité posée sur le processus de QEMU juste après son démarrage, relue, et dite dans la sortie de `xtask`).
  Sur un hôte aux deux sortes de cœurs, une mesure sans elle a le temps des uns ou des autres
  ([`m8-smp.md`](m8-smp.md#étape-7--les-mesures-à-quatre-processeurs) : Quake de 2,5 à 5,4 images par seconde).
  Un hôte dont les cœurs sont tous d'une classe la refuse, et un QEMU qui n'a pas pu être tenu est arrêté.
- **Sous TCG**, le critère est hors de portée : environ une image par seconde. Le code de llvmpipe, compilé à la volée
  par LLVM, est émulé avec le reste : StretchDIBits va 9 à 40 fois moins vite qu'avec WHPX, la scène 20 à 70 fois.
- **Avec WHPX**, la scène simple dépasse 20 images par seconde : 29 à 38 ms par trame, dont 6 à 8 ms dans les appels
  de Direct3D, le reste en attente. Present ajoute 13 à 25 ms à la scène, autant ou plus qu'une trame vide entière (12
  à 17 ms, Clear et Present) ; le StretchDIBits de 800×600 en coûte 4,5 à 13 seul. Le reste n'est pas encore mesuré à part : la
  fin de trame de llvmpipe, la copie de son tampon arrondi à ses tuiles.
- **Ce qui limite** :
  - le 2026-12-06, Mino était monoprocesseur : llvmpipe n'y crée pas de threads de rastérisation
    (`num_threads` vaut 0 sur un seul processeur, `lp_screen.c`) et rastérise dans le thread de wined3d, qui
    partage le processeur avec celui du jeu. Le SMP est fait depuis, au M8 (ADR-029). À quatre processeurs,
    llvmpipe a ses quatre threads, mais ce sont des threads GUI : le `DllMain` de l'ICD pose un crochet sur chaque
    thread, et Mino garde les threads GUI sur le processeur de démarrage. La scène y fait 39,6 à 40,5 images par
    seconde, contre 44 à 51 à un seul processeur ([`m8-smp.md`](m8-smp.md#étape-7--les-mesures-à-quatre-processeurs)) ;
  - la scène n'est pas celle d'un jeu (ni textures, ni shaders, ni sommets dans un tampon) ;
  - l'accélérateur de QEMU : le mainteneur l'a précisé le 2026-12-10, le critère se mesure avec WHPX ou KVM. KVM
    n'est pas encore mesuré : `icd-build` ne tourne que sous Windows (`xtask/src/icd.rs`), et sans l'ICD les
    scénarios `requires = icd` sont sautés.
- **Le StretchDIBits de win32k** (`sys::gdi::nt_gdi_stretch_dibits_internal`, `gdi::dibits::stretch_dibits`) copiait
  toute la DIB du processus dans un tampon mis à zéro, la décodait en couleurs (`Dib::decode`), puis traitait chaque
  pixel : `source_of` (une division), `Dib::pixel`, `layout.pixel`, `set_pixel`. Le cas de l'ICD copie désormais des
  lignes : la section suivante.

### Le chemin direct de StretchDIBits

Le premier pas de « Optimisation du moteur DIB et de `StretchDIBits` » (2026-12-07). Le SwapBuffers de l'ICD peint
chaque trame par StretchDIBits : une DIB de 32 bits, BI_RGB, descendante, 1:1, SRCCOPY (`gdi_sw_display` de Mesa
20.3.5). win32k la peint maintenant par lignes :

- une DIB de 32 bits sans compression (ou avec les masques de BI_RGB) reste telle que le processus l'a donnée
  (`Dib::from_bits`) : ni couleurs décodées, ni tableau d'alpha ;
- peinte 1:1 sur une surface qui n'est pas monochrome, chaque ligne de chaque rectangle de découpage prend une suite
  de mots de la ligne de la source (`gdi::dibits::paint_direct`, `Bitmap::copy_bgra_row`, EngCopyBits) : l'octet
  alpha gardé sur un bitmap de 32 bits, à zéro ailleurs ; le rouge et le bleu échangés sur un écran RGBX ;
- le reste (une DIB étirée, d'une autre profondeur, un bitmap monochrome) passe par le cas général, pixel par pixel
  (`paint_stretched`).

Les pixels sont ceux du cas général. Les tests hôte peignent par les deux chemins des DIB montantes et descendantes,
avec ou sans les masques de BI_RGB, découpées en plusieurs rectangles, à cheval sur les bords de la surface et de la
DIB, sur des surfaces Bgrx, Rgbx et montantes, puis comparent chaque pixel. Douze mutations du chemin direct sont
prises (décalages, bornes, alpha, ordre des octets, lignes montantes, cas refusés). `Dib::alpha` rend 0 hors de la
DIB : une DIB décodée rendait celui de la ligne suivante pour un x au-delà de sa largeur (aucun appelant ne le
demandait).

Mesuré par paires, l'ancien noyau (`af27f941`) et le nouveau l'un après l'autre, le 2026-12-07. L'hôte a changé
pendant les mesures : sur batterie avec jusqu'à trois QEMU d'autres sessions, puis, pour la paire 4 sous TCG, sur
secteur et seul. Deux runs du même noyau diffèrent alors du simple au triple. StretchDIBits en millisecondes par
appel, le reste en images par seconde, avant → après :

| Paire | QEMU | StretchDIBits 800×600 | Trames vides | La scène sans Present | La scène |
|---|---|---|---|---|---|
| 1 | TCG | 575 → 48 | 1,0 → 2,8 | 0,32 → 0,53 | 0,24 → 0,37 |
| 2 | TCG | 183 → 44 | 2,6 → 3,0 | 0,82 → 0,64 | 0,56 → 0,60 |
| 3 | TCG | 345 → 211 | 1,3 → 3,0 | 0,48 → 0,69 | 0,35 → 0,59 |
| 4 | TCG | 77 → 50 | 2,1 → 4,2 | 0,75 → 1,9 | 0,62 → 1,5 |
| 1 | WHPX | 12,6 → 4,0 | 48 → 111 | 70 → 50 | 24 → 39 |
| 2 | WHPX | 6,9 → 2,8 | 92 → 150 | 74 → 68 | 32 → 32 |
| 3 | WHPX | 11,3 → 2,7 | 35 → 61 | 33 → 47 | 17 → 23 |
| 4 | WHPX | 9,4 → 3,7 | 93 → 102 | 71 → 30 | 58 → 15 |

- **StretchDIBits** va plus vite dans chaque paire : 2,5 à 4,5 fois avec WHPX (6,9 à 12,6 ms avant, 2,7 à 4,0
  après) ; 1,5 à 4 fois sous TCG dans les paires 2 à 4 (77 à 345 ms avant, 44 à 211 après). Une demi-heure de tests
  de mutation sépare les deux runs de la paire 1, le premier avec trois QEMU sur l'hôte : son facteur 12 ne compte
  pas.
- **Les trames vides** (Clear et Present) aussi : 35 à 93 images par seconde avant, 61 à 150 après, avec WHPX.
- **La scène** : les quelques millisecondes gagnées par trame se perdent dans la dispersion. La scène sans Present,
  qui n'appelle pas StretchDIBits, varie autant d'un run à l'autre, quel que soit le noyau : de 30 à 74 images par
  seconde avec WHPX, de 0,32 à 1,9 sous TCG. Avec Present, de 15 à 58 avec WHPX. Le constat d'avant tient : le critère
  est hors de portée sous TCG, et la scène dépasse 20 images par seconde avec WHPX dans la plupart des runs.
- **Ce qui reste** du StretchDIBits direct n'est pas mesuré à part : environ 3 ms avec WHPX, mais encore 44 à 50 ms
  sous TCG sur un hôte calme (la paire 4). Il reste le tampon du noyau mis à zéro, la DIB copiée du processus, puis
  ses lignes écrites dans la mémoire vidéo (1,9 Mo chaque fois), et le curseur retiré puis remis.
- **Avec l'horloge du TSC** (la PR 227, fusionnée ensuite : `xtask` sort QEMU du bridage des minuteries), un run de
  chaque : StretchDIBits à 26,5 ms sous TCG et 3,4 avec WHPX, la scène à 0,74 et 38,8 images par seconde, le compte
  de ticks d'accord avec le compteur de performance.

## Le jeu de référence du second critère (choisi le 2026-12-10)

Le second critère du M8 demandait un jeu D3D9 libre de référence. Choisi le 2026-12-10 : **Quake, avec les données
de LibreQuake et le moteur Mark V**, d'abord dans sa version Direct3D 9. Essayée sous Mino le même jour (scénario
`quake-timedemo`, [plus bas](#lessai-sous-mino-scénario-quake-timedemo)), cette version s'arrête avant son
`timedemo`, au compilateur HLSL de la pile épinglée.

Le mainteneur a tranché le même jour pour **la version Direct3D 8 de Mark V**, et le critère accepte désormais un jeu
Direct3D 8 : `d3d8` passe par le même wined3d et le même llvmpipe que `d3d9`, et c'est le chemin de *Ghost Recon*
([`ghost-recon.md`](ghost-recon.md)). Essayée le même jour, elle crée son device Direct3D 8, puis s'arrête elle aussi
avant son `timedemo`, sur un débordement de pile : le llvmpipe épinglé n'a pas de filtrage anisotrope
([plus bas](#la-version-direct3d-8--le-filtrage-anisotrope-de-llvmpipe)).

**Ce que le jeu devait avoir.**
- Être libre, moteur et données : rien à acheter, des archives épinglées par `xtask` avec leur SHA-256, comme les
  applications du M7.
- Un rendu Direct3D 9 sous Windows (ou Direct3D 8, depuis la décision du 2026-12-10), en 32 bits, dans une version
  qui tourne sous XP.
- Assez léger pour llvmpipe sur un seul processeur, à 800×600.
- Une mesure intégrée que le banc lit : le `timedemo` de Quake imprime à la console les trames, les secondes et les
  images par seconde d'une démo, et `-condebug` écrit la console dans `qconsole.log` (Mark V l'écrit dans
  `id1\qconsole.log`, vu sous Mino).

**Le choix.**
- **Le moteur** : Mark V, dérivé de FitzQuake, sous GPL comme le moteur de Quake. Sa version Direct3D 9 passe par
  le wrapper de MH, qui traduit ses appels OpenGL en Direct3D 9 : à fonctions fixes pour les pixels, mais avec un
  vertex shader en HLSL (`MainVS`, profil `vs_2_0` : les matrices de projection, de vue et de texture, et le
  décalage d'un demi-texel), compilé à la création du device par `D3DCompile`. Sur Quaddicted (`files/engines/`), la
  dernière version Windows avec Direct3D 9 est `1028_mark_v_beta_dx9_opengl_dx8.zip` (2017-01-13, 2,1 Mio). Sa
  version Direct3D 8 (`dx8_mark_v.exe`, dans la même archive) passe par le wrapper de MH pour Direct3D 8, sans HLSL.
- **Les données** : LibreQuake (v0.09-beta), un remplacement libre des données de Quake : l'art sous licence BSD, le
  QuakeC sous GPL. Avec le code de Quake, son README annonce un jeu entièrement libre.

**Écartés.**
- **DirectQ 1.9.0** (MH, 2012 ; Windows 2000 et XP selon le readme de sa 1.8.4) : Direct3D 9 natif, mais ses
  versions d'après la 1.8.666b demandent une carte à shaders (une Radeon 9500 ou mieux, dit ce readme). C'est le
  second choix ; il bute sur le même compilateur ([plus bas](#lessai-sous-mino-scénario-quake-timedemo)).
- **Le Quake partagiciel** (`pak0.pak` de la 1.06, avec ses démos `demo1` à `demo3`) : la mesure de Quake depuis 1996,
  mais ses données ne sont pas libres. C'est le repli de la mesure si LibreQuake n'a pas de démo que Mark V lise.
- **Les jeux 2D par SDL2** : Direct3D 9 n'y affiche qu'une image calculée par le processeur ; ce n'est pas la charge
  d'un jeu 3D.
- **Les jeux libres d'Ogre ou d'Irrlicht** : lourds pour llvmpipe sur un processeur, ou en OpenGL sous XP (Ogre 2).

**Vérifié dans les archives** (2026-12-10).
- La licence de Mark V : `gnu.txt` de son archive, la GPL v2. Celles de LibreQuake : `id1/docs` de la sienne (BSD
  pour l'art, GPL pour le QuakeC, Freedoom pour une partie des textures), copiées sur le disque avec le jeu.
- `dx9_mark_v.exe` (build 1028, 2017-01-13) importe `d3d9.dll` et des DLL qu'XP a (KERNEL32, USER32, GDI32,
  COMDLG32, SHELL32, ole32, WINMM, WS2_32, SHLWAPI). Il charge par leur nom `d3dx9_NN.dll`, de 99 à 24 (il en prend
  D3DXLoadSurfaceFromMemory et D3DXSaveSurfaceToFileA), et `d3dcompiler_NN.dll`, de 99 à 33 (D3DCompile). La pile
  épinglée a `d3dx9_24` à `d3dx9_43` (WineStaging-6.0-rc5) et `d3dcompiler_43` (WineStaging-4.18).
- `dx8_mark_v.exe` (build 1028, 2017-01-13) importe `d3d8.dll`, les mêmes DLL d'XP et ADVAPI32. Ses chaînes ne
  nomment ni `d3dx`, ni `d3dcompiler`, ni D3DCompile.
- Les cartes de LibreQuake sont en BSP 29, le format de Quake. Ses trois démos (`demo1` à `demo3`, dans `pak0.pak`)
  sont au protocole 15, celui de Quake : `demo1` joue `maps/lq_e0m1.bsp` (« Baseless Base Banter », 4 533 blocs, dans
  `pak1.pak`). Mark V ne les a pas encore lues sous Mino : il s'arrête avant.

**Épinglé** : `cargo xtask fetch-game` (`xtask/src/game.rs`) télécharge les deux archives, vérifie leur taille puis
leur SHA-256, et déballe dans `third_party/game/quake` ce qui va sur le disque : `dx8_mark_v.exe` (`dx9_mark_v.exe`
avant la décision du 2026-12-10) et `gnu.txt` de Mark V, `id1/pak0.pak`, `id1/pak1.pak` et les licences de
LibreQuake. `requires = game` (avec `requires = icd`) met
cet arbre dans `C:\QUAKE` du disque de l'ICD.

| Archive | Taille | SHA-256 |
|---|---:|---|
| `1028_mark_v_beta_dx9_opengl_dx8.zip` (Quaddicted, `files/engines/`) | 2 269 962 | `4f7b26345bb30b1e66bd8f222e0fa9c6c0ef77c55e4ec8707a70a3afa5f57fae` |
| `lite.zip` de LibreQuake v0.09-beta (GitHub, `lavenderdotpet/LibreQuake`) | 55 987 573 | `428e736b2f01d953e09a08c60bee975bdc4a0ac2219e97fa095c8af41754da83` |

### L'essai sous Mino (scénario `quake-timedemo`)

Le 2026-12-10, avec WHPX, sur secteur. `QUAKE1.EXE` (`tests/native/quake1.c`) prend la place de `winlogon` et
lance la version Direct3D 8 (au premier essai, la version Direct3D 9, `dx9_mark_v.exe`, avec les mêmes options) :

```
C:\QUAKE\dx8_mark_v.exe -basedir C:\QUAKE -condebug -window -width 800 -height 600 -nosound -nocdaudio -nojoy
    +timedemo demo1
```

Il relaie au port série chaque ligne nouvelle de `qconsole.log`, et imprime chaque fenêtre du moteur, avec le texte
d'une boîte de dialogue. Il finit sur « [quake] BLOCKED » quand le moteur s'arrête avant son `timedemo` : une boîte
d'erreur (Sys_Error), ou une exception dont il meurt (un code NTSTATUS d'erreur).

**Le premier essai : APPDATA.** Le moteur meurt avant d'écrire sa console, sur une violation d'accès
(c0000005 en `dx9_mark_v.exe+0x91130`, EAX = 0) : sa fonction en 0x48f110 copie `getenv("APPDATA")` par `strlcpy`
sans voir qu'il est NULL. `winlogon` donne APPDATA aux programmes d'une session (CreateUserEnvironment,
`base/system/winlogon/environment.c` de ReactOS), et le lanceur, qui le remplace, n'a pas de session : il donne
donc APPDATA au moteur (`C:\QUAKE\Application Data`). C'est un écart du banc, pas un défaut de Mino. La version
Direct3D 8 a la même copie, en 0x494960.

#### La version Direct3D 9 : le compilateur HLSL (une limite connue de la pile épinglée)

**Le chemin, dans l'ordre** (en secondes depuis le lancement du moteur, sur deux runs) :
- +21 et +23 s : la console (« DirectX 9 Mark V Windows (Build: 1028) »), le cache dans APPDATA.
- +23 et +25 s : pas de réseau (gethostbyname échoue : UDP et UDPv6 désactivés, le moteur continue), puis le tas
  de 256 Mio.
- wined3d s'ouvre sur llvmpipe (« No card selector available for card vendor 0000 (using GL_RENDERER "llvmpipe
  (LLVM 11.1.0, 128 bits)") », « PolygonOffset scale factor detection failed ») ; `d3dx9_43` se charge, après 56
  échecs attendus (les numéros 99 à 44).
- +105 et +131 s : la fenêtre « DirectX 9 Mark V », de zone cliente 800×600.
- Le wrapper crée un device à traitement matériel des sommets (`D3DCREATE_HARDWARE_VERTEXPROCESSING`), charge
  `d3dcompiler_43` (après les mêmes 56 échecs) et compile `MainVS` : « HLSL shader parsing failed. »
  (`dll/directx/wine/d3dcompiler_43/compiler.c:828`). Il relâche le device, en crée un à traitement logiciel des
  sommets (`D3DCREATE_SOFTWARE_VERTEXPROCESSING`), et la compilation échoue encore.
- +135 et +167 s : Sys_Error montre la boîte « Quake Error » : « failed to create Direct3D vertex shader with
  software VP device ».

**Le blocage : le compilateur HLSL de la pile épinglée.** Le `d3dcompiler_43` de ReactOS 0.4.16 est celui de
WineStaging-4.18 (`media/doc/WINESYNC.txt`). Son analyseur (`hlsl.y`) lit le source mais n'écrit pas de bytecode :
`parse_hlsl` rend toujours NULL, et `compile_shader` rend D3DXERR_INVALIDDATA (0x88760b59). Ce code de l'espace
utilisateur ne dépend pas du noyau : rien de Mino ne manque sur ce chemin. Aucun jeu qui compile son HLSL à
l'exécution ne passera ce point avec la pile épinglée.
- **DirectQ**, le second choix, ne passe pas mieux : il importe `d3dx9_43` et crée ses effets par
  `D3DXCreateEffect` depuis leur source. Le `d3dx9` épinglé les compile par `D3DCompile` au profil `fx_2_0`
  (`effect.c`), que `d3dcompiler_43` refuse (« not yet supported » : D3DERR_INVALIDCALL). Pas essayé sous Mino.
- **Les démos du partagiciel**, le repli de la mesure, n'y changent rien : c'est le moteur qui s'arrête.

**Trois suites étaient possibles.** Le mainteneur a pris le 2026-12-10 la version Direct3D 8 de Mark V
(`dx8_mark_v.exe`, dans la même archive : pas de HLSL, le `d3d8` de Wine sur wined3d), et le critère a été reformulé
pour l'accepter. Les deux autres sont écartées pour l'instant :
- Un compilateur HLSL dans la pile : les versions récentes de Wine compilent le HLSL par vkd3d-shader (quelle
  version, et pour quels profils : pas vérifié). Ce serait une DLL hors de ReactOS épinglé, comme l'ICD Mesa : une ADR.
- Un autre jeu Direct3D 9 libre, dont les shaders sont livrés compilés (en bytecode) ou dont le rendu est à
  fonctions fixes.

Tant qu'aucune n'est reprise, un jeu Direct3D 9 qui compile son HLSL à l'exécution s'arrête à ce point sous Mino.

#### La version Direct3D 8 : le filtrage anisotrope de llvmpipe

**Le chemin, dans l'ordre** (en secondes depuis le lancement du moteur, sur cinq runs ; dans quatre, l'hôte faisait
tourner les QEMU d'une autre session) :
- +17 à +26 s (+155 s dans le run le plus chargé) : la console (« DirectX 8 Mark V Windows (Build: 1028) »), le
  cache dans APPDATA, pas de réseau, le tas de 256 Mio, et aussitôt la fenêtre « DirectX 8 Mark V », de zone cliente
  800×600.
- wined3d s'ouvre sur llvmpipe, comme pour Direct3D 9 (« No card selector available for card vendor 0000 (using
  GL_RENDERER "llvmpipe (LLVM 11.1.0, 128 bits)") », « PolygonOffset scale factor detection failed »).
- +93 à +224 s, de 70 à 126 s après la fenêtre : le device Direct3D 8 est créé. Le wrapper imprime ce qu'il
  annonce à Mark V : « GL_VENDOR: NVIDIA GeForce 8800 GTX » et « GL_RENDERER: nv4_disp.dll » (la carte et le pilote
  que wined3d donne faute de reconnaître llvmpipe : `card_fallback_nvidia`), « GL_VERSION: 1.1 », ses extensions,
  dont `GL_EXT_texture_filter_anisotropic`. Cette liste est celle du wrapper, qui émule OpenGL 1.1 sur Direct3D 8, et
  non celle de Mesa : la même avec Mesa 21.3.9 (plus bas), quand Mesa 20.3.5 n'annonce aucun filtrage anisotrope.
  Puis « ?Warning: anisotropic filtering locked by driver. Current driver
  setting is 1.000000 », la gamma refusée (NtGdiGetDeviceGammaRamp sans handler) et « Input initialized ».
- Dans la même seconde : le moteur meurt sur STATUS_STACK_OVERFLOW (c00000fd), une écriture en 0x30fd4, sur la
  dernière page de la pile de son thread principal (1 Mio, de 0x30000 à 0x130000), dans le runtime C (0x4e3bb1).

**Le blocage : une récursion sans fin dans Mark V, sur un maximum d'anisotropie de 0.**
- Une aide temporaire (jamais commitée) a relevé la pile à l'exception : les mêmes trois adresses de retour,
  0x410da6, 0x473d7b et 0x410e44, chacune 9 304 fois. C'est une récursion, pas un gros cadre.
- 0x410cd0 est Cvar_Set : s'il change la chaîne d'une variable, il appelle sa fonction de rappel. 0x410e10 est
  Cvar_SetValue : il écrit la valeur par « %f » (0x497150, qui ôte les zéros de la fin) et appelle Cvar_Set.
  0x473d30 est le rappel de `gl_texture_anisotropy` : il borne la variable entre 1 et le maximum du matériel (en
  0xce1314), et la remet par Cvar_SetValue.
- Ce maximum vient de `glGetFloatv(GL_MAX_TEXTURE_MAX_ANISOTROPY_EXT)` (en 0x4675e3), que le moteur garde sans le
  borner. Relevé à l'exception : 0,0, et la variable vaut « 0 ». Le rappel la met à 0 (au plus le maximum), puis à 1
  (au moins 1), puis à 0 : chaque fois une autre chaîne, donc un nouvel appel, jusqu'au bout de la pile.
- Ce 0 vient de la pile épinglée. Le llvmpipe de Mesa 20.3.5 laisse PIPE_CAP_ANISOTROPIC_FILTER à sa valeur par
  défaut, 0 (`lp_screen.c`, `u_screen.c`) : Mesa n'annonce ni `GL_EXT_texture_filter_anisotropic` ni
  `GL_ARB_texture_filter_anisotropic` (`st_extensions.c`). Sans elles, le wined3d de ReactOS 0.4.16 ne lit pas de
  maximum (`limits.anisotropy` reste à 0, `directx.c`) et donne MaxAnisotropy = 0 au device ; le wrapper de MH le
  rend tel quel à `glGetFloatv`.

Rien de Mino ne manque sur ce chemin : la faute de la dernière page de la pile donne STATUS_STACK_OVERFLOW, comme
sous XP. Rien n'est contourné. **Les suites possibles**, à trancher par le mainteneur :
- Un llvmpipe qui ait le filtrage anisotrope, donc une version plus récente de Mesa (laquelle : pas vérifié) : la
  recette de l'ADR-025 épingle Mesa 20.3.5.
- Un moteur qui borne ce maximum à 1 : une autre version de Mark V ou un autre moteur (pas cherché).

Le mainteneur a pris la première le 2026-12-10 : voir
[Mesa 21.3.9](#mesa-2139--le-filtrage-anisotrope-de-llvmpipe-adr-027).

**Pas encore.**
- Où vont les 80 à 108 s qui séparent le tas de la fenêtre avec Direct3D 9. La console n'en dit rien, et le port
  série n'y montre que l'ouverture de wined3d et les 56 essais de `d3dx9`.
- Avec Direct3D 8, la fenêtre vient tout de suite, et l'attente (70 à 126 s) se place entre elle et la fin de la
  création du device : dans `d3d8`, wined3d ou llvmpipe, ou dans les services qu'ils appellent. À mesurer, par une
  trace d'essai des services du moteur.

## Mesa 21.3.9 : le filtrage anisotrope de llvmpipe (ADR-027)

Le 2026-12-10, le mainteneur a pris « Mesa plus récent » pour le blocage de la version Direct3D 8 de Mark V (plus
haut) : un llvmpipe qui filtre de façon anisotrope, plutôt qu'un moteur corrigé.

**La version.** Les notes de version de Mesa 21.3.0 annoncent « GL_ARB_texture_filter_anisotropic in llvmpipe » (et
l'échantillonnage anisotrope de gallivm) ; celles de 21.0, 21.1 et 21.2 n'en parlent pas pour llvmpipe. Dans
`lp_screen.c` de 21.3, PIPE_CAP_ANISOTROPIC_FILTER rend 1 et PIPE_CAPF_MAX_TEXTURE_ANISOTROPY 16 ; le state tracker
en tire EXT et ARB_texture_filter_anisotropic. Le plus petit pas est donc la série 21.3 ; l'ICD prend sa dernière
publication de corrections, 21.3.9 (2022-06-08). Son archive (16 607 716 octets, SHA-256 `91fe6f20…8b5c`) est
signée par un responsable des publications de Mesa : la signature (`.sig` de `archive.mesa3d.org`) se vérifie avec
la clé de Dylan Baker de `docs/release-maintainers-keys.asc` (sa clé a expiré depuis, la signature reste bonne). Les
notes de 21.3.9 n'ont pas leur somme (« TBD »).

**Ce qui empêchait XP, de 20.3.5 à 21.3.9.** Cherché dans les sources de 21.3.9 (les fonctions de Vista et
d'après, hors des pilotes matériels et de Vulkan) :
- les threads C11 de Mesa (`include/c11/threads_win32.h`) : `cnd_t` y est la CONDITION_VARIABLE de Vista
  (InitializeConditionVariable, SleepConditionVariableCS, WakeConditionVariable, WakeAllConditionVariable), et
  l'émulation pour XP de 20.3.5 a disparu. Sous `_WIN32_WINNT` 0x0501, les en-têtes de MinGW ne déclarent pas ces
  fonctions : rien ne compilerait. `icd::PATCHES` y remet l'émulation de 20.3.5 (l'algorithme de Boost.Interprocess,
  deux sémaphores et une section critique), son attente en millisecondes ;
- `call_once` reste émulé sous XP (InitOnceExecuteOnce seulement à partir de 0x0600) ;
- `src/util/rwlock.h` (verrous SRW) et `src/util/cnd_monotonic.h` : aucun fichier de l'ICD ne les inclut ;
- `util_get_current_cpu` (GetCurrentProcessorNumber) est sous `_WIN32_WINNT >= 0x0600` : rend -1 sous XP.

La construction en a trouvé deux autres (2026-12-11), que `icd::check` arrête avant le disque :
- depuis Mesa 21, le pilote WGL (les fonctions `Drv` d'un ICD) est une DLL à part, `libgallium_wgl.dll`, que
  l'`opengl32.dll` de Mesa (son remplaçant de celui du système) importe : « imports libgallium_wgl.dll, not in the
  pinned system32 ». `icd-build` prend maintenant `targets/wgl/libgallium_wgl.dll`, installé sous le même nom,
  `mesaicd.dll` ;
- Meson trouve `qsort_s` dans la bibliothèque d'import de `msvcrt` de MinGW, qui suit les systèmes suivants :
  « msvcrt.dll does not export qsort_s ». Le `msvcrt.dll` d'XP et celui de ReactOS ne l'ont pas ; une correction de
  `meson.build` ne le cherche plus, et Mesa trie par son repli (`util_tls_qsort_r`, un `thread_local` que GCC 14
  émule).

Les corrections de 20.3.5 s'appliquent telles quelles (les mêmes lignes de `meson.build` et de `gldrv.h`), le wrap
de zlib est le même, et llvmpipe accepte toujours LLVM 3.9 et suivants : LLVM 11.1.0 ne change pas. Une option a
changé de forme : `osmesa` est un booléen (`-Dosmesa=false`).

**Le chemin de la construction.** Le `third_party/mesa-icd` d'un worktree est d'ordinaire une jonction vers celui du
checkout principal. CMake garde le chemin par lequel il a construit LLVM : par un autre worktree, il a régénéré le
build et Ninja l'a refait en entier (1 545 étapes, plus d'une heure ici) ; et une fois ce worktree effacé, CMake
refuserait le cache. `icd-build` résout maintenant le chemin (`icd::real_path`) : LLVM se construit toujours par
celui du checkout principal.

**Le tampon.** Le tampon de `mesaicd.dll` nomme ses octets et les sources épinglées (`icd::stamp_text`) : l'ICD de
20.3.5 d'un checkout ne va plus sur le disque, et les scénarios `requires = icd` sont sautés jusqu'à son
`cargo xtask icd-build`.

**Vérifié** (2026-12-11, `cargo xtask icd-build`) : l'ICD de Mesa 21.3.9 (52 Mio) passe `icd::check` :
sous-système 5.1, 284 imports trouvés dans le `system32` épinglé, un modèle de TLS de 4 octets. Mesa s'est construit
en 51 minutes à basse priorité sur un hôte chargé, LLVM une fois de plus (le chemin, plus haut).

`d3d9-triangle` passe (AMD en 117 s, Intel en 82 s) : `GL_RENDERER` « llvmpipe (LLVM 11.1.0, 128 bits) ».
`d3d9-fps` passe avec WHPX.

**Le débit comparé** (`d3d9-fps` avec WHPX, sur secteur, le 2026-12-11) : trois paires alternées, le même noyau et
le même `xtask` (un worktree de `main`, son `third_party/mesa-icd` pointé sur l'un puis l'autre ICD ; la DLL de 21.3.9
y va avec un tampon de l'ancienne forme, que le `xtask` de `main` lit). L'hôte faisait tourner deux QEMU d'une autre
session. StretchDIBits ne passe pas par Mesa : il sert de témoin de la charge.

| Run | ICD | StretchDIBits (ms) | Trames vides (/s) | Scène sans Present (/s) | Scène (/s) |
|---|---|---|---|---|---|
| 1 | 20.3.5 | 3,69 | 99,3 | 49,2 | 33,1 |
| 1 | 21.3.9 | 6,42 | 50,0 | 32,0 | 9,4 |
| 2 | 20.3.5 | 10,47 | 56,6 | 24,8 | 23,8 |
| 2 | 21.3.9 | 6,47 | 124,4 | 64,3 | 43,6 |
| 3 | 20.3.5 | 3,30 | 117,4 | 58,3 | 41,5 |
| 3 | 21.3.9 | 5,99 | 82,2 | 53,1 | 29,8 |

Le bruit de l'hôte domine : le témoin va de 3,3 à 10,5 ms. Les meilleurs runs se valent (41,5 et 43,6 images par
seconde pour la scène), et la médiane de la scène passe de 33,1 à 29,8 : trois paires si bruitées ne disent ni une
régression ni son absence. Une différence se voit pourtant, à confirmer : ce que Present ajoute à une trame (la scène moins la scène sans Present)
reste de 2 à 10 ms avec 20.3.5, même au run 2 où l'hôte était le plus chargé, et va de 7 à 76 ms avec 21.3.9 (quatre
runs, celui d'avant les paires compris : 41 ms). Une piste, pas vérifiée : le SwapBuffers de Mesa 21 attend la fin de
la trame dans son flush (`stw_st_flush` ajoute `ST_FLUSH_WAIT` à la fin d'une trame, `stw_st.c`), ce que celui de
20.3.5 ne faisait pas. Pas mesuré sur un hôte au repos.

**Mark V.** Avec cet ICD, la version Direct3D 8 de Mark V passe la boucle de l'anisotropie (`quake-timedemo`, avec
WHPX, le 2026-12-11) : l'avertissement « anisotropic filtering locked by driver » ne vient plus (la liste
d'extensions du wrapper, elle, ne change pas), il n'y a plus de débordement de pile, le moteur lit `default.cfg` et commence la démo (« Playing demo from demo1.dem », à
+48 s). wined3d prend une autre carte (« NVIDIA GeForce GTX 470 » au lieu de « GeForce 8800 GTX »). Le `timedemo`
n'a pas fini dans les 30 minutes du scénario, sur un hôte chargé : son plancher (le débordement de pile) ne tient
plus. La suite est mesurée plus bas ([une image par seconde](#quake-sous-mesa-2139--une-image-par-seconde-le-blocage-suivant)).

## Quake sous Mesa 21.3.9 : une image par seconde (le blocage suivant)

Mesuré le 2026-12-11 avec WHPX, sur secteur, un autre QEMU sur l'hôte (Core i7-1355U, QEMU 11.1), Mino
monoprocesseur. Les traces de ces mesures sont temporaires, jamais commitées : `+r_speeds 1` (le temps de chaque
image dans R_RenderView) et `+host_speeds 1` ajoutés à la commande du moteur, qui écrit alors deux lignes par image
dans son journal.

**La démo.** `demo1.dem`, dans le `pak0.pak` épinglé de LibreQuake, a 4 533 blocs de messages, et un `timedemo` en
lit un par image (CL_GetMessage). Elle dure 227 s à 20 images par seconde, 75 minutes à une : c'est pourquoi le
`timedemo` ne finissait pas dans les 30 minutes du scénario. Le moteur ne s'arrête pas : les captures de l'écran
montrent la démo qui avance, une image à la fois.

**Le débit.** Le moteur dessine 470 polygones du monde et 6 649 polygones de modèles par image, pendant les deux
premières minutes de la démo. Sur ces deux minutes :

| `gl_texture_anisotropy` | Images | Durée | Images par seconde | R_RenderView, médiane |
|---|---|---|---|---|
| 2 (le `default.cfg` de LibreQuake ; le moteur a 1 par défaut) | 92 | 94 s | 0,98 | 996 ms |
| 1 | 183 | 99 s | 1,85 | 531 ms |

Un run de chaque, sans répétition. Le filtrage anisotrope de llvmpipe prendrait donc à peu près la moitié d'une
image ; sans lui, le critère reste dix fois plus loin. Le temps d'une image est presque tout dans son dessin
(`host_speeds`, en médiane : 572 ms de « gfx », 5 ms de serveur).

Avec l'horloge d'une milliseconde (la PR 239, ADR-028), six runs à l'anisotropie 2, le 2026-12-12, font de 0,5 à 2,4
images par seconde au début de la démo, selon la charge de l'hôte : l'ordre de grandeur tient.

**Où va le processeur.** 400 relevés des registres du processeur virtuel par le moniteur de QEMU (`info registers`,
environ toutes les 50 ms, pendant 23 s de la démo, l'anisotropie à 1 ; un outil temporaire, jamais commité).
Chaque relevé est attribué par son adresse : les symboles du noyau, la base de chaque DLL, et les symboles du
`libgallium_wgl.dll` non dépouillé que garde la construction de l'ICD. Il est aussi attribué par son thread et son
processus, d'après la base de FS (le TEB, que le descripteur suit à chaque commutation) et CR3.

| Où | Part |
|---|---|
| Le thread de wined3d, où llvmpipe dessine | 83 % |
| — le code compilé à la volée par llvmpipe (les shaders, la rastérisation) | 28 % |
| — `mesaicd.dll` : le rastériseur, la mise en place des triangles, les états (`lp_rast_triangle_*`, `lp_setup_bin_triangle`, `hash_table_search`…) | 15 % |
| — `ntdll` : le tas, `memmove` | 9,5 % |
| — wined3d, `opengl32` | 5 % |
| — le noyau : fautes de pages à zéro et VAD (`VadNode::page_state`, `memset`, tables de pages, `hal_exception_0e`) | 14 % |
| — le noyau : commutations (`ke::sched::switch_to`) et le reste | 12 % |
| Le thread du moteur (Mark V et ses appels à Direct3D 8 : 4 % ; le reste dans le noyau, dont l'écriture de son journal sur le disque ATA) | 12,5 % |
| La sonde, qui relaie le journal par le port série | 3,5 % |

Le journal et son relais (environ 7 %) sont le prix des traces : sans elles, le moteur n'écrit rien pendant la démo.
Le reste est le dessin d'une image par llvmpipe, dans un seul thread : Mino n'avait alors qu'un processeur actif, et
llvmpipe n'a pas de threads de rastérisation sur un seul processeur. Le code de llvmpipe lui-même (43 %) prend environ
230 ms d'une image de 540, l'anisotropie à 1 : sans rien d'autre, la démo n'irait qu'à quatre images par seconde
environ. Le critère
(20 images par seconde) n'est pas à la portée d'un réglage.

Deux faits du noyau, à diagnostiquer à part :

- **Les fautes de pages à zéro.** Le thread de wined3d passe 14 % du processeur à faire des pages neuves. Dans
  `hang.txt` d'un run de 30 minutes, CR2 montait de 37 Mio en 0,4 s : des pages touchées pour la première fois, sans
  cesse. C'est le tas de `ntdll`, qui décommite les blocs que llvmpipe rend, puis les recommite : le diagnostic est
  plus bas ([les fautes de pages à zéro du thread de wined3d](#les-fautes-de-pages-à-zéro-du-thread-de-wined3d)).
- **Les attentes de wined3d.** Chaque Map passe par le thread de wined3d et l'attend (`wined3d_cs_map`), et le
  `DrawPrimitiveUP` de `d3d8`, par lequel le wrapper de Mark V dessine, en fait un à chaque appel. Dans ReactOS,
  ces attentes appellent Sleep(0) (`wined3d_pause`), et le thread de wined3d attend son événement dès que sa file
  est vide (`WINED3D_CS_SPIN_COUNT` vaut 1 sous `__REACTOS__`). Aucun thread ne tourne donc à vide sur le seul
  processeur ; les commutations prennent 7 % du processeur.

**Le plancher.** Le scénario `quake-timedemo` attend la démo, puis 300 s (les 227 s de la démo au critère, plus le
chargement de son niveau) : sans résultat, la sonde dit BELOW et termine le moteur. Elle ne le dit que si la démo
avance encore : toutes les 2 s, elle lit 16 × 16 pixels de la fenêtre du moteur (GetPixel sur son DC, l'écran où
chaque image est présentée), et une image qui ne change plus depuis 120 s est une démo arrêtée, FAIL, pas lente. Il
interdit le blocage d'avant (« anisotropic filtering locked by driver »). Quand le débit montera, le `timedemo`
finira à temps : PASS, avec les images par seconde.

**Ce qui reste au mainteneur.** Le critère demande 20 images par seconde en 800×600 ; llvmpipe en fait une sur un
seul processeur, avec les réglages du jeu. Les suites possibles ; le mainteneur a pris la première :

1. Le multiprocesseur avant le second critère, avancé du M10 au M8 : llvmpipe rastérise dans un thread par
   processeur. **Choisi le 2026-12-12** : le mainteneur a avancé le SMP au M8 (ADR-029). Mesuré le 2026-12-18 :
   aucun gain, ce qui est expliqué dans la section suivante. Les threads de llvmpipe libérés, toujours aucun
   (2026-12-24, plus bas).
2. Les fautes de pages à zéro (14 %) et les commutations (7 %) : un gain borné, un quart d'images en plus au
   mieux.
3. Un autre jeu, ou d'autres réglages : ce que le critère mesure change.

### À quatre processeurs (2026-12-18)

Mesuré avec WHPX sur `main` 68c0078d, toute la pile du SMP (puis 89da71a6 pour les runs tenus sur une classe de
cœurs), sur un hôte que d'autres sessions ne chargeaient pas
(le détail est dans [`m8-smp.md`](m8-smp.md#étape-7--les-mesures-à-quatre-processeurs)). Sur les deux premières
minutes de la démo, avec l'anisotropie à 2 :

- **à quatre processeurs**, Quake fait 2,2 à 2,3 images par seconde (trois runs, R_RenderView de 431 à 449 ms en
  médiane) ;
- **à un seul processeur**, il fait 2,3 images par seconde (429 ms), dans le haut des six runs du 2026-12-12 ;
- **QEMU tenu sur les cœurs de performance de l'hôte** (il en a deux, et huit d'efficacité), Quake fait 5,4 images
  par seconde à quatre processeurs (179 ms) et 5,0 à un seul (194 ms). Sur les cœurs d'efficacité, il en fait 2,5
  (394 ms). Sans affinité, les runs ont le temps des cœurs d'efficacité.

Le second critère n'est pas atteint, même sur les cœurs de performance.

- **Pourquoi aucun gain.** Le `DllMain` de l'ICD pose un crochet WH_CALLWNDPROC sur chaque thread qui démarre
  (`stw_init_thread`, `stw_tls_data_create`). Ce crochet fait de chaque thread, dont les quatre de rastérisation de
  llvmpipe, un thread GUI, que Mino garde sur le processeur de démarrage (ADR-029). Les trois autres processeurs
  sont inactifs dans les 600 relevés de la machine virtuelle, pris pendant 63 s de la démo : leur adresse est dans
  la boucle inactive (corrigé le 2026-12-24 : le drapeau HLT de QEMU, que la version précédente suivait, ne dit
  rien sous WHPX).
- **Ce que montrent les relevés du processeur de démarrage.** Les quatre threads de rastérisation en prennent 66 %
  et le thread de wined3d 24,8 %. Les fautes de pages à zéro prennent 5,3 %, la copie de StretchDIBits moins de 1 %
  et les traces environ 8 %. Les vidages de la scène ne se voient pas : ni les fonctions qui vident, ni ce que les
  threads de rastérisation font par scène (effacer les tuiles, parcourir la scène) n'ont de relevé, et le nombre de
  scènes par image n'est pas compté.
- **Ce qu'une rastérisation répartie donnerait.** Sur les quatre processeurs, on l'estime à 4,5 à 5,4 images par
  seconde sur les cœurs d'efficacité, et le thread de wined3d bornerait le débit vers 9. Sur les cœurs de
  performance, où le run relevé donne les mêmes parts, on l'estime à 11 à 13 images par seconde, et le thread de
  wined3d borne vers 22. Un run à quatre processeurs sans affinité a fait 3,7 images par seconde : il a eu les cœurs
  de performance pendant une partie du run. Dans les runs relevés, aucun thread ne tourne sur les AP.
  **Corrigé le 2026-12-24** : ces estimations sont réfutées par la mesure (la section suivante).

Les suites possibles sont dans [`m8-smp.md`](m8-smp.md#étape-7--les-mesures-à-quatre-processeurs) : libérer les
threads GUI du processeur de démarrage, corriger l'ICD, ou revoir le critère.

### Les threads de llvmpipe libres (2026-12-23 et 24)

Depuis le verrou de USER (ADR-031), les threads de rastérisation tournent sur tous les processeurs. Quinze runs de
`quake-timedemo` avec WHPX, QEMU tenu sur les cœurs de l'hôte, les autres processus à 6 % de l'hôte au plus (le
détail est dans [`m8-smp.md`](m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)) :

- **à un processeur**, Quake fait de 5,0 à 6,7 images par seconde ; **à quatre**, de 4,7 à 6,4. Dans chaque série,
  quatre processeurs ne font pas mieux qu'un. Deux runs identiques diffèrent de 20 à 30 %.
- **Les cœurs de l'hôte.** `--host-cores performance` donne quatre processeurs logiques sur deux cœurs physiques à
  deux threads (le masque 0xf). Le seul run sur quatre cœurs physiques distincts (le masque 0x35 : deux de
  performance et deux d'efficacité) fait 5,4 images par seconde, dans l'écart.
- **Où va le temps.** À un processeur, llvmpipe rastérise dans le thread de wined3d, et son code compilé à la volée
  prend environ 70 % du processeur. À quatre, chaque processeur est inactif 35 à 38 % du temps, et ce code prend
  environ 1,8 fois plus de temps de processeur par image, sans doute parce que deux processeurs virtuels se
  partagent chaque cœur (une inférence).
- **Le thread du moteur attend wined3d.** À chaque Lock et Unlock d'un tampon, `d3dwine.dll` attend son thread
  par des Sleep(0) (dans `wined3d_resource_map` et `wined3d_resource_unmap`) : environ 120 ms par image, à un
  processeur comme à quatre, et à quatre en 2 500 allers-retours environ.
- **Une estimation, pas une mesure** : même répartie parfaitement, sans aucun coût du multiprocesseur, la
  rastérisation donnerait au plus 14 images par seconde sur quatre cœurs entiers, 10 sur les deux cœurs de
  performance de l'hôte.

Le second critère, tel qu'il était (20 images par seconde), n'est pas atteint.

### La démo jusqu'au bout, le critère changé le 2026-12-24

**La décision.** Le 2026-12-24, à la question de ce qu'il fallait faire du critère des 20 images par seconde, le
mainteneur a répondu « Le changer ». Le second critère du M8 demande maintenant que Quake joue sa démo jusqu'au
bout en 800×600, avec un accélérateur, sur 4 cœurs de l'hôte, sans plantage, et que sa vitesse soit notée. Les 20
images par seconde deviennent un critère du M10 ([la feuille de route](../05-feuille-de-route.md#m10--maturité)).

**La sonde.** Aucun run n'était allé au bout : la sonde arrêtait le moteur 300 s après le début de la démo. Elle
attend maintenant son résultat 2 400 s au plus (les 4 533 images y tiennent à 1,9 image par seconde) ; une image
qui ne change plus pendant 120 s reste un échec. Le scénario donne quatre processeurs (`smp = 4`) et attend
« [quake] PASS » ([le scénario](#le-scénario)).

**Le run.** Le 2026-12-24 de 9 h 31 à 9 h 44, avec WHPX, QEMU tenu sur les cœurs de performance de l'hôte (le
masque 0xf), sur secteur, sans autre QEMU ; les autres processus prenaient 2 % de l'hôte. Le noyau : `main`
fe83857e (avec les PR 305 et 308) et la sonde, sans correctif temporaire. Le journal série :

```
[quake] +4.1 s log: Playing demo from demo1.dem.
[quake] +484.4 s log: 4527 frames 479.2 seconds   9.4 fps
[quake] timedemo demo1: 4527 frames 479.2 seconds   9.4 fps
[quake] the frame rate: 9.4 fps
[quake] the demo moved: its image changed 222 times, the last 31 s ago
[quake] PASS
xtask: PASS quake-timedemo (default, 4 CPUs) in 500.8 s
```

Ni erreur ATA, ni STOP, ni échec de WHPX dans le journal de QEMU. Le moteur compte 4 527 images ; `demo1.dem` a
4 533 blocs de messages.

**Ce que ce run dit, et ce qu'il ne dit pas.**
- **La vitesse** : 9,4 images par seconde, la moyenne du moteur sur toute la démo (4 527 images en 479,2 s de son
  temps). L'horloge de l'hôte la borne : le run entier, démarrage compris, a pris 500,8 s d'après `xtask`, soit au
  moins 9,0 images par seconde. C'est un seul run, et deux runs identiques de Quake diffèrent de 20 à 30 %.
- **Elle ne se compare pas** aux 4,7 à 6,4 images par seconde des runs de mesure des 23 et 24 décembre, comptées
  sur les 120 premières secondes de la démo. Dans ces runs, le débit monte au fil des minutes : 6,5, 6,3, 6,5, 7,7
  puis 9,0 images par seconde d'une minute à l'autre (p5-4s, à quatre processeurs), 5,6, 5,8, 5,6, 5,6 puis 6,9
  (p4-4c). Les 120 premières secondes sont parmi les plus lentes de la démo.
- **Ce qui reste à expliquer.** Au rythme de p5-4s sur ses 300 premières secondes (2 164 images), ce run aurait fait
  le reste de la démo à environ 13 images par seconde, plus que la dernière minute mesurée (9,0). Les runs de
  mesure avaient aussi les traces du moteur (deux lignes de journal par image, écrites sur le disque), et un `main`
  plus ancien (0ad08986 ou c9efa068 : sans la PR 308, et sans la PR 305 sauf dans deux runs). Soit le débit monte
  encore après 300 s, soit ces différences coûtaient plus que les 13 ms de processeur par image estimées pour le
  journal (les attentes du disque n'y sont pas), soit les deux : la part de chacun n'est pas mesurée. L'estimation
  de 10 et 14 images par seconde pour une rastérisation répartie sans aucun coût (plus haut) porte sur les
  120 premières secondes : ce run ne la confirme ni ne la dément.
- **L'image** a changé dans 222 des relevés de la sonde (un toutes les 2 s), et plus dans les 31 dernières
  secondes. Les 182 derniers blocs de `demo1.dem` (4 % des images) répètent le même message, le temps du serveur
  arrêté à 151,5 s (lu dans le fichier) : la fin de la démo est une image immobile. Rendus en 31 s environ, à
  6 images par seconde, ces blocs ne relèvent pas la moyenne. Le seuil d'échec est de 120 s.
- **Pas encore** : KVM sous Linux ; le masque 0x35 (quatre cœurs physiques distincts) ; le run sans affinité.

### Les fautes de pages à zéro du thread de wined3d

Diagnostiquées le 2026-12-12, avec WHPX, sur secteur, un autre QEMU sur l'hôte, l'anisotropie à 2 (le `default.cfg`),
avant l'horloge d'une milliseconde. Une trace temporaire du noyau, jamais commitée, comptait chaque faute à zéro du
mode utilisateur (adresse, EIP, thread, coût au TSC) et chaque NtAllocateVirtualMemory et NtFreeVirtualMemory
(adresse, taille, appelant, pile utilisateur), en un relevé toutes les 20 s de la démo. Les adresses sont attribuées
par la base de chaque DLL, les exports de `ntdll` et les symboles de l'ICD.

**Qui.** Toutes ces fautes sont dans le thread de wined3d : environ 13 300 par seconde en moyenne sur les douze relevés
de la démo, de 9 300 à 15 200 selon le relevé (de 189 000 fautes en 20,4 s à 307 000 en 20,2 s). Ce ne sont pas des
pages qu'un programme découvre, mais la même mémoire rendue puis reprise, sans cesse. Dans le relevé le plus chargé, le
tas de `ntdll` commite 1,2 Go en 20,2 s (17 166 appels) et en décommite autant (17 992 appels, depuis RtlFreeHeap) ; la
même plage d'environ 86 Kio, en `0x1AB78000`, est recommitée 849 fois. Les 51 MEM_RELEASE de blocs de 2 Mio (les tampons
d'envoi de llvmpipe, `u_upload_alloc`, assez grands pour que le tas les alloue à part) pèsent peu.

**Pourquoi.** Deux comportements se rencontrent.

- Le tas de ReactOS 0.4.16 décommite tout bloc libre d'au moins une page. RtlFreeHeap (`sdk/lib/rtl/heap.c`)
  décommite le bloc libéré, fusionné avec ses voisins, si sa taille atteint `DeCommitFreeBlockThreshold` **ou** si la
  mémoire libre du tas atteint `DeCommitTotalFreeThreshold`. RtlCreateHeap ramène `DeCommitFreeBlockThreshold` à une
  page, quoi que donne le PEB (« Ignoring DeCommitFreeBlockThreshold »). Le malloc suivant recommite, et chaque page
  recommitée fait une faute à zéro à sa première écriture.
- llvmpipe rend et reprend sa mémoire, d'après les sources de Mesa : `lp_scene_end_rasterization` rend tous les
  blocs de données de la scène (64 Kio, `DATA_BLOCK_SIZE`) sauf le premier, et le module `draw` alloue puis rend les
  sommets transformés de chaque dessin (`llvm_pipeline_generic`, `draw_pt_fetch_shade_pipeline_llvm.c`). Le `main`
  de Mesa rend encore les blocs de la scène de la même façon.

Les fautes viennent de là où llvmpipe écrit dans ces pages (le relevé le plus chargé). La moitié écrit dans la
scène : le `memmove` de `ntdll` appelé par `try_update_scene_state`, `lp_scene_new_cmd_block`, `do_triangle_ccw`. Un
quart vient du code compilé à la volée, un dixième de l'en-tête des blocs du tas. Le code compilé à la volée n'a pas
de symboles : qu'il écrive les sommets transformés de `draw` plutôt que la scène n'est pas mesuré, seulement supposé
d'après le code de `draw`. La même plage tourne 40 fois par seconde, à une ou deux images par seconde : la mémoire
est rendue bien plus souvent qu'une fois par image. Si ce sont les sommets de chaque dessin ou des scènes vidées en
cours d'image n'est pas cherché.

**Ce que coûte Mm.** Le temps du noyau, au TSC, dans un relevé de 20 s typique :

| Opération | Nombre | Temps | Chacune |
|---|---|---|---|
| Faute à zéro | ~280 000 | ~1,0 s | 3,2 à 4,7 µs |
| Commit (NtAllocateVirtualMemory) | ~16 000 | ~0,18 s | 11 µs |
| Décommit (NtFreeVirtualMemory) | ~16 500 | ~0,35 s | 21 µs, dont la moitié à rendre ses pages |

Environ 7,5 % du temps. Les relevés du processeur (14 %) étaient pris à l'anisotropie 1, où une image dure moitié
moins. Aucune faute n'est préemptée : la VAD est sous un `KSpinLock`. Dans une faute : 1,4 µs à trouver l'état de la
page (`VadNode::run_at` parcourt les suites de son nœud, plus de mille dans le segment du tas), 0,8 µs à la projeter,
0,3 µs à prendre une page, 0,14 µs à la mettre à zéro, et 0,7 µs autour, hors du verrou (`AddressSpace::current`).
L'entrée et la sortie de la trappe ne sont pas mesurées.

**La TLB.** `MmPageTables::try_map_page` (`mm::paging`) finit chaque projection par `tlb::flush_all()`. Chaque faute à
zéro vide donc toute la TLB, 13 000 fois par seconde en moyenne, et le thread recharge ensuite les traductions de son
code et de ses données : un coût que les chiffres du dessus ne montrent pas. Une entrée qui passe de non présente à
présente n'a pas à être invalidée sur x86. Sans ce vidage pour une page qui n'était pas présente (un essai temporaire :
`invlpg` si elle l'était), l'essai ne voit pas d'effet sur le temps d'une image. Dans deux runs où les deux noyaux
alternent toutes les 10 s d'un même démarrage, une image prend 0,98 fois son temps d'avant dans l'un comme dans
l'autre : sur 323 images, de 0,76 à 1,28 à 95 % ; sur 79, de 0,80 à 1,20 (un bootstrap sur les tranches de 10 s, la
scène changeant d'une tranche à l'autre). Un premier essai, un run de chaque noyau à la suite, donnait 1,41 et 2,38
images par seconde : le bruit de l'hôte, que l'alternance écarte. Le premier run exclut qu'ôter le vidage raccourcisse
une image de plus d'un quart environ (0,76 fois son temps), le second de plus d'un cinquième (0,80) ; un gain moindre
leur échappe.

**Les pistes**, au mainteneur, aucune faite :

1. Mm : trouver l'état d'une page sans parcourir les suites du nœud (1,4 µs d'une faute de 3,2), un décommit moins
   cher (21 µs), pas de vidage de la TLB pour une page qui n'était pas présente. Les deux premiers gagnent au plus
   les 7,5 % ; le troisième, ce que l'essai de la TLB n'exclut pas (moins d'un quart du temps d'une image).
2. Le tas : c'est celui de ReactOS épinglé, on ne le change pas.
3. L'ICD : garder d'une scène à l'autre les blocs de données de llvmpipe (un correctif de plus dans `icd::PATCHES`)
   ôterait une part des fautes, au plus la moitié qui écrit dans la scène ; pas celles des sommets de chaque dessin,
   s'ils en font. Ce serait un contournement d'un comportement du tas, à documenter comme tel.

## Vu en chemin

- NtGdiGetDeviceGammaRamp (0x10ab) n'a pas de handler : wined3d le demande à la création du device et s'en passe.
- Mark V (le 2026-12-10, sans effet sur son chemin) : NtGdiSetDeviceGammaRamp (0x110d), NtIsProcessInJob,
  NtApphelpCacheControl et NtUserNotifyProcessCreate (CreateProcess de `kernel32`), NtSetInformationThread
  (classe 9), NtQuerySystemInformation (classe 0x2c) n'ont pas de handler ; puis, à sa boîte d'erreur,
  NtUserCallOneParam (0x31), NtUserCallHwnd (0x49) et NtUserSystemParametersInfo (0x100a). Sa version Direct3D 8,
  une fois son device créé : NtUserSystemParametersInfo des classes 0x32, 0x34, 0x3a et 0x3b (les touches filtres,
  bascules et rémanentes : le moteur coupe leurs raccourcis).
- Avec l'ICD, wined3d écrit « PolygonOffset scale factor detection failed, using fallback value 2^23 » à la
  création du device : sans effet sur le triangle.
- NtGdiExtEscape (0x108e) n'avait pas de handler : `opengl32` demande QUERYESCSUPPORT pour OPENGL_GETINFO et, sans
  réponse, prend son rendu logiciel. Fait à l'étape 2 (ci-dessus).
- Un crochet de type 4 (WH_CALLWNDPROC) est posé par la pile sans être encore appelé par win32k.
- **Le relevé des threads ne vient pas avec WHPX** (le 2026-12-11) : le `nmi` du moniteur n'y donne aucune ligne
  `[threads]` (le scénario `thread-report` échoue avec `--accel whpx`), alors que les touches tapées après lui
  arrivent. Pas diagnostiqué. Pour un système qui tourne avec WHPX, les relevés de registres par le moniteur
  (`info registers` : RIP, CR3, et la base de FS pour le thread) en tiennent lieu.
- **Une mesure ne survit pas au sommeil de l'hôte.** Un hôte portable débranché s'endort (Modern Standby) même
  quand un run tourne ; au réveil, le temps du système invité saute de la durée du sommeil (il suit le TSC,
  ADR-026), et les limites de la sonde de Quake, comptées par GetTickCount, tombent toutes. Deux runs l'ont subi
  le 2026-12-11, dont celui de l'anisotropie à 1 du tableau du débit : son temps a sauté à +330 s, 49 s après la
  dernière image comptée (+282 s). Le run de l'anisotropie à 2 n'a pas de saut (5,6 s au plus entre deux images, au
  chargement du niveau). Les débits du tableau n'en sont donc pas faussés.
- **Le compte de ticks retardait** quand le système calcule, selon l'hôte. Pendant les mesures de `d3d9-fps`, dans
  la plupart des runs sous TCG, GetTickCount avançait de 64 à 65 % de ce qu'avance le compteur de performance (2 730 ms
  contre 4 191, 5 280 contre 8 173) ; dans un autre, les deux étaient d'accord à 1 % près (4 030 contre 4 073). Avec
  WHPX, ils étaient d'accord, sauf dans le run où l'hôte était chargé : 81 % (1 140 ms contre 1 404, 3 650 contre
  4 499). C'est le compteur de performance (le TSC) qui suit l'heure de l'hôte : chaque ligne de la sonde horodatée
  par l'hôte (une aide temporaire, jamais commitée, qui relit le journal tous les dixièmes de seconde), trois
  intervalles entre deux lignes durent 10,30, 11,60 et 11,29 s d'hôte, et 10 334, 11 601 et 11 340 ms du compteur :
  chacun à 0,5 % près.
  Le temps d'interruption (`hal::timer::tick`) avançait d'un intervalle par interruption de l'horloge : il en
  manquait. Une trace temporaire de `tick` (jamais commitée : l'écart entre deux interruptions au TSC, le temps
  d'interruption contre le TSC toutes les 500 interruptions) a montré où, sur un hôte Windows 11 sur batterie :
  - **L'hôte.** QEMU demande une résolution de minuterie de 1 ms (timeBeginPeriod) ; Windows 11 l'ignore pour un
    processus sans fenêtre (`-display none`) quand il économise l'énergie, et ses attentes finissent sur le pas de
    15,6 ms. Une sonde de l'hôte attend 17,7 ms pour 10 ; sortie du bridage (SetProcessInformation,
    `ProcessPowerThrottling`, `PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`), 10,7 ms. L'APIC de QEMU sous TCG
    n'interrompait donc que toutes les 15,6 ms, 64 fois par seconde au lieu de 100 : dans `smoke`, le temps
    d'interruption avançait de 51 à 64 % du TSC, et 81 à 93 % des écarts duraient de 12 à 18 ms. QEMU sorti du
    bridage par `xtask` : 96 %, les écarts de 8 à 12 ms (deux fois chacun, en alternance).
  - **L'étalonnage.** L'APIC compte aussi la programmation du PIT, lente sous TCG : sa période dure de 10,1 à
    10,45 ms au lieu de 10, les 4 % qui restaient.
  - **Pas le système.** Avec la trace, pendant les mesures de `d3d9-fps`, chaque fenêtre de 500 interruptions est à
    95-97 % du TSC (l'étalonnage), sans trou ; un seul de 590 ms, au démarrage. Le noyau ne masque pas les
    interruptions de l'horloge assez longtemps pour en perdre.
  - **WHPX.** Son APIC n'est pas bridé : dans `smoke`, les écarts durent de 8 à 12 ms. Le run à 81 % avait un hôte
    chargé.

  Corrigé (ADR-026, acceptée) : à chaque interruption de l'horloge, le temps d'interruption prend le temps du TSC,
  et `xtask` sort chaque QEMU du bridage (`xtask/src/timer_resolution.rs`). Le compte de ticks de chaque mesure est
  alors à 0,4 % du compteur de performance : avec QEMU bridé (4 061 ms contre 4 075, 9 628 contre 9 624), sans
  bridage (4 087 contre 4 086, 8 398 contre 8 404), avec WHPX (1 992 contre 1 989, 3 679 contre 3 676). La sonde
  échoue s'il s'en écarte de plus de 5 % et 100 ms : avec l'ancienne horloge et QEMU bridé, sur StretchDIBits (2 810 ms
  contre 4 159). `smoke` vérifie que dix périodes de l'APIC masquées à HIGH_LEVEL ne coûtent pas de temps
  (`clock_self_test`). La période de l'APIC n'est pas corrigée ici : elle ne fait plus l'horloge (une tâche à part,
  avec l'étalonnage du TSC).

  Sous VirtualBox 7.2 (une image de `cargo xtask image --app 7zip` avec `heartbeat`, chaque battement daté par
  l'hôte à son arrivée dans le journal série), le système va jusqu'au bureau d'`explorer`, et le temps de l'invité
  avance de 98,4 % du temps de l'hôte au premier démarrage, 96,8 % au second, régulier à 0,1 % près sur chaque minute :
  exactement l'erreur d'étalonnage du TSC de chacun (2,6556 et 2,6968 GHz pour 2,6112). Avec l'ancienne horloge,
  97,6 et 99,1 % (TSC étalonné à +1,1 et +0,4 %) : VirtualBox perd peu d'interruptions, mais son étalonnage est le
  plus mauvais des trois (sans doute les sorties vers l'hôte à chaque accès aux ports du PIT ; pas mesuré).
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
  tours de son attente, imprime le coût d'un appel, et échoue si une trame tourne plus de 500 fois (à un processeur, par
  llvmpipe).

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

`quake-timedemo` (`requires = icd, game`, `smp = 4`) vérifie le second critère du M8 tel que le mainteneur l'a
changé le 2026-12-24 : il attend APPDATA donné, la console de Mark V (sa version, son tas), la fenêtre de 800×600,
wined3d sur llvmpipe, la carte que wined3d en tire (« NVIDIA GeForce GTX 470 »), « Input initialized »,
« Playing demo from demo1.dem. », puis la ligne du moteur à la fin de la démo (« [quake] timedemo demo1: N frames S
seconds F fps »), le débit, l'image qui a changé pendant la démo et « [quake] PASS ». Il interdit l'anisotropie
« locked by driver » (le blocage de Mesa 20.3.5), « [quake] BLOCKED » (le moteur mort d'une exception ou arrêté par
une erreur), « [quake] FAIL » (le lanceur qui échoue, le moteur qui finit sans `timedemo`, une image qui ne change
plus pendant 120 s, la limite de 2 700 s), « [quake] BELOW » (pas de résultat 2 400 s après le début de la démo :
ses 4 533 images y tiennent à 1,9 image par seconde) et un STOP. Il se lance avec un accélérateur
(`--accel whpx --host-cores performance`) ; sans accélérateur, il est sauté (`requires = accelerator`) : sous TCG,
la démo est bien plus lente, et le run finirait sur BELOW. Le jeu n'est pas dans la CI, où le scénario est sauté
aussi. Jusqu'au 2026-12-24, c'était un plancher au débit : « [quake]
BELOW » 300 s après le début de la démo, dont les 4 533 images prennent 227 s à 20 images par seconde. Jusqu'au
2026-12-11, il finissait sur le débordement de pile de Mesa 20.3.5 (c00000fd, « [quake] BLOCKED ») ; jusqu'à la
décision du 2026-12-10, il lançait la version Direct3D 9, au plancher de son blocage au compilateur HLSL.

`d3d9-fps` (`requires = icd`) lance `D3D2.EXE` : il attend la zone cliente de 800×600 en (4, 24), la fin de chacune
des quatre mesures et la réussite, interdit « [fps] FAIL » et un STOP, puis vérifie quatre cases du damier de la
dernière trame (deux rouges, deux vertes, aux deux coins opposés de la zone cliente). Il ne fixe aucun plancher au
débit, qui dépend de l'hôte et de l'accélérateur : on lit les mesures dans son journal série
(`cargo xtask test --boot --scenario d3d9-fps [--accel whpx]`). Le StretchDIBits de win32k arrêté à la ligne 400
le fait échouer sur ses deux cases du bas, restées de la couleur du bureau (vérifié) ; `d3d9-triangle` (320×240) ne
le voit pas.
