# M6 — le logon, de NtCreateToken à `userinit`

Premier critère de sortie du M6 ([05](../05-feuille-de-route.md#m6--win32k-avec-le-spike-s3-en-premier)) : « `winlogon`
(ouverture de session automatique), `userinit` et `explorer` affichent le bureau, la barre des tâches et le menu
Démarrer ». L'étape 27 du M5 ([`m5-csrss.md`](m5-csrss.md)) menait le second démarrage du scénario `logon` jusqu'à
NtCreateToken : `msgina` ouvre la session d'`Administrator` par LsaLogonUser, `msv1_0` valide le compte, et `lsasrv`
fait le jeton de la session. Ce document suit la suite, jusqu'à `userinit.exe` qui cherche le shell.

La spécification suivie est ReactOS 0.4.16 (le comportement de ses DLL et services, et `ntoskrnl/se`, `ntoskrnl/config`,
`ntoskrnl/ex/locale.c`, `ntoskrnl/ps/security.c` comme description) ; aucun code n'en est porté.

## Ce que le logon demandait, dans l'ordre

Chaque ligne est un arrêt du scénario `logon`, sa cause, et ce qui l'a levé.

1. **NtCreateToken** (`se::Token::create`, SepCreateToken ; `sys::security::nt_create_token`). `lsasrv` fait le
   jeton primaire de l'utilisateur : son SID et ses groupes, ses privilèges, son propriétaire par défaut (l'utilisateur,
   ou un groupe qui porte `SE_GROUP_OWNER` : sinon `STATUS_INVALID_OWNER`), son groupe principal (l'utilisateur ou un de
   ses groupes : sinon `STATUS_INVALID_PRIMARY_GROUP`), sa DACL par défaut, sa source, sa session d'ouverture (que le
   moniteur de références doit connaître : `STATUS_NO_SUCH_LOGON_SESSION`), sous `SeCreateTokenPrivilege`. Tout est
   capturé (`se::capture_sid`, `se::capture_acl`, partagés avec la capture des descripteurs). Un jeton d'emprunt
   d'identité prend son niveau de la qualité de service des attributs. LsaLogonUser réussit.
2. **FileEaInformation** (NtQueryInformationFile, classe 7). `userenv` fait le profil d'`Administrator` en copiant
   celui de `Default User` (CopyDirectory) ; CopyFileW demande la taille des attributs étendus avant de copier, et la
   classe manquait (erreur 87, profil refusé). Ni la FAT ni NPFS n'en ont : 0.
3. **NtLoadKey** (`cm::load_hive`, `sys::registry::nt_load_key`). `userenv` monte le `NTUSER.DAT` du profil en
   `\REGISTRY\USER\<SID>` par RegLoadKeyW, qui donne la clé relativement au handle de `HKEY_USERS` (le SID seul) :
   la ruche est lue par Io, montée sous une clé virtuelle ouverte, et NtFlushKey la réécrit dans ce fichier.
   `SeRestorePrivilege`, que `userenv` active.
4. **NtUnloadKey** (`cm::unload_hive`). `userenv` charge la ruche pour la préparer, la décharge, puis la recharge
   pour la session : sans le déchargement, le second chargement trouvait le nom pris (erreur 183). La ruche est
   réécrite si elle a changé, puis démontée ; les clés encore ouvertes la gardent.
5. **NtDuplicateToken** (`se::Token::duplicate_as`). ImpersonateLoggedOnUser fait une copie d'emprunt d'identité du
   jeton de l'utilisateur, que `winlogon` emprunte pour préparer sa session. `EffectiveOnly` ne garde que les groupes
   et privilèges actifs. Un `DesiredAccess` nul donne à la copie les droits du handle copié : c'est ce que
   DuplicateTokenEx demande pour la copie primaire de CreateProcessAsUser (sans cela, le handle n'avait aucun droit, et
   l'assignation du jeton était refusée, `STATUS_ACCESS_DENIED`).
6. **Les paramètres régionaux de l'utilisateur**. SetDefaultLanguage de `winlogon` lit
   `HKCU\Control Panel\International\Locale` et le redonne par NtSetDefaultLocale(UserProfile). La ruche DEFAULT du
   LiveCD a la clé, vide (c'est l'installation de ReactOS qui l'écrit) : la couche Mino pose `Locale` = `00000409`
   (`tools/mkhive/mino.inf`), qui passe dans `NTUSER.DAT` de `Default User`, puis dans chaque profil. NtSetDefaultLocale
   écrit maintenant la valeur de l'utilisateur dans son profil (RtlOpenCurrentUser : la ruche du SID du jeton effectif,
   `.DEFAULT` sans elle), et `ex::locale` sépare les paramètres de l'utilisateur de ceux du système (ceux du système
   tant que rien ne les fixe) ; NtQueryDefaultLocale répond selon `UserProfile`. Sans la valeur, `winlogon` fermait la
   session sans un mot (ses avertissements ne sont pas compilés dans la version publiée). `winsrv` dit alors « We are
   logged on ».
7. **ProcessAccessToken** (NtSetInformationProcess, classe 9 ; `sys::security::assign_primary_token`,
   `ps::EProcess::set_primary_token`). `msgina` lance `userinit.exe` par CreateProcessAsUserW : le processus est créé
   suspendu, puis reçoit le jeton primaire de l'utilisateur (`TOKEN_ASSIGN_PRIMARY`, un jeton primaire,
   `SeAssignPrimaryTokenPrivilege` actif).

`userinit.exe` (sur le disque depuis cette étape) tourne alors sous le jeton de l'utilisateur : il se connecte à
`csrss` et à win32k, charge la disposition de clavier, applique les paramètres de l'utilisateur
(UpdatePerUserSystemParameters), puis cherche le shell de `Winlogon\Shell`, `C:\WINDOWS\explorer.exe`, qui n'est pas
sur le disque : « Failed to start default shell », puis la boîte « Userinit failed to start the shell! ».

## Vu en chemin, pas fait

- Le thread de `userinit` n'a pas de bureau de démarrage : « no startup desktop for thread … of userinit.exe
  (STATUS_NOT_IMPLEMENTED) » (`win32k::startup`) ; il prend celui de son processus ensuite. À diagnostiquer avant
  `explorer`, qui doit s'ouvrir sur `WinSta0\Default`.
- NtDeleteKey (le nettoyage de `winlogon` à la fermeture d'une session : `Volatile Environment`), FileStreamInformation
  (classe 22, que CopyFileW demande sans en dépendre), NtUserSetThreadState
  (NtUserUpdatePerUserSystemParameters et le reste de NtUserSystemParametersInfo sont venus avec le panneau Affichage :
  [`m6-affichage.md`](m6-affichage.md)), NtUserCallOneParam (0x31), NtUserCallHwnd.
- La parenté des jetons (`ParentTokenId`, SeIsTokenChild, SeIsTokenSibling) n'est pas suivie : un jeton tiré de celui
  de l'appelant demande donc aussi `SeAssignPrimaryTokenPrivilege` ; `winlogon` l'a actif.
- NtUnloadKey démonte une ruche dont des clés sont ouvertes (NT refuse : `STATUS_CANNOT_DELETE`).
- NtLoadKey refuse un fichier désigné relativement à un répertoire ouvert (`STATUS_NOT_IMPLEMENTED`) : sa réécriture
  demande son nom entier.

## Le shell : `explorer.exe`

`explorer.exe` est sur le disque des scénarios qui le demandent (`shell = explorer`, ici `logon`), dans
`C:\WINDOWS` (`SHELL_FILES`, `xtask/src/userland.rs` : la fermeture de ses imports vient avec, `browseui` et
`shdocvw` compris). Les autres disques ne le prennent pas : avec ces trois fichiers, la copie du disque de
l'installateur ne tenait plus sur sa cible (`installer-finish` : « copy failed: c0000185 »). `userinit` le lance
sous le jeton de l'utilisateur.

**Les classes COM d'`explorer` et les fenêtres message seul** (PR 133, `claude/logon-explorer`, fusionnée ici).
`explorer` crée par COM son menu Démarrer (CLSID_StartMenu, `{4622AD11-FF23-11D0-8D34-00A0C90F2719}`) et le site de
bandes de sa barre (CLSID_RebarBandSite, `{ECD4FC4D-521C-11D0-B792-00A0C90312E1}`), que rien n'enregistrait
(`REGDB_E_CLASSNOTREG`) : l'installation de ReactOS appelle DllRegisterServer des DLL de `syssetup.inf`
(`RegistrationPhase2`, `OleControlDlls`). `minoinit.exe` appelle CoInitialize, puis DllRegisterServer de celles de
cette liste qui sont sur le disque, avant la réécriture des ruches. `browseui` et `rpcrt4` réussissent (le scénario
`logon` attend `browseui`) ; `oleaut32`, `shdocvw` et `urlmon` rendent `E_NOINTERFACE`, `shell32` `E_FAIL`, `wininet`
n'a pas de DllRegisterServer : à diagnostiquer (sans doute le registrar d'ATL, `atl.dll`, en tête de la liste et pas
sur le disque, et l'enregistrement des bibliothèques de types). Une de ces inscriptions laisse le Finalize de
syssetup dans `HKLM\...\CurrentVersion\RunOnceEx` (« rundll32 setupapi.dll,InstallHinfSection Finalize ») : une
installation finie l'a consommé, et `minoinit.exe` l'efface (SHDeleteKeyW de shlwapi, qui emporte le sous-arbre —
l'advapi32 de ReactOS n'a pas RegDeleteTreeW) — sans cela, le ProcessRunOnceEx
d'`explorer` lance « rundll32 iernonce.dll RunOnceExProcess » au premier démarrage, et ce rundll32, sans `iernonce.dll`
sur le disque, s'arrête sur sa boîte « LoadLibrary failed » sans jamais revenir : le démarrage d'`explorer` reste
suspendu (la race a coûté le scénario `logon`, en attente du bureau jusqu'au délai ; le scénario l'interdit
désormais). La fenêtre d'appartement de COM n'était pas créée non
plus (`combase` apartment.c : « CreateWindow failed with error 1400 ») : chaque bureau a maintenant sa fenêtre des
messages (`win32k::window::create_message_window`, `spwndMessage`, `FNID_MESSAGEWND`), dont les fenêtres créées avec
`HWND_MESSAGE` sont les enfants (cachées, hors des fenêtres de premier niveau ; scénario `gui`). En chemin, CopyFileW
de `minoinit` échouait (erreur 998) selon la profondeur de sa pile : NtSetInformationFile(FileBasicInformation)
exigeait un tampon aligné sur 8 octets, que les compilateurs x86 ne garantissent pas à une structure posée sur la
pile ; 4 suffisent maintenant, comme pour les autres valeurs de 64 bits (scénario `cmd`, `concmd1.c`).

**Le premier lancement a mis au jour un bogue du noyau.** `explorer` mourait (`c0000096`, une instruction privilégiée à
l'adresse `0x006E0057`) dans la création de sa barre des tâches. Ses registres sauvés portaient les mots successifs de
« Shell_TrayWnd » en UTF-16 : EBX « l_ », EDI « Tr », EBP « ay », et l'adresse de retour « Wn ». NtUserGetAtomName
prend une UNICODE_STRING (`pustrName`, useratom.c), que `user32` pose sur sa pile quand une classe est donnée par
son atome (ClassNameToVersion, VersionRegisterClass, autour de CreateWindowEx et de RegisterClass) ; Mino la prenait
pour le tampon et y écrivait le nom entier, au-delà de ses 8 octets. Le même motif (« SHELLDLL_DefView » sur la pile)
faisait planter la boîte Enregistrer sous du Bloc-notes avant la PR 127. NtUserGetAtomName suit maintenant
useratom.c :

- le nom vient de la table de USER comme RtlQueryAtomInAtomTable le rend (`win32k::atom::query_name`) : 255
  caractères au plus (IntGetAtomName), « #n » pour un atome entier (NtQueryInformationAtom aussi, qui rendait les
  chiffres sans « # ») ;
- la UNICODE_STRING est lue, son tampon sondé sur `MaximumLength` ; le nom y est tronqué pour laisser la place du nul
  (`win32k::atom::copied_name_units`), rien sans cette place ; le service rend le nombre de caractères copiés ;
- 0 pour un thread sans bureau (IntGetAtomName) ; 0 et la dernière erreur pour un atome inconnu ou une adresse fautive.

**La correction a montré deux autres écarts, dans la boîte Enregistrer sous du Bloc-notes.** Tant que la pile de
`user32` était écrasée, la création de la vue de dossier (CDefView, « SHELLDLL_DefView ») échouait sans bruit et la
boîte n'avait pas de liste ; `notepad-save` passait ainsi. La vue créée, deux écarts du noyau l'ont arrêtée :

- **SendMessage vers une fenêtre qui n'existe pas rendait une valeur au hasard.** CDefView compte les colonnes de
  l'en-tête de sa liste (`Header_GetItemCount(ListView_GetHeader(...))`) alors que la liste n'a pas encore d'en-tête :
  SendMessageW(NULL, HDM_GETITEMCOUNT). `user32` (SendMessageW, SendMessageA) passe au noyau l'adresse d'une variable
  `Result` qu'il n'initialise pas et la rend telle quelle. ReactOS (NtUserMessageCall, FNID_SENDMESSAGE) y écrit
  toujours la valeur de co_IntDoSendMessage, 0 pour une fenêtre inconnue (`ERROR_INVALID_WINDOW_HANDLE`), et rend
  TRUE ; Mino rendait FALSE sans l'écrire. CDefView prenait donc des colonnes pour existantes, les modifiait
  (LVM_SETCOLUMN) au lieu de les insérer, et l'assertion `MapFolderColumnToListColumn(0)` (CDefView.cpp:1178)
  arrêtait le Bloc-notes. NtUserMessageCall(FNID_SENDMESSAGE) suit maintenant ReactOS (`sys::message`,
  `send_message_result`) : TRUE et 0 si l'envoi échoue, avec son erreur ; FALSE seulement si `ResultInfo` est fautif.
- **Une fenêtre déjà active était réactivée, et perdait le focus.** comdlg32 redimensionne sa boîte (ArrangeCtrlPositions :
  SetWindowPos sans SWP_NOACTIVATE). Mino ne tenait une fenêtre pour déjà active que si elle avait aussi le focus ;
  celui de la boîte était sur le champ du nom : WM_NCACTIVATE, WM_ACTIVATE, puis le focus à la boîte elle-même, que
  DefDlgProc rendait à son premier contrôle, la liste « Enregistrer dans ». Les touches tapées après Alt+N y
  choisissaient « Poste de travail », et le champ ne gardait que la dernière lettre : « Path does not exist ».
  ReactOS (co_IntSetActiveWindow) ne fait rien pour une fenêtre déjà active ; après WM_ACTIVATE, il ne donne le focus
  à la fenêtre que s'il n'est pas déjà dans l'une de ses filles (IntGetNonChildAncestor). `win32k::input::activate`
  fait de même (`focus_is_in`).

**Le thread du bureau : MsgWaitForMultipleObjects.** CDesktopThread::Initialize attend son thread du bureau et
l'événement que celui-ci signale une fois le bureau créé, par MsgWaitForMultipleObjects (`desktop.cpp`). `user32`
(RealMsgWaitForMultipleObjectsEx) y ajoute l'événement de la file du thread, qu'il demande par
NtUserCallOneParam(ONEPARAM_ROUTINE_GETINPUTEVENT, 0x27 ; IntMsqSetWakeMask), puis efface le masque de réveil
(NOPARAM_ROUTINE_MSQCLEARWAKEMASK, 0x03). Mino n'avait ni l'un ni l'autre : WAIT_FAILED tout de suite, E_FAIL
(`desktop.cpp:193`), et Initialize remettait le plateau à NULL avant que le thread du bureau ne s'en serve
(l'assertion d'ATL, atlcomcli.h:208, `p != 0`). Comme InitThreadCallback, chaque thread GUI reçoit maintenant à sa
conversion un handle (EVENT_ALL_ACCESS) sur l'événement de sa file (`hEventQueueClient`,
`win32k::gui::ThreadInfo::queue_event_handle`), fermé à sa fin s'il le désigne encore ; IntMsqSetWakeMask
(`win32k::queue::input_event`) rend ce handle et signale l'événement si la file a déjà changé pour le masque demandé
(ou, MWMO_INPUTAVAILABLE, si l'un de ses bits est levé). La file de Mino n'a pas de masque de réveil (son événement
est signalé à chaque message) : NOPARAM_ROUTINE_MSQCLEARWAKEMASK n'a rien à défaire. ReactOS y remet aussi
`fsWakeBits` à zéro (« very hacky ») ; Mino ne le fait pas, ses bits de réveil suivent ce que tient la file.

**La fenêtre du shell : NtUserSetShellWindowEx.** Le thread du bureau crée alors le bureau d'`explorer` (« Progman »,
sa vue de dossier sur le Bureau de l'utilisateur et de All Users) et déclare sa fenêtre celle du shell
(`win32k::shell`, comme `window.c`) : une fois par station (ShellWindow, ShellListView), dans le `DESKTOPINFO` du
bureau (`hShellWindow`, `spwndShell`, `spwndBkGnd`, `ppiShellProcess`, que `user32` lit pour GetShellWindow), et
la fenêtre du shell passe au bas de l'ordre Z (`WNDS2_BOTTOMMOST`), que SetWindowPos ne lui fait plus quitter
(UserGetShellWindow dans co_WinPosSetWindowPos). Détruite, elle quitte la station et le `DESKTOPINFO`. Ctrl+Échap
devient son raccourci (WM_SYSCOMMAND SC_TASKLIST, voir plus bas « Ctrl+Alt+Suppr » et « Le menu Démarrer au
clavier »).

**Ce qu'une fenêtre découvre en changeant seulement de rang.** Le bureau d'`explorer`, d'abord au-dessus de tout,
avait recouvert la barre des tâches ; passé au fond, il ne la découvrait pas : SetWindowPos tenait pour découvert
l'ancien rectangle moins le nouveau, vide quand seul l'ordre Z change. Comme co_WinPosSetWindowPos
(co_VIS_WindowLayoutChanged de VisBefore moins VisAfter), `win32k::winpos::set_window_pos` compare maintenant ce qu'on
voyait de la fenêtre avant et après, ses sœurs au-dessus déduites (`paint::visible_region`) : la barre des tâches
se repeint.

**La station d'un chemin de bureau sans station.** NtUserSetShellWindowEx prend la station du processus ; celui
d'`explorer` n'en avait pas : `msgina` donne à `userinit`, puis à `explorer`, le chemin `Default`, sans station, que
win32k refusait (STATUS_NOT_IMPLEMENTED, « no startup desktop »). Le bureau restait alors au-dessus de tout, et
une fois son fond peint, il couvrait la barre des tâches. Comme IntResolveDesktop, `win32k::startup::resolve_desktop`
prend maintenant la station héritée du processus (ObFindHandleForObject, `ob::HandleTable::find_by_type`) si son
interactivité (`!WSS_NOIO`) correspond à son droit sur WinSta0, sinon WinSta0 s'il y a droit (le LUID de son
utilisateur, ou System avec des handles hérités) (`default_station`). Pas encore : la station des services
(`Service-0x…$`), dont `services.exe` et `lsass.exe` restent privés comme avant, et le bureau hérité d'un chemin
sans bureau (`Default` à la place).

**Le fond du bureau : NtUserPaintDesktop.** `explorer` peint le fond de son bureau par PaintDesktop. Comme
IntPaintDesktop sans papier peint (`win32k::desktop::paint_desktop`), la boîte de découpage du DC prend le pinceau
de la classe de la fenêtre du bureau, COLOR_BACKGROUND (la classe garde la forme « couleur + 1 », ramenée au pinceau
public de la couleur), par PATCOPY, sans changer le pinceau choisi dans le DC. Le papier peint est venu le 2026-12-30
([`m6-affichage.md`](m6-affichage.md)). Pas encore : le texte de version (PaintDesktopVersion), le fond noir du mode
sans échec.

**Les DC pris pendant qu'une fenêtre bouge.** `explorer` prend le DC de son bureau quand celui-ci est au-dessus de
tout, et le garde. Comme DceResetActiveDCEs, `win32k::dce::reset_active_dcs` refait après chaque SetWindowPos la
région visible de chaque DC du cache pris pour une fenêtre ; ceux de la fenêtre déplacée ou de ses filles suivent
son coin, et la région qui les coupe, gardée à leur prise, est décalée d'autant.

**Le bouton Démarrer : DeferWindowPos.** La barre des tâches place son bouton Démarrer, son site de bandes et sa
zone de notification par BeginDeferWindowPos, DeferWindowPos et EndDeferWindowPos (traywnd.cpp, AlignControls), que
Mino n'avait pas (« BeginDeferWindowPos failed. lastErr=120 », traywnd.cpp:1705) : le bouton, créé de taille nulle,
le restait. Comme `simplecall.c` et `winpos.c` (`win32k::deferpos`) : BeginDeferWindowPos
(NtUserCallOneParam, ONEPARAM_ROUTINE_BEGINDEFERWNDPOS, 0x1E) rend un lot, objet USER `TYPE_SETWINDOWPOS` du
processus (rendu à sa fin) ; DeferWindowPos (NtUserDeferWindowPos) y range un déplacement par fenêtre, un second
déplacement de la même fenêtre se fondant dans le premier (IntDeferWindowPos : ce que le second change remplace, ses
`SWP_NO*` ne restent que si les deux les portaient) ; EndDeferWindowPos (NtUserEndDeferWindowPosEx) les fait l'un après
l'autre par SetWindowPos, saute une fenêtre détruite entre-temps, s'arrête au premier échec et rend le lot. Les
drapeaux et les fenêtres refusés le sont comme dans ReactOS (`ERROR_INVALID_FLAGS`, `ERROR_INVALID_PARAMETER`,
`ERROR_INVALID_DWP_HANDLE`, le bureau et sa fenêtre des messages). La barre appelle aussi NtUserSetWindowRgn sans région
(un seul moniteur) : la fenêtre n'en a pas, son cadre se recalcule (SetWindowPos, SWP_FRAMECHANGED ; elle passait alors
en tête de ses sœurs, comme dans ReactOS, ce que l'étape 63 de [`m6-fenetres.md`](m6-fenetres.md) a changé), et
NtUserRemoveProp (UserRemoveProp, la liste des propriétés republiée dans le tas partagé). Le bouton Démarrer est
maintenant à gauche de la barre, (2, 776)-(66, 796), le bouton de `user32` avec son texte « Start » : pas encore son
logo, ni le thème de comctl32 6, faute de l'assemblage côte à côte `Microsoft.Windows.Common-Controls` 6.0 (« Could not
find dependent assembly ») et des listes d'images (le logo est là depuis les thèmes visuels :
[`m6-affichage.md`](m6-affichage.md#les-thèmes-visuels)). Pas encore : EndDeferWindowPos asynchrone.

**Le menu Démarrer attendait les icônes.** Avec les classes COM de la PR 133, `explorer` crée son menu Démarrer
pendant la création de sa barre (CTrayWindow::OnCreate, CreateStartMenu : les dossiers `Start Menu` de
l'utilisateur et de All Users parcourus), mais ses barres d'outils demandent la liste d'images du système
(CMenuToolbars.cpp:356, SHGetImageList), que `shell32` ne pouvait pas créer sans les icônes (« Failed to add
IDI_SHELL_DOCUMENT icon to cache ») : SHGetImageList appelait QueryInterface d'une liste NULL (une lecture en 0 dans
`shell32`, RVA `0xF4533`), que `user32` rattrapait (« Exception when calling unicode WndProc ... Msg 1 ») ; OnCreate
s'arrêtait là, sans site de bandes ni zone de notification, et un clic sur Démarrer donnait traywnd.cpp:2997 (E_FAIL)
et l'assertion d'ATL atlwin.h:1124. La branche des icônes (`claude/blissful-herschel-4bf0cc`, fusionnée ici :
NtUserGetIconInfo, GetDIBits, StretchBlt, NtGdiCreateDIBitmapInternal, NtGdiAlphaBlend, les images de `comctl32`,
`shell32` enregistré) lève ce blocage.

**Le bureau, la barre des tâches et le menu Démarrer.** `explorer` crée maintenant toute sa barre : le bouton
Démarrer, le site de bandes, la zone de notification et son horloge ; son bureau montre ses quatre icônes (My
Documents, My Computer, My Network Places, Recycle Bin). Un clic sur le bouton Démarrer (la souris de QEMU, scénario
`logon`) poste TWM_OPENSTARTMENU à la barre, qui ouvre son menu (CMenuDeskBar::Popup : la fenêtre « BaseBar »,
SetWindowPos HWND_TOPMOST, SWP_SHOWWINDOW) au-dessus du bouton, en (2, 498)-(175, 776), et enfonce le bouton
(BM_SETSTATE) : Programs, Documents, Settings, Search, Help and Support, Run..., Shut Down..., avec leurs icônes et le
bandeau. **Le premier critère du M6 est atteint.**

Écarts et dettes vus en chemin :

- **Le menu met 15 à 30 s à paraître la première fois.** Chacune de ses icônes fait créer par `shell32` une section de
  données de `shell32.dll` (NtCreateSection, `SEC_COMMIT`, pour LoadImage), et Mino copie le fichier entier dans
  chaque section (`sys::section`, `io_manager::File::read_all` : 10,9 Mo lus en PIO sur le disque ATA à chaque fois).
  NT partage une seule *control area* par fichier entre ses sections ; Mino en est loin. Tâche : une copie par fichier
  (ou des pages lues à la demande), pour toutes les sections d'un même fichier. Le scénario `logon` attend le menu
  jusqu'à 120 s (`screen-wait`).
- Le suivi du menu par la souris et le clavier n'est pas vérifié : `shell32` (CMenuFocusManager) pose des crochets
  WH_GETMESSAGE et WH_MSGFILTER (SetWindowsHookEx, pas encore).
- En chemin : NtUserSystemParametersInfo (classes 0x14 SPI_SETDESKWALLPAPER, 0x2B et 0x2C MINIMIZEDMETRICS, 0x2F et
  0x30 WORKAREA, 0x42, 0x100A), NtUserCallHwnd (0x48), NtUserCallHwndOpt (0x4B), NtUserGetAncestor,
  NtUserGetDoubleClickTime, NtUserFindWindowEx, NtUserSetParent, NtUserRegisterHotKey (fait depuis : `win32k::hotkey`),
  NtUserGetSystemMenu,
  NtUserCallOneParam (0x28 GETKEYBOARDLAYOUT, 0x31 MESSAGEBEEP), NtQueryInformationThread (classe 0x10),
  NtNotifyChangeDirectoryFile (« ReadDirectoryChangesW ... failed », le bureau ne suit pas son dossier). La fenêtre
  « Progman » mesure (1, 0)-(32768, 32767) : la taille de l'écran virtuel qu'il demande est à vérifier
  (SM_CXVIRTUALSCREEN, SM_XVIRTUALSCREEN). Le bouton Démarrer n'avait pas son logo (comctl32 6, l'assemblage côte à côte
  manquait) ; il l'a depuis les thèmes visuels.

**Le menu Démarrer s'ouvre et suit la souris : les crochets.** Avec les icônes (PR 135), un clic sur Démarrer crée
le menu (ses barres d'outils, leurs icônes, sa fenêtre CMenuDeskBar montrée au-dessus de la barre), mais le menu
restait inerte : son suivi est celui de `shell32` (CMenuFocusManager), qui pose un crochet WH_GETMESSAGE sur son
thread, prend la capture et regarde chaque message de la souris avant que GetMessage le rende (WindowFromPoint,
GetAncestor, TB_HITTEST, puis WM_USER_CHANGETRACKEDITEM à la barre d'outils sous la souris). `win32k::hook` (`hook.c`
et `callback.c` de ReactOS) : un crochet est un objet USER (`TYPE_HOOK`) dans le tas du bureau
(`abi::user::Hook32`, dont CallNextHookEx de `user32` lit `phkNext`, `HookId` et `Ansi`), dans la chaîne de son
thread et de son type, ou dans celle du bureau pour un crochet global ; `fsHooks` dans le `CLIENTINFO` et le
`DESKTOPINFO` (`user32` le teste : CallMsgFilter) ; NtUserSetWindowsHookEx (les refus de ReactOS),
NtUserSetWindowsHookAW, NtUserUnhookWindowsHookEx, NtUserCallNextHookEx (le crochet courant du thread et
`phkCurrent`), NtUserCallMsgFilter ; la procédure appelée par `user32` (USER32_CALLBACK_HOOKPROC, le MSG après
HOOKPROC_CALLBACK_ARGUMENTS, relu pour WH_GETMESSAGE). WH_GETMESSAGE est appelé par `queue::peek` (PeekMessage,
GetMessage et les boucles du noyau, comme co_IntGetPeekMessage), WH_SYSMSGFILTER puis WH_MSGFILTER par la boucle des
menus (MSGF_MENU) ; les autres types se posent sans être appelés (journalisé une fois par type). Un crochet part avec
le thread qu'il accroche, avec celui qui l'a posé (ReactOS : le premier seul) ou avec son processus. Et ce que le
crochet du menu demande : NtUserWindowFromPoint (`win32k::mouse::window_from_point`, co_WinPosSearchChildren : une
fille transparente à la souris, désactivée ou cachée laisse le point à son parent, le bureau hors de toute fenêtre),
NtUserGetAncestor (`win32k::window::ancestor`), NtUserGetForegroundWindow et SetForegroundWindow (NtUserCallHwndLock
0x5B : la fenêtre de premier niveau activée). Dans la VM, le menu s'ouvre, le survol de « Programs » ouvre son
sous-menu et un clic exécute l'item. La première ouverture prenait 55 s dans VirtualBox : `shell32` ouvre
`shell32.dll` (11 Mio) comme fichier de données pour chaque icône, et NtCreateSection relisait le fichier entier, une
commande ATA par secteur (14 fois, 55,2 s) ; la branche `claude/file-read-speed` (le partage des octets d'un fichier
entre ses sections, `io::section_cache`) la ramène à 75 ms. Les suivantes sont immédiates (0,13 s) ; le sous-menu de
« Programs », dont le dossier est vide, s'ouvre sans son item « (Empty) » dessiné, à vérifier. Un item de dossier tuait `explorer` (`int 3`, 80000003, NtRaiseHardError absent) : la liste
d'autocomplétion de la barre d'adresse (CAutoComplete de `browseui`, par SHAutoComplete de `shlwapi`) crée deux
contrôles ScrollBar, et ATL sous-classe sa poignée de taille par SetWindowLongPtr(GWLP_WNDPROC), que win32k refusait
pour une fenêtre à procédure du serveur. La liste n'était pas créée, CAutoComplete se relâchait une fois de trop, et
SHAutoComplete appelait une méthode virtuelle pure de l'objet détruit. Faits : SB_CTL et le sous-classement d'une
fenêtre à procédure du serveur (étape 33 de [`m6-fenetres.md`](m6-fenetres.md), scénario `scroll-control`). La
fenêtre « My Documents » s'ouvre alors, avec son titre, ses menus et sa barre d'outils ; sa barre d'adresse et sa vue
des fichiers restaient vides : le `comctl32` de ReactOS demande SPI_GETNONCLIENTMETRICS avec la structure de Vista
(504 octets), que Mino refusait, et le ReBar de la barre d'adresse se faisait une police de n'importe quoi, haute
de 32767 pixels, qui poussait la vue hors de la fenêtre. Accepter les 504 octets, NtUserGetComboBoxInfo,
NtUserLockWindowUpdate et NtUserDrawCaption : la fenêtre montre sa barre d'adresse et ses fichiers (étape 36 de
[`m6-fenetres.md`](m6-fenetres.md), scénarios `rebar`, `caption`, `folder-view`). Pas encore, vus en chemin : NtUserTrackMouseEvent, SPI_GETMENUSHOWDELAY
(0x6A : le sous-menu s'ouvre sans délai), NtUserGetDoubleClickTime, NtUserCallNoParam 9, NtUserGetThreadState 0xB.

**Ctrl+Alt+Suppr : les raccourcis clavier.** L'écran de ReactOS qui demande Ctrl+Alt+Suppr (l'invite de `msgina`
quand l'ouverture automatique ne s'applique pas : après une fermeture de session, l'autologon ne servant qu'une
fois, Maj enfoncée, ou un poste verrouillé) ne réagissait pas : `winlogon` attend la SAS comme un raccourci de sa
fenêtre SAS (RegisterHotKeys de `sas.c` : MOD_CONTROL | MOD_ALT et VK_DELETE, puis Ctrl+Maj+Échap, Win+L, Win+U), et
NtUserRegisterHotKey manquait (« WL: Unable to register Ctrl+Alt+Del hotkey »). `win32k::hotkey` (hotkey.c) :
NtUserRegisterHotKey, NtUserUnregisterHotKey ; le thread d'entrée brute présente chaque touche
(co_UserProcessHotKeys, après l'état asynchrone du clavier) : la touche d'un raccourci avec ses modificateurs poste
WM_HOTKEY (son identifiant, MAKELONG(modificateurs, touche)) à sa fenêtre ou à son thread, sans message de touche ;
des modificateurs seuls partent à leur relâchement. Les raccourcis d'une fenêtre partent avec elle, ceux d'un thread
à sa fin. Un écart voulu : UnregisterHotKey sans fenêtre ne retire que ceux du thread appelant (ReactOS : ceux de tous
les threads). Dans la session d'`explorer`, Ctrl+Alt+Suppr ouvre la boîte « Security » de `msgina` (sur le bureau
Winlogon) ; « Lock Computer » donne « Computer Locked… Press Ctrl-Alt-Del to unlock », et Ctrl+Alt+Suppr y ouvre
« Unlock Computer » (le nom d'utilisateur rempli). Les raccourcis de la barre des tâches (Win+R, Win+E, Win+D…)
marchent : Win+R ouvre « Run ». La fenêtre du shell reçoit Ctrl+Échap (NtUserSetShellWindowEx :
UserRegisterHotKey(SC_TASKLIST), WM_SYSCOMMAND SC_TASKLIST) ; le menu Démarrer, lui, ne s'ouvrait pas (voir plus bas
« Le menu Démarrer au clavier »). Vus en chemin, pas faits :
EnableWindow (NtUserCallTwoParam 0x60, TWOPARAM_ROUTINE_ENABLEWINDOW), NtUserAlterWindowStyle,
Tab dans la boîte « Security » (le focus ne change pas : DefWindowProc de WM_KEYDOWN, journalisé), le texte
« Logon Information » vide.

**Les sous-menus du menu Démarrer : NtUserSetParent** (le 2026-11-21, vu sous VirtualBox). Programs s'ouvrait en
une boîte vide, figée. `shell32` (CMenuToolbarBase::CreateToolbar) crée la barre d'outils du sous-menu, puis un pager
(`WC_PAGESCROLLER`) à côté d'elle, et l'y range par `SetParent(toolbar, pager)` ; NtUserSetParent n'avait pas de
handler : la barre restait la sœur du pager, qui, créé après elle, la couvrait au même endroit. Elle énumérait bien
les deux dossiers Programs et peignait ses entrées (icônes, texte), toutes découpées par sa sœur (`WS_CLIPSIBLINGS`).
Trouvé par une trace temporaire des services d'`explorer` (jamais commitée). NtUserSetParent est fait comme
co_IntSetParent de ReactOS (`win32k::winpos::set_parent`) : cachée, déliée, liée en tête de ses nouvelles sœurs
(`HWND_TOP` sous le bureau, sinon `HWND_TOPMOST`), placée au même point de la zone cliente du nouveau parent,
remontrée ; NULL vaut le bureau, `HWND_MESSAGE` sa fenêtre des messages. Pas encore : UserAttachThreadInput entre les
threads d'une fille et de son parent. Scénario `start-programs` (Démarrer → Programs : l'icône de dossier et le
texte d'« Administrative Tools » et de « Startup » lus à l'écran ; il échoue sans le handler).

**Le menu Démarrer au clavier : Ctrl+Échap et la touche Windows** (M9, le 2026-12-28). Un PC dont ni le pavé tactile ni
la souris n'ont de pilote n'a que le clavier. Win+R et Win+E marchaient, mais aucune des deux touches n'ouvrait le menu,
qu'un clic sur Démarrer ouvrait. Les deux manques étaient dans Mino, pas dans ReactOS :

| Touche | Ce qui manquait | Ce que fait Mino (`win32k::hotkey` ; `hotkey.c` de ReactOS, comme spécification) |
|---|---|---|
| Ctrl+Échap | HSHELL_TASKMAN, le code des crochets du shell que la liste des tâches d'`explorer` attend pour dire à sa barre d'ouvrir le menu. Mino ne postait que WM_SYSCOMMAND SC_TASKLIST au bureau d'`explorer`, dont DefWindowProc lance un `taskman.exe` que ReactOS n'a pas | les deux messages |
| La touche Windows seule | le raccourci du système lui-même (IDHK_WINKEY) : MOD_WIN sans autre touche, au relâchement | la même chose que Ctrl+Échap, à la fenêtre du shell du moment (`WINDOWS_KEY`) ; un programme ne peut ni le poser ni le retirer, et il survit à un `explorer` relancé |

Win+R, Win+E et les autres n'ouvrent pas le menu : une touche enfoncée entre-temps annule la touche Windows seule. Son
relâchement reste une touche ordinaire pour la fenêtre au premier plan. `explorer` ouvre le menu s'il est fermé, le ferme
s'il est ouvert.

**Écarts voulus avec ReactOS** : un crochet WH_KEYBOARD_LL qui avale Échap ou la touche Windows empêche le menu de
s'ouvrir. C'est ainsi qu'un jeu en plein écran les neutralise ; chez ReactOS, un raccourci voit toute touche, comme encore
dans Mino pour les autres raccourcis. Et sans shell, la touche Windows ne fait rien.

**Gardé comme ReactOS** : Ctrl+Échap tenues se répètent, et chaque répétition ouvre ou ferme le menu (lu dans le code, pas
essayé).

Scénario `start-menu-keys` (`tests/native/startmn1.c`), sur le bureau d'`explorer` : Win+R lance un programme qui guette
la fenêtre du menu ; chaque touche l'ouvre et Échap le ferme, d'abord avec la fenêtre du programme au premier plan,
puis avec le bureau ; la fenêtre d'avant revient au premier plan. Sur le noyau d'avant, aucune des deux touches ne
l'ouvre. Scénario `shell-hooks`, étapes 11 à 16, sans `explorer` : ce que reçoivent la fenêtre du shell, la fenêtre
inscrite et celle du premier plan. À la main, sous QEMU : les flèches choisissent un item, → ouvre un sous-menu, Entrée
sur « Run... » ouvre sa boîte.

## Les droits des comptes (M7, le 2026-11-23)

Le second critère du M7 demande une session qui s'arrête : ExitWindowsEx demande `SeShutdownPrivilege` actif dans le
jeton de l'appelant. Celui d'`Administrator` n'avait aucun privilège : RtlAdjustPrivilege(SeShutdownPrivilege)
rendait `STATUS_PRIVILEGE_NOT_HELD` (« Failed to assign all privileges » de `rtl/priv.c`).

`lsasrv` donne à un jeton de logon les privilèges des comptes LSA de ses groupes (LsapSetPrivileges : LsarOpenAccount
pour chaque SID, puis LsarEnumeratePrivilegesAccount). Ces comptes, c'est l'installation de ReactOS qui les crée
(InstallSecurity de `syssetup`, InstallPrivileges) : chaque ligne de `[Privilege Rights]` de `defltwk.inf` est donnée
à ses SID et à ses noms par LsaAddAccountRights. Mino installe par `minoinit`, qui ne le faisait pas ; la base de la
LSA (la ruche SECURITY) n'avait donc aucun compte.

`minoinit` le fait maintenant, juste après avoir attendu les comptes de la SAM :
- `defltwk.inf` est sur le disque de démarrage, dans `WINDOWS\INF` (`xtask/src/userland.rs`, `INFS`) ;
- `minoinit` lit sa section `[Privilege Rights]` lui-même (pas de `setupapi.dll` sur le disque). Un champ `*S-…`
  est un SID (ConvertStringSidToSidW) ; un nom, donné ou pris de `[Strings]` (`%SceInfGuest%`), devient un SID par
  LsaLookupNames2 ;
- chaque droit est donné par LsaAddAccountRights. Un droit refusé est journalisé sans arrêter l'installation, comme
  `syssetup`.

Les 51 droits du fichier sont donnés. Le jeton d'`Administrator` a ensuite les 20 privilèges des Administrateurs,
dont `SeChangeNotifyPrivilege`, `SeCreateGlobalPrivilege` et `SeImpersonatePrivilege` actifs par défaut (ce que
LsapSetPrivileges en fait). `SeShutdownPrivilege` est présent, inactif, et s'active.

Scénario `session-privileges` (`tests/native/priv1.c` comme shell d'`Administrator`, AMD et Intel) : les privilèges
du jeton par leur nom et leurs attributs, puis RtlAdjustPrivilege(SeShutdownPrivilege). Sans l'étape de `minoinit`
(une mutation), le jeton n'a aucun privilège et le scénario échoue.

## La fin de session et l'arrêt (M7, le 2026-11-23)

Un programme de la session demande l'arrêt par ExitWindowsEx(EWX_SHUTDOWN | EWX_POWEROFF). Le chemin suit
ReactOS (`user32/misc/exit.c`, `winsrv/usersrv/shutdown.c`, `ntuser/shutdown.c`, `winlogon/sas.c`, comme
spécification) :

1. `user32` passe la demande à `csrss` (SrvExitWindowsEx de `winsrv`). Son thread va sur le bureau d'entrée
   (NtUserSetInformationThread, `UserThreadUseActiveDesktop`), puis demande à win32k d'ouvrir la fin
   (`UserThreadInitiateShutdown`).
2. win32k (`win32k::shutdown`, UserInitiateShutdown). Ce n'est pas le processus de logon qui demande : il lui faut
   une station avec WINSTA_EXITWINDOWS, et `SeShutdownPrivilege` actif chez `csrss`, qui emprunte son identité (sinon
   `STATUS_PRIVILEGE_NOT_HELD`). win32k poste alors WM_LOGONNOTIFY (LN_LOGOFF, les drapeaux) à la fenêtre SAS de
   `winlogon`, et répond `STATUS_PENDING`. ExitWindowsEx rend TRUE.
3. `winlogon` ferme la session (HandleLogoff). Son thread de fin prend des attributs de sécurité faits par
   SetEntriesInAcl, qui charge `ntmarta.dll` par son nom. Ce thread emprunte l'identité de l'utilisateur et appelle
   ExitWindowsEx(EWX_CALLER_WINLOGON | EWX_LOGOFF). Cette fois, win32k garde les drapeaux et répond
   `STATUS_SUCCESS`.
4. `csrss` ferme les processus de la session (CsrShutdownProcesses). Pour chaque thread d'un processus GUI, `winsrv`
   envoie WM_CLIENTSHUTDOWN à sa fenêtre de premier niveau, avec `MCS_QUERYENDSESSION`, puis `MCS_ENDSESSION`.
   Le DefWindowProc de win32k (`defwnd::end_session_messages`, IntClientShutdown) en fait WM_QUERYENDSESSION, puis
   WM_ENDSESSION, envoyés aux enfants puis à la fenêtre ; les minuteries partent avec la fin. Puis `csrss` termine le
   processus.
5. `csrss` dit la fin à win32k (`UserThreadEndShutdown`), qui la redit à `winlogon` (LN_LOGOFF, ou
   LN_LOGOFF_CANCELED et le statut) ; « We are logged off ».
6. `winlogon` arrête le système (HandleShutdown). Son ExitWindowsEx(EWX_SHUTDOWN | EWX_FORCE | EWX_POWEROFF) ferme
   les autres processus, puis NtShutdownSystem(ShutdownPowerOff) réécrit ruches et volumes et éteint la machine.

Ce qui manquait, mesuré par le scénario `session-shutdown` à chaque étape :
- `csrss` s'arrêtait sur « Failed to set thread desktop! ». NtUserSetInformationThread n'avait que la classe 10 (le
  port d'API) ; il a maintenant les classes 5, 6, 7 et 9 (`sys::user`). Le bureau d'entrée passe par un handle de
  `csrss` : le premier qu'il a sur l'objet (`ob::HandleTable::find_object`, ObFindHandleForObject), ou un handle
  ouvert sans droit (IntGetDesktopObjectHandle).
- `winlogon` s'arrêtait sur « Failed to create Logoff security descriptor » : `ntmarta.dll` n'était pas sur le
  disque (`xtask/src/userland.rs`).
- WM_CLIENTSHUTDOWN n'avait pas de traitement : la fenêtre ne recevait ni WM_QUERYENDSESSION ni WM_ENDSESSION avant
  d'être terminée.

Scénario `session-shutdown` (`tests/native/shutdn1.c` comme shell d'`Administrator`, AMD et Intel) : une fenêtre,
SeShutdownPrivilege activé, ExitWindowsEx ; la fenêtre reçoit WM_QUERYENDSESSION, puis WM_ENDSESSION ; « We are
logged off », « Shutting down NT... », NtShutdownSystem(power off) et la réécriture des ruches et des volumes. Sans
le traitement de WM_CLIENTSHUTDOWN (une mutation), la fenêtre ne reçoit rien et le scénario échoue. Les deux
autres manques ont été vus faire échouer le scénario avant leur correctif. Hôte : `win32k::shutdown` (la décision
d'UserInitiateShutdown, le message à `winlogon`), `defwnd::end_session_messages`, `ob::HandleTable::find_object`.

### L'arrêt du menu Démarrer éteint le PC (M9, le 2026-12-28)

Le menu Démarrer arrêtait Mino sans éteindre la machine. Le `shell32` de ReactOS n'y demande qu'EWX_SHUTDOWN ; `winlogon`
en fait NtShutdownSystem(ShutdownNoReboot), et la machine reste allumée. Or depuis le SP1 d'XP, EWX_SHUTDOWN éteint aussi une
machine qui sait s'éteindre
([documentation d'ExitWindowsEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-exitwindowsex)), et
Mino est un XP SP2 (ADR-003).

- **La demande** : `win32k::shutdown::decide` ajoute EWX_POWEROFF à un arrêt qui n'est pas un redémarrage, si `hal::acpi` a trouvé
  de quoi éteindre la machine. **Un écart avec le win32k de ReactOS**, qui rend les drapeaux tels quels. ShutdownNoReboot, demandé
  directement au noyau, laisse toujours la machine allumée.
- **L'extinction** (`hal::power`). La FADT dit si la machine reste éteinte alors que des événements généraux (GPE) sont armés
  (REMOTE_POWER_ON_CAPABLE, ACPI 3.0, 5.2.9). Sans ce drapeau, un faux réveil peut la rallumer aussitôt : Mino les désarme donc
  avant d'entrer en S5. Le PC du mainteneur ne l'a pas. Aucun essai ne le montre : QEMU et VirtualBox s'éteignent dans les deux
  cas.
- **Une machine qui reste allumée** le dit : l'écran s'efface, « It is now safe to turn off your computer. », et pourquoi (pas
  de `\_S5_`, ou une demande sans effet, avec le port et la valeur). Avant, seul le port série le disait.

Scénario `session-power-off` (`tests/native/shutdn2.c`) : un premier arrêt par EWX_SHUTDOWN seul, que QEMU doit suivre en
s'arrêtant ; le démarrage suivant retrouve le fichier que la session a laissé, puis demande ShutdownNoReboot et montre l'écran.
À la main, le même jour : Démarrer, « Shut Down », OK, sur l'image de clé USB, dans QEMU (`q35`) et dans VirtualBox 7.2 ; les deux
machines s'éteignent. Le programme du scénario annonce sa demande avant de la faire : la fin de session peut le terminer avant
qu'ExitWindowsEx lui revienne.

**Pas vérifié** : un vrai PC. Les tables ACPI du PC du mainteneur (lues le 2026-12-28 depuis son système) ont ce qu'il faut :
`\_S5_` de type 7, PM1a_CNT au port 0x1804, la DSDT sous 4 Gio. Mais Mino n'a pas d'interpréteur AML : la méthode `\_PTS`, par
laquelle un firmware se prépare à l'extinction, n'est pas appelée. La spécification demande au matériel de ne pas compter sur elle
seule (15.3).

### Un PC sans contrôleur PS/2 redémarre (M9, le 2026-12-28)

Mino ne savait redémarrer que par le contrôleur du clavier, le 8042. Un PC récent peut ne pas en avoir : `hal::power::reset` y
écrivait dans le vide, et la machine restait figée, sans un mot. La FADT du PC du mainteneur dit qu'il n'en a pas.

`hal::power::reset` essaie maintenant, une seconde environ chacune, dans cet ordre :

1. **Le registre de la FADT** (RESET_REG et RESET_VALUE, ACPI 3.0, 4.7.3.6), si elle dit qu'il marche (RESET_REG_SUP) et s'il
   est un port d'un octet. Il redémarre toute la machine, alors que le 8042 n'agit que sur le processeur. La spécification permet
   aussi un registre en mémoire ou dans la configuration PCI : Mino ne l'écrit pas, et passe à la suite.
2. **Le 8042**, si la machine en a un (`hal::ps2::controller_present`).
3. **Le registre RC du chipset**, port 0xCF9 (Intel, [fiche 290562 du PIIX4](https://www.intel.com/Assets/PDF/datasheet/290562.pdf),
   4.2.7.4), que gardent ses successeurs.

Le port série nomme chaque voie essayée (« [power] restart: … »). Si la machine tourne encore, l'écran dit de l'éteindre à la
main. **Pas essayé** : ResetSystem, le service de l'UEFI, dont Mino n'appelle aucun service après le chargeur ; et la triple faute,
après laquelle rien ne pourrait plus parler à l'écran.

| Machine | Sa voie | Vérifiée par |
|---|---|---|
| QEMU `pc` (FADT d'ACPI 1.0, sans registre) | le 8042 | `persistence` |
| QEMU `pc` sans 8042 | le port 0xCF9 | `restart-no-ps2` |
| QEMU `q35` sans 8042, disque SATA | la FADT : port 0xCF9, valeur 0xF | `restart-acpi` |
| VirtualBox 7.2, avec son 8042 | la FADT : port 0x4050, valeur 0x10 | à la main : Démarrer, « Shut Down », « Restart » |
| le PC du mainteneur | la FADT : port 0xB2, valeur 0x73 | **pas essayé** |

Les deux scénarios écrivent un fichier, redémarrent, et le relisent. Sur le noyau d'avant, le premier démarrage n'y finit
jamais. Le registre du PC du mainteneur est le port de commande du firmware (SMI_CMD) : c'est le firmware qui redémarre la
machine, ce qu'aucune machine virtuelle ne reproduit.

### Vu en chemin

Sans effet sur l'arrêt : NtQueryInformationProcess(ProcessImageFileName, 0x1b), que `winsrv`
demande pour journaliser le nom d'un processus terminé ; NtUserUnregisterClass (la classe SAS de `winlogon`) ; les
routines `0xFFFF0001` de NtUserCallNoParam et `0xFFFE000E` de NtUserCallOneParam ; NotifyGenericProcessForShutdown de
`consrv`, que ReactOS n'implémente pas (« UNIMPLEMENTED »). `winlogon` charge en vain `beepmidi.dll`, `msacm32.drv`,
`midimap.dll` pour le son de fin de session.

## La pile d'un thread fini (M7, le 2026-11-24)

Un thread qui finit par ExitThread de `kernel32`, ou en revenant de sa fonction (BaseThreadStartup l'appelle), ou
par RtlExitUserThread de `ntdll` (les threads de `csrss`), pose `FreeStackOnTermination` dans son TEB avant
NtTerminateThread. Le noyau doit alors rendre sa pile, de `DeallocationStack` (PspExitThread de ReactOS, avant
MmDeleteTeb). Mino rendait la page du TEB, jamais la pile. Dans un processus qui dure, chaque thread fini laissait
donc :
- la réservation de sa pile (1 Mio d'adresses par défaut) ;
- ses pages committées ;
- un nœud de VAD (48 octets du pool).

Chez `csrss`, le thread d'entrée de chaque console perdait ainsi sa pile ; la mesure du pool d'une session l'a
trouvé.

`ps::ethread::delete_teb` rend maintenant la pile, quand le thread l'a demandé, puis le TEB. Un thread terminé par
TerminateThread ne le demande pas et garde sa pile, comme sur XP.

Scénario `thread-stack` (`tests/native/thrstk1.c`, AMD et Intel) :
- un thread qui revient, puis un qui appelle ExitThread : leur pile est ensuite MEM_FREE ;
- un thread terminé par TerminateThread : sa pile reste committée ;
- 20 threads qui reviennent : 20 piles rendues.

Sans le correctif (une mutation), les piles restent et le scénario échoue.

## Une session sans fuite de pool (M7, le 2026-11-24)

Le second critère du M7 : « une session complète (ouverture, travail, arrêt) se déroule sans erreur fatale ni
fuite de pool mesurable ».

**La mesure.** NtQuerySystemInformation(SystemPoolTagInformation, 22) rend ce que les pools tiennent sous chaque
étiquette, comme ExGetPoolTagInfo : les blocs alloués et rendus depuis le démarrage, et les octets vivants, dans le
pool paginé et le non paginé (`mm::pool::Pool::tag_records`, `mm::pool::merged_tags`, `abi::SystemPoolTag32`).
Presque tout le noyau alloue par l'allocateur de Rust, sous « Rust ».

Le scénario `session-work` (`tests/native/work1.c` comme shell d'`Administrator`) fait des tours d'un même travail
(quatre le 2026-11-24 ; jusqu'à ce que les pools tiennent, depuis [le
2026-12-24](#cent-onze-kilo-octets-dun-coup-le-2026-12-24)) :
- un fichier écrit ;
- `cmd.exe /c copy` (un processus console) ;
- `notepad.exe` qui l'ouvre, puis se ferme sur WM_CLOSE.

Après chaque tour, il lit les pools une fois qu'ils ne bougent plus : trois lectures à 500 ms d'écart qui
s'accordent. Ce qui finit après un processus a eu lieu à ce moment-là : les piles du *reaper*, le ménage de `csrss`
pour un client mort, et les octets d'image que tenait la section de `notepad.exe` (344 Ko, qui allaient et venaient
avec une attente fixe). Le premier tour remplissait les caches, et de la fin du tour 2 à celle du tour 4 les pools
pouvaient grandir de 256 octets au plus. Puis ExitWindowsEx arrête le système (`session-shutdown`).

**Les fuites trouvées**, environ 49 Ko par tour au départ, chacune trouvée par des traces temporaires jamais
commitées (le nombre d'objets de chaque type d'Ob, les allocations vivantes de Rust par taille, la pile d'appels
des tailles qui grandissent, nommée par `llvm-nm`) :
1. **La sonde du noyau gardait chaque processus créé.** C'est la sonde de `smss`, avec la feature `interactive`
   (`ntoskrnl::userland::run_native`). Elle gardait chaque processus de la session, avec son jeton, jusqu'à sa
   propre fin, donc jusqu'à l'arrêt : les objets Process et Token croissaient d'un par processus. Elle ne garde plus
   que ses propres enfants (`csrss`, `winlogon`), les seuls dont elle rapporte la fin. Les images lancées à la main
   (`cargo xtask image --apps`) y perdaient de la mémoire à chaque programme.
2. **La section d'un client de `csrss` restait projetée chez lui.** À l'acceptation d'une connexion LPC, la section
   du client est projetée chez le serveur (NtAcceptConnectPort) ; rien ne défaisait cette vue. Chaque client
   laissait à `csrss` son segment de section, sa table de pages et ses pages. Le port de communication du serveur
   défait maintenant la vue quand il disparaît (`lpc::Port::set_view_release`, LpcpDeletePort de ReactOS :
   `ClientSectionBase`, `MappingProcess`).
3. **La pile d'un thread fini** (la section précédente) : un nœud de VAD par console.

Après les trois correctifs, les tours 2, 3 et 4 finissent sur le même total, octet pour octet, sur AMD et Intel
(quatre runs).

Vérifié par mutation : sans le filtre de la sonde, les pools grandissent de 97 368 octets ; sans la vue défaite, de
1 984 ; le scénario échoue dans les deux cas. La pile a son propre scénario (`thread-stack`).

**Vu, gardé comme ReactOS.** Le thread d'entrée des consoles de `consrv` ferme, en partant, le handle de son propre
bureau. NtUserCloseDesktop le refuse (`ERROR_BUSY`), comme celui de ReactOS. Chaque console qui part laisse donc un
handle de bureau chez `csrss`, sans croissance du pool mesurée sur quatre tours.

### Cent onze kilo-octets d'un coup (le 2026-12-24)

**Le constat.** Sur `main` (`1732a67e`), `session-work` échoue sur AMD et Intel : les pools prennent 111 Ko au tour 3,
puis ne bougent plus au tour 4. La CI ne lançait pas ce scénario.

**La méthode.** Un noyau de diagnostic, jamais fusionné, garde la pile d'appels de chaque bloc vivant et dit après
chaque tour ce qui a changé. La sonde fait 10 tours, puis 40. En CI, dix autres noyaux, choisis dans l'histoire de
`main`, font 10 tours chacun.

**La cause : un cache qui finit de se remplir, pas une fuite.** Un volume FAT monté garde 2 048 secteurs en mémoire
(`io::sector_cache`). Il les prenait un par un, et `C:` en tenait 1 861 à la fin du tour 2. Quand
l'écrivain paresseux réécrit les ruches (SYSTEM fait 200 Ko, SOFTWARE 692 Ko), les 190 places qui restent se prennent
d'un coup : 187 places et leur index font 101 696 des 108 794 octets de ce tour, en CI. À 2 048 le cache est plein, et
en 40 tours le saut ne revient pas. Avec un cache de 16 secteurs, le même tour ne prend plus que 7 098 octets.

**Depuis quand.** Le tour 3 de chaque noyau, sur AMD, en CI :

| Noyau | Tour 3 | Paliers ensuite |
|---|---|---|
| `6d460511` (la mesure du M7, 2026-11-25) | 0 | un de 480 octets au tour 7 |
| avant `6e7f14aa` | +146 | le même |
| `6e7f14aa` (le cache, PR 232, 2026-12-10) | +266 944 | le même |
| avant la PR 247 | +272 434 | ± 480 |
| PR 247 (les services démarrent, 2026-12-13) | +271 560 | 1,5 à 2,4 Ko tous les deux tours |
| PR 263 (2026-12-17) | +115 026 | les mêmes |

Le commit est `6e7f14aa`. Le saut est plus petit depuis la PR 263 : le cache est plus rempli quand la session s'ouvre.
Les 269 536 octets vus une fois le 2026-12-11 (la PR 251) ont la taille, le tour et la date de ce remplissage ; leur
journal n'existe plus, c'est une déduction.

**Un second palier, plus petit.** Depuis la PR 247, `userinit` annonce la session à PlugPlay (CMP_Report_LogOn, par
RPC). `umpnpmgr` demande alors l'identité de l'appelant (FSCTL_PIPE_IMPERSONATE), que NPFS ne sait pas donner. Il
refuse, et `userinit` recommence toutes les 5 s, 30 fois au plus. Les cinq premiers appels font chacun démarrer un
thread à la réserve de `ntdll` dans `svchost`, 2 Ko environ par thread. Elle s'arrête à cinq, sa règle
(`WORKERTHREAD_CREATION_THRESHOLD`) : aucun de plus dans les 140 s suivantes. Après son dernier essai, `userinit` se
termine, et les pools perdent 84 Ko.

**Les corrections.**
1. **Le cache prend sa mémoire au montage** (`State::new`) : ses places, et une table de listes au lieu d'un
   `BTreeMap`. Lire ou écrire n'alloue plus rien, ce qui se faisait sous un verrou tournant. Chaque volume FAT monté
   coûte donc 1,1 Mio tout de suite ; un volume dont on se sert y arrivait déjà.
2. **La mesure cherche ce qui revient à chaque tour.** Aucun tour fixé d'avance ne convient : ceux où démarrent les
   threads de `svchost` changent avec la vitesse de l'hôte. `work1.c` travaille donc jusqu'à ce que les pools tiennent
   dans 384 octets pendant six tours de suite, et échoue s'ils n'y arrivent pas en 48 tours. Les lectures de tubes qui
   attendent dans les services font varier les pools de 320 octets au plus, dans les deux sens, et peuvent cacher une
   partie d'une fuite. Une fuite de 118 octets par tour est donc toujours vue ; l'ancienne mesure en laissait passer
   128. Ce qui ne revient que tous les sept tours ou plus peut échapper à la mesure.

**Les vérifications** (le 2026-12-24 et le 25, sur le PC du mainteneur, sous TCG) :

| Noyau et limite | AMD | Intel |
|---|---|---|
| corrigé, 512 octets | passe au tour 12 | passe au tour 16 |
| corrigé, 384 octets (deux runs) | passe aux tours 18 et 19 | passe au tour 19, deux fois |
| la vue d'un client laissée chez `csrss` (512) | échoue : +11 024 octets en six tours | |
| la sonde de `smss` garde chaque processus (512) | échoue : +295 240 octets en six tours | |
| 96 octets perdus par tour (512) | **passe** au tour 31 : la fuite n'est pas vue | |
| 96 octets perdus par tour (384) | échoue, en 32 tours et en 48 | |

La limite était d'abord de 512 octets. La fuite de 96 octets y échappait : une lecture de tube finie dans la fenêtre
en cachait 64. Une fenêtre plus longue la verrait aussi, mais une session sans fuite y échouerait parfois, d'après
des simulations sur les séries mesurées. Tests hôte d'Io : le cache n'alloue qu'à sa création (l'ancien échoue), et
rend ce que tient le disque après 20 000 lectures et écritures au hasard.

Le plafond était d'abord de 32 tours. Deux marches qui ne viennent qu'une fois coupent les tours calmes : la table de
handles vers le tour 25, puis la fin de `userinit`. Un hôte lent aurait pu manquer de tours ; 48 en laissent assez.

**Vu en chemin, pas corrigé.**
- FSCTL_PIPE_IMPERSONATE manque à NPFS : d'où les 30 essais de `userinit`, ses cinq threads dans `svchost`, et les
  premiers tours agités.
- L'index des pages d'une section d'image prend un nœud (192 octets) tous les sept tours environ : une de ses pages est
  lue pour la première fois à chaque tour à peu près. Chaque page ne l'est qu'une fois, donc la taille de l'image borne
  cette croissance. C'est une déduction : la trace couvrait l'autre chemin de `Section::page`, et n'y a rien montré.
- Un palier de 3 Ko environ vers le tour 25 : une table de handles qui double, sans doute celle de `csrss`, où chaque
  console laisse un handle de bureau (comme ReactOS). Pas vérifié.

## La suite

Le premier critère du M6 est atteint ; restent le changement de résolution (troisième critère : `bochs-dispi`,
ChangeDisplaySettings, le panneau Affichage). Pour le shell : ce que la fenêtre de dossier demande encore
(SetActiveWindow, EnableWindow, SetParent, EnumDisplayMonitors, les chemins de GDI, ReadDirectoryChangesW ; étape 36
de [`m6-fenetres.md`](m6-fenetres.md)) ; EnableWindow, Tab dans les boîtes de `msgina` ; la zone de travail (SPI_SETWORKAREA), FindWindowEx, SetParent, TrackMouseEvent ;
la station des services, les notifications, `NtNotifyChangeKey` (le presse-papiers est
fait : étape 45 de [`m6-fenetres.md`](m6-fenetres.md)).

## Tests

Hôte : `se` (un jeton créé tel qu'on l'a donné, le propriétaire et le groupe principal refusés, un jeton d'emprunt
d'identité créé, la copie « effective only »), `cm` (une ruche montée sous une clé virtuelle ouverte, refusée sous une
clé de ruche, déchargée puis rechargée), `ex` (les paramètres de l'utilisateur suivent ceux du système jusqu'à être
fixés). Scénario `logon` : les marqueurs du profil chargé (`IncrementRefCount(S-1-5-21-…)`), de la session ouverte
(« We are logged on »), de `userinit` (son thread converti), d'`explorer` (son thread converti, `desktop.cpp:193`, sa
barre des tâches à l'écran : deux pixels) ; chaque échec traversé est interdit (NtCreateToken, LsaLogonUser, le
profil, RegLoadKeyW, ImpersonateLoggedOnUser, l'assignation du jeton, CreateProcessAsUserW, « Failed to start default
shell »), et la fin d'`explorer` (`(explorer.exe) ended`). Neuf mutations (chacun des sept services ou classes
retiré, la valeur `Locale` de la couche, les droits d'une copie à `DesiredAccess` nul) font échouer le scénario ;
l'ancien NtUserGetAtomName aussi (`explorer` meurt). Hôte : `win32k::atom` (« #n » d'un atome entier, la copie bornée
par `MaximumLength` avec son nul). Scénario `send-messages` : SendMessageW(NULL) rend 0 et
`ERROR_INVALID_WINDOW_HANDLE`, la pile salie d'un motif avant l'appel (l'ancien service rend ce motif, 0x5EEDBEEF).
Scénario `activate-app`, étapes 4 et 5 : SetWindowPos d'une fenêtre active dont une fille a le focus ne lui envoie
pas WM_ACTIVATE et laisse le focus à la fille ; une fenêtre dont WM_ACTIVATE donne le focus à sa fille le lui laisse
(l'ancien `activate` échoue aux deux). `notepad-save` va de nouveau au bout, la vue de dossier créée. Scénario
`msg-wait` (`msgwait1.c`) : MsgWaitForMultipleObjects expire sur une file vide, se réveille pour un message posté
par un autre thread, attend un thread et un événement comme `explorer`, puis encore après WaitMessage ; sans
GETINPUTEVENT, chaque attente rend WAIT_FAILED. Scénario `zorder` (`zorder1.c`) : deux fenêtres qui se
chevauchent, celle du dessus envoyée au fond sans bouger ; la capture montre la première repeinte dans le
chevauchement (l'ancien calcul y laisse la seconde). Hôte : `win32k::winsta` (une station prend un seul shell,
jusqu'à la destruction de sa fenêtre). Scénario `logon` : `Documents and Settings\Administrator\Desktop` parcouru,
`desktop.cpp:193` et `atlcomcli.h` interdits, la barre des tâches visible au-dessus du bureau (ses deux pixels, que
le bureau recouvrait sans SetShellWindowEx), « no startup desktop » interdit pour `userinit` et `explorer`. Scénario
`paint-desktop` (`paintdsk1.c`) : un DC en mémoire peint en blanc prend la couleur du bureau par PaintDesktop et
garde son pinceau ; une fenêtre dont WM_ERASEBKGND appelle PaintDesktop montre cette couleur (sans le service, le
blanc reste). Scénario `dc-reset` (`dcreset1.c`) : le DC gardé d'une fenêtre passée sous une autre ne peint plus
sur elle, ni à son ancienne place une fois déplacée ; le programme lit l'écran (l'ancien DC faisait les deux).
Hôte : `ob` (le premier handle d'un type), `win32k::startup` (la station d'un chemin sans station),
`win32k::desktop` (le pinceau d'une classe).
Scénario `defer-window-pos` (`defer1.c`, AMD et Intel) : BeginDeferWindowPos(-1) refusé ; un lot de trois
déplacements, le troisième fondu dans le premier, chacun rendant le lot, EndDeferWindowPos place les deux fenêtres ;
le lot fini refusé (`ERROR_INVALID_DWP_HANDLE`) ; un drapeau inconnu, SWP_ASYNCWINDOWPOS et le bureau refusés, un lot
vide fini ; SetWindowRgn(NULL) mettait la fenêtre en tête (elle garde son rang depuis l'étape 63 de
`m6-fenetres.md`) ; RemoveProp rend la donnée puis plus rien. Quatre mutations
(sans la routine BEGINDEFERWNDPOS, SetWindowRgn qui garde le rang, RemoveProp sans republier la liste, les drapeaux
du lot non vérifiés) le font échouer. Hôte : `win32k::deferpos` (la fusion de deux déplacements). Scénario `logon` :
le bouton Démarrer à l'écran (ses bords gauche et droit), « BeginDeferWindowPos failed » interdit. Puis, avec les
icônes : un clic sur Démarrer (`keys`, la souris de QEMU) et le menu ouvert au-dessus du bouton (sa face, son bord
droit, le bouton enfoncé ; `screen-wait = 120`, une option de `xtask` : l'écran capturé de nouveau chaque seconde
jusqu'à montrer les pixels) ; `minoinit` enregistre `browseui` et `shell32` (0).

Les apitests de `ntdll` (scénario `rostests`) restent à 43 sur 84, le plancher, mais pas les mêmes : NtDuplicateToken
(un `NewTokenHandle` nul : `STATUS_ACCESS_VIOLATION`, la poignée écrite d'abord, comme ProbeForWriteHandle) et
NtOpenThreadToken passent ; NtAccessCheck et NtAccessCheckByTypeResultList, qui passaient en se sautant faute de
NtDuplicateToken (GetToken), vont maintenant jusqu'à NtAccessCheck, pas encore là (SeAccessCheck, ADR-011).
NtSetDefaultLocale de l'utilisateur rend `STATUS_OBJECT_NAME_NOT_FOUND` pour un LCID que `Nls\Locale` ne connaît
pas, comme l'apitest l'attend d'XP (ExpValidateNlsLocaleId : la valeur introuvable) ; un groupe de langues absent
reste `STATUS_INVALID_PARAMETER`.

Scénario `hooks` (`tests/native/hook1.c`, AMD et Intel) : les refus de SetWindowsHookEx, WH_GETMESSAGE (le code, le
message sorti ou non, changé par le crochet), deux crochets dans l'ordre et CallNextHookEx, UnhookWindowsHookEx deux
fois, CallMsgFilter avec et sans crochet, WH_MSGFILTER dans TrackPopupMenu (MSGF_MENU, le message traité finit le
menu), un crochet sur un autre thread (appelé dans ce thread, rendu à sa fin), GetAncestor, WindowFromPoint (filles
transparente, désactivée, cachée ; le bureau), SetForegroundWindow et GetForegroundWindow. Sept mutations le font
échouer : WH_GETMESSAGE ou MSGF_MENU retiré, crochets gardés à la fin du thread, le dernier posé appelé le dernier,
`fsHooks` non publié, HTTRANSPARENT ignoré, SetForegroundWindow sur la fille elle-même. Hôte : `win32k::hook`.

Scénario `hotkey` (`tests/native/hotkey1.c`, AMD et Intel) : RegisterHotKey de Ctrl+Alt+Suppr pour une fenêtre, la
même combinaison refusée (1409), MOD_NOREPEAT (1004), la fenêtre du bureau (1408), Ctrl+Maj+Échap pour le thread ;
QEMU tape Ctrl+Alt+Suppr, Ctrl+Maj+Échap puis Suppr : WM_HOTKEY à la fenêtre (id 0, 0x002E0003) sans WM_KEYDOWN de
Suppr, WM_HOTKEY au thread (id 3, 0x001B0006), Suppr seule une touche ; UnregisterHotKey (puis plus rien, puis celui du
thread) ; Ctrl+Alt+Suppr redevient une touche. Une mutation (aucun raccourci présenté) le fait échouer. Hôte :
`win32k::hotkey` (la SAS, une combinaison par raccourci, les modificateurs seuls au relâchement, les raccourcis d'une
fenêtre et d'un thread retirés, les modificateurs de l'état du clavier, Ctrl+Échap du shell). Scénario `logon` :
« WL: Unable to register Ctrl+Alt+Del hotkey » interdit.

Les sections de fichiers paginées à la demande (ADR-024, proposée ; le 2026-11-21). `explorer` ouvrant `C:\APPS`
crée, pour l'icône de l'installeur d'OpenOffice (143 Mo), trois sections de données du fichier (LoadLibraryEx en
fichier de données), et NtCreateSection lisait chaque fois le fichier entier : 99 s, 84 s, 86 s. Une section de
données ne lit plus rien à sa création ; la faute d'une page de sa vue lit les 64 Kio alignés qui la contiennent, et
les sections du même fichier inchangé partagent ces pages (`mm::section::FileSegment`, `io::section_cache::DATA`).
Mesuré (trace temporaire de NtCreateSection) : les trois sections en 0, 10 et 0 ms, 80 pages lues (320 Kio) pour
l'icône ; `shell32.dll` en fichier de données, ~112 pages par extraction au lieu de 10,9 Mo. Une section d'image
ne lit que ses en-têtes ; ses pages viennent du même segment à la faute, et son fichier est tenu tant qu'elle vit
(ADR-024, précisée le 2026-11-25). Scénario
`folder-apps` : l'icône de l'installeur dans la liste de `C:\APPS` dans les 60 s de `screen-wait`. Écart avec NT :
une page déjà lue ne voit pas une écriture faite ensuite au fichier, et les pages modifiées d'une vue partagée ne
retournent pas au fichier.
