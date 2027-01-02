# Mino — contexte pour Claude Code

Mino est un système d'exploitation libre, compatible XP. Le noyau NT, `win32k` et les pilotes sont écrits en Rust `no_std` ;
l'espace utilisateur vient d'une version épinglée de ReactOS (binaires i386). La frontière stable du projet est l'interface noyau
de ReactOS : appels système `ntoskrnl` et `win32k`, structures en mode utilisateur, protocoles LPC de CSR.

## Documents (ils font foi)

| Document | Contenu |
|---|---|
| [`docs/01-vision.md`](docs/01-vision.md) | Périmètre, ce qui est exclu |
| [`docs/02-architecture.md`](docs/02-architecture.md) | Architecture cible, organisation du dépôt (§10) |
| [`docs/03-decisions.md`](docs/03-decisions.md) | ADR. Une ADR acceptée ne se modifie pas : une nouvelle ADR la remplace. Pour en écrire une : la skill [`mino-adr`](.claude/skills/mino-adr/SKILL.md). |
| [`docs/04-audit-reutilisation.md`](docs/04-audit-reutilisation.md) | Verdict par fichier du code existant, défauts connus, corrections immédiates (§7) |
| [`docs/05-feuille-de-route.md`](docs/05-feuille-de-route.md) | Jalons et critères de sortie ; l'état réel s'y suit (cases cochées) |
| [`docs/06-conventions.md`](docs/06-conventions.md) | **Conventions de développement, à appliquer à tout le code** |
| [`docs/compat/`](docs/compat/) | Quirks d'applications, imports observés, couverture des appels système |

## Règles non négociables

Le détail est dans [06 — Conventions](docs/06-conventions.md).

1. **Hygiène juridique** (06 §1) : ne jamais consulter, copier ni paraphraser de code Microsoft, y compris les sources fuitées d'XP
   et de Server 2003 et les WRK. Aucun binaire ni aucune ressource Microsoft. Pas de marque « Windows » : on dit « compatible XP ».
   Le code porté de ReactOS ou de Wine indique en en-tête son origine (fichier, commit) et sa licence. Mino est sous licence
   Apache 2.0 (ADR-007) : ReactOS (GPL) sert de spécification, on ne porte pas son code dans le noyau.
2. **`no_std`** dans les crates noyau et pilotes ; dépendances limitées à la liste de l'ADR-016, complétée
   par l'ADR-035.
3. **`unsafe`** (06 §3) : `// SAFETY:` qui énonce l'invariant ; `#![deny(unsafe_op_in_unsafe_fn)]`. La mémoire utilisateur ne
   s'atteint que par `ke::usermem` (`UserPtr<T>`, `copy_from_user`, `copy_to_user`, `probe_*`).
4. **IRQL** (06 §4) : chaque fonction publique du noyau documente son IRQL maximal (`/// # IRQL` puis `/// <= APC_LEVEL. Peut bloquer.`).
   À `DISPATCH_LEVEL` ou plus : ni pool paginé, ni faute de page, ni attente. `spin::Mutex` est interdit dans le noyau
   (`KSpinLock`, `KGuardedMutex`, `ERESOURCE`).
5. **Layouts imposés** (PEB, TEB, `KUSER_SHARED_DATA`, `CONTEXT`, `LOADER_BLOCK`…) : uniquement dans la crate `abi`, avec des
   assertions `size_of` et `offset_of` à la compilation.
6. **Appels système** : aucun numéro écrit à la main, aucun appel système privé. Tout est généré par `tools/syscall-gen` (ADR-002).
7. **Erreurs** (06 §5) : `NtStatus(u32)` et `Result<T, NtStatus>`, jamais de `u32` nu ; `panic!` seulement pour un invariant violé.
   Aucune journalisation inconditionnelle dans un chemin chaud (appels système, interruptions, ordonnanceur).
8. **Version affichée** : XP 5.1.2600 SP2 (ADR-003). Ne jamais changer les champs de version du PEB ni de `KUSER_SHARED_DATA`.
9. **Pas de contournement silencieux** : un symptôme contourné est documenté et donne lieu à une tâche de diagnostic (audit §4.2).
   Un bogue corrigé s'accompagne d'un test qui l'aurait détecté.

## Travailler dans ce dépôt

- **Reprendre une session** : [`docs/passation.md`](docs/passation.md) (tâche en cours, prochaines tâches, comment
  reprendre). Le tenir à jour à chaque commit qui change l'état.
- **Revues de mergestorm-vortex** : une session qui traite une revue de ce bot sur une PR (remarques collées ou lues
  sur GitHub) vérifie chaque remarque dans le code. Elle ajoute ensuite la section de la PR à
  [`docs/revues/mergestorm-vortex.md`](docs/revues/mergestorm-vortex.md) (verdict, preuve, suite donnée, défauts
  manqués) et met à jour son bilan.
- Une session traite **un jalon et un composant**, et se termine en faisant passer `cargo xtask lint` et `cargo xtask test`.
- Commits au format `<composant>: <résumé à l'impératif>`, par exemple `mm: séparer reserve et commit dans la VAD`.
  Déplacements par `git mv`. Une PR traite un seul sujet.
- **Jalon courant : M9 — matériel réel et réseau** ([05](docs/05-feuille-de-route.md#m9--matériel-réel-et-réseau)).
  M0 à M8 sont terminés : tous leurs critères sont cochés (spikes S1, S2 et S3 réussis ;
  l'ADR-002 qui les attendait est acceptée par le mainteneur le 2026-12-26). Acquis de M1 (Ke) : dispatcher (ADR-005) sur l'ordonnanceur à 32 priorités de
  `kernel/ke/src/sched.rs` (préemption différée sous `DISPATCH_LEVEL`, quantum en tiers de tick, boosts, balance set
  manager `ke::balance`), DPC et APC noyau sans allocation (`ke::dpc`, `ke::apc`), roue de timers, état FPU/SSE par
  thread, IRQL = TPR de l'APIC (CR8), KPCR (`hal::pcr`) puis KPRCB (`ke::prcb`) par GS, écran STOP symbolisé
  (`ke::bugcheck`, `hal::bugcheck`). Scénarios `ke-events`, `fpu`, `ke-starvation`, `bugcheck`. Les APC utilisateur
  viennent au M3.
  Acquis de M2 : base PFN faite (`mm::pfn` au-dessus du buddy : toute page physique y passe, avec son usage ; double libération
  et page réservée arrêtent le système ; cohérence vérifiée en fin de phase 1). Pools faits (`mm::pool`) : non paginé
  (allocateur global) et paginé, qui grandissent à la demande et rendent leurs pages à la base PFN ;
  `ex_allocate_pool_with_tag` et compteurs par étiquette. Une PML4 par processus (`mm::address_space`) : moitié haute
  complétée au démarrage et partagée, CR3 propre à chaque thread et chargé à la commutation, `ke_stack_attach`.
  L'ancien chargeur (`NtCreateProcess` de `syscall.rs`) reste dans l'espace du système (`ps::eprocess::create_legacy`).
  VAD faite
  (`mm::vad`, `mm::virtual_alloc`) : arbre sans limite, état de chaque page (réservée, ou commitée avec sa protection),
  commit dans une réservation, décommit et libération réels, protection et requête, erreurs `NtStatus`, retour arrière
  complet si un commit échoue. Fautes de page faites (`mm::fault`) : chaque `AddressSpace` tient sa VAD et s'enregistre
  par CR3 ; un commit ne projette rien, la première faute donne une page à zéro ; garde levée une fois
  (`STATUS_GUARD_PAGE_VIOLATION`) ; `PAGE_NOACCESS`, page réservée ou libre : `STATUS_ACCESS_VIOLATION` ; une page
  inaccessible garde sa page physique (`PTE_RETAINED`). Faute dans la moitié basse à `DISPATCH_LEVEL` : STOP 0x0A ;
  exception en mode noyau sur une adresse utilisateur : STOP 0x1E (pas de `ke::usermem` avant M3). Scénarios
  `page-fault-irql`, `page-fault-access-violation`. Les mappers de l'ancien code projettent encore au commit.
  Parseur PE dans `libs/pe` (réexporté par `ps::loader`, constructeur de PE de test sous la feature `builder`).
  Sections faites (`mm::section`) : fichier d'échange, fichier de données (octets en mémoire en attendant Io), image
  (disposition et protections tirées du PE) ; vues (`AddressSpace::map_view`, `unmap_view`) qui partagent les pages de
  la section (`PTE_SHARED`, `PageUsage::Section`), copie sur écriture, `STATUS_IMAGE_NOT_AT_BASE` (c'est `ntdll` qui
  reloge). Ob réécrit (`ob`) : `Object<T>` dans un `Arc` (compte de pointeurs), en-tête avec type, nom, compte de
  handles ; types en `static` avec droits valides, correspondance générique, procédures *parse* et de fermeture ;
  espace de noms d'XP (`\ObjectTypes`, `\GLOBAL??` derrière `\??`, lien `\DosDevices`…), noms sans casse, liens
  suivis 32 fois au plus, `OBJ_OPENIF`/`OBJ_OPENLINK`/`OBJ_PERMANENT`, nom retiré au dernier handle ; table de handles
  par processus (multiples de 4, droits vérifiés, héritage, protection, duplication, rundown). Type `Section` dans
  `mm::section`. Ps réécrit (`ps`) : table des CID (PID et TID multiples de 4, System = 4) ; EPROCESS (espace
  d'adresses neuf, image projetée, PEB en `0x7FFDF000`, table de handles, threads vivants, objet attendable) ;
  ETHREAD (TEB sous le PEB, pile noyau, thread Ke 32 bits dans l'espace du processus : `ke::sched::create_user_thread`,
  le descripteur du TEB suit chaque commutation, `hal::gdt::set_teb_base`) ; pile utilisateur avec garde
  (`create_user_stack`). Fin demandée par un drapeau du thread de Ke (`ke_request_thread_end`, ADR-034 proposée), qui
  finit ses attentes en mode utilisateur, et faite à son retour en mode utilisateur (`ps::end_current_thread`), le
  service déroulé ; scénario `thread-kill`. Puis passage dans l'espace du système, rundown des APC
  (`ke_rundown_apcs`) ; le dernier thread ferme les handles et rend l'espace d'adresses, une fois finis les accès
  protégés (`rundown::RundownRef`), puis l'objet processus est signalé ; le *reaper* (thread système) rend piles noyau
  et threads Ke (`ke::sched::delete_thread`). La pile utilisateur grandit par sa garde
  (`AddressSpace::extend_user_stack`, TEB du thread courant dans le KPCR) jusqu'à `STATUS_STACK_OVERFLOW`. Une faute
  utilisateur non résolue termine le processus avec le code de l'exception jusqu'au M3. DEP selon la règle OptIn d'XP
  SP2 (ADR-020) : options d'exécution par processus (`EProcess::set_execute_options`, `MEM_EXECUTE_OPTION_*`), sans
  DEP toute page lisible s'exécute (`AddressSpace::set_execute_enabled`), la VAD garde la protection demandée. Pas
  encore : handles noyau, Se (accès accordés, ADR-011).
  M3 : ReactOS épinglé en 0.4.16 (commit `51bfc703`, i386, version de publication), listes de services copiées dans
  `tools/syscall-gen/reactos/0.4.16/` avec leur origine. `tools/syscall-gen` génère `abi/src/services.rs` (numéro de
  chaque service par son nom NT, tables ntoskrnl et win32k avec octets d'arguments ; `abi::service::lookup`) ;
  `cargo xtask lint` vérifie que le fichier est à jour. Dispatcher des services (`kernel/ntoskrnl/src/sys/`) pour les
  threads de Ps : interruptions actives à PASSIVE_LEVEL, arguments copiés par `ke::usermem`,
  `STATUS_INVALID_SYSTEM_SERVICE` hors des tables, `STATUS_NOT_IMPLEMENTED` (journalisé au premier appel) sans
  handler ; syscall-gen tire de sa liste `IMPLEMENTED` le rapport `docs/compat/syscalls.md`. Services : NtClose,
  NtTerminateProcess (NULL, soi-même, handle), NtAllocateVirtualMemory, NtFreeVirtualMemory. `ke::usermem` (sondes
  sous 0x7FFF0000, `copy_from_user`, `copy_to_user`, `UserPtr<T>`) copie par `hal::usermem`, dont une faute sur une
  adresse utilisateur reprend à sa correction (table des exceptions) au lieu du STOP 0x1E ; une faute du noyau sur la
  garde de la pile du thread l'étend aussi. SYSENTER_ESP suit la pile noyau du thread. Les threads de l'ancien
  chargeur gardent `syscall.rs` et ses numéros. Trame de trap faite (`hal::trap::KTrapFrame`) : les portes `int 2Ah`
  à `2Eh` l'empilent et appellent un handler par vecteur (`sys::gates` : tick count, KiCallbackReturn,
  assertion qui termine le processus, `DbgPrint` vers le port série avec le PID et le TID en sautant l'`int 3`,
  KiSystemService) ; GS n'est pas rechargé au retour. `abi::context` (CONTEXT x86) et `ke::context` (conversion,
  assainissement d'EFLAGS et des sélecteurs). Exceptions du mode utilisateur faites (`ke::exception`, `sys::exceptions`) :
  #DE, #BP, #UD, #GP, #PF et `int 2Ch` passent par la trame de trap ; KiDispatchException met `CONTEXT` et
  `EXCEPTION_RECORD` sur la pile du thread, qui reprend dans le répartiteur de ntdll (`set_user_exception_dispatcher` ;
  sans répartiteur, le processus se termine avec le code) ; NtContinue, NtRaiseException (seconde chance : fin du
  processus). Les services qui changent la trame (`Handler::Frame`) reçoivent la trame de trap.
  APC utilisateur faits (`ke::apc`, `sys::apc`) : routine normale du mode utilisateur (`NormalRoutine::User`),
  livrables après une attente alertable ou un test d'alerte (NtTestAlert, TestAlert de NtContinue), livrés au retour
  par la trame de trap (`hal::trap::set_user_return_hook`) au répartiteur de ntdll (`set_user_apc_dispatcher`) ;
  NtQueueApcThread, NtDelayExecution. `KUSER_SHARED_DATA` fait (`abi::shared_data`, `mm::shared_data`) : une page
  remplie au démarrage (version 5.1, racine, fonctions du processeur, DEP), mise à jour par l'horloge, en lecture seule
  en `0x7FFE0000` dans chaque processus. DLL système faite (`ps::system_dll`) : points d'entrée de ntdll résolus à son
  installation, ntdll projetée à sa base dans chaque processus, threads démarrés par `LdrInitializeThunk` (APC
  utilisateur, 8 octets réservés sous le `CONTEXT` pour l'enregistrement SEH du répartiteur de ReactOS) ; `SystemCall`
  désigne `KiFastSystemCall` sur Intel, `KiIntSystemCall` ailleurs (ADR-004). SYSENTER fait pour Ps : la même trame
  de trap que `int 2Eh` (pseudo-vecteur `hal::trap::SYSENTER`, EFLAGS de l'utilisateur gardés), ABI d'XP (arguments
  en EDX + 8, retour par `KiFastSystemCallRet`) ; l'ancien chargeur garde la sienne (EDX + 4, `ret` en `0x7FFE0300`).
  SWAPGS fait (`hal::trap`, `hal::pcr`) : base de GS de l'utilisateur en mode utilisateur, KPCR dans
  `IA32_KERNEL_GS_BASE` ; échange à chaque entrée depuis le mode utilisateur et à chaque retour (trame de trap,
  interruptions par des stubs `trap::entry_stub`, exceptions sans retour, premier passage d'un thread), sélecteur
  `GS` de l'utilisateur rechargé au retour. `cargo xtask fetch-userland` fait (`xtask/src/userland.rs`) : archive
  de publication de ReactOS 0.4.16 (SourceForge, SHA-256 publié vérifié), `/reactos` de son ISO extrait dans
  `third_party/reactos/0.4.16/` (ignoré par Git) par du code std seul (SHA-256, inflate, ZIP, ISO 9660) ; les
  scénarios `requires = userland` reçoivent `NTDLL.DLL`, que le noyau installe comme DLL système à la fin des tests de
  la phase 1 (`ntoskrnl::userland`). Spike S1 fait (`docs/compat/s1-ntdll.md`) : un programme natif
  construit dans le noyau (`pe::builder`, imports de ntdll) démarre sous le vrai ntdll
  (`userland::run_native_probe`) ; le noyau journalise sa fin et les appels système faits, dans l'ordre du premier
  (`sys::service_calls`), le premier appel d'un service sans handler avec son appelant et ses arguments, et
  l'exception qui termine un processus. Paramètres du processus faits (`abi::process_parameters`,
  `ps::process_parameters` : bloc normalisé, environnement à part, adresse dans le PEB). Tables NLS faites
  (`ps::nls` : pages de code ANSI et OEM, casse Unicode, une section en lecture seule projetée dans chaque
  processus). Services : NtQuerySystemInformation (SystemBasicInformation), NtProtectVirtualMemory. La sonde va au
  bout : `LdrInitializeThunk` initialise le processus, lie ses imports et l'appelle, qui écrit par `DbgPrint` et se
  termine. Programme MinGW fait (`tests/native/`, compilé par `xtask/src/native.rs`, lié à `ntdll` par
  `tests/native/ntdll.def`, scénario `native`) : lancé avec le PEB en argument (`ps::create_thread_with_parameter`),
  il écrit par `DbgPrint` et se termine. Test SEH fait (`tests/native/s1seh.c`, clang `i686-pc-windows-msvc` et
  `lld-link`, avec `tests/native/seh3.c`, notre `_except_handler3`) : écriture en 0 attrapée, filtre qui décline,
  `__finally` au déroulement par `RtlUnwind`. Ke publie le TID d'un thread utilisateur avant de le rendre prêt
  (`UserThreadStart::tid`).
  M4 : sonde `smss.exe` faite (`docs/compat/m4-smss.md`, scénario `smss`, feature `test-smss`) : le `smss` de ReactOS
  s'arrête au registre (`Session Manager`), après des échecs tolérés de LPC, d'Ex et de Ps. `DbgPrompt` reçoit `i`
  faute de débogueur ; NtQueryVirtualMemory (MemoryBasicInformation). Registre en lecture fait : `libs/regf`
  (ruches en mémoire, constructeur sous `builder`), `kernel/cm` (type `Key`, `\REGISTRY`, ruches montées en lecture,
  `CurrentControlSet`, `cm::info`), Ob (nom relatif à une racine à procédure *parse*), NtOpenKey, NtQueryKey,
  NtEnumerateKey, NtQueryValueKey, NtEnumerateValueKey ; la ruche SYSTEM de ReactOS épinglé montée au démarrage
  (en attendant `tools/mkhive`). Répertoires d'Ob faits : NtCreateDirectoryObject, NtOpenDirectoryObject,
  NtCreateSymbolicLinkObject, NtOpenSymbolicLinkObject. `smss` lit `Session Manager`, crée ses répertoires et ses
  liens. Io fait (`kernel/io`) : le disque RAM de démarrage tient lieu du volume système (`tools/mkfat` écrit des
  sous-répertoires ; l'espace utilisateur et les 21 KnownDLLs dans `\WINDOWS\SYSTEM32`) ; volume FAT32 en lecture
  (`io::volume`), types `Device` (*parse* : IopParseDevice) et `File` (nom relatif à un répertoire ouvert),
  `\Device\Ramdisk0`, `\??\C:`, `\SystemRoot` ; le noyau lit ntdll, les NLS, la ruche et `smss` par Io. Services :
  NtCreateFile (ouverture), NtOpenFile, NtQueryAttributesFile, NtQueryFullAttributesFile, NtQueryInformationFile,
  NtQueryVolumeInformationFile (FileFsDeviceInformation) ; sections (`sys::section`) : NtCreateSection (fichier
  d'échange, données, image d'un fichier ouvert), NtOpenSection, NtMapViewOfSection, NtUnmapViewOfSection. `smss` met
  21 sections d'image dans `\KnownDlls`. NtQuerySystemInformation(`SystemProcessorInformation`) fait (décodage de
  CPUID dans `hal::cpuid`). Registre en écriture fait, en mémoire : une ruche montée est un arbre de clés
  (`cm::HiveKey`) ; NtCreateKey, NtSetValueKey, NtDeleteValueKey ; la ruche HARDWARE, volatile, bâtie au démarrage
  (`ntoskrnl::hardware`). `smss` écrit ses variables d'environnement, puis ne trouve pas `csrss.exe` (M5) : le premier
  critère du M4 est coché. FAT32 en écriture fait, sur le disque RAM : `tools/mkfat` écrit un vrai volume FAT32
  (`fsck.vfat` l'accepte) ; `FatVolume` écrit, `Volume` et `File` créent et écrivent ; NtCreateFile crée, NtReadFile,
  NtWriteFile, NtSetInformationFile, NtFlushBuffersFile. Disque système ATA fait : `hal::ata` (DMA par le bus
  master du contrôleur IDE, `ata::bus_master`, ses blocs pris à Mm par `ntoskrnl::disk` ; PIO par blocs sinon, ou
  après un DMA qui échoue ; FLUSH CACHE), `io::disk::AtaDisk` ; un disque FAT32 au maître du canal secondaire devient
  `\Device\HarddiskVolume1`, et `C:` (sans lui, le disque RAM). Les fichiers se lisent par suites de secteurs
  (`BlockDevice::read_sectors` : 256 secteurs par commande ATA) et les sections d'un même fichier inchangé partagent
  ses octets (`io::section_cache`, `File::contents`) : scénario `section-cache`. Scénario `persistence`
  (`disk = system`, `boots = 2`,
  `fsck.vfat` sur l'image) : le critère 3 du M4 est coché. Ruches réécrites sur disque : une ruche
  lue d'un fichier s'y réécrit en entier, sans ses clés volatiles (`cm::HiveFile::flush`, `regf::builder` avec
  classes et dates), NtFlushKey ; scénario `registry-persistence` (une valeur et l'empreinte de la ruche SYSTEM
  relues au second démarrage) : les trois critères sont cochés, **le M4 est terminé**. Ses dettes sont dans la
  passation.
  M5, étape 1 (`csrss.exe` lancé par `smss`, [`docs/compat/m5-csrss.md`](docs/compat/m5-csrss.md)) : crate `ex`
  (événements, NtWaitForSingleObject et NtWaitForMultipleObjects), crate `lpc` (ports de connexion, NtCreatePort,
  NtReplyWaitReceivePort qui attend), processus et threads créés depuis le mode utilisateur (NtCreateProcess(Ex),
  NtCreateThread avec un contexte assaini, threads suspendus par un APC noyau livré avant le mode utilisateur),
  NtRead/WriteVirtualMemory, NtQuerySection, tables NLS au plus haut, NtQuerySymbolicLinkObject. `csrss` charge
  ses DLL et s'arrête au jeton de son processus.
  M5, étape 2 (Se, ADR-011) : `abi::security` ; crate `se` (`Sid`, `Acl` vérifiée, `SecurityDescriptor` capturé,
  fusionné, sous forme relative, `Token` : jeton de System, copie pour un processus créé, privilèges, classes
  d'information) ; descripteur dans l'en-tête des objets (Ob), jeton primaire par processus (Ps) ; services
  NtOpenProcessToken(Ex), NtOpenThreadToken(Ex) (`STATUS_NO_TOKEN`), NtQueryInformationToken,
  NtAdjustPrivilegesToken, NtSetSecurityObject, NtQuerySecurityObject ; NtSetSystemInformation (session de `smss`,
  `ps::session` ; win32k « chargé », il fait partie du noyau) sous `SeLoadDriverPrivilege`. Contrôle d'accès
  permissif, contrôle des privilèges appliqué (au jeton qu'emprunte le thread, sinon au primaire :
  `se::access::subject_has_privilege`). `csrss` protège son processus, puis s'arrête à sa section partagée.
  M5, étape 3 (Mm) : sections `SEC_RESERVE` (l'engagement est celui de la section, vu de toutes ses vues :
  `Section::commit`, `VadNode::page_state`, MEM_COMMIT dans une vue) et `SEC_BASED` (une adresse prise à la
  création sous `0x7F7F0000`, la même dans chaque processus) ; NtCreateSection et NtQuerySection les acceptent.
  `csrss` met sa section partagée en `0x7F6F0000`, charge `basesrv`, puis ne trouve pas `advapi32_vista.dll`.
  M5, étape 4 (le disque de démarrage) : `xtask` y met la fermeture des imports de ses programmes et DLL
  (`userland::import_closure`, par `libs/pe`) et la page de code 20127 ; noms longs de FAT (VFAT) écrits par
  `tools/mkfat`, lus par `io::fat` (pas encore créés). `smss` met 37 sections dans `\KnownDlls` ; `csrss` charge
  `winsrv` et ses imports, puis `user32` appelle win32k (`NtUserProcessConnect`) : le M5 rejoint le win32k minimal.
  M5, étape 5 (les services simples) : `hal::rtc` (l'heure du démarrage, le temps système, aussi dans
  `KUSER_SHARED_DATA`), compteur de performance sur le TSC calibré ; NtQuerySystemTime, NtQueryPerformanceCounter,
  `SystemTimeOfDayInformation`, `SystemRangeStartInformation`, NtQueryDebugFilterState, NtSetInformationObject,
  `ProcessLUIDDeviceMapsEnabled`, `ProcessCookie`, NtFlushInstructionCache.
  M5, étape 8 (Ex, Ps) : les événements à clé (`ex::keyed_event`, NtCreateKeyedEvent, NtOpenKeyedEvent,
  NtWaitForKeyedEvent, NtReleaseKeyedEvent) ; processus et threads critiques (`ProcessBreakOnTermination`,
  `ThreadBreakOnTermination`) dont la fin arrête le système (`CRITICAL_OBJECT_TERMINATION`, scénarios
  `critical-process`, `critical-thread`) ; `ProcessBasePriority`
  (`ke::sched::set_base_priority`) et `ProcessDefaultHardErrorMode`. La sonde retire ses drapeaux à `smss`, critique
  dès son début, avant de le terminer.
  M5, étape 6 (win32k minimal, ADR-021 proposée) : crate `kernel/win32k` : la section partagée de USER
  (`SERVERINFO`, table des handles ; adresses du serveur sur 32 bits, section en `0xBC000000` ; écrite par
  `Section::write_kernel`), les threads et processus GUI (conversion au premier appel à win32k dans `sys::dispatch`,
  `CLIENTINFO` dans le TEB, vue en lecture seule), NtUserProcessConnect, NtUserInitializeClientPfnArrays, NtGdiInit,
  NtUserInitialize (sans vidéo ni GDI) ; `abi::user` ; sémaphores d'Ex ; NtQueryObject (attributs d'un handle).
  `csrss` charge `winsrv` (USER, puis `consrv`) et s'arrête à `SmConnectToSm` (NtConnectPort, l'étape 7).
  M5, étape 7 (Lpc) : ports de connexion, clients et de communication du serveur (`lpc::port`), connexion, requêtes,
  réponses et datagrammes (`lpc::conversation`), section partagée du client ; NtConnectPort, NtSecureConnectPort,
  NtAcceptConnectPort, NtCompleteConnectPort, NtListenPort, NtRequestWaitReplyPort, NtRequestPort, NtReplyPort,
  NtReplyWaitReceivePort(Ex), NtSetDefaultHardErrorPort ; NtOpenProcess, NtOpenThread ; `SystemFlagsInformation`.
  La sonde laisse passer la fin d'un objet critique, comme un débogueur (`ps::set_critical_breaks_ignored`). L'IRQL des
  tests hôte est propre à chaque thread (`hal::irql`). `csrss` et `smss` se connectent : `csrss` est démarré ; `smss`
  s'arrête à `winlogon.exe`, absent du disque.
  M5, étape 9 (`winlogon`, en cours) : `winlogon.exe` sur le disque ; NtDuplicateObject (`ob::duplicate` : pseudo-handles
  résolus par Ps, sans cible, source fermée quel que soit le résultat). `smss` confie `winlogon` à `csrss`
  (`SmExecPgm`), qui en fait un processus CSR (`ProcessExceptionPort` ; NtQueryInformationThread :
  `ThreadBasicInformation`, `ThreadTimes`, `ThreadIsTerminated`). Vues `SEC_NO_CHANGE` (`VadNode::no_change`,
  `AddressSpace::map_view_with` : NtProtectVirtualMemory refusé) : `kernel32` se connecte à `csrss`. Un service de
  win32k sans handler rend 0 et `ERROR_CALL_NOT_IMPLEMENTED` s'il rend une valeur (`Service::returns_status`, tiré
  des prototypes de ReactOS par `tools/syscall-gen`). `winlogon` s'inscrit comme processus de logon
  (NtUserCallTwoParam, `win32k::logon` ; NtUserSetInformationThread : le port d'API de `csrss`). Stations de
  fenêtres faites (`win32k::winsta`, `sys::winsta`, type d'Ob `WindowStation` ; la première du processus de logon est
  la station interactive) et bureaux (`win32k::desktop`, `sys::desktop`, type d'Ob `Desktop` nommé par sa station :
  un tas par bureau dans une section, adresses du serveur sur 32 bits, `DESKTOPINFO` ; NtUserSetThreadDesktop projette
  le tas et remplit le `CLIENTINFO`) ; dispositions de clavier (`win32k::keyboard` : le fichier lu par le noyau
  d'après le registre, ses tables trouvées sans exécuter `KbdLayerDescriptor`) : `winlogon` crée `WinSta0` et ses
  bureaux, s'y place, charge `00000409`, démarre son serveur RPC (le tube nommé `\pipe\winreg`, voir NPFS plus
  bas) ; la suite, `services.exe` et `lsass.exe`, `msgina`, la fenêtre SAS et sa boucle, est plus bas.
  Premier affichage : pilote d'affichage (`win32k::display`, trait `DisplayDriver`, `drivers/video/gopfb` sur le
  framebuffer UEFI), moteur DIB (`win32k::gdi::dib`) ; la fenêtre du bureau (`win32k::window` : `WND` et `CLS` dans
  le tas du bureau, handle dans la table USER de la section partagée, `win32k::handles` ; DesktopWindowProc côté
  serveur : WM_PAINT, WM_ERASEBKGND), montrée et peinte à NtUserSwitchDesktop ; files de messages (`win32k::queue`,
  `sys::message` : PostThreadMessage, PeekMessage, GetMessage qui attend, WM_QUIT, GetQueueStatus, bits de réveil dans
  le `CLIENTTHREADINFO`) ; `screen = X Y RRGGBB` dans un scénario vérifie des
  pixels d'une capture de QEMU (`xtask/src/screen.rs`). Rappels en mode utilisateur (KeUserModeCallback :
  `ps::callback`, `ke::callout`, `hal::callout` ; NtCallbackReturn, `int 2Bh`) : la pile initiale du thread descend
  sous ses trames, les rappels s'emboîtent, la pile noyau grandit en place jusqu'à 72 Kio (`mm::kstack::grow`) ;
  win32k rappelle `user32` (`win32k::callback` : ClientThreadSetup, GetCharsetInfo pour la page de code d'une
  disposition de clavier). M6 commencé ([`docs/compat/m6-fenetres.md`](docs/compat/m6-fenetres.md)) : le scénario
  `gui` lance `tests/native/gui1.c` (MinGW, vrais `kernel32` et `user32`) à la place de `winlogon.exe` ; la table
  des atomes de USER (`win32k::atom`) et les classes de fenêtres (`win32k::class` : NtUserRegisterClassExWOW,
  NtUserGetClassInfo) ; les fenêtres (`win32k::window::create_window` : NtUserCreateWindowEx, WM_NCCREATE,
  WM_NCCALCSIZE, WM_CREATE, WM_SIZE, WM_MOVE, WM_PARENTNOTIFY envoyés à la procédure du client par rappel, le
  `WND` complet que `user32` lit lui-même ; NtUserDefSetText) ; les métriques et couleurs du système
  (`win32k::metrics`, dans le `SERVERINFO`) et la partie noyau de DefWindowProc (`win32k::defwnd`,
  NtUserMessageCall : WM_NCCALCSIZE ; WM_GETMINMAXINFO à la création) ; le moniteur principal (`win32k::monitor` :
  place par défaut en cascade, NtUserMonitorFrom*, NtUserGetMonitorInfo) et SetWindowPos (`win32k::winpos`,
  NtUserSetWindowPos, NtUserMoveWindow : ordre Z, WM_WINDOWPOS*, WM_MOVE, WM_SIZE) ; ShowWindow
  (`win32k::winpos::show_window`, NtUserShowWindow : WM_SHOWWINDOW, WM_SIZE et WM_MOVE différés, fenêtres créées
  visibles ; pas encore réduire ni agrandir) ; le cadre des fenêtres peint par le noyau (`win32k::paint`,
  `win32k::nonclient`, `gdi::draw`, `gdi::region` : régions visibles, WM_NCPAINT, bords, titre en dégradé, boutons) ;
  la zone cliente effacée par `user32` et `gdi32` (WM_ERASEBKGND : la table des handles GDI partagée,
  `win32k::gdi::handles`, dans le PEB ; pinceaux de stock et des couleurs du système ; DC de l'écran et leurs
  `DC_ATTR` chez le client, `gdi::dc` ; cache des DC de fenêtres, `win32k::dce` ; PatBlt en lot dans le TEB, exécuté
  au retour d'un rappel et avant chaque service de win32k, `gdi::batch` ; NtGdiPatBlt, NtGdiGetAppClipBox,
  NtGdiFlush) ; WM_PAINT (le compte des fenêtres à peindre et `QS_PAINT`, WM_PAINT tiré de la file,
  NtUserDispatchMessage, BeginPaint et EndPaint, DefWindowProc de WM_PAINT) ; InvalidateRect, ValidateRect,
  RedrawWindow, UpdateWindow et GetUpdateRect (la région à mettre à jour est une région, `win32k::paint` :
  IntInvalidateWindows, co_UserRedrawWindow, co_IntUpdateWindows) ; GetDC, GetDCEx, GetWindowDC, ReleaseDC et les
  régions de GDI (`win32k::gdi::rgnobj` : leurs attributs `RGN_ATTR` chez le client, que `gdi32` change lui-même ;
  entrées de la table rendues et reprises ; région de découpage d'un DC, SelectClipRgn et DeleteObject en lot ;
  InvalidateRgn, ValidateRgn, GetUpdateRgn ; pas encore le texte). `syscall-gen` suit la variante
  publiée de ReactOS (`DBG` défini) et vérifie les stubs de `ntdll`, `user32`, `gdi32` quand l'espace utilisateur est
  là.
  M6, étape 11 (le texte, ADR-013) : `libs/glyph` (`ttf-parser` 0.21, rastériseur en virgule fixe, niveaux de gris,
  métriques de GDI), polices de ReactOS dans `WINDOWS\FONTS` installées au démarrage (`userland::install_fonts`),
  `win32k::font` (texte en glyphes, « ... », cache), `Op::Glyph` ; le titre des fenêtres en Tahoma gras et les symboles
  Marlett des boutons (`nonclient`).
  M6, étape 12 (le texte des clients) : polices de GDI (`win32k::gdi::fontobj` : objet police, polices de stock,
  correspondance d'un LOGFONT, TEXTMETRIC), ExtTextOut (`win32k::gdi::text`) et ses appels en lot, NtGdiGetStockObject,
  NtGdiHfontCreate, NtGdiSelectFont, NtGdiGetTextMetricsW, NtGdiGetTextExtent, NtGdiExtTextOutW ; scénario `text`.
  M6, étape 13 (DrawText de `user32`) : NtGdiGetTextExtentExW (étendues cumulées, `win32k::font::advances`),
  NtGdiGetRandomRgn (la région de découpage gardée), NtGdiIntersectClipRect.
  M6, étape 14 (la destruction, `win32k::destroy`) : NtUserDestroyWindow (co_UserDestroyWindow : WM_PARENTNOTIFY,
  cachée, fenêtres possédées d'abord, une autre fenêtre activée, `input::activate_other`, WM_DESTROY de haut en
  bas, WM_NCDESTROY de bas en haut ; minuteries, messages de la file et leurs envoyeurs, région à peindre, capture,
  menu de la barre, DC du cache, propriétés, ordre Z, puis le handle : `window::release`), une création qui échoue
  détruite, NtUserDestroyMenu ; les rappels de Ps à la fin d'un thread GUI puis d'un processus GUI
  (`ps::set_win32_callouts`) : fenêtres détruites sans message, minuteries, file vidée, messages envoyés rendus,
  premier plan et bureau quittés ; menus, DC du cache, objets GDI, classes, bureaux et station du processus ; la
  table des handles USER retient le processus et le type de chaque objet (GetGuiResources, dont les drapeaux sont
  ceux du SDK : `GR_GDIOBJECTS` 0, `GR_USEROBJECTS` 1) ; scénario `destroy` (`tests/native/destroy1.c`).
  M6, étape 15 (les curseurs, `win32k::cursor`) : NtGdiOpenDCW donne un DC de l'écran au processus,
  CreateBitmap sans bits, NtGdiCreateCompatibleBitmap, NtGdiStretchDIBitsInternal (`gdi::dibits`) ; objets
  `TYPE_CURSOR` (CREATEEMPTYCUROBJECT, NtUserSetCursorIconData : la forme tirée des bitmaps,
  NtUserFindExistingCursorIcon, NtUserDestroyCursor, NtUserGetIconSize) ; les 16 curseurs du système chargés par
  `user32` au premier NtUserSwitchDesktop (rappel LOADDEFAULTCURSORS) et posés par NtUserSetSystemCursor ;
  NtUserSetCursor et GetCursor par thread, l'écran montrant celui du thread sous le pointeur ; WM_SETCURSOR à chaque
  message de la souris qui sort de la file, DefWindowProc (curseur de la classe, flèches doubles des bords) ; le
  curseur logiciel dessine toute forme ; scénario `cursor` (`tests/native/cursor1.c`).
  M6, étape 16 (les icônes) : les icônes du système chargées par `user32` (rappel SETWNDICONS) ; l'icône du titre
  (`cursor::caption_icon`, `Op::Icon`) ; WM_SETICON et WM_GETICON ; les propriétés des fenêtres dans un tas de la
  section partagée (`shared::alloc`), où `user32` les lit ; NtUserDrawIconEx ; scénario `icons` (`tests/native/icon1.c`).
  M6, étape 17 (les barres de défilement des fenêtres, `win32k::scroll`) : l'état des deux barres et leur `SBINFO`
  dans le tas du bureau (`WND.pSBInfo`, lu par `user32`) ; NtUserSetScrollInfo, NtUserSBGetParms,
  NtUserGetScrollBarInfo, NtUserSetScrollBarInfo, NtUserShowScrollBar, NtUserEnableScrollBar ; le cadre dessine
  flèches, fond en damier (`Op::Mono`), curseur, coin et poignée de taille ; HTVSCROLL, HTHSCROLL, HTSIZE ; un clic
  devient WM_SYSCOMMAND SC_VSCROLL, que `user32` suit (DefWndTrackScrollBar) ; scénario `scroll`
  (`tests/native/scroll1.c`). SB_CTL à l'étape 33.
  M6, étape 18 (le défilement, `win32k::scrollex`) : NtUserScrollDC (la copie dans la surface du DC, la région
  découverte) et NtUserScrollWindowEx (par un DC du cache, la région déjà à repeindre décalée, SW_SCROLLCHILDREN,
  SW_INVALIDATE, SW_ERASE) ; BitBlt dans une même surface copie dans le sens du décalage
  (`gdi::bitblt::overlap_order`) ; scénario `scrollex` (`tests/native/scrollx1.c`).
  M6, étape 19 (le caret, `win32k::caret`) : un par thread, dans sa file ; NtUserCreateCaret, NtUserShowCaret,
  NtUserHideCaret (le masquage se compte), SetCaretPos, DestroyCaret, Get/SetCaretBlinkTime, NtUserGetCaretPos ; dessiné
  en inversant l'écran ; il clignote par une minuterie du système dont la procédure est du noyau
  (`timer::set_kernel_timer`, WM_SYSTIMER rendu à NtUserDispatchMessage) ; BeginPaint le cache, EndPaint le remontre,
  ScrollWindowEx le décale ; NtGdiGetPixel ; scénario `caret` (`tests/native/caret1.c`).
  M6, étape 20 (les menus dans le tas du bureau, `win32k::menu`, `abi::menu`) : `MENU` et `ITEM` de ReactOS (textes
  compris) publiés dans le tas du bureau, que `user32` lit (IsMenu, GetMenuItemCount, GetSubMenu, GetMenuState,
  GetMenuString, GetMenuItemInfo…) ; une table sous un seul verrou, recherche par identifiant dans les sous-menus ;
  NtUserThunkedMenuItemInfo complet, NtUserCheckMenuItem, NtUserDeleteMenu, NtUserSetMenuDefaultItem,
  NtUserThunkedMenuInfo, NtUserSetMenuContextHelpId ; SetMenu (une barre par fenêtre, `WND.IDMenu`) ; scénario
  `menu` (`tests/native/menu1.c`).
  M6, étape 21 (la barre de menus, `win32k::menubar`) : mise en page (MENU_MenuBarCalcSize : lignes, MF_HELP à droite,
  places dans le tas) par WM_NCCALCSIZE ; dessin (fond COLOR_MENU, texte centré, préfixe souligné, surligné enfoncé,
  grisé en relief) ; NtUserGetMenuBarInfo, NtUserGetMenuItemRect, NtUserMenuItemFromPoint, NtUserHiliteMenuItem,
  DrawMenuBar (HWNDLOCK_ROUTINE_DRAWMENUBAR) ; scénario `menu`.
  M6, étape 22 (les menus déroulants) : la fenêtre #32768 (`win32k::menupopup` : mise en page, dessin, procédure du
  serveur reconnue à sa classe par `window::server_window_proc`) ; le suivi (`win32k::menutrack` : IntTrackPopupMenuEx,
  MENU_TrackMenu dans le service : place sur le moniteur et rectangle évité, souris capturée, ses messages en
  coordonnées d'écran pendant le suivi, `queue.menu_owner`, clavier, mnémoniques et WM_MENUCHAR, sous-menus,
  notifications, WM_COMMAND ou TPM_RETURNCMD) ; NtUserTrackPopupMenuEx, NtUserEndMenu ; scénario `menu` (touches et
  souris de QEMU).
  M6, étape 23 (la barre suivie) : HTMENU (`defwnd::window_hit_test`) ; WM_NCLBUTTONDOWN donne SC_MOUSEMENU
  (`menutrack::track_mouse_menu_bar` : le menu de l'item sous la souris, `TimeToHide`) ; DefWindowProc des touches du
  menu (`defwnd::key_menu`, `queue.menu_keys` : Alt, F10, Alt et une lettre donnent SC_KEYMENU,
  `menutrack::track_kbd_menu_bar`) ; ←/→ sur la barre ; WM_CANCELMODE (`menutrack::end_menu_of`) ; GetMenuBarInfo
  (fBarFocused, fFocused, `hwndMenu`). Pas encore le menu de la fenêtre.
  M6, étape 24 (le Bloc-notes s'affiche) : GetWindowPlacement et SetWindowPlacement (`win32k::winpos::placement`,
  `set_placement` : rectangle normal dans la zone de travail, make_rect_onscreen, ShowWindow) ; scénario `notepad`
  (`tests/native/notepad1.c` lance le vrai `notepad.exe` : titre, menus, contrôle Edit, barre d'état).
  M6, étape 25 : RegisterWindowMessage (atomes de USER), NtUserQueryWindow (`win32k::window::query`), les
  accélérateurs (`win32k::accel`, `sys::accel` : Create, Copy, Destroy, TranslateAccelerator) : Ctrl+G ouvre « Goto
  line » du Bloc-notes.
  M6, étape 26 (le texte d'Uniscribe) : GetFontData, GetGlyphIndicesW, GetCharABCWidths(I) (`glyph::Font::abc`,
  `win32k::font`), ExtTextOut ETO_GLYPH_INDEX : le texte tapé dans le Bloc-notes s'affiche à sa place.
  M6, étape 27 (la boîte Enregistrer sous) : NtQueryKey(KeyNameInformation) (`cm::Key::full_name`),
  NtQueryObject(ObjectBasicInformation), NtQueryInformationProcess(ProcessDeviceMap) : HKCR, et les lecteurs DOS ;
  les listes libres du buddy chaînées, sans limite (`mm::buddy`, `FreeLink`).
  M6, étape 28 : SetWindowLong de GWL_STYLE et GWL_EXSTYLE (`win32k::window::set_style` : WM_STYLECHANGING,
  `restyle`, `restyle_ex`, WM_STYLECHANGED) ; l'onglet du gestionnaire des tâches se donne `WS_CLIPSIBLINGS` et ne
  peint plus sur sa page ; les sœurs se repeignent de haut en bas de l'ordre Z, comme ReactOS.
  M6, étape 30 (la vue des fichiers de la boîte Enregistrer sous) : NtUserGetIconInfo (`win32k::cursor::icon_info`,
  copies des bitmaps par `gdi::surface::copy_bitmap`, module et ressource), GetDIBits (`gdi::dibits::get_dibits`, 1
  et 32 bits), StretchBlt (`gdi::bitblt::stretch_blt`), GetNearestColor, BI_BITFIELDS de StretchDIBits ;
  NtUserGetAtomName écrit dans le UNICODE_STRING de l'appelant (il écrasait la pile), un SendMessage qui échoue rend 0
  dans `ResultInfo` : le cache d'icônes de `shell32` ne boucle plus, la vue liste `C:\` avec ses icônes ; scénario
  `notepad-saveas`.
  M6, étape 31 (les images de `comctl32`) : BitBlt et StretchBlt entre un bitmap monochrome et des couleurs
  (`gdi::bitblt::Convert` : la couleur de fond du DC source, celles du texte et du fond de la destination) ; l'alpha
  des images de 32 bits (StretchDIBits le garde, les ROP avec source portent sur 32 bits, NtGdiCreateDIBitmapInternal
  `gdi::dibits::create_dibitmap`, NtGdiAlphaBlend `gdi::bitblt::alpha_blend`, le pixel d'une icône prémultiplié ;
  `user32` fait enfin le bitmap d'alpha des curseurs et icônes de 32 bits, mélangés par leur alpha et non leurs masques) ;
  les DIB sections de 4 et 8 bits (`gdi::surface::Format::Indexed`, la couleur la plus proche) et GetDIBits de 4 et 8
  bits (`gdi::dibits::default_palette`) : la barre d'outils de la boîte Enregistrer sous, sa barre des emplacements et
  les icônes du gestionnaire des tâches s'affichent justes.
  M6, étape 32 (la barre des emplacements) : `minoinit.exe` enregistre `shell32` (DllRegisterServer, RegistrationPhase2
  de `syssetup.inf`) ; NtQueryKey(KeyNameInformation) accepte un handle qui porte un droit quelconque
  (`ob::HandleTable::reference_as_with_any_access`) ; NtSetInformationFile(FileBasicInformation) sonde sur 4
  octets, comme ReactOS : les CLSID du shell et leurs icônes sous HKCR, les cinq emplacements de la boîte
  Enregistrer sous avec leurs icônes.
  M6, étape 34 (la casse des noms 8.3, Io) : comme `vfatfs` de ReactOS (FATAddEntry), un nom que le 8.3 tient garde
  sa casse : tout en majuscules, son entrée 8.3 seule ; une base ou une extension toute en minuscules, les drapeaux
  de casse de NT (octet 12 : `fat::CASE_LOWER_BASE`, `CASE_LOWER_EXT`), relus par `FatVolume::dir_entries` ; à casse
  mixte, des entrées de nom long devant l'entrée 8.3 en majuscules : « Recent » s'affiche « Recent ». La règle est
  dans `libs/fatfs` (`fatfs::image::case_flags`, que Io réexporte), dont les images (`tools/mkfat`, image GPT) la
  suivent aussi. FileBothDirectoryInformation rend le nom 8.3 de toute entrée FAT, comme `vfatfs`.
  M6, étape 35 (réduire, agrandir, rétablir, `win32k::winpos`) : co_WinPosMinMaximize (`winpos::min_maximize` :
  `WS_MINIMIZE`, `WS_MAXIMIZE`, WM_QUERYOPEN, WM_GETMINMAXINFO, WM_SIZE `SIZE_MINIMIZED` ou `SIZE_MAXIMIZED` par
  `SWP_STATECHANGED`) et la place gardée de chaque fenêtre (`winpos::InternalPos` : rectangle normal, places réduite
  et agrandie), que lisent et donnent GetWindowPlacement et SetWindowPlacement ; ShowWindow de toutes ses commandes,
  une fenêtre créée réduite ou agrandie ; la fenêtre active réduite cède l'activation
  (`input::activate_other_min`). Agrandie, une fenêtre a son cadre épais hors de l'écran ; réduite, sans shell, elle
  devient une barre de titre à la première case libre en bas à gauche (MINIMIZEDMETRICS `ARW_BOTTOMLEFT`, pas
  `ARW_HIDE` comme ReactOS : `winpos::icon_slot`), dont les boutons répondent. Le cadre : le bouton du titre peint
  enfoncé pendant son suivi (`paint::draw_caption_button`), le glyphe Rétablir, le double-clic sur le titre
  (`defwnd::double_click`) ; scénario `minmax` (`tests/native/minmax1.c` : ShowWindow, puis la souris de QEMU).
  M6, le logon jusqu'à `userinit` ([`docs/compat/m6-logon.md`](docs/compat/m6-logon.md), scénario `logon`) :
  NtCreateToken (`se::Token::create` ; propriétaire et groupe principal vérifiés, session du moniteur de références),
  NtDuplicateToken (`Token::duplicate_as`, EffectiveOnly, les droits du handle copié pour un accès nul),
  FileEaInformation, NtLoadKey et NtUnloadKey (`cm::load_hive`, `cm::unload_hive` : le `NTUSER.DAT` du profil en
  `\REGISTRY\USER\<SID>`), NtSetDefaultLocale de l'utilisateur (son profil ; `ex::locale` sépare utilisateur et
  système), `ProcessAccessToken` (`ps::EProcess::set_primary_token`) ; `Locale` dans la couche Mino ;
  `userinit.exe` sur le disque. `winlogon` ouvre la session, `msgina` lance `userinit` sous le jeton de
  l'utilisateur, qui lance `explorer.exe` (dans `C:\WINDOWS`, sur le disque des scénarios `shell = explorer`) : sa
  barre des tâches s'affiche, il s'arrête à son bureau. NtUserGetAtomName écrit dans la UNICODE_STRING de l'appelant
  (bornée par `MaximumLength`, avec son nul ; `win32k::atom::query_name`, « #n » d'un atome entier) : il écrasait la
  pile de `user32` (ClassNameToVersion). NtUserMessageCall(FNID_SENDMESSAGE) écrit toujours `ResultInfo` (0 si
  l'envoi échoue : `user32` rend sinon sa variable non initialisée) ; une fenêtre déjà active n'est pas réactivée et
  le focus reste dans ses filles (`win32k::input::activate`, co_IntSetActiveWindow). MsgWaitForMultipleObjects :
  l'événement de la file de chaque thread GUI dans la table de son processus (ONEPARAM_ROUTINE_GETINPUTEVENT,
  `win32k::queue::input_event`) ; la fenêtre du shell (NtUserSetShellWindowEx, `win32k::shell` : station,
  `DESKTOPINFO`, au fond de l'ordre Z) ; SetWindowPos découvre par régions visibles (VisBefore moins VisAfter). Le
  bureau d'`explorer` est créé sous sa barre des tâches, et il en peint le fond (NtUserPaintDesktop,
  `win32k::desktop::paint_desktop`) ; un chemin de bureau sans station prend la station héritée ou WinSta0
  (`win32k::startup::default_station`, `ob::HandleTable::find_by_type`) ; les DC pris refont leur région après
  chaque SetWindowPos (`win32k::dce::reset_active_dcs`). Pas encore ses icônes. La PR 133 fusionnée : fenêtres
  `HWND_MESSAGE`, serveurs COM du disque enregistrés par `minoinit` (CLSID_StartMenu, CLSID_RebarBandSite). Le bouton
  Démarrer placé par DeferWindowPos (`win32k::deferpos` : BeginDeferWindowPos par NtUserCallOneParam 0x1E, un lot
  `TYPE_SETWINDOWPOS`, NtUserDeferWindowPos, NtUserEndDeferWindowPosEx) ; NtUserSetWindowRgn sans région,
  NtUserRemoveProp ; scénario `defer-window-pos`. La branche des icônes fusionnée (étapes 30 à 32 de
  `m6-fenetres.md`) : le menu Démarrer se crée, la barre aussi (zone de notification, horloge), le bureau montre ses
  icônes, et un clic sur Démarrer ouvre le menu (scénario `logon`, `screen-wait`) : **le premier critère du M6 est
  coché**. Les crochets (PR 136) le font suivre la souris (`win32k::hook` : objets `TYPE_HOOK` dans le tas du bureau,
  chaînes par thread et par bureau, `fsHooks`, NtUserSetWindowsHookEx, NtUserUnhookWindowsHookEx,
  NtUserCallNextHookEx, NtUserCallMsgFilter ; WH_GETMESSAGE dans `queue::peek`, WH_MSGFILTER dans la boucle des
  menus), avec NtUserWindowFromPoint, NtUserGetAncestor, Get/SetForegroundWindow ; scénario `hooks`
  (`tests/native/hook1.c`). M6, étape 33 : les contrôles ScrollBar (SB_CTL : le `SBWND` dans les octets de plus,
  `abi::user::SbWndExtra32`, lu par `user32` ; GetScrollBarInfo(OBJID_CLIENT), EnableScrollBar, ShowScrollBar) et
  GWLP_WNDPROC d'une fenêtre à procédure du serveur (`win32k::window::replace_procedure`, IntSetWindowProc : ATL
  sous-classe la poignée de taille de l'autocomplétion de `browseui`) ; scénario `scroll-control`
  (`tests/native/sbctl1.c`) : la fenêtre de dossier d'`explorer` s'ouvre (« My Documents »). M6, étape 36 : elle
  montre sa barre d'adresse et ses fichiers ; SPI_GETNONCLIENTMETRICS accepte la structure de Vista (504 octets,
  celle du `comctl32` de ReactOS : refusée, le ReBar de la barre d'adresse avait une police de n'importe quoi et
  32767 pixels de haut), NtUserGetComboBoxInfo (CB_GETCOMBOBOXINFO), NtUserLockWindowUpdate
  (`win32k::dce::lock_window_update` : DC et cadre de la fenêtre verrouillée sans rien à peindre), NtUserDrawCaption
  (`win32k::paint::draw_caption`, `nonclient::caption_ops` : le titre repeint après WM_SETTEXT) ; scénarios
  `rebar` (`tests/native/rebar1.c`), `caption` (`tests/native/caption1.c`), `folder-view` (Win+R, `C:\WINDOWS`).
  Les raccourcis clavier (`win32k::hotkey` : NtUserRegisterHotKey, NtUserUnregisterHotKey, WM_HOTKEY au clavier,
  Ctrl+Échap de la fenêtre du shell) : `winlogon` reçoit Ctrl+Alt+Suppr (la SAS : « Security », « Unlock
  Computer »), Win+R d'`explorer` ouvre « Run » ; scénario `hotkey` (`tests/native/hotkey1.c`). Ctrl+Échap et la
  touche Windows seule (`hotkey::WINDOWS_KEY`) ouvrent le menu Démarrer par HSHELL_TASKMAN ; scénario
  `start-menu-keys` (`tests/native/startmn1.c`).
  M6, étape 37 : le menu de la fenêtre (`win32k::sysmenu` : le menu système dans `WND.SystemMenu`, le gabarit
  SYSMENU de `user32` par le rappel LoadMenu, ses glyphes de Marlett, ses items selon l'état de la fenêtre ;
  NtUserGetSystemMenu, NtUserSetSystemMenu ; HTSYSMENU ; le clic sur l'icône, Alt+Espace, le double-clic qui
  ferme : `menutrack`) ; SW_HIDE de la fenêtre active cède l'activation ; scénario `window-menu`
  (`tests/native/sysmenu1.c`).
  M6, étape 38 : le clic droit sur le titre ou son icône ouvre le menu de la fenêtre au point
  (`sysmenu::nc_rbutton_down`, NC_HandleNCRButtonDown : la souris prise jusqu'au relâchement ;
  `sysmenu::context_menu`, WM_CONTEXTMENU : TrackPopupMenu, les deux boutons depuis le titre) ; TrackPopupMenu
  d'un menu système le met à l'état de sa fenêtre (`menutrack::track_popup_menu`) ; scénario `window-menu`.
  M6, étape 39 : déplacer et redimensionner au clavier (Move et Size du menu de la fenêtre : `sizemove::keyboard_start`,
  DefWndStartSizeMove ; le curseur au milieu du titre, ou un bord choisi par une flèche ; dans la boucle, chaque flèche
  déplace le curseur de 8 pixels, Entrée finit, Échap rend la place) ; `mouse::set_cursor_pos` (UserSetCursorPos : le
  curseur placé et son WM_MOUSEMOVE) ; scénario `keyboard-move` (`tests/native/kbdmove1.c`).
  M6, étape 40 : ← et → aux bouts de la barre passent au menu de la fenêtre, et de lui à la barre
  (`menutrack::do_next_menu`, MENU_DoNextMenu : WM_NEXTMENU à la propriétaire, qui peut donner la barre ou le menu
  d'une autre fenêtre, le suivi y passant) ; scénario `next-menu` (`tests/native/nextmenu1.c`).
  M6, étape 41 : le bouton de fermeture suit Close (`sysmenu::close_enabled` : Close grisé, désactivé ou absent du
  menu système, une classe CS_NOCLOSE ; le menu pas créé pour le lire) : grisé au dessin, sans effet au clic,
  repeint quand EnableMenuItem change une commande du système (`menu::enable`, `paint::draw_caption_buttons`) ;
  scénario `close-button` (`tests/native/closebtn1.c`).
  M6, étape 42 : SetForegroundWindow active une fenêtre réduite (`input::can_set_foreground` ; `can_activate`
  reste la règle de co_WinPosActivateOtherWindow), sans lui donner le clavier (`input::activation_takes_focus` :
  ses touches lui vont en touches système), WM_ACTIVATE dit si elle est réduite (`input::activate_wparam`) ;
  Entrée la rétablit (`defwnd::key_menu`, `KeyMenu::Restore`) ; scénario `foreground-minimized`
  (`tests/native/fgmin1.c`).
  M6, étape 43 : activer la fenêtre d'un autre thread passe par les événements de sa file (`queue::QueueEvent` :
  `Activate`, POSTEVENT_SAW ou WM_ASYNC_SETACTIVEWINDOW, et `Deactivate`, POSTEVENT_DAW ; `queue::process_events`
  après les messages postés et les entrées) : `input::activate_event` (IntActivateWindow) et
  `input::deactivate_thread` (IntDeactivateWindow : WM_NCACTIVATE et WM_ACTIVATE inactifs, WM_ACTIVATEAPP,
  WM_KILLFOCUS, Ctrl, Alt et Maj relâchées) dans le thread des fenêtres, tout de suite au thread courant ; les
  événements dépassés partent (FindRemoveEventMsg) ; scénario `async-activate` (`tests/native/asyncact1.c`).
  M6, étape 44 (le changement de résolution) : le pilote `drivers/video/bochs-dispi` (le VGA de QEMU et le VBoxVGA
  de VirtualBox : `hal::bochs`, la barre 0 par `hal::pci::memory_bar`, GETCAPS, la mémoire vidéo ; 19 modes à 32
  bits, de 640×480 à 2560×1600 sous QEMU), préféré à `gopfb` (fixe) ; `abi::display` (`DEVMODEW`,
  `DISPLAY_DEVICEW`) ; `win32k::display_settings` (`\\.\DISPLAY1` et son moniteur, les modes en `DEVMODEW`,
  `find_mode`, `switch` : métriques, moniteur, capacités de l'écran, bureaux, DC, pointeur, WM_DISPLAYCHANGE aux
  fenêtres de premier niveau, tout repeint) ; `sys::display` (NtUserEnumDisplayDevices, NtUserEnumDisplaySettings,
  NtUserChangeDisplaySettings ; le registre `Control\Video\{4D494E4F-…}\0000`, repris au démarrage ;
  `HARDWARE\DEVICEMAP\VIDEO`) ; EnableWindow (NtUserCallTwoParam 0x60, `window::enable_window`), NtGdiTransparentBlt ;
  `desk.cpl` et `rundll32.exe` sur le disque ; `screen-size = L H` dans un scénario ; scénarios `display-mode`
  (`tests/native/display1.c`), `display-panel` (`tests/native/display2.c` : le panneau Affichage au clavier passe
  l'écran à 640×480) et `display-desktop` (le même panneau ouvert depuis le bureau d'`explorer` par Win+R et
  « control desk.cpl,,3 » ; la barre des tâches suit) : **le troisième critère du M6 est coché**. Un programme en plein
  écran (CDS_FULLSCREEN) qui finit, même par une exception, rend l'écran : `display_settings::Screen` retient le dernier
  processus qui l'a demandé, et `process_ended` revient au mode du bureau depuis son dernier thread, qui n'a plus de bureau et
  n'est pas forcément un thread GUI (WM_DISPLAYCHANGE sans attente) ; scénario `full-screen-end`
  (`tests/native/fullscr1.c`).
  M6, étape 45 : le presse-papiers (`win32k::clipboard`, `sys::clipboard`) : un par station
  (`WindowStation::with_clipboard`, `winsta::stations`), ses données dans des objets `TYPE_CLIPDATA`
  (NtUserConvertMemHandle, NtUserCreateLocalMemHandle) ; OpenClipboard par fenêtre, EmptyClipboard
  (WM_DESTROYCLIPBOARD avant le vidage), SetClipboardData (rendu différé : WM_RENDERFORMAT, d'un processus à
  l'autre), GetClipboardData (CF_TEXT, CF_OEMTEXT, CF_UNICODETEXT synthétisés par `user32`, CF_LOCALE par le noyau),
  le numéro de séquence d'XP, EnumClipboardFormats (ONEPARAM 0x25), la chaîne des visionneuses (WM_DRAWCLIPBOARD,
  WM_CHANGECBCHAIN) ; WM_RENDERALLFORMATS au propriétaire détruit, la fin d'un thread ferme ce qu'il a ouvert, les
  données posées survivent à leur processus. `TEB.CurrentLocale` rempli (Ps : GetThreadLocale rendait 0) ;
  `QS_SENDMESSAGE` éteint aussi parmi les bits de changement avec le dernier message envoyé (MsgWaitForMultipleObjects
  n'attendait plus). Scénarios `clipboard` (`tests/native/clip1.c`, deux processus) et `notepad-clipboard`
  (`tests/native/npclip1.c` : Ctrl+C puis Ctrl+V dans le Bloc-notes).
  M6, étape 46 : SetActiveWindow (`input::set_active`, NtUserSetActiveWindow : une fenêtre du thread, pas une
  fille, active et au premier plan ; NULL : une autre ; la fenêtre d'un autre thread : rien), qu'EndDialog appelle
  pour le propriétaire d'une boîte modale ; scénario `enable-window` (`tests/native/enable1.c` : EnableWindow et
  SetActiveWindow comme une boîte modale les fait à son propriétaire).
  M6, étape 51 : une touche reçoit sa fenêtre quand elle sort de la file, pas à la frappe
  (`queue::QueueState::key_target` : celle qui a alors le clavier, sinon la fenêtre active en touche système) ; ce
  qu'on tape pendant qu'un programme est occupé suit le clavier. Un écart voulu avec ReactOS ; scénario `type-ahead`
  (`tests/native/typeahd1.c`).
  M6, étape 52 : ce que Firefox demande à GDI : la transformation du monde identité (`gdi::dc::modified_world` :
  `cairo` la pose avant chaque texte), OffsetRgn d'une région complexe
  (`gdi::rgnobj::offset`), les mesures d'un glyphe (`font::glyph_metrics`) ; scénario `text`.
  M6, étape 53 : une transformation du monde qui déplace (`gdi::dc::DcState::world`, dans tout ce qui passe par
  `logical_origin` et `logical_offset`, SaveDC et RestoreDC compris) : `Skia`, dans Firefox 52, place ainsi chaque lettre
  dans son bitmap ; la largeur d'une lettre par son index (GetCharWidthI, `fontobj::char_widths`). Une échelle ou une
  rotation est encore refusée ; scénario `text`.
  M6, étape 54 : les fenêtres d'UpdateLayeredWindow (`win32k::layered` : les menus et panneaux de Firefox 52). Mino ne
  compose pas : une telle fenêtre garde son image et le fond qu'elle couvre, et se mélange toujours sur ce fond, jamais sur
  elle-même ; un clic traverse ses pixels transparents. SetLayeredWindowAttributes est encore refusé ; scénario
  `layered-window` (`tests/native/layered1.c`).
  M6, étape 55 : WM_NCPAINT se coupe à la région demandée (`paint::nc_paint`) : un programme qui dessine son titre ne le
  perd plus ; scénario `caption`.
  M6, étape 56 : le `CLS` désigne les icônes et le curseur de sa classe (`cursor::ClassCursor` : la tête de l'objet dans la
  section partagée), que GetClassLong lit : la barre des tâches y prend l'icône d'un bouton ; scénario `icons`.
  M6, étape 57 : une fenêtre réduite, agrandie ou rétablie a `SWP_STATECHANGED` et `SWP_FRAMECHANGED` dans son
  WM_WINDOWPOSCHANGED (`winpos::STATE_CHANGED`), un écart voulu avec ReactOS ; scénario `minmax`.
  M6, étape 59 : un thread qui devient GUI a la disposition de clavier par défaut (`keyboard::default_layout`, `CLIENTINFO`)
  et GetKeyboardLayout la rend (`keyboard::thread_layout`) ; à 0, Firefox 3.6 tapait un caractère étrange à Ctrl et une
  lettre ; scénario `keyboard`.
  Le panneau Affichage ([`docs/compat/m6-affichage.md`](docs/compat/m6-affichage.md)), le papier peint :
  SPI_SETDESKWALLPAPER et SPI_GETDESKWALLPAPER (`sys::sysparams`, où est tout NtUserSystemParametersInfo),
  `win32k::wallpaper` (le BMP que le panneau a converti par `gdiplus`, lu dans une section du noyau ; centré, en mosaïque,
  étiré, ajusté, rempli), peint par PaintDesktop et par la fenêtre du bureau ; trois images de ReactOS et `windowscodecs.dll`
  sur le disque ; scénarios `wallpaper` (`tests/native/wallppr1.c`) et `desktop-wallpaper` (le panneau, une coupure de
  courant, l'image encore là).
  Ses couleurs, tailles et polices (`sys::appearance` : NtUserSetSysColors, NtUserUpdatePerUserSystemParameters qui lit le
  profil à l'ouverture de la session, les SPI_* de l'apparence) : `win32k::gdi::syscolor` (une couleur change l'objet
  derrière le handle de son pinceau ; WM_SYSCOLORCHANGE, tout repeint), `win32k::metrics` (`Parameters`) ; les effets sont
  gardés, pas dessinés ; scénarios `system-colors` (`tests/native/syscolr1.c`) et `desktop-appearance` (la combinaison
  Brick, une coupure de courant, les couleurs encore là).
  Son écran de veille (`win32k::screensaver`, `sys::screensaver`) : le thread d'entrée brute compte le temps sans entrée
  (GetLastInputInfo), demande à la fenêtre active (SC_SCREENSAVE), puis DefWindowProc à `winlogon`
  (LN_START_SCREENSAVE), qui lance `SCRNSAVE.EXE` ; SPI_GETSCREENSAVEACTIVE rend FALSE à `winlogon`, qui a son propre
  décompte ; six `.scr` de ReactOS sur le disque ; scénarios `screen-saver` (`tests/native/scrsave1.c`) et
  `desktop-screensaver` (le panneau, une minute, une coupure de courant, et l'écran de veille revient).
  Ses thèmes visuels, les quatre de ReactOS : `uxtheme` dessine les fenêtres dans chaque programme, par le crochet d'API de
  USER (`win32k::apihook`). `MINOTHEM.DLL` (`tests/native/minotheme.c`), que `winlogon` charge au démarrage, l'enregistre à la
  place du service Themes (ADR-037 acceptée : `uxtheme` prend sous 5.1 une forme de RegisterUserApiHook que le `user32` de
  ReactOS n'a pas) ; les thèmes et `comctl32` 5.82 et 6 (`winsxs`) sur les disques du bureau ; scénarios `visual-styles`
  (`tests/native/theme1.c`) et `desktop-theme` (le vrai panneau, une coupure de courant, le thème encore là).
  « Sillage », le thème de Mino, à côté d'eux : `tools/mktheme` dessine ses images par du code, en calcul entier, et fait le
  `.msstyles` (`pe::resources` : le répertoire de ressources d'une image) ; il n'est pas choisi d'office ; scénario
  `desktop-sillage` (le vrai panneau).
  M6, étape 60 : les pinceaux d'un motif monochrome de 8 × 8 pixels (`brush::pattern_of`, lu à la création) et leur origine
  (`DcState::brush_origin` : SetBrushOrgEx, en lot) ; le fond des barres de défilement de Firefox 52 était noir ; scénario
  `bitmap`.
  M6, étape 62 : GDI ne décode plus un bitmap entier : il dessine et lit par tuiles ce que l'appel touche
  (`gdi::tiles`, `Bitmap::tile`, `Surface::draw_in`, `Surface::read` ; `Surface::raw_pixels` seulement pour un petit
  bitmap), et ce qui doit tenir d'un bloc se demande par `tiles::room_for` ou `tiles::pixels`, qui échouent. Un programme
  arrêtait le système avec un grand bitmap d'un bit, ou une étendue démesurée donnée à StretchBlt ; scénario `bitmap-big`
  (`tests/native/bigbmp1.c`).
  M6, étape 58 : GetMessagePos et GetMessageTime (`queue::QueueState::note_last` : la place et la date du dernier message
  sorti) ; `comctl32` donne cette place à WM_CONTEXTMENU, et `shell32`, en (0, 0), sélectionnait tous les fichiers ; un
  message posté, une touche et WM_TIMER sont à la place du curseur ; scénario `listview`.
  M6, étape 61 : Ctrl et une lettre donnent leur caractère de contrôle (WM_CHAR 1 à 0x1A) quand la disposition n'en a pas
  (`kbdtables::Tables::translate_char` : une ligne sans caractère laisse chercher plus loin) ; Ctrl+C et Ctrl+V marchent dans
  un champ de saisie de `user32` ; scénario `edit-keys` (`tests/native/editkey1.c`).
  M6, étape 62 : GradientFill de rectangles (`gdi::gradient`), DC_PEN et sa couleur (SetDCPenColor, lue à chaque trait par
  `dc::line_pen`), Ellipse (`gdi::ellipse`) : l'aperçu de l'onglet Appearance du panneau Affichage et l'écran de veille
  « Circles » ; scénario `polygons`.
  M6, étape 63 : les fenêtres qui ne sont pas des rectangles (`win32k::winrgn` : NtUserSetWindowRgn avec une région, que
  suivent les régions visibles, le dessin et la souris ; `WND.hrgnClip` désigne une région publique, que `user32` lit et
  qu'aucun programme ne change ; la fenêtre garde son rang et ses filles sont coupées, comme sur Windows 11, un écart voulu
  avec ReactOS), NtGdiExtCreateRegion (`gdi::rgnobj::from_data`) ; scénario `window-region` (`tests/native/winrgn1.c`).
  M6, étape 64 : ce qu'un thème demande à win32k : le crochet d'API, WM_NCUAHDRAWCAPTION (`paint::repaint_caption` : le noyau
  ne peint plus un titre tant que le crochet est là), NtUserPaintMenuBar, TrackMouseEvent (`win32k::trackmouse`, aux réponses
  de Windows 11), les pinceaux de tout bitmap (`gdi::brush::Tile`), ExcludeClipRect, GetDIBColorTable
  (`gdi::dibits::color_table`), UnregisterClass (`class::ClassLists::unregister`, aux réponses de Windows 11) ; scénarios
  `track-mouse` (`tests/native/trackms1.c`), `bitmap` et `class-null-instance`.
  M6, étape 65 : FindWindow et FindWindowEx (`win32k::findwnd`, NtUserFindWindowEx : les enfants directs d'un parent, dans
  l'ordre Z, aux réponses de Windows 11), par où `explorer` trouve sa barre des tâches et son bureau (« afficher le Bureau »,
  Win+D) ; scénarios `find-window` (`tests/native/findwnd1.c`) et `show-desktop` (`tests/native/showdsk1.c`).
  M6, étape 66 : WM_COPYDATA vers un autre thread ou processus (`win32k::copydata` : les données copiées à l'envoi, 64 Mio au
  plus, puis données au destinataire dans un bloc de son processus, pas sur sa pile), par où Shell_NotifyIcon met l'icône d'un
  programme près de l'horloge ; les autres messages à pointeur vers un autre processus restent refusés ; scénarios `copy-data`
  (`tests/native/copydat1.c`) et `tray-icon` (`tests/native/trayico1.c`).
  M6, étape 67 : GDI ne garde plus d'un bloc les rectangles d'un polygone, d'une ellipse ou d'une région, dont un programme
  choisit le nombre : ceux d'un polygone se calculent à mesure (`gdi::polyfill::Spans`), Polygon, Ellipse et PolyBezier
  dessinent par suites, une région faite par CreatePolygonRgn, CombineRgn ou ExtCreateRegion en a 65 536 au plus
  (`gdi::region::MAX_RECTS`), et ce qu'un programme garde se demande par `tiles::room_to_keep` ; au-delà, l'appel échoue (`ERROR_NOT_ENOUGH_MEMORY`). Un programme arrêtait le système
  avec un polygone de 2 048 points ; scénario `polygon-big` (`tests/native/bigpoly1.c`).
  M6, étape 69 : NtUserAlterWindowStyle (`window::alter_style` : un style changé sans message, par quoi un bouton radio coché devient
  l'arrêt de tabulation) : une boîte garde le bouton radio choisi à son ouverture ; scénario `radio-buttons` (`tests/native/radio1.c`).
  M6, étape 70 : la zone cliente d'une fenêtre créée part de sa taille après WM_NCCREATE (la barre d'outils de `comctl32` s'y
  dimensionne) ; scénario `size-in-nccreate` (`tests/native/sizecre1.c`).
  M5, la console ([`docs/compat/m5-console.md`](docs/compat/m5-console.md), scénario `console`) : `CONSOLE1.EXE`
  lance par CreateProcessW `THREADS1.EXE` (sous-système CONSOLE, construit par `xtask`) ; NtCreateProcess(Ex) rend le
  PEB dans le TEB du créateur (`NtTib.ArbitraryUserPointer`, comme ReactOS) ; emprunt d'identité
  (`ps::ethread::Impersonation`, `se::client`, NtImpersonateThread, ThreadImpersonationToken, NtOpenThreadToken) ;
  NtUserConsoleControl, NtUserResolveDesktop (`sys::console`). Étape 2 (les polices) : la ruche SOFTWARE montée
  (`userland::mount_software_hive`), les polices de `\SystemRoot\Fonts` installées (`io::Volume::list` ;
  `win32k::font` : table de polices, `glyph::Names`), la correspondance d'un LOGFONT par `FontSubstitutes`, famille,
  graisse, italique et pas (`fontobj::realize`), NtGdiGetFontFamilyInfo (`fontobj::family_info`) : la console de
  `consrv` est créée (police VGA), `THREADS1.EXE` va au bout. Étape 3 : Sleep(0) cède le reste du quantum à un
  thread prêt de même priorité (`ke::sched::Scheduler::yield_to_equal`, `Platform::yield_execution`) ; les 8 threads
  attendent la section critique : le critère des 8 threads du M5 est coché. Étape 4 : la fenêtre console montrée
  (NtUserSetWindowLong : octets de plus et GWLP_USERDATA ; NtUserShowWindowAsync ; NtUserPostMessage à une fenêtre ;
  un thread client converti va sur le bureau de démarrage de son processus, pris de `lpDesktop`,
  `win32k::startup`) ; `CONSHOW1.EXE` garde sa console à l'écran. Étape 5 : le texte de la console peint ; Mm projette
  une section dans le noyau (`mm::system_view`, MmMapViewInSystemSpace, région de 02 §4.2) ; les capacités de l'écran
  dans la table des handles (`win32k::gdi::devcaps`) ; les DIB sections de 32 bits, vues du processus et du noyau
  (`win32k::gdi::surface`, NtGdiCreateDIBSection), les DC en mémoire (NtGdiCreateCompatibleDC, NtGdiSelectBitmap ;
  `DcState::draw` peint sur l'écran ou le bitmap), BitBlt (`win32k::gdi::bitblt`, ROP3 avec source), les pinceaux
  d'un client (NtGdiCreateSolidBrush) ; `consrv` peint « Mino console » ; scénario `bitmap` (`tests/native/bitmap1.c`).
  Étape 6 : le clavier jusqu'aux fenêtres ; le pilote `drivers/input/i8042` (IRQ1 → anneau de `hal::ps2` →
  KEYBOARD_INPUT_DATA), le thread d'entrée brute (`ntoskrnl::input` : DPC, événement), les tables de la disposition
  (`win32k::kbdtables` : VSC→VK, ToUnicode), `win32k::input` (ProcessKeyEvent, état du clavier, premier plan à
  l'activation d'une fenêtre, SetFocus, TranslateMessage), les touches dans la file (`QS_KEY`, état du clavier du
  thread) ; `keys = MARQUEUR => TOUCHES` fait taper des touches par le moniteur de QEMU ; scénario `keyboard`
  (`tests/native/keys1.c`). La sonde garde ses enfants depuis leur création (`ps::set_create_process_notify`).
  Étape 7 (`cmd.exe` interactif) : ReadConsoleW marchait déjà ; NtQueryDirectoryFile (`abi::file` : entrées des
  classes 1, 2, 3, 12 ; `io::directory` : expression avec les jokers DOS de `kernel32`, tampon aligné ;
  `io::File::query_directory` : état de l'énumération dans le `File`, expression de la première requête, nom long ou
  8.3, reprise à la place de l'entrée) : `dir` et `copy` ; le vrai `cmd.exe` sur le disque lit ses commandes tapées
  dans sa console (`echo`, `set`, `copy`, `type`, `dir`, un `.bat`) ; la sonde attend 10 s après la dernière touche
  (`ntoskrnl::input::last_key_time`) ; scénario `cmd` (`tests/native/concmd1.c`, `read1.c`). Étape 8 (ce que
  `dir` affiche autour des noms) : FileNameInformation, FileFsVolume/Attribute/Size/FullSizeInformation (numéro de
  série du BPB, entrée de volume, clusters libres comptés dans la FAT) ; dates de FAT (`fat::FatTime`) écrites par Io
  à la création et à l'écriture, et par `tools/mkfat` (2004-08-04 12:00, des images identiques) ;
  NtSetInformationFile(FileBasicInformation) ; NtQueryDefaultLocale (`ex::locale`, `Nls\Language`) ; `xtask`
  attend qu'une touche soit relâchée avant la suivante (QEMU 8.2 perd des relâchements sinon) ; `hal::ps2` compte
  ce qu'il perd. **Le critère de `cmd.exe` interactif du M5 est coché.**
  M5, étape 9, les tubes nommés (étape 24 de `compat/m5-csrss.md`) : NPFS dans Io (`io::npfs` : `\Device\NamedPipe`,
  tubes et instances, états, files de données en messages ou en octets avec quotas, lectures partielles, écritures
  qui attendent le quota, aperçu, attente d'instance ; `io::request` : demandes en attente finies hors du verrou) ;
  `sys::pipe` : NtCreateNamedPipeFile, NtFsControlFile (FSCTL_PIPE_LISTEN, DISCONNECT, PEEK, WAIT), NtCancelIoFile, les
  tubes dans NtCreateFile, NtReadFile, NtWriteFile, NtQuery/SetInformationFile et les attentes ; E/S asynchrones des
  tubes (`STATUS_PENDING`, puis le bloc d'état et les données écrits dans le processus du demandeur, son événement et
  son APC de fin). Le vrai `winlogon` démarre son serveur RPC sur `\pipe\winreg` ; scénario `pipes`
  (`tests/native/pipe1.c`). Au M8, la fin d'un thread annule ses E/S qui attendent (IoCancelThreadIo :
  `ps::thread_io`, où `sys::io_call` inscrit chaque demande) : bloc d'état écrit, événements signalés, sans APC.
  M5, étape 9, `services.exe` et `lsass.exe` (étape 25 de `compat/m5-csrss.md`) : le serveur de commandes du
  moniteur de références (`ntoskrnl::srm` : `\Security`, `\SeRmCommandPort`, `\SeLsaInitEvent`, un thread noyau qui
  accepte `lsass` et se connecte à son `\SeLsaCommandPort` ; `se::logon` ; un TID réservé du processus System,
  `ps::ethread::reserve_system_thread_id`) ; les ruches SECURITY et SAM ; ThreadAmILastThread ; NtSetDefaultLocale ;
  NtUserSetLogonNotifyWindow. L'horloge écrit la page `KUSER_SHARED_DATA` de l'ancien chargeur par son alias du noyau
  (STOP 0x0A corrigé). `winlogon` lance `services.exe` et `lsass.exe`, charge `msgina`, crée sa fenêtre SAS et reste
  dans sa boucle : la suite est USER (messages envoyés entre threads, M6).
  M5, étape 9, un tampon du noyau envoyé à la fenêtre d'un autre thread (étape 26) : `win32k::sent::send_buffer`
  (la copie du tampon va au thread de la fenêtre, ce que la procédure y écrit revient). `winlogon` lit alors la
  ruche du LiveCD (`Setup\SetupType`, `setup -mini`) et lance l'installation de ReactOS au lieu du logon : la
  couche Mino des ruches (ADR-012) est à trancher.
  M5, étape 9, la couche Mino des ruches et le logon (étape 27, ADR-023 proposée) : `tools/mkhive` applique
  `tools/mkhive/mino.inf` aux ruches épinglées à la construction du disque (`regf::builder::KeyNode::read`), et un
  service dont le disque n'a pas le fichier n'y démarre plus d'office (`mkhive::services`) ; le
  premier démarrage est en mode installation (`samsrv` crée les comptes, `winlogon` lance `minoinit.exe` :
  profils, `NTUSER.DAT` de `Default User`, `SetupType` = 0, redémarrage), le second va au logon. Les ports de
  complétion d'E/S (`io_manager::completion`, `sys::completion`), DEFAULT en `\REGISTRY\USER\.DEFAULT`,
  `SystemDrive` donné à `smss`, les répertoires FAT à nom long, NtAllocateLocallyUniqueId ; scénario `logon` :
  `msgina` ouvre la session d'`Administrator`, `lsasrv` s'arrête à NtCreateToken (la suite au M6 : le logon jusqu'à
  `userinit`).
  Le dernier critère du M5, les apitests de ReactOS ([`docs/compat/m5-rostests.md`](docs/compat/m5-rostests.md)) :
  `cargo xtask rostests-fetch` clone l'arbre 0.4.16 (sans lui, les scénarios sont sautés) ; `xtask/src/rostests.rs`
  compile les modules `ntdll` et `kernel32` en un pilote (commande initiale de `smss` à la place de winlogon, il
  prend `WinSta0\Default`) et un coureur où chaque test tourne, détaché, sa sortie relayée par `DbgPrint` ;
  scénarios `rostests` et `rostests-kernel32`, jugés par un plancher (`apitests-floor`, qui ne baisse pas) et le
  seuil du jalon (50 %, rapporté). Le banc est le même sous GCC 13 et 14 (`-D_Ret_opt_z_=`, `GCC14_ERRORS`) ; les
  pages de code 936, 949, 950, `dnsapi.dll` sur le disque et le nom DNS dans `mino.inf` : ntdll 44/84,
  kernel32 16/29, **le M5 est terminé**. Ps annonce la fin de chaque thread à son port de fin ou au port d'exception de
  son processus (`LPC_CLIENT_DIED`, `lpc::request_port`) : `csrss` lâche ses clients morts, et leurs threads Ke.
  M7 commencé : la liste des dix applications et leur banc d'essai
  ([`docs/compat/applications.md`](docs/compat/applications.md#le-banc-dessai) : `cargo xtask fetch-apps`,
  `xtask/src/apps.rs`, scénarios `app-<id>`, `tests/native/appbench.c`) ; le bilan de départ désignait ce qui
  bloquait, une à une. Les quatre Inno Setup passent leur fichier temporaire (FileAllocationInformation,
  `io_manager::File::set_allocation_size` ; FileAttributeTagInformation) et leur chargeur finit seul (`win32k::queue` :
  le bit de changement de `QS_SENDMESSAGE` tombe avec le dernier message envoyé). NtAccessCheck (`se::access`) et
  l'effacement des fichiers (FileDispositionInformation, FILE_DELETE_ON_CLOSE : `io_manager::Volume::cleanup`) :
  KeePass, Notepad++, AbiWord et Dev-C++ s'installent et leurs programmes démarrent ; le PEB a les champs FLS de
  Server 2003 (`abi::peb32`, la liste des tas après eux) : KeePass montre sa fenêtre. Les métriques des polices
  (NtGdiGetCharWidthW, NtGdiGetOutlineTextMetricsInternalW : `fontobj::char_widths`, `fontobj::outline_metrics`)
  : AbiWord passe `libAbiWord.dll`. La croissance de pile suit XP (`mm::fault::stack_extension` : la limite
  suit la page touchée, la garde ne descend que s'il reste une page, l'accès dans la réserve étend aussi) et
  `NtQueryDebugFilterState` aussi (`Kd_WIN2000_Mask = 1` : le niveau ERROR seul passe) — le `STATUS_BAD_STACK`
  et la boucle de débogage des installeurs Inno 5.4 disparus. Les procédures d'appel (CALLPROCDATA,
  `win32k::callproc`, NtUserGetCPD ; `Class::procedure`, `window::seen_by_client`) : une procédure demandée dans
  l'autre jeu de caractères (GetClassInfoA d'une classe Unicode) se donne par un handle que CallWindowProc
  convertit ; la classe d'un contrôle de `user32` se voit par la procédure du client du jeu demandé, un contrôle
  créé en ANSI est une fenêtre ANSI (`window::creation_procedure`) ; scénario `ansi-controls`. Le TEdit de Delphi
  appelait l'Edit Unicode de `comctl32` 6 avec des messages ANSI et son WM_GETTEXT écrasait le tas : Inno Setup 5.4
  installe ; GIMP s'installe. Les entrées d'un nom long prennent une suite d'emplacements libres consécutifs du
  répertoire (`io::fat::FatVolume::add_entries`, vfatFindDirSpace : un MoveFile fait par copie et effacement
  laissait des trous où le nom long se séparait de son entrée 8.3) : PeaZip s'installe et s'ouvre.
  NtUserEnumDisplayMonitors (`win32k::monitor::enumerate`) : le GIMP ouvre sa fenêtre « GIMP Startup » ;
  NtSetInformationThread(ThreadBasePriority) (`ps::ethread::base_priority_of`, la saturation gardée ;
  ProcessBasePriority décale chaque thread, `ps::ethread::rebased_priority`) : il interroge ses greffons et ouvre
  sa boîte à outils (le banc attend une autre fenêtre que la première : `program_seconds` de `xtask/src/apps.rs`).
  Le parcours d'une application (`route` de `xtask/src/apps.rs`, `run_route` d'`appbench.c`) : le GIMP ouvre une
  image, la floute et l'exporte en PNG en Script-Fu (`gimp-console`) ; 7-Zip archive un fichier, l'extrait et
  `fc /b` les compare, par `7z.exe` dans un fichier de commandes de `cmd.exe`. NtQueryInstallUILanguage et
  NtQueryDefaultUILanguage (`sys::locale`, `ex::locale::install_ui_language`) : `kernel32` rendait sa pile pour la
  langue de l'interface, et Notepad++ s'installait en néerlandais ; scénario `ui-language`. Notepad++ tape,
  remplace, enregistre et rouvre, au clavier de QEMU (un parcours par étapes : `run_window_route`, `route-step=`).
  WH_CBT pour HCBT_CREATEWND (`win32k::hook::create_window`, avant WM_GETMINMAXINFO) : MFC y attache son `CWnd`, et
  KeePass fait enfin son OnInitDialog ; scénario `cbt-hook`. KeePass crée une base et une entrée, l'enregistre et la
  rouvre avec son mot de passe (`show`, `start ARGUMENTS`, `new-window` dans les étapes d'un parcours). PeaZip
  extrait une archive par `-ext2folder` (l'étape `file CHEMIN`). Les bitmaps de 24 bits (`gdi::surface::Format::Bgr`,
  GetDIBits de 24 bits) et les DIB sections de 1 bit : PeaZip ouvre son gestionnaire et une archive ; scénario
  `bitmap-24`. Il ne se ferme pas seul : il attend un `cmd.exe` détaché sans handles standard, que le `cmd` de
  ReactOS fige à son premier message (`conutils` : le verrou d'un flux au handle nul n'est pas initialisé), un défaut
  de ReactOS que le banc contourne en terminant PeaZip. SystemParametersInfo(SPI_GETWORKAREA) rend la zone de
  travail du moniteur principal et SPI_SETWORKAREA la change (`sys::user`, `win32k::monitor::set_work_area`), puis
  l'annonce (SPIF_SENDCHANGE : WM_SETTINGCHANGE aux fenêtres de premier niveau, `win32k::sent::broadcast`) : VCL y
  centre ses fenêtres (OpenOffice ouvrait son assistant du premier démarrage hors de l'écran), la barre des tâches
  d'`explorer` y garde sa place et son bureau s'y redimensionne ; scénario `work-area` (`tests/native/workarea1.c`).
  OpenOffice ouvre son Start Center.
  Ke n'a plus de limite de 64 threads (`ke::sched` : files
  prêtes chaînées par des liens dans chaque thread, `ReadyLink`, comme le `WaitListEntry` de ReactOS ; table des
  threads qui grandit hors du verrou dispatcher, `register_locked`) : les runtimes de Visual C++ d'OpenOffice
  manquaient de threads (`rpcrt4`, error 1450) ; scénario `many-threads` (`tests/native/manythr1.c`).
  Les DIB sections de 16 bits (`gdi::surface::Format::Rgb16` :
  5-5-5, ou les masques de BI_BITFIELDS ; GetObject, GetDIBits de 16 bits) ; scénario `bitmap-16`. Le second
  critère (une session qui s'arrête) commencé : `minoinit` donne les droits des comptes de `defltwk.inf` (dans
  `WINDOWS\INF`) par LsaAddAccountRights, comme InstallPrivileges de `syssetup` : le jeton d'`Administrator` a ses 20
  privilèges, dont `SeShutdownPrivilege` ; scénario `session-privileges` (`tests/native/priv1.c`). Un programme
  de la session arrête le système par ExitWindowsEx : NtUserSetInformationThread a les classes de `csrss` pour la
  fin d'une session (`win32k::shutdown` : UserInitiateShutdown, WM_LOGONNOTIFY à la fenêtre SAS de `winlogon`,
  UserEndShutdown ; le bureau d'entrée par `ob::HandleTable::find_object`), `ntmarta.dll` est sur le disque, et
  WM_CLIENTSHUTDOWN devient WM_QUERYENDSESSION puis WM_ENDSESSION (`defwnd::end_session_messages`) ; `winlogon`
  ferme la session puis appelle NtShutdownSystem ; scénario `session-shutdown` (`tests/native/shutdn1.c`). La pile
  d'un thread fini est rendue quand il l'a demandé (`FreeStackOnTermination` : `ps::ethread::delete_teb`) ; scénario
  `thread-stack` (`tests/native/thrstk1.c`). NtQuerySystemInformation(SystemPoolTagInformation) (`mm::pool`, les
  totaux par étiquette) mesure le pool d'une session : scénario `session-work` (`tests/native/work1.c` : des
  tours de travail jusqu'à ce que les pools tiennent dans 384 octets pendant six tours, 48 au plus, puis l'arrêt) ;
  la sonde de `smss` ne garde plus que ses enfants, la vue de la section d'un client chez `csrss` part avec le port
  du serveur (`lpc::Port::set_view_release`) : **le second critère du M7 est coché**. Les dix applications passent
  toutes sur la même version le 2026-12-26
  ([la recette](docs/compat/applications.md#les-dix-sur-la-même-version-le-2026-12-26)) : **le premier l'est aussi, le M7 est
  terminé**.
  La barre des tâches d'`explorer` montre ses boutons : les
  crochets du shell (`win32k::shellhook` : RegisterShellHookWindow, le message « SHELLHOOK » à chaque fenêtre de premier
  niveau montrée, cachée, détruite, renommée ou activée ; SetTaskmanWindow), SPI_GET/SETMINIMIZEDMETRICS (`ARW_HIDE` :
  une fenêtre réduite sort de l'écran), SwitchToThisWindow (le clic sur le bouton la rétablit) et ShowWindowAsync
  d'une fenêtre d'un autre thread (WM_ASYNC_SHOWWINDOW : le clic sur le bouton de la fenêtre active la réduit) ;
  scénario `shell-hooks` (`tests/native/shellhk1.c`).
  Les polygones (`win32k::gdi::shape`, `win32k::gdi::polyfill` :
  NtGdiPolyPolyDraw, Polygon et PolyPolygon remplis par lignes de balayage, ALTERNATE et WINDING, polylignes,
  Bézier, CreatePolyPolygonRgn), les stylos de stock, le stylo et le mode de mélange des attributs du DC
  (`dc::line_pen`, `dc::draw_modes`), NtGdiSetPixel : OpenOffice peint ses fonds par Polygon, et ne laisse plus de
  traînées ; scénario `polygons` (`tests/native/poly1.c`).
  Le parcours de WinMerge : FileInternalInformation (`io_manager::Node::index_number` : premier cluster fois la
  taille d'un cluster, comme vfatfs ; 0 pour un tube), que demande le `fstat` de son runtime C, scénario
  `file-index` (`tests/native/finfo1.c`) ; seule une DIB section dit `DC_DIBSECTION` à son DC
  (`gdi::surface::Surface::is_dib_section` : un bitmap du noyau est dans une section aussi), sinon
  CreateCompatibleBitmap de `gdi32` rendait NULL et son volet de position plantait (scénario `bitmap`) ; l'étape
  `child TEXT` du banc attend une fille MDI. Il compare deux fichiers, fusionne la différence et enregistre.
  Les items de menu dessinés par leur propriétaire (`win32k::menupopup` : WM_MEASUREITEM et WM_DRAWITEM à la
  propriétaire du menu, la police des menus `gdi::fontobj::menu_font`) : les menus de WinMerge (`BCMenu`) montrent
  leurs items, et son parcours passe par le menu Merge ; scénario `owner-draw-menu` (`tests/native/odmenu1.c`).
  `minoinit` crée `C:\Program Files` et `Common Files` d'après le registre, comme InitializeProgramFilesDir de
  `syssetup` (scénario `program-files`, `tests/native/progdir1.c`) : l'installeur de SumatraPDF, qui ne le crée pas,
  n'installait rien. SumatraPDF ouvre un PDF de trois pages (`apps::route_pdf`), passe à la suivante et agrandit
  deux fois ; le banc relit la page et l'agrandissement dans ses réglages (marque UTF-8 sautée).
  Le `WND` d'une fenêtre écrit dans le tas du bureau dès sa création, avant le crochet WH_CBT
  (`window::create_window`) : une fenêtre sans nom y était à zéro, et `user32` le disait au crochet de MFC pour le
  #32768 d'un menu de WinMerge ; scénario `cbt-hook-wnd` (`tests/native/cbtwnd1.c`).
  La section d'image d'un fichier qui n'est pas MZ (trop court pour un en-tête DOS, ou sans sa signature) rend
  STATUS_INVALID_IMAGE_NOT_MZ (`mm::section::ImageLayout`), sur quoi `kernel32` donne un `.bat` à `cmd.exe` :
  `mingw32-make` y passe ses commandes ; scénario `batch-file` (`tests/native/batch1.c`). Dev-C++ ouvre un projet
  (`-c C:\APPS` : sa configuration, le premier démarrage fait), le compile par gcc 3.4.2 et le lance (`RUN.TXT`).
  Io suit les chaînes de clusters par des curseurs (`io::fat`, `FatCache::cursors` : le dernier point atteint de
  huit chaînes, comme `LastCluster` et `LastOffset` d'un FCB de vfatfs ; effacés quand un lien change ou qu'un
  cluster est libéré). Un fichier lu ou écrit par morceaux ne suit plus sa chaîne depuis son début à chaque morceau,
  ce qui prenait un temps en carré de sa taille : l'installeur d'OpenOffice (143 Mo) mettait 2 580 s à se vérifier et
  à se déballer. Scénario `sequential-file` (`tests/native/seqfile1.c`). Io change l'entrée d'un fichier en une
  lecture et une écriture de son secteur (`FatVolume::patch_entry`, `record_change` : premier cluster, taille et
  dates d'une écriture en une fois ; le nœud rendu sans relire) : une petite écriture fait cinq transferts ATA au
  lieu de dix. Dev-C++, dont le `kernel32` réécrit les INI clé par clé, vivait encore 15 s après WM_CLOSE sur un
  hôte chargé (`app-devcpp` échouait sur AMD ; `int 2Eh` n'y coûte que 0,43 µs de plus par appel). Io garde
  ensuite en mémoire l'entrée d'un fichier qu'une écriture laisse dans ses clusters, comme le FCB de vfatfs
  (`FatVolume::hold_change` : vue par `read_entry` et `read_cluster`, écrite au prochain changement de ses
  clusters, à la dernière fermeture, au vidage et par l'écrivain paresseux), et ne lit plus les clusters qu'une
  écriture ajoute : une ligne d'un INI fait deux transferts au lieu de cinq, une réécriture coûte deux à trois fois
  moins. La fin de Dev-C++ prend alors 11 s environ sur l'hôte au repos, où `app-devcpp` passe sur AMD ; sur un hôte
  1,4 fois plus lent, il échouait encore, sur AMD et Intel. Un volume FAT monté garde ensuite ses secteurs lus et
  écrits (`io::sector_cache` : 2 048 secteurs, pris au montage, à écriture immédiate, le disque recevant les mêmes
  écritures dans le même ordre ; la FAT lue au montage par suites de 128 Kio), et un cluster libre se cherche après
  le dernier pris, comme vfatfs (`FatVolume::allocate_cluster`, LastAvailableCluster : la recherche repartait du
  cluster 2 pour chaque INI vidé, 5,4 des 7,2 s de ses écritures). La fin de Dev-C++ ne lit plus un secteur du disque,
  ses services prennent 1,9 à 2,2 s au lieu de 12,8 à 14 s, et elle finit en 6,3 s sur AMD, 9,6 s sur Intel, sur un hôte 1,4 et 1,8 fois
  plus lent que l'hôte au repos, où `main` dépasse les 15 s : `app-devcpp` passe sur AMD et Intel.
  `minoinit` enregistre `ole32` d'abord, comme EarlyRegisterDlls de `syssetup.inf` (le proxy et le stub
  d'IDataObject : sans eux, OleSetClipboard rendait E_NOINTERFACE après avoir vidé le presse-papiers, et le Ctrl+C de
  Writer ne copiait rien) ; `atl100.dll` (AtlCreateRegistrar, que le DllRegisterServer des DLL de Wine charge par son
  nom) et `advpack.dll` (RegInstall d'`urlmon`) vont sur le disque système. Scénario `ole-clipboard`
  (`tests/native/oleclip1.c`). Le parcours d'OpenOffice, le dixième : Writer tape une ligne, l'enregistre en
  `ROUTE.odt` et la rouvre, son texte copié ; le banc suit les processus du programme (`soffice.bin`, par Toolhelp),
  sauf ceux d'avant lui, qu'il tient par un handle (un PID redonné : le banc se terminait avec OpenOffice, ou ne voyait
  pas Writer) ; la boîte Enregistrer sous reçoit un nom sans chemin, qui évite une course de la complétion de
  `browseui` (un défaut de ReactOS, documenté).
  M8 commencé ([`docs/compat/m8-directinput.md`](docs/compat/m8-directinput.md)) : les crochets de bas niveau
  (WH_KEYBOARD_LL, WH_MOUSE_LL), d'où le `dinput` de Wine tire son clavier et sa souris. Le thread d'entrée brute
  les appelle (`win32k::hook::call_low_level`) par un message envoyé sans fenêtre au thread de chaque crochet
  (`sent::send_hook`, attendu au plus 300 ms, puis retiré) : une touche après l'état du clavier et avant les
  raccourcis (`input::low_level_key`), un mouvement avant que le curseur bouge (Wine tire l'écart de GetCursorPos),
  un bouton, la molette (`mouse::low_level_mouse`) ; jusqu'au premier qui avale l'entrée ; CallNextHookEx y rend 0.
  Un mouvement qui passe le bord de l'écran y garde son point hors de l'écran, que le curseur ne suit pas
  (`mouse::Motion`, comme Wine) : la vue de *Ghost Recon*, dont la souris n'est pas exclusive, s'y arrêtait.
  Scénarios `ll-hooks` (`tests/native/llhook1.c`) et `dinput` (`tests/native/dinput1.c` : le clavier et la souris
  de `dinput8`, GetObjectInfo, GetDeviceState et GetDeviceData). Le clavier de `dinput8` nomme ses touches à sa
  création : NtUserGetKeyNameText (`kbdtables::Tables::key_name` : les listes `pKeyNames` et `pKeyNamesExt` de la
  disposition, le bit 25 qui ignore le côté, sinon le caractère de la touche ; scénario `keyboard`).
  WH_CALLWNDPROC et WH_CALLWNDPROCRET (`win32k::hook::call_wnd_proc`, `call_wnd_proc_ret`) : chaque message
  envoyé à une fenêtre, dans son thread, avant et après sa procédure (`window::send_message`, `WndProcHooks` ; le
  CREATESTRUCT de WM_NCCREATE et WM_CREATE avec ses noms dans le tas du bureau) ; CallNextHookEx par
  NtUserMessageCall(FNID_CALLWNDPROC, FNID_CALLWNDPROCRET) (`hook::call_next_wnd_proc`) : `dinput` relâche un
  périphérique DISCL_FOREGROUND quand sa fenêtre perd le premier plan ; scénario `callwndproc`
  (`tests/native/cwphook1.c`).
  Le spike « ICD XP » fini (étape 3, [`docs/compat/m8-direct3d.md`](docs/compat/m8-direct3d.md)) : `requires = icd`
  met l'ICD Mesa vérifié et ses licences sur un disque système à part (`icd::disk_files`) ; `opengl32` charge
  `mesaicd.dll`, wined3d rend par llvmpipe, et la sonde Direct3D 9 attend sa trame par une requête d'événement (le
  flux de commandes de wined3d est un thread) : le triangle s'affiche (scénario `d3d9-triangle`).
  Le débit à 800×600 mesuré (scénario `d3d9-fps`, `tests/native/d3d2.c`). Ses quatre mesures : StretchDIBits seul,
  des trames vides, une scène de 2 400 triangles sans Present, puis avec. Environ une image par seconde sous TCG,
  27 à 35 avec WHPX (`--accel whpx`). Le temps d'interruption suit le TSC (ADR-026 acceptée, `hal::timer::tick`) :
  compté par interruptions, il avançait de 51 à 64 % du TSC dans `smoke` sous TCG, un hôte Windows 11 ne donnant pas
  à QEMU sans fenêtre la résolution de minuterie qu'il demande (`xtask` la lui rend : `xtask/src/timer_resolution.rs`) ;
  `smoke` (`clock_self_test`) et la sonde de `d3d9-fps` le vérifient.
  Une boucle d'attente qui appelle QueryPerformanceCounter à chaque tour ne coûte rien de mesurable (0,5 à 2,2 µs
  l'appel avec WHPX) : Sleep(0) y laisse le processeur au thread de wined3d, où llvmpipe rastérise ; la sonde compte
  les tours de son attente (56 par trame au plus, sous TCG) et échoue au-delà de 500, à un processeur et par
  llvmpipe.
  Le StretchDIBits direct : une DIB de 32 bits sans compression reste telle que le processus l'a donnée
  (`Dib::from_bits`) et, peinte 1:1 sur une surface qui n'est pas monochrome, se copie par lignes
  (`gdi::dibits::paint_direct`, `Bitmap::copy_bgra_row`), les pixels du cas général (`paint_stretched`) : la copie du
  SwapBuffers de l'ICD passe de 7 à 13 ms à 3 ou 4 avec WHPX ; la scène n'en change pas de façon mesurable.
  SetDIBitsToDevice (NtGdiSetDIBitsToDeviceInternal, `gdi::dibits::set_dibits_to_device`) prend les mêmes chemins :
  le SwapBuffers du rendu logiciel d'`opengl32`, et SetDIBits ; ses lignes tombent où l'API les veut
  (`dibits::ToDevice` : un écart voulu avec le noyau de ReactOS) ; scénario `bitmap`.
  Le jeu de référence du second critère (Quake : LibreQuake sous Mark V) épinglé (`cargo xtask fetch-game`,
  `xtask/src/game.rs`, `requires = game`) et essayé (scénario `quake-timedemo`, `tests/native/quake1.c` : APPDATA
  donné au moteur, son `timedemo` à 800×600). En Direct3D 9, le `d3dcompiler_43` épinglé ne compile pas le vertex
  shader HLSL de son wrapper (une limite connue de la pile) : le mainteneur a pris la version Direct3D 8 de Mark V, et
  le critère accepte Direct3D 8. Elle crée son device sur wined3d et llvmpipe, puis meurt d'un débordement de pile :
  le llvmpipe de Mesa 20.3.5 n'a pas de filtrage anisotrope, wined3d donne MaxAnisotropy = 0, et le rappel de
  `gl_texture_anisotropy` de Mark V borne la variable entre 1 et 0 sans fin. Un plancher à ce blocage (le moteur
  qui meurt d'une exception : « [quake] BLOCKED »). Le mainteneur a pris un Mesa plus récent : l'ICD est construit de
  Mesa 21.3.9 (ADR-027 acceptée, qui remplace l'ADR-025), la première série dont llvmpipe filtre de façon
  anisotrope ; `icd::PATCHES` remet dans ses threads C11 les variables de condition d'XP de Mesa 20.3.5, ne cherche
  plus `qsort_s` (absent du `msvcrt.dll` d'XP), et l'ICD est son pilote WGL (`libgallium_wgl.dll`). Le tampon de
  l'ICD nomme ses sources : un ICD d'une autre version attend le prochain `icd-build`, qui résout le chemin de
  `third_party/mesa-icd` (CMake refaisait LLVM par chaque jonction). `d3d9-triangle` et `d3d9-fps` passent ; leur
  débit comparé à 20.3.5 n'est pas tranché (le bruit d'un hôte chargé domine). Mark V passe la boucle de
  l'anisotropie et joue la démo, mais à une image par seconde environ : llvmpipe dessine dans le thread de wined3d,
  sans threads à lui sur le seul processeur de Mino, et ce thread passe 14 % du processeur en fautes de pages à zéro
  (400 relevés des registres par le moniteur de QEMU). `quake-timedemo` était un plancher à ce blocage : la sonde
  disait BELOW 300 s après le début de la démo, dont les 4 533 images prennent 227 s à 20 images par seconde. Le
  mainteneur a avancé le multiprocesseur du M10 au M8 le 2026-12-12 (ADR-029 acceptée, qui remplace l'ADR-015 :
  les processeurs de la MADT, files prêtes communes sous le verrou dispatcher global, IPI, TLB shootdown).
  Les timers d'une milliseconde ([`docs/compat/m8-timers.md`](docs/compat/m8-timers.md), ADR-028 acceptée) : le
  `winmm` de Wine n'appelle pas le noyau (son timeBeginPeriod fait seulement lire le compteur de performance à
  timeGetTime), et Sleep(1) durait 10 ms. Les timers ont donc une résolution d'une milliseconde dès le démarrage, mais
  l'horloge n'interrompt que quand il le faut (à 1 000 interruptions par seconde, VirtualBox prenait du retard et
  ralentissait le son) : le minuteur de l'APIC est armé pour une interruption à la fois (`hal::clock`,
  `hal::timer::arm_clock`), au prochain tick de 10 ms ou avant pour la première échéance de la roue de Ke
  (`ke::timer::TimerTable::next_due`), une milliseconde au moins après la cible précédente. Un timer inséré avant la
  cible la fait réarmer (`hal::timer::timer_due`, une IPI depuis un autre processeur). Une échéance ou un délai se
  calcule de `hal::timer::precise_time` (le TSC) ; `interrupt_time`, GetTickCount et `KUSER_SHARED_DATA` donnent
  l'heure de la dernière interruption, qui a jusqu'à 10 ms. Le quantum, les boosts et la famine restent comptés en
  ticks de 10 ms (`hal::timer::TICK_INTERVAL_MS`), que `hal::timer::tick` tire du temps d'interruption et que
  `ke::clock::ki_clock_interrupt` impute (`ke::sched::clock_tick`). NtQueryTimerResolution rend 1 ms ;
  NtSetTimerResolution ne change rien. Un délai absolu est, dans Ke, un temps d'interruption : le service qui lit
  l'heure système d'un programme la convertit (`sys::wait::capture_timeout`, `ke::timer::interrupt_due_time` ; scénario
  `absolute-timeout`, `tests/native/abstime1.c`). Les minuteurs qu'on attend (CreateWaitableTimer : `ex::timer`,
  `sys::waitable_timer` ; un KTIMER sans DPC, que la roue seule touche) rythment des jeux : sans NtCreateTimer, une démo prenait
  tout le processeur ; pas encore la routine de SetWaitableTimer ; scénario `waitable-timer`
  (`tests/native/waittmr1.c`). Scénario `timer-resolution` (`tests/native/timeres1.c` : Sleep(1)
  et une attente d'une milliseconde en 1,2 ms en moyenne sous TCG, une minuterie multimédia d'une milliseconde) ;
  `smoke` et `smp-boot` comptent les interruptions au repos (250 par seconde au plus) et mesurent des attentes d'une
  milliseconde (`ntoskrnl::clock_check`) ; `smoke` vérifie que le quantum reste de 20 ms (`quantum_self_test`).
  La calibration (`hal::timer::calibrate`)
  mesure l'APIC et le TSC contre le PIT par des lectures des trois horloges prises ensemble : la plus étroite de
  cinq à chaque bout de trois fenêtres de 25 ms, puis les médianes. Close quand le processeur voyait le PIT
  s'épuiser, l'ancienne fenêtre de 10 ms mesurait le TSC jusqu'à 63 % trop vite sous un hôte chargé. Scénario
  `clock-rtc` : le compteur de performance contre le RTC (`hal::rtc::next_second`). Sous TCG, un hôte chargé lève
  l'interruption du timer jusqu'à 110 ms en retard, alors que le compte de l'APIC se recharge à l'heure. Les
  auto-tests de l'horloge de `smoke` ne comptent donc que les millisecondes où l'IRR la tient
  (`hal::timer::watch_clock_interrupt`). Ils jugent le quantum sur les passages de l'interruption DISPATCH qui l'imputent, comptés
  par Ke (`ke::sched::quantum_account`, `spinning_quantum_ends`), pas sur les interruptions d'horloge : un passage en impute
  jusqu'à douze sur un hôte chargé.
  Le son ([`docs/compat/m8-son.md`](docs/compat/m8-son.md), ADR-030 acceptée) : le `wdmaud.drv` épinglé parle
  directement aux filtres de *kernel streaming* par sa bibliothèque `mmixer` (ni `wdmaud.sys`, ni `sysaudio`, ni
  `kmixer`), et le `dsound` de Wine joue par `waveOut`. Le noyau sert à `mmixer` un sous-ensemble de KS. Le premier
  pas : FSCTL_PIPE_TRANSCEIVE (`io::npfs::PipeFile::transceive`, NpTransceive), par lequel `services.exe` démarre
  un service (aucun ne démarrait) ; `minoinit` met PlugPlay en démarrage automatique et le démarre, comme
  CommonInstall de `syssetup` ; `svchost`, `dcomlaunch` et `umpnpmgr` sur le disque ; `mino.inf` marque la racine
  des périphériques (`CONFIGFLAG_FAILEDINSTALL`, sans quoi `umpnpmgr` lançait `newdev.dll`, absent) ; scénario
  `session-services` (`tests/native/pnp1.c` : CM_Locate_DevNodeW de la racine par RPC). Le deuxième pas : le
  filtre de rendu servi par le noyau et ses interfaces. `kernel/ks` (`ks::Filter` : pins, nœuds, connexions ; les
  réponses à IOCTL_KS_PROPERTY, tailles comprises ; `ks::audio::render_filter`, la forme que `mmixer` lit sur un
  seul filtre : flux → DAC → pont « Wave » → volume → somme → volume → sourdine → « Speakers ») ;
  `drivers/audio/hda` (le contrôleur sur le PCI, `\Device\HdAudio0`, la référence `\Wave` ouvre le filtre) ; Io
  sert les fichiers d'un pilote (`io::device_file` : `Driver`, `DeviceControl`, `DeviceFile` ; leurs lectures et
  écritures : `io::null`, `\Device\Null`, scénario `null-device` ;
  `Device::with_driver`) et `sys::device` leurs NtCreateFile et NtDeviceIoControlFile (événement, bloc d'état,
  APC) ; `ntoskrnl::pnp` écrit l'instance sous `Enum`, les interfaces sous `DeviceClasses` et leurs liens dans
  `\GLOBAL??`, volatils (`ntoskrnl::sound`) ; `Drivers32` `wave` = `wdmaud.drv` dans `mino.inf` ; `audio = hda`
  dans un scénario donne la carte à QEMU (`sound.wav` du run) ; scénario `sound-devices`
  (`tests/native/sound1.c` : l'interface par SetupDiGetClassDevs, le filtre ouvert, une sortie et un mixer de
  `winmm`). Le troisième pas : la lecture. Le pin du flux (KsCreatePin : un nom relatif au handle du filtre va au
  fichier du pilote, `DeviceControl::create`, `sys::device::open_relative` ; `ks::Filter::connect`, une instance ;
  `abi::ks::PinConnect`) ; ses écritures (IOCTL_KS_WRITE_STREAM : les données copiées du processus,
  `io::device_file::UserMemory`) attendent et finissent une fois jouées (`hda::stream::Playback` : le temps du flux
  tiré de la position de lecture, l'anneau remis à zéro derrière elle ; états, KSAUDIO_POSITION, KSRESET) ; la fin
  d'une E/S commune aux tubes et aux pilotes (`sys::io_call`). Le contrôleur (`hda::controller` : CORB et RIRB,
  RIRBCTL avec son interruption sans quoi QEMU s'arrête), le codec (`hda::codec` : la première sortie), le flux de
  sortie (`hda::output`, un anneau de 128 Kio), mis en route au démarrage (`ntoskrnl::sound` : la maîtrise du bus,
  `hal::pci::enable_bus_master`) avec le thread du son (toutes les 5 ms tant que le DMA tourne). Scénario
  `wave-out` (`tests/native/wave1.c` : deux tons par `waveOut`, retrouvés dans `sound.wav` par `sound = HZ MS`,
  `xtask/src/wav.rs`). Le quatrième pas : DirectSound, sans rien de plus du noyau (le `dsound` de Wine mélange
  lui-même et joue par `waveOut` ; le *wave mapper* `msacm32.drv` est sur le disque) ; scénario `dsound`
  (`tests/native/dsound1.c` : un tampon secondaire en boucle, rempli à chaque notification ; `sound-gap`, car le
  noyau ne tient que 116 ms de son et le processeur virtuel s'arrête jusqu'à 300 ms sous un hôte chargé).
  Le cinquième pas : le mélange (le rôle de `kmixer`, permis par l'ADR-030) ; le pin du flux a huit instances
  (`hda::STREAMS`), chacune une voix de `hda::stream::Playback` (sa file, son état, ses positions, sa remise à zéro,
  ses annulations), sommées en 32 bits par échantillon et tenues aux bornes de 16 bits dans l'anneau, 16 bits stéréo
  à la fréquence du premier pin ouvert (les autres voix, de 4 000 à 96 000 Hz en 8 ou 16 bits, converties au
  mélange : *Ghost Recon* demande 22 050 Hz) ; la part non jouée d'une voix qui s'arrête est retirée exactement ; scénario `sound-mix` (`tests/native/mix1.c` : deux
  processus jouent ensemble, `voice = HZ MS`). Un son sans trou sous VirtualBox : l'anneau en 32 descripteurs de
  4 Kio, la position lue dans le *DMA position buffer* (`hda::controller`) et non dans LPIB, et la fin d'une E/S du
  son qui relève le thread qu'elle réveille (`ke::dispatcher::IO_SOUND_INCREMENT`,
  `io::request::Deferred::with_increment`) ; scénario `sound-busy` (`tests/native/sndbusy1.c`).
  Le sixième pas : la capture (`waveIn`). L'entrée du codec (`hda::codec::find_input` : un ADC et son pin) sur le
  premier flux d'entrée (`hda::controller::Direction`, `hda::device` : sortie et entrée sur un contrôleur commun,
  l'anneau d'entrée rempli de 0xA5 à chaque départ) ; le filtre duplex (`ks::audio::duplex_filter` : le pin 3 de
  capture, le pont « Line In », le nœud ADC ; l'interface aussi sous KSCATEGORY_CAPTURE) ; le pin de capture
  (`hda::capture` : une instance, les lectures IOCTL_KS_READ_STREAM en file dès waveInAddBuffer, remplies par
  trames entières de ce que le DMA écrit et finies pleines, leurs données écrites à l'adresse `Data` de leur en-tête
  par `io::request::Completed::writes` ; KSRESET_BEGIN, l'annulation et la fermeture les finissent avec ce qu'elles
  ont). Le `mmebuddy` épinglé ne sert pas waveInGetPosition ; le mixer n'a pas de sources d'enregistrement (une
  limite de `mmixer` sur un seul filtre). Scénario `wave-in` (`tests/native/wavein1.c`, `audio = hda-duplex` :
  l'entrée muette de QEMU captée au rythme du flux, tampons pleins et à zéro, puis waveInReset) ; le contenu d'un son
  qui ne serait pas du silence n'est vérifié qu'en tests unitaires.
  Le multiprocesseur, avancé du M10 au M8 ([`docs/compat/m8-smp.md`](docs/compat/m8-smp.md), ADR-029 acceptée) :
  les AP démarrent. Au bout de la phase 1, `ntoskrnl::smp::start` démarre ceux de la MADT (`hal::acpi::processors`)
  par INIT-SIPI-SIPI, un à la fois, sur un trampoline qui passe du mode réel au mode long d'un coup (`hal::smp`,
  dans quatre pages sous 1 Mio que Mm réserve : `mm::trampoline_pages`, `PageUsage::Trampoline`). Chaque processeur
  a son KPCR (`hal::pcr`, un tableau statique), sa GDT et son TSS (`hal::gdt::init_processor`), ses MSR de SYSENTER
  et son APIC à chaque tick de 10 ms (`hal::timer::init_processor` : LINT0 masqué, les ExtINT du 8259 ne vont qu'au BSP) ; seule
  l'horloge du BSP fait avancer le temps. Les AP restent inactifs, leur horloge comptée : scénario `smp-boot`
  (`smp = 4`). Les IPI (`hal::ipi` : le vecteur 0xE1 à IPI_LEVEL, des demandes en bits dans le KPCR, faites aussi
  par qui attend un verrou interruptions masquées, `hal::ipi::poll`) et le TLB shootdown (`hal::tlb::invalidate` :
  une entrée présente qui change quitte le TLB des processeurs de son répertoire, tous pour la moitié haute, avant que
  la page soit rendue ; chaque KPCR tient son répertoire, `hal::tlb::load_directory` ; `MmPageTables::invalidate`) ;
  une feuille qui devient présente sous des entrées inchangées n'invalide plus rien (une entrée au-dessus des
  feuilles qui gagne des droits, ou une grande page découpée, si). Scénario `tlb-shootdown` (`smp = 3` : un AP lit une page,
  le BSP en projette une autre à sa place, l'AP lit la nouvelle, dans les deux moitiés).
  Ke ordonnance ensuite sur tous (`ke::sched::run_processor` : un thread idle par AP) : files prêtes communes sous
  le verrou dispatcher, un thread courant par processeur ; un thread prêt désigne un processeur inactif de son
  affinité, sinon celui du thread courant le moins prioritaire sous lui (`Scheduler::target`), qui reçoit une IPI
  de réordonnancement ; le thread courant, son TEB et le numéro du processeur dans le KPCR, lus en une instruction
  (`hal::pcr::current_thread`, `current_teb`, `current_number`) ; un KPRCB par processeur ; SwapBusy
  (`KContext::swap_busy` : la pile d'un thread quittée avant qu'un autre processeur le reprenne, ou que le reaper la
  rende) ; DPC dans la file du processeur qui les insère, APC noyau d'un thread qui s'exécute ailleurs par une IPI ;
  STOP et extinction arrêtent les autres (`hal::ipi::freeze_others`). Les threads noyau restent sur le processeur de
  démarrage ; les threads des processus vont partout. Une faute sur une page qu'un autre processeur
  vient de résoudre reprend (`mm::fault::Resolution::Retry`). Scénarios `smp-boot` (un thread noyau par AP, tous à
  la fois : `ntoskrnl::smp::check_scheduling`) et `smp-threads` (`tests/native/smpthr1.c` : quatre threads calculent
  à la fois). Les programmes voient les processeurs démarrés : SystemBasicInformation, le PEB
  (`NumberOfProcessors`), `CentralProcessor\N` de la ruche HARDWARE (`ntoskrnl::hardware::add_processors`) ;
  les affinités des processus et des threads (`EProcess::affinity`, `EThread::affinity` : ProcessAffinityMask,
  ThreadAffinityMask, ThreadIdealProcessor), que Ke suit (`ke::sched::set_thread_affinity`) ; scénario `smp-count` (`tests/native/ncpu1.c`). Une suite de pages retirées ne demande qu'un shootdown
  (`mm::TlbBatch`, `hal::tlb::Scope::Range` : 64 pages rendues après l'invalidation, la suite invalidée page par
  page jusqu'à 32) : sous WHPX, une IPI à un AP arrêté coûte 250 µs environ, et le pool rendait une à une les
  pages d'un StretchDIBits. Les mesures à quatre processeurs avec WHPX (2026-12-18,
  [`docs/compat/m8-smp.md`](docs/compat/m8-smp.md#étape-7--les-mesures-à-quatre-processeurs)) : la scène de `d3d9-fps`
  passe de 5,4 à 40 images par seconde (StretchDIBits de 120 à 3–5 ms), pas plus qu'à un processeur (42,5 à 51) ;
  Quake fait 2,2 à 2,3 images par seconde, comme à un seul, et 5,4 avec QEMU tenu sur les cœurs de performance
  de l'hôte (les runs sans affinité ont le temps de ses cœurs d'efficacité) : le second critère n'est pas atteint.
  Le `DllMain` de l'ICD pose un crochet WH_CALLWNDPROC sur chaque thread qui démarre (`stw_tls_data_create` de Mesa) ; chacun devient
  un thread GUI, alors gardé sur le processeur de démarrage, les quatre threads de rastérisation de llvmpipe compris
  (66 % de ce processeur ; les AP restent inactifs). Le verrou global de USER
  (`win32k::user_lock`, ADR-031 acceptée, comme UserEnterExclusive de ReactOS) libère les threads GUI : pris par
  `sys::dispatch` pour chaque service de win32k, par les rappels de fin de thread et de processus, par le thread
  d'entrée brute et le vidage du lot de GDI après un rappel ; rendu le temps d'un rappel en mode utilisateur et des
  deux attentes de win32k (`user_lock::leave_for`) ; plus de `pin_current_thread`. Scénario `gui-smp`
  (`tests/native/guismp1.c` : des threads GUI calculent en même temps, un thread GUI tenu sur un AP y reste, des
  envois croisés pendant des calculs). Les threads libres, Quake ne va pas plus vite (2026-12-23 et 24,
  [`docs/compat/m8-smp.md`](docs/compat/m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)) : sur les cœurs de performance, 5,0 à 6,7
  images par seconde à un processeur, 4,7 à 6,4 à quatre, deux runs identiques différant de 20 à 30 % ; à chaque
  Lock et Unlock d'un tampon, wined3d attend son thread par Sleep(0) ; même répartie sans aucun coût, la
  rastérisation donnerait au plus 14 images par seconde sur quatre cœurs, 10 sur les deux cœurs de performance de
  l'hôte (estimé). Sous WHPX, le drapeau HLT du moniteur de QEMU ne dit rien des AP : un relevé s'attribue par
  l'adresse. Le mainteneur a changé le second critère le 2026-12-24 : la démo jusqu'au bout en 800×600 sur 4 cœurs
  de l'hôte, sans plantage, sa vitesse notée ; les 20 images par seconde passent au M10. `quake-timedemo`
  (`smp = 4` ; la sonde attend la fin de la démo 2 400 s au plus, et dit PASS) passe avec WHPX : « 4527 frames
  479.2 seconds 9.4 fps », en un run (la moyenne de toute la démo, dont le débit monte au fil des minutes : elle ne se
  compare pas aux 4,7 à 6,4 des runs de mesure, sur 120 s et avec les traces du moteur)
  ([`docs/compat/m8-direct3d.md`](docs/compat/m8-direct3d.md#la-démo-jusquau-bout-le-critère-changé-le-2026-12-24)) :
  **les deux critères du M8 sont cochés**.
  Le renommage des fichiers ([`docs/compat/applications.md`](docs/compat/applications.md), les installeurs) :
  NtSetInformationFile(FileRenameInformation) (`sys::file::rename_file` : un nom seul, un chemin complet ou relatif
  à RootDirectory ; `io_manager::Volume::rename`, comme vfatfs : remplacement, collision, l'objet fichier, ses
  ouvertures et ses verrous qui suivent ; `FatVolume::move_entry`) ; un répertoire, ou un fichier qu'un autre objet
  fichier désigne (`Volume` compte les objets fichiers de chaque fichier), rend encore STATUS_NOT_IMPLEMENTED et
  `kernel32` les copie ; scénario `file-rename` (`tests/native/rename1.c`).
  Les serveurs COM d'un autre processus ([`docs/compat/m5-csrss.md`](docs/compat/m5-csrss.md), le moteur
  d'InstallShield de *Ghost Recon*) : RpcSs démarre sous NetworkService (les privilèges lus dans le jeton qu'emprunte
  le thread) ; `minoinit` enregistre
  `actxprxy` (le proxy d'IServiceProvider) et les bibliothèques de types d'OLE Automation (`stdole2.tlb`,
  `stdole32.tlb` : RegisterTypeLibraries de `syssetup`, par le *registrar* d'`atl100`), que `xtask` met sur le disque
  avec `rpcss.exe` ; scénario `com-local-server` (`tests/native/comsrv1.c` : CoGetClassObject(CLSCTX_LOCAL_SERVER)
  lance le serveur, un objet créé par le proxy rend sa classe).
  `minoinit` enregistre aussi les serveurs COM de DirectX de `syssetup.inf` (`ddraw`, `dsound`, `dinput8`, `quartz`,
  `dxdiagn`…) et `wbemprox`, dont DxDiag a besoin : l'installeur d'un jeu lui demande la version de DirectX, et
  refusait sans sa réponse, 9.0c ; scénarios `dxdiag` et, avec l'ICD, `dxdiag-version` (`tests/native/dxdiag1.c`).
  *Ghost Recon* depuis le CD du mainteneur, jusqu'au contrôle de SafeDisc v2 (son choix du 2026-12-12 ;
  [`docs/compat/ghost-recon.md`](docs/compat/ghost-recon.md)) : `cargo xtask fetch-ghost-recon --from DIR` vérifie
  ses fichiers (taille, SHA-256) et les copie dans `third_party/ghost-recon/`, sauf `directx8\` et `ubicom\` ;
  `requires = ghost-recon` les met dans `C:\GRECON`. Le banc `tests/native/grbench.c` installe le jeu par son
  InstallShield 6 (No aux dialogues de DirectX ou d'ubi.com), renomme `dbghelp.dll`, puis le lance avec
  `-nointro`. L'installation va au bout avec les PR 247, 259, 262 et 263 (WHPX : 3 279 s au run 11, seul sur l'hôte). Le jeu s'arrête là
  où SafeDisc commence : son `drvmgt.dll` crée le service du pilote `secdrv` et lit le DACL du service, que le
  `services.exe` de ReactOS laisse NULL pour un pilote (un défaut de ReactOS, documenté, pas contourné). L'appel
  rend la faute RPC 0x3e6 et le jeu ne montre aucune fenêtre ; sans ce défaut, NtLoadDriver, que Mino n'a pas,
  l'arrêterait. Le scénario `ghost-recon` (hors CI) est un plancher à ce blocage.
  *Ghost Recon* 1.4 de GOG, sans SafeDisc, pour le premier critère (l'installeur du mainteneur, le 2026-12-22) :
  `cargo xtask fetch-ghost-recon-gog --from FICHIER` (`xtask/src/ghost_recon_gog.rs`) le vérifie ;
  `requires = ghost-recon-gog` le met dans `C:\GOG` du disque de l'ICD. Le banc `tests/native/grgog.c` l'installe
  en silence, vérifie que `GhostRecon.exe` n'a pas de section `stxt` et qu'il n'y a pas de service `secdrv`, signale
  les fichiers de SafeDisc que l'installation laisse, renomme `dbghelp.dll` puis lance le jeu ; scénario
  `ghost-recon-gog` (hors CI). Son contenu, lu dans son index, ne porte aucun redistribuable de Microsoft.
  Premier blocage, « Out of memory. » : MEM_TOP_DOWN refusé à Delphi. Une plage sans base va maintenant à la plus haute
  place libre (`mm::virtual_alloc::allocate_below`, bornée par ZeroBits), et un TEB dans la plus haute page libre sous
  le PEB (`AddressSpace::allocate_highest_page`) ; scénario `mem-top-down` (`tests/native/topdown1.c`).
  Installé, le jeu mourait avant son moteur 3D : EnumDisplayDevicesA du `user32` de ReactOS écrit après la structure de
  NT 4 (168 octets) qu'on lui passe. Mino corrige un défaut de ReactOS hors de portée du noyau sur une copie du
  binaire, que les disques système prennent (`xtask/src/reactos_fixes.rs`, ADR-032 acceptée,
  [`docs/compat/corrections-reactos.md`](docs/compat/corrections-reactos.md)) ; scénario `display-mode`. Le jeu arrive
  alors à son menu principal, et le mainteneur y joue une mission, jouable et au son normal (VirtualBox, 2026-12-23) :
  **le premier critère du M8 est coché**.
  La carte 3D de la machine virtuelle, un spike ([`docs/compat/m8-carte-3d.md`](docs/compat/m8-carte-3d.md), ADR-033
  acceptée) : `drivers/video/vmsvga` trouve la SVGA II de VMware (VirtualBox, QEMU `-vga vmware`), la négocie et
  journalise son offre au démarrage (`ntoskrnl::svga`), sans l'activer ; l'affichage reste à `bochs-dispi` ou `gopfb`.
  La feature `test-vmsvga` lui fait copier un rectangle, puis, dans VirtualBox avec la 3D, effacer une surface et
  dessiner un triangle relu pixel par pixel. Une soumission y coûte 52 à 101 µs en un accès aux ports, 320 à 327 en
  quatre. La 3D ne se vérifie qu'à la main ; scénario `vmsvga-2d` pour la 2D. Les commandes 3D qu'un processus
  compose sont jugées par `vmsvga::verifier` (une liste fermée, chaque numéro et chaque taille contrôlés dans la
  copie du noyau, tests hostiles en CI). Il les donne par
  `\Device\Svga0` (`vmsvga::device`, `abi::svga`, inscrit seulement si la carte dessine : contextes, tampons qui sont
  des sections de Mm, surfaces, exécution, barrières) ; `vmsvga::card` tient la file des commandes et ne rend une page
  à Mm qu'après la barrière de la commande qui la fait oublier à la carte ; la fermeture du fichier rend tout. Une
  attente finit par le thread `ntoskrnl::svga::serve`. La carte s'allume au premier fichier et s'éteint deux secondes
  après le dernier. `tests/native/svga1.c` (`cargo xtask image --initial-command SVGA1.EXE`, à la main dans VirtualBox)
  dessine le triangle, le vérifie et tue un processus qui dessine ; scénario `svga-device` (QEMU : pas de
  périphérique).
  La fin d'un thread ne tombe plus au milieu d'un service (ADR-034 proposée) : un service en cours rend toujours la
  main et ses destructeurs passent. Toute attente en mode utilisateur (`ProcessorMode::User`) a donc une issue de plus,
  `STATUS_THREAD_IS_TERMINATING`, où le service défait ce qu'il a commencé (une E/S annulée puis attendue par
  `Request::wait_cancelled`, un client LPC désinscrit) ; une attente en mode noyau doit être bornée par le noyau ; une
  boucle modale de win32k passe par `queue::check_end`. Un APC noyau normal, donc la suspension, tombe encore au milieu
  d'un service : `ke::apc::CriticalRegion` là où d'autres threads attendent la suite (`io::request::Deferred`).
  Scénario `thread-kill` (`tests/native/killthr1.c` : 39 sortes de fins, les pools et les pages libres avant et après,
  moins ce qu'un processus vivant garde, ses événements, par SystemHandleInformation, et ses threads GUI, par leur TEB).
  Une référence prise sous un verrou par `Weak::upgrade` peut être la dernière : la lâcher une fois le verrou rendu, si
  sa destruction le prend (`ps::ethread::client_exists`).
  L'APC d'une suspension est livré quand le thread sort de son attente, et attend lui-même : Ke lit donc le résultat d'une
  attente avant de rabaisser l'IRQL (`ke::dispatcher`, `Platform::swap_thread` revient à DISPATCH_LEVEL), et une attente
  relancée garde son échéance ; scénario `suspend-wait` (`tests/native/suspend1.c`).
  L'ICD a deux pilotes : `svga` de Mesa dessine par `\Device\Svga0` s'il s'ouvre, llvmpipe sinon
  (`GALLIUM_DRIVER=llvmpipe` le force, `MINO_SVGA_WAIT=1` attend chaque exécution ; `xtask/src/icd/svga.rs` :
  les modifications de Mesa, l'avis `SVGA.TXT` ; `xtask/icd-src/svga-winsys/` : la couche système de Mino).
  `tests/native/gl1.c` dessine un triangle en OpenGL, vérifié pixel par pixel, et dit quel pilote l'a dessiné : à la main
  dans VirtualBox (`cargo xtask image --icd --initial-command GL1.EXE`), par llvmpipe dans le scénario
  `opengl-triangle`, par le rendu d'`opengl32` en CI (`opengl-software`). La sonde de `d3d9-triangle` passe aussi par
  la carte.
  Direct3D 9 par la carte, comparé à llvmpipe (étape 4, `docs/compat/m8-carte-3d.md`, « wined3d par la carte »), dans
  VirtualBox à un processeur, trois runs chacun, le 2026-12-25 : `D3D2.EXE` passe de 18 à 49–54 images par seconde ;
  une scène de 340 dessins (`tests/native/d3d3.c`, scénario `d3d9-draws`, par llvmpipe) de 3,4–7,2 à 18–20, sa plus
  longue trame de 769–899 ms à 70–84. Ces runs passaient par `VBoxManage startvm`, où llvmpipe est bien plus
  lent que dans une machine démarrée directement et tenue sur les cœurs rapides de l'hôte (la cause n'est pas établie) :
  une comparaison dit comment la machine est démarrée.
  *Ghost Recon* par la carte (étape 5, le même jour, « *Ghost Recon* par la carte ») : ses images sont justes sans rien
  changer à Mino ; sur les cœurs rapides, 43 à 45 images par seconde contre 33 à 37 par llvmpipe, l'image la plus longue
  de 51 ms contre 108 à 128.
  Un jeu qui dessine par petits morceaux (`DrawPrimitiveUP`) allait à une image par seconde par la carte : VirtualBox attend sa
  carte à chaque mise à jour partielle d'un tampon, et Mesa rendait ses tampons libres au bout de 0,1 s. Corrigé dans l'ICD
  (`icd::svga::PATCHES`) ; `D3D3.EXE` mesure ces dessins (« Les petits dessins »).
  Un défaut de VirtualBox avec Hyper-V : dans une machine à plusieurs processeurs, son horloge virtuelle s'arrête tant
  qu'un thread occupe le dernier (`docs/compat/vbox.md`). Mino l'essaie au démarrage, dans VirtualBox seulement, et
  retire ce processeur si l'horloge s'arrête (`ntoskrnl::smp::retire_the_clock_processor`, `hal::smp::retire`) : il en
  reste un de moins. Scénarios `smp-clock` (`tests/native/smpclk1.c`) et `retire-processor`, sous QEMU.
  M9 commencé par le réseau ([`docs/compat/m9-reseau.md`](docs/compat/m9-reseau.md), ADR-035 acceptée : la pile TCP/IP
  est `smoltcp`, nommée par une seule crate, `kernel/net`). La carte Intel 82540EM de QEMU et de VirtualBox
  (`drivers/net/e1000` : `Card::bring_up`, `send`, `receive`, deux anneaux de descripteurs ; `Interrupts`). `kernel/net`,
  sans thread ni verrou (son appelant la fait avancer et lui donne l'heure) : `Link` (une carte), `wire` (la boucle
  locale, et ce que la carte n'a pas le droit de donner : `127.0.0.0/8`, une adresse de Mino), `Stack` (`set_address`,
  `poll` qui dit quand le rappeler, l'écho ICMP), `Pace` (quand son thread y revient). `heapless`, que tire `smoltcp`,
  reste à la 0.9.4 au moins (avis de sécurité). `ntoskrnl::net` met la carte en route au démarrage et lance le thread qui
  sert la pile (`serve`, priorité 13) : l'interruption fait taire la carte et le réveille, il lit tout, la rouvre, la
  regarde encore et se rendort ; sans interruption, il la regarde toutes les 10 ms. Les lignes des cartes PCI passent par
  le 8259 (`hal::pic` : IRQ 5, 9, 10, 11, un pilote par ligne, fermée après 16 interruptions que personne ne reconnaît),
  en attendant l'I/O APIC ou les MSI. La feature `test-net` donne une adresse à la carte et demande 300 échos à la
  passerelle de QEMU ; scénario `net-ping`, qui lit aussi la capture de QEMU. Les catalogues de Winsock vont dans la ruche
  SYSTEM de chaque disque, lus dans le `nettcpip.inf` épinglé (`xtask/src/userland.rs` : `winsock_layer` ;
  `mkhive::parse_section`) : WSAStartup, `gethostname` et `getservbyname` répondent. AFD (`kernel/afd`, `abi::afd`,
  `\Device\Afd`) ouvre un socket par l'attribut étendu de NtCreateFile, que `sys::file` copie et vérifie et que reçoit le
  fichier d'un pilote (`io::device_file::DeviceControl::set_extended_attributes`), et garde ses tampons, son mode et le
  contexte de `msafd` ; scénario `winsock` (`tests/native/sock1.c`), un plancher à IP brut et aux noms. UDP marche
  (`afd::datagram`, `net::udp`) : `afd::Sockets` tient la pile, même sans carte, et tous les sockets sous un verrou ;
  `bind`, `connect`, `sendto`, `recvfrom`, les appels qui attendent, non bloquants ou asynchrones ; `\Device\Tcp`
  (`afd::Tcp`, `abi::tdi`) donne la liste que `wshtcpip` lit à chaque `bind` ; les datagrammes attendent dans une file de
  Mino, et un voisin muet n'arrête que les siens ; scénario `udp` (`tests/native/udp1.c`, quatre processeurs, le serveur
  TFTP de QEMU), où la feature `net-qemu-address` donne l'adresse. `select`, WSAEventSelect et WSAEnumNetworkEvents
  (`afd::select` : ce qu'un socket permet, calculé après chaque changement sous le verrou ; un contrôle trouve les fichiers
  et les événements que nomment les handles de son appelant, `io::device_file::UserMemory`) ; scénario `select`
  (`tests/native/select1.c`). TCP marche, en client et en serveur : `net::tcp` (un socket de `smoltcp` fait pour chaque
  appel qui arrive, la connexion d'un socket fermé menée à sa fin, les délais d'XP) et `afd::stream` (`connect`, `accept`
  en deux demandes, un envoi à moitié parti qui coupe la connexion, FD_CONNECT, FD_ACCEPT, FD_CLOSE, TCP_NODELAY par
  `\Device\Tcp`) ; `afd::address` donne les ports, `afd::transfer` lit les tampons, pour UDP et TCP ; scénario `tcp`
  (`tests/native/tcp1.c`). WSAAsyncSelect et les ports de complétion marchent : un tube ou le fichier d'un pilote
  s'associe à un port (FileCompletionInformation : `io_manager::completion::CompletionContext`), où la fin de ses E/S met
  un paquet (`sys::io_call::Notice`) ; scénario `async-select` (`tests/native/async1.c`). Le `msafd` de ReactOS lit un
  socket surveillé que `closesocket` vient de libérer : à plusieurs processeurs, le programme peut en mourir. ConnectEx
  marche (IOCTL_AFD_SUPER_CONNECT : un appel et ses premiers octets, en une E/S) ; scénario `connect-ex`
  (`tests/native/connex1.c`). `iphlpapi` répond (`afd::interfaces`, `abi::mib` : les interfaces, les adresses, les
  routes, la passerelle et les voisins par `\Device\Tcp`), et la carte est dans le registre
  (`ntoskrnl::pnp::register_network_adapter`) ; une carte sans adresse envoie des diffusions, et une adresse reprise sert 2 s
  à ce qui était ouvert (`net::Stack::remove_address`) ; scénario `iphlpapi` (`tests/native/ipcfg1.c`). Le service
  DHCP de ReactOS (`tools/mkhive/mino.inf` : `dhcpcsvc.dll` sous `svchost -k netsvcs`) donne son adresse à la carte ;
  scénario `dhcp` (`tests/native/dhcp1.c`, `ipconfig`). Son service DNS (Dnscache : `dnsrslvr.dll` sous
  `svchost -k NetworkService`) répond à `gethostbyname` ; scénario `dns` (`tests/native/dns1.c`). La carte est aussi un
  périphérique sous `Enum\PCI` (`io_manager::pci_device`), et `minoinit` enregistre `netshell` : la fenêtre « Connexions réseau »
  la montre ; scénario `network-connections` (`tests/native/netcon1.c`). 100 Mio téléchargés d'un
  serveur HTTP de `xtask` (`xtask/src/http.rs`), par un socket puis par `dwnl` (`urlmon`, `wininet`), relus de `C:`, ont le
  SHA-256 attendu ; scénario `http` (`tests/native/http1.c`). Firefox 3.6.28, le navigateur choisi par le mainteneur, s'ajoute
  au banc des applications (`app-firefox`, sur le PC du mainteneur) : il affiche une page, son script et trois images de
  quatre serveurs, suit un lien et enregistre 100 Mio, dont le SHA-256 est juste : **le second critère du M9 est coché**. Le
  PC du mainteneur n'a que du Wi-Fi : ce réseau est celui des machines virtuelles.
  Le pilote de sa carte commence ([`docs/compat/m9-wifi.md`](docs/compat/m9-wifi.md), ADR-038 proposée) :
  `drivers/net/rtw8852be`, port de `rtw89` sous BSD, allume la carte, y démarre son firmware, lit son adresse,
  règle sa radio (`mac`, `phy`, `radio` ; tables converties de Linux, chaque écriture comparée à la sienne par `replay`) et
  reçoit (`receive`, `Listener`) ; `ntoskrnl::wifi` écrit les réseaux voisins dans `C:\WIFI.TXT`. Elle n'émet pas encore :
  pas de réseau par elle. Le protocole est dans `libs/wlan` (station, WPA2, AES-CCMP), dont le noyau ne prend que
  la recherche des réseaux. La fenêtre qui choisit le réseau est `MINOWIFI.EXE` (`tests/native/minowifi.c`, dans
  `system32`) : ses réseaux sont simulés, avec `/demo` seulement ; scénario `wifi-window`.
  Les réglages de la carte s'ouvrent depuis « Connexions réseau » (`netcfgx.dll` enregistrée par `minoinit`, le composant TCP/IP tiré
  de `nettcpip.inf` par `mkhive::setup::component`) ; scénario `network-settings` (`tests/native/netcfg1.c`). Les icônes près de
  l'horloge et « Status » d'une connexion viennent de `stobject.dll`, qu'enregistre `minoinit` (`network-connections`).
  Le matériel est dans une liste ([`docs/compat/m9-materiel.md`](docs/compat/m9-materiel.md) ; `io_manager::devices`, tenue par
  `ntoskrnl::pnp`) : chaque pilote y met ce qu'il sert (`pnp::add`), le bus PCI donne le reste (`pnp::register`), et elle va sous
  `Enum`, volatile ; NtPlugPlayControl en dit l'état. Toute instance porte `Class`, sinon `umpnpmgr` lance l'installation d'un
  pilote. Le Gestionnaire de périphériques la montre, sous les classes tirées des `.inf` de ReactOS (`mkhive::setup`) ; scénario
  `device-list` (`tests/native/hwlist1.c`).
  L'USB commence ([`docs/compat/m9-usb.md`](docs/compat/m9-usb.md)) : un PC sans contrôleur PS/2 démarre
  (`hal::ps2::detect`, scénario `no-ps2`), et chaque contrôleur xHCI est mis en route par son thread (`drivers/usb/xhci`,
  `ntoskrnl::usb`), ses registres projetés où qu'ils soient (`mm::io_space`), son interruption par message (`hal::msi`,
  `hal::pci::message`) ; scénario `usb-controllers`. Il reconnaît ce qu'on branche et débranche
  (`xhci::controller::Controller::next_change`), et un clavier ou une souris USB va jusqu'à win32k
  (`drivers/input/usbhid` : le protocole de démarrage d'un clavier, le descripteur de rapport d'une souris ou d'une
  tablette ; `ntoskrnl::usb::hid`, `ntoskrnl::input::submit`), les touches tenues répétées par Mino, relâchées si le
  clavier part ; scénarios `usb-keyboard`, `usb-mouse`, `usb-plug` (`tests/native/usb1.c`). Un téléphone qui
  partage son Internet par USB devient la carte réseau ([`docs/compat/m9-telephone.md`](docs/compat/m9-telephone.md)) :
  `drivers/net/usbnet` (RNDIS, sans matériel), `xhci::controller::bulk`, `ntoskrnl::usb::network`, `net::Stack::plug` et
  `unplug` ; scénarios `usb-network`, `usb-network-boot` (`tests/native/phone1.c`). Pas encore : un vrai téléphone, CDC-NCM,
  les concentrateurs, les fichiers d'une clé.
  Le journal du noyau sur la clé ([`docs/compat/m9-journal.md`](docs/compat/m9-journal.md), ADR-040 proposée) : `hal::journal` garde
  chaque ligne du port série dans un anneau, que le thread du contrôleur USB (`ntoskrnl::usb::stick`, `drivers/usb/storage`) copie
  chaque seconde dans `JOURNAL\BOOTn.TXT`. `io_manager::journal` n'écrit que dans les secteurs de ces fichiers, faits d'avance
  par `cargo xtask image --stick`, sur une partition de Mino : ne jamais y changer une table ni un répertoire. `ntoskrnl::watch` nomme
  le thread qui garde le verrou de USER ou le processeur ; `ke::watchdog` arrête un système dont aucun thread du noyau ne tourne
  plus (STOP 0x133, 0x101). Ctrl+Alt+J écrit ce que fait chaque thread. Scénarios `usb-journal`, `journal-report`, `stuck-dispatch`,
  `stuck-interrupts`, `shutdown-hung`.
  Les disques d'un vrai PC ([`docs/compat/m9-disques.md`](docs/compat/m9-disques.md), ADR-036 acceptée) : un disque AHCI ou
  NVMe est en lecture seule, sauf la partition GPT nommée « MINO » ou « Mino System » qui porte FAT32 (`io::hard_disk`, seul
  à joindre les pilotes ; ne jamais ouvrir un autre chemin d'écriture). `drivers/storage/ahci` et `drivers/storage/nvme` :
  une commande à la fois, sans interruption, d'une liste fermée ; `ntoskrnl::storage` donne leurs disques à Io (`hal::disk::Drive`) avant les volumes de
  démarrage, et les arrête avec le système (`storage::shut_down`). Les registres d'une carte se lisent par `hal::mmio`.
  Scénarios `ahci-system`, `foreign-disk-ahci`, `nvme-system`, `foreign-disk-nvme`, `ntfs-nvme`. Pas encore : un vrai
  PC.
  « Shut Down » éteint la machine : EWX_SHUTDOWN gagne EWX_POWEROFF si `hal::acpi` a trouvé `\_S5_` (`win32k::shutdown::decide`,
  la règle d'XP depuis son SP1) ; `hal::power` désarme les GPE, entre en S5, et l'écran d'une machine qui reste allumée dit
  pourquoi ; scénario `session-power-off` (`tests/native/shutdn2.c`). `hal::power::reset` redémarre par le registre de la FADT
  (`acpi::reset_register`), sinon par le 8042 s'il existe, sinon par le port 0xCF9, et le journal nomme la voie prise ; scénarios
  `restart-acpi`, `restart-no-ps2`.
  Les CD et DVD de données ([`docs/compat/m9-cd.md`](docs/compat/m9-cd.md)) : `libs/iso9660` (ISO 9660 et Joliet ; son
  `builder` fait des disques d'essai), un lecteur IDE par la commande PACKET (`hal::ata::PacketDrive`), derrière
  `hal::optical::OpticalDrive`, dont la liste de commandes, fermée, n'écrit rien. `io::optical` : `\Device\CdRom0`, une
  lettre même sans disque, le lecteur interrogé à chaque ouverture ; un volume (`io::iso_volume`) ne lit que son disque
  (`DiscReader`) : un autre à sa place, et ses fichiers rendent `STATUS_WRONG_VOLUME`. Les réponses sont celles de
  Windows 11, mesurées ; ne pas lire le `cdfs` de ReactOS, qui est de Microsoft. Scénario `cd-rom`
  (`tests/native/cd1.c`). Un lecteur SATA passe par `drivers/storage/ahci` (`ahci::cd::CdDrive`, PACKET, les secteurs en DMA) ;
  scénario `cd-rom-sata`. Pas encore : `\\.\D:`, les noms courts d'un disque Joliet.
  Les erreurs graves ([`docs/compat/m9-erreurs-graves.md`](docs/compat/m9-erreurs-graves.md)) : NtRaiseHardError
  (`ex::hard_error` : les paramètres capturés, ce que le noyau en fait ; `sys::hard_error`) envoie l'erreur d'un programme à
  `csrss` (`lpc::request_port_wait_reply`, `LPC_ERROR_EVENT`), dont `winsrv` montre la boîte d'XP, et attend la réponse. Un thread
  que `csrss` ne connaît pas n'en a pas : `winsrv` lirait un pointeur nul (un défaut de ReactOS) et le système s'arrêterait.
  Une chaîne de plus de 0xFFFD octets est refusée : `winsrv` la copierait sur le tas de `csrss`. La boîte passe devant tout, un
  jeu en plein écran compris (`win32k::shutdown::use_active_desktop`).
  `OptionShutdownSystem`, sous deux privilèges, arrête le système (STOP 0x4C). Un banc qui lance des programmes appelle
  `app_no_error_boxes` (`tests/native/app_probe.h`) : personne ne fermerait leur boîte. Scénarios `hard-error`
  (`tests/native/harderr1.c`) et `hard-error-stop`.
  Suite : [`docs/passation.md`](docs/passation.md).
- L'écran de démarrage est le rideau (`hal::splash` : le logo de Mino, `kernel/hal/src/splash/logo.qoi`, la barre, la
  licence ; scénario `boot-splash`). Il tient jusqu'au premier dessin de win32k ; sans espace utilisateur, le journal
  prend l'écran à la fin de la phase 1 (`hal::fb::show_console`, scénario `smoke`).
- Le code actuel suit l'ancienne architecture (Win32 dans le noyau). **Ne pas étendre** : la partie Win32 de `kernel/ntoskrnl/src/syscall.rs`,
  le générateur de stubs de `kernel/ps/src/loader.rs`, `win32/*`, `directx/*`.
  Avant de les supprimer, extraire la connaissance utile dans `docs/compat/` (audit §5).

## Commandes

`cargo xtask` (02 §9.2, `xtask/`) :

```bash
cargo xtask lint                                     # docs abîmées par une fusion, scénarios absents de la CI, features du chargeur, cargo fmt --check, clippy -D warnings
cargo xtask test                                     # tests hôte, puis scénarios de démarrage QEMU (tests/boot/)
cargo xtask test --boot --scenario smoke --cpu intel # un scénario, un CPU
cargo xtask test --boot --scenario smoke --smp 4     # avec 4 processeurs (QEMU -smp, ADR-029)
cargo xtask test --boot --no-skip --scenario smss    # un scénario sauté (outil absent) est un échec, comme en CI
cargo xtask run [--cpu intel] [--smp N] [--gdb] [--headless] # démarre dans QEMU, port série sur stdio
cargo xtask test --boot --scenario d3d9-fps --accel whpx  # avec un accélérateur de QEMU (whpx, kvm ; QEMU_ACCEL)
cargo xtask test --boot --scenario quake-timedemo --accel whpx --host-cores performance  # QEMU tenu sur une classe de cœurs de l'hôte (Windows)
cargo xtask build [--features trace-syscalls]        # mino-loader et ntoskrnl
cargo xtask image [--output F] [--initial-command P] # image GPT (ESP + système) à démarrer, VirtualBox compris
cargo xtask image --apps [--app ID]                  # avec les installeurs du banc du M7 dans C:\APPS, logon, explorer
cargo xtask image --icd [--initial-command P]        # avec l'ICD Mesa (icd-build) sur C:, pour l'OpenGL dans VirtualBox
cargo xtask image --stick                            # pour une clé USB : avec les fichiers où Mino garde son journal (ADR-040)
cargo xtask syscall-gen                              # régénère abi/src/services.rs (listes de ReactOS épinglé)
cargo xtask fetch-userland [--archive FICHIER]       # ReactOS épinglé : archive vérifiée, arborescence dans third_party/
cargo xtask icd-build [--toolchain DIR]              # ICD Mesa pour XP (ADR-027), construit et vérifié dans third_party/
cargo xtask fetch-wifi                               # firmware de la carte RTL8852BE, vérifié, dans third_party/wifi/
cargo xtask fetch-apps [--app ID]                    # installeurs du banc du M7, vérifiés, dans third_party/apps/
cargo xtask fetch-game                               # jeu de référence du M8 (Mark V, LibreQuake), vérifié, dans third_party/game/
cargo xtask fetch-ghost-recon --from DIR             # CD de Ghost Recon du mainteneur, vérifié, dans third_party/ghost-recon/
cargo xtask fetch-ghost-recon-gog --from FICHIER     # installeur GOG 1.4 du mainteneur, vérifié, dans third_party/ghost-recon/gog/
cargo xtask help
```

Et directement :

```bash
cargo check --workspace
cargo build -p ntoskrnl --target x86_64-unknown-none --profile kernel [--features trace-syscalls]
cargo build -p mino-loader --target x86_64-unknown-uefi --profile kernel
```

- Un scénario de démarrage est un répertoire de `tests/boot/` dont `scenario.txt` donne les features du noyau, les CPU,
  les marqueurs série attendus et interdits.
  Le run s'arrête dès que le verdict est connu ; journaux dans `target/xtask/boot/<scénario>-<cpu>/`.
- **Ne jamais arrêter QEMU par son nom** (`taskkill /IM qemu-system-x86_64.exe`, `pkill qemu`) : plusieurs sessions
  font tourner leurs scénarios sur la même machine, et on tue aussi les leurs (elles finissent en « QEMU ended by
  another process »). Pour arrêter un run, arrêter son `xtask` : sous Windows, chaque QEMU est dans un objet job
  de son `xtask` et meurt avec lui (`xtask/src/job.rs`), même tué.
- Tout compile sans warning. Sur l'hôte, on peut le vérifier avec `RUSTFLAGS="-D warnings"`, mais pas pour les cibles bare-metal,
  où `RUSTFLAGS` remplacerait les options de `.cargo/config.toml`.
- Les scénarios `requires = userland` demandent `cargo xtask fetch-userland` ; `requires = native` demande MinGW
  (`i686-w64-mingw32-gcc`, paquet `gcc-mingw-w64-i686`), clang, `lld-link` et `llvm-dlltool` (paquets `clang`, `lld`,
  `llvm`). Sans eux, ils sont sautés.
- `requires = icd` (avec `requires = userland`) : l'ICD Mesa (ADR-027) que `cargo xtask icd-build` a construit et
  vérifié, `WINDOWS\SYSTEM32\MESAICD.DLL`, et ses avis de licence (`WINDOWS\LICENCES`) vont sur un disque système
  `C:` à part, plus grand que le disque RAM (50 Mio : trop pour un disque RAM) ; sans l'ICD, le scénario est
  sauté (scénario `d3d9-triangle`).
- `requires = game` (avec `requires = icd`) : le jeu de référence du M8 (`xtask/src/game.rs` : le moteur Mark V
  et les données de LibreQuake, épinglés, que `cargo xtask fetch-game` vérifie et déballe) va dans `C:\QUAKE` du
  disque de l'ICD, avec tout l'arbre de ReactOS (le moteur charge des DLL par leur nom) ; sans lui, le scénario est
  sauté (scénario `quake-timedemo`).
- `requires = accelerator` : sans accélérateur de QEMU (`--accel`, ou `QEMU_ACCEL`), le scénario est sauté
  (`quake-timedemo`, dont la démo finirait sous TCG sur BELOW, après 40 minutes).
- `requires = ghost-recon` (avec `requires = userland, native`) : les fichiers du CD de *Ghost Recon* du mainteneur, que
  `cargo xtask fetch-ghost-recon --from DIR` (ou `MINO_GHOST_RECON_CD`) a vérifiés et copiés, vont dans `C:\GRECON` d'un
  disque système à part, qui porte aussi l'arbre entier de ReactOS et laisse la place d'installer le jeu ; sans eux, le
  scénario est sauté. Ces fichiers restent sur le PC du mainteneur : ni dans le dépôt, ni dans une image publiée, ni
  dans la CI (scénario `ghost-recon`, avec WHPX).
- `requires = ghost-recon-gog` (avec `requires = icd`) : l'installeur GOG 1.4 de *Ghost Recon*, celui du mainteneur, que
  `cargo xtask fetch-ghost-recon-gog --from FICHIER` (ou `MINO_GHOST_RECON_GOG`) vérifie et copie, va dans `C:\GOG` sur
  le disque de l'ICD, avec tous les fichiers de ReactOS et 1 400 Mio libres pour l'installation ; sans lui, le scénario
  est sauté. Comme le CD : sur le PC du mainteneur seulement (scénario `ghost-recon-gog`, avec WHPX).
- `screen = X Y RRGGBB` : une fois les marqueurs trouvés, le moniteur de QEMU fait une capture de l'écran
  (`screen.ppm` dans le répertoire du run) où le pixel (X, Y) doit avoir cette couleur.
- `screen-wait = SECONDES` : l'écran peut mettre ce temps à montrer les pixels de `screen` après les marqueurs
  (ce qu'ont lancé des `keys`) ; la capture est refaite chaque seconde jusque-là.
- `screen-size = LARGEUR HAUTEUR` (avec `screen`) : la capture doit aussi avoir cette taille (un scénario qui change
  de mode d'affichage).
- `keys = MARQUEUR => TOUCHES` : quand le marqueur paraît dans le journal série, le moniteur de QEMU tape ces
  touches (`sendkey` : `a`, `shift-a`, `ret`…), une ligne après l'autre ; `"dir C:\"` entre guillemets donne les
  touches de chaque caractère (clavier américain). `nmi` envoie un NMI : chaque processeur écrit aussitôt, sans verrou, ce qu'il fait
  (`hal::nmi`, lignes `[nmi]` : IRQL, code interrompu, thread, verrou dispatcher, horloge, pile symbolisée), puis le
  noyau imprime le relevé de ses threads (`ke::report`, lignes `[threads]` : état, attente, service en cours, pile noyau
  symbolisée ; scénario `thread-report`), qui attend un timer : une horloge arrêtée le fait taire, pas les lignes `[nmi]`.
  `plug:usb0-3=usb-mouse` branche un périphérique sous ce nom dans le premier contrôleur, `unplug:usb0-3` le débranche
  (ceux de `usb` s'appellent `usb0-1`, `usb0-2`…) ; `hold:4000:b` tient une touche pendant que la suite se déroule
  (scénario `usb-plug`).
- Un run qui expire relève les registres de chaque processeur dans `hang.txt` (cinq échantillons, les instructions et la
  pile) puis envoie un NMI : les relevés des processeurs et des threads sont à la fin du journal série. C'est l'outil
  pour un système figé.
- `initial-command = PROGRAMME.EXE` : ce programme Win32 de `tests/native/` prend la place de `winlogon.exe` sur le
  disque, et `smss` le lance comme commande initiale (avec `requires = userland, native`).
- `smp = N` : N processeurs (`-smp` de QEMU, 1 à 32, ADR-029) ; sans elle, ceux de `cargo xtask test --smp N`,
  sinon un. La clé `cpus` nomme les modèles de CPU (`default`, `intel`), pas un nombre.
- `net = e1000` : la carte réseau Intel 82540EM de QEMU, sur un réseau coupé de l'hôte et du monde (`restrict=on`), dont
  chaque trame est écrite dans `net.pcap` du répertoire du run (décrite dans `net.txt`) ; sans elle, l'invité n'a pas de
  carte réseau (scénario `net-ping`).
- `net = usb` : le même réseau, dont la carte est le `usb-net` de QEMU, qui parle RNDIS comme un téléphone, mis dans `usb` ou
  branché par `plug:` ; sans lui, l'invité n'a pas de carte (scénario `usb-network`).
- `frame = TEXTE` (avec `net`) : la capture doit avoir une trame qui se lit ainsi (`arp who-has 10.0.2.2 tell
  10.0.2.15`, `icmp 10.0.2.15 > 10.0.2.2 echo request seq 0`, `udp 10.0.2.15:7100 > 10.0.2.2:69 16 bytes`,
  `tcp 10.0.2.15:7100 > 10.0.2.2:80 syn`, `xtask/src/pcap.rs`), une ligne par trame, dans l'ordre.
- `echo = 10.0.2.100:7` (avec `net`) : l'invité trouve à cette adresse un serveur de `xtask` qui renvoie ce qu'il reçoit
  (`xtask/src/echo.rs`), une connexion par démarrage de QEMU ; le reste du réseau reste coupé (scénario `tcp`).
- `http = 10.0.2.100:80` (avec `net`) : un serveur HTTP de `xtask` répond là, une connexion à la fois ; son `/N` a N octets
  que chacun peut recalculer (`xtask/src/http.rs`), son `/` une page pour un navigateur. Une ligne par serveur, chacun à son
  port (QEMU ne les distingue que par lui) : autant de connexions en même temps. La capture ne garde alors que les 128
  premiers octets de chaque trame (scénarios `http`, `app-firefox`).
- `machine = q35` : la carte mère `q35` de QEMU (ICH9), plus proche d'un PC d'aujourd'hui que `pc`, celle par défaut : ses
  tables ACPI ont un registre de redémarrage, et elle n'a pas d'IDE (un disque y demande `disk-bus`, scénario `restart-acpi`).
- `ps2 = off` : l'invité n'a pas de contrôleur 8042, donc ni clavier ni souris PS/2, comme un PC récent (scénario
  `no-ps2`) ; les `keys` n'atteignent alors qu'un clavier USB.
- `usb = CONTRÔLEUR PÉRIPHÉRIQUE…` : un contrôleur de ports USB de QEMU (`qemu-xhci`, qui interrompt par MSI-X, ou
  `nec-usb-xhci`, par MSI) et ce qui y est branché (`usb-kbd`, `usb-mouse`, `usb-tablet`, `usb-hub`, `usb-storage` ;
  `usb-net` avec `net = usb` ; `usb-mouse:full` pour une souris à pleine vitesse, 12 Mbit/s), une ligne par contrôleur (scénario
  `usb-controllers`). `qemu-xhci:usb2` n'a pas de port d'USB 3.
- `stick = journal` ou `stick = foreign` (avec un `usb-storage`) : la clé est celle de Mino, avec ses fichiers de journal, ou celle de
  quelqu'un. `xtask` vérifie ensuite qu'aucun autre octet n'a changé (`xtask/src/stick.rs`, scénario `usb-journal`).
- `journal = DÉMARRAGE: MARQUEUR => …` (avec `stick = journal`) : le journal de ce démarrage, relu de la clé, doit avoir ces
  marqueurs, dans cet ordre.
- `vga = vmware` : la carte SVGA II de QEMU (`-vga vmware`, en 2D seulement) à la place du VGA standard ; l'affichage
  va alors à `gopfb` (scénario `vmsvga-2d`).
- `audio = hda` : la carte son HD Audio de QEMU (`intel-hda`, l'ICH6, et le codec `hda-output`), dont QEMU écrit
  le son dans `sound.wav` du répertoire du run (ADR-030, scénario `sound-devices`).
- `audio = hda-duplex` : la même carte avec le codec `hda-duplex` sur le pilote audio `none`, dont l'entrée donne du
  silence au rythme du flux (le pilote `wav` n'a pas d'entrée) ; rien n'est écrit, `sound` et `voice` demandent
  `audio = hda` (scénario `wave-in`).
- `sound = HZ MS` (avec `audio = hda`) : une fois le run passé, `sound.wav` doit contenir ces tons, une ligne par ton,
  dans l'ordre (fréquence à 2 % près, durée à 10 % près ; `xtask/src/wav.rs`, scénario `wave-out`).
- `sound-gap = MS` (avec `sound`) : un ton coupé par un silence de MS au plus compte pour un, ses durées ajoutées ;
  deux fréquences ne se joignent jamais (scénario `dsound`, dont le flux se vide quand l'hôte arrête le processeur
  virtuel).
- `voice = HZ MS` ou `voice = HZ MIN-MAX` (avec `audio = hda`) : des tons qui jouent en même temps (des flux que le
  noyau mélange), chacun retrouvé d'un seul tenant dans `sound.wav`, avec les tolérances de `sound` (la durée peut
  aussi être bornée par MIN et MAX), les voix suivantes pendant la première, aucune somme qui fait le tour
  (`xtask::wav::voices`, scénario `sound-mix`).
- `ramdisk-free = MiB` : la place libre du disque RAM (4 Mio sinon) ; il prend la moitié de `memory` au
  plus, soit 128 Mio sans elle, et jamais plus que les 512 Mio que prend le chargeur ; `xtask` refuse d'en construire un plus
  grand (scénarios `large-ramdisk`, `larger-ramdisk`).
- `cd = 1` : un lecteur de CD, l'esclave du canal IDE secondaire, avec le premier des deux disques que fait `xtask`
  (`xtask/src/cd.rs`) ; dans `keys`, `cd:2` met l'autre à sa place, `cd:eject` le sort (scénario `cd-rom`). `cd = ahci` : un
  lecteur SATA, derrière un contrôleur AHCI (scénario `cd-rom-sata`).
- `disk-bus = ahci` (avec `disk = installed`, `foreign` ou `ntfs-data`) : ce disque est derrière un contrôleur AHCI de QEMU
  (`ich9-ahci`, SATA) au lieu du contrôleur IDE (scénario `ahci-system`) ; `disk-bus = nvme` : c'est un disque NVMe (scénario
  `nvme-system`).
- `disk = foreign` : un disque GPT dont la partition FAT32 n'est pas nommée pour Mino, comme celle de quelqu'un ; son
  SHA-256 doit rester le même (ADR-036, scénarios `foreign-disk-ahci` et `foreign-disk-nvme`).
- `disk-free = MIB` (avec `disk = system`) : `C:` est une image à part, avec les fichiers du disque RAM et au moins cette
  place libre, plus que n'en peut avoir un disque RAM (scénario `http`).
- `memory = MiB` : la mémoire de QEMU (256 Mio sinon) ; `high-memory` en donne 8 Gio, comme un PC dont le firmware
  charge le chargeur au-dessus de 4 Gio.
- `session = PROGRAMME.EXE` : le vrai `winlogon` installe le système (`minoinit`, premier démarrage), ouvre la
  session d'Administrator (second), et `userinit` lance ce programme de `tests/native/` comme shell, avec
  `/session` : sous le jeton de l'utilisateur, avec `lsass` et son profil (avec `requires = userland, native`,
  un disque système et `boots = 2`). Le banc des applications (`app-*`) tourne ainsi.
- `disk = system` attache l'image du disque RAM comme disque système ATA (`C:`), `boots = N` démarre QEMU N fois sur
  elle (scénario `persistence`) ; `fsck.vfat` (paquet `dosfstools`) vérifie ensuite l'image.
- `power-cut = N => MARQUEUR => …` : le démarrage N finit par une coupure de courant (QEMU tué) une fois ces
  marqueurs parus dans son journal, dans cet ordre, au lieu d'un redémarrage ; les démarrages d'après ne reçoivent aucune
  touche de `keys` : ils montrent ce que le disque a gardé. `expect-last = MARQUEUR => …` : ces marqueurs doivent paraître,
  dans cet ordre, dans le journal du dernier démarrage lui-même (scénario `power-cut`).
- `app = ID` : une application du banc du M7 (`xtask/src/apps.rs`) ; son installeur et `C:\APPS\PROBE.TXT` vont
  sur un disque système plus grand, avec tout l'arbre de ReactOS (sans `cargo xtask fetch-apps`, sauté).
- `cargo xtask image --apps` (toutes) ou `--app ID` (répétable) : les installeurs du banc vont dans `C:\APPS` d'une
  image au vrai `winlogon` (logon d'Administrator, `explorer`), pour les lancer à la main ; `C:` est un disque à
  part, avec tout l'arbre de ReactOS et la place libre de chaque installation (2 Gio pour les dix, image de 2,5 Gio) ;
  un installeur absent de `third_party/apps` est signalé et sauté. Pour VirtualBox :
  `VBoxManage convertfromraw --format VDI mino.img mino.vdi`. Démarrer l'image une fois (l'installation) ; ce
  qu'une session écrit survit ensuite à l'arrêt (l'écrivain paresseux, voir `docs/compat/applications.md`).
- `trace-syscalls` active la trace série des appels système, `heartbeat` le battement du timer (`[alive] tick=N`),
  `trace-lazy-writer` chaque passage de l'écrivain paresseux qui écrit (« everything written » quand rien n'attend). Le CPU par défaut de QEMU annonce un fabricant AMD (chemin `int 2Eh`) ;
  `--cpu intel` exerce le chemin SYSENTER.
- Formatage : `cargo fmt --all` (rustfmt.toml). Un lint justifié à garder se marque `#[expect(clippy::…, reason = "…")]`.
- La CI (`.github/workflows/ci.yml`) exécute `cargo xtask lint` et `cargo xtask test`, avec les builds bare-metal sans warning,
  une fois par version d'une PR (la suivante arrête la précédente) et à chaque commit de `main` ; pousser une branche sans
  PR ne lance rien (`workflow_dispatch` à la demande).
- **Un nouveau scénario va dans un job de `ci.yml`** (la matrice `qemu`, `--scenario NOM`), dans la même PR. Seuls en
  sont dispensés ceux qui ont besoin du PC du mainteneur (`app`, `requires = icd`, `game`, `accelerator`,
  `ghost-recon`, `ghost-recon-gog`) et ceux de `LEFT_OUT` (`xtask/src/ci.rs`), chacun avec sa raison ;
  `cargo xtask lint` refuse les autres.
