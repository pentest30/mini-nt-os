# Le son (M8) — `winmm`, `dsound` et le noyau

Le jalon M8 ([05 — Feuille de route](../05-feuille-de-route.md#m8--multimédia-et-jeux)) demande le son : un pilote
HDA, et une interface entre l'espace utilisateur épinglé et le noyau. Le mainteneur l'a choisie le 2026-12-12 :
le noyau sert à `mmixer` un sous-ensemble de *kernel streaming*
([ADR-030](../03-decisions.md#adr-030--son--le-noyau-sert-à-mmixer-un-sous-ensemble-de-kernel-streaming)).

Cette page rassemble les faits sur lesquels l'ADR s'appuie. Ils viennent des sources de ReactOS 0.4.16 (commit
`51bfc703`), lues le 2026-12-12 comme spécification :
- `dll/win32/winmm` et `dll/win32/wdmaud.drv` ;
- `sdk/lib/drivers/sound/mmixer`, `mmebuddy` et `mment4` ;
- `dll/directx/ksuser`, `dll/directx/wine/dsound` ;
- `dll/win32/setupapi`, `base/services/umpnpmgr` ;
- `dll/win32/sndblst`, `dll/win32/mmdrv`.

Le code noyau de ReactOS (`ks`, `portcls`, `sysaudio`, `kmixer`, `wdmaud.sys`) n'a pas été lu. Les sections
jusqu'à « Les autres pilotes de l'espace utilisateur épinglé » décrivent l'espace utilisateur de ReactOS ; les
suivantes, ce que Mino en fait, pas à pas.

## Comment `winmm` trouve un pilote

Le `winmm` de ReactOS est celui de Wine, avec un chargeur propre à ReactOS (`registry.c`). Il charge les pilotes
nommés dans `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32` :
- les valeurs `wave*`, `midi*`, `aux*` et `mixer*` ;
- `wavemapper` et `midimapper`.

La ruche SOFTWARE épinglée a `wavemapper` (`msacm32.drv`), `midimapper` (`midimap.dll`) et `midi` (`beepmidi.dll`).
Elle n'a pas de valeur `wave` : la ligne de `sndblst.dll` est en commentaire dans `boot/bootdata/hivesft.inf`, et
la chaîne « wdmaud » n'est dans aucune des cinq ruches de `system32\config` (vérifié le 2026-12-12). L'espace
utilisateur épinglé ne charge donc aucun pilote de son. Un pilote se déclare par les valeurs `wave` et `mixer` de
`Drivers32`.

## `wdmaud.drv` : `mmixer` parle directement aux filtres KS

Le `wdmaud.drv` épinglé est compilé avec `USE_MMIXER_LIB` (`wdmaud.c`). Tout passe par les fonctions
`…ByMMixer` de `mmixer.c`, et la bibliothèque `mmixer`, en mode utilisateur, parle directement aux filtres de
*kernel streaming* (KS) :
- `\\.\wdmaud` (`wdmaud.sys`) n'est pas ouvert. Le chemin d'XP (`wdmaud.sys`, puis `sysaudio`, puis `kmixer`)
  n'est pas emprunté.
- Un seul client ouvre les filtres : `mmixer`. Ses requêtes sont celles des tables ci-dessous.

### Trouver les filtres

`WdmAudInitUserModeMixer` appelle SetupDiGetClassDevs(`KSCATEGORY_AUDIO`,
`DIGCF_DEVICEINTERFACE | DIGCF_PRESENT`). Pour chaque interface, `mmixer` :
- ouvre le chemin de l'interface par CreateFileW, en `FILE_FLAG_OVERLAPPED`, sans partage (`0`) ;
- ouvre la clé de l'interface (SetupDiOpenDeviceInterfaceRegKey), où il lit `FriendlyName`, le nom des
  périphériques montré aux programmes.

`setupapi` (`SETUP_CreateInterfaceList`, `interface.c`) lit le registre :
- `SYSTEM\CurrentControlSet\Control\DeviceClasses\{6994AD04-93EF-11D0-A3CC-00A0C9223196}` : une sous-clé par
  périphérique, avec sa valeur `DeviceInstance` ;
- sous elle, une sous-clé `#<référence>` par interface, avec sa valeur `SymbolicLink` ;
- `#<référence>\Control`, valeur `Linked` : à 1, l'interface est active (`SPINT_ACTIVE`). Une interface sans elle
  est rendue quand même : dans 0.4.16, le tri de `DIGCF_PRESENT` est en `#if 0` ;
- `SYSTEM\CurrentControlSet\Enum\<instance>`, valeur `ClassGUID`.

Pour chaque instance, `CreateDeviceInfo` appelle `CM_Locate_DevNode_ExW`. Un échec fait échouer toute
l'énumération, puis le chargement de `wdmaud.drv` (`DRV_LOAD` rend 0). CM_Locate_DevNode passe par RPC (`\pipe\plugplay`) au service PlugPlay. Ce service est `umpnpmgr`,
dans `svchost.exe -k DcomLaunch`, au démarrage à la demande. Sa réponse, PNP_ValidateDeviceInstance, vérifie
seulement que la clé `Enum\<instance>` existe. Au démarrage, le service lance aussi un thread qui attend les
événements du noyau par NtGetPlugPlayEvent.

### Ce que `mmixer` demande à un filtre

Toutes les requêtes passent par DeviceIoControl avec un `OVERLAPPED` et son événement, puis GetOverlappedResult.
Une taille se demande par un tampon nul : `ERROR_MORE_DATA` ou `ERROR_INSUFFICIENT_BUFFER`, avec la taille dans le
nombre d'octets rendus.

| Requête | Ce que `mmixer` en fait |
|---|---|
| `KSPROPERTY_PIN_CTYPES` | le nombre de pins du filtre |
| `KSPROPERTY_TOPOLOGY_NODES`, `KSPROPERTY_TOPOLOGY_CONNECTIONS` | le graphe du filtre. Un nœud `KSNODETYPE_DAC` fait une sortie, `KSNODETYPE_ADC` une entrée |
| `KSPROPERTY_PIN_DATARANGES` | les formats du pin de rendu : canaux, bits et fréquences, d'où les `dwFormats` des capacités de waveOut |
| `KSPROPERTY_PIN_PHYSICALCONNECTION` | le pin de pont relié à un autre filtre (le filtre de topologie de portcls). Un échec veut dire que la topologie est sur le même filtre |
| `KSPROPERTY_PIN_NAME`, `KSPROPERTY_PIN_CATEGORY` | le nom et le type des lignes du mixer (haut-parleurs…) |
| `KSPROPERTY_PIN_CINSTANCES` | les instances possibles et ouvertes d'un pin |
| `KSPROPERTY_TOPOLOGY_NAME` | le nom d'un nœud, donc d'un contrôle |
| `KSPROPERTY_AUDIO_VOLUMELEVEL`, `KSPROPERTY_AUDIO_MUTE`, `KSPROPERTY_AUDIO_MUX_SOURCE` | les contrôles du mixer, par nœud et par canal (`KSPROPERTY_TYPE_TOPOLOGY`). Le support de base donne les bornes et le pas du volume |
| `KSPROPERTY_GENERAL_COMPONENTID` | le nom, quand la clé de l'interface n'a pas `FriendlyName` |
| `IOCTL_KS_ENABLE_EVENT`, `KSEVENT_CONTROL_CHANGE` | la notification d'un contrôle changé ; MMixerOpen tolère son échec |

`KSPROPERTY_PIN_DATAFLOW` et `KSPROPERTY_PIN_COMMUNICATION` ne servent qu'au MIDI, désactivé dans `mmixer`
(`MMixerInitializeMidiForFilter` est en commentaire).

Une sortie (`MMixerInitializeFilter`) :
- les pins en amont du DAC sont ceux du flux ; ils doivent annoncer des formats audio PCM
  (`KSDATAFORMAT_SPECIFIER_WAVEFORMATEX`) ;
- en aval, il doit y avoir exactement un pin de pont ;
- les contrôles du mixer sont les nœuds entre les deux (volume, sourdine…).

### Un flux de sortie

| Requête | Objet | Pour |
|---|---|---|
| NtCreateFile relatif au handle du filtre, nom `{146F1A80-4791-11D0-A5D6-28DB04C10000}\` suivi de `KSPIN_CONNECT` et `KSDATAFORMAT_WAVEFORMATEX` en binaire (KsCreatePin de `ksuser`) | filtre | waveOutOpen. Le format est vérifié là, et seulement là : la requête de format de `wdmaud.drv` (WAVE_FORMAT_QUERY) répond toujours oui |
| `KSPROPERTY_CONNECTION_STATE` (SET) | pin | STOP, ACQUIRE, PAUSE puis RUN à l'ouverture et à waveOutRestart ; l'inverse à waveOutPause et à la fermeture |
| `IOCTL_KS_WRITE_STREAM` : NtDeviceIoControlFile avec un `KSSTREAM_HEADER` (`Data` : l'adresse des données dans le processus, `DataUsed`, `FrameExtent`) | pin | waveOutWrite. Asynchrone : la fin rappelle `CommitWaveBufferApc` par un APC, avec le `IO_STATUS_BLOCK` |
| `KSPROPERTY_AUDIO_POSITION` (GET) | pin | waveOutGetPosition, en octets (`TIME_BYTES`) |
| `IOCTL_KS_RESET_STATE` (`KSRESET_BEGIN`, puis `KSRESET_END`) | pin | waveOutReset : les tampons en cours sont rendus |

Un pin n'a qu'un flux. Deux programmes qui jouent en même temps ouvrent deux instances du pin : sous XP, `kmixer`
les mélange. Ici, ce serait au filtre de le faire. *Fait : [le cinquième pas](#le-mélange-le-cinquième-pas).*

## `dsound` : une émulation sur `waveOut`

Le `dsound` épinglé est celui de Wine d'avant `mmdevapi` (`dll/directx/wine/dsound`) :
- il demande au pilote de `winmm` une interface matérielle par `DRV_QUERYDSOUNDIFACE`, une extension de Wine.
  `wdmaud.drv` ne la connaît pas ;
- sans elle, il émule : il mélange lui-même ses tampons dans un tampon primaire, par défaut 44 100 Hz, 16 bits,
  stéréo (`ds_default_sample_rate`, `ds_default_bits_per_sample`) ;
- il joue ce tampon par waveOutOpen(`WAVE_MAPPED`, `CALLBACK_FUNCTION`) : le *wave mapper* (`msacm32.drv`)
  s'intercale, et peut convertir le format par ACM ; sans mappeur chargé, `winmm` ouvre lui-même la première sortie
  qui prend le format (MMDRV_Open, « doing it by hand » : `dll/win32/winmm/lolvldrv.c:196`) ;
- les fragments font 512 trames à 44,1 kHz (2 048 octets, 11,6 ms : `DSOUND_fraglen`), 32 dans le tampon de
  65 536 octets (`ds_hel_buflen`), 10 en file au plus (`ds_snd_queue_max`), écrits par waveOutWrite ;
- une minuterie multimédia de 10 ms (timeSetEvent, après timeBeginPeriod(2)) mélange la suite ;
- il appelle aussi waveOutPause (le tampon primaire démarre en pause), waveOutRestart, waveOutReset et le volume.

DirectSound ne demande donc au noyau rien de plus que `waveOut`. Il n'appelle pas waveOutGetPosition : sa position
vient des fragments rendus.

## Les autres pilotes de l'espace utilisateur épinglé

Deux pilotes de `winmm` des binaires épinglés parlent l'interface des pilotes de son de NT4 : des périphériques
`\Device\WaveOut0`, `\Device\WaveIn0`…, et les IOCTL de `ntddwave.h` (`IOCTL_WAVE_GET_CAPABILITIES`,
`IOCTL_WAVE_QUERY_FORMAT`, `IOCTL_WAVE_SET_FORMAT`…).

- **`sndblst.dll`** (avec `mmebuddy` et `mment4`) :
  - il trouve ses périphériques sous `SYSTEM\CurrentControlSet\Services\sndblst\Parameters\Device*\Devices`
    (`EnumerateNt4ServiceSoundDevices`) ;
  - il écrit les données par WriteFileEx ;
  - ses périphériques s'appellent « ROS Sound Blaster Wave Out », etc. (en dur) ;
  - sa table de fonctions n'a ni `SetState`, ni `GetPos`, ni `ResetStream` : waveOutPause, waveOutRestart et
    waveOutGetPosition rendent `MMSYSERR_NOTSUPPORTED`, et waveOutReset attend la fin de chaque tampon ;
  - il n'a pas de mixer.
- **`mmdrv.dll`** (2007) n'envoie jamais `IOCTL_WAVE_SET_FORMAT` (`SetDeviceData` est vide), et pause, reset et
  position y sont à faire (`TODO`).

## Ce que Mino a aujourd'hui (2026-12-12)

- NtDeviceIoControlFile ne connaît que les contrôles privés de l'installateur (`IOCTL_MINO_SETUP_*`,
  `sys::file`), synchrones : un événement ou un APC rendent `STATUS_NOT_IMPLEMENTED`. Il ne transmet rien à un
  périphérique. *Fait depuis pour les fichiers d'un pilote : [le deuxième pas](#le-filtre-du-noyau-et-ses-interfaces-le-deuxième-pas).*
- Il n'y a pas de gestionnaire PnP : ni clés `Enum` pour les périphériques, ni interfaces de périphériques.
  NtPlugPlayControl et NtGetPlugPlayEvent n'ont pas de handler. *Les clés et les interfaces de la carte son :
  le deuxième pas ; l'état d'un périphérique : [`m9-materiel.md`](m9-materiel.md).*
- NPFS achève déjà des demandes asynchrones (`io::request` : `STATUS_PENDING`, puis le bloc d'état, l'événement et
  l'APC de fin dans le processus du demandeur).
- `svchost.exe` tourne sur le disque des scénarios `app-*` (tout l'arbre de ReactOS). Le journal série d'`app-7zip`
  montre que `services.exe` ne parle pas au groupe `DcomLaunch` (« TransactNamedPipe(DcomLaunch, 80) failed
  (Error 1) »). Que le service PlugPlay réponde n'est pas vérifié. *Fait depuis : la section suivante.*
- Le PCI se lit (`hal::pci` : configuration, barres). Il n'y a pas de pilote de son. *Son début : le deuxième
  pas.*

## Le service PlugPlay sous Mino (le premier pas)

`services.exe` démarre un service par TransactNamedPipe sur le tube du processus du service
(`ScmSendControlPacket`) : NtFsControlFile(FSCTL_PIPE_TRANSCEIVE), que NPFS n'avait pas. Aucun service ne démarrait
donc, sur aucun disque. C'est fait (`io::npfs::PipeFile::transceive`, d'après NpTransceive) :
- le tube doit être connecté, en duplex intégral, l'extrémité lue en mode message, sinon
  `STATUS_INVALID_PIPE_STATE` ; un fichier de NPFS qui n'est pas une extrémité de tube rend
  `STATUS_PIPE_DISCONNECTED` ;
- des données déjà en attente de lecture rendent `STATUS_PIPE_BUSY` ;
- le message s'écrit en entier, sans attendre le quota : ce qui le dépasse reste en file, sans retenir l'appelant ;
- puis la lecture de la réponse attend, comme une lecture de tube (`STATUS_PENDING` sur un fichier asynchrone).

Le service PlugPlay (`umpnpmgr.dll`) est à la demande dans les ruches. L'installation de ReactOS le passe en
démarrage automatique et le démarre (CommonInstall de `syssetup`, EnableUserModePnpManager) : `minoinit` le fait au
premier démarrage, avant les comptes. `svchost.exe`, `dcomlaunch.dll` et `umpnpmgr.dll` vont sur les disques
de l'espace utilisateur (`userland::files_with`).

À son démarrage, `umpnpmgr` installe chaque instance d'`Enum` qui n'a ni `Class` ni `CONFIGFLAG_FAILEDINSTALL` : il
lance `rundll32 newdev.dll,ClientSideInstall`, puis attend qu'il se connecte à son tube. La racine des périphériques
(`HTREE\ROOT\0`, sans classe dans `hivesys.inf`) n'a pas de pilote : `newdev.dll` absent, `rundll32` restait sur sa
boîte « LoadLibrary failed to load 'newdev.dll' » à chaque démarrage, et le thread d'installation avec lui.
`setupapi` met ce drapeau à un périphérique dont il installe le pilote nul (SetupDiInstallDevice,
`DI_FLAGSEX_SETFAILEDINSTALL`) ; `minoinit` n'installe pas de pilotes, et `tools/mkhive/mino.inf` le met à la
racine. Un périphérique que le noyau déclarera (le son) aura sa `Class`.

Le scénario `session-services` (`tests/native/pnp1.c` comme shell d'Administrator) vérifie que DcomLaunch et
PlugPlay tournent, que CM_Locate_DevNodeW trouve la racine par RPC (`\pipe\plugplay`) et que CM_Get_Device_IDW
rend `HTREE\ROOT\0` ; il interdit l'installation au démarrage d'`umpnpmgr` et la boîte de `rundll32`.

NtGetPlugPlayEvent n'a pas de handler : le thread d'événements de `umpnpmgr` s'arrête à son premier appel
(« NtGetPlugPlayEvent() failed »), sans autre effet. Les périphériques qui arrivent après le démarrage attendront
ces événements.

PlugPlay peut ne pas répondre encore quand la session commence. `services.exe` de ReactOS signale
`SvcctrlStartEvent`, que `winlogon` attend avant d'ouvrir la session, puis démarre les services automatiques
(ScmAutoStartServices) : le shell d'une session peut partir avant qu'`umpnpmgr` écoute sur `\pipe\plugplay`. Le
client RPC n'attend pas un tube qui n'existe pas encore (`rpcrt4_ncacn_np_open` : `RPC_S_SERVER_UNAVAILABLE`). Le
2026-12-17, en CI (PR 260, job 154249737845, `dsound` sur Intel ; le même run sur AMD et l'autre run du même commit
passaient), DirectSoundCreate a rendu DSERR_NODRIVER : `winmm` n'avait aucune sortie. Les indices :
- `wdmaud.drv` a été déchargé aussitôt chargé : `comctl32`, que `setupapi` importe, a désinscrit ses classes
  (NtUserUnregisterClass), ce que le run qui passe ne fait pas ;
- `mmixer` n'a rien journalisé, alors que chacun de ses échecs le fait (`DPRINT1`). Reste l'échec de
  SetupDiGetClassDevs, donc de CM_Locate_DevNode_ExW ;
- aucun serveur de tube n'a emprunté l'identité d'un client (FSCTL_PIPE_IMPERSONATE), ce que le run qui passe fait
  pendant le démarrage du programme ;
- la session s'est ouverte 13 lignes du journal après le démarrage d'`umpnpmgr`, contre 32 dans le run qui passe.

Ce n'est pas un défaut de Mino : l'ordre est celui de `services.exe` épinglé, et un programme lancé à l'ouverture de
session sous ReactOS a la même course. Les trois programmes du son (`sound1.c`, `wave1.c`, `dsound1.c`) attendent
donc que PlugPlay réponde (`tests/native/plugplay.h` : CM_Locate_DevNodeW de la racine, toutes les 100 ms, 60 s au
plus) avant de charger `winmm` ou `dsound`, qui chargent `wdmaud.drv` en se chargeant (MMDRV_Init dans le DllMain de
`winmm`). `wave1.c` et `dsound1.c` les chargent par LoadLibrary, et `dsound.dll` va sur le disque par son nom
(`userland::files_with`). Le programme dit combien de temps il a attendu (« PlugPlay answered after … ») : un run
qui le dit confirme la course, que le journal ne montrait pas directement.

### `services.exe` peut arrêter deux fois un `svchost` (2026-12-25)

**Vu en CI.** `session-services` a échoué 2 fois sur 76 runs, les 24 et 25 décembre, sur Intel, au second démarrage.
`services.exe` écrivait « TransactNamedPipe(, 1) failed (Error 230) », et le scénario interdisait toute ligne
« TransactNamedPipe( ». Les services que le programme interroge tournaient, et il allait au bout (« [pnp] done »).

**La cause est une course de `services.exe`**, dans ScmStopThread (`base/system/services/rpcserver.c`, 0.4.16 et
`master` le 2026-12-25). Quand un service s'arrête, un thread regarde s'il est le dernier de son processus
(`dwImageRunCount == 1`), sans prendre le verrou de la base. Si oui, il envoie l'arrêt du répartiteur (code 1, sans nom
de service), puis prend le verrou et retire le service du compte. Or ScmAutoStartServices tient pendant tout le démarrage
automatique la section critique qu'il faut pour envoyer. Sur le disque du scénario, les huit services de `netsvcs`
finissent aussitôt, avec l'erreur 126 : leurs DLL n'y sont pas. Alors :
1. Themes, le premier, s'arrête quand il est encore seul. Son thread lit 1, puis attend la section critique.
2. Le démarrage automatique lance les sept autres dans le même `svchost`.
3. La section critique rendue, le thread de Themes envoie l'arrêt, alors que le processus a encore des services. Le
   répartiteur d'`advapi32` répond, sort de sa boucle et ferme son extrémité du tube.
4. Le dernier des autres services s'arrête, lit 1 à son tour et envoie un second arrêt, sur un tube fermé : erreur 230.

**NPFS répond juste.** Le client a fermé son extrémité : FSCTL_PIPE_TRANSCEIVE rend `STATUS_INVALID_PIPE_STATE`, comme
NpTransceive de ReactOS. C'est `svchost` qui ferme le tube, par son propre CloseHandle, et non la fin de son processus.

**La preuve.** Un noyau de diagnostic (pas gardé) a journalisé chaque ordre envoyé, chaque fermeture d'extrémité et le
compte de l'image, lu dans `services.exe`.
- Répété sur le PC sans rien forcer (165 runs sur Intel), il a pris la course 7 fois, à l'un ou l'autre démarrage.
  Dans le run lu en entier, le thread de Themes envoie son arrêt avec un compte de 5, `svchost` ferme le tube, puis celui
  de wuauserv lit 1 et reçoit l'erreur 230.
- En retenant deux threads pour donner cet ordre, sans rien changer d'autre, la ligne de la CI paraît dans 14 runs sur 15
  sur Intel, et aussi sur AMD.

**La même course a d'autres issues**, sans effet sur ce que le scénario vérifie :
- le premier arrêt arrive pendant qu'un service s'enregistre : `advapi32` a déjà libéré sa table des services, et
  `svchost` meurt en lisant l'adresse 0x20 (`advapi32.dll+0x1dcb1`). Vu une fois en CI et 9 fois sur le PC, sans
  rien forcer ;
- personne n'envoie l'arrêt (deux threads qui lisent chacun 2, d'après le code) : `services.exe` ferme le tube et le
  répartiteur finit sur « Pipe read failed (Error: 109) ». C'est fréquent : un run sur trois environ sur le PC.

**Ce qui a changé d'abord (2026-12-25).** Le scénario n'interdisait plus que les ordres de démarrage qui échouent (codes
80 et 81), et la course restait.

**La course devient gênante (2026-12-27).** Le client DHCP (M9) est un service de `netsvcs`, donc du même `svchost`. À
quatre processeurs, sur AMD, le processus est mort à l'adresse 0x20 juste après l'offre du serveur DHCP : la carte n'a
pas eu d'adresse.

**La cause retirée : un service sans son fichier ne démarre plus d'office.** La ruche SYSTEM épinglée est celle d'un
ReactOS entier. Elle démarre onze services dont un petit disque de Mino n'a pas les fichiers : les huit de `netsvcs`,
et EventLog, Spooler et WlanSvc, dont le programme manque.
- `xtask` lit la ruche de chaque disque qu'il fabrique et met ces services au démarrage à la demande
  (`userland::start_present_services`, `mkhive::services::without_their_file`). Un programme qui en démarre un reçoit
  l'erreur, comme avant.
- Un disque qui porte tout ReactOS (`app`, `game`, `ghost-recon`) garde sa ruche. Ces services y démarrent et y
  restent : dans le journal d'un run d'`app-notepadpp`, aucun ordre de `services.exe` n'échoue.
- `session-services` interdit de nouveau tout ordre qui échoue (« TransactNamedPipe( »), et un démarrage raté
  (« Starting ' »).

**Pas corrigé dans `services.exe`, et pas signalé à ReactOS.** La course y est toujours : il suffit que le premier
service d'un `svchost` s'arrête pendant le démarrage automatique, pour une autre raison qu'un fichier absent. Aucun
journal relu ne le montre. Une correction du binaire demanderait de signaler d'abord le défaut (ADR-032).

## Le filtre du noyau et ses interfaces (le deuxième pas)

Le contrôleur HD Audio de QEMU (`intel-hda`, l'ICH6, `8086:2668` ; l'ICH9, `8086:293E`, aussi) est trouvé sur le
PCI au démarrage (`hda::Controller::probe`), après le montage de la ruche SYSTEM (`ntoskrnl::sound`). Rien sans
lui : les scénarios sans carte son n'en voient pas trace.

Le noyau sert un sous-ensemble de KS (crate `kernel/ks`) :
- un filtre (`ks::Filter`) : ses pins (nom, catégorie, sens, communication, formats, instances), ses nœuds (type,
  nom, contrôle : volume par canal ou sourdine) et leurs connexions, ses catégories ;
- ses réponses à IOCTL_KS_PROPERTY (`Filter::property`) : une taille demandée par un tampon vide rend
  `STATUS_BUFFER_OVERFLOW` et la taille ; une liste (KSMULTIPLE_ITEM) se donne aussi en un ULONG, sa taille seule ;
  un tampon trop petit rend `STATUS_BUFFER_TOO_SMALL` ; ce que le filtre n'a pas, `STATUS_NOT_FOUND` ; un pin, un
  nœud ou un canal qui n'existe pas, `STATUS_INVALID_PARAMETER` ;
- le filtre de rendu d'un pilote de son (`ks::audio::render_filter`), dans la forme que `mmixer` lit sur un seul
  filtre (ci-dessous).

`mmixer` lit la topologie sur un seul filtre si aucun pin n'a de connexion physique. Il lui faut alors, en aval du
DAC, un pin de pont qui mène lui-même à un autre pin par des nœuds. Le filtre de Mino :

```text
pin 0 (flux, puits, KSCATEGORY_AUDIO) → DAC → pin 1 (pont « Wave », entrée, KSCATEGORY_AUDIO)
pin 1 → volume « Wave » → somme → volume « Master Volume » → sourdine « Master Mute » → pin 2 (« Speakers », sortie)
```

`mmixer` en tire une sortie `waveOut` (les formats du pin 0 : stéréo, 16 bits, 44,1 et 48 kHz pour l'instant, une
plage par fréquence, les seules que le flux sait jouer ; `mmixer` ne lit que la première) et un mixer : la destination
« Speakers » avec son volume et sa sourdine, une source « Wave » avec son volume (le pin 1, une entrée de catégorie
KSCATEGORY_AUDIO : la ligne de la sortie wave). Un pin 0 → DAC → volume → sourdine → pin 1, sans pin de pont, ferait
écrire `mmixer` hors de son tableau de pins (`TopologyPins[-1]`, `controls.c`).
Les volumes vont de −96 à 0 dB par demi-décibel (le support de base : un KSPROPERTY_STEPPING_LONG par canal),
deux canaux ; ils sont gardés, pas encore appliqués aux données.

Le pilote (`drivers/audio/hda`) est le périphérique `\Device\HdAudio0` (`io::Device::with_driver`). Io lui donne
la suite du nom à ouvrir (`io::device_file::Driver::create` : la chaîne de référence `\Wave` ouvre le filtre) et
ses contrôles (`DeviceControl::control`) ; NtCreateFile rend son handle, NtDeviceIoControlFile lui passe les
tampons copiés (`sys::device`, METHOD_NEITHER : la valeur d'un SET est le tampon de sortie). Comme
IopCompleteRequest, une erreur n'écrit rien ; un succès ou un avertissement écrit les données, le bloc d'état,
signale l'événement de l'appelant et celui du fichier, et met l'APC de fin en file. Les contrôles finissent tous
tout de suite.

Ce que le noyau écrit (`ntoskrnl::pnp`, volatil, refait à chaque démarrage) :
- `Enum\PCI\VEN_8086&DEV_2668&SUBSYS_…&REV_…\0&20` : `Class` = `MEDIA` (sans elle, `umpnpmgr` l'installerait par
  `newdev.dll`), `ClassGUID`, `HardwareID`, `DeviceDesc`, `Mfg`, `ConfigFlags` = 0 ;
- pour KSCATEGORY_AUDIO et KSCATEGORY_RENDER, `Control\DeviceClasses\{classe}\##?#<instance>#{classe}` et sa
  valeur `DeviceInstance`, sa sous-clé `#Wave` (`SymbolicLink`, `FriendlyName` « Mino HD Audio », que montre
  waveOutGetDevCaps ; `Device Parameters` ; `Control\Linked` = 1) ;
- le lien `\GLOBAL??\<instance>#{classe}` vers `\Device\HdAudio0`.

`tools/mkhive/mino.inf` donne à `winmm` son pilote : `Drivers32`, `wave` = `wdmaud.drv` (une seule valeur : le
même pilote sous `mixer` compterait chaque périphérique deux fois). `wdmaud.drv` va sur les disques de l'espace
utilisateur, avec ce qu'il importe (`ksuser.dll`) : la fermeture des imports de `xtask` (`userland::import_closure`)
suit aussi les `.drv`, qu'elle laissait de côté (`winmm` ne chargeait pas son pilote, faute de `ksuser.dll`). Les
mappeurs que nomment les ruches (`wavemapper` = `msacm32.drv`, `midimapper` = `midimap.dll`) et `beepmidi.dll`
ne sont pas sur le disque : `winmm` le dit (LoadLibraryExW, `c0000135`) et compte sans eux. Le mappeur de
`waveOut` (WAVE_MAPPER) viendra avec le premier son joué. `winmm` charge ses pilotes à DLL_PROCESS_ATTACH : tout
processus qui le charge charge donc `wdmaud.drv`, dont `mmixer` cherche les interfaces de son (sans carte, il n'en
trouve aucune ; `timer-resolution` le vérifie sans PlugPlay).

Le scénario `sound-devices` (`audio = hda` : QEMU a la carte, `tests/native/sound1.c` comme shell
d'Administrator) vérifie l'interface que rend SetupDiGetClassDevs, le filtre ouvert par son chemin et ses
propriétés, puis ce que `winmm` en montre : une sortie, un mixer, la destination « Speakers ».

Pas encore : le contrôleur lui-même (CORB et RIRB, le codec, le flux de sortie), les pins (KsCreatePin, un nom
relatif au handle du filtre rend `STATUS_OBJECT_NAME_INVALID`), les données (IOCTL_KS_WRITE_STREAM), les contrôles
qui attendent. *Fait depuis : [le troisième pas](#le-pilote-hd-audio-et-la-lecture-le-troisième-pas).*

## Le pilote HD Audio et la lecture (le troisième pas)

Le chemin d'un son de `waveOut`, tel que `wdmaud.drv`, `mmixer` et `mmebuddy` le font (lus comme spécification) :
1. waveOutOpen : KsCreatePin, un NtCreateFile relatif au handle du filtre, `GENERIC_WRITE`, sans option (un fichier
   asynchrone) ; son nom : `{146F1A80-4791-11D0-A5D6-28DB04C10000}\` puis KSPIN_CONNECT (64 octets) et
   KSDATAFORMAT_WAVEFORMATEX (88 : 64 et 18, arrondis à 8), en binaire, avec des zéros. Puis `KSPROPERTY_CONNECTION_STATE` à ACQUIRE, PAUSE,
   RUN (le flux tourne dès l'ouverture, et joue du silence).
2. waveOutWrite : le thread de son de `mmebuddy` coupe chaque tampon en écritures de 16 Kio au plus, dix en cours au
   plus (`IOCTL_KS_WRITE_STREAM`, un KSSTREAM_HEADER de 48 octets en tampon de sortie, un APC de fin sans
   événement). Il compte les octets joués par le `DataUsed` de l'en-tête quand l'APC arrive, et rend le tampon
   (WOM_DONE) quand toutes ses écritures sont finies. Une écriture qui échoue dans l'appel le fait tourner sans fin.
   La file d'une voix est bornée (4 Mio, 1 024 écritures, sinon `STATUS_INSUFFICIENT_RESOURCES`) : une voix arrêtée ne la
   vide pas, et un programme remplissait ainsi la mémoire du noyau.
3. waveOutGetPosition : `KSPROPERTY_AUDIO_POSITION` (KSAUDIO_POSITION, 16 octets ; `PlayOffset` en `TIME_BYTES`).
4. waveOutReset : `IOCTL_KS_RESET_STATE` (`KSRESET_BEGIN`), puis le thread attend, alertable, que toutes ses
   écritures soient finies, puis `KSRESET_END`.
5. waveOutClose : PAUSE, ACQUIRE, STOP, puis la fermeture du handle.

Ce que fait le noyau :
- **Le pin.** Io donne au fichier du filtre un nom ouvert relativement à son handle, ses octets tels quels
  (`DeviceControl::create`, `sys::device::open_relative`). Le filtre vérifie la demande comme
  KsValidateConnectRequest (`ks::Filter::connect` : le pin existe, c'est un puits de données, `PinToHandle` est nul,
  le format est dans ses plages, sinon `STATUS_NO_MATCH` ; une seule instance, sinon
  `STATUS_INSUFFICIENT_RESOURCES` ; huit depuis [le cinquième pas](#le-mélange-le-cinquième-pas)). Les structures sont dans `abi::ks` (`PinConnect`, `WaveFormat`,
  `KsStreamHeader`).
- **Le flux** (`hda::stream::Playback`). Les données d'une écriture sont copiées du processus pendant l'appel
  (`io::device_file::UserMemory`), mises en file, et la demande attend (`io::request::Io::Pending`). Le temps du flux
  se compte en octets lus par le DMA (la position de lecture, LPIB) ; les données vont dans l'anneau à la suite les
  unes des autres, 12 Kio devant la lecture après un trou ; ce que le DMA a lu redevient du silence. Une écriture
  finit quand son dernier octet est joué (`STATUS_SUCCESS`, 48), sans que l'en-tête soit réécrit. RUN lance le DMA ;
  PAUSE, ACQUIRE et STOP l'arrêtent en gardant la file et la position (ce qui était copié sans être joué revient en
  file). `KSRESET_BEGIN` et la fermeture finissent les écritures en file (`STATUS_CANCELLED`) ; NtCancelIoFile finit
  celles du thread qui l'appelle, les autres se jouent à leur suite. La remise à zéro remet aussi la position à 0,
  comme le dit waveOutReset (ReactOS ne le fait pas). Une écriture pendant la remise à zéro finit avec
  `STATUS_DEVICE_NOT_READY`.
- **La fin d'une E/S** est commune aux tubes et aux fichiers d'un pilote (`sys::io_call`, IopCompleteRequest) : le
  thread qui la finit écrit le bloc d'état dans le processus du demandeur, signale son événement et celui du fichier,
  et met son APC de fin en file. La fin du demandeur annule ses demandes (IoCancelThreadIo, `ps::thread_io`) : leur
  bloc d'état est écrit (`STATUS_CANCELLED`) et les deux événements signalés, sans APC de fin, comme IopCompleteRequest
  le fait pour un IRP qu'IoCancelThreadIo annule ; ses écritures du son en file finissent ainsi, ce qui n'en était
  pas joué rendu au silence (`hda::stream::Playback::cancel`).
- **Le contrôleur** (`hda::controller`) : remis à zéro (GCTL), ses anneaux de commandes (CORB et RIRB de 256
  entrées), tout par interrogation (INTCTL à 0). Le codec (`hda::codec`) : la première sortie trouvée en parcourant
  ses nœuds (un convertisseur et la broche qui le liste) ; au démarrage du flux, le format, le tag du flux,
  l'amplificateur à 0 dB, la broche en sortie. Une commande attend sa réponse un peu plus d'une seconde ; ce que le
  RIRB tient avant elle (la réponse tardive d'une commande expirée) est sauté. Le flux de sortie (`hda::output::HdaOutput`) : un anneau de 128 Kio
  (743 ms à 44,1 kHz en stéréo) en 32 descripteurs de 4 Kio (quatre de 32 Kio jusqu'au 2026-12-23 :
  [Un son sans trou](#un-son-sans-trou)), le tag 1.
- **La mise en route** (`ntoskrnl::sound`) : les registres par la projection directe de la barre 0, la maîtrise du
  bus (`hal::pci::enable_bus_master`), l'anneau et les anneaux de commandes pris à Mm sous 4 Gio. Le thread du son
  (priorité temps réel) fait avancer le flux toutes les 5 ms tant que le DMA tourne, et attend sinon.

Ce que demande le contrôleur de QEMU 11.1.0 (`intel-hda`, `hda-output` ; sources lues comme spécification, et
essais directs) :
- RINTCNT vaut 0 au départ : aucune commande n'est traitée. Et sans le bit d'interruption de RIRBCTL, le contrôleur
  s'arrête pour de bon après RINTCNT réponses : il n'efface le compte que quand le bit d'état de la réponse est
  effacé, et ne le met que si l'interruption est permise. Mino met RINTCNT à 1, RIRBCTL à DMA et interruption (sans
  interruption du processeur : INTCTL reste à 0), et efface l'état après chaque réponse.
- Le format du convertisseur ne se change que flux arrêté : changé pendant qu'il tourne, le DMA s'arrête pour de bon.
- Le tag du convertisseur doit être celui du descripteur de flux. La somme des descripteurs est la longueur de
  l'anneau (CBL) ; leur taille est libre (ce document disait 8 Kio au moins, à tort : `intel_hda_xfer` passe d'un
  descripteur à l'autre au milieu d'un transfert).
- QEMU lit l'anneau en temps réel, chaque milliseconde, environ 6 Kio dès le démarrage, sans attendre le système :
  des données en retard jouent ce qui est dans l'anneau.
- `sound.wav` : 44 100 Hz, stéréo, 16 bits ; il ne grandit que pendant qu'un flux tourne ; ses tailles d'en-tête
  restent à 0 ; il est vidé à chaque lancement de QEMU.

Le scénario `wave-out` (`tests/native/wave1.c` comme shell d'Administrator) joue 440 Hz pendant 1 s, 300 ms de
silence, puis 660 Hz pendant 500 ms, en tampons de 50 ms ; il vérifie que le dernier tampon revient quand le son
finit (au moins les trois quarts de sa durée après la première écriture : finies à l'acceptation, les écritures
reviendraient en quelques millisecondes ; à la copie dans l'anneau, vers 1,1 s), et la position en octets ; puis il écrit 2 s de silence et remet la sortie à zéro 300 ms plus
tard : le tampon revient aussitôt, la position est 0. `xtask` retrouve ensuite les deux tons dans `sound.wav`
(`sound = HZ MS` : fréquence à 2 % près, durée à 10 % près, dans l'ordre ; `xtask/src/wav.rs`). Depuis
[la conversion des formats](#les-formats-dune-voix), il joue aussi 880 Hz à 22 050 Hz et 550 Hz à 11 025 Hz en 8 bits
mono.

Pas encore : le mélange de plusieurs flux (un pin à la fois), les formats que le codec ne prend pas (8 bits, autres
fréquences : refusés à l'ouverture), le volume du mixer appliqué aux données, les registres projetés sans cache,
les interruptions du contrôleur. *DirectSound : [le quatrième pas](#directsound-le-quatrième-pas) ; le mélange :
[le cinquième](#le-mélange-le-cinquième-pas) ; les autres formats : [Les formats d'une voix](#les-formats-dune-voix).*

## DirectSound (le quatrième pas)

DirectSound n'a rien demandé de plus au noyau : le `dsound` de Wine joue par `waveOut` (voir
[plus haut](#dsound--une-émulation-sur-waveout)). Deux fichiers vont sur le disque :
- `dsound.dll`, par la fermeture des imports du programme de test (`tests/native/dsound.def`) ;
- `msacm32.drv`, le *wave mapper* (`Drivers32`, `wavemapper`, dans les ruches épinglées), chargé par son nom, et
  `msacm32.dll` par ses imports. `dsound` ouvre `waveOut` par lui (`WAVE_MAPPED`). Le format du tampon primaire,
  le périphérique le prend : le *mapper* ouvre alors la sortie 0 telle quelle (`WAVE_FORMAT_DIRECT`, rappel par
  fonction) et transmet, sans conversion ACM (`dll/win32/msacm32.drv/wavemap.c`, lu comme spécification). Le
  scénario ne dépend pas de lui : sans `msacm32.drv` (une mutation, en CI le 2026-12-13), `winmm` ouvre la sortie 0
  lui-même, et les deux tons sont là. Il sert aux formats que le pin refuse, que l'ACM convertit ; ce chemin n'est
  pas essayé.

Ce que le filtre voit (une trace temporaire des états du pin, le 2026-12-13) :
1. DirectSoundCreate : waveOutOpen (ACQUIRE, PAUSE, RUN), puis waveOutPause (PAUSE, ACQUIRE, STOP) : le tampon
   primaire démarre en pause.
2. SetFormat du tampon primaire, même au format par défaut : waveOutReset (`KSRESET_BEGIN`, `KSRESET_END`),
   waveOutClose, puis un nouveau pin, en pause.
3. Play d'un tampon secondaire : waveOutRestart (ACQUIRE, PAUSE, RUN), puis des écritures d'un fragment chacune
   (2 048 octets, 11,6 ms), dix en cours au plus. Chaque fragment rendu (WOM_DONE) avance la position de `dsound` ;
   sa minuterie de 10 ms mélange la suite.
4. Stop du dernier tampon : le mélangeur ne voit plus de tampon qui joue et appelle waveOutPause. Release :
   waveOutReset, waveOutClose.

Une notification de position (IDirectSoundNotify) est signalée quand `dsound` mélange l'octet, pas quand il est
joué : au plus une file de fragments plus tôt, environ 116 ms.

Le scénario `dsound` (`tests/native/dsound1.c` comme shell d'Administrator) fait comme un jeu : le format du tampon
primaire (44 100 Hz, 16 bits, stéréo), puis un tampon secondaire en boucle de deux moitiés de 250 ms, notifié à la
fin de chacune ; chaque notification remplit la moitié qui vient de jouer. Il joue 440 Hz pendant 1 s, 250 ms de
silence, puis 660 Hz pendant 500 ms. Il vérifie que les huit notifications viennent dans l'ordre et au rythme du
son (la dernière après les trois quarts de ses 2 s au moins), que le curseur de lecture avance, et que Stop arrête
le tampon. `xtask` retrouve les deux tons dans `sound.wav`. Une moitié remplie trop tard rejoue ce qu'elle tenait :
le ton de 440 Hz s'allonge de 250 ms (25 %), celui de 660 Hz de 250 ms aussi (50 %). Une moitié fait exception :
celle qui tenait le silence et reçoit la seconde partie du 660 Hz. Remplie en retard, elle joue d'abord du silence :
le ton de 660 Hz est coupé et perd ce que le retard a sauté. `sound-gap` joint ses deux parties, et seul le ton plus
court montre le retard, au-delà de 50 ms (10 % du ton). Sans `sound-gap`, un silence de plus de 30 ms aurait déjà
coupé le ton en deux.

**Un hôte chargé fait des trous.** Le noyau ne tient jamais plus de 116 ms de son : `dsound` garde dix fragments en
file (`ds_snd_queue_max`), et `mmebuddy` dix écritures en cours (`SOUND_KERNEL_BUFFER_COUNT`). Sur deux runs sur
AMD, le 2026-12-13 (l'hôte à 65 %, une autre session sous WHPX), un silence d'environ 220 ms a coupé le ton de
440 Hz en deux, tout le son joué après lui. Une trace l'a expliqué : l'horloge n'a pas interrompu pendant 232 à
300 ms, sept fois en 3 s, et un thread `THREAD_PRIORITY_TIME_CRITICAL` qui dort 1 ms était en retard d'autant, aux
mêmes instants. C'est donc tout le processeur virtuel qui s'arrête, pas un thread du système. Pendant ce temps, la
carte de QEMU lit l'anneau, qui se vide. Le scénario donne donc `sound-gap = 500` :
- deux parties d'un ton, séparées par 500 ms de silence au plus, comptent pour un ton, leurs durées ajoutées
  (`xtask::wav::join`) ;
- la fréquence, l'ordre et la durée totale restent vérifiés ;
- deux fréquences ne se joignent jamais.

Ces arrêts du processeur virtuel sont ceux qui font échouer l'auto-test du quantum de `smoke` sous un hôte chargé
(« 2 switches in 200 ms ») ; le diagnostic est une tâche à part. Un logiciel qui tient plus de son d'avance
(`waveOut` en tampons de 50 ms, scénario `wave-out`) ne les entend pas.

## Le mélange (le cinquième pas)

Deux programmes qui jouent en même temps doivent s'entendre tous les deux. Sous XP, c'est `kmixer` ; ici, le
pilote le fait, comme le permet l'ADR-030 (sa conséquence « plusieurs programmes qui jouent ensemble » : le filtre
offre plusieurs instances de son pin et les mélange). Aucune nouvelle ADR : le choix est dans cette section et dans
l'en-tête de `hda::stream`.

Ce que l'espace utilisateur épinglé demande (lu comme spécification, le 2026-12-22) :
- chaque waveOutOpen crée un pin (MMixerOpenWave, puis MMixerOpenWavePin : KsCreatePin sur le handle du filtre que
  le processus a ouvert à l'énumération) ; deux sorties ouvertes, d'un processus ou de deux, font deux instances du
  pin du flux ;
- `mmixer` ne lit pas `KSPROPERTY_PIN_CINSTANCES` et `wdmaud.drv` n'a pas de limite d'instances à lui : une
  instance refusée rend MMSYSERR_ERROR à waveOutOpen, sans autre format essayé ;
- après la création, `wdmaud.drv` met le pin à ACQUIRE, PAUSE puis RUN sans lire le résultat : un état refusé
  laisserait les écritures en attente pour toujours. Tout refus se fait donc à la création du pin.

Ce que fait le noyau :
- **Les instances.** Le pin du flux en a huit (`hda::STREAMS`, `ks::audio::render_filter`) ; la neuvième est
  refusée (`STATUS_INSUFFICIENT_RESOURCES`), et une instance fermée se rend.
- **Les voix** (`hda::stream::Playback`). Chaque pin ouvert est une voix, avec sa file d'écritures, son état KS, ses
  positions (`KSAUDIO_POSITION` : les octets de ses données, joués et acceptés) et sa remise à zéro. NtCancelIoFile
  sur un pin ne touche que les écritures de sa voix.
- **Le bus.** L'anneau joue en 16 bits stéréo, à la fréquence du premier pin ouvert (44,1 kHz si le convertisseur
  ne la joue pas), gardée tant qu'un pin reste ouvert : QEMU ne change le format du convertisseur que flux arrêté.
  Un pin d'un autre format est converti ([Les formats d'une voix](#les-formats-dune-voix)). Le DMA tourne tant
  qu'une voix est à RUN ; une seconde voix qui passe à RUN ne le relance pas (ce qui remettrait l'anneau à zéro).
- **La somme.** Chaque échantillon de l'anneau a sa somme en 32 bits, et l'anneau en reçoit la valeur tenue aux
  bornes de 16 bits (la saturation, pas un retour à l'autre bout). Une voix va dans l'anneau comme le flux seul y
  allait : à la suite de ce qu'elle a déjà copié, 12 Kio devant la lecture après un trou, jusqu'à un tour d'anneau
  devant elle. Quand une voix s'arrête (PAUSE, ACQUIRE, STOP), est remise à zéro, annulée ou fermée, sa part non
  encore jouée est retirée de la somme (ses données sont encore dans sa file) et l'anneau réécrit : les autres voix
  restent aux mêmes instants, échantillon pour échantillon. Une saturation se défait donc aussi.
- **Les trames.** Une écriture qui finit au milieu d'une trame est complétée de silence, et ses positions comptent
  ces octets : l'écriture suivante commence sur une trame, et les canaux restent à leur place.

Le volume du mixer s'applique à la somme depuis [le septième pas](#un-vrai-pc-le-septième-pas).

### Les formats d'une voix

*Ghost Recon* met le tampon primaire de DirectSound à 22 050 Hz. Le `dsound` de Wine rouvre alors la sortie à cette
fréquence, que le pin refusait : SetFormat rendait E_FAIL, le moteur du son du jeu écrivait « Could not create
Primary Buffer », et le jeu restait muet (vu sous VirtualBox le 2026-12-23). Sous XP, `kmixer` convertit ; ici, le
pilote le fait aussi (`hda::stream`) :
- le filtre donne une seule plage pour le rendu : 4 000 à 96 000 Hz, 8 ou 16 bits, mono ou stéréo ;
- les données d'une voix restent dans leur format jusqu'au mélange, et ses positions comptent leurs octets ;
- la trame `n` de la voix sur le bus se tire, par interpolation linéaire, des deux trames de la source autour de
  `n * fréquence / fréquence du bus`. Elle ne dépend que de `n` et des données : le découpage en écritures ne
  s'entend pas, et retirer une voix de la somme la rend exactement ;
- une voix à la fréquence du bus passe telle quelle.

La capture ne convertit rien : ses plages restent à 44,1 et 48 kHz, 16 bits.

Pas encore : un filtre avant de baisser une fréquence (les aigus d'une voix à 96 kHz se replient).

Les tests unitaires comparent chaque fréquence à un calcul en virgule flottante, le découpage des écritures, le 8
bits, la pause et l'annulation. Le scénario `wave-out` retrouve dans `sound.wav` un ton à 22 050 Hz et un à 11 025 Hz
en 8 bits mono ; `dsound` met d'abord le tampon primaire à 22 050 Hz, comme le jeu.

### Un son sans trou

Une fois les formats convertis, *Ghost Recon* avait du son sous VirtualBox, mais haché, et plus encore quand on
bougeait la souris : 107 silences en 19 s dans ce que jouait la carte (le 2026-12-23, VirtualBox 7 sur Hyper-V, un
processeur). `dsound` n'a que 116 ms de son en file. Quatre causes, chacune mesurée puis corrigée :

| Cause | Correction |
|---|---|
| VirtualBox lit la moitié d'un descripteur de 32 Kio d'un coup (93 ms). Il reste alors 4 Kio devant la lecture, et le pilote prenait moins de 6 Kio pour un trou : la suite repartait 12 Kio plus loin, après 46 ms de silence. | Une voix continue tant qu'il reste 1 Kio devant la lecture (`hda::stream`, `MARGIN`). |
| Une lecture de 93 ms prend presque toute la file de `dsound`. | L'anneau a 32 descripteurs de 4 Kio (23 ms). |
| Le thread du son de `mmebuddy` a la priorité normale : les threads de calcul du jeu le faisaient attendre. | La fin d'une E/S du son relève le thread qu'elle réveille de 8 (`IO_SOUND_INCREMENT`), comme un pilote du son de NT (IoCompleteRequest, PriorityBoost). |
| Lire la position dans le registre du contrôleur (LPIB) sort de la machine virtuelle : jusqu'à 14 ms par lecture, un tiers du processeur pour le son. | La position se lit en mémoire, où le contrôleur l'écrit (le *DMA position buffer* de la norme HD Audio, DPLBASE et DPUBASE) ; dans le registre seulement quand cette place vaut 0. |

Après les quatre : aucun silence au menu, la souris immobile ou en mouvement, avec un réglage de VirtualBox en plus
(`VBoxInternal/TM/TimerMillies` à 1). Le ralentissement du son pendant une mission a une autre cause, l'horloge à
1 000 Hz de ce noyau. Elle n'interrompt plus que quand il le faut
([`m8-timers.md`](m8-timers.md#lhorloge-à-la-demande-2026-12-23)) : une mission rejouée le 2026-12-23 a un son normal, la
carte à 100 % de sa vitesse.

Les tests unitaires de `hda` jouent la file de `dsound` devant un contrôleur qui lit 16 Kio d'un coup, et vérifient
que la position ne lit aucun registre. Le scénario `sound-busy` (`tests/native/sndbusy1.c`) joue 25 tampons de 20 ms
un à un, à côté de 16 threads qui calculent : sans le supplément de priorité, chaque tampon attendrait leur tour.

### Le scénario `sound-mix`

Le scénario `sound-mix` (`tests/native/mix1.c` comme shell d'Administrator) lance un second processus de lui-même.
Le premier (le fond) ouvre la sortie 0 en stéréo et met en file 440 Hz pendant 3 s ; le second (la voix) l'ouvre en
mono et, prévenu quand le fond a tout mis en file, met 660 Hz pendant 1 s puis 770 Hz pendant 2 s, plus fort : la
somme dépasse les 16 bits. Quand 200 ms du 770 Hz sont jouées (sa position), la voix remet sa sortie à zéro : ses
tampons reviennent aussitôt, sa position est 0 ; puis elle la ferme, pendant que le fond joue encore. Le fond
vérifie que ses tampons reviennent quand son son finit et sa propre position (529 200 octets), que l'autre flux n'a
pas changée. `xtask` retrouve ensuite les trois voix dans `sound.wav` (`voice = HZ MS`, ou `HZ MIN-MAX` pour une voix
dont la fin dépend du run ; `xtask::wav::voices`) :
- une fenêtre de 10 ms tient une voix quand l'amplitude de sa fréquence, sur 30 ms autour d'elle (une DFT à cette
  fréquence, fenêtre de Hann), dépasse 2 000 et celle des fréquences à 66,7 Hz de part et d'autre (les premiers zéros
  de la fenêtre de Hann) : un son plus fort coupé dans ces 30 ms (une remise à zéro) s'étale autour de sa fréquence,
  en montant vers elle, et ce flanc n'est pas une voix ; les fenêtres proches font sa suite, qui doit être une seule ;
- sa fréquence est le pic de cette amplitude à 5 % près de l'attendue, sur 200 ms au milieu de sa suite (2 % de
  tolérance, comme `sound`) ;
- les voix après la première doivent jouer pendant elle ;
- aucun saut de plus de la moitié de l'étendue entre deux échantillons voisins : les voix sont des sinus, et une
  somme qui fait le tour au lieu de saturer saute de près de 65 536.

Pourquoi un pic : un run de la CI (le 2026-12-22, Intel, une PR qui ne touchait pas au son) a vu le 660 Hz revenir
10 ms, de 1 290 à 1 300 ms : la fenêtre de la remise à zéro (la voix s'est remise à zéro à 106 490 octets, 207 ms dans
son 770 Hz, 1 287 ms dans le fichier). Le détecteur ne demandait alors qu'une amplitude au-dessus de 2 000. Le 770 Hz
coupé dans la fenêtre s'étale, en montant vers 770 Hz, et passait 2 000 à 660 Hz : un son juste, synthétisé (la somme
saturée, la voix coupée comme le fait le retrait), en donne autant à 216 coupures sur 1 323, de 200 à 230 ms dans le
770 Hz. Depuis, une voix doit être un pic (la règle plus haut). Le son de ce run n'était pas gardé ; la place de la
fenêtre, à la remise à zéro, l'écarte d'un morceau d'anneau rejoué, qui n'aurait pas de raison de tomber là. Une
reprise de 10 ms du 660 Hz, à la remise à zéro ou 100 ms après, reste une seconde suite (`xtask::wav`, test
`a_replay_after_a_voice_reset_is_found`). La CI garde maintenant `sound.wav` avec les journaux. Ce que la règle
coûte : une voix qui joue avec une plus forte à 110 Hz d'elle (dans le lobe principal de l'autre, à 66,7 Hz) ne
compte qu'au-dessus de 30 % environ de celle-ci ; dans `sound-mix`, 660 et 770 Hz se suivent.

Le 440 Hz doit donc tenir 3 s d'un seul tenant (à 10 % près), malgré la voix qui le rejoint, sature avec lui, se
remet à zéro et se ferme ; le 660 Hz dure 1 s ; le 770 Hz, de 100 à 800 ms (la remise à zéro vient quand la voix voit
ses 200 ms jouées, plus tard sous un hôte chargé, mais bien avant ses 2 s). Les fréquences évitent les multiples de
220 Hz que la saturation de 440 et 660 Hz produit. Une somme qui écrase au lieu d'ajouter coupe le 440 Hz ; un retrait
faux d'une voix laisse son reste ou abîme l'autre : les tests unitaires de `hda::stream` (une mutation de chaque, en
local le 2026-12-22 : 9 et 7 tests échouent) le vérifient échantillon par échantillon, le scénario de bout en bout.

## La capture (le sixième pas)

`waveIn` : un programme enregistre ce qu'entend la carte. Cette section dit d'abord ce que l'espace utilisateur
épinglé demande et ce que QEMU peut donner, puis ce que fait le noyau et ce que la CI en vérifie.

### Ce que l'espace utilisateur épinglé demande

Lu comme spécification le 2026-12-22 (`wdmaud.drv`, `mmixer`, `mmebuddy`) :
- **Le périphérique.** `wdmaud.drv` n'énumère que les interfaces KSCATEGORY_AUDIO. `mmixer` fait une entrée
  (`waveIn`) de tout filtre dont la topologie a un nœud KSNODETYPE_ADC (MMixerSetupFilter), comme il fait une sortie
  d'un nœud DAC. Un même filtre peut avoir les deux : le mixer est alors commun, avec une destination de plus.
  - Le pin en aval de l'ADC est le flux de capture : waveInOpen y fait KsCreatePin, avec GENERIC_READ. Ses plages
    donnent les formats de la capture (MMixerCheckFormat).
  - L'unique pin en amont de l'ADC est un pont, qui doit lui-même venir de nœuds : depuis lui, en remontant, les
    nœuds jusqu'au premier qui somme (KSNODETYPE_SUM ou MUX, ou un nœud à plusieurs entrées) sont les contrôles de
    la destination, ce dernier compris ; les pins en amont de ce nœud sont ses sources (MMixerHandleTopologyFilter,
    MMixerCountMixerControls). La destination prend le nom du pin du flux. C'est la forme du rendu, à l'envers.
- **L'ouverture.** Contrairement à `waveOut`, waveInOpen ne change pas l'état du pin : il reste à STOP.
- **Les tampons.** waveInAddBuffer donne les WAVEHDR au thread de `mmebuddy`, qui en fait des lectures
  IOCTL_KS_READ_STREAM tout de suite, avant waveInStart. Le tampon de sortie de chaque lecture est un
  KSSTREAM_HEADER : `Data` et `FrameExtent` donnés, `DataUsed` à 0. Les lectures attendent donc que le pin tourne.
- **La fin d'une lecture.** L'APC de fin (CommitWaveBufferApc) passe à `mmebuddy` le `DataUsed` de l'en-tête, que le
  noyau écrit dans le processus, et ignore le statut. `mmebuddy` ne rend un WAVEHDR que quand ses lectures font sa
  longueur entière (CompleteIO). Une lecture ne finit donc que pleine, sauf à la remise à zéro.
- **Les états.** waveInStart met le pin à ACQUIRE, PAUSE puis RUN ; waveInStop à PAUSE, ACQUIRE puis STOP ; la
  fermeture aussi, avant le handle fermé.
- **La remise à zéro.** waveInReset (StopStreamingInSoundThread) demande KSRESET_BEGIN, puis attend, par des
  SleepEx alertables de 10 ms, que toutes ses lectures soient revenues. Il rend ensuite chaque WAVEHDR avec ce qu'il
  a reçu (`dwBytesRecorded`), puis demande KSRESET_END. KSRESET_BEGIN doit donc finir toute lecture en attente, avec
  ce qu'elle a déjà reçu dans `DataUsed`.
- **La position.** Le `mmebuddy` épinglé ne sert pas waveInGetPosition : WIDM_GETPOS n'est pas dans son
  répartiteur, qui rend MMSYSERR_NOTSUPPORTED (WODM_GETPOS l'est, pour la sortie). Le pin répond quand même à
  KSPROPERTY_AUDIO_POSITION : `PlayOffset`, les octets captés.

### Ce que QEMU peut donner en entrée

Lu dans les sources de QEMU le 2026-12-22 (branche principale : `audio/wavaudio.c`, `audio/noaudio.c`,
`hw/audio/hda-codec.c`, `hw/audio/intel-hda.c`) :
- **Le pilote `wav` n'a pas d'entrée** (`max_voices_in = 0`). Le convertisseur d'entrée d'un codec ne peut ouvrir sa
  voix (« Can not open `adc' »). Son flux d'entrée ne reçoit alors rien : la minuterie de QEMU ne transfère que ce
  que la voix a lu, le DMA n'avance pas et la position (LPIB) reste à 0. `audio = hda` ne peut donc pas capter.
- **Le pilote `none` a des entrées.** Sa lecture rend du silence (des zéros), au rythme du flux, mesuré sur
  l'horloge virtuelle.
- **Aucun pilote ne lit un fichier ou un ton en entrée.** `dbus` et `spice` ne prennent l'entrée que d'un client.
- **Le codec.** `hda-duplex` a une sortie et une entrée ligne, `hda-micro` un haut-parleur et un micro. Plusieurs
  codecs peuvent aller sur un même contrôleur, chacun avec son `audiodev` et son adresse (`cad`). Les flux d'entrée
  sont les premiers descripteurs du contrôleur (quatre sur l'ICH6), avant ceux de sortie.

D'où la clé `audio = hda-duplex` : `-audiodev none` et le codec `hda-duplex` sur le même `intel-hda`. Sa sortie ne
va nulle part : `sound` et `voice` demandent `audio = hda`.

### Ce que fait le noyau

- **Le codec.** `hda::codec::find_input` cherche, après la sortie, un convertisseur d'entrée (ADC) et le pin dont il
  prend le son : le premier pin d'entrée de sa liste de connexions (choisi par le sélecteur si la liste en a
  plusieurs), ou le premier pin d'entrée pour un convertisseur sans liste. `configure_input` les allume, donne au
  convertisseur le format et l'étiquette du flux, met son amplificateur d'entrée à 0 dB sans sourdine (QEMU le met
  au gain 0 au démarrage), choisit le pin et met celui-ci en entrée. Avec `hda-duplex` : le convertisseur 4 et le
  pin 5, que le journal donne au démarrage (`[boot] sound: codec 0 input: converter 4, pin 5`).
- **Le contrôleur.** Les flux d'entrée sont les premiers descripteurs (`hda::controller::Direction::Input`) ; le
  premier reçoit un anneau de 128 Kio en 32 descripteurs (`hda::device`), comme la sortie, et l'étiquette 2. Le
  contrôleur est commun aux deux flux (`hda::device::bring_up` : un verrou pour les deux).
- **Le filtre.** Avec une entrée, le filtre devient celui de `ks::audio::duplex_filter` : le rendu inchangé, puis
  le pin 3 « Capture » (le flux, une instance), le pin 4 « Line In » (le pont, KSNODETYPE_LINE_CONNECTOR) et le
  nœud 5, l'ADC (`Line In → ADC → Capture`). L'interface est aussi inscrite sous KSCATEGORY_CAPTURE.
- **Le mixer.** Sur un seul filtre, `mmixer` ne fait pas de lignes de source pour l'enregistrement : la destination
  « Capture » n'a ni contrôle ni source (MMixerCountMixerControls échoue, faute de nœud en amont du pont, et le dit
  dans le journal de `wdmaud.drv`), et « Line In » devient une destination de plus, vide
  (MMixerHandleAlternativeMixers). L'entrée (`waveIn`) n'en dépend pas. Pas encore : un MUX et des sources
  d'enregistrement.
- **Le pin de capture** (`hda::capture`, `hda::CapturePinFile`). KsCreatePin sur le pin 3 l'ouvre ; seuls les
  formats de ses plages sont pris (16 bits, mono ou stéréo, 44,1 ou 48 kHz : le convertisseur produit le format du
  pin, sans conversion), un pin à la fois. IOCTL_KS_READ_STREAM met une lecture en file, quel que soit l'état :
  son KSSTREAM_HEADER est vérifié (taille, `FrameExtent` d'au plus 1 Mio, `Data` dans l'espace utilisateur). Le
  thread du son, toutes les 5 ms tant que le DMA tourne, donne aux lectures ce que le DMA a écrit depuis son
  passage précédent, par trames entières (jusqu'à LPIB). Les lectures en sont des tranches qui se suivent : une
  lecture dont la longueur n'est pas faite de trames entières finit au milieu d'une trame, que la suivante continue.
  Elle n'est pas refusée : `mmebuddy` refait une lecture refusée à chaque passage et ne rend jamais son WAVEHDR. Une lecture pleine finit : ses données vont à son adresse
  `Data`, dans le processus du demandeur, et l'en-tête avec son `DataUsed` dans le tampon de sortie. Pour cela, Io
  a appris à écrire une fin à une autre adresse que le tampon de sortie (`io::request::Completed::writes`, copiées
  par `sys::io_call`). La file garde 1 024 lectures au plus (`STATUS_INSUFFICIENT_RESOURCES` ensuite) : un pin arrêté
  n'en finit aucune, et un programme remplissait ainsi la mémoire du noyau.
- **Les états.** Seul RUN fait tourner le DMA, depuis le début de l'anneau, rempli de 0xA5. PAUSE, ACQUIRE et STOP
  l'arrêtent et gardent les lectures. KSRESET_BEGIN finit les lectures avec ce qu'elles ont (`STATUS_CANCELLED`,
  leur `DataUsed` écrit), oublie ce que l'anneau tient encore et remet la position à 0. NtCancelIoFile, la fin du
  thread demandeur et la fermeture du pin finissent les siennes de même.

Le scénario `wave-in` (`tests/native/wavein1.c` comme shell d'Administrator, `audio = hda-duplex`) vérifie une
entrée et ses capacités, un mixer à deux destinations au moins, des tampons donnés avant waveInStart qui attendent
(300 ms), dix tampons de 100 ms qui reviennent pleins et à zéro, pas avant les trois quarts de leur durée, puis
waveInReset 500 ms après trois tampons d'une seconde : le premier revient en partie rempli, par trames entières, les
suivants vides, en moins de 1,5 s. Les tests unitaires de `hda::capture` (un anneau factice, numéroté) vérifient le
reste : l'ordre et le contenu des octets, le tour de l'anneau, la pause, la remise à zéro, l'annulation d'un thread,
la fermeture, les formats refusés, les trames entières.

### Ce que la CI peut vérifier

Pas le contenu du son capté : QEMU ne donne que du silence. Elle vérifie le reste :
- **Le rythme.** Dix tampons de 100 ms ne reviennent pas avant les trois quarts de leur durée (le noyau ne rend
  pas un tampon avant que le DMA l'ait rempli), ni plus de 10 s après elle (un hôte chargé ralentit le processeur
  virtuel). Des tampons donnés avant waveInStart ne reviennent pas tant que le pin est arrêté.
- **Les tailles.** Chaque tampon revient plein (`dwBytesRecorded` égal à sa longueur). La position, que
  `mmebuddy` ne demande pas, est vérifiée par les tests unitaires.
- **La copie.** L'anneau est rempli de 0xA5 avant que le flux tourne (`hda::device::UNWRITTEN`), chaque tampon
  de 0x55 avant d'être donné : il revient avec ses octets à zéro sur toute sa longueur, donc écrits par le DMA puis
  copiés. Le contenu d'un son qui ne serait pas du silence est vérifié par les tests unitaires du pilote, avec un
  anneau factice.
- **La fin des tampons.** waveInReset pendant la capture rend le tampon en cours avec une partie de sa longueur,
  en trames entières, et les suivants vides, en moins de 1,5 s ; waveInStop et waveInClose réussissent. Le journal
  donne la part de la lecture coupée par la remise à zéro (les lectures de `mmebuddy` font 16 Kio), sans la
  vérifier : elle n'est nulle que par hasard.

## Un vrai PC (le septième pas)

Sur le Dell du mainteneur (Inspiron 15 3530, 2027-01-02), aucun son. Mino n'avait pas de pilote pour sa carte : il ne cherchait que
les deux modèles de QEMU, par leurs numéros, et refusait des registres au-dessus de 4 Gio, où un portable d'aujourd'hui met les
siens. Le codec d'un PC est aussi bien plus touffu que celui d'une machine virtuelle.

| Où | Quoi |
|---|---|
| `hda::Controller::probe` | tout contrôleur de classe 04, sous-classe 03 |
| `ntoskrnl::sound` | les registres projetés sans cache, où qu'ils soient (`mm::io_space`) ; la carte sortie de veille, ses transferts tenus de regarder les caches (`hal::pci::wake`, `keep_dma_in_caches`) |
| `hda::controller` | les délais de la spécification : le lien reste en remise à zéro 100 µs, les codecs ont 1 ms pour s'annoncer |
| `hda::output` | la recherche des sorties : chaque broche, ce que le micrologiciel dit qui y est branché, et le chemin depuis un convertisseur, à travers les mélangeurs et les sélecteurs |
| `hda::device` | les écouteurs s'ils sont branchés quand un son commence, le haut-parleur sinon |
| `ks::audio::gains` | le volume et la sourdine du mixer, appliqués à la somme des voix, y compris à ce qui attend dans l'anneau |

Le long du chemin, chaque amplificateur passe à 0 dB, et ce qu'un mélangeur entend d'autre (le micro) est coupé. Les broches
numériques (HDMI, S/PDIF) sont laissées. Un codec qui ne répond pas, celui d'un écran éteint par exemple, n'empêche pas les
autres.

Au démarrage, le journal nomme les broches de chaque codec et la sortie choisie :

```text
[boot] sound: codec 0 10ec:0236, pin 20 speaker (90170110), pin 33 headphones (0321101f)
[boot] sound: codec 0 output: converter 2, pin 20, speaker
```

**Vérifié** : les scénarios de son, et les tests hôte d'un codec de portable écrit à la main (`hda::output::tests`), avec un
mélangeur, un sélecteur, une broche vide, une broche numérique et un jack.

**Pas vérifié** : une vraie carte. Certains codecs demandent des réglages propres à leur fabricant, que rien ici ne fait.

**Pas encore** : passer du haut-parleur aux écouteurs pendant qu'un son joue ; le son par HDMI ; le micro d'un portable, qui
passe souvent par un autre processeur que le codec.

## QEMU

QEMU 11.1.0 (celui de l'hôte, le 2026-12-12) offre :
- les contrôleurs HDA `intel-hda` (ICH6) et `ich9-intel-hda` ;
- les codecs `hda-output` (sortie ligne), `hda-duplex` (sortie et entrée ligne) et `hda-micro` (haut-parleur et
  micro), dont l'option `mixer` (par défaut `on`) émule les amplificateurs du codec ;
- `AC97` et `sb16`, plus anciens.

`-audiodev wav,id=snd0,path=FICHIER` écrit le son produit dans un fichier WAV : 44 100 Hz, 16 bits, stéréo par
défaut (vérifié : l'en-tête écrit par `-device intel-hda -device hda-duplex,audiodev=snd0`). Avec `hda-duplex`,
QEMU prévient qu'il ne peut ouvrir l'entrée (« Can not open `adc' (no host audio driver) ») : un scénario prendra
`hda-output`. *La capture prend `hda-duplex` sur `-audiodev none`, dont l'entrée s'ouvre :
[le sixième pas](#la-capture-le-sixième-pas).*
