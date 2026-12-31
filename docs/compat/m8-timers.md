# Les timers d'une milliseconde (M8) — timeBeginPeriod(1)

Le jalon M8 ([05 — Feuille de route](../05-feuille-de-route.md#m8--multimédia-et-jeux)) demande des timers de haute
résolution : un jeu qui appelle timeBeginPeriod(1) attend ensuite qu'un Sleep(1), une attente d'une milliseconde et
une minuterie multimédia d'une milliseconde durent à peu près une milliseconde
([`ghost-recon.md`](ghost-recon.md#ce-que-le-jeu-attend-du-système)). La décision est l'[ADR-028](../03-decisions.md#adr-028--horloge--une-résolution-dune-milliseconde-une-interruption-seulement-quand-il-le-faut-le-quantum-compté-en-ticks-de-10-ms).

Du 2026-12-09 au 2026-12-23, l'horloge interrompait toutes les millisecondes : les sections datées d'avant le
décrivent. Depuis, elle n'interrompt que quand il le faut
([l'horloge à la demande](#lhorloge-à-la-demande-2026-12-23)).

## Le `winmm` de ReactOS n'appelle pas le noyau (2026-12-09)

Le `winmm.dll` de ReactOS 0.4.16 est celui de Wine (base `7BA70000`). Ce qui suit vient de son désassemblage
(`objdump`) :
- **timeBeginPeriod** (RVA `0x10863`) : pour une période de 5 ms ou moins, il pose une variable globale (la
  fréquence du compteur de performance par milliseconde). Au-delà d'une milliseconde, il journalise aussi un
  avertissement de Wine. Il rend 0, ou `TIMERR_NOCANDO` (`0x61`) hors des bornes. Il ne fait aucun appel système.
- **timeEndPeriod** (`0x1092E`) remet la variable à zéro.
- **timeGetTime** (`0x109BF`) rend GetTickCount tant que la variable est nulle, et le compteur de performance
  converti en millisecondes sinon.
- **timeSetEvent** (`0x105BB`) confie la minuterie à un thread de `winmm`, qui attend la suivante par
  WaitForSingleObject, puis rappelle aussi celles qu'il a manquées.

Dans tout l'espace utilisateur épinglé, seuls `ntdll` et le noyau contiennent « SetTimerResolution ». La résolution
d'une attente ne dépend donc que de l'horloge du noyau.

## La sonde : `timer-resolution`

`tests/native/timeres1.c` (MinGW, vrais `kernel32` et `winmm`, liés par `tests/native/winmm.def`) remplace
`winlogon.exe` (scénario `timer-resolution`, AMD et Intel). Il mesure par le compteur de performance :
1. NtQueryTimerResolution, qui doit rendre une résolution courante d'une milliseconde au plus, puis
   NtSetTimerResolution d'une milliseconde, qui doit la rendre ; le retrait de la demande du processus réussit une
   fois, puis rend `STATUS_TIMER_RESOLUTION_NOT_SET` ;
2. timeBeginPeriod(1), qui doit réussir ;
3. Sleep(1), 200 fois : la moyenne doit rester sous 3 ms ;
4. une attente d'une milliseconde sur un événement jamais signalé, 200 fois : de même ;
5. une minuterie multimédia périodique d'une milliseconde pendant une seconde : au moins 500 rappels, et au plus 25
   écarts de plus de 5 ms entre deux rappels. Le nombre de rappels seul ne suffit pas : à 10 ms, le thread de
   `winmm` rattrape ses rappels manqués par salves, et il en vient quand même un millier ;
6. les pas de GetTickCount, seulement imprimés.

## Mesures

Sous TCG, sauf la dernière colonne (WHPX, CPU par défaut). Les durées sont des moyennes, avec le plus court et le
plus long, sur 200 tours.

| | horloge à 10 ms (`main`) | 1 ms, AMD | 1 ms, Intel | 1 ms, WHPX |
|---|---|---|---|---|
| Résolution courante | 100 000 (10 ms) | 10 000 (1 ms) | 10 000 | 10 000 |
| Sleep(1) | 10 148 µs (3 165 à 17 508) | 1 834 µs (420 à 6 888) | 1 856 µs (869 à 15 753) | 1 456 µs (994 à 11 041) |
| Attente d'une milliseconde | 10 252 µs (6 906 à 31 704) | 1 768 µs (858 à 9 022) | 1 833 µs (825 à 6 750) | 1 663 µs (999 à 10 205) |
| Minuterie d'une ms : rappels en 1 s | 1 000 | 1 005 | 1 001 | 1 001 |
| Écarts de plus de 5 ms | 95 | 2 | 8 | 9 |
| Plus long écart | 27 568 µs | 5 949 µs | 39 930 µs | 33 244 µs |
| Pas de GetTickCount | 8 à 13 ms | 1 à 14 ms | 1 à 2 ms | 1 ms |

La colonne « 10 ms » réunit deux runs : la minuterie vient du run où le noyau prétendait être à une milliseconde
(la troisième mutation ci-dessous). En moyenne, un Sleep(1) ou une attente d'une milliseconde dure d'une à deux
périodes de l'horloge (1,5 à 1,9 ms à 1 ms, 10,1 et 10,3 ms à 10 ms) : le timer n'expire qu'à une interruption. Les
extrêmes en sortent, dans les deux sens :
- l'échéance se compte depuis le temps de la dernière interruption (`ke::timer::ki_insert_timer`), en retard sur
  l'heure de moins d'une période, et la sonde mesure au compteur de performance : une attente peut finir avant
  une période (420 µs à 1 ms, 3,2 ms à 10 ms) ;
- des interruptions en retard la prolongent : jusqu'à 3,2 périodes à 10 ms (31,7 ms), et 16 à 1 ms (15,8 ms sur
  Intel, sous TCG).

## Les mutations

Chacune est faite à la main, puis retirée ; aucune n'est commitée.
- **L'horloge à 10 ms** (`CLOCK_INTERVAL_MS = 10`) : la sonde échoue sur « NtQueryTimerResolution does not give a
  current resolution of 1 ms », sur AMD et Intel.
- **L'horloge à 10 ms, alors que NtQueryTimerResolution et NtSetTimerResolution disent 1 ms** : « Sleep(1) takes
  10387 us on average », « FAIL the clock is not at 1 ms ».
- **La même, avec Sleep(1) et l'attente non fatals** : 1 000 rappels et 95 écarts de plus de 5 ms, « FAIL the
  multimedia timer of 1 ms does not run every millisecond ».
- **Le quantum compté par interruption** (`ke::clock::ki_clock_interrupt` impute un tick à chaque interruption) :
  `smoke` échoue, avec 62 commutations en 200 ms entre deux threads de calcul de même priorité (`quantum_self_test`),
  une toutes les 3,2 ms. Le quantum valait deux interruptions, 2 ms si elles arrivaient à l'heure ; sous TCG, elles
  arrivent en retard ou fusionnées (les pas de GetTickCount plus haut), ce qui l'allonge sans doute. Sans la mutation,
  il y en a 10, sur AMD et Intel.
- **Le retrait de NtSetTimerResolution qui laisse la demande posée**, puis **la pose qui n'est pas retenue**
  (`sys::time`) : les deux retraits rendent 0 et 0, puis `c0000245` et `c0000245`, et la sonde échoue sur
  « NtSetTimerResolution does not withdraw the process's request once », sur AMD et Intel.

## Les auto-tests qui attendent des périodes

`tpr_self_test` attend que l'horloge interrompe à DISPATCH_LEVEL, et `clock_self_test` que l'interruption gardée à
HIGH_LEVEL arrive à la baisse de l'IRQL ; tous deux comptaient leur attente en périodes de l'horloge (depuis le
2026-12-23, en millisecondes du TSC : [vbox.md](vbox.md) et [l'horloge à la
demande](#lhorloge-à-la-demande-2026-12-23)). À 1 ms, trois périodes ne duraient plus que 3 ms : sur un hôte chargé,
`minmax` s'est arrêté sur Intel (« no clock interrupt at DISPATCH_LEVEL », 2026-12-10). Leurs fenêtres gardent donc la
durée qu'elles avaient à 10 ms, 30 et 100 ms (`kernel/ntoskrnl/src/main.rs`).

## Le scénario `timers` mesure depuis SetTimer

`tests/native/timer1.c` voulait trois WM_TIMER d'une minuterie de 100 ms à 90 ms au moins l'un de l'autre, lus
par GetTickCount quand chacun sort de la file. Or une minuterie de USER repart de son expiration
(`win32k::timer`), pas de la sortie de son message : un WM_TIMER pris en retard rapproche le suivant. À 10 ms,
GetTickCount avançait par pas de 10 ms et il fallait un retard de 10 à 20 ms pour tomber sous 90 ; à 1 ms, un
peu plus de 10 suffit. Le scénario a échoué une fois sur Intel, sur un hôte chargé par trois sessions
(2026-12-11) ; huit runs ensuite passent, quatre sur `main` et quatre avec l'horloge à 1 ms.

Le test veut donc le troisième WM_TIMER 290 ms au moins après SetTimer. Il vient 300 ms au plus tôt quels que soient
les retards, et GetTickCount le voit ainsi, quel que soit son pas : la sonde la lit avant SetTimer, et win32k compte
ses échéances du temps d'interruption (`win32k::timer`), dont GetTickCount est la part en millisecondes, écrite à la
même interruption (`hal::timer::write_times`). Les 290 ms ne gardent qu'une marge. Il écrit aussi les trois instants.
Au premier run qui suit, sur Intel, ils sont de 118, 205 et 305 ms : les deux premiers à 87 ms, ce que l'ancien
contrôle refusait. Une minuterie qui repart avec la moitié de son délai (mutation dans `Timers::expire`) le fait
échouer : 113, 155 et 205 ms.

## Ce que coûte une interruption par milliseconde

C'est une mesure temporaire, jamais commitée. Dans un même run, NtSetTimerResolution reprogrammait la période (1 ms,
puis 10 ms) et la sonde chronométrait une boucle de calcul (un générateur congruentiel), en alternant les deux,
toujours 1 ms d'abord.
- Avec WHPX (huit tours, 400 millions d'itérations) : 516 ms en moyenne à 1 ms, 508 ms à 10 ms. L'écart est
  dans le bruit (462 à 561 ms d'un tour à l'autre).
- Sous TCG, la boucle allait plus vite à 1 ms : de 1,62 à 1,74 s contre 1,82 à 1,95 s sur trois tours, et à 1 ms
  plus vite dans cinq tours courts sur six. Ce n'est pas expliqué ; l'ordre des mesures, jamais inversé, peut y
  être pour quelque chose.

Sur une application, sous TCG : `app-gimp` six fois le 2026-12-10, sur secteur, en alternant le noyau de `main`
(horloge à 10 ms) et celui de l'horloge à 1 ms. Temps de l'installeur, de la boîte à outils et du parcours
Script-Fu, en secondes :

| Run | Horloge | Installeur | Boîte à outils | Parcours |
|---|---|---|---|---|
| 1 | 10 ms | 234 | 428 | 75 |
| 2 | 1 ms | 333 | 526 | 129 |
| 3 | 1 ms | 316 | 575 | 132 |
| 4 | 10 ms | 367 | 587 | 141 |
| 5 | 1 ms | 363 | 590 | 221 |
| 6 | 10 ms | 368 | 535 | 122 |

Le premier run, sur un hôte resté au repos, va plus vite que tous les autres. Ensuite, avec deux ou trois runs
par horloge, aucun écart ne sort de la variation d'un run à l'autre, mais ces runs ne mesurent pas non plus un
écart de 20 % :
- la boîte à outils prend de 526 à 590 s à 1 ms, de 535 à 587 s à 10 ms ;
- le parcours prend de 129 à 221 s à 1 ms, de 122 à 141 s à 10 ms. Sa moyenne est 22 % plus haute à 1 ms, à cause
  d'un seul run (221 s) ; les médianes sont de 132 et 131,5 s ;
- l'installeur va plus vite à 1 ms : de 316 à 363 s, contre 367 et 368 s.

La veille, un run à 1 ms passé sur batterie en cours de route n'avait pas eu sa boîte à outils en 900 s.

Ce que coûte au processeur de l'hôte une machine virtuelle au repos n'a pas été mesuré.

## Un blocage vu une fois

Le 2026-12-10, pendant la suite des scénarios, `minesweeper` s'est figé au démarrage sur Intel, sur un hôte chargé
à plus de 80 % par d'autres travaux. Le relevé des threads (NMI) montre le thread idle courant, dans
l'interruption DISPATCH au retour de l'interruption d'horloge, alors que trois threads sont prêts : deux de
`csrss` (priorité 13) et le programme de test (8). Les cinq échantillons de `hang.txt` sont dans l'interruption
d'horloge ou l'ordonnanceur, jamais à `hlt`, et l'un est dans `schedule` : l'ordonnanceur semble ne trouver aucun
thread dans ses files. Il y a 3 316 commutations en tout.

Seize runs de `minesweeper` ensuite (huit par noyau, en alternant `main` et l'horloge à 1 ms, sur AMD et Intel)
passent tous. On ne sait pas si l'horloge à 1 ms y est pour quelque chose : elle multiplie par dix les
interruptions, et avec elles les occasions d'une course. Le diagnostic reste à faire (passation).

## Un échec de `persistence` en CI

Le 2026-12-11, dans la CI de la PR 239 (le run `push` de `0a58ac3`), `persistence` a échoué au premier démarrage :
« [m4] persistence: failed: first boot: 0xc0000185 » (STATUS_IO_DEVICE_ERROR), en écrivant `C:\PERSIST` sur le
disque ATA ou en le vidant. Le run `pull_request` du même commit est passé, comme les deux runs de `17e9852` : trois
sur quatre pour la branche. Sur 316 runs de ce job depuis le 2026-11-24, c'est le seul échec à l'exécution (les trois
du 2026-11-25 sont des erreurs de compilation). Ici, six runs à 1 ms passent, et deux à 10 ms.

Le pilote borne chaque attente du disque à dix millions de lectures de l'état (`hal::ata::SPINS`). Mesuré ici sous
TCG, par une trace temporaire : un million de lectures prend de 117 à 119 ms à 1 ms, de 90 à 123 ms à 10 ms, et
l'attente la plus longue de `persistence` (le vidage, sans doute) en fait de 72 000 à 139 000, aux deux périodes.
L'horloge à 1 ms ne raccourcit donc pas cette borne, qui laisse ici au moins 72 fois la plus longue attente. Mais Io
jetait l'erreur du disque (`io::disk` : `map_err(|_| FatError::Io)`) : le journal ne disait ni la commande ni s'il
s'agissait d'un délai dépassé ou d'une erreur signalée par le disque.

Io met maintenant chaque commande qui échoue au journal, sur le chemin d'erreur seul (`io::disk::AtaDisk`) : la
commande, le LBA, le nombre de secteurs et la variante d'`AtaError` avec l'état et le registre d'erreur, pour les
16 premières erreurs du démarrage (`io::disk::REPORTED_ERRORS`). Un run de `persistence` dont la première écriture
rendait un délai dépassé (une injection temporaire, jamais commitée) donne :

```
[WARN] io: ATA secondary master: WRITE SECTORS at LBA 1108, 1 sector: timeout (status 0xD0)
[ERROR] [m4] persistence: failed: first boot: 0xc0000185
```

Une erreur signalée par le disque se lit « device error (status 0x51, error 0x04) », un vidage « FLUSH CACHE: … ».
La borne `SPINS` ne change pas. Le diagnostic reste à faire, au prochain échec (passation).

### Le second échec : un vidage plus long que la borne (2026-12-13)

Dans la CI de la PR 264 (le run de `31f4d208`, job 151073884131, un commit qui ne touche pas Io), `registry-persistence`
a échoué au premier démarrage, et le journal dit cette fois la commande :

```
[WARN] io: ATA secondary master: FLUSH CACHE: timeout (status 0xC0)
[ERROR] [m4] persistence: failed: first boot: the SYSTEM hive: 0xc0000185
```

L'état 0xC0 (BSY et DRDY) : le disque vidait encore son cache. QEMU vide l'image du disque par un `fsync` de l'hôte.
Ici, la plus longue attente de `persistence` faisait de 72 000 à 139 000 lectures de l'état, de 8 à 17 ms ; sur le
runner chargé, le vidage en a dépassé dix millions. Cette borne visait 10 s sur une machine réelle, où une lecture d'un
port prend une microseconde ; sous TCG une lecture en prend 0,12, et la borne tombait à 1,2 s. Le premier échec, celui
de la PR 239, ne disait pas sa commande : c'était sans doute le même vidage.

**Ce qui change.** `hal::ata` borne ses attentes par le temps, au compteur de performance : le TSC, qui avance à tout
IRQL, interruptions masquées comprises.

- Chaque attente a 10 s (`READY_TIMEOUT_MS`), ce que visait l'ancienne borne.
- La fin de FLUSH CACHE a 30 s (`FLUSH_TIMEOUT_MS`). La commande « peut prendre plus de 30 secondes », dit l'`atapi`
  de ReactOS 0.4.16 (AtaReqScsiSynchronizeCache) ; `uniata` attend 3 s celle de l'arrêt (30 000 fois 100 µs).
- Sans le TSC, le compteur est le temps d'interruption, figé quand les interruptions sont masquées. Une attente cesse
  donc aussi après dix millions de lectures sans que le compteur avance (`FROZEN_CLOCK_READS`).

Le disque est servi sous le verrou de son canal, à DISPATCH_LEVEL : un vidage lent y tient le processeur, 30 s au
plus, au lieu d'échouer au bout de 1,2 s avec STATUS_IO_DEVICE_ERROR, une ruche non vidée.

Les tests hôte de `hal::ata` (`poll_not_busy`, avec un disque et un compteur factices) :

- `a_flush_busy_for_more_than_ten_million_reads_ends_once_the_drive_is_ready` : un disque occupé quinze millions de
  lectures, 1,8 s à 0,12 µs la lecture, finit prêt. L'ancienne borne de dix millions de lectures, remise par une
  mutation, le fait échouer.
- `a_drive_busy_past_the_limit_times_out_by_time` : un disque qui reste occupé est abandonné une fois le temps passé,
  quel que soit le nombre de lectures.
- `a_frozen_clock_does_not_make_the_wait_endless` : le compteur figé, l'attente cesse quand même.

## La calibration sous un hôte chargé (2026-12-13)

**Avant.** `hal::timer::init` programmait le canal 2 du PIT pour 10 ms en un coup et sondait le port 0x61 jusqu'à
la fin du compte. Le timer de l'APIC comptait depuis avant la programmation du PIT, et le TSC était lu après elle,
puis après le sondage : les deux rythmes venaient de cette fenêtre. Sous TCG, le PIT, l'APIC et le TSC suivent tous
l'heure de l'hôte. Si l'hôte arrête le processeur de la machine au moment où le compte s'épuise, le processeur voit
la fin en retard : la fenêtre s'allonge, et les deux rythmes sortent trop hauts.

Six `smoke` sur AMD, trois au repos, puis trois pendant que 16 processus Python tournent sur les 12 cœurs de l'hôte.
Les vraies valeurs sont 62 500 ticks par milliseconde pour l'APIC (le 1 GHz de QEMU divisé par 16) et 2,6112 GHz
pour le TSC (celui de l'hôte) :

| Calibration | Au repos : APIC (ticks/ms), TSC (GHz) | Sous charge : APIC, TSC |
|---|---|---|
| Sur 10 ms de PIT (`main`) | 90 636 et 3,7349 ; 64 649 et 2,6748 ; 63 466 et 2,6223 | 64 971 et 2,6064 ; 87 927 et 3,6537 ; 102 487 et 4,2479 |
| Par lectures des trois horloges | 62 500 et 2,6112 ; 62 513 et 2,6115 ; 62 499 et 2,6112 | 62 499 et 2,6112 ; 62 502 et 2,6112 ; 62 501 et 2,6112 |

Un TSC mesuré 63 % trop vite fait avancer GetTickCount, le temps système et les attentes 39 % trop lentement
(ADR-026). Un rythme de l'APIC 64 % trop haut fait durer chaque période de l'horloge 1,64 ms au lieu d'une. Au
repos aussi, une calibration sur trois est fausse de 43 % : l'hôte est un portable où tournent d'autres sessions.

**Maintenant** (`hal::timer::calibrate`) :
- Une lecture des trois horloges : le TSC, le compte du canal 2 verrouillé (commande 0x80), le compte courant de
  l'APIC, puis le TSC encore. La différence des deux TSC est sa largeur : l'hôte a arrêté le processeur pendant
  une lecture large.
- Une fenêtre : le canal 2 compte en mode 0 depuis 0xFFFF. À chaque bout, la plus étroite de cinq lectures ; le
  dernier bout vient quand le PIT a compté 29 829 ticks (25 ms). Les rythmes de l'APIC et du TSC viennent des seules
  lectures, rapportées aux ticks du PIT entre elles. Un arrêt entre deux lectures ne coûte donc rien : chaque
  horloge a compté le même temps.
- Si le compte s'est épuisé en route (la sortie du canal 2, bit 5 du port 0x61, est haute), le PIT a pu boucler,
  et la fenêtre recommence. Il faut un arrêt de plus de 30 ms pendant la fenêtre ; sous charge, une calibration en
  a recommencé quatre (« 3 PIT windows of 25 ms in 7 »). Elle recommence aussi si le dernier compte n'est pas sous
  le premier : un 8254 charge son compte à l'impulsion d'horloge qui suit l'écriture, et se lit comme avant
  jusque-là. QEMU charge le compte tout de suite.
- Trois fenêtres mesurées, et la médiane de chaque rythme. Le journal donne l'écart des fenêtres : au plus
  0,05 % pour l'APIC, 0,03 % pour le TSC, sous TCG.
- Sans PIT qui compte (un PIT dont l'horloge est coupée), les rythmes du cristal de CPUID 0x15, comme avant ; on
  abandonne après une seconde de TSC si CPUID la donne, sinon après 3 millions de lectures.

Avec WHPX, chaque lecture du PIT et de l'APIC sort vers l'hôte. L'APIC compte à 12 500 ticks par milliseconde
(200 MHz divisés par 16), et deux démarrages le calibrent à 12 502 et 12 498. Une fenêtre sur trois s'écartait de
0,7 % pour l'APIC et de 0,3 % pour le TSC, et la médiane l'écarte.

**Le scénario `clock-rtc`** (feature `test-clock-rtc`, `clock_rtc_test` de `kernel/ntoskrnl/src/main.rs`) attend
deux débuts de seconde du RTC à 5 s l'un de l'autre (`hal::rtc::next_second`). Chacun est vu entre deux lectures du
compteur de performance, à 3 ms près ; une seconde vue plus largement laisse attendre la suivante. Le temps du
compteur doit être celui du RTC à 0,1 % près, plus l'incertitude des deux débuts (`hal::rtc::drift_ppm`). Le RTC de
QEMU suit l'horloge de l'hôte et ne doit rien à la calibration. Le temps d'interruption suit le compteur, et avec
lui GetTickCount et le temps système (ADR-026).
- Sous TCG : −32 ppm sur AMD, 0 sur Intel, avec des débuts vus à 0,25 ou 0,6 ms près ; avec WHPX, −72 et −13 ppm.
- La mutation qui donne au TSC un rythme 0,4 % trop haut (l'erreur de `main` au repos) le fait échouer à
  −3 997 ppm. Les six anciennes calibrations auraient donné de −385 000 à +1 900 ppm.
- Les tests hôte de `hal::timer` refont le calcul avec des horloges simulées : un arrêt d'1 ms quand le compte
  s'épuise ne change pas les rythmes, alors que l'ancienne fenêtre les sortait 10 % trop hauts. De même pour la
  lecture la plus étroite et les médianes, qui écartent une fenêtre fausse.

Sous la même charge, deux autres auto-tests de `smoke` échouaient parfois, avant comme après :
`tpr_self_test` (« no clock interrupt at DISPATCH_LEVEL », sur `main`) et `quantum_self_test` (« 2 switches in
200 ms »). Un run a aussi dépassé les 120 s du scénario (sur `main`). Ce ne sont pas des erreurs de la calibration :
voir la section suivante.

## Les auto-tests de l'horloge sous un hôte chargé (2026-12-13)

**Mesuré.** `smoke` sous TCG, sur AMD, pendant que 16 processus Python calculent sur les 12 cœurs de l'hôte. Une
trace temporaire (jamais commitée) :
- compte les interruptions d'horloge, celles qui finissent un tick de 10 ms, et le plus grand pas du temps
  d'interruption en une seule ;
- lit le bit du vecteur de l'horloge dans l'IRR de l'APIC ;
- date au TSC les 30 périodes de `tpr_self_test`.

Douze runs. Dans les six derniers, les assertions de `tpr_self_test` et la borne basse de `quantum_self_test` ne
font que journaliser.
- Sept runs ont échoué à `tpr_self_test`, ou l'auraient fait. Pendant les 30 périodes à HIGH_LEVEL, le TSC a compté
  de 29,6 à 38 ms, mais l'interruption n'était pas en attente quand l'IRQL est retombé : « pending clock interrupt
  not delivered on IRQL drop ».
- Dans deux de ces runs, aucune interruption n'est venue non plus pendant les 30 périodes à DISPATCH_LEVEL (29,8
  et 30,4 ms de TSC) : c'est l'échec vu sur `main`. Elle est venue 27 et 70 ms plus tard.
- Dans quatre runs, `quantum_self_test` a vu de 2 à 83 interruptions en plus de 200 ms, au lieu de 200 environ, et
  des pas de 76 à 113 ms : une interruption finissait alors jusqu'à 11 ticks. L'un a fait « 2 switches in 209 ms »
  sur 2 interruptions : l'échec vu. Les cinq autres runs : 10 commutations, de 18 à 20 interruptions qui finissent un
  tick, des pas de 2,6 à 17 ms.

**La cause.** Sous TCG, le compte du timer de l'APIC suit l'horloge de l'hôte : le processeur le voit se recharger
chaque milliseconde. Mais QEMU lève l'interruption quand ses minuteries tournent, dans un autre thread que celui du
processeur. Un hôte chargé laisse ce thread attendre :
- le TSC compte, donc le processeur virtuel tourne ;
- l'interruption n'est levée que toutes les 30 à 110 ms.

Le processeur virtuel peut aussi attendre, lui. Le même jour, la session du son a mesuré sous `dsound` (TCG,
l'hôte chargé par un autre QEMU) des absences de 232 à 300 ms entre deux interruptions. Un thread
`THREAD_PRIORITY_TIME_CRITICAL` en `Sleep(1)` était en retard d'autant, aux mêmes ticks. Pendant ce temps, le DMA
de l'HDA, que mènent les minuteries de QEMU, continuait de lire. Dans les deux cas, une seule interruption finit
d'un coup tous les ticks de l'absence. Les auto-tests décrits plus bas tiennent dans les deux cas : un
processeur arrêté ne voit passer aucune période de l'APIC, et l'interruption qui suit l'absence ne compte
qu'une fois.

Les deux auto-tests prenaient ce retard pour une erreur du noyau :
- `tpr_self_test` attendait 30 périodes du compte et regardait si l'interruption était venue. Un TPR qui masque
  l'horloge à DISPATCH_LEVEL lui ressemble.
- `quantum_self_test` comptait les commutations sur 200 ms d'horloge. Le quantum est de deux ticks de 10 ms tirés
  du temps d'interruption (ADR-028). Une interruption levée 100 ms après la précédente finit dix ticks, que Ke
  impute au thread courant : une fin de quantum, une commutation, là où le temps en permettait cinq.

Ke fait ce que décide l'ADR-028, et ne change pas. Imputer moins à une interruption tardive (un tick au plus, comme
XP impute un décrément par interruption) ne donnerait pas plus de commutations : une interruption en donne une au
plus.

**Maintenant.** Les auto-tests jugent sur ce que l'APIC et les interruptions ont fait, pas sur le temps seul.
- `hal::timer::clock_interrupt_pending` lit le bit de l'horloge dans l'IRR. `hal::timer::watch_clock_interrupt`
  surveille l'interruption jusqu'à ce que le processeur la prenne (`Taken`), ou qu'elle soit restée en attente
  sur le nombre de périodes demandé (`Masked`). Seules comptent les périodes où l'APIC la tient. Sans elle pendant
  5 000 périodes, la surveillance abandonne (`NotRaised`).
- `tpr_self_test` : à DISPATCH_LEVEL, l'interruption est prise ; à HIGH_LEVEL, elle reste en attente 30 périodes,
  puis elle est prise quand l'IRQL retombe. `clock_self_test` attend de même qu'elle soit en attente avant de
  baisser l'IRQL.
- `hal::timer::tick_interrupts` compte les interruptions qui ont fini au moins un tick, celles après lesquelles Ke
  impute le quantum. `ke::sched::spinning_quantum_ends(charged, ticks)` donne les fins de quantum de deux threads
  de même priorité qui calculent : au moins une toutes les deux de ces interruptions (chacune impute au moins un
  des deux ticks), au plus une tous les deux ticks, plus une.
- `quantum_self_test` calcule jusqu'à 20 de ces interruptions, pendant 200 ms au moins et 2 s au plus. Il juge les
  commutations sur elles : la borne basse moins 2 (des interruptions imputées à un autre thread), la haute plus 20
  (dix réveils d'autres threads). **Cette règle était fausse** : elle a arrêté le système deux fois le 2026-12-30, voir
  [plusieurs interruptions pour une seule imputation](#plusieurs-interruptions-pour-une-seule-imputation-du-quantum-m9-le-2026-12-30).
- Tests hôte :
  - `a_clock_interrupt_raised_late_is_still_watched` (`hal::timer`) : une interruption levée 38 périodes en retard
    est prise, ou en attente 30 périodes si elle est masquée. La mutation qui compte toutes les périodes, comme
    avant, le fait échouer.
  - `the_quantum_ends_follow_the_interrupts_that_charged_it` (`ke::sched`) rejoue « 2 switches in 200 ms » : 20
    ticks en quatre interruptions (1, 9, 1, 9). L'ancien jugement (4 à 40) le rejette, la borne l'accepte. Le
    quantum imputé à chaque interruption d'une milliseconde (100 commutations) reste rejeté.
  - `the_quantum_end_bounds_hold_for_any_charges` : les bornes tiennent pour toutes les suites de 6 interruptions
    qui finissent de 1 à 4 ticks, quel que soit le quantum entamé.

**Vérifié** (`cargo xtask test --boot --scenario smoke`, sous TCG) :
- Au repos, AMD réussit deux runs sur deux et Intel un sur deux. L'autre run Intel s'est arrêté sur un STOP
  0x1E de Lpc, sans rapport : « replied once », la course de NtReplyPort que corrige la PR 251.
  `quantum_self_test` y voit 10 commutations sur 20 interruptions imputées, en 200 à 202 ms. La CI fait tourner
  `smoke` sur les deux CPU.
- Sous 16 processus de calcul, AMD réussit six runs sur six et Intel cinq sur six. Refait seul sous la même
  charge, sur le code final, le run Intel réussit en 44,5 s. Aucun auto-test de l'horloge n'a échoué.
  `quantum_self_test` voit de 10 à 16 commutations sur 14 à 22 interruptions imputées, en 202 ms à 2,6 s.
- Le run le plus affamé a vu 14 interruptions en 2 647 ms, soit une toutes les 190 ms en moyenne, et une
  commutation par interruption. Sur 200 ms, l'ancien test n'en aurait compté qu'une ou deux.
- Le run Intel qui échoue dépasse en phase 1 les 120 s de `smoke`. QEMU n'a eu que 24 % d'un cœur (28 s de
  processeur en 117 s), alors qu'un run lui en demande de 40 à 50 s. Ses auto-tests de l'horloge passent.
- La durée des runs chargés suit la part d'un cœur que l'hôte laisse à QEMU, de 57 à 111 %, pas une attente du
  noyau. Le run AMD de 113 s n'en a eu que 57 %.

Le temps limite reste de 120 s. Quand l'hôte affame QEMU, ce temps ne dit rien du noyau. L'allonger cacherait
un noyau lent sur tous les autres hôtes.

## L'horloge à la demande (2026-12-23)

**Mesuré.** *Ghost Recon* sous VirtualBox à travers Hyper-V, un processeur, le thread des minuteries de la machine
virtuelle à 1 ms :

| Noyau | Interruptions livrées par seconde, en jeu | Retard de l'horloge virtuelle | Vitesse de la carte HD Audio |
|---|---|---|---|
| 1 000 interruptions par seconde (`main`) | 780 | 28 s en 97 s | 78 % |
| 100 interruptions par seconde (`CLOCK_INTERVAL_MS = 10`) | (pas relevé) | moins de 0,6 s | 97 à 101 % |

À 10 ms, le son est juste, mais Sleep(1) dure de nouveau 10 ms.

**Ce qui change.** Le minuteur de l'APIC ne compte plus qu'une fois (*one-shot*), et chaque interruption arme la
suivante. Le choix est un module sans matériel, `hal::clock` :
- la cible est le prochain tick de 10 ms, ou la première échéance de la roue de Ke avant lui ;
- deux cibles sont à une milliseconde l'une de l'autre au moins, comptée de cible à cible ;
- une interruption venue avant sa cible (l'APIC en avance sur le TSC) arme la même de nouveau.

La roue garde pour chaque emplacement sa première échéance, lue sans verrou (`TimerTable::next_due`), au lieu d'un bit
« occupé ». L'ISR ne demande le DPC d'expiration que si une échéance est atteinte.

**La course entre l'insertion et l'armement.** Un processeur écrit l'échéance de son timer, puis lit la cible. L'horloge
écrit sa cible, puis relit les échéances (`NextInterrupt::choose`). L'un des deux voit toujours l'autre.

**Les échéances.** Une attente partait de la dernière interruption, donc jusqu'à une période trop tôt : 420 µs pour un
Sleep(1), dans la table plus haut. Elle part maintenant de l'heure du TSC (`hal::timer::precise_time`), comme les
minuteries de USER, l'attente du thread d'entrée brute et la borne des messages envoyés.

**Mesures** (CI, sous TCG ; pour `timer-resolution`, un run sur AMD et un sur Intel) :

| | avant (les tables plus haut, un autre hôte) | à la demande |
|---|---|---|
| Interruptions au repos, un processeur | 1 000 par seconde demandées | 31 en 300 ms |
| Interruptions au repos, par processeur, à quatre | 1 000 par seconde demandées | 30 à 33 en 300 ms |
| Sleep(1), moyenne | 1 834 et 1 856 µs | 1 162 et 1 170 µs |
| Sleep(1), le plus court et le plus long | 420 à 15 753 µs | 1 033 à 2 376 µs |
| Attente d'une milliseconde, moyenne | 1 768 et 1 833 µs | 1 156 et 1 170 µs |
| Minuterie d'une ms : rappels en 1 s | 1 005 et 1 001 | 1 001 et 1 002 |
| Écarts de plus de 5 ms | 2 et 8 | 0 |
| Pas de GetTickCount | 1 à 14 ms | 1 à 10 ms |

Les hôtes diffèrent : seul le compte des interruptions se compare sans réserve.

**Le jeu rejoué sous VirtualBox** (2026-12-23, à travers Hyper-V, un processeur, le noyau `0b806015`).

Dans la machine virtuelle du mainteneur, avec sa fenêtre et le vrai son, une mission (`m01_caves`, cinq minutes
environ), un relevé de 15 s toutes les 30 s :

| | 1 000 par seconde | à la demande |
|---|---|---|
| Interruptions livrées par seconde | 780 | 542 à 668 |
| Retard de l'horloge virtuelle | 0,2 s de plus par seconde | 0,0 s, stable |
| Vitesse de la carte HD Audio | 78 % | 100 % (±1) |
| Ce qu'entend le mainteneur | un son ralenti | un son normal |

Ce sont les onze relevés du jeu en marche. Deux autres ne disent rien de la vitesse : pendant le démarrage (26 %, pas
encore de son) et après une pause de la machine virtuelle (14 %, le flux repartait). Le retard y est de 0,0 s aussi.

Sur une copie du disque, sans fenêtre et avec le pilote audio « null », une autre mission, quatre runs :

| | 1 000 par seconde (4 runs) | à la demande (4 runs) |
|---|---|---|
| Interruptions livrées par seconde, en jeu | 947 à 1 071, 765 dans le relevé ralenti | 231 à 413 |
| Retard de l'horloge virtuelle | 0,3 à 5,4 s | 0,0 s dans les 13 relevés |
| Vitesse de la carte | 94 à 106 %, 77 % dans le relevé ralenti | 100 à 109 % |
| Attente d'une milliseconde de `smoke`, médiane | (pas relevé) | 1,41 à 1,61 ms |
| Timer périodique d'une milliseconde de `smoke` | (pas relevé) | 0,98 à 1,07 ms |

Les vitesses y sont justes à 10 % près quand le PC est chargé.

Ce que ces mesures ne disent pas :
- une mission et une session, c'est peu. Sans fenêtre, le ralenti n'est apparu qu'une fois à 1 000 interruptions par
  seconde (le PC chargé), et `main` (`c7949c21`), sous la même charge, ne l'a pas montré ;
- le noyau à 78 % lisait le disque en PIO, celui-ci le lit par DMA. Le noyau à 100 interruptions par seconde de la
  première table, lui, était aussi en PIO : c'est lui qui désigne l'horloge.

**Avec WHPX** (2026-12-24 ; Quake, `quake-timedemo`, QEMU tenu sur les cœurs de performance de l'hôte, un run par
noyau ; [le détail](m8-smp.md#étape-9--quake-avec-les-threads-gui-libres)). `main` 0ad08986 avec le code de la
PR 305, comparé au même noyau sans elle, avec les mêmes traces et les mêmes compteurs temporaires :

| | 1 000 par seconde (p5-1d, p5-4d) | à la demande (305-1, 305-4) |
|---|---|---|
| Interruptions d'horloge par seconde pendant la démo, un processeur | 1 000, par conception (pas compté) | 105 |
| Les mêmes, par processeur, à quatre | 1 000, par conception (pas compté) | 93 à 96 |
| IPI de l'horloge, sur tout le run à quatre processeurs | — | 19 |
| Images par seconde, un processeur | 6,54 | 6,41 (−2 %) |
| Images par seconde, quatre processeurs | 4,96 | 5,26 (+6 %) |

Deux runs identiques de Quake diffèrent de 20 à 30 % : les écarts de débit sont dans ce bruit, et rien n'en est
conclu.

**Les auto-tests** (`ntoskrnl::clock_check`) :
- *au repos* : le thread de démarrage attend 300 ms ; chaque processeur doit prendre au plus 250 interruptions par
  seconde (`smoke`, et `smp-boot` sur les quatre) ;
- *les attentes d'une milliseconde* : 21, qui commencent de 0 à 3 ms après une interruption. Une attente trop courte
  arrête le système. Une médiane de plus de 5 ms est une ligne d'erreur, que les scénarios interdisent. `smp-boot`
  les mesure aussi sur le dernier processeur, dont les timers passent par l'IPI ;
- *un timer périodique d'une milliseconde*, réarmé par le DPC d'expiration ;
- `quantum_self_test` tourne pendant qu'un tel timer interrompt toutes les millisecondes : 20 des 200 interruptions
  imputent le quantum.

`tpr_self_test` et `clock_self_test` comptent maintenant des millisecondes du TSC (`watch_clock_interrupt`) : un
minuteur *one-shot* reste à zéro après son interruption, il n'a plus de période à compter.

**Les défauts plantés** (en CI, sur une branche effacée depuis ; aucun n'est resté sans être vu) :

| Le défaut | Ce qui le voit |
|---|---|
| L'horloge arme chaque milliseconde | `smoke` : 301 interruptions en 300 ms au repos |
| Les autres processeurs aussi | `smp-boot` : jusqu'à 290 interruptions en 300 ms au repos |
| Les timers ignorés, le tick seul | `smoke` : une attente d'une milliseconde en dure 9,0 ; `timer-resolution` : « the clock is not at 1 ms » |
| Un timer inséré ne réarme pas | `smoke` : 8,1 ms |
| Pas d'IPI depuis un autre processeur | `smp-boot` : 8,1 ms sur le processeur 3 |
| L'échéance comptée depuis la dernière interruption | `smoke` : une attente d'une milliseconde finie après 0 µs |
| Le DPC d'expiration ne réarme pas | `smoke` : le timer périodique d'une milliseconde expire toutes les 10 ms |
| Un tick imputé à chaque interruption | `smoke` : 100 commutations en 200 ms, 8 à 31 attendues |

Dix-huit autres, dans `hal::clock`, `ke::timer` et `hal::timer`, font chacun échouer au moins un test hôte, et chaque
nouveau test hôte échoue sur au moins un d'eux. La simulation de `ke::timer` rejoue l'horloge sur la roue en temps
virtuel : le repos, une boucle de Sleep(1), sept dormeurs désaccordés (jamais plus de 1 001 interruptions en une
seconde), un timer périodique sans dérive.

## Attendre jusqu'à une heure (M9, le 2026-12-30)

Le délai d'un service est négatif quand il part de maintenant, positif quand c'est une heure système (en 100 ns depuis
1601, ce que rend NtQuerySystemTime). Une attente jusqu'à une heure ne finissait jamais. Le défaut a été vu en lisant le
code, pas dans un programme : `kernel32` ne donne que des délais relatifs, il faut appeler `ntdll`.

**La cause.** Ke compte en temps d'interruption, depuis le démarrage. Il recevait l'heure du programme telle quelle, et
l'aurait atteinte après quatre siècles de marche.

**Le correctif.** Le service convertit l'heure en lisant le délai (`ke::timer::interrupt_due_time`) : il lui retire l'heure
du démarrage. À l'intérieur de Ke, une échéance absolue reste un temps d'interruption : Ke peut relancer, avec l'échéance
qu'il a déjà, une attente qu'un APC noyau a interrompue. Convertie plus bas, cette échéance le serait deux fois.

| Service | Où le délai est lu |
|---|---|
| NtDelayExecution, NtWaitForSingleObject, NtWaitForMultipleObjects | `sys::wait` |
| NtRemoveIoCompletion, NtWaitForKeyedEvent, NtReleaseKeyedEvent, NtReplyWaitReceivePortEx | `sys::wait::capture_timeout` |
| FSCTL_PIPE_WAIT (WaitNamedPipe) | `sys::pipe` |

Deux délais restent tels quels. Celui par défaut d'un tube (NtCreateNamedPipeFile) n'est admis que relatif. Celui de
`select` (AFD), positif, vaut « sans fin » : `msafd` n'en donne pas d'autre que le plus grand.

**Vérifié.** Trois tests unitaires de `ke::timer`, et le scénario `absolute-timeout` (`tests/native/abstime1.c`). Sept
services y attendent, quatorze attentes en même temps : jusqu'à une heure à venir, 200 ms plus tard, et jusqu'à une heure
passée, qui doit rendre la main tout de suite. NtReleaseKeyedEvent n'y est pas ; il lit son délai par le même code que
NtWaitForKeyedEvent. Sur le noyau d'avant, aucune des quatorze attentes n'est finie après 3 s. Sur le noyau corrigé, les
quatorze finissent, 10 ms au plus après leur heure (QEMU sous TCG).

## Plusieurs interruptions pour une seule imputation du quantum (M9, le 2026-12-30)

**Vu.** Deux démarrages arrêtés par `quantum_self_test` (STOP 0x1E) dans VirtualBox, à un processeur, pendant que le PC
compilait trois noyaux et faisait tourner deux machines virtuelles : « 8 switches in 268 ms », 9 à 34 attendues, et « 8
switches in 244 ms (24 ticks, 22 clock interrupts charged the quantum, 9 to 33 expected) ».

**Mesuré.** Une trace temporaire (jamais commitée) note, pendant 60 passages de l'auto-test par démarrage :
- chaque interruption d'horloge qui finit un tick, avec l'IRQL et l'adresse qu'elle interrompt ;
- chaque passage de `schedule()`, avec le thread courant, les interruptions et les ticks qu'il impute, et le quantum avant
  et après.

Rien n'échappe à la trace : dans les 60 passages, la somme des interruptions et celle des commutations sont celles que compte
le noyau.

| Dans VirtualBox, le PC à 100 % | Premier démarrage | Second |
|---|---|---|
| Passages de l'auto-test | 60 | 60 |
| Que l'ancienne règle aurait arrêtés | 14 | 0 |
| Interruptions imputées à un autre thread | 0 | 1 |
| Interruptions imputées avec une autre, dans le même passage | 563 | 211 |
| Passages de `schedule()` qui imputent au moins un tick aux deux threads | 779 | 1 040 |

**La cause.** Ce n'est pas un autre thread qui prend le processeur. Plusieurs interruptions viennent avant un seul passage
de `schedule()`, jusqu'à douze : il les impute toutes d'un coup, et ne finit qu'un quantum. L'auto-test supposait une
imputation par interruption.

Elles s'accumulent à cause du timer d'une milliseconde que l'auto-test fait tourner. L'interruption DISPATCH vide la file de DPC
avant d'appeler `schedule()`, et les DPC s'exécutent interruptions actives. Sur un hôte lent, la milliseconde suivante est
déjà passée quand le DPC d'expiration commence : l'horloge interrompt aussitôt, remet le DPC dans la file, et ainsi de suite. Au
second démarrage, dont la trace notait l'IRQL, les 211 interruptions en trop sont toutes venues à DISPATCH_LEVEL. Sur les 228
prises à ce niveau, 224 l'ont été en deux points : la première instruction de `ki_timer_expiration_dpc`, et
`hal::timer::timer_due`, qu'il appelle.

Le quantum, lui, est juste : chaque passage impute les ticks que l'horloge a finis, sans en perdre un, et finit le quantum dès
qu'il en a imputé deux. Ke ne change pas, l'ADR-028 non plus.

**Maintenant.**
- Ke compte, par thread et là où il débite le quantum (`Scheduler::dispatch`), les passages qui imputent au moins un tick, ceux
  qui en imputent deux ou plus, et ceux qui finissent le quantum (`ke::sched::QuantumUse`). `ke::sched::quantum_account` les
  relève avec le temps d'interruption, les ticks imputés et les commutations, à un même instant, interruptions masquées.
- `quantum_self_test` vérifie quatre choses :
  - les ticks imputés sont exactement ceux que l'horloge a finis ;
  - les fins de quantum des deux threads sont celles d'un quantum de deux ticks (`spinning_quantum_ends`) : une par passage qui
    en impute deux ou plus, une tous les deux passages qui n'en imputent qu'un. Au repos, dix fins exactement en 200 ms ;
  - chaque fin donne le processeur ;
  - le processeur ne va jamais de l'un à l'autre sans une fin. Les deux threads le comptent eux-mêmes.
- Les marges devinées ont disparu : ni les deux fins « perdues », ni les dix réveils d'autres threads, qui ne changent rien à ces
  comptes.
- L'auto-test calcule jusqu'à 20 passages, pas 20 interruptions : un hôte chargé allonge la mesure (2 s au plus), au lieu de
  l'affaiblir.
- Tests hôte : `interrupts_charged_together_end_one_quantum` rejoue un passage tracé (24 interruptions, 11 passages, 8 fins) que
  l'ancien jugement rejette, et où un quantum de 10, 30 ou 40 ms reste rejeté ; `only_the_passes_with_a_tick_charge_the_quantum` ;
  `the_quantum_end_bounds_hold_for_any_charges`, sur toutes les suites de six passages.

**Vérifié par mutation.** Un noyau d'essai (jamais commité) fait 60 passages de l'auto-test, puis six sous chacun de neuf
défauts, choisis en route. Le tableau donne les passages rejetés par chaque règle, sur les mêmes mesures :

| Défaut mis dans Ke | QEMU : nouvelle | QEMU : ancienne | VirtualBox chargé : nouvelle | VirtualBox chargé : ancienne |
|---|---|---|---|---|
| Aucun (60 passages) | 0 | 0 | 0 | **14** |
| Un tick imputé à chaque interruption | 6 | 6 | 6 | 0 |
| Quantum de 10 ms | 6 | 0 | 6 | 0 |
| Quantum de 30 ms | 6 | 4 | 5 | 6 |
| Quantum de 40 ms | 6 | 5 | 6 | 6 |
| Aucun tick imputé | 6 | 6 | 6 | 6 |
| Une imputation sur huit perdue | 6 | 0 | 6 | 1 |
| Un tick au plus par interruption | 2 | 0 | 2 | 0 |
| Pas de commutation à la fin du quantum | 6 | 6 | 6 | 6 |
| Une commutation à chaque tick | 6 | 0 | 6 | 1 |

- « Un tick au plus par interruption » ne change rien tant qu'aucune interruption ne finit deux ticks : c'est le cas des passages
  acceptés. Sur les mêmes, les deux règles ont raison.
- Un quantum de 30 ms a été accepté une fois sur six, sous charge : dix fins pour vingt passages, dont neuf de deux ticks ou plus,
  juste la borne basse. Quand les passages imputent plusieurs ticks, il ressemble à celui de 20 ms.
- Sous charge, les rejets de l'ancienne règle ne prouvent rien : elle rejetait aussi un quantum juste.
- Une première version de la règle comparait les fins aux seuls passages et ticks, sans compter à part les passages de deux
  ticks ou plus. Dans VirtualBox sous charge, elle laissait passer les quanta de 10 et de 30 ms, et presque toujours celui
  de 40 ms.

Le noyau final passe `smoke` (AMD et Intel) et cinq démarrages sur cinq dans VirtualBox, deux programmes occupant les cœurs de la
machine virtuelle.

**Les autres auto-tests de l'horloge** n'ont pas ce défaut, à une réserve près :
- `boost_self_test` compte aussi les interruptions (`ke::sched::decayed_boost`), mais dans l'autre sens : avant trois
  interruptions, il ne peut pas y avoir trois fins de quantum. Des interruptions groupées le rendent plus tolérant, jamais plus
  strict. La réserve : il laisse 100 interruptions à un relèvement pour retomber, soit sept niveaux et quatorze passages au plus.
  Il faudrait sept interruptions par passage en moyenne ; la plus forte moyenne mesurée est de cinq, avec un timer d'une
  milliseconde, qui ne tourne pas pendant cette attente.
- `clock_self_test` et `tpr_self_test` jugent le temps d'interruption et ce que tient l'IRR, pas des fins de quantum.
- `clock_check` n'arrête le système que pour une attente trop courte, ce qu'un hôte lent ne peut pas causer. Une attente trop
  longue est une ligne d'erreur, que `smoke` interdit.

**Ce que la mesure montre aussi.** Pendant que les DPC s'enchaînent, `schedule()` attend. Entre deux passages, il s'est écoulé
jusqu'à 164 ms alors que douze interruptions de tick étaient venues : l'hôte n'avait donc pas arrêté le processeur tout ce temps.
Un thread plus prioritaire, réveillé à ce moment, attend autant. Rien n'est changé ici.

## Les minuteurs qu'on attend (M9, le 2026-12-31)

**Vu.** Dans la machine virtuelle du mainteneur, à un processeur, Mino paraît figé dès qu'on lance la démo d'un jeu de 2005. Pas
de STOP : 87 des 90 relevés du processeur sont dans la démo, entre `7E84C5` et `7E8531`.

**La cause.** Un thread de priorité élevée y donne son rythme au jeu : WaitForSingleObject(minuteur, INFINITE), son travail,
SetWaitableTimer, et ainsi de suite. NtCreateTimer n'existait pas : CreateWaitableTimer rendait NULL, chaque attente échouait
tout de suite, et le thread ne rendait plus le processeur. Le reste du système n'avait que les miettes du *balance set
manager* : une touche mettait vingt secondes à arriver.

**Fait.** Le type d'objet `Timer` (`ex::timer`), un KTIMER de Ke dans un objet d'Ob, et ses services (`sys::waitable_timer`) :
NtCreateTimer, NtOpenTimer, NtSetTimer, NtCancelTimer, NtQueryTimer. Un minuteur de notification reste signalé, un minuteur de
synchronisation ne laisse passer qu'une attente ; une période se compte en millisecondes ; une échéance positive est une heure
système, convertie en entrant (plus haut). Le temps qui reste devient négatif après l'échéance : la roue garde donc celle d'un
minuteur réglé alors qu'il est déjà échu (`TimerTable::insert`).

L'objet n'a pas de DPC. La roue seule touche au KTIMER, sous le verrou dispatcher : le retirer d'elle suffit avant de rendre sa
mémoire, même quand on ferme un minuteur armé. ReactOS a un DPC par minuteur, et vide les files de DPC à la destruction
(KeFlushQueuedDpcs), ce que Ke ne sait pas faire.

**Vérifié.** Le scénario `waitable-timer` (`tests/native/waittmr1.c`, AMD et Intel) refait d'abord la boucle du jeu pendant 300 ms.
Chaque tour y attend 10 ms, et le scénario n'en admet donc qu'une trentaine ; sur le noyau d'avant, il y en a 18 691. Il vérifie
ensuite les deux sortes, les périodes, une heure à venir et une heure passée, l'arrêt, les services, les noms et les droits,
200 minuteurs fermés alors qu'ils sont armés, et un dernier, d'une milliseconde, que ferme la fin du processus. Le même
programme passe sur Windows 11, sauf la mise en veille : ce PC-là sait se réveiller, et n'ignore pas la demande.

**Pas fait.** La routine que NtSetTimer appellerait dans son thread à l'échéance (le `pfnCompletionRoutine` de SetWaitableTimer) :
un tel appel échoue, `STATUS_NOT_IMPLEMENTED`, et le journal le dit. Elle demande de garder l'objet tant que son APC est en
file, et d'arrêter le minuteur à la fin du thread (ExTimerRundown).

## Écarts avec XP

- Les timers ont une résolution d'une milliseconde pour tous les processus, dès le démarrage (ADR-028). Sous XP, ils
  ne l'ont que tant qu'un processus l'a demandée.
- L'horloge n'a pas de période fixe : 10 ms au repos, moins quand un timer échoit. Celle d'XP garde la sienne.
- GetTickCount avance à chaque interruption d'horloge, au temps d'interruption (ADR-026) : par pas de 10 ms au repos,
  comme sous XP, plus fins quand des timers échoient. Sous XP, ses pas restent ceux de KeMaximumIncrement (10 à
  15,6 ms), même à 1 ms.
- NtSetTimerResolution ne change rien à l'horloge : il rend la résolution courante et tient l'état du processus
  (`STATUS_TIMER_RESOLUTION_NOT_SET`, que vérifie l'apitest `TimerResolution` de ReactOS).
- Une attente jusqu'à une heure se juge au TSC. NtQuerySystemTime, lui, donne l'heure de la dernière interruption, qui a
  jusqu'à 10 ms : une attente jusqu'à une heure que le TSC a passée finit tout de suite, alors que ce service rend encore
  un peu moins.

## Pas encore

- *Ghost Recon* n'a été rejoué que sur une mission dans la machine virtuelle du mainteneur. Avec WHPX, l'horloge à
  la demande n'a été mesurée que sur Quake, un run à un processeur et un à quatre.
- Un programme qui dort une milliseconde en boucle demande encore près de 1 000 interruptions par seconde. VirtualBox
  peut prendre du retard avec lui.
- NtSetSystemTime n'existe pas. Quand il changera l'heure, les attentes en cours jusqu'à une heure devront suivre.
