# Revues de mergestorm-vortex

Le bot [mergestorm-vortex](https://github.com/apps/mergestorm-vortex) relit les PR du dépôt et y laisse des remarques.
Ce fichier rassemble l'évaluation de chacune de ses remarques, pour savoir ce que valent ses revues. Une session qui
traite l'une d'elles y ajoute la section de sa PR (voir « Ajouter une évaluation », plus bas).

## Verdicts

- **Fondé** : le défaut existe et un chemin réel l'atteint.
- **Partiellement fondé** : il y a un vrai défaut, mais l'effet décrit ou la correction proposée est faux.
- **Inatteignable** : c'est vrai de la fonction prise seule, mais aucun appelant ne l'atteint.
- **Faux** : le code est juste, la remarque se trompe.
- **Sans suite** : le fait décrit est vrai, mais Mino y suit ReactOS, sa spécification ; le bot compare à la
  documentation de Win32 ou à Wine.
- **Manqué** : un défaut du diff relu que le bot n'a pas signalé, trouvé par une autre revue, à la relecture ou par
  un test. Il compte à part, et seulement une fois vérifié.

## Bilan

| PR | Remarques | Fondées | Partiellement | Inatteignables | Fausses | Sans suite | Manqués |
|---|---|---|---|---|---|---|---|
| [122](https://github.com/pentest30/mini-nt-os/pull/122) | 16 | 6 | 1 | 2 | 1 | 6 | 1 |
| [123](https://github.com/pentest30/mini-nt-os/pull/123) | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| [125](https://github.com/pentest30/mini-nt-os/pull/125) | 14 | 8 | 1 | 0 | 0 | 5 | 0 |
| [126](https://github.com/pentest30/mini-nt-os/pull/126) | 7 | 2 | 0 | 1 | 0 | 4 | 0 |
| [132](https://github.com/pentest30/mini-nt-os/pull/132) | 5 | 2 | 3 | 0 | 0 | 0 | 0 |
| [133](https://github.com/pentest30/mini-nt-os/pull/133) | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [134](https://github.com/pentest30/mini-nt-os/pull/134) | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| [149](https://github.com/pentest30/mini-nt-os/pull/149) | 3 | 1 | 1 | 1 | 0 | 0 | 2 |
| [152](https://github.com/pentest30/mini-nt-os/pull/152) | 7 | 7 | 0 | 0 | 0 | 0 | 1 |
| [155](https://github.com/pentest30/mini-nt-os/pull/155) | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| [156](https://github.com/pentest30/mini-nt-os/pull/156) | 7 | 3 | 0 | 0 | 2 | 2 | 0 |
| [157](https://github.com/pentest30/mini-nt-os/pull/157) | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| [158](https://github.com/pentest30/mini-nt-os/pull/158) | 4 | 2 | 0 | 0 | 0 | 2 | 0 |
| [159](https://github.com/pentest30/mini-nt-os/pull/159) | 3 | 2 | 0 | 0 | 0 | 1 | 0 |
| [160](https://github.com/pentest30/mini-nt-os/pull/160) | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| [161](https://github.com/pentest30/mini-nt-os/pull/161) | 2 | 0 | 2 | 0 | 0 | 0 | 2 |
| [162](https://github.com/pentest30/mini-nt-os/pull/162) | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [163](https://github.com/pentest30/mini-nt-os/pull/163) | 2 | 0 | 1 | 0 | 0 | 1 | 0 |
| [164](https://github.com/pentest30/mini-nt-os/pull/164) | 6 | 2 | 2 | 0 | 0 | 2 | 0 |
| [174](https://github.com/pentest30/mini-nt-os/pull/174) | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| [176](https://github.com/pentest30/mini-nt-os/pull/176) | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| [177](https://github.com/pentest30/mini-nt-os/pull/177) | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| [206](https://github.com/pentest30/mini-nt-os/pull/206) | 2 | 0 | 0 | 0 | 0 | 2 | 0 |
| [211](https://github.com/pentest30/mini-nt-os/pull/211) | 2 | 1 | 0 | 0 | 0 | 1 | 0 |
| [216](https://github.com/pentest30/mini-nt-os/pull/216) | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| [218](https://github.com/pentest30/mini-nt-os/pull/218) | 4 | 1 | 0 | 3 | 0 | 0 | 0 |
| [221](https://github.com/pentest30/mini-nt-os/pull/221) | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| [224](https://github.com/pentest30/mini-nt-os/pull/224) | 7 | 6 | 1 | 0 | 0 | 0 | 0 |
| [227](https://github.com/pentest30/mini-nt-os/pull/227) | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [231](https://github.com/pentest30/mini-nt-os/pull/231) | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [232](https://github.com/pentest30/mini-nt-os/pull/232) | 8 | 4 | 2 | 0 | 2 | 0 | 0 |
| [235](https://github.com/pentest30/mini-nt-os/pull/235) | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [238](https://github.com/pentest30/mini-nt-os/pull/238) | 4 | 3 | 1 | 0 | 0 | 0 | 2 |
| [239](https://github.com/pentest30/mini-nt-os/pull/239) | 12 | 8 | 4 | 0 | 0 | 0 | 0 |
| [240](https://github.com/pentest30/mini-nt-os/pull/240) | 3 | 1 | 2 | 0 | 0 | 0 | 0 |
| [241](https://github.com/pentest30/mini-nt-os/pull/241) | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| [243](https://github.com/pentest30/mini-nt-os/pull/243) | 3 | 2 | 1 | 0 | 0 | 0 | 0 |
| [245](https://github.com/pentest30/mini-nt-os/pull/245) | 3 | 1 | 2 | 0 | 0 | 0 | 2 |
| [248](https://github.com/pentest30/mini-nt-os/pull/248) | 3 | 2 | 1 | 0 | 0 | 0 | 1 |
| [249](https://github.com/pentest30/mini-nt-os/pull/249) | 8 | 1 | 3 | 2 | 2 | 0 | 0 |
| [250](https://github.com/pentest30/mini-nt-os/pull/250) | 12 | 9 | 0 | 3 | 0 | 0 | 0 |
| [251](https://github.com/pentest30/mini-nt-os/pull/251) | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| [252](https://github.com/pentest30/mini-nt-os/pull/252) | 5 | 2 | 0 | 0 | 1 | 2 | 0 |
| [253](https://github.com/pentest30/mini-nt-os/pull/253) | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| [254](https://github.com/pentest30/mini-nt-os/pull/254) | 8 | 6 | 0 | 1 | 0 | 1 | 0 |
| [255](https://github.com/pentest30/mini-nt-os/pull/255) | 3 | 1 | 0 | 1 | 0 | 1 | 1 |
| [257](https://github.com/pentest30/mini-nt-os/pull/257) | 1 | 1 | 0 | 0 | 0 | 0 | 1 |
| [259](https://github.com/pentest30/mini-nt-os/pull/259) | 5 | 1 | 0 | 0 | 2 | 2 | 0 |
| [260](https://github.com/pentest30/mini-nt-os/pull/260) | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| [263](https://github.com/pentest30/mini-nt-os/pull/263) | 3 | 1 | 0 | 2 | 0 | 0 | 0 |
| [276](https://github.com/pentest30/mini-nt-os/pull/276) | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| **Total** | **206** | **111** | **30** | **18** | **13** | **34** | **14** |

Toutes les remarques jusqu'à la PR 157 sont évaluées, puis celles des PR 158 à 164, 173 à 178, 206, 211, 215, 216, 218,
220, 221, 224, 227, 231, 232, 235, 238, 239, 240, 241, 242, 243, 245, 248 à 257 et 259 à 264 ; sur les PR 173, 175, 178,
212, 215 et 220, Vortex n'avait rien à corriger et Codex aucune remarque, et sur la PR 234 Vortex n'avait rien à
corriger. Sur la PR 256 (`ccd0965` et `926bf6e`, le 2026-12-13 : des tests de FSCTL_PIPE_TRANSCEIVE et le scénario
`pipes` dans la CI), Vortex n'avait rien à corriger et Codex, qui a relu `ccd0965`, aucune remarque. Sur la PR 242
(`9c97f05`, le 2026-12-12), Vortex n'avait rien à corriger, et Codex ne l'a pas relue (sa limite d'usage). De même sur
la PR 261 (`e40bf36` et `efd64dd`, le 2026-12-13) ; Vortex n'a pas relu les fusions de sa base qui ont suivi, à partir
de `1f91e28` (son quota du mois, épuisé jusqu'au 11 janvier). Sur la PR 264 (`e5a91be`, le 2026-12-13) aussi, Vortex
n'avait rien à corriger et Codex ne l'a pas relue. Sur la PR 262 (`f013c9e`, le 2026-12-13 : les privilèges lus dans le
jeton qu'emprunte le thread), Vortex n'avait rien à corriger et Codex aucune remarque ; Vortex n'a pas relu les commits
suivants (sa limite d'usage, jusqu'au 11 janvier). Sur la PR 265 (`01698ae`, le 2026-12-13), Vortex n'avait rien à
corriger, et Codex ne l'a pas relue ; ni l'un ni l'autre n'a relu ce qui suit `ff9220e` sur la PR 255, `1df4aa2` sur la
PR 257 et `01698ae` sur la PR 265, ni la PR 266. Sur la PR 273 (`0f878f1`, le 2026-12-22 : le verrou global de
USER), Codex n'a fait aucune remarque ; il n'a pas relu les commits suivants (des docs, puis `ll-hooks` et `dinput`
à quatre processeurs dans la CI), et Vortex ne l'a pas relue (sa limite d'usage, jusqu'au 11 janvier). Sur la PR 220 (`cf954bf`, le 2026-12-06) et sur la PR 242, la relecture
du diff d'Io n'a pas trouvé de défaut manqué. Pour la PR 242, cette relecture a regardé l'IRQL du journal sur le chemin
d'erreur (le port série et la console prennent des verrous qui masquent les interruptions) et les lectures hors du
disque (la vue d'une partition borne ses LBA avant `AtaDisk`, et aucun appelant ne lit au-delà de la fin à dessein). Sur
la PR 261, la relecture des auto-tests de l'horloge n'a pas trouvé de défaut manqué. Elle a regardé le registre de l'IRR
en x2APIC (le MSR 0x826 pour le vecteur 0xD0, qu'un test hôte vérifie) et l'ordre de la boucle de `hal::timer::watch` :
une interruption prise entre ses deux lectures n'est comptée qu'une fois. Elle a aussi regardé l'IRQL des fonctions
nouvelles, et les bornes de `ke::sched::spinning_quantum_ends`, qu'un test hôte essaie sur toutes les suites d'au plus
six interruptions qui finissent de 1 à 4 ticks. Les remarques de Vortex sur la PR 160 à `f623515` et `dd65dcd` ne sont
pas encore dans sa section. Le bilan a été recomposé le 2026-12-06 : trois fusions de `main` y avaient laissé trois
tables et trois totaux ; puis le 2026-12-11 : les fusions des PR 232 et 233 y en avaient laissé deux ; puis le
2026-12-13 : celles des PR 249 et 251 y en avaient laissé deux, la seconde coupant le texte de la première, et le même
jour celles des PR 252 à 254 et 256 en avaient laissé trois. Le lint de la PR 253 ne lit que le tableau sous l'en-tête
du bilan : les deux autres, sans en-tête, lui échappaient.

Ce qui ressort :

- **Ce qui a servi.** Plus de la moitié des remarques sont fondées (111 sur 205). Le bot est bon sur les
  bornes : allocation demandée par l'appelant, épaisseur d'une plume, nom long, profondeur des menus. Il l'est aussi
  sur les documents qui contredisent le code.
- **Les remarques sans suite.** Elles sont 34 sur 205. Le bot juge d'après la documentation de Win32 ou Wine, alors que
  Mino suit ReactOS. Avant d'agir sur une remarque, il faut regarder ce que fait ReactOS épinglé.
- **Les redites.** Le bot répète une remarque d'une passe à l'autre ou d'une PR à l'autre. C'est le cas de S3 trois
  fois dans la PR 132, de l'alignement d'ACCEL dans les PR 125 et 126, et du paragraphe de `m6-logon.md` dans les PR
  132 et 133. Dans une pile, il relit chaque PR avec celles qu'elle contient et y reprend leurs remarques : le cache
  des procédures d'appel de la PR 161 revient sur les PR 163 et 164.
- **Ce qu'il manque.** La concurrence et l'IRQL : dans la PR 149, il n'a vu ni la course entre l'ouverture et le
  dernier close, ni l'effacement sous un `KSpinLock`.
- **Le code de test.** Sur les PR 216 et 218, quatre remarques sur cinq portent sur le banc des applications
  (`appbench.c`) : survivants, descendants perdus, capacité, PID redonné. Il les juge comme du code du noyau. Elles
  sont vraies des fonctions, mais aucun des dix programmes ne les atteint, ce que montrent les journaux des runs (les
  fins de processus que win32k journalise). Il faut les lire avant d'agir.

## Ajouter une évaluation

1. Vérifier chaque remarque dans le code de la PR, au commit relu, avant de conclure, et regarder ce que fait
   ReactOS épinglé (`third_party/reactos-0.4.16`, par `git show HEAD:<chemin>`). Un verdict qui dépend d'un fait non
   vérifié porte « à confirmer » ; on le reprend quand on sait.
2. Ajouter en bas une section `## PR N : sujet`, avec les commits relus par le bot et la date de l'évaluation. Elle a
   une ligne par remarque :
   - où (fichier et ligne) ;
   - la remarque, résumée en une phrase plutôt que copiée ;
   - le verdict ;
   - pourquoi, en citant le code qui le prouve ;
   - la suite donnée (le commit qui corrige, ou rien et pourquoi).
3. Lister ensuite les défauts manqués, avec qui les a trouvés. Un défaut signalé par une autre revue et pas encore
   vérifié va dans « Manqués possibles », hors du bilan.
4. Mettre à jour le bilan : la ligne de la PR, le total, et ce qui reste à évaluer. `cargo xtask lint`
   (`xtask/src/docs.rs`) vérifie le bilan : une ligne par PR, dans l'ordre, dont les remarques sont la somme des
   cinq verdicts, et une seule ligne **Total**, la somme de chaque colonne.

## PR 122 : le défilement, le caret et les menus

Commits relus par le bot : `6e0021f`, `9a03386` et `48cb0bc` (trois passes). Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/sys/scroll.rs:176` | ScrollWindowEx et ScrollDC écrivent `prcUpdate` après le défilement : avec un pointeur invalide, l'appel échoue alors qu'il a pris effet. | Partiellement fondé | Pour ScrollWindowEx, ReactOS écrit aussi `prcUpdate` après le défilement, exprès (`NtUserScrollWindowEx`, `scrollex.c`). Pour ScrollDC, ReactOS sonde `prcUpdate` avant la copie, et Mino non. | Aucune : `give_rect` vient toujours après la copie. |
| `kernel/win32k/src/caret.rs:460` | Si `scroll_dc` échoue, `after_scroll` n'est pas appelé et le caret reste caché. | Inatteignable | `scroll_dc` n'échoue que si le DC que `get_dc_ex` vient de donner ne se verrouille plus. Le bot le dit lui-même difficile à atteindre. | Aucune. |
| `kernel/win32k/src/menu.rs:386` | La branche MIIM_TYPE de `set_item_info` n'écrit pas `f_type`. | Inatteignable | `user32` ajoute toujours MIIM_FTYPE à MIIM_TYPE (`MENU_NormalizeMenuItemInfoStruct`), et la branche MIIM_FTYPE écrit le type. Le noyau suit `IntSetMenuItemInfo` de ReactOS. | Aucune. |
| `kernel/win32k/src/menu.rs:603` | `with` change la table avant de la publier. Si la publication échoue, l'appel rend une erreur alors que le changement est fait, et DestroyMenu perd ses handles. | Fondé | `with` rend l'erreur de `publish_dirty` après le changement, et `destroy` prend `unwrap_or_default()` : les handles ne sont pas libérés. Il faut un tas du bureau plein. | Aucune, le code est inchangé sur `main`. |
| `kernel/win32k/src/scrollex.rs:212` | SW_SCROLLCHILDREN déplace toutes les filles, pas seulement celles qui touchent le rectangle. | Sans suite | ReactOS fait de même : toutes les filles bougent, et seules celles qui touchent reçoivent WM_MOVE (`co_UserScrollWindowEx`). | Aucune. |
| `kernel/win32k/src/window.rs:649` | SetMenu accepte le handle d'une barre détruite. | Sans suite | `IntSetMenu` de ReactOS rend TRUE sans rien vérifier quand le menu ne change pas. DestroyMenu y laisse la barre à la fenêtre (« Only in Win9x », d'après les tests de Wine). | Aucune. |
| `kernel/win32k/src/menu.rs:364` | Bloquant. La profondeur n'est mesurée que pour le sous-menu accroché : des arbres accrochés l'un sous l'autre grandissent sans fin, et les parcours récursifs avec eux sur la pile du noyau. | Fondé | | Corrigé par `80dd95b` (`Menus::depth_above`), avec un test. |
| `kernel/win32k/src/nonclient.rs:293` | Bloquant. Une fenêtre WS_POPUP à menu sans titre a la place de sa barre, mais ne la peint pas. | Fondé | | Corrigé par `172aa71`, avec un test. |
| `kernel/win32k/src/menu.rs:296` | MAX_ITEMS est compté sur le menu nommé, pas sur le sous-menu qui reçoit l'item. | Fondé | | Corrigé par `80dd95b`, avec un test. |
| `kernel/win32k/src/menubar.rs:235` | Un item MF_DISABLED sans MF_GRAYED n'est pas peint grisé. | Faux | MF_DISABLED seul désactive l'item sans le griser : c'est MF_GRAYED qui grise. | Laissé, consigné dans la passation. |
| `kernel/win32k/src/paint.rs:563` | Si BeginPaint ne peut écrire son PAINTSTRUCT, le caret reste caché. | Fondé | | Corrigé par `c4bad5a`, testé par le scénario `caret`. |
| `docs/compat/m6-fenetres.md:971` | La doc dit qu'un item changé remet `cyMenu` à 0, ce que `set_item_info` ne fait pas. | Fondé | Seuls l'insertion et le retrait remettent la hauteur à 0, comme `IntSetMenuItemInfo` de ReactOS : c'est la doc qui se trompe. | Aucune, la phrase est toujours là. |
| `kernel/ntoskrnl/src/sys/menu.rs:88` | InsertMenuItem n'a pas le refus de MIIM_BITMAP avec l'ancienne taille de structure. | Sans suite | `UserInsertMenuItem` de ReactOS accepte aussi l'ancienne taille, avec `hbmpItem` à 0, sans refuser MIIM_BITMAP. | Aucune. |
| `kernel/ntoskrnl/src/sys/menu.rs:346` | Un TPMPARAMS illisible fait rendre FALSE sans code d'erreur. | Sans suite | `NtUserTrackPopupMenuEx` de ReactOS sort de même sans SetLastError. | Aucune. |
| `kernel/win32k/src/menu.rs:306` | Un identifiant absent ajoute l'item au bout du menu au lieu d'échouer. | Sans suite | `MENU_InsertItem` de ReactOS ajoute au bout quand l'identifiant n'est pas trouvé. | Aucune. |
| `kernel/win32k/src/menutrack.rs:395` | Un sous-menu en cascade est placé d'après le rectangle de la fenêtre, et non d'après sa zone cliente. | Sans suite | `MENU_ShowSubPopup` de ReactOS part aussi du rectangle de la fenêtre, moins SM_CXDLGFRAME. | Aucune. |

Manqués :

- **Une copie dans une même surface peut écraser sa propre source** (`kernel/win32k/src/gdi/bitblt.rs`,
  `overlap_order`). Les rectangles sont triés par leur haut, puis par leur gauche. Or les régions de Mino ne sont pas
  normalisées en bandes (`gdi/region.rs` le dit), et BitBlt comme le défilement peuvent donc écraser la source d'un
  rectangle suivant. Trouvé par Codex (P2), toujours sur `main`. L'autre remarque de Codex, sur la cadence du caret,
  est sans suite : `IntSetCaretBlinkTime` de ReactOS ne fait aussi que garder la valeur.

## PR 123 : la couche Mino des ruches et le logon

Commit relu par le bot : `e5c00f9`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/io-install.md:439` | Les chiffres de la taille de l'ESP mêlent Mo et Mio, et ne se recoupent pas. | Fondé | | Corrigé par `68f0def` (le compte en Mio et en clusters). |
| `kernel/io/src/fat.rs:1231` | Les noms longs n'ont pas de limite. Au-delà de 63 entrées, le numéro d'ordre se lit comme le drapeau de la dernière, et plus de 255 caractères sont acceptés. | Fondé | | Corrigé par `c0084fa` : refus au-delà de 255 unités (`STATUS_OBJECT_NAME_INVALID`). |
| `kernel/io/src/fat.rs:1232` | Un échec au milieu de l'écriture laisse des entrées de nom long orphelines. | Fondé | | Corrigé par `c0084fa` : les entrées sont effacées si l'entrée 8.3 ne peut pas suivre. |
| `xtask/src/main.rs:203` | MINOINIT.EXE manque d'une image dont la ruche le fait lancer. | Fondé | Codex l'a vu aussi (P1). | Corrigé par `033ff25` (`native::system_programs`). |
| `xtask/src/userland.rs:142` | Les ruches réécrites par `mkhive` ont un descripteur sans DACL sur chaque clé. | Fondé | C'est sans effet tant que le contrôle d'accès reste permissif. | Laissé, consigné dans la passation. |

## PR 125 : la barre de menus, les accélérateurs, SetWindowLong du style

Commits relus par le bot : `da0d791`, `0ac36c5`, `f513a6a`, `b8f8642`, `09e31eb`, `14fc4ac`, `c0df98a`, `544e6ea` et
`b9b46c6`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m6-fenetres.md:1072` | La doc dit que WM_CANCELMODE oublie les touches du menu, alors que seul Alt est oublié. | Fondé | | Doc corrigée par `657f759`. |
| `kernel/win32k/src/defwnd.rs:723` | WM_CANCELMODE devrait aussi oublier F10. | Sans suite | ReactOS n'oublie qu'Alt (QF_FMENUSTATUS). | Laissé, consigné dans la passation. |
| `kernel/win32k/src/gdi/dib.rs:257` | Repartir des bouts arrondis d'un trait coupé change ses pixels et la phase de ses pointillés. | Fondé | Codex l'a vu aussi (P2). | Corrigé par `3d60a15` (`LineWalk::at`). |
| `kernel/win32k/src/gdi/object.rs:107` | GetObject d'une DIB section rend toujours une hauteur positive et BI_RGB. | Partiellement fondé | La hauteur positive est celle de ReactOS (`BITMAP_GetObject` rend `bmHeight`). En revanche, ReactOS rend BI_BITFIELDS pour une section dont les masques ne sont pas BGR, et Mino jamais. | Aucune. |
| `kernel/win32k/src/winpos.rs:749` | SetWindowPlacement rend TRUE même quand ShowWindow refuse. | Sans suite | `IntSetWindowPlacement` de ReactOS rend TRUE quel que soit le résultat de `co_WinPosShowWindow`. | Aucune. |
| `kernel/ntoskrnl/src/sys/accel.rs:36` | Bloquant. CreateAcceleratorTable alloue `count × 6` octets avant toute validation : avec 0xFFFFFFFF, le système s'arrête. | Fondé | | Corrigé par `14fc4ac` (65 536 entrées au plus, allocations faillibles), testé par la sonde de `notepad`. |
| `kernel/ntoskrnl/src/sys/accel.rs:38` | Les tampons ACCEL sont sondés sur 4 octets, alors qu'ACCEL est aligné sur 2. | Sans suite | ReactOS sonde aussi sur 4 (`ProbeForRead` et `ProbeForWrite` dans `accelerator.c`). | Aucune. |
| `kernel/ntoskrnl/src/sys/user.rs:341` | RegisterWindowMessage("#32770") rend l'atome entier 32770. | Sans suite | ReactOS passe par `IntAddAtom`, donc `RtlAddAtomToAtomTable`, qui lit aussi « #n » comme un atome entier. | Aucune. |
| `kernel/win32k/src/window.rs:456` | Les identifiants du chef d'une console viennent d'octets de plus qu'un autre processus peut écrire. | Sans suite | ReactOS lit les mêmes octets (`NtUserQueryWindow`). Il ne vérifie le processus qui écrit que pour GWLP_WNDPROC (`co_IntSetWindowLongPtr`). | Aucune. |
| `kernel/win32k/src/paint.rs:670` | Le nouvel ordre des sœurs ne vaut que pour le WM_PAINT tiré de la file, pas pour un redessin synchrone. | Fondé | | `544e6ea` revient à l'ordre de ReactOS dans les deux chemins. |
| `docs/compat/m6-fenetres.md:1105` | La sonde de `notepad` relit les titres toutes les 250 ms, et non chaque seconde. | Fondé | `POLL_MS` vaut 250 dans `tests/native/notepad1.c`. | Aucune, la phrase est toujours là. |
| `kernel/ntoskrnl/src/sys/object.rs:340` | NameInfoSize vaut 0 pour la racine, qui a pourtant le nom `\`. | Fondé | Mino donne la taille du nom de tout autre objet nommé et exclut la racine sans raison écrite ; ReactOS rend toujours 0. Ce que rend XP est à confirmer. | Aucune. |
| `kernel/win32k/src/window.rs:559` | `restyle` décide du passage de fille à non-fille d'après le style demandé, et non d'après celui que laisse WM_STYLECHANGING. | Fondé | | Corrigé par `b9b46c6`, avec un test. |
| `kernel/win32k/src/window.rs:567` | WM_STYLECHANGED est envoyé même si WM_STYLECHANGING a détruit la fenêtre. | Fondé | `send_message` ne vérifie pas que la fenêtre vit encore, alors que ReactOS envoie par un handle qui ne vaut plus rien. | Aucune. |

## PR 126 : le logon jusqu'à `userinit`

Commits relus par le bot : `7b96957` et `a4de67a`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/gdi/dib.rs:276` | Avec une plume de 2^31 − 1 pixels de large, un trait tient le verrou de la surface pendant des minutes. | Fondé | | Corrigé par `5d0ae2f` : l'épaisseur est bornée au plus grand côté de la surface. |
| `kernel/win32k/src/gdi/object.rs:74` | Sans tampon, GetObject d'une DIB section rend la taille d'un BITMAP, et non d'une DIBSECTION. | Sans suite | `BITMAP_GetObject` de ReactOS rend aussi `sizeof(BITMAP)` sans tampon. | Aucune. |
| `kernel/win32k/src/menutrack.rs:737` | TF_ENDMENU (0x10000) a la valeur de TPM_WORKAREA. | Inatteignable | `tpm::VALID` n'a pas ce bit : NtUserTrackPopupMenuEx refuse TPM_WORKAREA avant le suivi. ReactOS a la même valeur. | Aucune. |
| `kernel/cm/src/lib.rs:771` | Après NtUnloadKey, des clés encore ouvertes écrivent dans la ruche détachée et peuvent écraser la ruche rechargée. | Fondé | `unload_hive` ne refuse pas une ruche dont des clés sont ouvertes (le cas `STATUS_CANNOT_DELETE`). | Aucune. |
| `kernel/ntoskrnl/src/sys/accel.rs:47` | ACCEL est sondé sur 4 octets. | Sans suite | Redite de la PR 125. | Aucune. |
| `kernel/ntoskrnl/src/sys/gdi.rs:407` | Avec GCABCW_INDICES seul, GetCharABCWidths rend des entiers au lieu de flottants. | Sans suite | ReactOS ne rend des flottants que si `fl` vaut 0 (`if (!fl)` dans `freetype.c`). | Aucune. |
| `kernel/ntoskrnl/src/sys/gdi.rs:414` | Les ABCFLOAT perdent leurs fractions. | Sans suite | ReactOS arrondit aussi au pixel avant de convertir en flottant. | Aucune. |

Codex a vu les deux défauts d'ACCEL de cette PR, déjà signalés par le bot dans la PR 125 : rien de manqué.

## PR 132 : le seuil des apitests du M5

Commits relus par le bot : `f2bbb7a`, `77abbef` et `f6ec563`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `CLAUDE.md:50` | « S1, S2 et S3 réussis » contredit la feuille de route et l'ADR-002, qui laissent S3 à faire. | Partiellement fondé | Les documents se contredisent bien : l'index de `03-decisions.md` dit toujours « S1 réussi ; spikes S2–S3 ». Mais S3 (`user32` sur un win32k minimal) était fait depuis l'étape 6 du M5 : c'est l'index qu'il fallait corriger, pas `CLAUDE.md`. | Aucune, l'index n'a pas changé. |
| `docs/compat/m5-rostests.md:92` | Les totaux des tests écartés ne se recoupent pas avec les tableaux. | Fondé | 84 lancés et 23 écartés font 107, pas 108 ; 29 et 12 font 41, pas 40. | Aucune, les chiffres sont inchangés. |
| `docs/passation.md:12` | La même remarque sur S3. | Partiellement fondé | Redite de la remarque sur `CLAUDE.md`. | Aucune. |
| `docs/passation.md:12` | La même remarque sur S3, à la passe suivante (`77abbef`). | Partiellement fondé | Redite. | Aucune. |
| `docs/compat/m6-logon.md:74` | Le paragraphe du point d'arrêt dit encore qu'`explorer.exe` n'est pas sur le disque. | Fondé | | `bf3c82e` (PR 133) retire « C'est là que le logon s'arrête aujourd'hui », mais le paragraphe garde « qui n'est pas sur le disque ». |

## PR 133 : `explorer.exe` démarre, les fenêtres message seul

Commit relu par le bot : `f9b22da`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m6-logon.md:54` | Le même paragraphe est toujours au présent. | Fondé | Redite de la remarque de la PR 132. | Aucune, il est inchangé sur `main`. |

Manqués possibles : selon Codex (P2), une fenêtre `HWND_MESSAGE` créée visible sans `WS_CHILD` peut prendre
l'activation et le focus du clavier. Ce n'est pas vérifié ici.

## PR 134 : les contrôles ScrollBar, les raccourcis clavier, la casse des noms 8.3

Commit relu par le bot : `11cfd7e`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m6-logon.md:151` | « La station héritée » : `find_by_type` prend le premier handle de station de la table, quels que soient son héritage et ses droits. | Sans suite | ReactOS fait de même : `IntResolveDesktop` appelle `ObFindHandleForObject` sans objet, et le commente « Inherited window station ». | Aucune. |

Manqués possibles : selon Codex (P2), un DC pris dont la région visible est refaite garde dans son `DC_ATTR` l'ancienne
région, que lit le SelectClipRgn en lot de `gdi32`. Ce n'est pas vérifié ici.

## PR 149 : NtAccessCheck, l'effacement des fichiers, le banc des installeurs

Commit relu par le bot : `60ec7a8`. Évalué le 2026-11-19.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/io/src/file.rs:653` | `check_open` accepte FILE_DELETE_ON_CLOSE sur un volume NTFS, en lecture seule ; le fichier ne serait pas effacé, sans erreur. | Inatteignable | `create_file` (`kernel/ntoskrnl/src/sys/file.rs`) refuse FILE_DELETE_ON_CLOSE sans DELETE. Sur un volume en lecture seule, `File::granted_access` rend `STATUS_MEDIA_WRITE_PROTECTED` pour DELETE, qui est dans `MUTATION_ACCESS`. La fonction seule reste incohérente avec `Volume::set_delete_pending`. | Refus ajouté quand même (`delete_on_close_allowed`), avec un test : `f8e1b71`. |
| `kernel/ntoskrnl/src/sys/file.rs:116` | Le commentaire dit que FILE_DELETE_ON_CLOSE ajoute DELETE, mais le code refuse l'ouverture sans DELETE. Selon le bot, le fichier temporaire de CreateFile échouerait. Il propose d'ajouter DELETE ou de corriger le commentaire. | Partiellement fondé | Le commentaire est faux et le code juste : la documentation publique de ZwCreateFile exige DELETE avec FILE_DELETE_ON_CLOSE. Ajouter DELETE s'écarterait de NT. L'échec annoncé de CreateFile est faux : le CreateFileW de `kernel32` ajoute DELETE pour FILE_FLAG_DELETE_ON_CLOSE (`client/file/create.c` de ReactOS). | Commentaire réécrit : `f8e1b71`. |
| `tests/native/appbench.c:266` | Si la boîte d'un installeur est figée, SendMessageW bloque le banc jusqu'au délai de QEMU, sans ses diagnostics. | Fondé | Un message envoyé à la fenêtre d'un autre thread attend que ce thread le traite. Une boîte figée est justement le cas que cette boucle cherche. | SendMessageTimeoutW (SMTO_ABORTIFHUNG, 2 s), puis IDOK : `96ed824`. |

Manqués :

- **Une ouverture et le dernier close du même fichier se croisent** (`kernel/ntoskrnl/src/sys/file.rs:166`). Un
  thread peut être préempté entre `check_open` et `handle_opened`. Pendant ce temps, `Volume::cleanup` efface le
  fichier en attente d'effacement, et l'ouverture rend un handle sur une entrée FAT effacée. Trouvé par la revue de
  Codex (P1). Corrigé par `eee962c` (`ke::KGuardedMutex`) et `f8e1b71` : sous un verrou de FCB qui peut attendre,
  l'ouverture vérifie que l'entrée nomme toujours le fichier, et se compte (`Volume::begin_open`) ; le dernier close
  efface sous le même verrou. Test hôte `an_open_looked_up_before_the_deletion_finds_the_file_gone`.
- **`Volume::cleanup` efface le fichier sous un `KSpinLock`.** Il écrit sur le disque et alloue en tenant `opened`,
  donc à DISPATCH_LEVEL, contre 06 §4. Trouvé en vérifiant les remarques. Corrigé par `f8e1b71` : l'effacement se
  fait sous le verrou de FCB, et le `KSpinLock` ne garde plus que les comptes.

## PR 152 : les métriques des polices

Commit relu par les bots : `6f892d2`. Évalué le 2026-11-20. Vortex a posté cinq remarques dont trois fois la même
(le débordement de `FirstChar + Count`, en remarque principale puis deux fois parmi celles « hors des lignes
changées ») ; Codex en a posté deux.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/sys/gdi.rs:261` | `first + count` fait le tour en u32 (profil `release`, sans contrôles de débordement) : la plage est vide, la largeur rend TRUE sans rien écrire ; `as u16` tranque un FirstChar au-dessus de 0xFFFF. | Fondé | `(first..first + count)` avec FirstChar = 0xFFFFFFFF et Count = 2 rend une plage vide, `copy_to_user` de zéro octet réussit et le service rend TRUE ; 0x10041 devient 0x0041. | Plage validée par `checked_add` et bornée à un WCHAR (`first <= 0xFFFF`, fin `<= 0x1_0000`), sinon FALSE et `ERROR_INVALID_PARAMETER`. |
| `kernel/win32k/src/gdi/fontobj.rs:435` | `italic_angle` va brut dans l'OTM : c'est le 16.16 de `post`, le champ veut des degrés entiers — 65536 fois trop grand pour une italique. | Fondé | `OutlineNumbers::italic_angle` porte le Fixed de `post` (doc du champ), et `OutlineTextMetricW32::italic_angle` est `int` en degrés. Tahoma Regular (angle nul) ne le montrait pas. | Converti en degrés, arrondi (`(v + 0x8000) >> 16`) ; test `an_italic_face_tells_its_angle_in_degrees` (Courier New italique). |
| `kernel/ntoskrnl/src/sys/gdi.rs:249` | `flOptions` est jeté sans regard : un `GCW_INDICES` rendrait des largeurs de caractères pour des index de glyphes, en réussissant. | Fondé | Les valeurs seraient des index, traités comme des caractères : une réponse fausse vaut pire qu'un échec. | Drapeaux inconnus, `GCW_INDICES` et les flottants sans `GCW_NOFLOAT` refusés (FALSE, `ERROR_INVALID_PARAMETER` ; `ntgdityp.h` : WIN32 0x1, NOFLOAT 0x2, INDICES 0x8). |
| `abi/src/gdi.rs:960` (Codex) | Le remplissage vient après la PANOSE : le header de ReactOS pose `otmFiller` à 64 et la PANOSE de dix octets à 65, chaque composante lue est donc décalée d'un octet. | Fondé | `sdk/include/psdk/wingdi.h` de 0.4.16 : `BYTE otmFiller; PANOSE otmPanoseNumber;` — la structure avait `panose` à 64. | `filler: u8` puis `panose` (65), l'octet d'alignement explicite ; testé (`filler` 0, composante de famille 2 pour Tahoma). |
| `abi/src/gdi.rs:987` (Codex) | Le souligné rend sa position et sa taille échangées : le header pose `otmsUnderscoreSize` avant `otmsUnderscorePosition`. | Fondé | Le header de 0.4.16 a bien la taille (192) puis la position (196) — l'ordre inverse du barré. | Champs remis dans l'ordre, offset testé à 192. |

Manqués :

- **La structure comptait `otmpVersion` et `otmpNotice`.** Le header de ReactOS 0.4.16 s'arrête au quatrième nom
  (`otmpFullName`) : 216 octets, pas les 224 de l'ABI de Windows (six noms). Les champs de plus n'étaient jamais lus
  — la `gdi32` épinglée n'en a pas — mais la taille était fausse. Trouvé en vérifiant les deux remarques de Codex
  contre `wingdi.h`. Corrigé avec elles : quatre noms, 216 octets, `size_of` testé.

## PR 155 : la croissance de pile et le filtre de débogage

Commit relu par le bot : `d3aa0c8` (puis `6db467c`, hors des lignes changées). Évalué le 2026-11-20. Trois remarques.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/mm/src/address_space.rs:700` | L'accès mémoire sur une page committée de la pile devient une réussite silencieuse : `allocate` ne rend pas `STATUS_ALREADY_COMMITTED` sur une page déjà committée — `VadNode::commit` rend un changement dès que la protection diffère, et `map_commit` réécrit la page à READWRITE. Le chemin AV du `page_fault_hook` passe donc par là : une écriture dans une page PAGE_NOACCESS de la réserve de la pile réussit, et la limite suit. | Fondé | `virtual_alloc::allocate` → `VadNode::commit(start, end, protect)` : une page committée rend `PageChange { old_state: Committed, old_protect }` et `map_commit` appelle `m.protect_page(va, protect)` — jamais `ALREADY_COMMITTED`. L'écriture d'une page NOACCESS de la réserve réusissait en silence. | `MiCheckForUserStackOverflow` fidèle : l'extension ne se fait que par une faute de garde ; une violation d'accès dans la réserve délivre `STATUS_STACK_OVERFLOW` (`AddressSpace::stack_overflow`, la réserve lue du TEB), sans commiter ni reprendre. L'allocation-rewrite a disparu. Test de régression dans le smoke : `noaccess.exe` commite une page PAGE_NOACCESS sous sa limite et écrit dedans — le processus doit finir sur `STATUS_STACK_OVERFLOW` (l'écriture réusissait et le fil tournait à l'infini avant). |
| `docs/compat/applications.md:397` | « la page du tas que Windows tient projetée » : le nom de marque, que CLAUDE.md écarte au profit de « compatible XP ». | Fondé | La règle de rédaction du dépôt. | « la page du tas que la cible tient projetée ». |
| `kernel/ntoskrnl/src/main.rs:4580` | Le résultat du filtre pour le niveau 2 (`store_eax(status(14))`) est écrasé par `NtCreateDirectoryObject(...).store_eax(status(14))` du même test : `statuses[14]` porte le statut du répertoire, et l'assertion `(1, 0)` passe quel que soit le filtre. | Fondé | Les deux appels du même test écrivent le slot 14, et l'assertion tourne après tout le programme. | Le filtre va au slot 28 (le vecteur des statuts élargi à 29), l'assertion `(statuses[7], statuses[28]) == (1, 0)` ne passe plus que si le niveau 2 est filtré. |

## PR 156 : les verrous de plages d'octets (NtLockFile)

Commits relus par les bots : `d3ea9a6`, puis `4ca2cae` et `a68386b` (Vortex seul). Évalué le 2026-11-21. Sur
`d3ea9a6`, Vortex a posté deux fois la même remarque (en ligne, puis parmi celles « hors des lignes changées ») ;
Codex l'a postée aussi. Sur les deux commits suivants, Vortex a ajouté une remarque, en ligne puis en double, et
a reposté deux fois la première, déjà corrigée.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/sys/file.rs:475` | Le neuvième argument de NtReadFile et NtWriteFile est un `PULONG Key` optionnel : son adresse sert de clé, et un processus voit refuser ses propres E/S sur une plage qu'il a verrouillée avec cette clé. | Fondé | `transfer` passait `key`, l'adresse, à `File::lock_owner`. ReactOS 0.4.16 (`io/iomgr/iofunc.c`, NtReadFile et NtWriteFile : `IN PULONG Key OPTIONAL`, `if (Key) CapturedKey = ProbeForReadUlong(Key)`). Le cas « read with another key » de `lock1.c` ne passait que parce que l'adresse diffère de 0. `kernel32` passe NULL : aucune application touchée. | `4ca2cae` : la clé lue par `UserPtr::<u32>` (0 sans pointeur). `LOCK1.EXE` verrouille avec la clé 7 puis lit et écrit par un pointeur vers 7 (accepté ; refusé sans le correctif, vérifié), sans clé et par un pointeur vers 8 (refusés). |
| idem (hors des lignes changées) | La même, en double. | Fondé | Voir la ligne précédente. | `4ca2cae`. |
| idem (Codex, P2) | La même. | Fondé | Voir la première ligne. | `4ca2cae`. |
| `kernel/ntoskrnl/src/sys/file.rs:483` (sur `4ca2cae`) | Une E/S refusée par un verrou rend `STATUS_FILE_LOCK_CONFLICT` sans écrire le bloc d'état : y écrire l'échec et 0 octet. | Sans suite | ReactOS 0.4.16 : `vfatfs` (`rw.c`, VfatRead et VfatWrite) rend `STATUS_FILE_LOCK_CONFLICT` de façon synchrone, et `IopCompleteRequest` (`io/iomgr/irp.c`) ne copie `IoStatus` dans l'IOSB de l'appelant que si le statut n'est pas une erreur, ou pour une E/S en attente d'un fichier asynchrone : le bloc reste tel quel. | Rien. |
| idem (hors des lignes changées, sur `a68386b`) | La même. | Sans suite | Voir la ligne précédente. | Rien. |
| `kernel/ntoskrnl/src/sys/file.rs:481` (hors des lignes changées, sur `4ca2cae`) | La clé de NtReadFile et NtWriteFile prise comme une valeur, reposté. | Faux | Corrigé à ce commit : `transfer` lit la clé par `UserPtr::<u32>` (0 sans pointeur) avant `lock_owner`. Vortex a lui-même répondu « Fixed in 4ca2cae » à sa remarque d'origine. | Rien. |
| idem (sur `a68386b`) | La même, encore. | Faux | Voir la ligne précédente. | Rien. |

Aucun défaut manqué vérifié. Les dettes que la PR déclare (un verrou refusé sans FailImmediately n'attend pas ; le
mode de partage de CreateFile pas vérifié) ne sont pas des défauts du diff, et le bot ne les a pas relevées.

## PR 157 : Authenticode et le banc en session

Commit relu par les bots : `4cb8cad`. Évalué le 2026-11-21. Une remarque, postée par Vortex et par Codex.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/auth1.c:100` | Le résultat de WinVerifyTrust est imprimé, jamais vérifié, et le scénario ne l'attend pas : une régression de la vérification de confiance laisse `authenticode` vert, alors que la PR dit WinVerifyTrust à 0 vérifié. | Fondé | La sonde allait jusqu'à « PASS » quel que soit `trust` ; les étapes suivantes ne lisent que le certificat du signataire. Sans les DLL enregistrées, WinVerifyTrust rendait `0x80070057` et le scénario aurait passé. | `1026f1c` : la sonde s'arrête si `trust` n'est pas 0, et le scénario attend `[auth] WinVerifyTrust: 0`. |
| idem (Codex, P2) | La même. | Fondé | Voir la ligne précédente. | `1026f1c`. |

Aucun défaut manqué vérifié.

## PR 158 : les sous-menus du menu Démarrer (NtUserSetParent)

Commits relus : `e366e5c` (Vortex, Codex), puis `9014bc5` (Vortex, hors des lignes changées). Évalué le 2026-11-22,
après la fusion. Vortex a posté une remarque, reprise à la passe suivante ; Codex en a posté deux.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/sys/window.rs:905` | Le nouveau parent est pris dans la table de toutes les fenêtres : une fenêtre peut aller sous une fenêtre d'un autre bureau ou d'un autre thread ; refuser un parent d'un autre bureau, « comme co_UserSetParent » (le bot dit ne pas avoir pu le confirmer). | Sans suite | co_UserSetParent de ReactOS prend le parent par UserGetWindowObject, dans la table globale des handles, sans comparer ni les bureaux ni les threads ; co_IntSetParent ne vérifie que le processus de la fenêtre, comme Mino. | Aucune. |
| idem (sur `9014bc5`, hors des lignes changées) | La même. | Sans suite | Redite. | Aucune. |
| `kernel/win32k/src/winpos.rs:1632` (Codex, P1) | Une fenêtre qui se détruit dans son WM_SHOWWINDOW (FALSE) : `show_window` le voit et rend la main, mais `set_parent` continue et lie le handle mort en tête des enfants du nouveau parent ; leur liste s'y arrête, et les enfants qu'il avait déjà ne s'énumèrent plus. | Fondé | La liste des enfants est chaînée par handles (`state.child`, `next`), et `window::children` s'arrête au premier que `window::get` ne trouve plus. ReactOS ne vérifie rien non plus après le SW_HIDE (co_IntSetParent), mais y tient la fenêtre par une référence ; chez Mino, son handle a déjà quitté `WINDOWS`. | `e0b1b85` : après le SW_HIDE, la fenêtre et le nouveau parent doivent vivre, sinon `ERROR_INVALID_WINDOW_HANDLE` sans rien lier. Scénario `set-parent` (`tests/native/setpar1.c`, étape 2) : sans le correctif, P n'avait plus d'enfant (vérifié par mutation). |
| `kernel/win32k/src/winpos.rs:1587` (Codex, P2) | La remontée des parents s'arrête après 1 024 maillons et conclut « pas un descendant » : sous un descendant aussi profond, SetParent fait un cycle, que les parcours récursifs des enfants suivent sans fin dans le noyau. | Fondé | `is_self_or_descendant` rendait `false` à la fin de sa boucle, et rien ne borne la profondeur à la création. ReactOS remonte sans limite (`while (pWndExam)`). | `e0b1b85` : une chaîne plus longue que la limite compte pour un descendant (`chain_reaches`) ; test hôte `a_parent_chain_past_the_limit_counts_as_a_descendant` (vérifié par mutation). |

Aucun défaut manqué vérifié.

## PR 159 : les sections de données paginées à la demande

Commit relu par les bots : `ea11f71`. Évalué le 2026-11-22, après la fusion. Vortex a posté une remarque, Codex deux.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/mm/src/section.rs:460` | `read_in` ne regarde pas combien d'octets le lecteur a lus : une lecture courte au milieu du fichier (une lecture partielle d'Io, un fichier raccourci depuis la création du segment) laisse des zéros, gardés comme son contenu ; en faire une erreur, ou ne compléter de zéros que jusqu'à la taille du fichier. | Sans suite | MmMakeSegmentResident de ReactOS ignore aussi la longueur lue (`Iosb.Information`) et prend STATUS_END_OF_FILE pour une réussite ; ses pages arrivent à zéro. Io ne rend moins qu'à la fin du fichier ; un fichier raccourci se lit jusqu'à sa nouvelle fin, des zéros après, comme le dit le commentaire du code. | Aucune. |
| `kernel/mm/src/address_space.rs:583` (Codex, P1) | Deux fautes sur une même page : la première lit le fichier verrou relâché, la seconde lit et projette la page ; à la reprise, la première trouve la page présente et accessible, et `fault::resolve` y voit une faute sans cause : violation d'accès. Accepter la page déjà là, comme `AddressSpace::copy`. | Fondé | `fault::resolve` rend `AccessViolation` pour une page présente qui permet l'accès, en supposant que rien ne la projette entre la faute et le verrou de la VAD ; depuis cette PR, `access_fault` relâche ce verrou pour lire, et la lecture peut bloquer (sur le verrou du volume, par exemple). MmNotPresentFaultSectionView de ReactOS commence par MmIsPagePresent et rend alors STATUS_SUCCESS (« another thread could load the page »). | `23db3d6` : une faute qui reprend après une lecture et trouve la page présente avec les droits voulus réussit (`fault::pte_allows`) ; test hôte `a_page_mapped_meanwhile_allows_the_access_it_has_the_rights_for`. La course n'a pas de test : il faudrait une lecture qui bloque au bon moment, et `AddressSpace` n'a pas de tests hôte. |
| `kernel/io/src/file.rs:583` (Codex, P2) | Deux NtCreateSection du même fichier qui manquent l'un et l'autre la recherche font chacun leur segment ; `Cache::insert` remplace l'entrée de l'autre, et des vues partagées de l'une et de l'autre section n'ont pas les mêmes pages. | Fondé | `data_segment` fait `lookup`, `create`, puis `insert`, chacun sous sa propre prise du verrou : une préemption entre les deux (les services tournent interruptions actives) laisse passer l'autre. Des octets d'image se dédoublaient sans mal ; un segment ne le peut pas. | `36611e1` : `Cache::insert` rend, sous le même verrou, ce qu'une autre section du même fichier y a mis entre-temps (`data_segment` et `image_contents` le prennent) ; test hôte `the_second_of_two_sections_made_at_once_takes_the_first_ones_content` (vérifié par mutation). |

Aucun défaut manqué vérifié.

## PR 160 : SaveDC/RestoreDC, ExtCreatePen et l'effacement parent

Commit relu par les bots : `9997c91`. Évalué le 2026-11-21. Vortex a posté trois remarques, Codex trois (P2).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/gdi/pen.rs:58` | Le style stocké garde les bits PS_GEOMETRIC et ceux des embouts et jointures : le dessin compare le style à PS_SOLID et PS_NULL (dib.rs), et PS_GEOMETRIC \| PS_SOLID s'y dessine pointillé. | Fondé | `Self::create(style, …)` stockait le mot entier ; dib.rs:269 `let dotted = pen.style != PS_SOLID`. | Le style passe par `Pen::extended`, qui ne garde que ses quatre bits ; test `an_extended_style_keeps_only_its_base_style` (géométrique plein, les embouts partent, cosmétique non plein refusé). |
| `kernel/win32k/src/paint.rs:980` | Le bloc de doc de `expose` est resté sur la constante insérée (`# IRQL` attaché au const), et le COLOR_MENUBAR de class.rs se double. | Fondé | La doc (`/// # IRQL`) précédait le const, plus la fonction : `expose` perdait sa documentation, exigée des fonctions publiques du noyau. | Le const disparaît de paint.rs (celui de class.rs devient `pub(crate)` et sert qualifié) ; la doc revient sur `expose`. |
| `tests/boot/app-npp-interactive/scenario.txt:32` | Les clics répètent le même déplacement relatif depuis la position courante : le premier arrive sur le bouton, les suivants dérivent vers le bord. | Fondé | `move:` est relatif et rien ne ramène le curseur : le deuxième clic partait de (360, 358) vers (80, 316). | Seul le premier clic se déplace ; le bouton tient le même emplacement sur chaque page, les suivants ne font que press:1 release (commentaire récrit). |
| `kernel/win32k/src/gdi/dc.rs:246` (Codex) | Save/Restore ne touche pas aux attributs du propriétaire : la position courante et les origines se lisent chez lui (`current_position`, `logical_origin`), la restauration de `state.position` ne sert à rien. | Fondé | DC_vCopyState copie tout le `pdcattr` (`*pdcDst->pdcattr = *pdcSrc->pdcattr`) ; chez Mino, `current_position` lit `attr + offset_of!(DcAttr32, current)`. | Une pose garde aussi les octets des attributs (`SavedState.attrs`), et la restauration les écrit chez le propriétaire — sauf `vis_rect_region`, qui reste celle d'aujourd'hui (« Get/SetDCState() don't change hVisRgn field »). |
| `kernel/win32k/src/gdi/dc.rs:207` (Codex) | La pile de sauvegardes survit à la reprise du DC du cache : le prochain emprunteur hérite des niveaux du précédent. | Fondé | `take` réécrivait `state` seul, `disown` prenait `state` seul ; les poses restaient. | `clear_saves` dans `take` et `disown` ; la pile (et ses attributs) ne traverse plus un emprunt. |
| `kernel/win32k/src/gdi/dc.rs:280` (Codex) | Le bitmap d'un DC en mémoire revient par affectation directe : la surface gardée reste marquée choisie, l'ancienne jamais libérée, la région visible et le drapeau DIBSECTION décrivent l'ancienne. | Fondé | `select_bitmap` fait `select`/`deselect`, cale `vis` à la taille et pose DC_DIBSECTION ; l'affectation shuntait tout. | La restauration passe par la sélection : `select` de la surface sauvée, `deselect` de l'ancienne, `vis` à sa taille (`restore_state(hdc, …)`). |

Aucun défaut manqué vérifié.

## PR 161 : les procédures de l'autre jeu de caractères (CALLPROCDATA)

Commits relus par Vortex : `bef39ad`, puis `4e417c0`. Évalué le 2026-11-22. Vortex a posté une remarque, puis l'a
reprise à la passe suivante parmi celles « hors des lignes changées » ; la revue de Codex a échoué (limite d'usage),
sans remarque.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/callproc.rs:99` | La recherche du cache de `get` ignore le processus : pour une classe du système partagée comme Edit, un second processus reçoit de GetClassInfoA le handle du premier, que ValidateCallProc de `user32` refuse et qui meurt avec le premier. | Partiellement fondé | Le défaut existe, pas par ce chemin. Comme dans ReactOS, chaque processus a ses classes (`ClassLists` dans son `PROCESSINFO`, Edit comprise : le `user32` de chaque processus l'enregistre), et la classe d'un contrôle se voit par la procédure du client du jeu demandé (`Class::seen_procedure`), sans procédure d'appel. Le chemin réel est GetClassLongA(GCLP_WNDPROC) de la fenêtre d'un autre processus : `user32` (IntGetClsWndProc) appelle NtUserGetCPD, qui ne regarde pas le processus (ni dans ReactOS, ni dans `window::call_procedure`) ; le handle de l'autre processus allait à la classe, qui le rendait ensuite au sien. ReactOS a le même défaut : UserSearchForCallProc ne compare pas `ppi`. | `48460d8` : la recherche compare aussi le processus (`CallProc::owner`) et le tas du bureau. Étape 7 de `ansictl1.c` : un second processus (`ANSICTL1.EXE child`) reçoit le sien de GetClassLongA de la fenêtre du premier ; sans la comparaison, il recevait celui du premier, que CallWindowProcA refusait (vérifié par mutation). |
| idem (sur `4e417c0`, hors des lignes changées) | La même, reprise. | Partiellement fondé | Redite. | `48460d8`. |

Manqués :

- **Un thread d'un autre bureau recevait un handle qu'il ne lit pas.** La procédure d'appel est dans le tas du bureau
  du thread qui l'a demandée ; la recherche ne comparait pas le tas, et un thread du même processus sur un autre
  bureau recevait un handle hors de la plage de son tas (`user32` : DesktopPtrToUser, puis
  ONEPARAM_ROUTINE_GETDESKTOPMAPPING, que Mino n'a pas ; CallWindowProcA rend 0). Vu en vérifiant la remarque ;
  Vortex l'évoque sur la PR 164 (« and desktop heap »). Corrigé par `48460d8` ; étape 7 de `ansictl1.c` (un thread
  sur `MinoOther`), vérifié par mutation.
- **SetWindowLong(GWLP_WNDPROC) rendait l'ancienne procédure dans le jeu de la procédure donnée.** Vu par Vortex et
  Codex sur la PR 164, qui contient ce code (voir sa section). Corrigé par `48460d8`.

## PR 162 : les entrées d'un nom long dans une suite d'emplacements libres

Commits relus par Vortex : `22c673a` (rien à corriger), puis `4177f2e`. Évalué le 2026-11-22. Une remarque ; la
revue de Codex a échoué (limite d'usage).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/applications.md:524` | « Le répertoire ne se trouvait ni par son nom long ni par son alias » : `FatVolume::find_entry` compare l'entrée 8.3 sans regarder les entrées de nom long qui la précèdent, et `NOGRAP~1` se trouvait encore ; seul le nom long, celui que PeaZip demande, échouait. | Fondé | `find_entry` : `let short = target.is_some_and(\|target\| ent[0..11] == target)`, où `target` vient de `short_name_11(name)`, indépendamment du nom long en cours. | `afb33aa` : la phrase dit que le nom long ne se trouvait plus, l'alias 8.3 si. |

Aucun défaut manqué vérifié.

## PR 163 : NtUserEnumDisplayMonitors

Commit relu par les bots : `9ec7ceb`, avec les PR 161 et 162 qu'elle contient. Évalué le 2026-11-22. Vortex a repris
la remarque du cache de la PR 161 ; Codex en a posté une sur une classe enregistrée avec une procédure d'appel.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/callproc.rs:66` | Le cache rend le handle d'un autre processus, si les classes globales sont partagées entre processus. | Partiellement fondé | Redite de la PR 161 : elles ne le sont pas (`ClassLists` par processus) ; le chemin réel est GetClassLong de la fenêtre d'un autre processus. | `48460d8` (PR 161). |
| `kernel/win32k/src/window.rs:2094` (Codex, P2) | Une classe enregistrée par RegisterClassA avec la procédure d'appel que GetClassInfoA a rendue pour une classe Unicode fait des fenêtres ANSI (son `CSF_ANSIPROC`) qui exécutent la procédure Unicode : le texte y arrive sans conversion. | Sans suite | ReactOS fait de même : NtUserRegisterClassExWOW garde la procédure d'appel comme procédure de la classe (« Never seen this yet »), IntCreateWindow prend son `pfnClientPrevious` et le jeu de la classe (`CSF_ANSIPROC`) ; pour SetClassLong, IntSetClassWndProc prend aussi le jeu de l'appelant. Seul IntSetWindowProc prend celui de la procédure d'appel. Ce que fait XP reste à confirmer. | Aucune. |

Aucun défaut manqué vérifié.

## PR 164 : la priorité de base d'un thread (ThreadBasePriority)

Commit relu par les bots : `981787e`, avec les PR 161 à 163 qu'elle contient. Évalué le 2026-11-22. Vortex a posté
quatre remarques, dont deux sur le code de la PR 161 et une sur celui de la PR 163 ; Codex deux, sur le code de la
PR 161.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/sys/monitor.rs:139` | EnumDisplayMonitors décale `lprcClip` et les rectangles rendus par le coin de la région visible du DC, et non par son origine (`DcState::origin`) : faux pour une fenêtre en partie couverte. | Sans suite | NtUserEnumDisplayMonitors de ReactOS prend la borne de `prgnVis` (REGION_GetRgnBox) pour les deux décalages ; Mino le suit, et son commentaire le dit. L'origine du DC est ce que dit la documentation de Win32. | Aucune. |
| `kernel/ps/src/ethread.rs:557` | La saturation survit à ProcessBasePriority : `EProcess::set_base_priority` met chaque thread à la base du processus sans l'effacer, et un thread TIME_CRITICAL se dit encore à 16 ; effacer la saturation, ou tirer la valeur de la base réelle. | Partiellement fondé | L'incohérence existe, la correction proposée est fausse : KeSetPriorityAndQuantumProcess de ReactOS garde la saturation (KeQueryBasePriorityThread rend ±16 tant qu'elle dure) et décale chaque thread de l'écart du processus, un thread saturé au haut ou au bas de la nouvelle classe, sans le bouger s'il reste dans la même. Le défaut est que `set_base_priority` (M5, étape 8) mettait tout thread à la base du processus, son incrément perdu, saturé ou non. | `e484a94` : `set_base_priority` décale chaque thread comme KeSetPriorityAndQuantumProcess (`ethread::rebased_priority`, sous le verrou du dispatcher : `ke::sched::rebase_priority`), et ne fait rien si la base ne change pas. Test hôte `a_process_priority_change_moves_its_threads` ; étape 4 de `prio1.c` (THREAD_PRIORITY_HIGHEST reste deux au-dessus du processus baissé à 6, TIME_CRITICAL reste à 15 quand il passe à 4), qui échoue sans le correctif (vérifié). |
| `kernel/win32k/src/callproc.rs:100` | Le cache ignore le processus et le bureau ; une classe globale (`CLS_GLOBAL`) étant partagée entre processus, le second reçoit le handle du premier. | Partiellement fondé | Redite de la PR 161 : une classe `CLS_GLOBAL` n'est pas partagée entre processus. Le bureau compte, lui (voir les manqués de la PR 161). | `48460d8` (PR 161). |
| `kernel/win32k/src/window.rs:639` | SetWindowLong(GWLP_WNDPROC) d'une procédure d'appel remplace `ansi` par le jeu de la procédure donnée avant de calculer l'ancienne : un appelant ANSI qui rend une procédure Unicode par un handle `CPD_A2U` reçoit l'ancienne procédure vue en Unicode. | Fondé | IntSetWindowProc de ReactOS prend l'ancienne (IntGetWindowProc, avec l'`Ansi` de l'appelant) avant de lire le jeu de la procédure d'appel ; Mino passait le jeu remplacé à `replace_procedure` et à `seen_by_client`. À l'étape 5 de `ansictl1.c`, SetWindowLongA qui rend la procédure d'appel recevait une procédure d'appel de la sous-classe ANSI, et non la sous-classe elle-même. | `48460d8` (PR 161) : `replace_procedure` prend le jeu de l'appelant (`caller_ansi`) pour l'ancienne procédure ; test hôte `the_old_procedure_is_seen_in_the_callers_set`, étape 5 de `ansictl1.c` (vérifié par mutation). |
| `kernel/win32k/src/window.rs:2094` (Codex, P2) | La même que sur la PR 163 (RegisterClassA d'une procédure d'appel). | Sans suite | Redite de la PR 163. | Aucune. |
| `kernel/win32k/src/window.rs:637` (Codex, P2) | La même que celle de Vortex sur `window.rs:639`. | Fondé | Voir plus haut. | `48460d8` (PR 161). |

Aucun défaut manqué vérifié.

## PR 174 : les bitmaps de 24 bits et les DIB sections de 1 bit

Commit relu par les bots : `cbb4631`. Évalué le 2026-11-23. Vortex a posté deux remarques, Codex une (P2).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/applications.md:806` | Les temps du parcours de PeaZip (l'archive ouverte en 26 s, extraite en 67 s, le scénario en 287 s), repris par `docs/passation.md`, ne sont pas ceux de la description de la PR (4 s, 27 s, 180 s) : les accorder sur un seul run. | Fondé | Les deux jeux de chiffres viennent de runs différents, et aucun n'est daté. Un run de la branche corrigée (AMD) donne « route step: opened, after 21 s », « extracted, after 63 s », et 306 s pour le scénario : la doc était proche, la description venait d'un run plus rapide. | `0179f84` : la doc et la passation donnent les temps de ce run, comptés depuis le début du parcours. |
| `kernel/win32k/src/gdi/dibits.rs:529` | GetDIBits de 1 bit met le bit d'après la couleur du pixel (`to_monochrome(...) == WHITE`), et non d'après son index : une DIB section de 1 bit dont la table est blanc puis noir revient inversée, puisque `get_dibits` rend sa table. Prendre `nearest_index(palette, …)`, comme en 4 et 8 bits, et tester une table inversée. | Fondé | `get_dibits` rend la table d'une surface `Format::Indexed` de la même profondeur ; la branche 1 bit d'`encode_lines` l'ignorait. ReactOS traduit vers la table de la DIB par la couleur la plus proche (GreGetDIBitsInternal, EXLATEOBJ_iXlateRGBtoPal ; CreateDIBPalette fait une palette `PAL_INDEXED`, pas `PAL_MONOCHROME`). Sur la table par défaut (noir, blanc), `nearest_index` et `to_monochrome` ne diffèrent que pour une somme des composantes de 383. | `0179f84` : `nearest_index` pour 1 bit aussi ; test hôte `a_one_bit_dib_takes_the_index_of_its_table`, qui échoue sans le correctif (vérifié). `bitmap-24`, `icons`, `cursor`, `notepad-saveas` (AMD, Intel) et `app-peazip` passent. |
| `kernel/win32k/src/gdi/surface.rs:504` (Codex, P2) | La même. | Fondé | Voir plus haut. | `0179f84`. |

Aucun défaut manqué vérifié.

## PR 176 : la fenêtre de PeaZip et sa fermeture

Commit relu par les bots : `edaafb9`, avec les PR 173 et 174 qu'elle contient. Évalué le 2026-11-23. Vortex a posté
une remarque, Codex une (P2), sur le code de la PR 174.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/gdi/dc.rs:324` | Le verrou de RestoreDC corrigé sans test qui l'aurait détecté, alors que la description dit que la PR ne corrige aucun bogue : ajouter un test hôte de RestoreDC avec un propriétaire, ou ne plus dire que c'est un correctif. | Faux | Le correctif est celui de la PR 173 (`183d5eb`), fusionnée sous cette branche ; son test est dans le diff relu : le scénario `save-restore-dc` (`tests/native/savedc1.c`, AMD et Intel : SaveDC et RestoreDC sur un DC de fenêtre et un DC en mémoire), qui se fige sans le correctif (vérifié sur la PR 173). La description parle des commits propres à la PR 176. Un test hôte ne le peut pas : le gel vient de `copy_to_user` vers le propriétaire, verrou tenu. | Aucune. |
| `kernel/win32k/src/gdi/surface.rs:504` (Codex, P2) | GetDIBits de 1 bit ignore la table de la DIB section. | Fondé | Redite de la PR 174. | `0179f84` (PR 174), fusionné dans la PR 176 (`22d4048`). |

Aucun défaut manqué vérifié.

## PR 177 : le DC du parent (les textes de msiexec)

Commit relu par Vortex : `d7a32a0`. Évalué le 2026-11-23. Une remarque ; Codex n'en a pas posté.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/dce.rs:253` | La région d'un DC `DCX_PARENTCLIP` est celle du parent entier, pas coupée au rectangle de la fenêtre, alors que le DC est à l'origine de la fenêtre : ce qu'on y peint (WM_ERASEBKGND d'un pinceau non nul, du texte) sort de la fenêtre ; la couper à sa zone cliente (ou à la fenêtre avec `DCX_WINDOW`). | Sans suite | C'est ce que fait ReactOS : DceUpdateVisRgn prend `DceGetVisRgn(Parent, …)` et ne le coupe qu'à `hrgnClip` ; DceSetDrawable pose l'origine et `erclWindow`, qui ne coupe rien (CLIPPING_UpdateGCRegion ne le lit pas). Win32 le documente pour `CS_PARENTDC` : l'enfant peut peindre sur son parent. L'exemple ne tient pas : le DC de WM_ERASEBKGND et celui de BeginPaint sont coupés à la région à repeindre de la fenêtre (`DCX_INTERSECTRGN`, `paint::erase_background`, `paint::begin_paint`), et DefWindowProc de `user32` efface la zone cliente, pas la boîte du DC, pour une classe `CS_PARENTDC` (« can't use GetClipBox with a parent DC »). | Aucune. Le test de la région est le scénario `msi-dialog-text`. |

Aucun défaut manqué vérifié.

## PR 206 : `C:\Program Files` fait par `minoinit`, le parcours de SumatraPDF

Commits relus par Vortex : `743cff8` et `4136dae` (rien à corriger), puis `9ad7ccd` (la fusion de main, PR 203).
Évalué le 2026-12-03. Une remarque, sur du code inchangé depuis `743cff8`, que Vortex avait approuvé deux fois,
puis répétée à `1f21eb5` (l'évaluation, poussée avant la réponse dans le fil) ; Codex n'en a posté aucune.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/minoinit.c:561` | CreateDirectoryW rend aussi ERROR_ALREADY_EXISTS quand un fichier occupe le chemin ; `make_named_directory` l'accepte comme un répertoire, et `minoinit` redémarre avec un `%ProgramFiles%` inutilisable : vérifier que ce qui existe est un répertoire. | Sans suite | Le fait est vrai, mais c'est ce que fait ReactOS : InitializeProgramFilesDir de `syssetup` (`dll/win32/syssetup/install.c`) n'échoue sur CreateDirectoryW que si `GetLastError() != ERROR_ALREADY_EXISTS`, sans regarder ce qui existe. Aucun chemin de Mino n'y mène non plus : `minoinit` ne tourne qu'au premier démarrage, sur un disque construit par `xtask` (`tools/mkfat`) où rien ne s'appelle `Program Files` ; et si un fichier y était, le scénario `program-files` le dirait (`progdir1` : « FAIL … is not a directory »). | Aucune ; réponse dans le fil. |
| idem (sur `1f21eb5`, hors des lignes changées) | La même. | Sans suite | Redite. | Aucune. |

Aucun défaut manqué vérifié.

## PR 211 : les crochets de bas niveau (WH_KEYBOARD_LL, WH_MOUSE_LL)

Commit relu par Vortex : `d4d0d3f`. Évalué le 2026-12-05. Deux remarques ; Codex n'en a posté aucune. La PR 212
(`9f3ff13`, NtUserGetKeyNameText), empilée sur elle, est approuvée sans remarque. ReactOS lu à `51bfc703`
(`win32ss/user/ntuser/mouse.c`, `cursoricon.c`, `msgqueue.c`, `hook.c` ; `dll/directx/wine/dinput/mouse.c`).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/win32k/src/mouse.rs:359` | Le point d'un mouvement est calculé sous un premier verrou et rangé sous un second, après les crochets, attendus jusqu'à 300 ms verrou lâché : un SetCursorPos fait entre-temps est recouvert, et le WM_MOUSEMOVE part du point périmé. Relire l'état sous le second verrou. | Sans suite | Le fait est vrai : `process_mouse_input` range `(x, y)` sans regarder si l'état a changé pendant les crochets. Mais ReactOS fait de même. UserSendMouseInput calcule le point de `gpsi->ptCursor` avant les crochets ; UserSetCursorPos appelle co_MsqInsertMouseMessage, dont co_HOOK_CallHooks(WH_MOUSE_LL) attend dans co_MsqSendMessage verrou de USER lâché (UserLeaveCo, KeWaitForMultipleObjects, UserEnterCo), puis range `gpsi->ptCursor = pt`. Le WM_MOUSEMOVE porte le point de l'entrée, pas un point périmé. Le cas est atteignable : en mode exclusif, le `dinput` de Wine ramène le curseur au centre depuis GetDeviceState ou GetDeviceData (`warp_check`), dans le thread de l'application, pendant que le RIT peut attendre son crochet. | `bc73357` : la fenêtre décrite dans `process_mouse_input` et dans `compat/m8-directinput.md`, avec son effet sur la souris exclusive (pas encore essayée) ; réponse dans le fil. |
| `kernel/win32k/src/sent.rs:382` | La documentation de `send_hook` dit qu'un appel échu ne sera pas fait plus tard. Or `withdraw` ne retire qu'un appel encore dans la file : déjà pris par `dispatch_one`, il va au bout et sa valeur est perdue. Le documenter, ou marquer l'appel abandonné pour que `dispatch_one` le saute. | Fondé | La documentation contredisait le code ; `compat/m8-directinput.md` aussi. Le comportement est celui de ReactOS : à l'échéance, co_MsqSendMessage ne retire qu'un message encore dans `SentMessagesListHead`. La seconde correction proposée ne changerait rien : un appel encore dans la file est déjà retiré sous le verrou de la file, et un appel commencé ne peut plus être sauté. | `bc73357` : la documentation corrigée dans `sent.rs` et `compat/m8-directinput.md` ; réponse dans le fil. |

## PR 216 : le parcours d'OpenOffice

Commit relu par les bots : `ed5f8ac`. Évalué le 2026-12-06. Vortex a posté une remarque, Codex aucune. La PR 215
(`1c3d007`, `minoinit` enregistre `ole32` d'abord), sous elle, n'en a eu aucune.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/appbench.c:605` (et le pas `close` d'un parcours, ligne 905) | Une fermeture réussit dès que le processus lancé par le banc a fini, sans terminer ceux de sa famille qui vivent encore. Un `soffice.bin` survivant devient alors un ancien au `note_elders` suivant ; le Writer rouvert lui confie sa demande, ses fenêtres sont hors de la famille, et la recherche attend jusqu'au délai. Terminer la famille après une fermeture réussie aussi, ou dire pourquoi rien ne survit. | Inatteignable | C'est vrai du code : après `WaitForSingleObject(process.hProcess, 15000) == WAIT_OBJECT_0`, rien ne termine les autres. Mais l'effet demande qu'un démarrage suivant confie sa demande à un survivant. Le seul lanceur des dix programmes, le `soffice.exe` d'OpenOffice, attend `soffice.bin` et finit après lui : à chacune des cinq fermetures réussies des runs (trois sur AMD, deux sur Intel), win32k journalise « process … (soffice.bin) ended », puis « process … (soffice.exe) ended », avant « closed ». Les autres programmes sont un seul processus quand ils se ferment (les greffons du GIMP finissent avant lui), sauf PeaZip : ses premières fermetures passent par `terminate_program` (il ne se ferme pas seul), et son dernier démarrage (`-ext2folder`) finit seul avant le pas `close`. Celui-là peut laisser des processus (win32k ne journalise pas la fin d'un processus de console), mais c'est le dernier pas du parcours. Si un survivant prenait la demande, le pas finirait par « route still running after », qui est interdit : ce serait un échec, pas un faux succès. | Le commentaire de `close_window` le dit (`9822f1a`). |

Aucun défaut manqué vérifié.

## PR 218 : l'unité 4 (les PR 215 et 216 vers main)

Commit relu par Vortex : `527d218` (`mg-stack-4`, après la fusion de main). Évalué le 2026-12-06. Vortex a posté
quatre remarques, sur le code des PR 215 et 216 ; Codex n'en a posté aucune. La description de la PR reprend la
remarque restée ouverte sur la PR 216.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/appbench.c:463` | `take_family` repart de la racine à chaque instantané. Si un enfant intermédiaire finit après avoir lancé un petit-enfant qui lui survit, l'instantané suivant ne le liste plus, le petit-enfant n'est plus rattaché, et le nettoyage le manque. Garder les descendants déjà trouvés. | Inatteignable | C'est vrai de la fonction : un processus dont le parent a fini, et dont l'objet est parti, n'a plus de chemin jusqu'à la racine (qui garde son PID, car `process.hProcess` la tient). Mais dans les dix programmes, les fenêtres cherchées et fermées sont celles de la racine ou de ses enfants (`soffice.bin`, enfant de `soffice.exe`). `terminate_program` ne rencontre que la racine vivante et ses enfants : les `cmd.exe` de PeaZip (le seul autre processus est la racine), `soffice.bin` sur Intel, et chez Dev-C++ le programme qu'il a lancé (sa compilation est alors finie). | Aucune. |
| `tests/native/appbench.c:468` | Quand la racine et 63 descendants remplissent `family`, la boucle cesse d'en ajouter sans rien dire, et `terminate_program` laisse les autres. Détecter le dépassement. | Inatteignable | C'est vrai de la fonction, mais aucune famille n'en approche. OpenOffice en a deux processus. Le GIMP interroge ses greffons un à un (le journal redonne le même PID 184 à chacun). La compilation de Dev-C++ (`mingw32-make`, `cmd`, `gcc`, `cc1`, `as`, `ld`) en a moins de dix à la fois. | Aucune. |
| `tests/native/appbench.c:487` | Un membre qui finit entre l'instantané et `OpenProcess(PROCESS_TERMINATE, …)` peut laisser son PID à un autre processus, que le banc terminerait. Garder et vérifier un handle de chaque membre. | Inatteignable | La course existe entre deux appels du même thread. Pour qu'elle nuise, il faut que l'objet du membre soit détruit dans cette fenêtre (son parent tient en général le handle de CreateProcess) et qu'un autre processus y soit créé. Pendant les pas du banc, seuls les processus du programme en créent : le banc est le shell de la session, `userinit` a fini, et pendant un parcours les journaux des runs ne montrent que des threads du programme et de `rpcss` (lancé avant le banc, il prend des threads pour le COM d'OpenOffice et de SumatraPDF). Un remplaçant aurait donc pour parent un membre de la famille, et le terminer est voulu. | Aucune. |
| `tests/native/oleclip1.c:233` | Les champs de `factory` sont imprimés même si `CoGetPSClsid` échoue, alors qu'il ne garantit pas de l'avoir écrit : c'est une lecture de pile non initialisée. N'imprimer que si `found` réussit, ou initialiser. | Fondé | Le `CoGetPSClsid` de ReactOS (`dll/win32/combase/combase.c`, que `ole32` réexporte) rend `REGDB_E_IIDNOTREG` sans écrire `*pclsid` quand la clé `Interface\{IID}\ProxyStubClsid32` manque : `get_ps_clsid_from_registry` sort avant `CLSIDFromString`. Ce chemin est celui pour lequel la ligne existe. Le run de mutation de la PR 215 (`ole32` pas enregistré) l'a pris et a imprimé « 80040155: {00000000-0000-0000-0000-000000000000} » : des zéros, restés là par hasard. | `factory` est mis à zéro (`987e51b`). Aucun test ne peut le montrer, puisque les octets non initialisés valaient déjà zéro ; le scénario `ole-clipboard` passe. |

## PR 221 : l'ICD Mesa sur le disque d'un scénario, le triangle de Direct3D 9

Commit relu par Vortex : `f1f3d0b` (avec `9f8fa79`). Évalué le 2026-12-06. Une remarque ; Codex n'en avait pas
encore posté. Vortex a relu ensuite `629571c` (le correctif et cette évaluation) : rien à corriger.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/d3d1.c:194` | La sonde jette le HRESULT d'`IDirect3DQuery9_Issue` : s'il échoue, GetData rend S_FALSE jusqu'au bout des 120 s, et la sonde dit « the frame is presented: 1, after 120000 ms » au lieu de l'appel qui a échoué ; vérifier le résultat et finir sur « FAIL Issue ». | Partiellement fondé | Le résultat est bien jeté. L'effet décrit est faux : le `d3d9` épinglé ne fait pas attendre une requête jamais émise. wined3d rend `WINED3DERR_INVALIDCALL` pour une requête dans l'état `QUERY_CREATED` (`wined3d_query_get_data`, `dll/directx/wine/wined3d/query.c`), et `d3d9_query_GetData` (`dll/directx/wine/d3d9/query.c`) change ce `D3DERR_INVALIDCALL` en S_OK. Un Issue raté passerait donc tout de suite pour une trame présentée ; seuls les pixels de la capture le verraient. La correction proposée est la bonne. | `ec85ec1` : la sonde imprime le résultat (« Issue(END) ») et finit sur « FAIL Issue » ; le scénario attend « Issue(END): 0 ». |

Aucun défaut manqué vérifié.

## PR 224 : le débit de Direct3D 9 à 800×600

Commit relu par Vortex : `06a8abc` (la PR entière, après la fusion de `main`). Évalué le 2026-12-06. Quatre
remarques ; Codex n'en avait pas encore posté.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-direct3d.md:239` | « StretchDIBits et la scène vont 20 à 60 fois moins vite » : la table donne 124 à 182 ms contre 4,5 à 13 ms pour StretchDIBits, soit 10 à 40 fois ; 20 à 60 ne vaut que pour la scène. | Fondé | La phrase contredisait la table voisine. Pour la scène, la table donne 0,5 à 1,3 contre 27 à 35 images par seconde : 20 à 70 fois. | `4ad6b90` : 9 à 40 fois pour StretchDIBits (un run sous TCG l'a donné depuis à 116 ms), 20 à 70 pour la scène. |
| `tests/native/d3d2.c:130` | `wait_frame` attend la requête sans fin : une trame que le thread de wined3d ne finit pas laisse la sonde tourner jusqu'au délai de 900 s du scénario, sans « [fps] FAIL ». | Fondé | La boucle de GetData n'avait pas d'échéance, alors que celle de `d3d1.c` s'arrête à 120 s. | `4ad6b90` : 120 s par trame (`FRAME_LIMIT_MS`), puis « FAIL a frame not done in time ». Vérifié avec l'échéance à 0 : le scénario échoue sur ce marqueur. L'échéance est comptée par GetTickCount, comme dans `d3d1.c`, dont le retard sous TCG ne fait que l'allonger. Comptée d'abord par QueryPerformanceCounter, on lui prêtait un débit cinq fois moindre avec WHPX : c'était faux, les deux chiffres venaient de deux runs (mesuré par `claude/qpc-polling`, voir `compat/m8-direct3d.md`). |
| `tests/native/d3d2.c:233` | La mesure de StretchDIBits dure 4 s (`MEASURE_MS / 2`), alors que l'en-tête de la sonde et la PR disent 8 s pour chacune. | Fondé | | `4ad6b90` : l'en-tête, `compat/m8-direct3d.md`, la passation et la PR disent 4 s pour StretchDIBits. |
| `xtask/src/qemu.rs:83` | Un `QEMU_ACCEL` vide donne `-accel ""` à QEMU, qui refuse de démarrer, au lieu de TCG. | Fondé | `std::env::var` rend `Ok("")` pour une variable vide. | `eaba1af` : `accelerator` tient une valeur vide (de `--accel` comme de `QEMU_ACCEL`) pour absente ; test `the_flag_names_the_accelerator_before_the_variable_and_empty_is_none`, qui échoue si la variable vide passe. |

Aucun défaut manqué vérifié.

Relu le 2026-12-07, la PR fusionnée : une remarque de plus sur `06a8abc`, que l'évaluation avait manquée, et deux
sur `b91bee6`.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-direct3d.md:267` | « à 0,5 % près » ne tient pas : l'hôte va de 10,30 à 11,60 s (1,30 s) quand le compteur va de 10 334 à 11 601 ms (1 267 ms), 2,5 % de moins. | Partiellement fondé | Les chiffres sont ceux de deux intervalles entre des lignes de la sonde, pas les bornes d'un seul. Lignes horodatées par l'hôte : 10,297 s d'hôte pour 10 334 ms du compteur (première trame et mesure des trames vides), 11,599 s pour 11 601 ms, 11,292 s pour 11 340 ms, soit 0,4 % au plus. La phrase se lisait bien comme un seul intervalle. | `f14764a` : la phrase donne les trois intervalles. |
| `docs/compat/m8-direct3d.md:214` | « 120 s au plus » par trame n'est pas une borne en temps réel sous TCG : `wait_frame` compte par GetTickCount, qui y avance de 65 % du temps réel, soit environ 185 s ; la passation le répète. | Fondé | `wait_frame` compare `GetTickCount() - start` à `FRAME_LIMIT_MS`. | `f14764a` : « 120 s du compte de ticks au plus », davantage en temps réel quand il retarde, dans la page et la passation. |
| `docs/revues/mergestorm-vortex.md:63` | « Elles sont 16 sur 52 » ne suit plus le bilan recomposé : 28 remarques sans suite sur 115. | Fondé | Le texte datait d'un bilan de 52 remarques ; « 14 ont donné un correctif » aussi. | `f14764a` : 28 sur 115, la part des remarques fondées (63 sur 115, puis 65 sur 118 avec cette évaluation) ; le compte des correctifs est retiré. |

## PR 227 : le temps d'interruption suit le TSC (ADR-026)

Commit relu par Vortex : `bf85215` (la PR entière). Évalué le 2026-12-07, après la fusion. Une remarque ; Codex n'en
a posté aucune. La correction va dans la PR 229, qui ajoute les mesures sous VirtualBox.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `CLAUDE.md:707` | « 51 à 65 % du TSC » : l'ADR-026 et la passation disent 51 à 64 % pour `smoke` ; 65 % est le compte de ticks de `d3d9-fps`. Le commentaire de `hal::timer` dit 51 à 68 %, qu'il faut accorder aussi. | Fondé | Les runs de `smoke` avec la trace temporaire ont donné 52, 56, 51 et 64 % du TSC. Dans `d3d9-fps`, GetTickCount avançait de 64 à 65 % du compteur de performance, et de 68 % avec l'ancienne horloge dans le run de mutation (2 810 ms contre 4 159). `CLAUDE.md` et `hal::timer` mêlaient les deux mesures sans le dire. | `CLAUDE.md` et l'en-tête de `kernel/hal/src/timer.rs` disent 51 à 64 % du TSC dans `smoke` (PR 229). Pas de test : ce sont des chiffres de documentation. |

Aucun défaut manqué vérifié.

## PR 231 : l'accélérateur du second critère du M8

Commit relu par Vortex : `604c56d` (la PR entière). Évalué le 2026-12-10, après la fusion. Une remarque. La
correction va dans la PR suivante, avec le choix du jeu D3D9 de référence.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/05-feuille-de-route.md:154` | Le critère accepte KVM, mais la mesure liée ne donne que TCG et WHPX, et la passation dit qu'`icd-build` n'a pas encore d'hôte Linux : `d3d9-fps` (`requires = icd`) n'y tourne pas. Dire que KVM n'est pas mesuré, ou le retirer du critère. | Fondé | `icd-build` refuse tout hôte autre que Windows (`xtask/src/icd.rs:308`) ; sans l'ICD, les scénarios `requires = icd` sont sautés. Aucun run sous KVM. KVM reste dans le critère : c'est la décision du mainteneur. | `8e9cca5` : le critère et `compat/m8-direct3d.md` disent que KVM n'est pas encore mesuré, et pourquoi. |

## PR 232 : les secteurs en mémoire et le cluster libre (`app-devcpp` sur un hôte chargé)

Commits relus par Vortex : `4f01f0d` (la PR entière), puis `a429aee`, `a773cea`, `5a52e8a` et `ba9a995` (cinq
passes). Évalué le 2026-12-10. Huit remarques, toutes sur la documentation : deux à la première passe, une à la
deuxième, trois à la troisième, une à la quatrième et une à la cinquième ; Codex n'a pas relu la PR (limite d'usage de
son compte).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `CLAUDE.md:686` | La ligne « à se déballer. Scénario `sequential-file` (`tests/native/seqfile1.c`). » répète la fin de la ligne 669, entre la phrase de Dev-C++ et le paragraphe de `minoinit`. | Fondé | Une ligne restée d'une ancienne fusion, avant la PR, mais juste après le texte qu'elle change. | `8ee07d1` : la ligne est ôtée. |
| `docs/compat/applications.md:1609` | « 70 à 77 % de ce qui reste » : la table donne 4,3 s sur 6,3 s sur AMD (environ 68 %) et 7,4 s sur 9,6 s sur Intel (77 %). | Fondé | Les temps exacts des runs profilés donnent 4 327 ms sur 6 284 (69 %) et 7 360 sur 9 613 (77 %) : la borne basse était fausse ; le bot calcule 68 % sur les chiffres arrondis de la table. La passation la répétait. | `8ee07d1` : la page donne les deux rapports et leurs temps exacts (69 et 77 %), la passation 69 et 77 %. |

Une remarque de plus sur `a429aee`, la seconde passe :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/applications.md:1592` | « `FatMount::write` y prend 1,1 s, contre 7,2 s » compare deux runs à des charges de l'hôte différentes (2,4 µs et 1,6 µs) ; le run des secteurs en mémoire seuls à 1,1 µs n'a que 5,1 s de services. Le rapport mêle la correction et la charge. | Fondé | La phrase disait le second hôte moins chargé, mais donnait le rapport comme l'effet de la correction. Ce que la charge n'explique pas : dans le run de la branche, `FatMount::write` (1,14 s) n'est presque plus que les écritures ATA (1,09 s pour tout le run), quand le calcul faisait 5,4 s ; et NtWriteFile passe de 1,90 ms (secteurs en mémoire seuls, hôte à 1,1 µs) à 0,53 ms (hôte à 1,6 µs), la charge jouant contre la correction. | `85bdb08` : la page donne ces deux comparaisons, et dit que le rapport des 7,2 s aux 1,14 s mêle la correction et la charge. |

Trois remarques sur `a773cea`, la troisième passe :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/applications.md:1592` | « Ce run-là était sur un hôte plus chargé (2,4 µs) » : la phrase d'avant parle du run de la branche, à 1,6 µs ; « ce run-là » se lit comme lui, ou reste ambigu. | Fondé | « Ce run-là » désignait le run des secteurs en mémoire seuls, que la phrase d'avant ne nommait qu'en passant. | `73bbf66` : la phrase nomme le run, à 2,4 µs. |
| `docs/compat/applications.md:1619` | « 3 runs sur 7 avec les secteurs en mémoire » vaudrait pour la PR entière (les deux corrections), alors que « secteurs en mémoire » seul y désigne le cache seul. | Partiellement fondé | L'étiquette était ambiguë, mais la correction proposée est fausse : les sept runs mêlent les deux. Au premier lancement, Dev-C++ vit encore 15 s dans 1 run sur 4 avec les deux corrections et dans 2 sur 3 avec le cache seul (5 sur 7 sur `main`). | `73bbf66` : la page et la passation donnent les deux comptes ; la description de la PR aussi. |
| `docs/revues/mergestorm-vortex.md:525` | L'en-tête de la section dit deux remarques, quand le bilan en compte trois : dire trois, ou que la troisième vient d'une seconde passe. | Faux | La section le disait : « Une remarque de plus sur `a429aee`, la seconde passe », comme celle de la PR 224. | L'en-tête compte maintenant les trois passes, ce que la troisième demandait de toute façon. |

Une remarque sur `5a52e8a`, la quatrième passe :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/applications.md:1622` | « 1 run sur 4 avec les deux corrections » contredit la description de la PR, qui dit 3 runs sur 7 pour la branche ; donner la taille de l'échantillon si 1 sur 4 en est une partie. | Faux | La description a été corrigée avec la page (`73bbf66`), juste après la poussée de `5a52e8a` : le bot a lu l'ancienne. Elle dit depuis 1 sur 4 avec les deux corrections, 2 sur 3 avec les secteurs en mémoire seuls, 5 sur 7 sur `main`, comme la page, qui donne les deux tailles d'échantillon (4 et 3, les sept runs). | Aucune. |

Une remarque sur `ba9a995`, la cinquième passe (elle redit aussi, hors des lignes changées, celle de la quatrième,
comptée une fois) :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/revues/mergestorm-vortex.md:538` | « Ce qui ne dépend pas de la charge » : les 1,14 s viennent du run de la branche (1,6 µs), les 5,4 s de calcul du run des secteurs en mémoire seuls (2,4 µs) ; la comparaison dépend de la charge. Retirer cette formule, et « la charge n'explique pas 5,4 s » de la page. | Partiellement fondé | La formule allait trop loin : les 5,4 s viennent de l'autre run. Mais la phrase de la page tient, et la retirer serait faux : le calcul de `FatMount::write` (son temps moins ses écritures ATA, au temps moyen d'un secteur dans chaque run) passe de 5,4 s à 0,2 s environ, 27 fois moins, quand l'hôte n'était que 1,5 fois plus lent (2,4 µs contre 1,6) et un secteur écrit 1,6 fois plus long (0,28 ms contre 0,17). | La ligne de la seconde passe dit « Ce que la charge n'explique pas » ; `a25f37c` : la page donne ces chiffres. |

Aucun défaut manqué vérifié.

## PR 235 : Quake en Direct3D 8, le filtrage anisotrope de llvmpipe

Commit relu par Vortex : `a0b57e0` (la PR entière). Évalué le 2026-12-11, après la fusion. Une remarque. La
correction va dans la PR 238, qui reprend ce passage.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-direct3d.md:451` | Le wrapper imprime `GL_EXT_texture_filter_anisotropic` parmi ses extensions, quand la cause donnée plus bas est que Mesa n'annonce pas cette extension : dire d'où vient sa liste. | Fondé | La liste est celle du wrapper (OpenGL 1.1 émulé sur Direct3D 8) : les mêmes trois extensions avec Mesa 20.3.5 (run 6 de la PR 235) et 21.3.9 (`quake-timedemo` du 2026-12-11), quand seul 21.3.9 annonce le filtrage anisotrope. | Une phrase dans la PR 238 ; la même erreur, la liste prise pour une preuve, y était aussi (manqué plus bas). |

## PR 238 : l'ICD Mesa en 21.3.9 (ADR-027)

Commit relu par Vortex : `9e22b35` (la PR entière). Évalué le 2026-12-11. Deux remarques, sur la documentation ;
Codex n'a pas relu la PR (limite d'usage de son compte).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/passation.md:24` (et `CLAUDE.md:740`) | « Pas de régression au-delà du bruit » : trois paires bruitées ne le prouvent pas, un run tombe de 33,1 à 9,4 images par seconde, et ce que Present ajoute à une trame passe de 2-10 à 7-76 ms. | Fondé | Le témoin StretchDIBits va de 3,3 à 10,5 ms : trois paires ne disent ni une régression ni son absence. La remarque donne les médianes en ms (ce sont des images par seconde), et le coût de Present était déjà sous « Pas encore ». | Reformulé en « mesuré, pas tranché » dans la passation et CLAUDE.md, et dans l'ADR-027 et `compat/m8-direct3d.md` (manqué plus bas). |
| `docs/passation.md:25` | `quake-timedemo` est sous « Vérifié » (la boucle passée, la démo commencée), quand la même entrée dit que son `timedemo` ne finit pas et que son plancher ne tient plus. | Fondé | Le scénario échoue avec cet ICD (expiré à 1 800 s, les marqueurs du plancher absents). | Sous « Pas encore » : le scénario ne passe pas, la boucle passée en est le progrès. |

Défauts manqués, trouvés à la relecture :
- Le même « pas de régression » dans une conséquence de l'ADR-027 (`docs/03-decisions.md:722`) et dans la conclusion
  du débit comparé (`docs/compat/m8-direct3d.md:563`).
- La liste d'extensions du wrapper prise pour une preuve que llvmpipe filtre de façon anisotrope
  (`docs/03-decisions.md:720`, `docs/compat/m8-direct3d.md:571`) : elle est la même avec Mesa 20.3.5. Trouvé en
  évaluant la remarque de la PR 235.

Seconde passe : `7f30f35` (les corrections de la première). Évaluée le 2026-12-12. Deux remarques, sur la
documentation.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/03-decisions.md:686` | « La construction pour XP ne bute que sur les threads C11 » tait les autres correctifs de `icd::PATCHES` (`_WIN32_WINNT` et `WINVER` à 0x0501, `dlopen` et `dladdr`, Mako sans `distutils`, `dumpbin`) : qui refait l'ICD ne sait pas qu'ils portent la construction, et « une correction de plus » sous-estime l'entretien. | Partiellement | La phrase parle de ce qui change entre 20.3.5 et 21.3 : ces correctifs viennent de la recette de 20.3.5 et s'appliquent tels quels (le diff de la PR n'y touche pas). Mais l'ADR ne les nomme pas, ni l'ADR-025, et la même phrase en trouve ensuite deux autres. | Le contexte dit « la lecture des sources ne trouve qu'un obstacle » et nomme les correctifs repris ; la conséquence ❌ compte les 17 remplacements que chaque montée revoit (un texte qui ne se trouve plus arrête `icd-build`, `icd.rs:655`). |
| `docs/compat/m8-direct3d.md:581` | La description de `quake-timedemo` attend encore « locked by driver », c00000fd et « [quake] BLOCKED », et dit qu'il échouera une fois le filtrage anisotrope là, quand le paragraphe de Mark V dit la boucle passée ; `scenario.txt` affirme encore les anciens marqueurs. | Fondé | Le scénario échoue avec cet ICD : c'est dit sous « Pas encore » de la passation, pas dans sa description. | Une phrase dans la description (le cas est là, le plancher suivant vient avec la PR 240) ; la description et `scenario.txt` réécrits dans la PR 240, une PR par sujet. |

Défauts manqués : aucun trouvé à la relecture des corrections.

## PR 239 : l'horloge à une milliseconde (ADR-028)

Commits relus par Vortex : `0a58ac3` (la PR entière), puis `17e9852`, `d86c46d`, `64729fb`, `5784982`, `22771f0` et
`eaaa3b4` (sept passes). Évalué le 2026-12-12. Douze remarques : neuf sur la documentation (deux, deux, trois, une et
une), une sur la sonde, puis deux sur la page de compatibilité ; Codex n'a pas relu la PR (limite d'usage de son
compte). La PR a été fusionnée à `eaaa3b4` ; les suites des deux dernières passes sont dans la [PR
241](https://github.com/pentest30/mini-nt-os/pull/241). L'ADR s'appelait alors ADR-027 ; le mainteneur l'a renumérotée
ADR-028 le 2026-12-12, la PR 238 ayant pris le 027. La colonne « Remarque » garde le numéro que Vortex citait.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/03-decisions.md:622` | L'ADR-026 dit encore que l'intervalle est la période de l'APIC, que NtSetTimerResolution change ; le renvoi à l'ADR-027 ne corrige pas la phrase. | Fondé | La phrase, et celle d'avant (« le quantum reste compté par interruption »), disaient l'état d'avant l'ADR-028 : `hal::timer::CLOCK_INTERVAL_MS` vaut 1, `ke::clock::ki_clock_interrupt` n'impute que les ticks de 10 ms que rend `hal::timer::tick`, et NtSetTimerResolution ne change plus la période. L'ADR-026 est proposée : elle se précise librement. | `e237897` : le point dit l'état depuis l'ADR-028, et ce qu'il était avant elle. |
| `docs/compat/m8-timers.md:139` | « GetTickCount avance par pas d'une milliseconde » contredit la table de la page : 1 à 14 ms sur AMD, 1 à 2 ms sur Intel. | Fondé | GetTickCount (`kernel32`, `time.c`) lit le TickCount de `KUSER_SHARED_DATA`, que chaque interruption d'horloge met au temps d'interruption (`hal::timer::write_times`) : un pas dure ce qui sépare deux interruptions. Sous TCG, elles arrivent en retard ou fusionnées ; seul WHPX a donné des pas d'une milliseconde. La même phrase était dans les conséquences de l'ADR-028, que le bot n'a pas relevée. | `e237897` : la page et l'ADR-028 disent les pas mesurés, et pourquoi. |

Deux remarques sur `17e9852`, la seconde passe (Vortex y marque les deux premières corrigées) :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/03-decisions.md:635` | Dans l'ADR-026, la période de l'APIC « ne fait plus l'horloge, seulement le quantum et le moment où les minuteries échues expirent » : depuis l'ADR-027, le quantum vient des ticks de 10 ms du temps d'interruption ; l'écart de 1 à 4,5 % est celui d'une période de 10 ms. | Fondé | `ke::clock::ki_clock_interrupt` n'impute que les ticks que rend `hal::timer::tick`, tirés du temps d'interruption : la période de l'APIC ne décide plus que du moment où les minuteries échues expirent. L'écart a été mesuré à 10 ms ; l'étalonnage est le même à 1 ms, l'écart n'y a pas été remesuré. | `f9c3d45` : la conséquence dit que le quantum ne dépend plus de la période, et que l'écart a été mesuré à 10 ms. |
| `docs/03-decisions.md:664` | « dix périodes de l'APIC masquées à HIGH_LEVEL » : `clock_self_test` garde sa fenêtre de 100 ms, cent périodes d'une milliseconde, et `smoke` attend « 100 periods masked ». | Fondé | `clock_self_test` attend `clock_periods(100)` périodes (`kernel/ntoskrnl/src/main.rs`), et `tests/boot/smoke/scenario.txt` attend « 100 periods masked at HIGH_LEVEL cost no time ». | `f9c3d45` : « 100 ms de périodes de l'horloge », dix à 10 ms, cent depuis l'ADR-028. |

Trois remarques sur `d86c46d`, la troisième passe (Vortex y marque les deux de la seconde corrigées) :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/03-decisions.md:711` | Le timeBeginPeriod de l'ancien chargeur reprogramme l'APIC et `CLOCK_INTERVAL_100NS`, que lit NtQueryTimerResolution (`sys/time.rs`) : l'ADR, qui dit 1 ms pour tous et une période que NtSetTimerResolution ne change pas, doit dire cette exception dans sa décision et ses « 1 ms ». | Partiellement fondé | Le code fait bien cela (`win32_time_begin_period` appelle `hal::timer::set_resolution`, qui écrit la période). Mais l'exception était déjà dans la décision ; ce qui manquait, c'est son effet. Et aucun programme ne l'atteint : les deux programmes de test de l'ancien chargeur (`TEST.EXE`, `CMD.EXE` de `tools/mkfat`) n'importent pas `winmm`. | `63b5b99` : l'ADR-028 dit l'effet, qu'aucun programme ne l'appelle, et que ses « 1 ms » s'entendent hors de cette exception ; les écarts avec XP de `m8-timers.md` aussi. |
| `docs/03-decisions.md:716` | « 2 à 9 écarts de plus de 5 ms » sous TCG : la table donne 2 (AMD) et 8 (Intel) sous TCG, 9 avec WHPX ; la passation dit 2 à 8. | Fondé | Ligne « Écarts de plus de 5 ms » de la table de `m8-timers.md` : 2, 8 sous TCG, 9 avec WHPX. | `63b5b99` : 2 à 8 sous TCG, 9 avec WHPX. |
| `docs/compat/m8-timers.md:117` | « L'horloge à 1 ms ne ralentit pas le GIMP de façon mesurable » : hors du premier run, le parcours prend 129, 132 et 221 s à 1 ms contre 141 et 122 s à 10 ms, 20 % de plus en moyenne. | Partiellement fondé | La phrase allait trop loin pour deux ou trois runs par horloge, qui ne mesurent pas un écart de 20 %. Mais l'écart moyen tient à un seul run (221 s) : les médianes du parcours sont de 132 et 131,5 s, la boîte à outils se recouvre (526 à 590 s, 535 à 587 s), et l'installeur va plus vite à 1 ms (316 à 363 s, 367 et 368 s). | `63b5b99` : la page donne les trois plages et les médianes, et dit ce que six runs ne mesurent pas ; l'ADR-028 et la passation aussi. |

Une remarque sur `64729fb`, la quatrième passe :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-timers.md:54` | « Un Sleep(1) ou une attente d'une milliseconde dure entre une et deux périodes » : à 10 ms, la table donne jusqu'à 17,5 et 31,7 ms ; dire une à deux périodes d'habitude, et jusqu'à trois. | Partiellement fondé | La phrase ne valait que pour les moyennes (1,5 à 1,9 ms à 1 ms, 10,1 et 10,3 ms à 10 ms). Mais la correction proposée est fausse aussi : les extrêmes sortent des deux côtés. L'échéance part du temps de la dernière interruption (`ke::timer::ki_insert_timer`), en retard sur l'heure de moins d'une période, et la sonde mesure au compteur de performance : 420 µs à 1 ms, 3,2 ms à 10 ms. Les interruptions en retard sous TCG font aller jusqu'à 16 périodes à 1 ms (15,8 ms sur Intel), pas trois. | `bd8c751` : la page dit la moyenne, puis les deux extrêmes et leurs causes. |

Une remarque sur `5784982`, la cinquième passe :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-timers.md:158` | « soit 75 fois la plus longue attente » : la page donne de 72 000 à 139 000 lectures pour la plus longue attente ; dix millions en font 72 au pire, pas 75. | Fondé | 10 000 000 / 139 000 ≈ 71,9 : le 75 ne vaut que pour une attente de 133 000 lectures, que la page ne donne pas. | `3452a18` : « au moins 72 fois » ; le corps de la PR aussi. |

Une remarque nouvelle sur `22771f0`, la sixième passe, qui redonne aussi celle des « 75 fois », déjà corrigée dans
`3452a18` (après `22771f0`) :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/timeres1.c:1` | `NtSetTimerResolution(0, 0, &current)` jette son statut et écrase `current` : si le retrait échoue, la sonde réussit quand même, et l'état du processus que vérifient les apitests reste posé sans signe. | Fondé | Le second appel de l'étape 1 ne vérifiait rien. `sys::time` rend `STATUS_SUCCESS` au premier retrait après une pose, puis `STATUS_TIMER_RESOLUTION_NOT_SET` : la sonde n'aurait vu ni un retrait qui laisse la demande posée, ni une pose non retenue. | `71ea1ed` (PR 241) : la sonde vérifie les deux retraits (0, puis `c0000245`) et le scénario attend leur marqueur. Chacune des deux mutations la fait échouer, sur AMD et Intel. |

Deux remarques sur `eaaa3b4`, la septième passe, venue après la fusion :

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-timers.md:74` | « Le quantum durait 2 ms » : 62 commutations en 200 ms en font une toutes les 3,2 ms ; un quantum de 2 ms en donnerait une centaine. | Fondé | Sous la mutation, le quantum vaut deux interruptions : 2 ms à l'heure seulement. Sous TCG, elles arrivent en retard ou fusionnées (les pas de GetTickCount de la page) ; la durée mesurée est de 3,2 ms. | `98d9749` (PR 241) : la page donne la commutation toutes les 3,2 ms et ce que vaut le quantum. |
| `docs/compat/m8-timers.md:92` | Le seuil de 290 ms du scénario `timers` laisse 10 ms pour « un pas de GetTickCount », mais les pas vont jusqu'à 14 ms sous TCG : l'écart lu pourrait tomber à 286 ms. | Partiellement fondé | La raison donnée était fausse, mais l'échec annoncé n'arrive pas : `timer1.c` lit GetTickCount avant SetTimer, et `win32k::timer` compte ses échéances de `hal::timer::interrupt_time`, dont GetTickCount est la part en millisecondes, écrite à la même interruption (`hal::timer::write_times`). Le troisième WM_TIMER vient à une interruption où ce temps a passé SetTimer de 300 ms : l'écart lu fait 300 ms au moins, quel que soit le pas. | `98d9749` (PR 241) : la page et le commentaire de `timer1.c` donnent cette raison ; le seuil ne change pas. |

Aucun défaut manqué vérifié.

## PR 240 : Quake sous Mesa 21.3.9, une image par seconde

Commits relus : `d0ec04d` par Vortex et par Codex, puis `0659ddb` par Vortex (la fusion de la PR 238 dans sa
branche). Évalué le 2026-12-12, après la fusion de la PR 240 dans la PR 238, puis de celle-ci dans `main` : les
corrections vont dans une PR à part. Vortex a posté une remarque, reprise à sa seconde passe ; Codex en a posté une.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-direct3d.md:676` | « Deux runs de la mesure ci-dessus l'ont subi » (le sommeil de l'hôte, qui fait tomber les limites de la sonde) : les débits du tableau (0,98 et 1,85 images par seconde) et la conclusion qu'on en tire ne disent pas qu'ils pourraient être faux. | Partiellement fondé | La phrase laisse croire que les runs mesurés en sont faussés, sans le dire ni le démentir. Ils ne le sont pas : dans le run de l'anisotropie à 1, le temps saute à +330 s, 49 s après la dernière image comptée (+282 s) ; le run de l'anisotropie à 2 n'a pas de saut (5,6 s au plus entre deux lignes relayées, au chargement du niveau). Les journaux série des deux runs le montrent. | La phrase dit quel run l'a subi, où, et que les débits n'en sont pas faussés : `57d772a`. |
| idem (hors des lignes changées, sur `0659ddb`) | La même, reprise. | Partiellement fondé | Voir la ligne précédente. | Le même commit. |
| `tests/native/quake1.c:284` (Codex, P2) | Un moteur figé après « Playing demo » finit en BELOW, que le scénario accepte : rien ne prouve que la démo avance encore. | Fondé | `demo_playing` ne retient qu'une ligne du journal, et la branche de `DEMO_LIMIT_MS` ne regarde que le temps : un interblocage du rendu, qui faisait échouer le scénario sur sa limite avant la PR, le fait passer. Le moteur n'écrit rien pendant la démo sans `r_speeds` : son journal ne peut pas servir de preuve. | La sonde lit 16 × 16 pixels de la fenêtre du moteur toutes les 2 s ; une image qui ne change pas pendant 120 s donne FAIL, et BELOW dit combien de fois elle a changé, ce que le scénario attend : `6fc5c92`. Vérifié avec WHPX : `quake-timedemo` passe (l'image change 105 fois en 300 s), et un run où la sonde suspend le fil principal du moteur, une fois la démo en mouvement, finit en FAIL (un essai temporaire, jamais commité). |

Défauts manqués : aucun trouvé à la relecture du diff de la sonde et du scénario.

## PR 241 : les suites de la revue de la PR 239

Commits relus par Vortex : `5e8bc38` et `7aa4412` (rien à corriger), puis `e37008c` (la fusion de `main`, PR 242).
Évalué le 2026-12-12. Une remarque ; Codex n'en a posté aucune sur `98d9749`.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/revues/mergestorm-vortex.md:581` | Chaque PR porte sur sa branche la section de ses évaluations : les passes de `22771f0` et `eaaa3b4` devraient aller dans une section de la PR 241, pas sous la PR 239. | Faux | « Ajouter une évaluation » veut la section de la PR relue, avec les commits que le bot a relus, et ne dit rien de la branche qui l'écrit. Ces deux passes ont relu des commits de la PR 239 : leurs remarques sont les siennes et comptent dans sa ligne du bilan. Les remarques de la PR 211 sont de même dans sa section, et leur correctif (`bc73357`) est venu par la PR 214. La section de la PR 239 dit que ses suites sont dans la PR 241. | Rien ; réponse dans le fil. |

Aucun défaut manqué vérifié.

## PR 243 : l'ADR-029, le SMP avancé au M8

Commit relu par Vortex : `2d7a30b`. Évalué le 2026-12-13. Trois remarques ; Codex ne l'a pas relue (sa limite
d'usage). La PR a été fusionnée sans leurs suites, qui viennent par la PR 248.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/03-decisions.md:918` | « Un vecteur au niveau IPI (14) » : le vecteur 14 est l'exception #PF, une IPI sur lui serait prise pour une faute de page sur chaque CPU. | Partiellement fondé | La phrase prête à confusion, mais 14 y est le niveau, pas le vecteur : l'IRQL de Mino est le TPR de l'APIC (CR8), dont la classe 14 couvre les vecteurs 0xE0 à 0xEF ; la PR 250 prend 0xE1 (`hal::ipi`). L'effet décrit n'arrive pas. | `f67a957` : la classe 14 de l'APIC, ses vecteurs, et que ce n'est pas le vecteur 14. |
| `docs/03-decisions.md:927` | L'attente des accusés d'un shootdown n'a ni délai ni issue : un CPU qui ne répond pas bloque Mm, ou une page encore dans son TLB est rendue. | Fondé | L'ADR ne disait rien de ce cas. La PR 250 attend deux secondes au plus, puis un STOP (`hal::tlb::shoot_down`, `ANSWER_TIMEOUT_MS`). | `f67a957` : l'ADR dit le délai, le STOP, et pourquoi. |
| `docs/compat/m8-direct3d.md:647` | « Les suites possibles, aucune choisie », au-dessus d'un premier point marqué « Choisi le 2026-12-12 », et encore étiqueté M10. | Fondé | Le point 1 dit le choix du mainteneur ; l'en-tête et l'étiquette dataient d'avant. | `f67a957` : l'en-tête dit le choix, le point 1 le M8. |

Aucun défaut manqué vérifié. L'ADR disait aussi qu'un NMI arrête les autres CPU avant l'écran STOP ; la PR 255 les
arrête par une IPI, et reporte l'écart dans l'ADR : un choix d'implémentation venu après, pas un défaut de la PR 243.

## PR 245 : les fautes de pages à zéro du thread de wined3d

Commit relu par Vortex : `047968d` (la PR entière, avant la fusion de `main` dans sa branche). Évalué le 2026-12-12,
après la fusion de la PR 245 : les corrections vont dans la PR 249. Trois remarques, sur la documentation ; Codex n'a
pas relu la PR (limite d'usage de son compte).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `CLAUDE.md:745` | Le résumé donne pour établi que llvmpipe rend et reprend les blocs de ses scènes et les sommets de chaque dessin, quand `compat/m8-direct3d.md` dit « pas cherché » lequel des deux : la part des sommets doit y être dite non vérifiée. | Partiellement fondé | Le « pas cherché » de la section porte sur la cadence de la plage (40 fois par seconde), pas sur la part des sommets : le résumé ne le contredit pas. Mais cette part n'est pas mesurée. Dans le relevé le plus chargé, les fautes du code nommé (`memmove` sous `try_update_scene_state`, `lp_scene_new_cmd_block`, `do_triangle_ccw`) écrivent dans la scène : la moitié. Le quart qui vient du code compilé à la volée n'a pas de symboles, et rien ne le relie aux sommets de `draw` plutôt qu'à la scène. La section le donnait aussi pour acquis (« les sommets transformés, la rastérisation », ligne 684), et la passation en faisait une cause. | La phrase a quitté `CLAUDE.md` avec la fusion de `main` dans la branche de la PR (`2228a48`, qui a gardé le paragraphe de `main`). Dans `compat/m8-direct3d.md` et la passation, la part des sommets est dite supposée, d'après le code de `draw` ; la piste de l'ICD dit qu'elle ôterait au plus la moitié des fautes : `9f0419c`. |
| `docs/compat/m8-direct3d.md:665` | « Environ 15 000 par seconde » et « 190 000 à 307 000 par relevé » de 20 s n'ont pas la même base : le relevé donne de 9 500 à 15 350 par seconde. | Fondé | Les douze relevés de la démo (le journal série du run) vont de 189 448 à 307 108 fautes, en 20,0 à 20,4 s : de 9 300 à 15 200 par seconde, 13 300 en moyenne. 15 000 en est le haut, pas la moyenne. | 13 300 en moyenne, de 9 300 à 15 200 selon le relevé, dans la section, son paragraphe de la TLB (ligne 704) et la passation : `9f0419c`. |
| `docs/passation.md:17` | Le 0,98 est mis en commun sur deux runs (323 et 79 images) dont un seul a son intervalle, et « ne change pas de façon mesurable » en dit plus que la preuve. | Partiellement fondé | 0,98 n'est pas mis en commun : chaque run le donne (0,984 et 0,983). Mais le second n'avait pas d'intervalle (de 0,80 à 1,20 à 95 %, recalculé par le même bootstrap sur les tranches de 10 s). « Pas de façon mesurable », comme « un gain de quelques pour cent n'est pas exclu » dans la section (ligne 711), tait la précision de l'essai : il n'exclut qu'une image raccourcie de plus d'un quart environ. | Chaque run avec son intervalle, et ce que l'essai exclut, dans la section et la passation : `9f0419c`. |

Défauts manqués, trouvés à la relecture :
- La plage recommitée 849 fois ne fait pas 88 Kio mais 86 en moyenne : 75 116 544 octets en 849 commits
  (`docs/compat/m8-direct3d.md:668`). Corrigé dans `9f0419c`.
- Les pistes de Mm bornaient leur gain par les 7,5 % (`docs/compat/m8-direct3d.md:716`), vidage de la TLB compris,
  quand la section dit que le coût de ce vidage n'est pas dans ces 7,5 %. Corrigé dans `9f0419c`.

## PR 248 : les AP démarrent

Commit relu : `2cc7bc3`, par Vortex et Codex. Évalué le 2026-12-13. Deux remarques de Vortex, une de Codex.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/hal/src/smp.rs:328` | Dans `ap_entry`, la lecture Acquire de `main` vient après les lectures Relaxed des autres paramètres : le Release du BSP ne les ordonne pas, et le modèle mémoire de Rust ne garantit pas que l'AP les voie. | Partiellement fondé | Vrai du modèle : seules les lectures qui suivent l'Acquire sont ordonnées. Mais l'effet n'arrive pas : le BSP écrit les paramètres, puis `main`, puis envoie INIT et les SIPI par l'APIC (`start_processor`), et l'AP ne lit rien avant le SIPI ; x86 garde l'ordre des écritures. | `f67a957` : `main` lu d'abord. |
| `kernel/ntoskrnl/src/smp.rs:55` | Si la première pile s'alloue et pas la seconde, la première est perdue : `KernelStack` est `Copy`, sans `Drop`, ses pages et sa place restent prises. | Fondé | `mm::kstack::allocate` rend un `KernelStack` que seul `free` rend. Le chemin n'est pris qu'à court de mémoire au démarrage. | `f67a957` : la première pile rendue (`mm::kstack::free`) avant de s'arrêter. |

Manqué, trouvé par Codex sur le même commit :

| Où | Défaut | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/smp.rs:54` | Plus de 32 processeurs, et le BSP après les 32 premières entrées actives de la MADT : la liste le laisse dehors, la boucle démarre ses 32 AP, et le dernier prend le numéro 32, hors du tableau des KPCR. | Fondé | `hal::acpi::local_apics` garde les `MAX_PROCESSORS` premières entrées actives et compte les autres (`ignored`) ; la boucle ne regardait pas `active_count`, et `pcr::init_processor(32)` indexe hors du tableau. | `f67a957` : les processeurs à démarrer viennent de `hal::acpi::LocalApics::others`, 31 au plus quelle que soit la place du BSP ; un test hôte, qui échoue sans la borne. |

Puis `f818b6f`, relu par Vortex le 2026-12-13 : une remarque, évaluée le même jour.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/hal/src/acpi.rs:165` | Une entrée x2APIC d'identifiant au-dessus de 255 est gardée sans condition ; en mode xAPIC, `send_ipi` écrit `apic_id << 24` dans la destination de 8 bits de l'ICR : 0x100 devient 0, et INIT et SIPI vont à l'APIC 0, le BSP. | Fondé | `hal::timer::send_ipi` écrit `apic_id << 24` dans ICR_HIGH hors du mode x2APIC, et `local_apics` garde tout identifiant d'une entrée x2APIC active. Un firmware qui annonce de tels identifiants démarre d'ordinaire en mode x2APIC, mais rien ne l'imposait ici. | `hal::acpi::LocalApics::others` laisse, hors du mode x2APIC (`hal::timer::x2apic`), les identifiants au-dessus de `MAX_XAPIC_ID`, et `ntoskrnl::smp::start` dit combien ; un test hôte, qui échoue sans le filtre. |

## PR 249 : les suites des revues des PR 240 et 245

Commits relus par Vortex : `9a13f2e` (la PR entière : la sonde de `quake-timedemo` et la revue de la PR 240), puis
`abd3bf7` (la revue de la PR 245). Évalué le 2026-12-13. Cinq remarques ; la seconde passe reliste les deux premières
comme encore ouvertes, sans les reposter : elles ne comptent qu'une fois. Codex n'a rien trouvé sur `9a13f2e`.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/quake1.c:235` | Un échantillon raté (`GetClientRect` ou `GetDC` en échec) donne une somme nulle, comptée comme un changement : un moteur figé gagnerait 120 s de plus à chaque échec isolé. | Inatteignable | Vrai de `demo_moves` prise seule. Mais la boucle voit la fin du moteur avant d'échantillonner (`WaitForSingleObject`, `quake1.c:308`), et un moteur figé garde sa fenêtre : `GetClientRect` n'échoue pas sur une fenêtre vivante, et `GetDC` n'échoue que si win32k ne peut pas prendre de DC (`dce::get_dc`), ce qui ferait échouer chaque échantillon, pas un seul. Des échecs suivis donnent une somme constante, donc FAIL, jamais un PASS à tort. | Rien ; réponse dans le fil. |
| `tests/native/quake1.c:239` | `GetPixel` rend CLR_INVALID en cas d'échec, haché comme une couleur : une fenêtre illisible donne une somme constante, et une démo vivante finit en FAIL. L'échantillon devrait être écarté dès qu'un pixel est CLR_INVALID. | Inatteignable | Il faudrait que les 256 pixels soient hors de la région visible de la fenêtre pendant 120 s (fenêtre couverte ou réduite) : rien dans le scénario ne la couvre ni ne la réduit, et le run qui passe compte 105 changements. Un pixel illisible parmi d'autres garde une valeur constante dans la somme, et les autres portent le changement ; la correction proposée perdrait ce cas, et une fenêtre toute illisible finirait quand même en FAIL, le minuteur n'étant plus relancé. Ce serait un FAIL, pas un PASS à tort. | Rien ; réponse dans le fil. |
| `docs/compat/m8-direct3d.md:668` | Les bornes par seconde (9 300 et 15 200) ne collent pas aux fautes « en 20 s » de la même phrase : 189 000 / 20 = 9 450, 307 000 / 20 = 15 350. | Partiellement fondé | Les bornes par seconde sont justes : 189 448 fautes en 20,394 s, 307 108 en 20,241 s (le journal série du run). C'est « en 20 s » qui arrondissait la durée des relevés ; corriger l'un des deux chiffres, comme le propose la remarque, en aurait faussé un. | La phrase donne la durée des deux relevés (de 189 000 fautes en 20,4 s à 307 000 en 20,2 s), et celle du relevé le plus chargé : `15512f7`. |
| `docs/passation.md:14` | « L'essai exclut un gain de plus d'un quart environ » : l'intervalle de 0,76 à 1,28 admet des gains jusqu'à 28 % ; seul le second run exclut plus de 20 %. | Partiellement fondé | 1,28 est un ralentissement (une image 28 % plus longue sans le vidage), pas un gain. Compté en temps d'une image, le gain va au plus à 24 % dans le premier run (0,755) et à 20 % dans le second (0,795) : « plus d'un quart environ » tient. Mais « gain » ne disait pas de quoi : compté en images par seconde, 0,76 est un gain de 32 %, que le premier run n'exclut pas. | « Qu'une image raccourcisse de plus d'un quart environ (0,76 au mieux) », dans la passation et la section : `15512f7`. |
| `docs/revues/mergestorm-vortex.md:687` | La ligne « idem » de la PR 240 compte deux fois la même remarque de Vortex : sa ligne du bilan devrait être 2, 1, 1 et le total 151, 85, 23. | Faux | Le journal compte chaque remarque postée, redites comprises, une ligne « idem » par redite. La PR 156 compte ainsi 7 remarques avec ses doublons, et la PR 132 la même S3 trois fois (« Les redites », plus haut). La seconde passe de la PR 240 a reposté la remarque parmi celles « hors des lignes changées » : elle compte. | Rien ; réponse dans le fil. |

Défauts manqués : aucun trouvé à la relecture du diff de la sonde.

Passe suivante : `e8f1366` (les corrections de la première et cette section). Évaluée le 2026-12-13. Deux remarques,
sur la passation ; la passe reliste comme encore ouvertes les trois remarques laissées telles quelles et l'une des
corrigées, sans les reposter.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/passation.md:14` | « (0,76 au mieux) » : le second run exclut qu'une image raccourcisse de plus de 20 % environ (0,80) ; donner 0,76 pour l'essai sous-estime ce qu'il exclut. | Fondé | 0,76 est la borne du premier run seul : la phrase la donnait pour celle de l'essai. La même dans l'entrée de la PR 245 de la passation et dans la section (« 0,76 fois son temps au mieux »). | Les deux bornes, run par run (un quart environ, un cinquième), aux trois endroits : `9736190`. |
| `docs/passation.md:18` | « Jamais un PASS à tort » ne tient pas pour des échecs intermittents : un échantillon raté puis juste compte un changement et relance les 120 s. La phrase ne devrait le dire que d'une fenêtre toute illisible. | Partiellement fondé | La phrase prêtait aux deux remarques sur la sonde la conclusion de la seconde. Pour la première, le chemin existe dans `demo_moves` ; il est inatteignable (voir la première ligne de la section), pas absent. | La parenthèse dit les deux raisons, chacune pour sa remarque : `9736190`. |

Passe suivante : `c033a2f` (cette évaluation). Évaluée le 2026-12-13. Une remarque, hors des lignes changées.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| idem (`docs/passation.md:18`, hors des lignes changées, sur `c033a2f`) | La même, reprise : « jamais un PASS à tort ». | Faux | À `c033a2f`, la phrase n'est plus dans la passation : `9736190` l'a remplacée. Les « PASS à tort » qui restent, dans cette section, parlent d'échecs suivis et d'une fenêtre toute illisible. | Rien. |

## PR 250 : IPI et TLB shootdown

Commit relu par Vortex : `c79207e`. Évalué le 2026-12-13. Quatre remarques ; Codex n'en a fait aucune.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `CLAUDE.md:772` | « Une entrée qui devient présente n'invalide plus rien » (la passation aussi) : `try_map_page` invalide encore quand une entrée au-dessus des feuilles gagne des droits ou qu'une grande page est découpée. | Fondé | `MmPageTables::try_map_page` appelle `invalidate_all` dans ces deux cas. `compat/m8-smp.md` le disait ; CLAUDE.md et la passation l'abrégeaient à tort. | `7b0e70b` : « une feuille qui devient présente sous des entrées inchangées », et ce qui invalide encore. |
| `kernel/hal/src/tlb.rs:113` | `shoot_down` compte les processeurs et calcule ses cibles avant de prendre le verrou : un AP que `exclusive` démarre entre-temps est oublié et garde une traduction périmée. | Inatteignable | Vrai de la fonction prise seule. Mais les AP démarrent à la fin de la phase 1, par le BSP, dans `exclusive` à DISPATCH_LEVEL : aucun autre code ne change alors de projection (les AP déjà démarrés sont inactifs dans cette PR, et n'ont encore rien à exécuter dans la PR 255). | `7b0e70b` : compté sous le verrou quand même, pour ne pas dépendre de ce moment. |
| `kernel/mm/src/paging.rs:384` | `unmap_page` peut faire un shootdown sous le verrou du pool, interruptions masquées ; un AP qui attend ce verrou sans servir les IPI laisse le BSP aller au STOP. | Inatteignable | Dans cette PR, les AP n'exécutent que leur boucle inactive et les routines de vérification, qui n'allouent rien (le journal du port série formate sans allocation, `hal::serial`) : aucun AP ne prend le verrou du pool. Le défaut devient atteignable avec des threads sur les AP ; la PR 255 fait servir les IPI à cette attente. | `7b0e70b` : la même attente que dans la PR 255 (`hal::ipi::poll`), pour que la PR tienne seule. |
| `kernel/ntoskrnl/src/smp.rs:300` | `check_kernel_half` rend la pile même si l'AP n'a pas répondu : un AP en retard lirait une page du noyau déprojetée. | Fondé | `run_on` rend `None` à l'expiration, l'AP pouvant encore exécuter la routine ; la pile était rendue quoi qu'il en soit, et les pages du test aussi par `check_shootdown`, qui ne regardait que la moitié basse. | `7b0e70b` : la pile et les pages gardées si une moitié n'a pas répondu, comme pour la moitié basse. |

Aucune de ces suites n'a de test qui l'aurait vue : deux chemins qu'aucun appelant n'atteint dans cette PR, et un
délai expiré dans le code de vérification lui-même. Aucun défaut manqué vérifié.

Puis `f1169e4`, relu par Vortex le 2026-12-13 : deux remarques, évaluées le même jour.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ntoskrnl/src/smp.rs:178` | À l'expiration, `run_on` remet la routine à 0, ce qui n'arrête pas une routine que l'AP a déjà prise : finie plus tard, elle met `done` et son résultat, et la demande suivante à ce processeur, qui efface `done` avant de publier la sienne, peut rendre ce résultat tardif. | Fondé | `do_work` prend la routine par un `swap`, puis écrit le résultat et `done` ; `run_on` efface `done` avant de publier. Après l'expiration de la moitié basse, la moitié haute pouvait lire la réponse de la première : une seconde ligne fausse, après un échec déjà dit. L'exemple de Vortex (la moitié haute qui expire sur sa première lecture) rend `None` de toute façon. | `48477c9`, le champ `abandoned` : une routine prise et pas finie à temps garde la place jusqu'à sa réponse, une qui n'a pas été prise est retirée (`compare_exchange`). `check_abandoned_work` (une routine de 200 ms abandonnée après 20, puis une autre demande) le vérifie à chaque démarrage à plusieurs processeurs ; `tlb-shootdown` l'attend, et échoue sans le champ (la demande suivante rend la réponse tardive) : vérifié par mutation en CI le 2026-12-13, sur AMD et Intel. |
| `kernel/ntoskrnl/src/smp.rs:300` | `mm::kstack::allocate()?` rend `None` sans délai expiré : `check_shootdown` dit « TLB shootdown failed, kernel half: read None » et ne rend pas les deux pages du test. | Fondé | `check_shootdown` ne rend les pages que si les deux moitiés ont répondu, et ne distinguait pas une allocation ratée d'un AP muet. `AddressSpace::new()?` dans la moitié basse avait le même défaut, et la première page restait prise quand la seconde manquait. | `48477c9` : les deux pages, l'espace et la pile alloués d'abord, rendus si l'un manque (« not checked »). Pas de test : il faudrait manquer de mémoire au bout de la phase 1. |

Puis `791d90f` et `d92e9df`, deux fusions faites sur GitHub, relues par Vortex le 2026-12-13 : six remarques, évaluées
le même jour. La PR 250 a ensuite été fusionnée dans `claude/m8-smp-boot`, après la PR 248 : la PR 265 porte son contenu
dans `main`.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/revues/mergestorm-vortex.md:735` | Le titre de la PR 250 est au-dessus du paragraphe « Puis `f818b6f` » de la PR 248, la table n'a pas de ligne pour la PR 250, et son total ne suit pas le texte. | Fondé | La fusion de `791d90f` a mis la section de la PR 250 entre le tableau de la PR 248 et sa seconde passe, et gardé le bilan de `claude/m8-smp-boot`. | `af2a09e` : le journal recomposé, chaque section à sa place, une table et son total recompté. |
| `kernel/hal/src/timer.rs:517` | Sans TSC calibré, `deadline_ms` rend `None`, et `hal::tlb::invalidate` attend sans fin un processeur qui ne répond pas au lieu du STOP au bout de 2 s. | Inatteignable | `deadline_ms` ne rend `None` que si `TSC_FREQUENCY` vaut 0, ou sur l'hôte. `hal::timer::init`, dans `hal::init` au début de `kernel_main`, y écrit toujours la durée en ticks du TSC de la mesure de 10 ms, non nulle (ou la fréquence de CPUID 0x15). Les AP ne démarrent qu'à la fin de la phase 1, et sans eux `invalidate` n'attend personne ; l'hôte n'a pas d'autre processeur. | Aucune. |
| `kernel/ntoskrnl/src/smp.rs:227` | Si la seconde page manque, la première n'est pas rendue. | Fondé | `let (Some(first), Some(second)) = … else { return }` gardait la page prise. | Déjà corrigé par `48477c9`, pas encore poussé quand Vortex a relu : `check_shootdown` rend tout ce qu'il a pris. |
| `docs/revues/mergestorm-vortex.md:61` | La phrase de la liste des PR évaluées est en double, et la première copie s'arrête au milieu. | Fondé | La fusion de `d92e9df` a gardé les deux copies du paragraphe du bilan, celle de la PR 250 et celle de `main`. | `af2a09e` : un paragraphe. |
| `docs/revues/mergestorm-vortex.md:75` | Deux puces « Ce qui a servi » aux comptes contraires (88 sur 155, 83 sur 147), et le total de la table dit 147. | Fondé | La même fusion. | `af2a09e` : une puce, ses comptes ceux de la table. |
| `docs/revues/mergestorm-vortex.md:78` | La puce « Les remarques sans suite » s'arrête au milieu d'une phrase, suivie de son ancienne copie. | Fondé | La même fusion. | `af2a09e` : la puce entière, une fois. |

Aucun défaut manqué vérifié dans ces fusions, en dehors de ceux-là.

## PR 251 : la course de NtReplyPort (`Waiting::Done`)

Commits relus par Vortex : `dc96578` (la PR entière), puis `d1ca21f`, dont la passe redonne la même remarque comme
encore ouverte, 32 s après la réponse dans son fil, sans en ajouter. Évalué le 2026-12-13. Une remarque ; Codex n'a pas
relu la PR (limite d'usage de son compte).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/lpc/src/conversation.rs:333` | Si l'attente du client finit autrement (alerte, délai) pendant que le serveur projette la vue hors du verrou, `connect` laisse `Waiting::Done` ; le second verrou d'`answer_connection` ne pose alors pas `Accepted`, mais le serveur relie quand même son port au port client abandonné et rend `Ok` : il devrait revérifier l'état et rendre STATUS_REPLY_MESSAGE_MISMATCH, en défaisant la projection. | Inatteignable | Vrai de la fonction prise seule, mais l'attente ne finit que par son événement : `Waiter::wait` n'est ni alertable ni bornée (`ke_wait_for_single_object(…, false, None)`), un APC noyau la relance (`ke::dispatcher`, `STATUS_KERNEL_APC`), et la fin d'un thread passe par `exit_thread`, qui ne revient pas dans `connect`. L'événement d'un client qui attend sa connexion n'est mis que par le refus d'`answer_connection` (le même appel, qui rend aussitôt) ou par `complete`, qui demande l'entrée de `PENDING_COMPLETIONS` posée après le second verrou ; `answer_request` laisse un état `Connection` sans le réveiller. Le second verrou trouve donc toujours `Connection`. ReactOS épinglé ne revérifie pas non plus : NtAcceptConnectPort pose `LpcReplyMessage` sous `LpcpLock` sans relire l'état du client (`ntoskrnl/lpc/complete.c`). | Un commentaire dit cet invariant au second verrou ; réponse dans le fil. Atteignable depuis l'ADR-034 (PR 319) : un client dont la fin est demandée revient dans `connect`. `answer_connection` revérifie donc l'état, rend STATUS_REPLY_MESSAGE_MISMATCH et défait la vue (test `a_client_that_leaves_during_the_mapping_is_not_accepted`). |

Aucun défaut manqué vérifié.

## PR 252 : le filtre de rendu du son et ses interfaces

Commits relus par Vortex : `02d2a66` (la PR entière, 45 fichiers sur 46), puis `4b9897c` (les entrées de la CI), qui
redonne les cinq mêmes remarques. Évalué le 2026-12-13. La PR a été ouverte sur `main` avant la fusion de la PR 247
(le premier pas du son) : la première passe a relu ses commits avec ceux de la 247, et trois remarques portent sur du
code de la 247, déjà dans `main`. Leurs suites viennent par cette PR. Codex ne l'a pas relue (limite d'usage de son
compte).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m5-csrss.md:800` | La liste des FSCTL qui manquent dit FSCTL_PIPE_TRANSCEIVE manquant (« manque, comme ») et fait au M8. | Fondé | La phrase met TRANSCEIVE parmi les FSCTL qui rendent `STATUS_NOT_IMPLEMENTED`, puis le dit fait : `io::npfs::PipeFile::transceive` le sert depuis la PR 247. | La liste ne le compte plus ; une phrase dit qu'il manquait et qu'il est fait au M8. |
| `kernel/io/src/npfs/mod.rs:723` | `transceive` écrit avec `FILE_PIPE_MESSAGE_MODE` au lieu du mode de lecture de l'autre extrémité, comme `write` : un lecteur en attente en mode octets, au tampon plus petit que le message, finirait en `STATUS_BUFFER_OVERFLOW` au lieu de `STATUS_SUCCESS`. | Sans suite | NpTransceive de ReactOS passe `FILE_PIPE_MESSAGE_MODE` à NpWriteDataQueue (`drivers/filesystems/npfs/fsctrl.c:549`), quand NpCommonWrite passe le mode de l'autre extrémité (`write.c:96` et `:101`). Mino suit les deux. | Rien ; réponse dans le fil. |
| `kernel/ks/src/tests.rs:175` | Le test et `Volume::description` mettent le pas de KSPROPERTY_STEPPING_LONG avant les bornes ; dans KS, les bornes viendraient d'abord, et `mmixer` lirait le pas comme minimum. | Faux | `ks.h` de ReactOS : `SteppingDelta`, `Reserved`, puis `Bounds` (`sdk/include/psdk/ks.h:1641`) ; `mmixer` lit `Range->Bounds.SignedMinimum` et `SignedMaximum` après `Members + 1` (`sdk/lib/drivers/sound/mmixer/controls.c:190` à `:197`). Le test lit le minimum en 64, après la description (40 octets), l'en-tête des membres (16), le pas et le mot réservé. | Rien ; réponse dans le fil. |
| `kernel/ntoskrnl/src/sys/device.rs:113` | Les événements de l'appelant et du fichier sont remis à zéro avant le pilote et les copies : une erreur les laisse à zéro, et qui les attend bloque, contre le commentaire du module (« une erreur n'écrit rien »). | Sans suite | IopDeviceFsIoControl remet l'événement de l'appelant et celui du fichier à zéro avant l'IRP (`ntoskrnl/io/iomgr/iofunc.c:136`, `:275`), et IopCompleteRequest ne les signale pas pour une erreur d'une requête qui n'a pas rendu `STATUS_PENDING` (`irp.c:331`) : l'appelant ne les attend pas, il a l'erreur. Le commentaire du module ne disait pas la remise à zéro. | Le commentaire du module dit la remise à zéro, et qu'une erreur laisse les deux événements à zéro. |
| `tests/native/minoinit.c:326` | L'attente de PlugPlay boucle sans borne tant que le service démarre : un `umpnpmgr` figé finirait l'installation au délai du scénario, sans ligne `[minoinit] stopped:`. | Fondé | La boucle suit EnableUserModePnpManager de `syssetup`, sans borne aussi (`dll/win32/syssetup/install.c`), mais `minoinit` est le programme d'installation de Mino : rien ne dépend de son attente, et l'attente de la SAM qui suit est bornée (`SAM_WAIT_MS`). Un service qui reste à démarrer n'aurait laissé que le relevé du run expiré. | `PNP_WAIT_MS` (60 s) : passé ce temps, la ligne dit le temps, le point de contrôle et l'indication d'attente, puis `stop`. Pas de test : aucun scénario ne fige PlugPlay au démarrage. |

Aucun défaut manqué vérifié.

## PR 253 : les docs qu'une fusion abîme, vérifiées par le lint

Commit relu par Vortex : `0f88ce1`. Évalué le 2026-12-12. Une remarque ; Codex n'a pas relu la PR (sa limite d'usage).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `xtask/src/docs.rs:66` | Une ligne du bilan d'une autre forme (le numéro de la PR sans son lien, une cellule de moins ou de trop) est sautée sans rien dire : ni sa somme ni son ordre ne sont vérifiés, et seul le total la révélerait, sauf s'il a été mis à jour aussi. | Partiellement fondé | `review_tally` passait (`continue`) toute ligne de tableau qui n'avait pas 8 cellules, ou dont la première n'était ni un lien `[N](…)` ni `**Total**` : à `0f88ce1`, le test `a_malformed_tally_row_is_caught` ne trouve aucun problème. Mais l'effet sur le total est inversé : un total mis à jour avec la ligne sautée diffère de la somme des lignes lues, ce que le lint signale ; c'est un total laissé tel quel qui la cache. | `2a92f0a` : le bilan est le tableau sous son en-tête (PR, Remarques…), jusqu'à la première ligne qui n'en est pas ; toute ligne qui n'y est ni une PR ni le total est signalée, et les tableaux hors du bilan sont ignorés (`rows_outside_the_tally_are_ignored`). Les deux tests échouent sans le correctif. |

Aucun défaut manqué vérifié. La relecture du diff a regardé les autres lignes que les contrôles sautent : une ligne d'index ou un titre d'ADR mal écrits ne sont pas comptés, mais le contrôle croisé les signale (le numéro qui a sa section sans sa ligne d'index, ou l'inverse), sauf si les deux le sont pour la même ADR.

## PR 254 : la lecture (le pin du flux et le pilote HD Audio)

Commits relus par Vortex : `cdc1da9` (la PR entière, 57 fichiers sur 58), puis `0ba1d76` (l'entrée de la CI) et
`6113a75` (la fusion de la PR 252), qui redonnent les cinq mêmes remarques « hors des lignes changées ». La passe de
`6113a75` redonne celle de `minoinit.c`, que la fusion venait de corriger. Codex a relu `cdc1da9` (trois remarques,
P2). Évalué le 2026-12-13. La PR est empilée sur la PR 252 : la première passe a relu ses commits avec ceux de la 252,
et la remarque de `minoinit.c` y est celle de la 252.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `docs/compat/m8-son.md:13` | Le chemin de waveOutOpen donne KSDATAFORMAT_WAVEFORMATEX de 82 octets ; `KSDATAFORMAT_WAVEFORMATEX_SIZE` vaut 88, et `PinConnect::audio` en construit 88. | Fondé | 82 est la somme de KSDATAFORMAT (64) et de WAVEFORMATEX (18) ; la structure est alignée sur 8 (l'union de KSDATAFORMAT avec un LONGLONG, `ks.h`), et `mmixer` alloue `sizeof(KSDATAFORMAT_WAVEFORMATEX)` (`sdk/lib/drivers/sound/mmixer/wave.c:258`). | `1a384ec` : « 88 : 64 et 18, arrondis à 8 ». |
| `drivers/audio/hda/src/controller.rs:270` | Une commande expirée (`NoResponse`) laisse la lecture du RIRB où elle était : sa réponse tardive passe pour celle de la commande suivante. | Fondé | `bring_up` passe au codec suivant après une erreur, et chaque démarrage du flux reprend le contrôleur : une réponse arrivée après l'attente (un million de lectures de registre) aurait répondu à la commande d'après. QEMU répond tout de suite, d'où aucun symptôme. | `8b90b1d` : une commande part de la position d'écriture du RIRB, ce qui la précède est sauté ; test `a_late_response_is_not_the_next_commands` (le codec du test retient ses réponses ; vérifié par mutation). |
| `kernel/ks/src/lib.rs:20` | L'en-tête du crate dit les pins, les flux et les états de connexion « pas encore » faits ; la PR les fait. | Fondé | `Filter::connect` et `release` sont dans `ks::filter`, le flux et ses états dans `hda::stream`. | `9e44d1f` : l'en-tête dit où ils sont, et ce qui manque (événements, allocateurs, horloges). |
| `kernel/ntoskrnl/src/sys/io_call.rs:196` | Une demande dont le thread se termine (`abandoned`) finit sans `deliver` : ni l'événement de l'appelant ni celui du fichier, remis à zéro au début de l'E/S, ne sont signalés, et qui attend le fichier bloque. | Fondé | `Request::finish` sautait `deliver` pour un demandeur abandonné, et `signal` n'est appelé que là. Le défaut était déjà dans `main` (`sys::pipe`), que la PR déplace dans `sys::io_call`. IopCompleteRequest signale encore les événements d'un IRP qu'IoCancelThreadIo annule. Le même défaut, par un autre chemin : une lecture de tube abandonnée était retirée de la file sans finir (`Deferred::drop_later`). | `f2cb76c` : `finish` livre toujours ; la livraison d'un demandeur abandonné signale les deux événements sans écrire dans son processus ni mettre son APC en file ; la lecture retirée finit avec `STATUS_CANCELLED`. Test `a_read_of_an_abandoned_thread_takes_no_data` (la lecture finit annulée, sans données, et sa fin est livrée). Pas encore : annuler les E/S d'un thread qui se termine (IoCancelThreadIo). |
| `tests/native/minoinit.c:326` | L'attente de PlugPlay boucle sans borne. | Fondé | Redite de la PR 252. | `5576fa8` (PR 252), fusionné par `6113a75`. |
| `kernel/io/src/npfs/mod.rs:716` (Codex, P2) | `transceive` écrit avec `FILE_PIPE_MESSAGE_MODE` au lieu du mode de lecture de l'autre extrémité. | Sans suite | Redite de la remarque de Vortex sur la PR 252 : NpTransceive de ReactOS passe `FILE_PIPE_MESSAGE_MODE` (`drivers/filesystems/npfs/fsctrl.c:549`). | Rien ; réponse dans le fil. |
| `drivers/audio/hda/src/stream.rs:417` (Codex, P2) | NtCancelIoFile d'un thread vide la file entière du pin et remet ses positions à zéro : deux threads qui écrivent par le même handle, l'un annule les écritures de l'autre. | Inatteignable | NtCancelIoFile n'annule que les IRP du thread qui l'appelle, mais `mmebuddy` écrit d'un seul thread, et ni lui, ni `wdmaud.drv`, ni `winmm` n'appellent CancelIo (`git grep` dans 0.4.16). Le commentaire de la fonction le disait. | Corrigé quand même (`5ba0d4e`) : seules les écritures du thread finissent annulées ; les autres restent à la suite des données jouées, ce qui était copié sans être joué revenant en file. Test `a_cancel_takes_only_the_threads_writes`. |
| `drivers/audio/hda/src/lib.rs:124` (Codex, P2) | La plage de 44 100 à 48 000 Hz laisse créer un pin à 46 000 Hz, que le flux refuse au passage en RUN (`STATUS_NO_MATCH`). | Fondé | `Filter::connect` accepte toute fréquence d'une plage, et `codec::stream_format` ne connaît que 44 100 et 48 000 Hz : un waveOutOpen à une fréquence entre les deux créait le pin, puis échouait plus loin, au lieu d'échouer à l'ouverture, où le mappeur peut convertir. | `9f48398` : une plage par fréquence, 44,1 kHz d'abord (`mmixer` ne lit que la première, MMixerFindAudioDataRange : les capacités ne changent pas) ; test `its_ranges_take_only_what_the_stream_plays`. |

Aucun défaut manqué vérifié.

## PR 255 : Ke sur tous les processeurs

Commit relu : `9495a42`, par Vortex et Codex. Évalué le 2026-12-13. Deux remarques de Vortex, une de Codex.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ke/src/dpc.rs:229` | `next_dpc` sort le DPC puis met son numéro de file à 0 sous le verrou de sa file, alors qu'une insertion sur un autre processeur le prend par un CAS sous le verrou de la sienne : entre les deux, l'insertion échoue et ses arguments sont perdus, la routine s'exécutant avec les anciens ; mettre 0 avant de le sortir. | Sans suite | Le fait est vrai : pendant cette fenêtre, l'insertion rend `false` (« déjà en file »). Mais la routine s'exécute après elle, avec les premiers arguments, ce que KeInsertQueueDpc promet d'un DPC déjà en file. KiRetireDpcList de ReactOS fait de même : il retire l'entrée, puis efface `DpcData`, sous le verrou de la file. La correction proposée serait le défaut que Codex signale plus bas : une insertion prendrait le DPC et récrirait ses liens pendant que `pop` les défait. | Rien. |
| `kernel/ke/src/sched.rs:622` | `target` désigne le processeur occupé dont le thread courant est le moins prioritaire, mais `current` ne change qu'à sa commutation : des threads rendus prêts sous un même verrou (`scan_starved`, un événement qui réveille plusieurs attentes) désignent tous ce processeur, et les autres gardent des threads moins prioritaires. | Fondé | Deux threads de priorité 15 rendus prêts l'un après l'autre, des processeurs à 5 et 6 : les deux désignaient celui à 5, et celui à 6 gardait son thread jusqu'à sa prochaine commutation. Un processeur inactif désigné quittait `idle_set`, puis passait pour un processeur occupé de priorité 0 : le thread suivant le désignait encore. | `39a459e` : `Scheduler::preempting`, la priorité du plus urgent des threads qui ont désigné un processeur depuis qu'il a examiné sa commutation, que `target` compte ; test hôte `threads_readied_together_designate_different_processors`, qui échoue sans elle. |

Manqué, trouvé par Codex sur le même commit :

| Où | Défaut | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ke/src/dpc.rs:224` | `ke_remove_queue_dpc` met le numéro de file du DPC à 0 avant de le retirer : une insertion sur un autre processeur peut le prendre entre-temps, sous le verrou de sa propre file, et récrire ses liens pendant que `DpcQueue::remove` les défait, ce qui abîme l'une des deux files. | Inatteignable | Vrai de la fonction : le retrait et l'insertion prennent deux verrous différents, que seul le numéro de file accorde, et il disait le DPC libre avant que ses liens soient défaits. KeRemoveQueueDpc de ReactOS retire l'entrée, puis efface `DpcData`. Mais seul un autotest du démarrage (`ntoskrnl`, sur le processeur de démarrage) appelle `ke_remove_queue_dpc` aujourd'hui. | `39a459e` : le DPC retiré, puis son numéro de file à 0. Pas de test : la fenêtre tient entre deux instructions sous un verrou, qu'aucun test hôte n'atteint. |

Puis `ff9220e`, relu par Vortex le 2026-12-13 : une remarque, évaluée le même jour.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ke/src/sched.rs:2091` | `terminate_user_threads` saute les threads en cours d'exécution : un thread utilisateur qui s'exécute sur un AP survit, alors que `kernel_main` compte sur cet appel pour que le shell du noyau lise seul le clavier et le port série. | Inatteignable | Vrai de la fonction : un thread de Ps peut s'exécuter sur un AP. Mais dans ce chemin, l'ancien lanceur (pris seulement si win32k n'a pas l'écran), ceux qui lisent la console sont les threads de l'ancien chargeur, que `create_user_thread` garde sur le processeur de démarrage (`owner` nul), là où s'exécute aussi cette fonction : aucun n'y est en cours d'exécution. Un thread de Ps ne lit ni le clavier ni le port série ; ses entrées passent par win32k. | Rien. |

Cette passe redonne aussi la remarque de `next_dpc` comme encore ouverte, hors des lignes changées, et dit corrigée par
`ff9220e` celle de `target`. La suivante (`4ac89b5`) n'a pas eu lieu : le quota mensuel de Vortex était épuisé.

## PR 257 : les processeurs et les affinités annoncés aux programmes

Commit relu : `1df4aa2`, par Vortex et Codex. Évalué le 2026-12-13. Une remarque de Vortex, une de Codex.

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ps/src/ethread.rs:588` | `EThread::set_affinity` vérifie l'affinité contre celle du processus, puis la donne sans verrou : un `EProcess::set_affinity` qui rétrécit le processus entre les deux et donne son masque au thread est écrasé, et le thread s'exécute hors des processeurs du processus. De même à la création d'un thread (`ethread.rs:1043`). | Fondé | La vérification lit `process.affinity()`, puis `apply_affinity` écrit sans rien tenir ; la création donnait aussi `process.affinity()` sans verrou. | `616ae2b` : un verrou par processus (`EProcess::lock_affinity`, un `KGuardedMutex` : le thread courant peut changer de processeur sous lui), sous lequel le thread vérifie et prend son affinité, et un thread créé celle du processus. `ncpu1.c` (scénario `smp-count`) : 300 tours de trois changements à la fois, puis l'affinité de chaque thread vérifiée. |

Manqué, trouvé par Codex sur le même commit :

| Où | Défaut | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/ps/src/eprocess.rs:593` | Deux SetProcessAffinityMask à la fois : l'écriture atomique du masque ne sérialise pas sa propagation aux threads ; A écrit 1, B écrit 2 et le donne à tous, A donne ensuite 1 : le processus dit 2, ses threads s'exécutent sur le processeur 0. | Fondé | `EProcess::set_affinity` écrivait le masque, puis le donnait à une copie de la liste des threads, sans verrou ; l'appelant se déplace lui-même pendant sa propagation, ce qui laisse l'autre la finir avant lui. KeSetAffinityProcess de ReactOS écrit et propage sous le verrou du processus. | `616ae2b` : le même verrou tient l'écriture et la propagation ; le même test. |

La mutation qui retire le verrou (une branche jetable, en CI le 2026-12-13) fait échouer `smp-count` dès le deuxième
tour sur AMD, du deuxième au quatrième sur Intel. Puis `722f8b0`, que ni Vortex ni Codex n'ont relu (leurs quotas
épuisés) : le test échouait lui-même en CI. Au dernier tour, les threads qui changent les affinités finissaient avant la
vérification, et un thread fini n'est plus du processus et garde son masque (KeSetAffinityProcess de ReactOS ne parcourt
que les threads encore dans le processus) ; ils attendent maintenant la vérification du dernier tour. Et sur un hôte de
CI chargé, la sonde de `smss` terminait le programme à ses 10 s, vers le 110e tour : 50 tours au lieu de 300.

## PR 259 : le renommage des fichiers (FileRenameInformation)

Commits relus par Vortex : `1cfa2b7` (la PR entière), puis `47db886` (hors des lignes changées). Évalué le 2026-12-13.
Cinq remarques, dont deux redites de la seconde passe ; Codex n'a pas relu la PR (limite d'usage de son compte). Vortex
n'a pas relu les commits suivants, `5ec62fa`, `608a616` et les fusions de `main` à partir de `7b3e4df` (sa limite
d'usage, jusqu'au 11 janvier).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `kernel/io/src/file.rs:417` | La place de l'objet fichier est changée après que `Volume::rename` a rendu le verrou des FCB, et l'entrée lue avant lui : un autre thread qui passe par le même handle peut partir de l'ancienne entrée, un second renommage par exemple. | Fondé | Deux renommages par le même objet fichier se croisaient : la place donnée par le premier pouvait écraser celle du second, et un renommage parti de l'ancienne entrée, effacée (0xE5) mais qui garde son cluster et sa taille, la déplaçait encore (`FatVolume::rename`, `move_entry` ne regarde pas si l'entrée est vivante) en une seconde entrée sur les mêmes clusters. | `47db8864` : `Volume::rename` lit l'entrée et donne la nouvelle sous le verrou des FCB ; test `two_renames_by_one_file_object_at_once_leave_it_one_entry` (deux threads ; avec l'ancien ordre, il échoue cinq fois sur cinq). |
| `kernel/io/src/volume.rs:518` | `fat.delete(&target)` vient avant `fat.rename` : si le déplacement échoue ensuite, le fichier remplacé est perdu et la source garde son nom. | Sans suite | `vfatfs` de ReactOS épinglé fait de même : `vfatPrepareTargetForRename` efface la cible (`VfatDelEntry`) avant `vfatRenameEntry`, sans la rendre si celui-ci échoue (`drivers/filesystems/vfatfs/finfo.c`). Après l'effacement, le déplacement n'échoue que sur une erreur du disque, où FAT n'est atomique nulle part (une erreur entre l'écriture de la nouvelle entrée et l'effacement de l'ancienne en laisse deux), ou faute de place, que l'effacement rend presque impossible : il libère les entrées de la cible dans le répertoire même du nouveau nom, et ses clusters. | Rien ; réponse dans le fil. |
| idem (sur `47db886`, hors des lignes changées) | La même. | Sans suite | Redite ; le code n'a pas changé. | Rien ; réponse dans le fil. |
| `kernel/ntoskrnl/src/sys/file.rs:829` | Un tube donné en RootDirectory rend STATUS_OBJECT_TYPE_MISMATCH (le handle est référencé avec le type `File`), et non le STATUS_NOT_SAME_DEVICE que disent le commentaire et la PR. | Faux | Les objets fichiers des tubes sont du type `File` : NPFS les crée par `create_object(&FILE_TYPE, …)` (`kernel/io/src/npfs/mod.rs:378`). La référence réussit, puis `ob::downcast::<File>` échoue et rend STATUS_NOT_SAME_DEVICE. Seul le handle d'un objet d'un autre type rend STATUS_OBJECT_TYPE_MISMATCH, comme ObReferenceObjectByHandle avec IoFileObjectType. | Rien ; réponse dans le fil. |
| idem (sur `47db886`, hors des lignes changées) | La même. | Faux | Redite ; le code n'a pas changé. | Rien ; réponse dans le fil. |

Aucun défaut manqué vérifié.

## PR 260 : DirectSound, un tampon secondaire rempli à chaque notification

Commit relu par Vortex : `78c62ec` (la PR entière, 13 fichiers), rien à corriger. Codex ne l'a pas relue (limite
d'usage de son compte). Évalué le 2026-12-13.

Aucune remarque.

Défaut manqué, trouvé à la relecture du diff :
- `tests/boot/dsound/scenario.txt:19` et `docs/compat/m8-son.md:351` disaient qu'une moitié remplie trop tard
  « rejouerait, et allongerait son ton de 25 % ». C'est faux pour deux des cinq remplissages :
  - le 660 Hz rejoué s'allonge de 50 % ;
  - la moitié qui tenait le silence (`parts[4]`, remplacé par `parts[6]` dans la même moitié, `dsound1.c:31` et
    `:159`), remplie en retard, joue d'abord du silence : le ton de 660 Hz est coupé et raccourci.

  `sound-gap = 500` joint alors ses deux parties, et seule la durée montre le retard, au-delà de 50 ms. Sans
  `sound-gap`, un silence de plus de 30 ms (`GAP_WINDOWS`) aurait déjà coupé le ton en deux : `sound-gap` laisse
  passer un retard de 30 à 50 ms à cet endroit, l'écart que la tolérance de durée laisse déjà partout ailleurs.
  Corrigé dans `f073e537` : les deux textes disent ce qu'une moitié en retard rejoue et l'exception.

## PR 263 : les serveurs COM d'un autre processus (RpcSs, OLE Automation)

Commit relu par Vortex : `c3d6719` (la PR entière). Évalué le 2026-12-13. Trois remarques ; Codex n'a pas relu la PR
(limite d'usage de son compte). Vortex n'a pas relu les commits suivants, dont le correctif `0e318e1` (sa limite
d'usage, jusqu'au 11 janvier).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `tests/native/comsrv1.c:231` | Le chemin que QueryPathOfRegTypeLib alloue (un BSTR) n'est jamais rendu par SysFreeString. | Fondé | L'appelant rend le BSTR ; chaque appel en perd un. La fuite est petite, le processus finit juste après. | `0e318e1` : SysFreeString après la copie du nom, `SysFreeString@4` dans `tests/native/oleaut32.def`. |
| `tests/native/minoinit.c:822` | `n == 0` vaut aussi pour un script vide : `minoinit` journalise un E_OUTOFMEMORY qui n'en est pas un et arrête l'énumération avant les scripts suivants. | Inatteignable | C'est vrai de la fonction : `__wine_register_resources` de libwine, qu'elle suit, passe un script vide comme une chaîne vide et continue. Mais les quatre bibliothèques enregistrées (`riched20.dll`, `stdole2.tlb`, `stdole32.tlb`, `mshtml.tlb` de ReactOS épinglé) ont chacune une ressource WINE_REGISTRY, non vide (2 322, 1 326, 348 et 64 997 octets, `llvm-readobj --coff-resources`). | Corrigé quand même, à peu de frais (`0e318e1`) : un script vide passe comme une chaîne vide, un script illisible rend E_FAIL. |
| `tests/native/minoinit.c:862` | Le retour d'EnumResourceNamesW est ignoré : une bibliothèque sans script WINE_REGISTRY est journalisée à 0. | Inatteignable | libwine l'ignore aussi (son DllRegisterServer rend alors S_OK). Ici le journal est le seul diagnostic, mais les quatre bibliothèques ont leur script (ligne précédente). | Corrigé quand même (`0e318e1`) : sans script qui ait échoué, l'échec de l'énumération donne l'HRESULT de son erreur (ERROR_RESOURCE_TYPE_NOT_FOUND pour une bibliothèque sans script). |

Aucun défaut manqué vérifié.

## PR 276 : `--host-cores`, QEMU tenu sur une classe de cœurs de l'hôte

Commit relu par Codex : `6bab694`. Évalué le 2026-12-22. Une remarque ; Vortex ne l'a pas relue (sa limite d'usage,
jusqu'au 11 janvier).

| Où | Remarque | Verdict | Pourquoi | Suite |
|---|---|---|---|---|
| `xtask/src/host_cores.rs:240` | Le test qui compte les processeurs logiques de l'hôte les compare à `available_parallelism()`, qui suivrait l'affinité héritée : lancé d'un shell tenu sur les processeurs 0 à 3, il compare 12 à 4 et échoue, ce qui empêche `cargo xtask test` d'aller aux scénarios. | Faux | Sous Windows, la bibliothèque standard de la chaîne épinglée (`std/src/sys/thread/windows.rs`) rend `GetSystemInfo().dwNumberOfProcessors`, le nombre de processeurs du groupe, quelle que soit l'affinité ; sa documentation dit qu'elle peut en compter trop sous un masque d'affinité. Le binaire de test lancé par `start /affinity F` (un enfant y lit l'affinité 15) passe. | Changé quand même (`6feeaf7`) : le test compare à `GetActiveProcessorCount(0)`, les processeurs du groupe 0 que lit `cores()`, sans dépendre de la bibliothèque standard ; il passe aussi sous l'affinité `0xF`. |

Aucun défaut manqué vérifié.
