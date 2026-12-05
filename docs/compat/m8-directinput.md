# DirectInput (M8) — les crochets de bas niveau, le nom des touches

Le jalon M8 ([05 — Feuille de route](../05-feuille-de-route.md#m8--multimédia-et-jeux)) demande DirectInput. Celui de
la pile épinglée est le `dinput` de Wine (`dinput.dll`, `dinput8.dll` de ReactOS 0.4.16) : son clavier et sa souris
système ne lisent pas de pilote, ils prennent leurs données de crochets WH_KEYBOARD_LL et WH_MOUSE_LL qu'un thread à
lui (`hook_thread`) pose dès qu'un périphérique est acquis, et retire au dernier relâché. Sans ces crochets, un jeu
n'a ni clavier ni souris.

## Ce qui manquait (2026-12-05)

Mesuré avant de corriger, par deux scénarios écrits pour cela :

- `ll-hooks` (`tests/native/llhook1.c`) : le programme pose les deux crochets, QEMU tape A, X et B. Les crochets se
  posent (`hooks set: keyboard 1, mouse 1`), mais Mino journalise « a hook of type 13 is set, but hooks of that type
  are not called yet » : `keyboard hook: 0 calls`, et la fenêtre reçoit X que le crochet devait avaler
  (`window: down 41, up 41, down 58, up 58, down 42, up 42`) ;
- `dinput` (`tests/native/dinput1.c`, alors avec le clavier) : `DirectInput8Create`, puis l'acquisition du
  clavier et de la souris réussissent (`00000000`), et `dinput8` pose ses crochets des types 13 et 14 (et 4,
  WH_CALLWNDPROC, pour DISCL_FOREGROUND) : aucun n'est appelé, aucune donnée ne vient.

Les deux échouent sur ce marqueur, AMD et Intel.

Avec les crochets appelés, la souris de `dinput` reçoit ses données, mais pas son clavier : à sa création
(`alloc_device` de `dinput/keyboard.c`), `dinput8` nomme chaque scan code par GetKeyNameTextA, et décrit une touche
par objet. Sous Mino, NtUserGetKeyNameText n'est pas fait (« NtUserGetKeyNameText (0x119e) is not implemented […]
256 calls, the first returned 0 ») : le clavier n'a aucun objet, et chaque touche que son crochet reçoit est jetée
(pas d'objet pour son scan code). Le scénario `dinput` n'essayait donc que la souris ; le clavier attendait
NtUserGetKeyNameText ([plus bas](#le-nom-des-touches-ntusergetkeynametext)). Au même moment, GetKeyboardType rend 0 (« Unknown keyboard type=0,
subtype=0 », juste après « NtUserCallOneParam class 0x29 is not implemented ») : `dinput` donne alors à son
clavier le sous-type DIDEVTYPEKEYBOARD_PCENH, celui qu'un clavier PC étendu aurait eu, sans conséquence ici.

## Ce que fait Mino

Le thread d'entrée brute (RIT, `ntoskrnl::input`) appelle les crochets de bas niveau du bureau d'entrée
(`win32k::hook::call_low_level`, co_HOOK_CallHooks de ReactOS) :

| Entrée | Quand | Ce que reçoit le crochet |
|---|---|---|
| Une touche (`win32k::input::send_key`, ProcessKeyEvent) | une fois l'état du clavier changé (GetAsyncKeyState la voit), avant les raccourcis et le message | `wParam` : WM_KEYUP pour toute touche relâchée (ReactOS ne donne jamais WM_SYSKEYUP), WM_SYSKEYDOWN si Alt est enfoncée sans Ctrl, WM_KEYDOWN sinon ; KBDLLHOOKSTRUCT (`input::low_level_key`) : la touche virtuelle de la disposition (VK_LSHIFT, pas VK_SHIFT), le scan code, LLKHF_EXTENDED, LLKHF_ALTDOWN, LLKHF_UP, le temps du message |
| Un mouvement (`win32k::mouse::process_mouse_input`, UserSetCursorPos) | avant que le curseur bouge : GetCursorPos rend encore l'ancien point | WM_MOUSEMOVE ; MSLLHOOKSTRUCT (`mouse::low_level_mouse`) : le nouveau point à l'écran |
| Un bouton | une fois son état changé (GetAsyncKeyState) | WM_LBUTTONDOWN… ; le point du curseur |
| La molette | après les boutons | WM_MOUSEWHEEL ; le pas dans le mot haut de `mouseData` |

Le `dinput` de Wine tire l'écart d'un mouvement du point du crochet et de GetCursorPos (`dx = hook->pt.x -
GetCursorPos().x`) : le curseur ne doit bouger qu'après les crochets. Une touche avalée reste dans l'état du clavier
et les raccourcis la voient encore, comme dans ProcessKeyEvent de ReactOS ; un mouvement, un bouton ou un pas de
molette avalés ne vont à aucune fenêtre.

Le point d'un mouvement est calculé avant les crochets et rangé après eux. Un SetCursorPos fait pendant qu'on les
attend, par leur procédure ou par un autre thread, est donc recouvert par le point de l'entrée. C'est aussi le cas
dans ReactOS : UserSetCursorPos range `gpsi->ptCursor` après co_MsqInsertMouseMessage, dont l'attente des crochets
(co_MsqSendMessage) lâche le verrou de USER. Seul un mouvement avalé laisse le curseur où il est (voir les écarts).

Chaque crochet est appelé dans le thread qui l'a posé, par sa file (co_IntCallLowLevelHook, `MSQ_ISHOOK`) :
l'appel est un message envoyé sans fenêtre (`win32k::sent::SentMessage::hook`, `send_hook`), avec la copie de
l'enregistrement, que ce thread traite avec ses autres messages envoyés (GetMessage, PeekMessage, ses attentes :
`sent::dispatch_one`, `hook::call_sent`). Le RIT, qui n'a pas de file, attend la valeur au plus 300 ms
(`hook::LOW_LEVEL_TIMEOUT_MS`, le `LowLevelHooksTimeout` par défaut ; ReactOS ne le lit pas du registre non plus) ;
à l'échéance, l'entrée continue sans ce crochet (journalisé une fois). Un appel encore dans la file en est retiré et
ne sera pas fait ; un appel que le thread a déjà pris va au bout, et sa valeur est perdue. ReactOS fait de même :
à l'échéance, co_MsqSendMessage ne retire qu'un message pas encore distribué. Pendant l'appel, le crochet est le crochet courant de son thread, sans suivant
(`phkNext` à 0) : CallNextHookEx y rend 0 sans appel système, et NtUserCallNextHookEx rend 0 sans lire `lParam`
pour un crochet de bas niveau courant.

## Écarts

- **L'ordre des appels.** ReactOS appelle tous les crochets de bas niveau du bureau et garde la valeur du dernier ;
  Windows n'appelle que le premier, qui passe l'entrée au suivant par CallNextHookEx. Mino les appelle l'un après
  l'autre, du dernier posé au premier, jusqu'à ce que l'un rende une valeur non nulle (`hook::until_swallowed`) :
  chaque procédure est appelée une fois, comme sous Windows quand elle passe l'entrée au suivant, et une entrée
  avalée ne va pas plus loin.
- **Un mouvement avalé ne déplace pas le curseur.** ReactOS range quand même le point (`gpsi->ptCursor`), sans
  redessiner le pointeur.

## Le nom des touches (NtUserGetKeyNameText)

Le clavier de `dinput8` ne garde que les touches que GetKeyNameText nomme. Mesuré avant de corriger, par deux
scénarios :

- `keyboard` (`tests/native/keys1.c`) demande le nom de huit touches par GetKeyNameTextW : toutes rendent 0, avec
  l'erreur 120 (ERROR_CALL_NOT_IMPLEMENTED) ;
- `dinput`, son clavier rendu : le service manque.

Mino lit maintenant les deux listes de noms de la disposition au chargement (`win32k::kbdtables::Tables::parse`).
Ce sont `pKeyNames` et `pKeyNamesExt` de KBDTABLES : des VSC_LPWSTR (`abi::kbd::VscLpwstr32`), jusqu'à l'entrée
sans chaîne. Les chaînes ont au plus 64 caractères ; une liste ou une chaîne sans fin fait refuser la disposition,
comme les autres tables.

NtUserGetKeyNameText (`sys::input`, `Tables::key_name`) suit les règles de ReactOS :

- **Le scan code** est dans les bits 16 à 23 de `lParam`. Le bit 24 (`KF_EXTENDED` du mot haut) cherche le nom dans
  la liste étendue.
- **Le bit 25** (LP_DO_NOT_CARE_BIT) ignore le côté : Shift droite (36) devient Shift gauche (2A), et Ctrl et Alt
  perdent `E0`.
- **Une touche sans nom** prend le caractère sans modificateur de la touche virtuelle de son scan code (IntVkToChar),
  pris dans la table des touches sans préfixe : « a » pour A. Une touche étendue sans nom prend donc le caractère de
  la touche sans préfixe : `E0 02` donne « 1 ». Une touche virtuelle à drapeaux (KBDEXT, KBDNUMPAD) n'a pas de
  caractère.
- **Le nom écrit** porte son NUL et se coupe à `cchSize - 1` caractères. Le service rend le nombre de caractères
  écrits, sans le NUL.
- **Les échecs** :
  - `cchSize` inférieur à 1, ou pas de disposition : 0 ;
  - une touche sans nom ni caractère : 0, avec ERROR_INVALID_PARAMETER.

La disposition américaine épinglée a 52 noms et 23 noms étendus. ReactOS y appelle Caps Lock « CAPLOK Lock ».

À vérifier sous XP : son nom d'une touche de lettre est peut-être la majuscule (« A »), là où ReactOS, et donc Mino,
donnent le caractère sans Shift.

## Les scénarios

- `ll-hooks` (`tests/native/llhook1.c`, AMD et Intel) : un thread pose les deux crochets et prend ses messages ;
  QEMU tape A, X, B : le crochet du clavier voit chaque touche enfoncée et relâchée (`wParam`, touche virtuelle, scan
  code, LLKHF_UP), dans ce thread, dans l'ordre de leurs temps, et avale X : la fenêtre ne reçoit que A et B. QEMU
  bouge la souris de (10, 5), clique et tourne la molette : le crochet de la souris voit le mouvement en (650, 405)
  pendant que GetCursorPos rend encore (640, 400), puis le bouton (avalé : la fenêtre ne le reçoit pas) et la
  molette (`mouseData` FF880000). Puis un crochet dont le thread dort 6 s sans prendre ses messages : C arrive à la
  fenêtre pendant son sommeil (chaque appel expire en 300 ms), et le crochet n'est jamais appelé, même au réveil.
- `dinput` (`tests/native/dinput1.c`, AMD et Intel) : le clavier et la souris système de `dinput8`, non exclusifs
  au premier plan d'une fenêtre, avec un tampon d'événements.
  - Le clavier : GetObjectInfo nomme ses objets par GetKeyNameTextW (« Esc, a, Right Ctrl » pour DIK_ESCAPE,
    DIK_A et DIK_RCONTROL, une touche étendue). QEMU tape A et B : GetDeviceData rend DIK_A et DIK_B enfoncées (0x80)
    et relâchées, et GetDeviceState ne montre ensuite aucune touche enfoncée.
  - La souris : QEMU la bouge de (20, -10) et clique. GetDeviceData rend le mouvement sur X et Y (DIMOFS_X 20,
    DIMOFS_Y -10) et le bouton gauche enfoncé (0x80) puis relâché ; GetDeviceState donne `lX` 20 et `lY` -10 ; le
    curseur est passé de (640, 400) à (660, 390).
- `keyboard` (`tests/native/keys1.c`) : GetKeyNameTextW pour Esc, A, `E0 1D` (avec et sans le bit 25), 36 (avec et
  sans), Backspace dans un tampon de 4 caractères (« Bac »), et 60 (0, erreur 87).

Tests hôte :
- les crochets : `input::tests::a_low_level_keyboard_hook_sees_the_layout_s_key_and_its_flags`,
  `mouse::tests::a_low_level_mouse_hook_gets_the_point_and_the_wheel_s_step`,
  `hook::tests::low_level_hooks_are_called_until_one_swallows_the_input`,
  `hook::tests::a_low_level_hook_gets_its_record_after_its_arguments`,
  `sent::tests::a_low_level_hook_call_is_a_sent_message_without_a_window` ;
- le nom des touches : `kbdtables::tests::a_key_is_named_by_its_layout_or_by_its_character`,
  `kbdtables::tests::a_name_is_read_up_to_its_nul_within_a_limit` et `kbdtables::tests::the_us_layout_of_reactos`.

## Pas encore

- Les noms des touches mortes (`pKeyNamesDead`), que le GetKeyNameText de ReactOS ne lit pas non plus.
- GetKeyboardType rend 0 (NtUserCallOneParam 0x29 sans handler).
- WH_CALLWNDPROC n'est pas appelé : le `dinput` de Wine en pose un pour DISCL_FOREGROUND, qui relâche un
  périphérique quand sa fenêtre perd le premier plan ; sous Mino, il reste acquis en arrière-plan.
- SendInput : aucune entrée n'est injectée, LLKHF_INJECTED et LLMHF_INJECTED ne sont jamais mis.
- Les boutons X de la souris (`mouseData` de WM_XBUTTON*), ClipCursor (la souris exclusive de `dinput` la borne à
  sa fenêtre), WH_KEYBOARD et WH_MOUSE.
- La souris exclusive (DISCL_EXCLUSIVE) : `dinput` y ramène le curseur au centre de la fenêtre par SetCursorPos,
  dont le WM_MOUSEMOVE ne passe pas par les crochets (UserSetCursorPos sans les crochets) ; pas encore essayée.
  - Son crochet ne fait que demander le retour (`need_warp`) et n'avale aucun mouvement. Le retour se fait plus tard,
    dans GetDeviceState ou GetDeviceData (`warp_check`), dans le thread de l'application.
  - Ce retour peut donc tomber pendant que le RIT attend le crochet. Il est alors recouvert par le point de l'entrée,
    comme dans ReactOS (voir plus haut), et refait après le mouvement suivant.
  - S'il tombe avant que le crochet lise GetCursorPos, l'écart que le crochet en tire part du centre : un saut,
    dans ReactOS aussi.
- Les manettes (`joystick` de `dinput` : WinMM ou HID), le retour de force.
