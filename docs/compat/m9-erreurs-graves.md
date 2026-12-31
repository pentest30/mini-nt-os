# Les erreurs graves : la boîte d'un programme qui s'arrête (M9)

Un programme qui finissait sur une exception disparaissait sans un mot : le mainteneur l'a vu le 2026-12-31 avec une démo de jeu
(`c0000005`, une écriture à une adresse invalide). XP montre une boîte de message, « … - Application Error ». `kernel32` la demande au noyau
par NtRaiseHardError, que Mino n'avait pas.

## Le chemin d'une erreur

1. **Le programme** : le filtre des exceptions de `kernel32` (UnhandledExceptionFilter) lève l'erreur `STATUS_UNHANDLED_EXCEPTION`
   (`c0000144`) avec quatre paramètres : le code, l'adresse de l'instruction, lecture ou écriture, l'adresse visée. `ntdll` en lève
   une aussi quand il manque une DLL ou une fonction.
2. **Le noyau** (`ex::hard_error`, `ntoskrnl::sys::hard_error`) capture les paramètres, décide, envoie un message
   `LPC_ERROR_EVENT` au port d'exception du processus, `\Windows\ApiPort`, ou au port par défaut que `csrss` a donné
   (NtSetDefaultHardErrorPort), et attend.
3. **`csrss`** le passe à `winsrv`, qui lit les chaînes chez le programme, compose le titre et le texte, va sur le bureau
   d'entrée et montre la boîte.
4. **La réponse** (OK, Annuler, Oui, Non…) revient au programme, qui finit avec son exception comme code de fin.

La spécification est ReactOS 0.4.16 : `ntoskrnl/ex/harderr.c`, `subsystems/csr/csrsrv/api.c`,
`win32ss/user/winsrv/usersrv/harderror.c`, `dll/win32/kernel32/client/except.c`. Son code n'est pas repris. La place de chaque
champ du message (`abi::hard_error::HardErrorData32`) est celle que lit le `winsrv.dll` épinglé.

## Ce que le noyau vérifie

| Argument | Refusé avec |
|---|---|
| plus de 5 paramètres, ou une adresse de paramètres pour aucun | `STATUS_INVALID_PARAMETER_2` |
| une option au-delà de la huitième | `STATUS_INVALID_PARAMETER_4` |
| `Response`, les paramètres, un UNICODE_STRING du masque, ou ses caractères hors de la mémoire du programme | `STATUS_ACCESS_VIOLATION`, `STATUS_DATATYPE_MISALIGNMENT` |
| une chaîne du masque de plus de `0xFFFD` octets | `STATUS_INVALID_PARAMETER` |

**La dernière règle protège `csrss`** d'un défaut de ReactOS 0.4.16 (UserpCaptureStringParameters) : `winsrv` alloue la longueur de la
chaîne et deux octets, comptés sur 16 bits, puis la copie. Avec `0xFFFE`, le bloc a une taille nulle et 64 Kio s'écrivent sur
le tas : essayé le 2026-12-31, `csrss` finissait, et le système avec lui. ReactOS ne vérifie pas cette longueur dans son noyau.

Reste une course : `winsrv` relit la chaîne après le noyau, et un programme qui en change la longueur entre les deux passe
outre. Le noyau n'y peut rien ; il faudrait corriger `winsrv` (ADR-032).

`Response` est écrite une fois avant d'envoyer : un programme qui ne pourrait pas lire sa réponse ne dérange personne. Le masque
ne garde que les paramètres présents. Les caractères d'une chaîne ne sont pas lus par le noyau : `winsrv` se passe de ceux
qu'il ne peut pas lire. La réponse de `csrss` est vérifiée aussi : trop courte ou inconnue, elle vaut « personne n'a
répondu ».

## Quand il n'y a pas de boîte

- **Le processus n'en veut pas** : SetErrorMode(`SEM_FAILCRITICALERRORS`), sauf si l'erreur passe outre (`0x10000000`, ce que fait
  `kernel32` pour une exception). SetErrorMode(`SEM_NOGPFAULTERRORBOX`) se décide dans `kernel32`, sans appeler le noyau.
- **Le thread n'en veut pas** : RtlSetThreadErrorMode.
- **`csrss` lui-même** : il attendrait sa propre réponse. Il lève une erreur à chaque démarrage (`STATUS_IO_PRIVILEGE_FAILED`, il
  demande l'accès direct aux ports), que ReactOS laisse aussi passer.
- **Personne ne montre encore les erreurs** : `smss`, et tout ce qui précède `csrss`.
- **Un thread que `csrss` ne connaît pas** (fait par RtlCreateUserThread, ou d'un programme sans `kernel32`) : `winsrv` lirait un
  pointeur nul, `csrss` finirait, et le système avec lui. Un défaut de ReactOS 0.4.16, dans UserServerHardError. N'importe
  quel programme aurait pu arrêter Mino ainsi ; le noyau regarde donc si `csrss` tient un handle sur le thread, ce qu'il fait
  pour chacun de ceux qu'il connaît.

L'appel rend alors `STATUS_SUCCESS` et « ResponseReturnToCaller », comme ReactOS. Le journal série dit chaque erreur envoyée
(« ex: hard error … shown by PID … »), et les 16 premières que personne n'a pu montrer.

## L'arrêt du système

`OptionShutdownSystem` est ce que `smss` et `csrss` demandent quand ils ne peuvent pas continuer. Il faut `SeTcbPrivilege` et
`SeShutdownPrivilege` actifs, comme dans ReactOS ; sinon `STATUS_PRIVILEGE_NOT_HELD`. Le système s'arrête sur
`FATAL_UNHANDLED_HARD_ERROR` (`0x4C`), avec le nom du processus et la première chaîne de l'erreur.

Sous la sonde des scénarios, qui laisse passer la fin des objets critiques (`ps::set_critical_breaks_ignored`), l'erreur est
journalisée et rend la main : `smss` y finit après son programme, sans arrêter la machine.

**Un écart voulu avec ReactOS** : il arrête aussi le système pour toute erreur levée avant que `csrss` ait donné son port, ou par
`csrss` même. Mino les journalise : elles étaient déjà sans effet, et le démarrage continue.

## L'attente

Le thread attend en mode utilisateur : la fin de son processus interrompt l'attente (ADR-034). La boîte, elle, est dans `csrss` :
elle reste à l'écran jusqu'à ce qu'on y réponde, et sa réponse ne va à personne. ReactOS fait de même.

Un thread de `csrss` est pris tant que la boîte est là ; `csrsrv` en crée un autre quand il n'en reste plus pour servir son port.
Avec seize boîtes sans réponse, il n'en crée plus : les erreurs suivantes finissent sans boîte (lu dans sa source, pas essayé).

## La boîte devant les autres

`winsrv` met la boîte au premier plan (`MB_SETFOREGROUND`). La première y arrivait ; une boîte montrée par un thread de `csrss` qui en
avait déjà montré une perdait le clavier aussitôt. Un défaut de win32k, corrigé avec ce service
([`m6-fenetres.md`](m6-fenetres.md), étape 43).

**Un jeu en plein écran** a une fenêtre « toujours au-dessus » (`WS_EX_TOPMOST`) : c'est ce que fait le Direct3D 9 de ReactOS
(`wined3d`). La boîte avait le clavier, mais restait dessous : le jeu semblait figé, l'écran encore dans sa résolution. `winsrv` demande
pourtant une boîte `MB_SYSTEMMODAL`, qui passe au-dessus de tout selon la documentation publique de MessageBox ; le `user32` de
ReactOS ne regarde que `MB_TOPMOST`. Mino le rattrape dans win32k : les fenêtres de premier niveau qu'un thread de `csrss` crée sur le
bureau d'entrée (UserThreadUseActiveDesktop) sont `WS_EX_TOPMOST`. La boîte `MB_SYSTEMMODAL` d'un programme ordinaire garde ce
défaut. L'écran revient au mode du bureau quand le jeu finit, donc après la réponse.

## Le bouton « Cancel »

La boîte propose « Cancel » pour déboguer le programme : `kernel32` lance alors l'outil que nomme le registre (`AeDebug`),
`drwtsn32` chez ReactOS. Il abandonne aussitôt : Mino n'a pas encore les services de débogage (NtCreateDebugObject). Le
programme finit avec son exception, comme après « OK ». Essayé le 2026-12-31 dans une session, depuis `explorer`.

## Les scénarios

`hard-error` (`tests/native/harderr1.c`, AMD et Intel) prend la place de `winlogon.exe` :

1. des paramètres hostiles, tous refusés, dont la chaîne trop longue ; des erreurs dont le processus ou le thread ne veut pas, sans boîte ;
2. un programme sans boîte (`SEM_NOGPFAULTERRORBOX`), et un autre lancé par un banc qui n'en veut pas ;
3. un programme qui écrit en `0x10` : la boîte devant sa fenêtre, son titre et son texte ; Entrée la ferme, et le programme
   finit avec `c0000005` ;
4. une erreur avec deux chaînes, et sa réponse (« Non ») ;
5. la même avec une chaîne que personne ne peut lire, avec la plus longue chaîne permise, et avec des nombres à la place des
   chaînes : `csrss` continue ;
6. un programme terminé sous sa boîte, qui reste jusqu'à la réponse ;
7. un thread que `csrss` ne connaît pas : pas de boîte, et le système continue ;
8. un jeu en plein écran, 640×480, sa fenêtre au-dessus de toutes : la boîte est devant elle, ce que vérifie la capture de
   l'écran.

Sur le noyau d'avant, il échoue dès la première étape. Dans `hard-error-stop`, un processus au jeton de
System demande deux fois l'arrêt du système : refusé tant que son privilège n'est pas actif, puis l'écran STOP `0x4C`.
