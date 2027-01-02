# M9 — l'Observateur d'événements

Le mainteneur voulait, après le gel de Mino sur son Dell (2027-01-02), un journal d'événements comme celui d'XP. ReactOS a les deux
programmes : le service EventLog (`eventlog.exe`) et l'Observateur d'événements (`eventvwr.exe`). Il y manquait ce que dit le
noyau.

## L'ouvrir

Win+R, puis `eventvwr`. Le journal « System » a ce que disent les services et, sous la source « Mino », ce que dit le noyau :

| Numéro | Type | Texte |
|---|---|---|
| 1 | information | Mino started. Processors: *n*. Memory: *n* MB. |
| 2 | erreur | The program *nom* (process *n*) ended because of an error: *code*. |

Le code est celui de NT : `0xC0000005` est un accès à une adresse interdite, par exemple. Un programme qui choisit lui-même son code
de sortie n'est pas une erreur.

## Le chemin d'un événement

| Où | Quoi |
|---|---|
| `abi::event_log` | les événements, leurs textes, et la forme du message |
| `ntoskrnl::events` | une file, et un thread qui la donne au service toutes les deux secondes |
| `\ErrorLogPort` | le port LPC du service : un datagramme par événement |
| `MINOEVT.DLL` | les textes, faits par `xtask` depuis `abi::event_log` ; le registre y mène |

Ce qui arrive avant que le service soit là l'attend, à sa propre heure. Le message n'a que 328 octets : trois chaînes de 32 caractères.

`ps::set_exit_process_notify` annonce la fin de chaque processus. Le noyau ne voit pas d'où venait l'erreur : `kernel32` attrape
l'exception d'un programme de Win32, puis le termine avec son code.

**Vérifié** : le scénario `event-log`. Un programme en lance un autre, qui écrit à l'adresse 0, puis lit le journal comme le fait
l'Observateur, textes compris.

## Ce qui n'y est pas

Le détail du noyau : un écran figé, un pilote, un service qui manque. Il est dans le journal que Mino écrit sur sa clé, fait pour
être lu après un gel. Les fichiers de l'Observateur (`AppEvent.Evt`, `SysEvent.Evt`) sont sur `C:`, que Mino garde en mémoire quand il
démarre d'une clé : ils s'effacent à l'arrêt.

**Pas encore** : un arrêt imprévu dit au démarrage suivant ; les erreurs d'un disque.
