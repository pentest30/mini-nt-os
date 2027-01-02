# M9 — le journal du noyau sur la clé USB

Le 2027-01-02, Mino, démarré d'une clé USB sur le Dell du mainteneur, s'est figé pendant une vidéo ; « Shut Down » ne répondait plus.
Il n'en restait rien : sans port série, le journal n'existait que dans la machine, et l'interrupteur l'a effacé. Mino garde
maintenant ce journal sur sa clé ([ADR-040](../03-decisions.md)), et il surveille ce qui peut le figer.

## Lire le journal

Brancher la clé sur un autre système, ouvrir la partition « Mino System », puis le dossier `JOURNAL`. Chaque fichier
`BOOTn.TXT` est le journal d'un démarrage. Sa première ligne dit lequel, et sa date ; le plus grand numéro est le dernier. Les
temps qui suivent sont en secondes depuis ce démarrage.

Un journal trop long pour son fichier en garde le premier quart et la fin : la ligne `===== the newest lines are above, the
oldest below =====` marque l'endroit où la fin recouvre le plus ancien.

**Si Mino se fige : attendre quinze secondes avant d'éteindre.** S'il ne reste qu'une image figée et que le clavier répond encore,
Ctrl+Alt+J écrit ce que fait chaque thread.

## Ce qui s'écrit, et où

| Où | Quoi |
|---|---|
| `hal::journal` | un anneau de 512 Kio en mémoire : chaque ligne que le noyau envoie au port série, avec son heure. Sans verrou |
| `drivers/usb/storage` | une clé USB : « Bulk-Only Transport » et les commandes SCSI READ, WRITE, SYNCHRONIZE CACHE |
| `xhci` | les ports d'USB 3, où une clé récente se branche ; des transferts en gros qu'on attend |
| `io_manager::journal` | trouve sur la clé les fichiers faits pour le journal, puis n'écrit que dans leurs secteurs |
| `ntoskrnl::usb::stick` | le thread du contrôleur USB copie l'anneau sur la clé, chaque seconde |
| `cargo xtask image --stick` | fait les quatre fichiers de 4 Mio, à leur taille définitive |

**Un système en difficulté ne change pas un système de fichiers.** Les fichiers existent avant Mino, entiers et d'un seul tenant.
Mino ne fait que remplacer leurs octets : ni table, ni répertoire, ni autre fichier. Une clé sans ces fichiers, sans GPT, ou dont
la partition n'est pas à Mino est lue pour le savoir, puis jamais écrite.

## Ce qui surveille

| Ce qui arrive | Ce que Mino fait |
|---|---|
| un programme ne répond plus | rien : ce n'est pas un défaut du système. Une ligne par minute nomme les threads qui ont le plus calculé |
| un thread garde le verrou de USER plus de 3 s : aucune fenêtre ne répond | `ntoskrnl::watch` le nomme, puis écrit ce que fait chaque thread |
| l'horloge d'un autre processeur s'arrête | un NMI lui demande ce qu'il exécute |
| plus aucun thread du noyau ne tourne pendant 10 s : ni souris, ni clavier, ni USB | `ke::watchdog` arrête le système : `DPC_WATCHDOG_VIOLATION`, avec la pile de ce qui tient le processeur |
| le processeur de démarrage masque ses interruptions pendant 10 s | le processeur 1 l'arrête par un NMI : `CLOCK_WATCHDOG_TIMEOUT`, avec sa pile |

**Un écran STOP n'est pas sur la clé.** Le thread qui l'écrirait ne tourne plus : il faut photographier l'écran. Ce qui précède,
à une seconde près, est sur la clé.

À l'arrêt et au redémarrage, Mino attend que les dernières lignes soient écrites, trois secondes au plus.

## Vérifié

| Scénario | Ce qu'il montre |
|---|---|
| `usb-journal` | deux démarrages sur la même clé, à la vitesse d'USB 3 : chacun prend son fichier, le premier a ses dernières lignes après un redémarrage, et aucun autre octet de la clé ne change |
| `journal-report` | Ctrl+Alt+J au clavier USB, la clé à la vitesse d'USB 2 : le relevé des threads est sur la clé |
| `usb-mouse` | une clé qui n'est pas à Mino ne change pas d'un octet |
| `stuck-dispatch`, `stuck-interrupts` | un thread tient le processeur exprès : l'écran STOP nomme sa fonction |
| `shutdown-hung` | un programme qui ne répond plus n'empêche pas l'arrêt : après 30 s, `csrss` le termine |

`xtask` compare la clé, octet par octet, avec ce qu'elle était (`xtask/src/stick.rs`).

**Pas vérifié** : une vraie clé.

## Pas encore

- Une clé derrière un concentrateur.
- Les fichiers d'une clé dans une lettre de lecteur : Mino ne lit d'elle que son journal.
- L'Observateur d'événements de ReactOS, qui lit les journaux du service EventLog.
