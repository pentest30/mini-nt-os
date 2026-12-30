# Les CD et les DVD de données (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande de lire l'ISO 9660. C'est
le format des CD, des DVD de données et de leurs images : sans lui, un programme livré sur un disque ne s'installe pas, et les
additions invité de VirtualBox ne se voient pas.

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | Le format (ISO 9660, noms longs Joliet), un lecteur sur un canal IDE, sa lettre, son disque qu'on change | fait |
| 2 | Un lecteur SATA, derrière un contrôleur AHCI | fait |

**Les sources.** Des documents publics : [ECMA-119, 4e édition](https://ecma-international.org/wp-content/uploads/ECMA-119_4th_edition_june_2019.pdf)
(le format, et Joliet dans son annexe C), [ATA/ATAPI-6](https://pdos.csail.mit.edu/6.828/2018/readings/hardware/ATA-d1410r3a.pdf)
(la commande PACKET), [ATA/ATAPI-7, volume 1](https://users.utcluj.ro/~baruch/media/sie/labor/ATA-ATAPI/d1532v1r4b-ATA-ATAPI-7.pdf)
(ce que demande un lecteur derrière un pont SATA), la spécification AHCI 1.3.1 ([`m9-disques.md`](m9-disques.md)), [MMC-6](https://www.13thmonkey.org/documentation/SCSI/mmc6r02g.pdf) (les commandes d'un lecteur) et
[SCSI-2, chapitre 8](https://www.staff.uni-mainz.de/tacke/scsi/SCSI2-08.html) (TEST UNIT READY, REQUEST SENSE). Le numéro de
série et les 221 caractères d'un disque sans Joliet suivent ce que constate Wine 1.6
([`dlls/kernel32/volume.c`](https://raw.githubusercontent.com/wine-mirror/wine/wine-1.6/dlls/kernel32/volume.c)) ; son code n'est
pas repris. Le pilote `cdfs`
de l'arbre de ReactOS vient de Microsoft : il n'a pas été lu (06 §1).

## Ce que voit un programme

- **Le lecteur** est `\Device\CdRom0`, sous la première lettre libre depuis `D:`. Il est là même vide : GetDriveType dit
  `DRIVE_CDROM`, et l'ouvrir rend `STATUS_NO_MEDIA_IN_DEVICE` (`ERROR_NOT_READY`).
- **Les fichiers** : leurs noms longs si le disque a un descripteur Joliet, sinon ses noms courts sans leur version (`;1`).
- **Rien ne s'écrit.** La liste des commandes du lecteur est fermée par le type (`hal::optical::Command`) : est-il prêt, combien
  de secteurs, lire. Un lecteur ne passe jamais par le chemin des disques que Mino peut écrire (ADR-036).

Ce que la norme ne dit pas suit **ce que Windows 11 répond d'un vrai disque**, les additions invité de VirtualBox 7.2.22, relevé
le 2026-12-28 par les fonctions documentées de `ntdll` et de `kernel32` :

| Question | Réponse de Windows 11 | Mino |
|---|---|---|
| Système de fichiers | `CDFS`, noms de 110 caractères (Joliet) | pareil ; 221 sans Joliet, comme Wine |
| Drapeaux | `01080005` | `00080005` : sans l'ouverture d'un fichier par son numéro, que Mino n'a pas |
| Numéro de série | quatre sommes d'octets du descripteur, `873B-7106` | le même |
| Attributs | lecture seule pour un fichier, répertoire seul pour un répertoire | pareil |
| Dates | créé = écrit ; pas de dernier accès | pareil |
| Place libre | 0, un secteur de 2 048 octets par unité | pareil |
| `.` et `..` | dans un sous-répertoire, pas dans la racine | pareil |
| Écrire, effacer, créer, renommer | `STATUS_ACCESS_DENIED`, même `FILE_OPEN_IF` sur un fichier qui existe | pareil |
| Noms courts d'un disque Joliet | inventés (`VBOXW~13.EXE`) | pas encore : un programme de 16 bits en voudrait |

## Changer de disque

Rien ne prévient Mino qu'on a ouvert le lecteur. **Chaque ouverture d'un nom de `D:` lui demande donc s'il est prêt**, et son
volume se monte à ce moment-là.

- Un lecteur dit une seule fois que son disque a pu changer, en refusant la commande qui suit, quelle qu'elle soit. Cette
  réponse rend le disque suspect : ses descripteurs sont relus avant toute autre lecture, et ce qui était gardé de lui est oublié.
- **Le même disque remis** (mêmes descripteurs, même taille) continue de servir les fichiers ouverts.
- **Un autre disque** a son propre volume. Un fichier resté ouvert sur l'ancien rend `STATUS_WRONG_VOLUME`
  (`ERROR_WRONG_DISK`), jamais les octets du nouveau. Un programme lancé depuis l'ancien se termine à la première page qu'il
  n'avait pas encore lue (`STATUS_IN_PAGE_ERROR`) ; le système continue.
- **Un échange raté rend aussi le disque suspect** : la réponse perdue disait peut-être que le disque a changé. Un lecteur
  réinitialisé peut l'avoir oublié : son pilote le dit alors à sa place (`Sense::RESET`), même quand c'est le disque dur du même
  canal IDE qui a demandé la réinitialisation. Jusqu'au 2026-12-30, Mino pouvait lire le nouveau disque comme l'ancien.
- Un lecteur qui prépare un disque est attendu dix secondes au plus. Un lecteur qui se dit vide est interrogé quatre fois : juste
  après un changement, QEMU se dit vide une fois, puis annonce le disque.

## Comment un disque se lit

- **Un lecteur IDE** : par la commande PACKET, sans interruption ni DMA, sous le verrou de son canal, comme les disques IDE. Un
  lecteur muet reçoit DEVICE RESET, qui ne touche que lui ; le canal entier n'est réinitialisé que si cela ne suffit pas.
- **Un lecteur SATA** (`drivers/storage/ahci`, `cd`) : la même commande, que son contrôleur donne et dont il écrit la réponse en
  mémoire. Les secteurs viennent en DMA : AHCI déconseille le PIO des réponses longues, dont un contrôleur peut ne connaître
  que le premier bloc (5.6.3). Son port n'est qu'à lui, comme son verrou.
  - Un lecteur qui se tait dix secondes est repris à la commande suivante, réinitialisé s'il travaille encore. Le pilote dit
    alors lui-même que le disque a pu changer, sans compter sur le lecteur, et Io le vérifie. **Rien d'une
    commande perdue ne peut passer pour la réponse d'une autre** : il ne reprend que si son port s'est arrêté, sinon il ne
    sert plus jusqu'au redémarrage. Débranché, il échoue sans attendre.
  - Un lecteur sans DMA, ou qui prend des paquets de 16 octets, est laissé. Le journal dit pourquoi.
- Par suites de 32 secteurs, dont les 16 dernières restent en mémoire (1 Mio par lecteur).
- Un disque n'est pas de confiance : chaque place est comparée à sa taille, les répertoires et les sections sont bornés, et un
  nom qui porte un séparateur de chemin est sauté.
- **Un CD audio ou vierge** n'est pas une panne : le lecteur dit qu'il n'y a pas de données là, et l'ouverture rend
  `STATUS_UNRECOGNIZED_VOLUME`, comme pour un disque d'un format que Mino ne lit pas (UDF). Un secteur illisible, lui, rend
  `STATUS_IO_DEVICE_ERROR` au seul fichier qui l'a.

## Les vérifications (2026-12-28)

- **Le scénario `cd-rom`** (`tests/native/cd1.c`, AMD et Intel, deux processeurs, en CI) : le lecteur et son volume ; les noms
  longs, les attributs et les dates ; un fichier de 300 000 octets lu par morceaux, projeté, copié sur `C:` ; les écritures
  refusées ; un programme lancé du disque ; puis `xtask` change le disque, le sort et le remet pendant que des fichiers sont
  ouverts.
- **Les tests hôte** changent le disque avant chacune des quarante premières commandes d'une lecture : jamais un octet du
  nouveau disque ne passe pour l'ancien. Sans la comparaison du numéro de disque, trois tests échouent.
- **Windows 11 et Mino lisent pareil** le disque d'essai et les additions invité de VirtualBox : noms, tailles, dates, contenu
  et numéro de série. Les additions invité sont lues pareil par un lecteur SATA (2026-12-30 : 45 entrées, 51 Mio en 2,1 s).
- **Le scénario `cd-rom-sata`** (2026-12-30, AMD et Intel, deux processeurs, en CI) : le même programme et les mêmes réponses,
  par un lecteur SATA. Les tests hôte du pilote, contre un contrôleur en mémoire, arrêtent l'essai à tout paquet hors de la
  liste ; ils couvrent un refus, un lecteur muet, un port qui ne s'arrête pas, un lecteur débranché et un lecteur derrière un pont.
- **Dans VirtualBox**, à la main, le même programme, à un et à quatre processeurs (à deux, son micrologiciel plante avant
  Mino : [`vbox.md`](vbox.md)), par un lecteur IDE puis par un lecteur SATA, celui-ci sur le contrôleur du disque `C:`.
- **Un PC sans contrôleur IDE** a les mêmes ports, que rien ne tient : la recherche d'un lecteur y finit en une milliseconde au
  plus (q35 de QEMU, sans accélérateur) et n'y réinitialise rien (test hôte). Sur un canal qui n'a qu'un disque dur non plus.
- **L'explorateur** ouvre `D:\` : les noms longs, les tailles et les dates y sont, le nom du disque dans le titre.

## Ce qui n'est pas fait

- **Pas essayé** : un vrai lecteur. Son moteur peut mettre des secondes à répondre, et la commande se fait sous le verrou de
  son canal ou de son port : le processeur attend avec elle.
- Un lecteur SATA branché après le démarrage, ou remplacé par un autre modèle ; `\\.\D:` et ses contrôles, donc ni éjection ni
  gravure ; les CD audio et vidéo ; UDF ; les noms Unix (Rock Ridge) ; la dernière session d'un disque multisession ; démarrer
  d'un CD ; prévenir les programmes qu'un disque arrive (WM_DEVICECHANGE, lancement automatique).
- Un disque retiré ne fait pas demander de le remettre : le programme reçoit l'erreur.
