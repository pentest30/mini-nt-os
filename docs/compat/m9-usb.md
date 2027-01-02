# L'USB (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande le contrôleur xHCI, des
claviers et des souris USB. Sur beaucoup de PC récents, il n'y en a pas d'autres. Sur le portable du mainteneur (un Dell
Inspiron 15 3530), le clavier est en PS/2, mais aucun pointeur ne marche sans l'USB.

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | Démarrer sur un PC sans contrôleur PS/2 | fait |
| 2 | Le contrôleur xHCI en route, son interruption par message, ce qui est branché sur ses ports | fait |
| 3 | Reconnaître un périphérique : son adresse, ses descripteurs ; le brancher et le débrancher à tout moment | fait |
| 4 | Un clavier et une souris USB jusqu'à win32k | fait |
| 5 | Les concentrateurs (*hubs*) : les stations d'accueil, les écrans et beaucoup de façades de PC en ont un | |

**Les sources.** Les pilotes sont écrits d'après des spécifications publiques : *eXtensible Host Controller Interface for
Universal Serial Bus*, révision 1.2 (Intel), *Universal Serial Bus Specification*, révision 2.0, *Device Class Definition
for Human Interface Devices (HID)*, révision 1.11, et *HID Usage Tables*, version 1.12. Aucune dépendance de plus.

**Ce qui ne se voit qu'à la main.** QEMU ne montre ni un firmware qui tient le contrôleur, ni des contextes de 64 octets,
ni des pages réservées au contrôleur : les tests hôte les simulent. Un vrai PC n'a pas encore été essayé.

## Étape 1 — Un PC sans contrôleur PS/2 (2026-12-27)

Un port auquel personne ne répond se lit `FF`. Mino prenait cette valeur pour l'état du 8042, attendait ses réponses en
vain et pouvait en faire des touches. `hal::ps2::detect` la reconnaît : IRQ1 et IRQ12 restent fermées, et le démarrage va
au bout. Un scénario le demande par `ps2 = off` (`no-ps2`). Les scénarios de l'USB s'en servent aussi : sans PS/2, une
touche ne peut venir que de l'USB.

## Étape 2 — Le contrôleur (2026-12-27)

**Ce que QEMU et OVMF ont montré avant d'écrire.** Les registres d'un contrôleur xHCI sont à 32 Gio (768 selon le modèle de
processeur), hors de la projection directe de Mino (4 Gio), et son interruption partage l'IRQ 11 avec les autres cartes. Deux briques manquaient donc :

- **`mm::io_space`** (MmMapIoSpace) projette les registres d'un périphérique où qu'ils soient, sans cache, à des adresses
  de la région des vues système.
- **`hal::msi`** donne un vecteur à une carte, qui interrompt en écrivant un message à l'APIC, sans ligne ni 8259.
  `hal::pci::message` l'écrit dans la carte, sous l'une des deux formes : MSI (les contrôleurs d'Intel, celui de NEC) ou
  MSI-X (`qemu-xhci`). Quatre vecteurs, de `0x40` à `0x43`, au niveau des périphériques ; tous vont au processeur de
  démarrage.

**Le pilote**, `drivers/usb/xhci` :

| Partie | Ce qu'elle fait |
|---|---|
| `capabilities::Capabilities` | lit ce que le contrôleur dit de lui, et refuse des registres hors de sa barre ; quels ports parlent USB 2 |
| `controller::Controller::bring_up` | prend le contrôleur au firmware, l'arrête, le remet à zéro, lui donne ses pages et ses anneaux, le lance, met ses ports sous tension |
| `Controller::serve` | lit les événements et rend leur place au contrôleur, qui peut alors interrompre de nouveau |
| `controller::Interrupts::claim` | dans l'interruption : efface la cause ; rien d'autre |
| `ring` | les anneaux de commandes et d'événements, et le bit de cycle qui dit à qui est un bloc |

Une commande à la fois : le pilote la pousse, sonne, puis attend son événement en servant ceux qui viennent entre-temps.
Un contrôleur qui ne répond pas en une seconde est laissé.

**Le noyau**, `ntoskrnl::usb` : un thread par contrôleur, juste sous celui de l'entrée brute. L'interruption met un DPC
dans la file, qui réveille le thread. La première commande, qui ne fait rien, doit interrompre ; sinon, le thread regarde
le contrôleur toutes les 10 ms. La mise en route se fait dans ce thread : un firmware lent à lâcher le contrôleur ne
retarde pas le démarrage.

**Vérifié** : le scénario `usb-controllers` (AMD et Intel, quatre processeurs, sans PS/2) donne deux contrôleurs à Mino, un
par MSI-X, l'autre par MSI ; chacun interrompt et voit ce qui est branché sur lui. Les tests hôte du pilote passent contre
un contrôleur simulé : 600 commandes, qui font plusieurs fois le tour des deux anneaux, un firmware qui ne lâche pas, une
remise à zéro qui ne finit pas, la mémoire qui manque à chaque bloc.

**Pas encore** : une commande qui expire arrête le pilote au lieu d'être annulée ; le numéro
d'un APIC au-dessus de 255 (le contrôleur est alors scruté).

## Étape 3 — Ce qu'on branche et débranche (2026-12-27)

Le contrôleur connaît un périphérique par un emplacement (*slot*) : deux contextes en mémoire et un anneau par point de
terminaison. `Controller::next_change` agit sur les ports l'un après l'autre :

1. la connexion doit rester stable 100 ms ;
2. le port est remis à zéro, ce qui dit la vitesse du périphérique ;
3. le périphérique reçoit un emplacement et une adresse ;
4. il donne ses descripteurs. À pleine vitesse, la taille de ses paquets n'est connue qu'après les huit premiers octets.

Un périphérique qui échoue est remis à zéro trois fois, puis laissé. Débranché, il rend son emplacement et sa mémoire, qui
resservent. Rien de ce qu'il dit n'est cru sur parole : une longueur nulle ou qui dépasse finit la lecture.

Le journal nomme chacun, ce qui aidera sur un vrai PC ; d'un inconnu, il donne la classe, la sous-classe et le protocole de
chaque interface :

```
[usb] 00:03.0: port 5: 0627:0001, high speed: keyboard
[usb] 00:03.0: port 6: 0409:55aa, full speed: no driver for it (09/00/00)
[usb] 00:03.0: port 5: unplugged
```

Un port d'USB 3 se met en service tout seul : il donne d'emblée la vitesse de ce qui y est branché. Mino les laissait de côté ; il
les sert depuis que sa clé garde son journal ([`m9-journal.md`](m9-journal.md)).

## Étape 4 — Le clavier et la souris (2026-12-27)

`drivers/input/usbhid` ne touche à aucun matériel : il traduit des rapports en touches et en mouvements, ceux que donne
déjà le pilote PS/2. win32k n'a donc rien de nouveau à connaître.

- **Le clavier** passe par son protocole de démarrage : un rapport de huit octets, les touches enfoncées. La différence avec
  le précédent donne ce qui est enfoncé et relâché, traduit en scan codes.
- **La répétition.** Un clavier USB ne répète pas une touche tenue, un clavier PS/2 si. Le thread du contrôleur le fait :
  après une demi-seconde, puis 30 fois par seconde.
- **La souris** décrit elle-même son rapport : où sont ses boutons, ses axes et sa molette. La lire donne la molette, que le
  protocole de démarrage n'a pas, et les tablettes, qui donnent des positions. Une souris dont la description n'a pas de sens
  sert par son protocole de démarrage.
- **Débranché**, un clavier relâche ses touches et une souris ses boutons : personne d'autre ne le dirait.

`ntoskrnl::usb::hid` règle le périphérique et l'écoute ; ses rapports vont au thread d'entrée brute par une file
(`ntoskrnl::input::submit`), où deux mouvements de suite n'en font qu'un. Une erreur de transfert relance l'écoute ; après
cinq de suite, elle s'arrête.

**Vérifié** (AMD et Intel, sans PS/2) :

| Scénario | Ce qu'il montre |
|---|---|
| `usb-keyboard` | le programme du scénario `keyboard` reçoit les mêmes messages par l'USB |
| `usb-mouse` | celui de `mouse` aussi, avec une souris à pleine vitesse : déplacement, clics, double-clic, molette, curseur |
| `usb-plug` | un clavier débranché touche enfoncée, une souris débranchée bouton enfoncé, une tablette, un concentrateur, puis un autre clavier sur un port qui a déjà servi |

Les tests hôte vont où QEMU ne va pas : cent branchements de suite sans mémoire de plus, un périphérique muet, un qui
refuse, un descripteur de rapport abîmé à chaque octet, un récepteur sans fil dont la souris n'est pas le premier rapport,
un périphérique à basse vitesse (1,5 Mbit/s), comme beaucoup de vraies souris : QEMU n'en a pas.

**Dans VirtualBox** 7.2 (à la main, le 2026-12-27, un processeur, le clavier et la souris USB de la machine) : les
programmes des scénarios `keyboard` et `mouse` reçoivent les touches, le déplacement, les clics, le double-clic et la
molette. Le contrôleur de cette machine (puce PIIX3) n'offre pas d'interruption par message : Mino le regarde toutes les
10 ms, un chemin que QEMU ne montre pas. VirtualBox garde un contrôleur PS/2 ; le noyau de l'essai l'ignorait, par une ligne
changée dans `hal::ps2::detect`, pour que rien ne passe par lui.

**Sous WHPX**, l'accélérateur de QEMU sur le PC du mainteneur, QEMU s'arrêtait au premier accès au contrôleur
(`decode->rex.rex`) : d'une lecture volatile, le compilateur avait fait un `test` du registre en mémoire, que QEMU ne sait
pas émuler. Chaque accès est maintenant un `mov` seul (`xhci::registers`), et `usb-controllers` passe avec
`--accel whpx`. La CI, sans WHPX, ne le verrait pas.

**Pas vérifié** : sur un vrai PC, avec un vrai clavier ou une vraie souris.

Un téléphone qui partage son Internet est servi depuis ([`m9-telephone.md`](m9-telephone.md)), et la clé de Mino aussi, pour son
journal ([`m9-journal.md`](m9-journal.md)).

**Pas encore** :

- ce qui est branché derrière un concentrateur n'est pas vu ;
- les fichiers d'une clé ou d'un disque USB, dans une lettre de lecteur ;
- un clavier sans protocole de démarrage, les voyants (Verr. maj.), les touches multimédias, les boutons 4 et 5 ;
- la vitesse de répétition choisie dans le panneau Clavier (SPI_SETKEYBOARDSPEED), comme pour le PS/2 ;
- la mise en veille d'un port.
