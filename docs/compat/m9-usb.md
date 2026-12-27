# L'USB (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande le contrôleur xHCI, des
claviers et des souris USB. Sur beaucoup de PC récents, il n'y en a pas d'autres. Sur le portable du mainteneur (un Dell
Inspiron 15 3530), le clavier est en PS/2, mais aucun pointeur ne marche sans l'USB.

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | Démarrer sur un PC sans contrôleur PS/2 | fait |
| 2 | Le contrôleur xHCI en route, son interruption par message, ce qui est branché sur ses ports | fait |
| 3 | Reconnaître un périphérique : son adresse, ses descripteurs ; le brancher et le débrancher à tout moment | |
| 4 | Un clavier et une souris USB jusqu'à win32k | |

**Les sources.** Le pilote est écrit d'après deux spécifications publiques : *eXtensible Host Controller Interface for
Universal Serial Bus*, révision 1.2 (Intel), et *Universal Serial Bus Specification*, révision 2.0. Aucune dépendance de
plus.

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

**Pas encore** : un port n'est que journalisé ; une commande qui expire arrête le pilote au lieu d'être annulée ; le numéro
d'un APIC au-dessus de 255 (le contrôleur est alors scruté).
