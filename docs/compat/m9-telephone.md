# M9 — Internet par un téléphone

Un téléphone Android qui partage son Internet par USB joue une carte réseau pour le PC où il est branché. Mino s'en sert. C'est
le chemin le plus court vers Internet sur un PC sans prise réseau, comme celui du mainteneur (un Dell Inspiron 15 3530), dont la
carte Wi-Fi n'a encore que la première étape de son pilote ([`m9-wifi.md`](m9-wifi.md)).

**S'en servir.** Brancher le téléphone par un câble de données, puis y activer le partage de connexion par USB (*USB tethering*).
Mino le voit, lui demande une adresse, et Firefox ouvre ses pages. Il n'y a rien à installer. Une fois le partage activé, le
téléphone se débranche et se rebranche de lui-même sous une autre forme : c'est normal.

## Ce qui est fait (2027-01-01)

| Partie | Ce qu'elle fait |
|---|---|
| `xhci::controller::bulk` | les transferts en gros (*bulk*), dans les deux sens : huit réceptions de 8 Kio et quatorze envois de 2 Kio en vol |
| `drivers/net/usbnet` | trouve la carte parmi les interfaces du téléphone, la met en service, emballe et déballe les trames ; ne touche à aucun matériel |
| `ntoskrnl::usb::network` | passe les trames entre le thread du contrôleur USB et celui du réseau, par deux files bornées |
| `net::Stack::plug`, `unplug` | change la carte de la pile ; lui retire son câble |

**Le protocole** est RNDIS, que parlent la plupart des Android. Il est de Microsoft, qui en publie la description. Mino l'écrit
d'après cette seule documentation (« Remote NDIS (RNDIS) », dans celle du Windows Driver Kit), sans code ni en-tête de personne.
Le dialogue : INITIALIZE, la question de l'adresse Ethernet, puis l'ouverture du filtre. Chaque trame voyage ensuite derrière
44 octets d'en-tête.

**Un transfert ne fait jamais un nombre entier de paquets USB**, sinon le téléphone attendrait la suite. La documentation ajoute
alors un octet après le message, qui ne le compte pas, et veut que l'appareil le tolère. QEMU le garde comme le début du message
suivant, et n'en lit plus un seul juste : une question DNS de 84 octets coupait le réseau pour de bon. Mino décale donc la trame
de quatre octets dans un message qui les compte, ce que son format permet, et rien ne suit le message. `usb-network` échange un
message de chaque taille de 1 à 128 octets.

**Rien de ce que dit un téléphone n'est cru.** Une longueur ou une place qui dépasse est refusée, une trame trop longue est
jetée, une adresse de groupe ou nulle aussi. Les attentes ont toutes une fin : un téléphone muet est laissé après trois secondes.
Un téléphone qui ne prend plus rien ne bloque pas la boucle locale : au bout d'une demi-seconde, ses trames sont perdues.

**Une carte dont le câble sort et rentre.** Quand le téléphone part, Mino coupe les connexions et retire l'adresse tout de suite.
Mais la carte reste dans la liste d'`iphlpapi`, sans câble : le service DHCP de ReactOS n'oublie une carte que s'il l'y voit
débranchée. Un autre téléphone, avec une autre adresse Ethernet, prend la même place. Un PC où aucun n'a été branché n'en montre
pas.

**Une seule carte à la fois.** Une carte PCI passe avant un téléphone, et le premier téléphone avant le second.

## Vérifié

| Essai | Ce qu'il montre |
|---|---|
| tests hôte de `usbnet` | des descripteurs et des transferts abîmés à chaque octet, des réponses tardives, refusées ou d'un autre, plusieurs trames par transfert |
| tests hôte de `xhci` | les transferts en gros contre un contrôleur simulé : l'ordre, les erreurs et leur reprise, cinquante débranchements sans mémoire de plus |
| tests hôte de `net` | une carte qui arrive dans une pile sans carte ; un câble retiré pendant une connexion, puis une autre adresse Ethernet |
| scénario `usb-network` | sur un PC sans carte réseau, le `usb-net` de QEMU branché, retiré pendant qu'un programme attend, puis un autre : adresse par DHCP et 1 Mio par HTTP, chaque octet juste, les deux fois ; un message de chaque taille de 1 à 128 octets, puis 1 Mio, envoyés et revenus |
| scénario `usb-network-boot` | le même, branché avant le démarrage, sur un contrôleur qui interrompt par MSI |

À la main, le 2027-01-01, sur le bureau de la clé USB (QEMU avec WHPX, quatre processeurs, son `usb-net` ouvert sur le vrai
Internet) : `ipconfig` et `nslookup` ; Firefox 52.9 ouvre `example.com` et Wikipédia en https ; le téléphone retiré puis un autre
branché, `gnu.org` répond en https (par un refus, 403). C'est cet essai qui a montré le défaut des transferts de paquets entiers, décrit plus haut : 1 Mio
dans chaque sens ne l'avait pas vu.

**Pas vérifié** : avec un vrai téléphone.

## Pas encore

- **CDC-NCM**, que certains Android récents parlent à la place de RNDIS, et CDC-ECM, celui de certains adaptateurs. Mino laisse
  alors le téléphone, et le journal le dit (`no driver for it`, puis ses interfaces : `02/0d/00`
  est NCM, `02/06/00` est ECM).
- Ce que la carte annonce d'elle-même (son réseau coupé, puis revenu).
- Un téléphone derrière un concentrateur, ou sur une prise où il ne parle qu'USB 3.
- L'iPhone, qui a son propre protocole.
