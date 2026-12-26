# Le réseau (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande un navigateur de
l'époque et un téléchargement de 100 Mio vérifié par son SHA-256. La pile TCP/IP est décidée
([ADR-035](../03-decisions.md#adr-035--réseau--la-pile-tcpip-est-smoltcp-dans-le-noyau-derrière-une-crate-de-mino)).

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | La carte Intel 82540EM, un échange ARP | fait |
| 2 | La crate `kernel/net` et `smoltcp`, les interruptions de la carte, la boucle locale, un `ping` | |
| 3 | Un programme appelle WSAStartup et `socket` : ce que `ws2_32` et `msafd` demandent, dans l'ordre | |
| 4 | AFD : UDP, TCP en client puis en serveur, `select`, les événements | |
| 5 | `iphlpapi`, et les services DHCP et DNS de ReactOS | |
| 6 | 100 Mio d'un serveur HTTP de `xtask`, et leur SHA-256 | |
| 7 | Le navigateur, au choix du mainteneur | |

virtio-net vient après : la 82540EM est la carte que QEMU et VirtualBox ont en commun.

**Où ce réseau marche.** Dans les machines virtuelles. Le PC du mainteneur n'a qu'une carte Wi-Fi (Realtek RTL8852BE) :
son pilote serait un chantier à part (le spike S4 de la feuille de route).

## Ce que l'espace utilisateur épinglé demande au noyau

Relevé le 2026-12-26 dans les sources de ReactOS 0.4.16 (`51bfc703`), lues comme spécification.

- **`msafd`** ouvre `\Device\Afd\Endpoint` par NtCreateFile, avec un attribut étendu qui décrit le socket, puis lui parle
  par une trentaine d'IOCTL (`sdk/include/reactos/drivers/afd/shared.h`) ; `\Device\Afd\AsyncSelectHlp` sert
  WSAAsyncSelect. AFD_SELECT nomme d'autres sockets par leur handle. Le noyau garde aussi le contexte que `msafd` attache
  à un socket.
- **`iphlpapi`** et **`wshtcpip`** parlent au périphérique de TCP : IOCTL_TCP_QUERY_INFORMATION_EX et
  IOCTL_TCP_SET_INFORMATION_EX, IOCTL_SET_IP_ADDRESS, IOCTL_DELETE_IP_ADDRESS.
- **Le service DHCP** énumère les cartes par GetIfTable, échange par un socket UDP ordinaire, donne l'adresse par
  AddIPAddress et la route par CreateIpForwardEntry, puis écrit le bail et les serveurs DNS sous
  `Tcpip\Parameters\Interfaces\{…}`.
- **Les noms** : DnsQuery_W de `dnsapi` est un appel RPC au service Dnscache, sans repli. Sans ce service, aucun nom ne
  se résout.
- **Les catalogues de Winsock** ne sont pas dans la ruche : ils viennent de `nettcpip.inf`, que `syssetup` installe.

Ce qui manque à Mino pour cela, avant toute pile : NtCreateFile refuse un attribut étendu ; un contrôle de périphérique
(`io::device_file::Control`) ne sait pas trouver le fichier d'un autre handle ; seules les IRQ 1 et 12 arrivent, par le
8259.

## Étape 1 — La carte et sa première trame (2026-12-26)

**Le pilote**, `drivers/net/e1000`, d'après le manuel public d'Intel (*PCI/PCI-X Family of Gigabit Ethernet Controllers
Software Developer's Manual*, 317453) :

| Partie | Ce qu'elle fait |
|---|---|
| `Adapter` | trouve la carte sur le PCI (8086:100E), donne ses registres (barre 0) et la maîtrise du bus |
| `Card::bring_up` | masque ses interruptions, la remet à zéro, lit son adresse (RAL0 et RAH0, sinon son EEPROM), lance ses deux anneaux |
| `Card::send` | copie une trame dans l'anneau d'émission (64 descripteurs) ; `Full` quand la carte n'en a rendu aucun |
| `Card::receive` | copie la trame suivante de l'anneau de réception (128 descripteurs) ; une trame abîmée est comptée et sautée, un tour d'anneau au plus par appel |
| `Card::link` | le lien, sa vitesse, son duplex |

Un descripteur appartient à la carte entre l'écriture de la queue de l'anneau et son bit DD : le pilote ne touche à son
tampon qu'en dehors. Un anneau garde toujours un descripteur dehors, car une tête égale à la queue dit « vide ». La
longueur que donne la carte est vérifiée avant de servir.

Au démarrage, `ntoskrnl::net` trouve la carte et la journalise, sans la mettre en route : rien ne lirait ce qu'elle
reçoit avant l'étape 2.

**La vérification.** Le scénario `net-arp` (AMD et Intel) : la feature `test-net` met la carte en route et demande
300 fois par ARP qui a `10.0.2.2`, la passerelle que joue QEMU. C'est plus que les descripteurs des deux anneaux, qui
font chacun un tour ou plus. Les lignes `frame` sont lues dans la capture de QEMU, un témoin que le noyau n'écrit pas.
Sur l'hôte, le pilote est essayé contre une fausse carte en mémoire : anneaux pleins, tours d'anneau, trames abîmées,
EEPROM muette, remise à zéro qui ne finit pas.

Onze altérations du pilote (la queue d'un anneau trop loin, une erreur ignorée, une longueur crue sur parole, un
descripteur rendu sale, une interruption laissée ouverte…) sont chacune vues par ses tests. Une douzième ne l'était
pas : la vérification qu'elle retirait était inutile, et elle est partie.

Dans VirtualBox 7.2 (une machine jetable, 82540EM en NAT), le même noyau fait les mêmes 300 échanges : une fois, à la
main, le 2026-12-26. Sa passerelle répond avec une autre adresse Ethernet que celle de QEMU.

**Le réseau des scénarios est fermé.** `net = e1000` donne une carte coupée de l'hôte et du monde (`restrict=on` de QEMU).
Sans cette clé, un scénario n'a plus de carte du tout : QEMU en ajoutait une par défaut, ouverte sur le réseau de l'hôte.

**Pas encore** : les interruptions (tout se scrute), les sommes de contrôle faites par la carte. Une vraie
82540EM peut refuser la remise à zéro par ses registres en mémoire (un erratum) ; seules des cartes émulées sont visées.
