# Le réseau (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande un navigateur de
l'époque et un téléchargement de 100 Mio vérifié par son SHA-256. La pile TCP/IP est décidée
([ADR-035](../03-decisions.md#adr-035--réseau--la-pile-tcpip-est-smoltcp-dans-le-noyau-derrière-une-crate-de-mino)).

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | La carte Intel 82540EM, un échange ARP | fait |
| 2 | La crate `kernel/net` et `smoltcp`, la boucle locale, un `ping` | fait |
| 2 bis | Le thread du réseau et les interruptions de la carte | fait |
| 3 | Un programme appelle WSAStartup et `socket` : ce que `ws2_32` et `msafd` demandent, dans l'ordre | fait |
| 4 | AFD : ouvrir un socket, UDP, `select` et les événements, TCP en client et en serveur, WSAAsyncSelect, ConnectEx | fait |
| 5 | `iphlpapi`, et les services DHCP et DNS de ReactOS | fait |
| 6 | 100 Mio d'un serveur HTTP de `xtask`, et leur SHA-256 | fait |
| 7 | Le navigateur, au choix du mainteneur : Firefox 3.6.28 | fait |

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
- **Les catalogues de Winsock** ne sont pas dans la ruche épinglée : ils viennent de `nettcpip.inf`, que `syssetup`
  installe, et `xtask` depuis l'étape 3.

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
reçoit avant l'étape 2 bis.

**La vérification.** Le scénario `net-arp` (AMD et Intel ; `net-ping` depuis l'étape 2) : la feature `test-net` met la
carte en route et demande 300 fois par ARP qui a `10.0.2.2`, la passerelle que joue QEMU. C'est plus que les descripteurs des deux anneaux, qui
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

**Pas encore** : les sommes de contrôle faites par la carte. Une vraie
82540EM peut refuser la remise à zéro par ses registres en mémoire (un erratum) ; seules des cartes émulées sont visées.

## Étape 2 — La pile TCP/IP et un `ping` (2026-12-26)

**La crate `kernel/net`** est la seule à nommer `smoltcp`. Elle ne connaît ni thread, ni verrou, ni horloge : son
appelant la fait avancer et lui donne l'heure, ce qui permet de l'essayer sur l'hôte.

| Partie | Ce qu'elle fait |
|---|---|
| `Link` | une carte telle que la pile s'en sert : adresse, place pour une trame, envoi, réception |
| `wire` | la carte de Mino et la boucle locale, que `smoltcp` prend pour une seule carte |
| `Stack` | l'adresse et la passerelle (`set_address`), le passage des trames (`poll`), l'écho ICMP |

`Stack::poll` reçoit 64 trames au plus, puis dit quand le rappeler : tout de suite, à une heure donnée (une
retransmission, une carte pleine), ou jamais avant une trame ou une demande.

**La boucle locale.** `smoltcp` n'en a pas : une trame qu'il envoie à sa propre adresse Ethernet lui revient, sans passer
par la carte. `127.0.0.1` et l'adresse de Mino répondent donc même sans carte. La pile n'envoie qu'une question ARP par
seconde, toutes adresses confondues : un programme qui appelle `127.0.0.1` attendrait jusqu'à une seconde après une
autre question. Elle apprend donc ses propres adresses d'avance (`Wire::introduce`), et de nouveau chaque seconde.

**Ce que la carte n'a pas le droit de donner.** Une trame qui nomme `127.0.0.0/8`, ou qui dit venir d'une adresse de
Mino, est jetée avant la pile (RFC 1122, 3.2.1.3). Sans cela, un voisin atteindrait ce qui n'écoute que sur
`127.0.0.1`, ou détournerait par une réponse ARP ce que Mino s'envoie. Rien de `127.0.0.0/8` ne sort non plus.

**Les avis de sécurité** (l'« À valider » de l'ADR-035), relus le 2026-12-26 dans la base OSV, qui contient ceux de
RustSec : aucun pour `smoltcp`, `managed`, `byteorder`, `cfg-if`, `hash32` ni `stable_deref_trait`. `heapless` en a
onze, dont neuf (RUSTSEC-2026-0574 à 0582) corrigés seulement dans la 0.9.4 : `Cargo.lock` prend cette version, et ne doit
pas descendre dessous. `Cargo.lock` nomme aussi `defmt` et ce qu'il tire (`syn` 3, `thiserror` 2) : une fonction
facultative de `smoltcp`, que Mino ne demande pas et ne construit pas (`cargo tree -p net` ne les montre pas).

**Les fonctions liées** : Ethernet, IPv4, ICMP, UDP depuis l'étape 4, et une table de 32 voisins au lieu de 8. TCP et les
fragments viendront avec ce qui s'en sert. Le journal de `smoltcp` n'est pas lié : il écrirait une ligne par paquet (règle 7).

**La vérification.**
- Le scénario `net-ping` (AMD et Intel) remplace `net-arp` : la pile se demande un écho à elle-même, puis à la
  passerelle de QEMU un écho de 1 472 octets (la plus longue trame, 1 514 octets avec ses en-têtes) et 300 autres,
  leurs données relues. La capture de QEMU montre la question ARP, la réponse, et les échos des deux côtés.
- Sur l'hôte : deux piles qui s'appellent l'une l'autre, la boucle locale avec et sans carte, une carte pleine, un voisin
  qui inonde, un voisin qui ment sur son adresse, un voisin muet. 50 000 trames abîmées (en-têtes changés, coupées,
  allongées, la moitié avec des sommes de contrôle justes) n'arrêtent pas la pile, qui répond encore après.
- Seize altérations de la crate sont chacune vues par ses tests. Trois ne l'étaient pas d'abord : il manquait les cas
  d'une réponse pour `127.0.0.1` venue de la carte, d'une adresse oubliée au bout d'une minute, et d'une table de voisins
  pleine.

**Pas encore.**
- L'échange TCP que demande l'ADR-035.
- Dans `127.0.0.0/8`, seule `127.0.0.1` répond. Une seule carte.
- Un voisin qui annonce plus de trente adresses par seconde peut retarder la boucle locale d'une seconde au plus.

## Étape 2 bis — Les interruptions de la carte et le thread du réseau (2026-12-26)

**La carte marche dès le démarrage**, et non plus dans un test seulement. `ntoskrnl::net` la met en route sous la pile, ouvre
sa ligne d'interruption et lance un thread qui sert les deux. Elle n'a pas encore d'adresse : la pile jette ce qu'elle
reçoit. Sans carte, rien ne change ; la boucle locale seule viendra avec AFD.

**Le chemin d'une trame.**

| Qui | Ce qu'il fait |
|---|---|
| l'interruption (`hal::pic`, `e1000::card::Interrupts::claim`) | lit la cause, ce qui l'efface, ferme toutes les causes de la carte, met un DPC dans la file |
| le DPC | réveille le thread |
| le thread (`ntoskrnl::net::serve`) | fait avancer la pile jusqu'à ce que rien n'attende, rouvre la carte, la regarde encore une fois, se rendort |

Tant que le thread lit, la carte n'interrompt pas, même si les trames se suivent. `net::Pace` décide de la suite : dormir
jusqu'à une trame, ou jusqu'à l'heure que donne la pile ; laisser le processeur une milliseconde après seize passages pleins,
car un voisin peut inonder la carte. Le thread a la priorité 13 : au-dessus des programmes ordinaires, sous le temps réel.

**Le regard de plus après la réouverture** évite de perdre une trame arrivée entre la dernière lecture et la réouverture :
il ne compte pas sur la carte pour interrompre alors.

**Les lignes des cartes PCI** (`hal::pic`) : 5, 9, 10 et 11, celles qu'aucun appareil d'un PC ne possède. Le firmware dit laquelle
la carte a (registre de configuration 0x3C). Elles se déclenchent sur un niveau : la carte tient la ligne jusqu'à ce que
sa cause parte. Trois cas en découlent.
- **Une autre carte tient la ligne** : elle interromprait sans fin. Au bout de seize interruptions de suite que le pilote ne
  reconnaît pas, la ligne est fermée, et le pilote prévenu.
- **La ligne retombe trop tôt** : le 8259 donne alors l'IRQ 7, ou l'IRQ 15 pour le second contrôleur. L'IRQ 15 n'avait pas de
  handler et arrêtait le système (STOP 0x7F, essayé en le retirant de nouveau).
- **L'interruption n'arrive jamais** (une ligne mal notée par le firmware) : au départ, le thread demande à la carte de
  s'interrompre une fois, et attend 100 ms.

**Sans interruption**, le thread regarde la carte toutes les 10 ms et le journal le dit. Le réseau marche, plus lentement.

**C'est provisoire.** Le 8259 ne mène qu'au processeur de démarrage et n'a que ces quatre lignes. L'I/O APIC ferait mieux, mais
son câblage est dans l'AML de l'ACPI (`_PRT`), que Mino n'exécute pas. Les cartes récentes interrompent par message (MSI), sans
ligne ; la 82540EM de QEMU ne le sait pas.

**La vérification.**
- `net-ping` (AMD et Intel) : 300 réponses de la passerelle, 300 interruptions ; 384 et 391 ms en tout, dont l'attente du
  test. Puis aucun passage du thread en une seconde de repos. Puis le test renie l'interruption de la carte, comme si une
  autre tenait la ligne : la ligne se ferme, et dix réponses arrivent encore. Le scénario échoue si les réponses viennent
  par l'horloge, ou si le thread ne se repose pas.
- `smoke` provoque les trois interruptions parasites (IRQ 7, IRQ 15, celle de l'APIC) : chacune revient.
- Sur l'hôte : la fausse carte tient sa ligne comme la vraie ; une ligne que personne ne reconnaît se ferme ; et une trame
  qui arrive à chacun des moments du tour du thread est toujours lue avant qu'il dorme. Vingt altérations de
  `hal::pic`, `hal::pci`, `e1000` et `net::Pace` sont chacune vues par ces tests ; une ne l'était pas d'abord : il manquait
  l'interruption d'un lien qui change. La boucle du thread (`ntoskrnl::net::serve`) n'a pas de test hôte : `net-ping` la
  couvre.
- À la main, une fois, le 2026-12-26 : le même noyau dans une machine VirtualBox 7.2 jetable (82540EM en NAT), 300
  réponses, 300 interruptions, 559 ms.

**Pas vérifié.**
- L'interruption d'un côté et ce qui appelle la pile de l'autre, sur deux processeurs : le test passe avant que les autres
  démarrent. À faire avec AFD.
- Une interruption de la carte prise en mode utilisateur : `net-ping` n'a pas de programme.
- Deux cartes sur une même ligne : le test ne fait que renier la sienne.

**Pas encore.**
- Un seul pilote par ligne. Un second pilote sur la même ligne est refusé et doit scruter sa carte.
- La fin d'un envoi n'interrompt pas : une pile qui trouve la carte pleine réessaie une milliseconde plus tard.

## Étape 3 — Jusqu'où va un programme Winsock (2026-12-26)

`tests/native/sock1.c` (scénario `winsock`, AMD et Intel) appelle le vrai `ws2_32` de ReactOS à la place de `winlogon`. Une
trace temporaire des appels système, retirée depuis, a donné l'ordre des demandes. Rien n'a changé dans le noyau.

| Appel | Ce qu'il demande | Résultat |
|---|---|---|
| WSAStartup | `WinSock2\Parameters` : `Protocol_Catalog9`, puis `NameSpace_Catalog5` | réussit, version 2.2 |
| WSAEnumProtocols | les mêmes clés, relues | TCP, UDP, IP brut |
| `socket` | charge `msafd.dll` ; `Winsock\Parameters` (`Transports`) ; `Tcpip\Parameters\Winsock` (`Mapping`, `HelperDllName`) ; charge `wshtcpip.dll` ; ouvre `\Device\Afd\Endpoint` | **échoue** : 10050 |
| `gethostname` | charge `mswsock.dll`, qui amène `dnsapi`, `iphlpapi`, `dhcpcsvc` ; `Tcpip\Parameters` (`Hostname`) | `MINO` |
| `getservbyname` | `Tcpip\Parameters` (`DataBasePath`), puis `drivers\etc\services` | 80 pour `http` |
| `gethostbyname` | un appel RPC à `\pipe\lrpc\DNSResolver`, même pour `localhost` ; puis `rasadhlp.dll` | **échoue** : 11001 |

**Ce qui manquait au disque**, et que `xtask` y met maintenant pour tous les scénarios :
- les valeurs de `nettcpip.inf`, dans la ruche SYSTEM (`userland::winsock_layer`, `mkhive::parse_section`). Elles sont lues
  dans l'arbre épinglé à chaque fabrication du disque (ADR-012) ; la couche Mino passe après ;
- `msafd.dll`, `wshtcpip.dll`, `mswsock.dll`, `rasadhlp.dll`, que Winsock charge par leur nom, et quatre fichiers de
  `drivers\etc`.

Les services Tcpip, Dhcp et Dnscache de ce même fichier attendent l'étape 5. TCP et l'IP brut portent le même numéro de
catalogue, 1003 : c'est ainsi dans le fichier de ReactOS.

**Les deux blocages du noyau**, levés à l'étape 4.
1. NtCreateFile refuse tout attribut étendu (`STATUS_EAS_NOT_SUPPORTED`), avant même de chercher le nom.
2. `\Device\Afd` n'existe pas.

L'attribut s'appelle `AfdOpenPacketXX`. Sa valeur dit le genre du socket (`EndpointFlags`), son groupe, et le transport :
`\Device\Tcp`, `\Device\Udp` ou `\Device\RawIp\1` d'après les tailles demandées, 67 et 75 octets.

**Ce qui suivra l'ouverture.** Lu dans les sources, pas encore observé : `socket` demande les tailles des tampons
(AFD_GET_INFO, classes 7 puis 6), sans regarder le résultat, puis pose son contexte (AFD_SET_CONTEXT). `msafd` ouvre
toujours le socket en asynchrone et attend lui-même sur un événement. Chaque appel de Winsock donne ensuite :

| Appel | Demandes à AFD |
|---|---|
| `bind`, `listen` | BIND ; START_LISTEN |
| `connect` | CONNECT ; SET_CONNECT_DATA et GET_CONNECT_DATA avec des données de connexion |
| `accept` | WAIT_FOR_LISTEN (après un SELECT si le socket est non bloquant), puis ACCEPT, qui nomme l'autre socket par son handle ; DEFER_ACCEPT si le programme remet à plus tard |
| `send`, `recv` | SEND ; RECV |
| `sendto`, `recvfrom` | SEND_DATAGRAM ; RECV_DATAGRAM |
| `select`, WSAAsyncSelect | SELECT, sur des handles de sockets ; WSAAsyncSelect par `\Device\Afd\AsyncSelectHlp` et un port de complétion |
| WSAEventSelect, WSAEnumNetworkEvents | SET_INFO (non bloquant), EVENT_SELECT ; ENUM_NETWORK_EVENTS |
| `shutdown`, `closesocket` | DISCONNECT |
| `getsockname`, `getpeername` | GET_SOCK_NAME ; GET_PEER_NAME |

**Un défaut de ReactOS** vu au passage : quand l'ouverture échoue, `WSPSocket` libère deux fois son tampon (« Trying to
free an invalid address »). Il ne se montre que sur cet échec : rien à corriger une fois AFD là.

## Étape 4, premier pas — Ouvrir un socket (2026-12-26)

`socket` et `closesocket` réussissent pour TCP, UDP et ICMP (scénario `winsock`, AMD et Intel). Rien ne passe encore par
la pile.

**L'attribut étendu de NtCreateFile** (`sys::file`). Sa liste est copiée du processus et vérifiée avant toute recherche du
nom, comme par IoCreateFile : 64 Kio au plus, chaque entrée dans le tampon, son nom fini par un nul, la suivante plus loin
et alignée sur 4 octets (`abi::file::ExtendedAttribute`). Une longueur sans tampon ne compte pas. Le fichier d'un pilote la
reçoit avant que l'appelant ait son handle (`io::device_file::DeviceControl::set_extended_attributes`) ; un pilote qui n'en
attend pas la refuse. Les volumes et les tubes la refusent aussi (`STATUS_EAS_NOT_SUPPORTED`), sans créer le fichier.

**`\Device\Afd`** (`kernel/afd`, structures dans `abi::afd`), présent avec ou sans carte réseau :
- tout nom s'ouvre sous le périphérique, comme dans ReactOS : `Endpoint`, `AsyncSelectHlp` ;
- avec l'attribut, le fichier est un socket. Son transport n'est pas vérifié à l'ouverture : ReactOS non plus ne le
  cherche qu'au premier `bind` ;
- AFD_GET_INFO et AFD_SET_INFO : les deux tampons (8 Kio, comme XP), le mode non bloquant, SO_OOBINLINE, ce qui attend
  d'être lu (rien) ;
- AFD_SET_CONTEXT, AFD_GET_CONTEXT et sa taille : ce que `msafd` range avec le socket.

**Écart avec ReactOS** : son AFD ne change la taille d'un tampon que sur un socket sans connexion, ou déjà connecté ; Mino la
change toujours, comme XP. `msafd` plafonne lui-même le tampon de réception à 8 Kio.

**Pas encore** : le reste. Un contrôle qu'AFD connaît mais ne sert pas rend `STATUS_NOT_IMPLEMENTED`, que Winsock traduit
en 10045 (WSAEOPNOTSUPP) ; il est journalisé une fois.

## Étape 4, deuxième pas — UDP (2026-12-26)

Un programme envoie et reçoit des datagrammes par Winsock, entre threads de la machine et par la carte (scénario `udp`, AMD
et Intel, quatre processeurs).

**Qui tient quoi.** `afd::Sockets` a la pile et tous les sockets sous un seul verrou. Le thread du réseau l'appelle
(`Sockets::poll`), et chaque envoi aussi, dans le thread du programme : un datagramme part sans attendre celui du réseau,
une précision à l'ADR-035, qui ne nommait que ce dernier. Une demande qui attend finit une fois le verrou rendu. La pile existe maintenant sans carte : la boucle locale sert alors les programmes, sur toute machine.

**Ce qu'un socket UDP sait faire** (`afd::datagram`) : `bind` et le choix d'un port (49152 à 65535, au hasard),
SO_REUSEADDR, `connect`, `send`, `sendto`, `recv`, `recvfrom` (MSG_PEEK, plusieurs tampons), `getsockname`,
`getpeername`, `shutdown`, FIONREAD, les appels non bloquants et asynchrones. `closesocket`, NtCancelIoFile et la fin du
thread finissent ce qui attend.

**Trois choses que les sources de ReactOS ne disent qu'en creux** :
- `bind` doit rendre 0 dans le bloc d'état. `msafd` prend ce nombre pour le handle d'une adresse TDI et le ferme avec le
  socket : il fermerait un autre handle du programme ;
- `wshtcpip` ouvre `\Device\Tcp` à chaque `bind`, quel que soit le socket, et y lit la liste des entités (`afd::Tcp`,
  `abi::tdi`). Sans elle, `bind` échoue. Il prend la dernière de la liste pour la sienne ;
- `closesocket` d'un socket connecté rend le résultat d'AFD_DISCONNECT : il doit donc réussir en UDP aussi.

**Les transports que `msafd` nomme**, relevés dans un run : `\Device\Tcp`, `\Device\Udp`, `\Device\RawIp\1` (ICMP).

**Les envois** (`net::udp`). Un socket de `smoltcp` retient tous ses datagrammes tant que le premier attend l'adresse
Ethernet de son voisin. Mino les garde donc dans sa propre file et les donne un par un à un socket fait pour cela : une
machine éteinte n'arrête qu'elle-même. Un datagramme dont le voisin se tait est perdu après 3 s.

**Ce qui est borné**, car un programme ou un voisin choisit ces nombres : 256 Kio par tampon de socket, 4 Mio reçus et 1 Mio
à envoyer pour tous, 1 024 ports, 1 024 demandes en attente par socket.

**La vérification.**
- Le scénario `udp` : les adresses et leurs erreurs ; un pair ; les longueurs, de 0 à 1 472 octets ; quatre paires de
  threads, 1 600 questions et leurs réponses relues octet par octet ; 100 demandes au serveur TFTP que QEMU joue en
  10.0.2.2, et ses réponses. Le programme les attend sans dormir : la carte interrompt donc aussi le mode utilisateur. La
  capture de QEMU montre une seule question ARP, puis les datagrammes.
- Le scénario `thread-kill` tue aussi des threads dans une réception : rien ne reste dans le noyau.
- Sur l'hôte : deux piles qui s'échangent des datagrammes, un voisin muet qui n'arrête que les siens, chaque limite, des
  datagrammes abîmés parmi les 50 000 trames ; des tampons, des longueurs et des adresses faux donnés à AFD.
- Quarante et une altérations du code : 37 vues d'abord, trois après un test de plus (la limite commune à tous les ports,
  la diffusion sans passerelle, le port d'un socket fermé). La dernière ne change aucun résultat : la ligne n'épargne que
  du travail, un seul essai par passage quand mille réceptions attendent.
- Un datagramme vide vers un voisin encore inconnu se perdait : `smoltcp` compte des octets, et le disait parti. Trouvé à
  la relecture, il a son test.
- 1 600 échanges en 0,6 s et cent réponses de TFTP en 20 ms sous TCG, quatre processeurs ; un run par CPU.

**Écarts et limites.**
- Pas de fragments : 1 472 octets au plus, WSAEMSGSIZE au-delà. XP les découpe.
- Un datagramme envoyé à un port fermé ne rend pas WSAECONNRESET au `recvfrom` suivant, comme le fait XP.
- Une adresse précise et « toutes les adresses » sont en conflit sur un même port ; XP les accepte ensemble. De deux
  sockets à la même adresse (SO_REUSEADDR), le premier reçoit tout.
- Un datagramme de diffusion n'est pas reçu par la machine qui l'envoie ; SO_BROADCAST n'est pas exigé.
- Seule `127.0.0.1` répond dans `127.0.0.0/8`.
- La place des envois (1 Mio) est commune à tous les programmes : quelques sockets à grand tampon qui parlent à un voisin
  muet font attendre ceux des autres, boucle locale comprise, jusqu'à 3 s.
- Pas encore : ReadFile et WriteFile sur un socket, IP_TTL et les autres options que `wshtcpip` donne à `\Device\Tcp`,
  les groupes de diffusion.
- La carte n'a d'adresse que dans les scénarios (`net-qemu-address`) : DHCP viendra à l'étape 5.

## Étape 4, troisième pas — `select` et les événements (2026-12-27)

Un programme attend plusieurs sockets à la fois : `select`, et WSAEventSelect avec WSAEnumNetworkEvents (scénario
`select`, AMD et Intel, quatre processeurs). Les sockets sont ceux d'UDP ; TCP n'y ajoutera que ses propres événements.

**Un contrôle qui nomme d'autres fichiers.** AFD_SELECT donne les handles de ses sockets, AFD_EVENT_SELECT celui d'un
événement. Un contrôle d'Io connaît donc maintenant les handles de son appelant (`UserMemory::device_file`, `event`), et
AFD y reconnaît les fichiers qui sont les siens. Il les cherche avant de prendre son verrou : si le programme ferme un
handle au même moment, la référence d'AFD est la dernière, et la lâcher ferme le socket, qui prend ce verrou.

**Un niveau, pas un compte de ce qui s'est passé** (`afd::select`). Ce qu'on peut faire d'un socket est calculé après
chaque changement, sous le verrou, pour ceux que quelqu'un surveille : un datagramme attend, ou il y a la place d'en
envoyer un. Rien n'est donc à tenir à jour ailleurs, et rien ne peut être oublié.
- Un `select` finit dès qu'un de ses sockets a quelque chose, ou à son heure. Le thread du réseau tient cette heure : une
  attente qui en a une le réveille, car il dort peut-être sans fin.
- Un socket fermé pendant l'attente la finit : WSAENOTSOCK chez le programme, comme `msafd` le traduit.
- L'événement est signalé et remis à zéro sous le verrou, avec sa note : signalé plus tard, il réveillerait le programme
  pour une note qu'un autre thread a déjà prise (trouvé à la relecture de la PR 352).
- WSAEventSelect suit XP : un événement se note une fois, et de nouveau après l'appel qui y répond, une réception pour
  FD_READ, un envoi resté sans place pour FD_WRITE. ReactOS rend à WSAEnumNetworkEvents tout l'état du socket, ce que le
  programme n'a pas demandé compris ; Mino, ce qu'il a demandé.

**Ce que `msafd` attend, et qui ne se voit pas dans la signature** : la réponse d'AFD_ENUM_NETWORK_EVENTS va dans le tampon
d'entrée, l'appel n'en donnant pas d'autre (`Control::input_address`). Ses codes d'erreur sont rangés par les numéros de Winsock
(FD_READ_BIT…), pas par ceux d'AFD.

**Ce qui est borné** : 1 024 sockets par `select` (`msafd` en donne 64 au plus à un programme ordinaire), 16 384 pour tous
ceux qui attendent.

**La vérification.**
- Le scénario `select` : ce qui est là, à lire et à écrire ; 30, 250 et 1 000 ms sur un réseau où rien ne se passe ; trois
  sockets, un datagramme puis une fermeture par un autre thread ; FD_WRITE, puis FD_READ une fois par réception ; quatre
  threads qui servent chacun huit sockets, 6 400 datagrammes tous trouvés, en 3,5 s environ sous TCG ; la réponse de TFTP
  par la carte.
- Le scénario `thread-kill` tue aussi des threads dans un `select`.
- Sur l'hôte : chaque socket d'un `select`, son heure, ce qui la finit, les handles et les longueurs faux, les limites ;
  ce qu'un événement note, rend et rappelle.
- Quarante-huit altérations du code : 46 vues d'abord, deux après un test de plus (la place d'un petit datagramme n'est
  pas celle du plus long ; un datagramme vide se lit, que seuls les tests d'AFD voyaient, pas ceux de `net`).
- Sans carte réseau, une fois, à la main : les heures sont tenues aussi.

**Écarts et limites.**
- WSAAsyncSelect, les messages de Winsock à une fenêtre, vient au
  [cinquième pas](#étape-4-cinquième-pas--wsaasyncselect-et-les-ports-de-complétion-2026-12-27).
- Une place pour le plus long datagramme (1 472 octets) fait dire qu'on peut écrire.
- Un socket fermé en réception par `shutdown` n'est jamais prêt à lire, comme dans ReactOS.
- Les 16 384 sockets surveillés sont communs à tous les programmes : un seul peut les prendre. Le `select` d'un autre
  échoue alors au lieu d'attendre, et `msafd`, qui ne regarde pas l'erreur, dit prêts tous ses sockets.

## Étape 4, quatrième pas — TCP (2026-12-27)

Un programme appelle, écoute, accepte, échange et ferme, avec un autre programme de la machine ou par la carte (scénario
`tcp`, AMD et Intel, quatre processeurs).

**Dans la pile** (`net::tcp`).
- *Écouter.* Un socket de `smoltcp` à l'écoute devient la connexion du premier SYN venu : il n'a pas de file. Mino n'en garde
  aucun d'avance. Il lit chaque trame avant `smoltcp`, et fait un socket pour celle qui demande une connexion à un port
  écouté. Une copie tardive d'un SYN ne prend donc pas les segments d'une connexion vivante.
- *Fermer.* Un socket fermé laisse sa connexion à la pile, qui envoie le reste, puis la fin. S'il restait des octets que le
  programme n'a pas lus, ou s'il en vient après, la connexion est coupée, comme sur XP : l'autre machine sait qu'ils sont
  perdus.
- *Le temps.* 21 s pour répondre à un appel, comme XP ; 130 s sans rien recevoir alors que des données attendent leur
  accusé ; 60 s pour la fin. La limite de `smoltcp` compte aussi sur une connexion au repos : elle n'est posée que tant que
  des données attendent.

**Dans AFD** (`afd::stream`).
- `connect` attend toujours, même vers la machine elle-même : `msafd` en fait WSAEWOULDBLOCK sur un socket non bloquant.
- `accept` fait deux demandes. La première montre une connexion et son numéro, la seconde la donne à un nouveau socket :
  entre les deux, la fonction de condition de WSAAccept peut la refuser ou la remettre à plus tard. Une connexion montrée ne
  l'est pas à un autre thread.
- Le nouveau socket est ce qu'est celui qui écoute : non bloquant ou non, avec le même WSAEventSelect et TCP_NODELAY.
- Un envoi qui attend garde ses données dans le noyau. S'il finit avant son heure alors que la pile en a une partie, la
  connexion est coupée : l'autre machine prendrait la suite pour le reste.
- Les ports de TCP et d'UDP sont à part. Un port peut être écouté de nouveau tant que vivent les connexions qu'il a acceptées.

**Ce que `msafd` attend, et qui ne se voit qu'à l'usage** :
- `connect` doit rendre 0 dans le bloc d'état, comme `bind` : il prend ce nombre pour un handle à fermer ;
- `wshtcpip` donne TCP_NODELAY à `\Device\Tcp` pour le dernier transport de la liste des entités : elle a donc une entité par
  socket qui a une adresse, dans l'ordre des `bind` ;
- un socket est dit prêt à écrire dès que la connexion est faite *ou* qu'il a de la place. AFD ne dit donc la première
  qu'avec la seconde : sinon, un programme qui attend de la place n'attendrait plus.

**Ce qui est borné** : 256 connexions en tout, avec 64 Kio reçus et 16 Kio envoyés chacune ; 200 en attente par port ;
16 Mio d'envois qui attendent, pour tous les programmes (WSAENOBUFS au-delà).

**Une machine absente n'arrête qu'elle-même** (corrigé le 2026-12-27). `smoltcp` ne pose qu'une question ARP par seconde,
celle du premier de ses sockets qui attend un voisin. Un appel à une machine éteinte prenait donc chaque tour : pendant ses
21 s, aucun appel vers une autre machine encore inconnue ne partait, et une connexion ouverte s'arrêtait dès que l'adresse
de son voisin, ou de la passerelle, était oubliée (60 s). Des datagrammes vers une machine absente avaient le même effet.
Mino demande maintenant lui-même les voisins de ses connexions (`Wire::ask`) : chacun une fois par seconde au plus tant
qu'il se tait, puis de nouveau au bout de 50 s, avant l'oubli. `smoltcp` les apprend par les réponses ; sa propre question ne
sort pas si Mino vient de la poser. Trouvé par la sonde de ConnectEx, où un appel attend une machine absente pendant que
d'autres se font.

**Un appel sur des extrémités qui viennent de servir** (corrigé le 2026-12-27). En CI, un `connect` de la foule de `tcp`
est resté 21 s sans réponse (WSAETIMEDOUT). L'autre côté gardait une connexion entre les mêmes extrémités, dont il attendait
le dernier accusé de réception :
- Une connexion dont les deux fins sont dites attend encore les segments en retard. Quand les 256 places étaient prises, Mino
  jetait son socket aussitôt, avant qu'il ait accusé réception de la dernière fin. Maintenant, celle qui attend depuis le
  plus longtemps lui laisse sa place (`Tcp::rest`).
- Un accusé peut manquer quand même : un câble le perd, et l'essai plus bas montre qu'il en manque aussi sur la boucle
  locale, pour une raison qui n'est pas établie. L'autre
  machine ne répond alors pas à l'appel, elle redit sa fin. L'appelant doit la refuser (RFC 9293, 3.10.7.3), ce qui la
  libère. `smoltcp` ne refuse qu'un simple accusé et se tait devant une fin ou des données : les deux s'attendaient. Mino
  lui présente ce segment comme un simple accusé (`Tcp::hear_caller`), et l'appel aboutit à sa copie suivante.

Le port d'un appel est tiré au hasard parmi 16 384 : il fallait retomber sur une de ces connexions, d'où un échec rare. Avec
512 ports et deux foules de suite (AMD, quatre processeurs, deux démarrages chaque fois), l'échec se reproduit : 1 puis 3
appels sans réponse sans la correction, aucun avec elle. Le refus seul suffit ici (aucun), l'accusé seul non (3, puis
aucun).

**Le port d'une connexion qui finit** (corrigé le 2026-12-27). AFD ne regardait que les ports des sockets ouverts. Il pouvait
donner celui d'une connexion dont le socket est fermé et qui attend encore la fin de l'autre machine : un appel vers la
même destination était refusé (WSAEADDRINUSE), une fois sur 5 760 appels avec 512 ports au lieu de 16 384. Il évite
maintenant tous les ports que la pile tient (`Stack::holds_tcp`). Essayé dans Mino avec 300 ports et 60 connexions dont
seul le client est fermé : sans la correction, un appel est refusé ; avec elle, aucun de 60.

**La vérification.**
- Le scénario `tcp` : un refus, puis une connexion ; 4 Mio dans chaque sens à la fois ; les fins, propres ou coupées ; un
  `closesocket` qui rend la main à l'autre thread ; des appels asynchrones ; WSAAccept et sa condition ; `select` et les
  événements ; six clients et trois serveurs qui font 360 connexions ; un refus et 1 Mio aller et retour par la carte. Il n'a
  pas la limite de 10 s de la sonde : sur un hôte chargé, les 360 connexions en ont pris 10,5 à elles seules (2,9 au
  calme).
- `xtask` donne à l'invité un serveur d'écho (`echo = 10.0.2.100:7`), derrière le réseau de QEMU qui reste coupé du reste.
- Le scénario `thread-kill` tue aussi des threads dans un `accept`, une réception et un envoi :
  0 octet perdu, à un et à quatre processeurs.
- Sur l'hôte : deux piles sur un câble qui perd, double et abîme des trames ; des machines qui se taisent ou mentent ; les
  sockets d'AFD entre eux, avec chaque statut et chaque limite.
- 84 altérations du code : 78 sont vues par les tests, dont 21 après des tests de plus. Les 6 autres ne changent rien de
  visible : des gardes redondantes, un peu de mémoire ou un réveil de plus.

**Écarts et limites.**
- Pas encore : SO_KEEPALIVE, les données urgentes (elles arrivent avec les autres). AcceptEx et DisconnectEx ne
  sont que des ébauches dans `msafd`.
- Limites de ReactOS, en espace utilisateur : un second `connect` rend 0 au lieu de WSAEISCONN, une connexion remise à plus
  tard rend WSAECONNREFUSED au lieu de WSATRY_AGAIN, `getsockopt` ne sait pas lire TCP_NODELAY. `msafd` garde SO_RCVTIMEO
  et SO_SNDTIMEO et ne s'en sert pas : un `recv` avec un délai de 5 s attendait encore après 240 s.
- TCP_NODELAY sur un socket accepté reste sans effet : `wshtcpip` le garde pour un `bind` qui ne vient pas. Celui du socket
  qui écoute passe aux connexions qu'il accepte.
- `shutdown(SD_BOTH)` finit la connexion après les envois ; ReactOS la coupe.
- `closesocket` alors qu'il reste des octets non lus : le `msafd` de ReactOS demande la fin des envois avant de fermer le
  handle. À plusieurs processeurs, l'autre bout peut donc lire cette fin (0) avant la coupure (10054), qui suit toujours ;
  XP coupe directement.
- SO_RCVBUF et SO_SNDBUF sont gardés, sans effet sur la pile.
- Les 256 connexions et les 16 Mio sont communs à tous les programmes : un seul peut les prendre.
- Un appel venu de l'extérieur par la carte n'a pas d'essai dans Mino : `tcp` n'appelle que vers l'extérieur. Les tests de
  `kernel/net` et de `kernel/afd` le font, entre deux machines reliées par un câble simulé.

## Étape 4, cinquième pas — WSAAsyncSelect et les ports de complétion (2026-12-27)

Une fenêtre reçoit les événements de ses sockets, et un programme sert les siens par un port de complétion (scénario
`async-select`, AMD et Intel, quatre processeurs).

**Ce que `msafd` demande.** WSAAsyncSelect n'est pas un service du noyau. `msafd` ouvre un fichier à lui
(`\Device\Afd\AsyncSelectHlp`), l'associe à un port de complétion, et y fait un `select` exclusif par socket. Un de ses
threads attend le port et poste les messages. L'AFD de Mino servait déjà ces `select` ; Io ne savait pas associer un
fichier à un port.

**Dans Io** (`io_manager::completion::CompletionContext`, `sys::completion::associate_file`, `sys::io_call`).
- NtSetInformationFile(FileCompletionInformation) associe à un port un tube ou le fichier d'un pilote, une fois pour toutes :
  `STATUS_INVALID_PARAMETER` s'il est synchrone ou déjà associé. C'est ce que font CreateIoCompletionPort et
  BindIoCompletionCallback.
- La fin d'une E/S y met alors un paquet : la clé du fichier, l'ApcContext de l'appel (l'`OVERLAPPED`), son statut et sa
  longueur. Même si elle finit tout de suite ; pas si l'appel rend une erreur, que son appelant voit ; pas si l'ApcContext
  est nul (un WSARecv avec un événement). Un thread qui se termine laisse aussi ses paquets.
- Une APC de fin sur un tel fichier est refusée d'emblée (`STATUS_INVALID_PARAMETER`), comme sur NT.

**La vérification.**
- Le scénario `async-select` : une réception finie tout de suite, plus tard ou annulée de trois façons ; un tube ; quatre
  threads qui servent huit connexions, 2 Mio aller et retour, un paquet par appel ; FD_CONNECT, FD_ACCEPT, FD_READ, FD_WRITE et
  FD_CLOSE ; seize connexions servies par un seul thread, message par message, 5 Mio.
- Le scénario `thread-kill` tue aussi des threads dont une lecture finit dans un port.

**Écarts et limites.**
- Un fichier d'un volume ne s'associe pas encore (`STATUS_NOT_IMPLEMENTED`, journalisé une fois) : ses E/S se font dans
  l'appel.
- Le nombre de threads qu'un port laisse courir à la fois n'est pas tenu.

**Défauts de ReactOS**, dans ses DLL, vus par la sonde :
- **Un programme qui ferme un socket surveillé par WSAAsyncSelect peut mourir.** `closesocket` ferme le handle, ce qui met
  dans le port la fin du `select` en cours, puis libère la structure du socket. Le thread de `msafd` lit ensuite cette
  structure (`SockAsyncSelectCompletionRoutine`, `dllmain.c`). Vu : `closesocket` suivi d'un `socket`, dont l'ouverture
  reprend le bloc libéré ; lecture en 0x5D. La branche `master` de ReactOS a le même code (2026-12-27), et leur suivi n'a pas
  de ticket. Le noyau n'y peut rien : la fin d'un `select` peut précéder de peu la fermeture, et il doit la livrer. La
  sonde laisse 200 ms à ce thread après chaque fermeture.
- `connect` sur un socket non bloquant n'apprend sa fin que par une APC : jusqu'à une attente alertable du programme,
  `getpeername` rend WSAENOTCONN. L'APC réarme alors FD_CONNECT et FD_WRITE, qui viennent une seconde fois.
- FD_CONNECT et FD_CLOSE sont donnés sans erreur, même quand personne ne répond.
- BindIoCompletionCallback ne démarre aucun thread : la routine attend que le pool en ait un, par QueueUserWorkItem. Elle ne
  reçoit jamais d'erreur.

## Étape 4, sixième pas — ConnectEx (2026-12-27)

Un programme appelle et envoie ses premiers octets en une seule E/S asynchrone, dont un port de complétion ou un événement
apprend la fin (scénario `connect-ex`, AMD et Intel, quatre processeurs).

**Dans AFD** (`afd::stream`, IOCTL_AFD_SUPER_CONNECT).
- La demande attend la connexion, puis que la pile ait tous les octets : sa longueur les dit. Un `send` qui vient après part
  après ; avant la connexion, il échoue (WSAENOTCONN).
- Un socket sans adresse, qui appelle déjà ou qui est connecté la refuse (WSAEINVAL). ReactOS réussit sur un socket connecté
  et perd les octets. XP dit WSAEALREADY ou WSAEISCONN, que `msafd` ne sait pas dire.
- Sans réponse en 21 s, elle finit avec `STATUS_IO_TIMEOUT` : le `STATUS_TIMEOUT` de `connect` se lit comme un succès dans un
  port de complétion.
- Annulée, ou son thread fini, l'appel est abandonné. À moitié envoyée, la connexion est coupée, comme pour un `send`.

**SO_UPDATE_CONNECT_CONTEXT.** `msafd` demande à AFD où en est le socket : la structure partagée qu'il lui a confiée, avec
l'état d'aujourd'hui (IOCTL_AFD_GET_CONTEXT, à la taille exacte de cette structure), et ses handles TDI, qui n'existent pas.
`getpeername` marche alors.

**La vérification.** Le scénario essaie les refus, la fin par un port et par un événement, un tampon de 64 Kio, 256
connexions dont 32 à la fois servies par un seul thread, et la carte : le serveur d'écho de `xtask`, une machine muette, un
appel annulé, un autre dont le thread finit. Les tests d'hôte d'AFD ajoutent l'envoi à moitié parti.

**Écarts et limites.**
- 64 Kio de premiers octets au plus : c'est ce qu'Io copie du tampon d'un contrôle. Au-delà, WSAEINVAL.
- WSAGetOverlappedResult dit WSAENETDOWN d'un appel sans réponse, au lieu de WSAETIMEDOUT : `msafd` ne connaît pas
  `STATUS_IO_TIMEOUT`. Le port de complétion dit ERROR_SEM_TIMEOUT, comme XP.
- Un refus se lit ERROR_REM_NOT_LIST (51) par le port, comme dans ReactOS ; XP dit ERROR_CONNECTION_REFUSED (1225), que
  `msafd` ne traduirait pas en WSAECONNREFUSED.
- SO_CONNECT_TIME reste faux après ConnectEx, comme dans ReactOS.
- AcceptEx et DisconnectEx ne sont que des ébauches dans le `msafd` de ReactOS.

## Étape 5, premier pas — `iphlpapi` et une carte sans adresse (2026-12-27)

`iphlpapi` liste les interfaces, leurs adresses et leurs routes, et donne à la carte son adresse et sa passerelle : ce
que font `ipconfig` et le service DHCP (scénario `iphlpapi`, AMD et Intel, quatre processeurs).

**`\Device\Tcp`** (`afd::interfaces`, `abi::mib`, `abi::tdi`).
- La liste des entités commence par celles des interfaces : la boucle locale, puis la carte. Une interface a le même
  numéro partout (son index, celui de ses entités, son rang), car `iphlpapi` mêle les trois. Les sockets viennent après :
  `wshtcpip` prend le dernier pour le sien.
- La boucle locale a l'index 0 : le client DHCP prend un contexte d'adresse nul pour « pas d'adresse ».
- La carte s'appelle `{4D494E4F-0000-0000-0000-000000000002}`. Sans câble, elle est dite débranchée.
- IOCTL_SET_IP_ADDRESS donne l'adresse et rend son contexte ; une adresse que Mino a déjà est refusée
  (`STATUS_DUPLICATE_OBJECTID`). IOCTL_DELETE_IP_ADDRESS la reprend.
- Une route : celle de la passerelle, ajoutée ou retirée. Une autre rend `STATUS_NOT_IMPLEMENTED`. `iphlpapi` dit de toute
  façon que l'appel a réussi (il prend le BOOL de DeviceIoControl pour un NTSTATUS).

**La pile** (`net::Stack`).
- **Sans adresse**, un socket envoie à 255.255.255.255 depuis 0.0.0.0. Un serveur DHCP peut répondre à l'adresse qu'il
  offre, que la pile ne connaît pas encore : tant que la carte n'a pas d'adresse, un datagramme pour le port 68 envoyé à sa
  station passe pour une diffusion (`wire::readdress`).
- **Une adresse reprise** sert encore 2 s aux connexions ouvertes : à chaque renouvellement de son bail, le client DHCP
  de ReactOS la rend puis la redonne. La même adresse revenue, les connexions continuent ; sinon, elles sont coupées.
- **Les voisins** qu'attendent des datagrammes sont demandés chacun à son tour, comme ceux des connexions : `smoltcp` n'en
  demande qu'un par seconde, et le deuxième attendait.

**Le registre** (`ntoskrnl::pnp::register_network_adapter`), ce que `netcfgx` écrit d'une carte :
- `Control\Class\{4D36E972-…}\0000` (son nom, son modèle, `Linkage\RootDevice`) et `Control\Network\…\Connection`,
  refaits à chaque démarrage ;
- `Tcpip\Parameters\Interfaces\{…}`, qui reste sur le disque : `EnableDHCP` à 1, écrit une seule fois. L'utilisateur
  peut le mettre à 0 et donner une adresse fixe.

**Écarts et limites.**
- Les compteurs d'IP sont nuls : `smoltcp` ne les donne pas. Les voisins, d'abord dits absents, le sont depuis le
  2026-12-29 ([plus bas](#les-voisins-de-la-carte-2026-12-29)).
- `\Device\Ip` n'existe pas : SendARP échoue. Le client DHCP s'en sert pour savoir si une adresse 169.254.x.y est prise, et
  la croit alors libre.
- `netstat` ne liste pas encore les connexions.

### Les voisins de la carte (2026-12-29)

Firefox 52.9 mourait parfois en démarrant (une fois en dix démarrages, dans VirtualBox) d'une lecture hors de sa mémoire, dans la
GetIpNetTable d'`iphlpapi`. Il y cherche l'adresse Ethernet de la passerelle, pour reconnaître un réseau.

**La cause a deux moitiés.**
- `iphlpapi` prend un bloc de 4 octets quand personne n'est dans la table, puis en recopie toujours 28 (`sizeof` d'une
  table d'une entrée). Il lit donc 24 octets de trop, ce qui ne se voit que si le bloc est au bord du tas.
- Mino disait toujours cette table vide : chaque appel lisait trop loin.

**Fait.** Mino garde les machines qui lui ont dit où elles sont par ARP, les 32 dernières (`net::Stack::neighbours`), et les
donne à `iphlpapi`. La liste se vide quand la carte change d'adresse. La passerelle est demandée dès qu'elle est donnée : elle est
dans la table avant la première connexion, comme sur un PC où l'on vient de s'en servir.

**Reste.**
- Une table vraiment vide mène encore au défaut d'`iphlpapi` : une carte sans adresse, sans passerelle, ou dont la passerelle se
  tait. Le noyau n'y peut rien. Corriger la DLL demande d'abord un ticket chez ReactOS (ADR-032).
- `iphlpapi` compte les voisins, puis les relit. Un voisin entendu entre les deux déborde son bloc de 24 octets. Son code a ce
  défaut avec tout noyau ; il y faut une machine nouvelle dans cet instant, et l'ancienne table vide le cachait.
- Une machine éteinte depuis reste dite, jusqu'à ce que 32 autres la remplacent ou que l'adresse change.

**Vérifié.** Quatre tests unitaires, et le scénario `iphlpapi` : la passerelle et le serveur d'écho, avec leurs stations (AMD,
Intel). Firefox a démarré 26 fois sans s'arrêter, avec aussi le correctif des attentes suspendues
([`m5-csrss.md`](m5-csrss.md)), qui était la première cause de ses arrêts. Celui-ci était rare, vu une seule fois : ces
démarrages ne suffisent pas, seuls, à prouver qu'il a disparu.

## Étape 5, deuxième pas — L'adresse vient de DHCP (2026-12-27)

Au démarrage, le service DHCP de ReactOS demande l'adresse de la carte ; `ipconfig` la montre, la renouvelle et la rend
(scénario `dhcp`, AMD et Intel, quatre processeurs). Le noyau n'y a rien gagné de neuf : `iphlpapi`, les sockets UDP et
`services.exe` suffisaient.

**Le service.** La ruche épinglée ne l'a pas : dans ReactOS, l'installation du réseau l'inscrit (`nettcpip.inf`,
`[dhcp_Service_Inst]`). La couche Mino (`tools/mkhive/mino.inf`) l'inscrit de même : `dhcpcsvc.dll` dans
`svchost -k netsvcs`, démarré avec le système. `xtask` met la DLL et `ipconfig.exe` sur le disque.

**Ce que le scénario montre** (`tests/native/dhcp1.c`, le shell d'Administrator).
- Le premier bail : DHCPDISCOVER, l'offre, DHCPREQUEST, l'accusé. Les trames sont lues dans la capture.
- Le service regarde la carte toutes les 3 s. Tant que son bail est bon, il ne demande rien : 8 s plus tard, la date du
  bail est la même. Cette date change bien à chaque bail nouveau, ce que vérifie la suite.
- `ipconfig /renew`, un appel RPC au service (`\pipe\dhcpcsvc`) : l'adresse est rendue puis redonnée, et une connexion TCP
  ouverte avant continue.
- `ipconfig /release` : la carte n'a plus d'adresse, et un envoi échoue (WSAENETUNREACH). `/renew` en redonne une.

**Un défaut de Mino trouvé en route.** La ligne « Description » d'`ipconfig` était vide : ouvrir une clé du registre par
un chemin qui finit par `\` échouait. C'est corrigé dans `cm`, à part.

**Le `svchost` du service pouvait mourir.** Vu une fois, à quatre processeurs, sur AMD : le processus s'est arrêté sur
une faute juste après l'offre, et la carte est restée sans adresse. Huit autres services du même groupe s'arrêtaient
aussitôt, faute de leurs DLL, et une course de `services.exe` emportait le processus. Les petits disques de Mino ne
les démarrent plus d'office ([`m8-son.md`](m8-son.md#servicesexe-peut-arrêter-deux-fois-un-svchost-2026-12-25)). DHCP y
est seul dans son groupe.

**Pas vérifié en CI.**
- Une passerelle et un serveur de noms donnés par le bail : sur un réseau coupé (`restrict=on`), QEMU n'en met pas dans
  ses offres. Essayé à la main le 2026-12-27 sur son réseau ouvert (AMD, un démarrage) : `ipconfig /all` montre les deux,
  et une connexion vers Internet passe par la passerelle.
- Le renouvellement que le service fait seul, à la moitié du bail (12 h ici), et un bail qui expire.

## Étape 5, troisième pas — Trouver une machine par son nom (2026-12-27)

`gethostbyname` et `getaddrinfo` répondent (scénario `dns`, AMD et Intel, quatre processeurs). Le noyau n'y a rien gagné
de neuf.

**Le service.** Dnscache (`dnsrslvr.dll` dans `svchost -k NetworkService`, sous le compte NetworkService) n'est pas non
plus dans la ruche épinglée : la couche Mino l'inscrit d'après `nettcpip.inf`. Un programme lui demande un nom par RPC
(`ncalrpc`). Il cherche dans son cache, où il a mis le fichier `hosts`, puis interroge par UDP le serveur de noms de la
carte : `NameServer`, écrit par l'utilisateur, sinon `DhcpNameServer`, celui du bail.

**Ce que le scénario montre** (`tests/native/dns1.c`, le shell d'Administrator).
- `localhost`, du fichier `hosts` ; le nom de la machine, dont l'adresse vient de DHCP.
- Un nom qu'un serveur connaît, puis le même sans nouvelle question (le cache), un alias, un nom que personne n'a
  (WSAHOST_NOT_FOUND).
- Une connexion TCP à une machine appelée par son nom.
- `ipconfig /flushdns` : le nom est redemandé.

**Le serveur de noms du scénario** est un thread du programme, sur 127.0.0.1, que la carte a pour serveur fixe. Celui de
QEMU (10.0.2.3) se tait quand le réseau est coupé : essayé, la question sort par la carte et rien ne revient en 240 s.
Aucune question ne traverse donc la carte en CI.

**Vers Internet**, essayé à la main le 2026-12-27 sur le réseau ouvert de QEMU (AMD, quatre processeurs, un démarrage) :
`example.com` est trouvé par le serveur de noms du bail, un nom qui n'existe pas rend 11001, et un `GET` de la page
d'`example.com` rend « HTTP/1.1 200 OK » et 888 octets.

## Étape 6 — 100 Mio par HTTP et leur SHA-256 (2026-12-27)

Un programme télécharge 100 Mio, les écrit sur `C:`, les relit et trouve le SHA-256 attendu (scénario `http`, AMD et
Intel, quatre processeurs). Le noyau n'y a rien gagné de neuf.

**Le serveur** (`xtask/src/http.rs`). `GET /N` donne N octets que chacun peut recalculer : le mot de rang *i* vaut *i* fois
une constante impaire, donc un mot faux dit d'où il vient. Rien n'est téléchargé d'Internet pour le scénario. Le SHA-256
de 100 Mio est dans `scenario.txt` ; un test de `xtask` le recalcule.

**Ce que le scénario montre** (`tests/native/http1.c`, le shell d'Administrator).
- Par un socket : 1 Mio puis 100 Mio sur la même connexion, écrits par morceaux de 64 Kio. Le programme relit chaque
  fichier, compare chaque mot et calcule son SHA-256 (son propre code, d'après FIPS 180-4).
- Par `dwnl`, le téléchargeur de ReactOS : `urlmon` et `wininet`, ce que prendra un navigateur qui se sert d'eux.
  `wininet` écrit le fichier dans le cache de l'utilisateur, puis `urlmon` le copie à sa place : il faut deux fois sa
  taille. D'où la clé `disk-free`, qui donne à `C:` plus de place qu'un disque RAM n'en peut avoir.

**La vitesse** (QEMU sous TCG, un démarrage chacun ; le PC servait aussi à autre chose).

| 100 Mio | AMD | Intel |
|---|---|---|
| Par un socket, écriture comprise | 10,4 s (9,6 Mio/s) | 12,6 s (7,9 Mio/s) |
| dont l'écriture sur `C:` | 4,1 s | 5,0 s |
| Relus, comparés, SHA-256 | 5,8 s | 5,6 s |
| Par `dwnl`, copie comprise | 31,2 s | 28,3 s |

Le téléchargement ne s'arrête jamais : dans la capture du premier essai (AMD), trois silences du serveur dépassent 20 ms, le
plus long fait 49 ms, et aucun segment n'est renvoyé. `dwnl` est plus lent parce que `wininet` lit par 8 Kio.

**Écarts et limites.**
- Sur un réseau coupé, QEMU appelle le serveur de `xtask` une seule fois et y met bout à bout toutes les connexions de
  l'invité. Le serveur ne voit donc pas la fin d'une connexion, et le programme n'en a qu'une à la fois. Un navigateur en
  ouvre plusieurs : l'étape 7 met plusieurs serveurs.
- La capture ne garde que les 128 premiers octets de chaque trame, soit 23 Mo au lieu de plus de 200.
- Pas vérifié : dans VirtualBox ; un serveur lointain, avec des trames perdues.

## Étape 7 — Firefox 3.6.28 (2026-12-27)

Firefox affiche une page de quatre serveurs dans Mino, suit son lien et enregistre 100 Mio dont le SHA-256 est juste
(scénario `app-firefox`, AMD et Intel, quatre processeurs) : **le second critère du M9 est coché**.

**Le choix.** Le mainteneur a pris Firefox 3.6.28 (2012), la fin d'une série de 2010 répandue sur XP. Il a son propre
moteur et ne dépend pas de celui de ReactOS (`mshtml`). L'installeur vient de `archive.mozilla.org`, et son SHA-1 est
celui que Mozilla publie. `cargo xtask fetch-apps --app firefox` le prend, comme ceux du M7. Il reste sur le PC du
mainteneur, ni dans le dépôt ni dans la CI, qui ne lance donc pas ce scénario.

**Ce que le scénario montre** (`tests/native/appbench.c`, le shell d'Administrator).

| Pas | Ce qui le vérifie |
|---|---|
| L'installation silencieuse (`-ms`) | le code de l'installeur |
| La page s'ouvre | le titre de la fenêtre |
| Elle est dessinée, et la barre de menus aussi : un jambage de « Mino », ce qu'un script colore, trois images venues de trois autres serveurs | des pixels de l'écran |
| Tab et Entrée suivent le lien, Entrée enregistre | la fenêtre « Opening MINO.BIN », puis son bouton OK noir : Firefox le tient gris un quart de seconde, où Entrée ne fait rien |
| Le fichier est entier | sa taille, puis son SHA-256, que la sonde calcule en le relisant de `C:` |
| Firefox se ferme | son code de fin, 0 |

**Ce qui manquait au noyau.** Rien dans le réseau. La page s'est affichée au premier essai, mais sans aucun texte et avec
des bandes noires : deux services de GDI, et les mesures d'un glyphe ([étape 52 de
`m6-fenetres.md`](m6-fenetres.md#étape-52--ce-que-firefox-demande-à-gdi-ntgdimodifyworldtransform-ntgdioffsetrgn-ntgdigetglyphoutline)).

**Plusieurs connexions à la fois.** QEMU n'appelle un serveur de `xtask` qu'une fois par adresse. La clé `http` se répète
donc, un port par serveur, et la page vient de quatre serveurs : quatre connexions en même temps. Firefox en ouvrirait
jusqu'à 15 avec chacun ; ses préférences (`FIREFOX_ROUTE_PREFERENCES`, dans `xtask/src/apps.rs`) l'en tiennent à une. Les
autres préférences ne retirent que ce qu'il demanderait à Internet, ou à son premier démarrage.

| Quatre processeurs, sous TCG | AMD | Intel |
|---|---|---|
| La page dessinée, après le lancement | 12 s | 12 s |
| Les 100 Mio, du dialogue au dernier octet | 16 s | 14 s |
| Le run entier, les deux démarrages compris | 132 s | 128 s |

**Limites.**
- HTTPS n'est pas vérifié. Firefox 3.6 s'arrête à TLS 1.0, que la plupart des sites d'aujourd'hui refusent. Firefox
  52.9 ESR, le dernier pour XP, les ouvre : essayé à la main dans VirtualBox le 2026-12-29, son texte compris ([étape 53 de
  `m6-fenetres.md`](m6-fenetres.md#étape-53--le-texte-de-firefox-52-setworldtransform-qui-déplace-getcharwidthi)). Il
  n'est pas dans le banc.
- Une page qui tourne ou agrandit son texte (`-moz-transform`) le perd.
- Sans ces préférences, le premier démarrage pose les questions de Firefox (le navigateur par défaut, les onglets à
  garder) ; le banc le termine.
- Des services sans handler, dont rien ne souffre à l'écran : NtUserFindWindowEx (fait depuis), NtUserGetGUIThreadInfo,
  NtUserSetClassLong, NtUserUnregisterClass, NtUserFlashWindowEx.

## La fenêtre « Connexions réseau » (2026-12-29)

Signalé par le mainteneur : la fenêtre du réseau se refermait en s'ouvrant. Deux choses manquaient.

- **Sa classe.** Le dossier est dans `netshell.dll`, que `minoinit` n'enregistrait pas (OleControlDlls de
  `syssetup.inf` l'a). SHCoCreateInstance rend alors E_ACCESSDENIED, et `explorer` ferme la fenêtre. `minoinit`
  l'enregistre, et `xtask` met la DLL sur chaque disque de démarrage.
- **La carte.** Enregistrée à la main, la fenêtre restait ouverte, mais vide. `netshell` part des périphériques de la
  classe Net (SetupDiGetClassDevs), dont la valeur `Driver` mène à la clé où `NetCfgInstanceId` nomme l'interface.
  Mino écrivait cette clé, mais pas le périphérique : `pnp::register_network_adapter` l'inscrit maintenant sous
  `Enum\PCI`, comme la carte son (`io_manager::pci_device`).

Un système installé avant cette version n'a pas la classe. Démarrer, « Run », `regsvr32 netshell.dll` l'ajoute.

Le scénario `network-connections` (`tests/native/netcon1.c`, AMD et Intel) demande le périphérique, puis ouvre le dossier
et y lit « Network Connection ».

## Les réglages de la carte (2027-01-02)

Signalé par le mainteneur après l'essai de la clé sur son PC : pas de configuration de la carte réseau. La fenêtre
« Network Connection Properties » s'ouvrait, mais sa liste de composants était vide : rien ne menait aux réglages de TCP/IP.

Deux choses manquaient.

- **La classe de `netcfgx.dll`** (CLSID_CNetCfg), par laquelle `netshell` demande les composants. `syssetup` l'enregistre tôt
  (EarlyRegisterDlls) ; `minoinit` le fait maintenant, juste après `ole32`.
- **Le composant TCP/IP** sous `Control\Network\{4D36E975-E325-11CE-BFC1-08002BE10318}`, qu'une installation écrit en lisant
  `nettcpip.inf`. `mkhive::setup::component` le tire de ce fichier à la construction du disque (ses lignes `HKR`, son
  identifiant `MS_TCPIP`, ses caractéristiques). Rien n'en est copié dans le dépôt.

Le noyau écrit le reste quand une carte paraît (`pnp::register_network_adapter`) : la liaison de TCP/IP à cette carte
(`Services\Tcpip\Linkage`, `Bind`), d'où vient la case cochée, et le périphérique de la connexion (`PnpInstanceID`).

Une adresse, une passerelle et un serveur de noms choisis là servent aussitôt, sans redémarrer : le service DHCP lâche la
carte, `iphlpapi` donne l'adresse et la route au noyau, qui les prenait déjà. « Obtain an IP address automatically » rend la
carte à DHCP.

Le scénario `network-settings` (`tests/native/netcfg1.c`, AMD et Intel) passe par les vraies fenêtres : il choisit
`10.0.2.77`, relit l'adresse par GetAdaptersInfo et par le registre, la voit dans une trame de la capture, rouvre la
fenêtre, puis revient à DHCP. Sur la version d'avant, il échoue sur « the list is empty ».

Limites :

- Sans carte que Mino sache conduire, « Connexions réseau » reste vide, et il n'y a rien à régler. C'est le cas du PC du
  mainteneur tant que son téléphone n'est pas branché : sa carte Wi-Fi est au Gestionnaire de périphériques, sans pilote
  (voir [`m9-materiel.md`](m9-materiel.md)).
- Les réglages vont dans la ruche SYSTEM : une clé USB, dont `C:` est en mémoire, les perd à l'arrêt.
- Un système installé avant cette version n'a ni la classe ni le composant : il faut le réinstaller.

## L'état d'une connexion (2027-01-02)

Un double-clic sur la connexion (« Status », sa commande par défaut) ne faisait rien, et la barre des tâches n'avait pas
les icônes du son et de la batterie. Une seule cause : `minoinit` n'enregistrait pas `stobject.dll`, que `syssetup` enregistre à
l'installation.

Son objet « SysTray », qu'`explorer` crée à l'ouverture de la session, met les icônes près de l'horloge et demande à `netshell`
la liste des connexions. « Status » ne s'ouvre que pour une connexion de cette liste.

Le scénario `network-connections` tient maintenant la place d'`explorer` : il crée l'objet, lance la commande par défaut de la
connexion et attend la fenêtre. Sans `stobject`, il échoue (« no SysTray object »).

Limite : `netshell` ne fait sa liste qu'une fois. Une carte branchée après l'ouverture de la session, comme un téléphone, n'a
pas de « Status ». Ses réglages s'ouvrent quand même (clic droit, « Properties »), et elle marche.

L'icône d'une connexion est cachée tant que la case « Show icon in taskbar when connected » de ses propriétés n'est pas
cochée, comme chez ReactOS. Celle de la batterie dit « inconnu » : Mino n'a pas NtPowerInformation.
