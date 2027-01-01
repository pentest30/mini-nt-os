# M9 — La carte Wi-Fi Realtek RTL8852BE

Le PC du mainteneur (un Dell Inspiron 15 3530) n'a pas de prise réseau : sa seule carte est une RTL8852BE, `PCI\VEN_10EC&DEV_B852`.
Cette page suit son protocole, la crate [`libs/wlan`](../../libs/wlan/), et son pilote, la crate [`drivers/net/rtw8852be`](../../drivers/net/rtw8852be/), proposé par
l'[ADR-038](../03-decisions.md).

**Aujourd'hui, Mino n'a pas encore Internet par cette carte.** Le pilote sait l'allumer et écouter les réseaux voisins ; il n'a
pas encore tourné sur la vraie carte, et n'émet rien.

## Les étapes

| # | Étape | État |
|---|---|---|
| 1 | Allumer la carte, y démarrer son firmware, lire son adresse, l'éteindre | Écrite ; à essayer sur le PC |
| 2 | Le protocole : réseaux voisins, association, WPA2, trames chiffrées | Faite, contre un faux point d'accès |
| 3 | Régler la radio, recevoir, trouver les réseaux voisins | Écrite ; à essayer sur le PC |
| 4 | Émettre : calibrages et puissance d'émission, files d'envoi | À faire |
| 5 | Donner la carte à la pile (`net::Link`) ; choisir son réseau et taper sa clé | La fenêtre est faite, avec des réseaux simulés |

## Étape 1 — Le firmware et l'adresse (2027-01-01)

Au démarrage, quand le volume système est là, `ntoskrnl::wifi` cherche la carte. Si la machine en a une, un thread :

1. coupe ses interruptions et l'allume (`power`) ;
2. prépare son bus et ses files de téléchargement (`pcie`, `load`) ;
3. lui envoie son firmware par DMA, par morceaux de 2020 octets (`firmware` choisit l'image de sa révision) ;
4. attend qu'il dise avoir démarré ;
5. lit la mémoire gravée à l'usine (`efuse`) : adresse, type de la partie radio, réglage du quartz, pays ;
6. règle sa radio et écoute les réseaux (étape 3) ;
7. arrête son DMA et l'éteint, que tout ait marché ou non.

Le système ne l'attend pas. Sans cette carte, rien ne se passe.

**Le résultat est dans `C:\WIFI.TXT`**, parce que le PC n'a pas de port série. Il s'ouvre avec le Bloc-notes. Une erreur y donne
l'étape, le registre et sa valeur.

**Le firmware** vient de `linux-firmware` : `cargo xtask fetch-wifi` le télécharge et vérifie son SHA-256, puis
`cargo xtask image` le met dans `C:\WINDOWS\SYSTEM32\DRIVERS`, avec sa licence. Sans lui, `WIFI.TXT` dit qu'il manque.

**Ce qui est vérifié.** Les tests hôte de la crate font tourner la séquence contre une fausse carte : le firmware arrive en
entier et dans l'ordre, une image refusée est renvoyée, une carte muette donne une erreur nommée, et la carte finit
éteinte. Avec `MINO_RTW8852B_FIRMWARE=<fichier>`, un test lit aussi le vrai firmware.

**Ce qui ne l'est pas.** La fausse carte répond ce que `rtw89` laisse attendre. Seul l'essai sur le PC dira si la vraie fait de même.

## Étape 2 — Le protocole (2027-01-01)

`libs/wlan` est une station : on lui donne les trames que la radio reçoit et l'heure, elle rend les canaux à écouter et les
trames à émettre, puis des trames Ethernet. Le noyau ne s'en sert que pour trouver les réseaux (étape 3).

- **Trouver** (`station`) : elle écoute chaque canal 250 ms, sans rien émettre, et prend le point d'accès le plus fort du réseau
  choisi. Un réseau ouvert qui prend le nom d'un réseau protégé est refusé.
- **Se joindre** : authentification ouverte, association aux débits de 802.11b et g (54 Mbit/s au plus).
- **Les clés** (`handshake`) : les quatre messages de WPA2, puis les changements de clés. Une clé redonnée n'est pas
  réinstallée, pour que ses numéros ne resservent pas.
- **Les données** (`ccmp`) : AES-CCMP. Une trame rejouée, changée, en clair, ou chiffrée par la clé du groupe pour une seule
  station est jetée. Les fragments et les trames agrégées aussi.
- **Les échecs** ont un nom : réseau introuvable, autre sécurité, phrase fausse, refus avec son code, point d'accès perdu.

**Ce qui est vérifié.** Les exemples des normes : SHA-1, HMAC, PBKDF2, AES, l'enveloppe de clés, CCM, les clés d'une association et
une trame CCMP d'IEEE 802.11. Puis la station contre un faux point d'accès, sur une radio qui perd des trames. Treize protections
retirées une à une font chacune échouer un test.

**Ce qui ne l'est pas.** Un vrai point d'accès.

**Pas fait** : WPA3, la protection des trames de gestion (un réseau qui l'exige est dit « autre sécurité »), les débits de 802.11n
et au-delà, les réseaux cachés, le passage d'un point d'accès à un autre sans coupure.

## Étape 3 — La radio et la réception (2027-01-01)

Le firmware en marche, `examine` met la radio en réception et la confie au noyau, qui écoute les canaux 1 à 13 pendant 4 s :

1. la MAC (`mac`) : ses files, ses tables, ce qu'elle laisse passer ; **les files d'émission restent fermées** ;
2. la bande de base et les deux voies radio (`phy`), par les tables de `rtw89` ;
3. les calibrages que recevoir demande (`radio`) : filtre, convertisseurs, décalage de réception ;
4. à chaque canal, l'oscillateur et les gains (`Listener::tune`) ;
5. l'anneau de réception, lu toutes les 200 µs, sans interruption (`receive`) : une trame, puis le paquet qui dit sa force.

`C:\WIFI.TXT` donne alors les réseaux entendus, le plus fort d'abord : force, canal, adresse, sécurité, nom. Le nombre de trames
et de paquets est là pour distinguer une radio sourde d'un lieu sans réseau.

**Les tables** (`tables.rs`, 19 000 couples) sont converties des fichiers C de Linux 6.12 par un script, pas recopiées à la main.
Une carte prend les variantes de son type et de sa révision ; un type inconnu est refusé, comme le fait Linux.

**Les limites choisies** : la bande 2,4 GHz, en 20 MHz, avec les deux antennes. L'antenne est toujours au Wi-Fi, puisque Mino ne se
sert pas du Bluetooth de la carte.

**Ce qui est vérifié.**

- **Chaque écriture contre Linux** (`replay`). Le vrai pilote `rtw89`, compilé sur un PC contre une carte en mémoire, a donné le
  journal de tout ce qu'il écrit. Le nôtre fait les mêmes écritures, dans le même ordre : plus de 7 000, au démarrage et sur les
  13 canaux, pour cinq cartes (types 1, 2, 4 et 5, révisions 1 et 2). Deux journaux réduits sont dans le dépôt ; un autre se donne
  par `MINO_RTW89_LOG` et `MINO_RTW89_CARD`.
- **La réception** contre la fausse carte, qui remplit l'anneau par DMA : tour de l'anneau, trame abîmée, trop longue, sans force
  connue, ou restée du canal d'avant. Douze fautes mises une à une font chacune échouer un test.

**Ce qui n'est pas comparé à Linux**, parce que ce pilote ne le fait pas : la puissance et les calibrages d'émission, le partage
avec le Bluetooth, les commandes au firmware. Le filtre de réception diffère d'un bit, celui que Linux ferme aussi pour
chercher des réseaux.

**Ce qui ne l'est pas du tout.** La vraie carte. La fausse rend des mesures quelconques : le rejeu prouve les calculs et l'ordre, pas
que la radio entend.

## Étape 5, la fenêtre — « Réseaux sans fil » (2027-01-01)

ReactOS n'a qu'un outil en ligne de commande (`wlanconf`), qui ne connaît pas WPA2. Mino a donc son programme,
`MINOWIFI.EXE` (`tests/native/minowifi.c`, dans `system32`), d'après une maquette validée par le mainteneur :

- les réseaux à portée, le plus fort d'abord, avec leur sécurité, leur canal et leur signal ; en gris et à la fin, ceux que Mino ne
  sait pas rejoindre ;
- la clé, masquée ou non ; « Se connecter » ne répond qu'à une clé de la forme que WPA2 accepte ;
- les trois temps d'une connexion, qu'on peut annuler ; puis l'adresse reçue, et « Déconnecter » ;
- un message pour une clé fausse, un réseau qui ne répond pas, un réseau ouvert, une sécurité inconnue.

Ses textes sont en anglais, ou en français si c'est la langue de l'utilisateur.

**Les réseaux sont simulés, et seulement avec `/demo`** (`/demo:fr`, `/demo:en` pour la langue). Sans cet argument, la fenêtre
dit qu'il n'y a pas de carte : le pilote n'émet pas encore, et un faux réseau sur un vrai PC tromperait. Elle demande tout à une
`struct station` (état, recherche, liste, connexion, déconnexion) : la vraie carte y prendra la place de la simulation.

**Ce qui est vérifié.** Le scénario `wifi-window`, au clavier, sur le bureau : clé fausse, clé juste, réseau ouvert, annuler, déconnecter, réseau qui ne
répond pas.

**Pas fait.** L'interface entre le noyau et ce programme ; la clé gardée pour le démarrage suivant (la case ne change que le
message) ; les accès choisis avec le mainteneur : Panneau de configuration, « Connexions réseau », icône près de l'horloge,
raccourci du bureau si le PC a une carte.
