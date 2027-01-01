# M9 — La carte Wi-Fi Realtek RTL8852BE

Le PC du mainteneur (un Dell Inspiron 15 3530) n'a pas de prise réseau : sa seule carte est une RTL8852BE, `PCI\VEN_10EC&DEV_B852`.
Cette page suit son protocole, la crate [`libs/wlan`](../../libs/wlan/), et son pilote, la crate [`drivers/net/rtw8852be`](../../drivers/net/rtw8852be/), proposé par
l'[ADR-038](../03-decisions.md).

**Aujourd'hui, Mino n'a pas encore Internet par cette carte.** La première étape est écrite, et n'a pas encore tourné sur la carte.

## Les étapes

| # | Étape | État |
|---|---|---|
| 1 | Allumer la carte, y démarrer son firmware, lire son adresse, l'éteindre | Écrite ; à essayer sur le PC |
| 2 | Le protocole : réseaux voisins, association, WPA2, trames chiffrées | Faite, contre un faux point d'accès |
| 3 | Régler la radio (tables de la bande de base, calibrations), recevoir et émettre | À faire |
| 4 | Donner la carte à la pile (`net::Link`) ; choisir son réseau et taper sa clé | À faire |

## Étape 1 — Le firmware et l'adresse (2027-01-01)

Au démarrage, quand le volume système est là, `ntoskrnl::wifi` cherche la carte. Si la machine en a une, un thread :

1. coupe ses interruptions et l'allume (`power`) ;
2. prépare son bus et ses files de téléchargement (`pcie`, `load`) ;
3. lui envoie son firmware par DMA, par morceaux de 2020 octets (`firmware` choisit l'image de sa révision) ;
4. attend qu'il dise avoir démarré ;
5. lit la mémoire gravée à l'usine (`efuse`) : adresse, type de la partie radio, réglage du quartz, pays ;
6. arrête son DMA et l'éteint, que tout ait marché ou non.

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
trames à émettre, puis des trames Ethernet. Rien dans le noyau ne s'en sert encore.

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
