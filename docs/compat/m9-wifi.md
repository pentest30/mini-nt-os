# M9 — La carte Wi-Fi Realtek RTL8852BE

Le PC du mainteneur (un Dell Inspiron 15 3530) n'a pas de prise réseau : sa seule carte est une RTL8852BE, `PCI\VEN_10EC&DEV_B852`.
Cette page suit son pilote, la crate [`drivers/net/rtw8852be`](../../drivers/net/rtw8852be/), proposé par
l'[ADR-038](../03-decisions.md).

**Aujourd'hui, Mino n'a pas encore Internet par cette carte.** La première étape est écrite, et n'a pas encore tourné sur la carte.

## Les étapes

| # | Étape | État |
|---|---|---|
| 1 | Allumer la carte, y démarrer son firmware, lire son adresse, l'éteindre | Écrite ; à essayer sur le PC |
| 2 | Régler la radio (tables de la bande de base, calibrations) et recevoir : la liste des réseaux voisins | À faire |
| 3 | Émettre, et se joindre à un réseau WPA2 | À faire |
| 4 | La donner à la pile (`net::Link`) ; choisir son réseau et taper sa clé | À faire |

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
