# Les disques d'un vrai PC : AHCI et NVMe (M9)

Le jalon M9 ([05 — Feuille de route](../05-feuille-de-route.md#m9--matériel-réel-et-réseau)) demande le stockage AHCI et NVMe.
Sans eux, Mino ne voit aucun disque sur un PC récent : `C:` est un disque RAM, et rien ne survit à l'arrêt.

## Les étapes

| Étape | Contenu | État |
|---|---|---|
| 1 | La règle d'écriture (ADR-036), et les disques SATA derrière un contrôleur AHCI | fait |
| 2 | Les disques NVMe | |
| 3 | Un essai sur un vrai PC | |

**Les sources.** Des spécifications publiques : *Serial ATA Advanced Host Controller Interface (AHCI)*, révision 1.3.1 (Intel),
et *ATA/ATAPI Command Set* (T13). Aucune dépendance de plus.

## Où Mino écrit (ADR-036)

Le disque d'un vrai PC porte les fichiers de quelqu'un. Mino n'écrit donc que dans **une partition GPT qui porte son nom**
(« MINO » ou « Mino System ») et contient un volume FAT32. Tout le reste est en lecture seule, dans le noyau et non par
habitude : `io::hard_disk::HardDisk` refuse l'écriture, et rien d'autre ne joint ces disques.

| Ce que porte le disque | Ce que Mino en fait |
|---|---|
| Une partition FAT32 de Mino | `C:`, en lecture et écriture |
| Une partition NTFS | `D:`, en lecture seule (la première) |
| Une partition chiffrée, une FAT32 étrangère, une ESP | rien |
| Pas de GPT, ou une première table abîmée | rien n'y est écrit |

L'installateur ne propose pas ces disques.

## Comment un disque se lit

- **Sans interruption.** Io lit ses volumes avant que le noyau permette les interruptions, et un volume FAT tient un verrou
  tournant pendant ses lectures. Le pilote donne une commande et regarde le contrôleur jusqu'à sa fin, comme `hal::ata`.
- **Une commande à la fois**, de 128 Kio au plus, par un tampon à lui sous 4 Gio : l'appelant donne une adresse quelconque.
- **Une liste fermée de commandes** : IDENTIFY DEVICE, READ DMA EXT, WRITE DMA EXT, FLUSH CACHE.
- **Chaque registre se lit par un seul `mov`** (`hal::mmio`, commun avec xHCI) : l'émulateur d'instructions de QEMU sous WHPX ne
  connaît pas les formes que le compilateur invente.

## Étape 1 — AHCI (2026-12-28)

`drivers/storage/ahci`, `ntoskrnl::storage`, `io::hard_disk`, `hal::disk` (ce qu'un pilote offre à Io, et ce qu'il demande au
noyau).

- **Le contrôleur** est pris au firmware (BOHC : 25 ms, et 2 s de plus s'il dit travailler), sans interruption. Chaque port est
  arrêté, reçoit sa mémoire, et n'est réinitialisé que si son disque n'est pas prêt.
- **Un disque refusé** : pas de commandes de 48 bits, des secteurs logiques qui n'ont pas 512 octets, un lecteur de CD. Le
  journal dit pourquoi.
- **Une erreur** : le port repart, et la commande échoue. Si c'est le lien qui a failli, elle est redonnée une fois.
- **Un disque muet** : 10 s pour une lecture ou une écriture, 30 s pour vider le cache. Son port est alors arrêté pour de bon,
  et chaque demande suivante échoue aussitôt. S'il ne s'arrête pas, il peut encore finir la commande qu'il a : sa mémoire ne
  change donc plus, sans quoi les données d'une écriture refusée iraient dans les secteurs de cette commande.

**Vérifié.**
- Les tests d'hôte du pilote, contre un contrôleur en mémoire qui contrôle aussi l'ordre des accès (sections 10.3 et 10.4) ; ceux
  d'Io, dont le disque d'un PC (ESP, partition chiffrée, FAT32, NTFS) où aucune écriture ne passe.
- `ahci-system` : le firmware, le chargeur et Mino démarrent du même disque SATA ; `C:` y est écrit, et relu au démarrage suivant.
- `foreign-disk-ahci` : un disque GPT avec une FAT32 étrangère qui porte un `\WINDOWS`. Mino prend son disque RAM, et le SHA-256
  du disque ne change pas.
- Les deux scénarios sur AMD, sur Intel, et avec l'accélérateur WHPX.
- À la main dans VirtualBox 7.2, dont le contrôleur est un autre modèle (`IntelAhci`) : une machine dont le seul disque est en
  SATA démarre, écrit sur `C:`, redémarre et relit ses fichiers et sa ruche SYSTEM.

**Pas vérifié** : un vrai contrôleur. QEMU ne montre ni un firmware qui tient le contrôleur, ni un disque qui met du temps à
tourner, ni un lien qui faillit : seuls les tests d'hôte les simulent.

**Ce qui manque** : un disque branché après le démarrage, un lecteur de CD, un multiplicateur de ports, un contrôleur en mode
RAID (la classe PCI 01:04, le réglage « RAID » ou « RST » de certains BIOS), les secteurs logiques de 4 Kio.
