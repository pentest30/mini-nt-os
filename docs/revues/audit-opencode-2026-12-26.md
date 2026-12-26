# L'audit de sécurité du 2026-12-26 (OpenCode)

À la demande du mainteneur, OpenCode a relu le code du commit `c4cac06a` en lecture seule, une partie du noyau à la fois.
Chaque constat a ensuite été vérifié dans le code, ou essayé. Les rapports bruts ne sont pas dans le dépôt.

## Ce qui a été relu

Le modèle est `deepseek-v4.1-flash-free`, gratuit et rapide : ce qu'il ne signale pas n'est pas prouvé sain.

| Partie | État le 2026-12-26 |
|---|---|
| 1. Appels système | finie, rapport rendu (3 constats) |
| 2. Fichiers piégés (FAT, ruches, PE) | arrêtée avant son rapport : ses notes de travail seulement ; polices, NTFS et partitions pas relus |
| 3. Pilotes (son, carte 3D, carte réseau) et DMA | arrêtée à sa limite de 25 minutes, sans rapport : ses notes de travail seulement |
| 4. Objets et droits (Ob, Ps, Se, Lpc, Ex) | **pas relue** : quota gratuit d'OpenCode épuisé |
| 5. win32k | **pas relue** : même raison |

## Ce que cet audit cherche

Le contrôle d'accès de Mino est permissif (ADR-011) : un programme peut déjà ouvrir le processus d'un autre. La seule
vraie frontière est celle entre un programme et le noyau. Une allocation du noyau qui échoue l'arrête (STOP 0x1E) : la
taille qu'un programme ou un fichier donne doit donc être bornée, ou prise par `try_reserve`.

## Constats

| Constat | Trouvé par | Vérifié | Suite |
|---|---|---|---|
| FileEndOfFileInformation, ou une écriture loin après la fin, préparait tous les zéros en mémoire : 3,75 Gio demandés arrêtaient le système | l'audit | essayé : STOP 0x1E | corrigé ([PR 345](https://github.com/pentest30/mini-nt-os/pull/345), scénario `file-extend`) |
| NtAddAtom et NtFindAtom copiaient un nom de n'importe quelle longueur ; de même le texte d'une fenêtre (LARGE_STRING) | la vérification | lu ; la correction essayée pour l'atome | corrigé (même PR) |
| Les écritures d'une voix arrêtée s'empilaient sans limite, jusqu'à 1 Mio chacune | l'audit | lu, test hôte | corrigé ([PR 346](https://github.com/pentest30/mini-nt-os/pull/346)) |
| Les lectures d'un pin de capture arrêté s'empilaient sans limite de nombre | l'audit | lu, test hôte | corrigé (même PR) |
| Un secteur de démarrage FAT32 annonce plus de clusters que la FAT n'a d'entrées : lecture hors de la FAT | l'audit | test hôte | corrigé ([PR 347](https://github.com/pentest30/mini-nt-os/pull/347)) |
| Une taille de FAT qui déborde sur 32 bits, ou qu'aucune mémoire ne tient | l'audit | test hôte | corrigé (même branche) |
| La chaîne d'un répertoire FAT revient sur elle-même : lue sans fin, jusqu'à épuiser la mémoire | la vérification | test hôte | corrigé (même branche) |
| Une valeur de ruche segmentée annonce jusqu'à 2 Gio, réservés avant de lire ses segments | l'audit | test hôte | corrigé (même branche) |
| Une ruche dont les mêmes cellules servent à plusieurs clés : 2^512 clés pour quelques kilo-octets | l'audit | test hôte | corrigé (même branche) |
| Un PE coupé dans son en-tête optionnel passe `Pe32::parse`, puis `optional_header` panique (disposition de clavier) | l'audit | test hôte | corrigé (même branche) |
| NtLockFile garde un nombre illimité de verrous partagés | l'audit | lu | **ouvert**, voir plus bas |

En plus des tests de chaque constat, des tests hôte abîment au hasard 10 000 volumes FAT32 et 20 000 ruches, puis les
lisent (et écrivent dans les volumes) : aucun n'arrête le noyau.

Dans ce qui a été relu, aucun constat ne laisse un programme lire ou écrire la mémoire du noyau. L'audit n'étant pas
fini, ce n'est pas une conclusion sur tout le noyau.

## Pistes non tranchées

- **La carte 3D** : les décalages des tampons de sommets, d'indices et de constantes vont à la carte sans être comparés à la
  taille du tampon (les champs `Plain` de `vmsvga::verifier`). La sûreté repose là sur les contrôles de VirtualBox, qui ne
  sont pas dans ce dépôt.
- **`hal::dma`** : `offset + bytes` peut déborder avant d'être comparé à la taille du bloc. Aucun appelant dont un
  attaquant choisirait le décalage n'a été trouvé.

## Ce qui reste ouvert

- **Aucun quota par processus.** Un programme peut encore épuiser la mémoire du noyau lentement, par beaucoup de petits
  objets : des verrous de fichier, des handles, des APC, des lectures de tubes en attente. NT compte ce que chaque
  processus prend (ses quotas de pool). Borner chaque file une à une ne suffira pas : il faut ces quotas.
- **Une très grande ruche, valide**, peut ne pas tenir en mémoire une fois son arbre construit : NtLoadKey refuse un
  fichier trop grand pour être lu, pas un arbre trop grand.
- **Agrandir un fichier de plusieurs gigaoctets** se fait d'une traite, sous le verrou du volume : ce processeur ne fait
  rien d'autre pendant ce temps.
