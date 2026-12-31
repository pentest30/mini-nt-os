# La carte 3D de la machine virtuelle (M8) — VMware SVGA II

Mino calcule toute sa 3D sur le processeur : wined3d, puis llvmpipe
([`m8-direct3d.md`](m8-direct3d.md)). Ce spike (2026-12-24) montre que Mino peut faire dessiner la carte graphique
virtuelle de VirtualBox, qui passe le travail à la carte de l'hôte : **elle efface une surface et y dessine un
triangle, relu et vérifié pixel par pixel**. Un programme le fait maintenant depuis le mode utilisateur, par
[`\Device\Svga0`](#le-fichier-de-périphérique), et l'ICD OpenGL aussi, par
[son pilote `svga`](#licd--svga-si-la-carte-dessine-llvmpipe-sinon). [Direct3D 9](#wined3d-par-la-carte) passe par lui,
et [*Ghost Recon* aussi](#ghost-recon-par-la-carte) : ses images sont justes, et plus rapides que par llvmpipe. La
décision est
l'[ADR-033](../03-decisions.md#adr-033--3d-accélérée--la-carte-svga-ii-de-la-machine-virtuelle-jointe-par-licd-par-un-fichier-de-périphérique-ses-commandes-vérifiées-par-le-noyau), acceptée le 2026-12-24 ;
[le plan de la suite](#la-suite-un-plan-chiffré) est en fin de page.

## La carte

La carte SVGA II de VMware a un protocole public. Trois machines virtuelles la présentent :

| Carte | PCI | 3D | Essayée |
|---|---|---|---|
| VirtualBox, contrôleur `vboxsvga` | 80EE:BEEF, qui est aussi le VGA de `bochs-dispi` | oui, avec `--accelerate3d on` | oui, 7.2.22 |
| VirtualBox, contrôleur `vmsvga` | 15AD:0405 | oui | non |
| QEMU, `-vga vmware` | 15AD:0405 | non | oui, 11.1.0 |

Ce qu'elles répondent au démarrage (lignes `[boot] SVGA`) :

| | VirtualBox, `vboxsvga`, 3D | QEMU |
|---|---|---|
| Version de l'interface | `0x90000002` | `0x90000002` |
| Mémoire vidéo, file de commandes | 128 Mio, 2 Mio | 16 Mio, 64 Kio |
| 2D | copie de rectangles, curseurs, *screen objects* | copie de rectangles, curseur |
| Barrières, tampons de commandes | oui | non |
| 3D | contextes DX, *shader model* 5, 8 cibles, textures de 16 384, objets de 1 Gio (1 Gio en tout) | aucune |

## Ce que le noyau fait

`drivers/video/vmsvga` trouve la carte sur le PCI, négocie sa version et lit ce qu'elle offre. Il sait poser sa file de
commandes et ses barrières (`fifo`), et lui soumettre des tampons de commandes (`command_buffer`).

- **Un démarrage ordinaire n'active pas la carte** : `ntoskrnl::svga::start` lit et journalise l'offre. Si la carte
  dessine en 3D, `register` inscrit `\Device\Svga0` ; elle s'allume au premier fichier ouvert. L'affichage reste à
  `bochs-dispi`, ou à `gopfb`.
- **Le noyau transporte des commandes, il n'en dessine pas** (ADR-006). Le triangle, ses shaders et les commandes DX
  sont du code de test, sous la feature `self-test` de la crate (`test-vmsvga` du noyau).

**L'origine.** Les constantes et les structures viennent des en-têtes de VMware, sous licence MIT, que Mesa 21.3.9
distribue ; quelques noms plus récents, de l'en-tête que distribue VirtualBox (« GPL-2.0 OR MIT », pris sous MIT). Le
module `vmware` porte l'origine et la licence. Les mots des commandes de test (`mesa_words.in`) sont ceux que donnent
les structures C de Mesa, comparés un à un. Le code de VirtualBox (GPL-3.0) a servi de spécification du comportement ;
rien n'en est copié.

## L'auto-test

Sept étapes, chacune relue. La mémoire à relire reçoit d'abord un motif : une relecture qui n'a pas eu lieu se voit.

1. La carte prend la file du pilote.
2. Elle copie un rectangle de son framebuffer.
3. Elle passe une barrière.
4. Elle traite un tampon de commandes.
5. Une surface prend son contenu de la mémoire du système, et l'y rend.
6. Elle efface une surface de 256×256 par un contexte DX.
7. Elle y dessine un triangle : chaque pixel est comparé à un calcul du processeur (8 192 dedans, 57 344 dehors, les
   couleurs à 0 près). L'affichage est ensuite rendu au VGA, et le triangle y est montré.

Le même noyau sans la commande de dessin (un NOP à sa place) échoue : « 8192 wrong pixels, the first at (127, 65) ».

**Où chaque chose se vérifie.**

| | Tests hôte (CI) | QEMU, scénario `vmsvga-2d` (CI) | VirtualBox (à la main) |
|---|---|---|---|
| Négociation, accès aux ports, file, tampons | oui, sur une fausse carte qui répond comme la vraie | la négociation et la file | oui |
| Mots des commandes et des shaders | oui | non | oui |
| Copie d'un rectangle | non | oui | oui |
| Barrières, tampons de commandes | oui, sur la fausse carte | non : la carte n'en a pas | oui |
| Effacement, triangle | la vérification des pixels | non | **oui, seulement là** |

`vga = vmware` dans un scénario donne `-vga vmware` à QEMU. `bochs-dispi` n'y trouve pas sa carte et l'affichage va à
`gopfb`, en 1280×800. La CI n'a pas VirtualBox : un défaut du chemin 3D ne s'y verra pas.

**Le refaire dans VirtualBox.** L'hôte doit avoir la 3D. Le verdict est sur COM1 (« [vmsvga] PASS »), dont le journal
demande un chemin complet.

```bash
cargo xtask image --features test-vmsvga --output target/svga.img
VBoxManage convertfromraw --format VDI target/svga.img svga.vdi
VBoxManage createvm --name Mino-SVGA --ostype Other_64 --register
VBoxManage modifyvm Mino-SVGA --memory 512 --firmware efi --graphicscontroller vboxsvga --accelerate3d on --vram 128 \
  --ioapic on --uart1 0x3F8 4 --uartmode1 file 'C:\mino\serial.log'
VBoxManage storagectl Mino-SVGA --name IDE --add ide --controller PIIX4
VBoxManage storageattach Mino-SVGA --storagectl IDE --port 0 --device 0 --type hdd --medium svga.vdi
VBoxManage startvm Mino-SVGA
```

## Ce que la carte de VirtualBox impose

- Ses deux ports n'acceptent que des accès de 32 bits. Elle garde le registre choisi, et la moitié haute de l'adresse
  d'un tampon : une soumission peut se faire en un seul accès au lieu de quatre (`Registers::submit`).
- L'activer (`ENABLE`) met à zéro les 512 premiers Kio de la mémoire vidéo ; la désactiver les remet et rend
  l'écran au VGA.
- Elle ne traite rien tant qu'elle n'est pas activée, avec une file valide annoncée (`CONFIG_DONE`).
- La copie de rectangle ne fait rien, sans erreur, tant que largeur, hauteur et profondeur n'ont pas été écrites :
  l'écran 0 n'existe pas avant. C'est le seul défaut que l'auto-test ait trouvé dans le pilote.
- **Les commandes sur les objets en mémoire de l'invité échouent en silence.** Celles des contextes DX rendent une
  erreur et sa place dans le tampon. D'où l'étape 5, avant tout dessin.
- La première table d'objets donnée doit se dire vide (`validSizeInBytes` à 0).
- **Elle verrouille la taille de ligne qu'elle trouve en s'allumant** (`PITCHLOCK`), tant que la file n'est pas posée, et
  la garde dans les modes suivants. Il faut lui redonner cette taille avant la largeur (`Card::show`). Sinon la fenêtre
  de VirtualBox lit l'écran de travers, alors qu'une capture (`screenshotpng`) reste juste : elle prend celle du VGA
  ([le jeu brouillé](ghost-recon.md#la-fenêtre-brouillée-puis-noire-le-2026-12-26-corrigé)). `VBoxManage debugvm MACHINE
  info vmsvga` la donne (« Pitch lock », « Scanline »), et `VBox.log` à chaque changement (`cbLine`).
- **Une fois sa file posée, elle ne surveille plus la mémoire de l'écran**, sauf si on le lui demande (`TRACES`, après
  `CONFIG_DONE`). win32k y dessine toujours, sans dire où à la carte : la fenêtre restait noire. La seconde fois qu'elle
  s'allume, elle surveille d'elle-même ; un essai qui l'allume deux fois ne voit rien. Le même `debugvm` le dit
  (« Traces »).
- Un MOB peut nommer des pages dispersées, par une table de pages de un ou deux niveaux (`PTDEPTH64_1`,
  `PTDEPTH64_2`) ; une fois détruit, la carte n'y écrit plus. Une surface définie par `DEFINE_GB_SURFACE_V2` se relit
  juste. Essayées de même, V3 et V4 ont rendu une image fausse ; la cause n'est pas cherchée.
- Une commande inconnue, ou plus longue que le tampon, rend une erreur ; les tampons suivants passent quand même.
- Une surface se relit par lignes serrées, sans remplissage. Un contexte garde 32 tampons en attente au plus.

## Ce que coûte la carte

Mesuré le 2026-12-24 par l'auto-test (`Bench::measure`), sur l'hôte de développement (Core i7-1355U, sur secteur),
VirtualBox 7.2.22 à travers Hyper-V, un processeur. Trois runs, chaque mesure prise 100 fois par run. En
microsecondes : la médiane de chaque run, puis le plus court et le plus long des trois runs.

| | Run 1 | Run 2 | Run 3 | Extrêmes |
|---|---|---|---|---|
| Lire un registre (1 accès) | 75 | 28 | 74 | 22 à 1 716 |
| Barrière par la file (1 accès) | 98 | 99 | 99 | 30 à 808 |
| Soumettre 1 commande en 4 accès, jusqu'à son état | 321 | 325 | 327 | 95 à 3 042 |
| Soumettre 1 commande en 1 accès, jusqu'à son état | 52 | 101 | 83 | 29 à 846 |
| Soumettre 1 000 commandes vides en 1 accès | 84 | 86 | 111 | 33 à 834 |
| 1 dessin en 800×600 | 103 | 107 | 86 | 31 à 846 |
| 1 dessin en 800×600, pixels relus | 1 189 | 1 025 | 982 | 747 à 11 429 |
| 400 dessins avec leurs états, pixels relus | 5 306 | 2 808 | 2 648 | 1 982 à 7 624 |

- **Un accès à un port coûte de 30 à 100 µs**, le prix d'un arrêt du processeur virtuel à travers Hyper-V. Tout le
  reste d'une soumission est petit devant : 1 000 commandes ne coûtent guère plus qu'une.
- **Un accès au lieu de quatre** divise la soumission par 3 à 6, dans chaque run.
- **Relire une image de 800×600 coûte environ 1 ms**, dessin compris.
- **Un dessin de plus, avec ses états, coûte de 4 à 10 µs** (la différence des deux dernières lignes, sur 399).
- **Les extrêmes sont ceux de l'hôte.** Deux runs d'avant, qui ne donnaient que des moyennes, ont vu l'accès à 97 puis
  à 7 µs. Les 7 µs ne se sont pas reproduits : une seule mesure ne prouve rien ici.

À 20 images par seconde, une image a 50 ms. Dix soumissions et une relecture en prennent 2 environ : **le transport
n'est pas ce qui limitera**.

## Le vérificateur

`vmsvga::verifier` juge les commandes qu'un processus compose et donne par
[`\Device\Svga0`](#le-fichier-de-périphérique).

- **Ce qui entre et ce qui sort.** `verify` prend la copie que le noyau a faite des commandes, la contrôle, y met les
  numéros de la carte à la place des handles du fichier, et rend un `Verified`. Rien d'autre ne construit ce type, et
  la file de la carte n'accepte d'un processus que lui (`Card::execute`).
- **Une liste fermée de 68 commandes** : celles que `svga` émet pour Direct3D 10 (*shader model* 4.0). Une commande
  absente refuse le tampon entier. Les tables d'objets, les MOB, la création des surfaces et des contextes restent au
  noyau. *Shader model* 4.1 et 5, les commandes d'avant DX et les surfaces multi-échantillons sont refusés aussi :
  d'après le code de `svga`, il ne manque que deux commandes à
  [l'ICD](#licd--svga-si-la-carte-dessine-llvmpipe-sinon), qui s'en passe.
- **Chaque mot est déclaré** : un handle, une place dans une table du contexte, un nombre borné, un nombre que la
  fonction de contrôle de la commande juge, ou un nombre qui ne mène à aucune mémoire de l'invité.
- **Ce qui mène à la mémoire de l'invité.** Un tampon lié à une surface contient toute la surface (`shape` calcule sa
  taille, format par format). Le code d'un shader et le résultat d'une requête tiennent dans le leur. Une image et une
  boîte tiennent dans leur surface.
- **Tout ou rien** : un tampon refusé ne change rien à ce que le noyau suit.
- **Un tampon reste en vie** tant qu'une surface, un shader ou une requête y a son contenu, même rendu par le processus
  (`objects`). Les vues et les liaisons d'un contexte ne sont pas suivies : les numéros de la carte restent à un
  fichier jusqu'à sa fermeture, et une vue oubliée ne mène donc qu'à ses propres objets.

**Les tests** (`verifier/tests.rs`, en CI) tirent leurs tampons hostiles de la liste elle-même. Pour chaque commande :
un mot de moins, un de plus, une liste trop longue, un en-tête faux ; à la place de chaque handle, un handle fermé,
jamais donné, d'un autre type, ou un numéro de la carte ; à chaque place, une place hors de sa table. S'y ajoutent les numéros de 0 à 4 999 absents de la liste, un autre fichier aux mêmes handles,
et 100 000 tampons changés au hasard, dont tout ce qui passe ne nomme que des objets du fichier. Les tailles des
structures et la place de leurs numéros sont comparées à celles que donnent les en-têtes de Mesa 21.3.9 compilés en C.
Trente fautes introduites une à une dans le vérificateur font échouer les tests, sauf une, sans effet : un second
contrôle la couvre.

## Le fichier de périphérique

`\Device\Svga0` s'ouvre par NtCreateFile et répond à NtDeviceIoControlFile. Il n'existe que si la carte dessine : sous
QEMU, l'ouverture rend `STATUS_OBJECT_NAME_NOT_FOUND`, et l'ICD prend llvmpipe. L'interface est celle de Mino
(`abi::svga`) ; elle demande ce que demande `vmwgfx_drm.h`, sans en prendre les numéros ni les structures.

| Demande | Ce qu'elle fait |
|---|---|
| `GET_PARAMETER`, `GET_CAPABILITIES` | la version, les limites, ce que la carte offre ; ce que le vérificateur refuse y est à 0 |
| `CREATE_CONTEXT`, `DESTROY_CONTEXT` | un contexte DX, avec sa mémoire et ses onze tables, que le processus ne voit pas |
| `CREATE_BUFFER`, `DESTROY_BUFFER` | un tampon : une section de Mm, dont le processus reçoit un handle et qu'il projette |
| `CREATE_SURFACE`, `DESTROY_SURFACE` | une surface, et la taille du tampon qu'elle demande |
| `EXECUTE` | des commandes, copiées une fois, vérifiées dans la copie, puis mises en file ; rend leur barrière |
| `WAIT_FENCE`, `QUERY_FENCE` | attendre une barrière, avec un délai ; savoir où en est la carte |

- **Des handles propres au fichier.** Un handle ne vaut rien dans un autre fichier, même du même processus. Les numéros
  de la carte ne sortent pas du noyau.
- **Une seule file** (`vmsvga::card`) porte les commandes des processus et celles du noyau, dans l'ordre. Rendre un
  tampon est une commande de plus : ses pages ne reviennent à Mm qu'une fois passée la barrière de cette commande, donc
  après toutes celles qui le nomment.
- **La fermeture rend tout**, et la mort d'un processus ferme ses fichiers. Ses commandes que la carte n'a pas encore
  reçues ne partent pas.
- **Une attente ne tourne pas.** La demande reste en attente ; un thread du noyau (`ntoskrnl::svga::serve`) regarde la
  carte toutes les millisecondes tant qu'elle travaille, et dort sinon. Une barrière peut donc se voir passée une
  milliseconde trop tard : les interruptions de la carte ne servent pas encore.
- **Un fichier ne prend pas toute la carte** : 32 exécutions d'avance (la suivante attend, la soixante-cinquième est
  refusée), 32 contextes, 256 attentes, et la moitié des numéros de tampons et de surfaces. Pour tous les fichiers
  ensemble : 64 fichiers, et la moitié de la mémoire du système. Deux fichiers peuvent donc encore, à eux deux, prendre
  tous les numéros ou toute cette mémoire.
- **Des commandes que la carte refuse** malgré le vérificateur condamnent leur fichier, pas les autres. Une commande du
  noyau qui échoue condamne la carte jusqu'au redémarrage, et la mémoire qu'elle peut connaître est gardée.
- **La carte n'est allumée que pour ses fichiers**, jusqu'à deux secondes après le dernier. Le début du framebuffer,
  qu'elle perd en s'allumant et en s'éteignant, est gardé puis remis. Un changement de mode de l'écran la suit.

**Un thread tué dans un service.** La première version perdait 256 pages, un tampon, à deux morts sur trois : Ps
terminait un thread par un APC noyau, qui pouvait tomber au milieu d'un service, et ce que tenait sa pile noyau n'était
jamais rendu. Des régions critiques autour de l'ouverture d'un fichier et du contrôle d'un périphérique l'évitaient
ici. La cause est corrigée depuis pour tous les services
([ADR-034](../03-decisions.md#adr-034--la-fin-dun-thread-est-livrée-à-son-retour-en-mode-utilisateur--un-service-en-cours-rend-toujours-la-main),
proposée) : la fin attend le retour en mode utilisateur, une attente interrompue annule sa demande, et ces régions sont
retirées. Il en reste une, dans `io::request::Deferred`, contre la suspension, qui tombe encore au milieu d'un service :
un thread suspendu avant d'avoir fini les demandes des autres les laisserait attendre. Le scénario `thread-kill` le
vérifie sous QEMU pour les fichiers, les tubes et les autres services. Pour `\Device\Svga0`, que QEMU n'a pas,
`SVGA1.EXE` a été rejoué dans VirtualBox sans ces régions (un run, un processeur) : 1 769 pages de sections après le
premier des treize processus tués, 1 769 après le dernier.

**Les tests.**

- *En CI*, 32 tests (`device/tests.rs`) contre une fausse carte (`fake.rs`), qui lit les pages qu'on lui nomme et crie
  si Mm les a déjà reprises. L'un fait vivre trois programmes au hasard, 400 pas sous 40 graines, avec une carte en
  retard. Un autre change les commandes du processus juste après la copie. Soixante-six fautes introduites une à une
  dans `card`, `device` et `mob` font échouer les tests, sauf trois : deux sans effet, et une échéance plus longue de
  100 ns. Le scénario `svga-device` vérifie que QEMU n'a pas le périphérique.
- *À la main*, dans VirtualBox : `SVGA1.EXE` (`tests/native/svga1.c`) dessine le triangle, le compare pixel par pixel
  (8 192 dedans, 57 344 dehors, à 0 près), fait sept demandes hostiles, change le mode de l'écran, puis tue treize fois
  un processus qui dessine. **Le 2026-12-24, VirtualBox 7.2.22, un et quatre processeurs : PASS.** Chaque ligne
  « `[svga] the card is off` » après une mort donne le même nombre de pages, 1 769 de sections et 66 de tampons. Le
  programme ne le vérifie pas : c'est à lire dans le journal. Le témoin, avant l'ADR-034 : le même noyau sans la région
  critique du contrôle de périphérique finissait à 3 858 pages de sections, 2 089 perdues en treize morts, et le
  programme disait quand même PASS.

Une image de 256×256 dessinée, attendue et relue prend 1,9 ms en moyenne à un processeur (un run), 3,0 à 3,8 à
quatre (trois runs), sur 200 images par run.

```bash
cargo xtask image --initial-command SVGA1.EXE --output target/svga1.img
```

puis [la machine de l'auto-test](#lauto-test), avec cette image. Le journal série finit par « `[svga1] PASS` ».

**Les limites, dont l'ICD tient compte.**

- Les tables d'un contexte ont une taille fixe (8 192 vues de textures et shaders, 2 048 cibles) : elles ne grandissent
  pas à la demande.
- Pas de *screen target*, de surface à plusieurs échantillons, ni de surface définie par V3 ou V4.
- Un tampon rendu compte dans la mémoire permise jusqu'à ce que la carte en ait fini. Un programme réutilise les siens,
  ou attend une barrière quand la création rend `STATUS_NO_MEMORY`.
- Ce que contient une surface neuve vient de l'hôte ; qu'il la mette à zéro n'est pas vérifié.
- Après une commande refusée, VirtualBox continue avec les tampons suivants. Une carte de VMware arrêterait le contexte
  de la file, que le pilote ne sait pas relancer.

## L'ICD : `svga` si la carte dessine, llvmpipe sinon

`mesaicd.dll` a maintenant deux pilotes de Mesa 21.3.9 (étape 3 du [plan](#la-suite-un-plan-chiffré)). Au premier
contexte ou format de pixels demandé, il ouvre `\Device\Svga0`. S'il y arrive, `svga` dessine par la carte ; sinon,
llvmpipe dessine sur le processeur, comme avant. Rien ne change donc sous QEMU ni sur un PC sans cette carte.

| Variable d'environnement | Effet |
|---|---|
| `GALLIUM_DRIVER=llvmpipe`, ou `LIBGL_ALWAYS_SOFTWARE=1` | llvmpipe, même si la carte est là : pour comparer |
| `MINO_SVGA_WAIT=1` | chaque exécution est attendue avant la suivante : pour trouver laquelle bloque ou se trompe |

`GL_RENDERER` dit lequel dessine : « SVGA3D; … » ou « llvmpipe (LLVM 11.1.0, 128 bits) ». Les lignes « `mesaicd:` » du
port série viennent de la couche système : un périphérique qui ne s'ouvre pas, une demande refusée (les vingt premières),
la carte perdue. Le noyau écrit à côté quelle commande il a refusée, et pourquoi (« `vmsvga: commands of file` »).

**Ce qui vient de Mesa, et ce qui est de Mino.**

- `svga` et huit fichiers de sa couche système (`winsys/svga/drm` : tampons, surfaces, requêtes, shaders, lots de
  commandes) servent tels que VMware les a écrits, sous MIT, à dix-sept modifications près (`icd::svga::PATCHES`).
- Les fichiers qui parlaient à Linux sont remplacés par ceux de Mino (`xtask/icd-src/svga-winsys/`, un millier de
  lignes de C) : les demandes de `\Device\Svga0` (`mino_device.c`), les barrières (`mino_fence.c`), l'image vers la
  fenêtre (`mino_present.c`), l'ouverture (`mino_screen.c`). `icd-build` les copie dans l'arbre de Mesa.
- **La licence** : `icd-build` tire des fichiers de VMware leurs lignes de copyright et leur texte, et en fait
  `SVGA.TXT`, le quatrième avis de `WINDOWS\LICENCES`. Celui de Mesa ne nomme pas VMware.
- **Le tampon** de `mesaicd.dll` nomme aussi ces modifications et ces fichiers. L'ICD d'avant ne va donc plus sur le
  disque : les scénarios `requires = icd` sont sautés jusqu'au prochain `cargo xtask icd-build`.
- `icd::svga::check` refuse une DLL à qui manque un des deux pilotes.

**Le noyau n'a pas changé.** Des commandes que `svga` peut émettre pour Direct3D 10, deux ne sont pas dans la liste du
[vérificateur](#le-vérificateur), et Mesa s'en passe :

- `INVALIDATE_GB_IMAGE` dit à la carte que l'ancien contenu d'un tampon ne sert plus. Ce n'est qu'une indication : elle
  n'est plus donnée.
- `SURFACE_COPY`, d'avant Direct3D 10, copie entre deux surfaces. `PRED_COPY_REGION` le fait à sa place, ou un dessin
  quand elle ne peut pas.

**Comment la couche système tient compte des [limites du fichier](#le-fichier-de-périphérique).**

- Un lot de commandes fait au plus 65 472 octets, ce qu'une exécution accepte.
- Mesa garde ses tampons et les réutilise (ses gestionnaires `pb_cache` et `pb_slab`). Quand le noyau n'a plus de
  mémoire ou de numéros à donner, la couche attend la dernière barrière, puis redemande : une fois pour un objet, une
  seconde au moins pour un lot de commandes, qu'elle ne peut pas abandonner. Une surface de 2 Mio
  et plus prend sa mémoire sans passer par ces gestionnaires : si elle manque, la couche leur fait d'abord rendre celle
  des surfaces effacées. Sans cela, un programme qui effaçait toutes ses textures pour en charger d'autres n'en obtenait
  plus une seule.
- Trop d'exécutions d'avance (`STATUS_DEVICE_BUSY`) : elle redemande chaque milliseconde.
- Une surface est liée à sa mémoire par une exécution à part, avant tout lot qui s'en sert, comme le fait le pilote de
  Linux.
- Ce qu'elle annonce à `svga` est ce que le vérificateur laisse passer : *shader model* 4.0, pas de surface à
  plusieurs échantillons, pas de `SURFACE_DMA`.
- Aucune surface n'est « partagée ». Sur Linux, l'image d'une fenêtre l'est avec le serveur d'affichage, et le code de
  VMware prend alors sa mémoire dans une réserve sans barrière : la lire n'attend pas la carte. Le premier essai le
  montrait : 399 `glReadPixels` sur 400 rendaient l'image d'avant, ou un morceau de la nouvelle ; aucun depuis.
- Un lot refusé perd la carte : `svga` ne le redonne jamais, et compte ensuite sur des shaders et des surfaces que la
  carte n'a pas. Sous Linux, le programme s'arrête là. Ici, le port série le dit (« `the card is lost` ») et plus rien
  n'est dessiné.
- Une carte perdue passe toutes ses barrières : le programme continue sans image, il ne se fige pas.

**L'image va à l'écran par la relecture**, comme l'ADR-033 le veut pour commencer : la surface revient dans son tampon
(`READBACK_GB_IMAGE`), puis StretchDIBits la peint.

**Vérifié.** `GL1.EXE` (`tests/native/gl1.c`) ouvre une fenêtre, dit quel pilote dessine, puis :

1. dessine un triangle et compare chaque pixel relu à un calcul du processeur (8 192 dedans, à 2 près) ; le même
   contrôle, sur le fond seul, doit échouer ;
2. le montre et relit six points de la fenêtre ;
3. dessine soixante images de couleurs différentes, chacune relue aussitôt puis vue dans la fenêtre : une image lue ou
   montrée avant d'être finie se voit ;
4. refait dix de ces images dans une fenêtre de 880×660 : au-delà de 2 Mio, le code de VMware prend la mémoire d'une
   image par un autre chemin, qu'aucune fenêtre plus petite n'emprunte ;
5. remplit la mémoire de la carte de textures de 8 Mio, les dessine toutes dans une image, la relit, les efface toutes
   et recommence deux fois : la mémoire doit revenir, à trois textures près ;
6. recommence tout dans un second processus, avec `GALLIUM_DRIVER=llvmpipe` (et deux petites textures par tour).

**Le 2026-12-25, VirtualBox 7.2.22 : PASS** par `svga` puis par llvmpipe, un run à quatre processeurs et un à un seul,
avec l'ICD qu'`icd-build` a construit d'une traite. La mémoire (248 Mio, dans une machine de 512) tient 29 textures au
premier tour et 26 au dernier ; quatre tours, dans un essai à part, n'en perdent pas plus : ce n'est pas une fuite. Que
les trois autres soient des surfaces gardées par Mesa se déduit de son code (un cache de 16 Mio et la dernière texture
dessinée), ce n'est pas mesuré. Sous QEMU, `opengl-triangle` et `d3d9-triangle` passent par llvmpipe avec la même DLL,
sur AMD et Intel.

**Pas de gain de vitesse ici** : cent images de 256×256 prennent 554 ms par la carte et 664 par llvmpipe à quatre
processeurs, 314 et 244 à un seul (un run chacun). Une si petite image coûte surtout sa relecture. L'étape 4 mesurera
une vraie scène.

**Une carte perdue** n'a été essayée que simulée, par un ICD modifié pour l'essai : deux contextes partagent une
texture, et chaque lot est refusé à partir du soixantième. Le programme se figeait ; il va au bout depuis. Aucun test
du dépôt ne le rejoue.

**Corrigé à la lecture, sans essai** : un manque d'événements ne perd plus la carte ; une attente bornée compte le temps
passé à redemander ; les réserves de tampons ne sont plus détruites deux fois quand leur création échoue ; les événements
sont fermés avec l'écran. **Vu, pas corrigé**, dans les fichiers de Mesa : `vmw_mob_pools_init` détruit deux fois une
réserve si l'une de ses petites allocations échoue, et `wgl.c` ne rend pas la couche logicielle (quelques octets) quand
`svga` est choisi.

**Direct3D 9 aussi, au premier essai** : la sonde de `d3d9-triangle` (`D3D1.EXE`), lancée de la même façon, dessine son
triangle par la carte, que wined3d reconnaît (« VMware SVGA 3D »), en deux runs sur deux. La suite est dans
[« wined3d par la carte »](#wined3d-par-la-carte).

| Où | Quel pilote | Comment |
|---|---|---|
| VirtualBox, à la main | `svga`, puis llvmpipe | la commande ci-dessous, et [la machine de l'auto-test](#lauto-test) |
| QEMU, sur un PC qui a l'ICD | llvmpipe | scénario `opengl-triangle` (sauté sans l'ICD) |
| La CI, qui n'a pas l'ICD | le rendu d'`opengl32` | scénario `opengl-software` : lu, et vu dans la fenêtre |

```bash
cargo xtask image --icd --initial-command GL1.EXE --output target/gl1.img
```

**La CI ne vérifie donc ni `svga` ni llvmpipe** : elle n'a pas l'ICD, que `icd-build` met plus d'une heure à
construire. Elle vérifie que le programme se compile et se lance, le contenu des modifications et des avis, et que la
fenêtre montre le triangle du rendu d'`opengl32`, dont le `SwapBuffers` passe par SetDIBitsToDevice
([étape 50 de `m6-fenetres.md`](m6-fenetres.md#étape-50--setdibitstodevice-le-swapbuffers-du-rendu-logiciel-dopengl32-setdibits)).

## wined3d par la carte

**Direct3D 9 dessine par la carte, et y gagne nettement dans une machine à un processeur** (étape 4 du
[plan](#la-suite-un-plan-chiffré), le 2026-12-25, VirtualBox 7.2.22, trois runs de chaque pilote) :

- **2,7 fois plus d'images par seconde** dans la scène de `d3d9-fps` : 49 à 54, contre 18 à 19 par llvmpipe ;
- **2,5 à 6 fois plus** dans une scène faite comme un jeu : 18 à 20, contre 3,4 à 7,2 ;
- **les arrêts de compilation disparaissent presque** : la plus longue trame de cette scène prend 70 à 84 ms, contre
  769 à 899.

**Une réserve, trouvée à l'étape 5.** Ces runs démarraient la machine par `VBoxManage startvm`, et le débit de llvmpipe
dépend beaucoup de la façon de la démarrer ([dans le jeu](#le-débit-dans-le-jeu)). Démarrée directement et tenue sur les
cœurs rapides de l'hôte, une machine identique lui a donné 47,7 images par seconde dans la scène de `d3d9-fps` (un seul
run), et non 18 ou 19. La carte n'a pas été mesurée ainsi avec ces deux sondes : les gains ci-dessus ne valent que pour
`startvm`.

**À plusieurs processeurs, la comparaison n'avait pas de sens telle quelle** : l'horloge de VirtualBox s'y arrêtait tant
qu'un programme occupait le dernier processeur ([le défaut](vbox.md#contourné--lhorloge-virtuelle-sarrête-quand-un-thread-occupe-le-dernier-processeur-hyper-v)),
et la carte, qui attend plus qu'elle ne calcule, en souffrait le plus. Mino retire maintenant ce processeur, dans
VirtualBox seulement. La machine du mainteneur a un processeur.

**Le rendu est juste.** `D3D1.EXE` et `D3D2.EXE` passent par la carte, que wined3d nomme « VMware SVGA 3D ». Le noyau
n'a refusé aucune commande. L'image de la scène de jeu est celle de llvmpipe : sur 480 000 pixels, 476 755 sont à 2
près et un seul s'écarte de plus de 32. **Aucun défaut n'était à corriger**, ni dans le noyau, ni dans l'ICD ; seule la
borne de 500 tours de `D3D2.EXE` était fausse pour la carte (elle suppose que le thread qui attend prend le processeur
de celui qui dessine).

### Le débit

`D3D2.EXE` : 800×600, 2 400 triangles, une texture. Les trois runs, dans l'ordre :

| Pilote | Scène, images par seconde | Scène, ms | Sa plus longue trame, ms | Sans Present, ms | Vide, ms | StretchDIBits seul, ms |
|---|---|---|---|---|---|---|
| carte | 49,3 / 50,6 / 54,4 | 20,3 / 19,8 / 18,4 | 40 / 39 / 34 | 2,4 / 2,5 / 2,5 | 12,9 / 12,9 / 11,5 | 6,2 / 6,6 / 6,1 |
| llvmpipe | 18,9 / 18,2 / 18,3 | 53,0 / 54,9 / 54,5 | 70 / 68 / 66 | 36,2 / 38,3 / 39,2 | 17,8 / 18,2 / 17,7 | 6,1 / 6,4 / 5,5 |

« Sans Present » dessine sans montrer. « Vide » montre sans dessiner. La carte dessine donc la scène en 2,5 ms ; le
reste de ses 20 ms sert à montrer l'image.

**La méthode.** Un démarrage neuf par mesure, les pilotes en alternance, le PC sur secteur, le même noyau
(`eeb2f579`), le même ICD et la même machine virtuelle (`Mino-ICDSVGA`, 512 Mio). Un petit programme pose
`GALLIUM_DRIVER=llvmpipe`, ou rien, avant de lancer la sonde. Trois runs du dernier tour sont à part (b, plus bas).
Au repos, le PC occupait déjà 11 à 22 % de ses processeurs, surtout par son antivirus ; aucune autre machine virtuelle
ni aucune compilation ne tournait.

### Les arrêts : ce que coûte un shader ou un état jamais vu

*Ghost Recon* s'arrête 400 ms et plus quand LLVM compile les shaders de llvmpipe. `D3D3.EXE` (`tests/native/d3d3.c`)
mesure ce coût seul : douze *pixel shaders* neufs, puis douze réglages neufs des étages de texture, puis douze réglages
de mélange et de profondeur. Chacun est dessiné et montré, deux fois. Les moyennes en millisecondes, et entre
parenthèses le plus long :

| Pilote | Shader neuf | Réglage de textures neuf | Mélange neuf | Déjà vus (moyenne) |
|---|---|---|---|---|
| carte | 41 (49) / 38 (55) / 40 (46) | 28 (41) / 30 (43) / 29 (48) | 16 (22) / 19 (31) / 17 (29) | 17 / 16 / 17 |
| llvmpipe | 202 (218) / 194 (227) / 62 (125) | 402 (471) / 400 (424) / 240 (422) | 128 (246) / 123 (208) / 45 (112) | 20 / 20 / 11 |

La sonde passe ensuite à une scène faite comme un jeu : 340 dessins, 28 880 triangles, deux textures, du brouillard et 40
rectangles transparents, pendant huit secondes.

| Pilote | Images par seconde | Une trame, ms | La première, ms | La plus longue ensuite, ms | Le device créé en, ms |
|---|---|---|---|---|---|
| carte | 20,1 / 19,7 / 17,9 | 50 / 51 / 56 | 126 / 101 / 135 | 70 / 70 / 84 | 2 047 / 1 837 / 2 195 |
| llvmpipe | 3,4 / 3,6 / 7,2 | 294 / 276 / 138 | 1 800 / 1 703 / 1 707 | 899 / 812 / 769 | 4 592 / 4 575 / 4 307 |

- **Un shader neuf coûte 20 ms de plus qu'un dessin déjà vu par la carte**, et 170 à 180 par llvmpipe dans ses deux
  premiers runs ; un réglage de textures neuf, 12 à 16 contre 380 ; un mélange neuf, 1 à 2 contre 105.
- **Le troisième run de llvmpipe dessine deux fois plus vite que les deux autres.** La cause n'est
  pas établie. Même ce run reste 2,5 fois plus lent que la carte.

### À quatre processeurs

| Machine | Carte | llvmpipe |
|---|---|---|
| 4 processeurs, scène de `D3D2.EXE` | deux runs sur trois pas finis en 110 s ; le troisième a une trame de 53 **secondes** | 17,6 / 18,4 / 23,1 images par seconde |
| 4 processeurs, scène de jeu | aucun run fini ; un shader neuf a pris 69 secondes | 1,6 / 1,9 / 1,7 |
| 4, la sonde tenue hors du dernier, `D3D2.EXE` | 38,2 / 40,3 / 53,2 | 18,4 / 19,6 / 15,3 (b) |
| 4, la sonde tenue hors du dernier, scène de jeu | 11,1 / 11,6 / 9,3 (b) | 1,8 / 1,8 / 1,3 (b) |

(b) : le PC a été débranché à 13 h 22, pendant le premier de ces trois runs et avant les deux autres. Ils ne comptent pas
comme des runs sur secteur : il en reste deux pour ces cases, et non trois. Tous les autres, dont ceux à un processeur,
étaient finis avant.

- **La première ligne mesure le défaut de VirtualBox**, pas la carte. Les deux dernières comparent les pilotes : la carte
  y gagne de 2 à 6 fois sur secteur, comme à un processeur.
- **Aucun pilote ne gagne nettement à avoir quatre processeurs**, et la scène de jeu y va deux fois moins vite. Un
  StretchDIBits de 800×600 y prend le plus souvent 13 à 20 ms, contre 6 à un seul. Pourquoi n'a pas été cherché.
- **Deux runs ont été refaits sans être expliqués**, par llvmpipe hors du dernier processeur : l'un s'est arrêté dans le
  firmware de VirtualBox, avant Mino, l'autre à la création du device.

### Où va le temps

Dans la scène de `D3D2.EXE`, montrer l'image prend 17 des 20 ms : 6 pour StretchDIBits, 9 pour attendre que la carte
ait rendu la surface (relevé avec un noyau instrumenté) ; les 2 ou 3 autres ne sont pas attribuées.

Dans la scène de jeu, une sonde à part a joué la même scène avec et sans Present, dans le même démarrage, deux fois de
suite, à un processeur. Le PC était sur batterie, donc plus lent que dans les tableaux : seules les parts comptent.

| Par trame, ms | Carte | llvmpipe |
|---|---|---|
| Avec Present | 67 / 67 | 285 / 289 |
| Sans Present | 52 / 52 | 261 / 276 |
| **Montrer l'image** (la différence) | **15 (23 %)** | 13 à 24 |
| Les appels Direct3D du programme | 15 | 110 |
| Le thread de wined3d, le pilote et la carte | 37 | 151 à 160 |

- **L'exécution des dessins, hors de Mino, semble prendre le plus** : VirtualBox les traduit et les donne à la carte de
  l'hôte. Avec un noyau instrumenté, la même scène sans Present fait trois soumissions par trame. Le noyau en vérifie et
  en donne une en 1,4 à 1,8 ms, soit 5 ms par trame. Il voit un lot fini 34 à 37 ms après son départ : presque toute
  l'attente. C'est une borne haute de ce que prend VirtualBox, au plus un dixième de milliseconde par dessin.
- **Une fin de lot peut être vue en retard**, et ce retard est compris dans ces 34 à 37 ms. Le thread qui la guette chaque
  milliseconde ne passe que toutes les 4,5 ms, parce que VirtualBox livre l'interruption d'horloge 2,9 ms en retard en
  moyenne. L'attente du SwapBuffers en dépend.
- **Un relevé des adresses du processeur n'a pas aidé** : il s'arrête de préférence là où la machine virtuelle rend la
  main à VirtualBox, et met 13 % du temps de llvmpipe dans l'armement du minuteur.

### La recommandation

**Continuer, par l'étape 5, et par *Ghost Recon*.** La condition d'arrêt du plan (« si `d3d9-fps` ne gagne pas »)
n'est pas remplie, et la carte retire justement ce qui gêne dans ce jeu : les arrêts. Trois précisions :

1. **L'étape 6 (montrer sans relire) après, si le jeu le demande.** Elle ferait gagner au plus 15 ms sur 67 dans une scène
   de jeu, un quart. Elle ne vaut beaucoup que pour des images très simples.
2. **Dans une machine à un processeur** : quatre n'apportent rien à ces scènes, même le défaut de VirtualBox contourné.
3. **Ce que ces chiffres ne promettent pas** : le même gain au jeu. *Ghost Recon* passe par Direct3D 8 et calcule
   beaucoup. Et si le coût de VirtualBox suit le nombre de dessins, ce qui n'est pas mesuré, mille par trame prendraient
   jusqu'à une centaine de millisecondes.

## *Ghost Recon* par la carte

***Ghost Recon* se joue par la carte, sans rien changer à Mino** (étape 5 du [plan](#la-suite-un-plan-chiffré), le
2026-12-25, VirtualBox 7.2.22, un processeur, la mission rapide MP06 en 640×480) :

- **les images sont justes**, le noyau n'a refusé aucune commande, et dix minutes de marche et de tir finissent par une
  sortie propre du jeu ;
- **la carte est plus rapide dans tous les essais**, mais de combien dépend de la façon de démarrer la machine : 1,3 fois
  quand elle est tenue sur les cœurs rapides de l'hôte, 3 à 5 fois par `VBoxManage startvm` ;
- **l'image la plus longue est plus courte par la carte** : 51 ms contre 108 à 128 dans le premier cas, 63 à 92 contre 560
  à 988 dans le second.

### Le débit dans le jeu

Chaque essai démarre la machine à neuf, va jusqu'à la mission et tourne la vue pendant 60 s.

| La machine démarrée par | Carte, images par seconde | llvmpipe | L'image la plus longue, carte | llvmpipe |
|---|---|---|---|---|
| `VBoxHeadless`, tenue sur les cœurs rapides (processeurs logiques 0 à 3) | 45,3 / 44,2 / 43,4 | 36,4 / 32,5 / 36,5 | 51 / 51 / 51 ms | 111 / 128 / 108 ms |
| `VBoxHeadless`, tenue sur les cœurs lents (4 à 11) | 29,1 / 33,0 | 17,1 / 15,3 | 116 / 128 ms | 235 / 217 ms |
| `VBoxManage startvm`, tous les cœurs permis | 31,5 / 29,1 / 29,2 | 6,0 / 9,8 / 7,0 | 74 / 63 / 92 ms | 632 / 560 / 988 ms |

Les 60 s commencent 5 s après l'arrivée dans la mission. La plus longue pause d'avant, au chargement :

| | Carte | llvmpipe |
|---|---|---|
| Cœurs rapides | 0,5 à 0,6 s | 1,3 à 1,5 s |
| Cœurs lents | 1,2 à 1,6 s | 2,8 à 2,9 s |
| `startvm` | 2,9 à 3,4 s | 4,7 à 6,0 s |

**Pourquoi `startvm` est si lent par llvmpipe n'est pas établi.** La première et la dernière ligne diffèrent par deux
choses : les cœurs permis et la façon de démarrer la machine. Les cœurs seuls n'expliquent pas l'écart : tenu sur les
cœurs lents, llvmpipe va encore deux fois plus vite que par `startvm`. L'essai qui sépare les deux, démarrer
`VBoxHeadless` sans choisir les cœurs, reste à faire. Les essais plus anciens du jeu, sans fenêtre, passaient tous par `startvm`.

**Ce que compte la mesure.** Un noyau d'essai, qui n'est pas dans le dépôt, note dans le StretchDIBits qui montre
chaque image le temps écoulé depuis la précédente. Les anciennes mesures de [`ghost-recon.md`](ghost-recon.md)
photographiaient l'écran et ne voyaient pas plus de 18,5 images par seconde : elles ne se comparent pas à celles-ci.

**Les conditions.** Le PC sur secteur, les autres programmes à 12 % au plus, les pilotes en alternance, le même disque et
le même ICD ; seule la variable `GALLIUM_DRIVER` change. Les réglages du jeu (`OPTIONS.XML`) sont les mêmes avec les deux
pilotes, et le journal du jeu nomme à chaque essai celui qui dessine. La fenêtre de la machine n'est pas affichée.

### Dix minutes de jeu

Un essai à part, par la carte, démarré par `startvm` : 602 secondes à marcher, tourner et tirer, puis Alt+F4.

- 27,8 images par seconde, de 24 à 30 par tranche de 5 s, sans ralentir avec le temps. L'image la plus longue prend
  199 ms.
- Aucun STOP, aucune commande refusée. Le jeu finit avec le code 0, puis la carte s'éteint.

### Où va le temps dans le jeu

Un second noyau d'essai compte les demandes faites à la carte et le temps de chaque thread, pour un seul essai de chaque
pilote, démarré par `startvm` :

| Par image | Carte |
|---|---|
| Durée | 36,1 ms |
| Dessins | 82 |
| Soumissions, et le temps du noyau à les vérifier et les donner | 3,0 ; 5,8 ms |
| Attentes de la carte | 1,4 ; 12,3 ms |
| StretchDIBits | 0,5 ms |

- **Dans cet essai, le processeur limite, pas la carte.** Pendant qu'un thread attend la carte, un autre calcule : le
  processeur virtuel ne se repose jamais. Deux threads le prennent, 52 % et 36 %, sans doute celui de wined3d et celui du
  jeu (le relevé ne les nomme pas). C'est le deuxième risque du [plan](#la-suite-un-plan-chiffré). Le jeu passe d'ailleurs
  de 30 à 44 images par seconde quand seule change la façon de démarrer la machine.
- **Par llvmpipe, un seul thread prend 91 % du processeur** : celui qui dessine.

### Ce qu'il faut en retenir

1. **Jouer par la carte**, dans une machine à un processeur ([comment](ghost-recon.md#le-jeu-par-la-carte-3d-le-2026-12-25)).
2. **Démarrer la machine directement, tenue sur les cœurs rapides** : la carte y fait 43 à 45 images par seconde au lieu
   de 29 à 32, llvmpipe 33 à 37 au lieu de 6 à 10.
3. **L'étape 6 (montrer sans relire) ne semble pas demandée**, d'après le seul essai compté : le StretchDIBits d'une
   image prend 0,5 ms, et pendant que la relecture attend la carte, un autre thread calcule.
4. **Pas mesuré** : la campagne, une autre résolution que 640×480, la machine dans sa fenêtre, comme on y joue, et Quake,
   le second jeu de l'étape.

## Les petits dessins, et deux corrections du pilote

**Un jeu qui dessine par très petits morceaux affichait une image par seconde par la carte** (vu le 2026-12-31, VirtualBox 7.2.22,
un processeur). La démo d'un jeu de course de 2005, installée par le mainteneur sur son PC, restait plus d'une minute sur chacun de
ses premiers écrans de texte. Ni le jeu ni le noyau n'étaient en cause : le pilote `svga` de Mesa, réglé pour VMware et pour des
images rapides, a deux habitudes qui coûtent cher dans VirtualBox. Elles sont corrigées dans `icd::svga::PATCHES`.

Le jeu écrit ses textes lettre par lettre, par `DrawPrimitiveUP` : 1 700 à 2 200 rectangles par image, de 128 à 192 octets chacun.
Direct3D 9 les range dans un tampon à lui, deux fois plus grand que le plus grand de ces dessins, 192 octets ici : il le jette donc
à presque chaque dessin (`D3DLOCK_DISCARD`), et wined3d le renvoie alors en entier.

### Une mise à jour partielle attend la carte de l'hôte

- Mesa arrondit la taille d'un tampon à la puissance de deux, 256 octets, mais ne met à jour que la part du programme, 192.
- **VirtualBox met à jour une surface entière sans attendre, et une partie d'une surface seulement après que la carte de l'hôte a fini
  tout ce qui précède.** Chaque petit dessin vidait donc la file de la carte.
- **La correction** (`svga_resource_buffer_upload.c`) : quand tout ce que le programme a du tampon est à renvoyer, le reste de
  l'arrondi part aussi, jusqu'à 256 Kio.

Un noyau d'essai, qui n'est pas dans le dépôt, a élargi lui-même les mises à jour dix secondes sur vingt, dans la même partie
(wined3d sans son second thread, `csmt = 0`) :

| Mises à jour | Dessins en 10 s | Images en 10 s | Temps de la carte par dessin |
|---|---|---|---|
| telles que Mesa les donne | 21 000 à 23 000 | 9 à 12 | 423 µs |
| élargies à toute la surface | 100 000 à 105 000 | 45 à 77 | 41 µs |

### Des tampons rendus trop tôt

- Un tampon jeté en demande un autre, que la carte ne lit pas encore. Mesa garde ceux qui se libèrent pour les redonner, mais les
  rend au noyau au bout de **0,1 seconde** sans usage.
- Quand une image dure plus que cela, ils partent avant de resservir. Le noyau en refait autant, chacun avec deux ordres à la
  carte et une projection de mémoire, ce qui ralentit encore l'image : le jeu restait au fond de ce cercle. Dans le même écran de texte :
  7 400 ordres du noyau en 10 s, 4,4 s de travail pour la carte. Sur l'écran d'accueil, à 24 images par seconde et autant de dessins
  par seconde, il n'y en a que 9.
- **La correction** (`vmw_screen_pools.c`) : 2 secondes au lieu de 0,1. La réserve garde sa borne de 64 Mio.

### Ce que ça donne

`D3D3.EXE` mesure maintenant ces dessins : 400 carrés par image, chacun écrit puis dessiné, la couleur de chacun vérifiée. Le
2026-12-31, un processeur, la machine démarrée directement et tenue sur les cœurs rapides de l'hôte (0 à 3), un run de chaque
pilote, en microsecondes par dessin :

| 400 petits dessins par image | Ancien pilote | Corrigé |
|---|---|---|
| `DrawPrimitiveUP` | 470 | 107 |
| le même, après 0,3 s de pause entre deux images | 594 | 92 |
| un tampon de 96 Kio jeté à chaque dessin (128 pour la carte) | 780 | 200 |
| un tampon de 64 Kio jeté à chaque dessin | 126 | 138 |
| un tampon de 64 Kio rempli au fur et à mesure (`D3DLOCK_NOOVERWRITE`) | 62 | 69 |
| un tampon de 1 Mio jeté à chaque dessin | 881 | 779 |

- Les trois premières lignes montrent les deux défauts. Les trois autres, que Mesa donnait déjà en entier ou que la carte n'attend
  pas, n'ont pas changé, au bruit d'un run près.
- **La sonde échoue par la carte** si `DrawPrimitiveUP` prend plus de 400 µs, avec ou sans pause. L'ancien pilote n'est jamais
  descendu sous 469. Le nouveau a donné 202 et 258 (avec la pause) dans une machine démarrée par `VBoxManage startvm`, et 323 au
  plus, sur un hôte qui compilait.
- **Elle ne sépare pas les deux défauts** : le premier suffit à faire échouer l'ancien pilote, et la ligne de la pause garde la
  correction du second sans qu'un run l'ait vue échouer sans elle. Ce qui montre le second est le jeu, dans les écrans de texte : avec
  les mises à jour élargies par le noyau d'essai et l'ancienne réserve, 7 200 à 9 200 ordres du noyau en 10 s (machine démarrée par
  `VBoxManage startvm`) ; avec les deux corrections, 0 à 25 (sur les cœurs rapides).
- Un gros tampon jeté à chaque dessin reste cher, et ces corrections n'y changent rien.

Le jeu, au même endroit avec chaque pilote, sur la même machine et le même noyau (celui de mesure), un run chacun, réglages par
défaut :

| | Ancien pilote | Corrigé |
|---|---|---|
| Écrans de texte, images par seconde | 1 | 4 à 7 |
| Du lancement au film, qui vient après eux, sans rien toucher | encore sur ces écrans à 165 s | moins de 50 s |
| Menu principal, images par seconde | 12 | 23 à 25 |
| La course, images par seconde | 4 à 7 | 15 à 18 |
| 34 s au volant, au chrono du jeu | 13 s : au ralenti | 32 s |
| Mises à jour partielles par image, dans la course | 170 à 260 | 8 à 10 |

- Les mises à jour partielles qui restent n'ont pas été regardées une à une.
- **Le reste ne bouge pas** : `GL1.EXE` par la carte (le triangle juste au pixel près) ; *Ghost Recon* 1.4, de son menu à une mission
  d'entraînement, images justes ; `opengl-triangle`, `d3d9-triangle` et `d3d9-draws` par llvmpipe, sous WHPX.
- **Ce qui limite ensuite n'est pas corrigé ici.** wined3d dessine depuis un second thread (`csmt`), qui n'a pas de processeur à lui
  sur une machine qui n'en a qu'un : sans lui, la même course va à 21 à 23 images par seconde, et les écrans de texte à 9 à 12.

## Pourquoi trois modes seulement

Dans VirtualBox, le démarrage dit « VirtualBox VBoxVGA (Bochs DISPI), 3 MiB, 3 modes », alors que la carte a 128 Mio.
Cela n'a pas de rapport avec la 3D. `bochs-dispi` demande la taille de la mémoire au registre DISPI 0xA, qui est celui
de QEMU. Chez VirtualBox, ce registre a un autre sens et rend 0. Le pilote ne garde alors que la mémoire du mode du
firmware (1024×768 à 32 bits, 3 Mio), donc trois modes. VirtualBox donne la vraie taille par une lecture de 32 bits du
port 0x1CF. La correction ne fait pas partie de ce spike.

## La suite, un plan chiffré

Les étapes 1 à 4 sont faites ([le fichier](#le-fichier-de-périphérique), [le vérificateur](#le-vérificateur),
[l'ICD](#licd--svga-si-la-carte-dessine-llvmpipe-sinon), [wined3d](#wined3d-par-la-carte)). De l'étape 5, les jeux,
[*Ghost Recon*](#ghost-recon-par-la-carte) est fait ; Quake reste à essayer. Les tailles sont des estimations, avec leur
base. L'ADR-033, acceptée le 2026-12-24, en fixe l'interface.

| Étape | Ce qu'elle livre | Taille estimée | Base | Vérifié par |
|---|---|---|---|---|
| 1. Le fichier de périphérique | `\Device\Svga0` : contextes, tampons (des sections de Mm), surfaces, barrières, attente sans tourner, fin d'un processus | 1 500 à 2 500 lignes de Rust, tests compris | `kernel/ks` et ce qui le sert font 1 600 lignes | un programme de `tests/native/` dessine le triangle, puis est tué au milieu (VirtualBox) |
| 2. Le vérificateur | chaque tampon copié, ses commandes et ses numéros contrôlés | 1 500 à 2 000 lignes | Linux : 4 739 lignes pour 177 commandes ; `svga` en émet 77 au plus | tests hôte avec des tampons hostiles (CI) |
| 3. La couche système et l'ICD | `winsys/svga/drm` porté sur ces demandes, `svga` ajouté à `icd-build`, llvmpipe gardé en repli | 1 000 à 1 500 lignes de C, sur 8 721 reprises | VirtualBox en reprend neuf fichiers tels quels, et en écrit trois | `icd::check` ; un programme OpenGL dessine le triangle (VirtualBox) |
| 4. wined3d | `d3d9-triangle` et `d3d9-fps` sur la carte | inconnue : des défauts à trouver | `d3d9-triangle` a demandé plusieurs étapes avec llvmpipe | les deux sondes, dans VirtualBox |
| 5. Les jeux | *Ghost Recon*, puis Quake, avec et sans la carte | inconnue | | la mission du mainteneur ; la démo de Quake jusqu'au bout |
| 6. La présentation directe | la carte copie vers l'écran, sans relecture | 500 à 1 000 lignes | | à faire seulement si la mesure le demande |

Les étapes 1 et 2 allaient ensemble : un fichier de périphérique sans vérificateur ouvrirait la mémoire physique à tout
programme. Elles font près de 5 000 lignes de Rust, tests et fausse carte compris, pour 3 000 à 4 500 estimées. L'étape 3
fait un millier de lignes de C et 400 de Rust, sur huit fichiers de VMware pris tels quels à trois endroits près.
L'étape 4 n'a demandé aucune correction de Mino, seulement ses sondes.

**Ce que Quake y gagnerait, une estimation et pas une mesure.** À un processeur, une image des 120 premières secondes
de la démo prend 150 ms, dont 105 de code compilé par llvmpipe
([la mesure](m8-smp.md#étape-9--quake-avec-les-threads-gui-libres), sous QEMU avec WHPX). Sans ces 105 ms, il en
reste 45, auxquels s'ajoutent les soumissions et la relecture : une vingtaine d'images par seconde au mieux. Cela suppose
que `svga` ne coûte pas plus au processeur que le reste de llvmpipe, et que VirtualBox va aussi vite que QEMU. Ni l'un
ni l'autre n'est mesuré.

***Ghost Recon*** affiche de 7 à 19 images par seconde dans VirtualBox, avec des arrêts de 400 ms et plus que LLVM
prend pour compiler les shaders de llvmpipe ([la mesure](ghost-recon.md#la-première-mission-finie-la-souris-corrigée-le-2026-12-23)).
`svga` ne les compile pas pour le processeur : il les traduit, et l'hôte les compile. Ces arrêts-là devaient donc
disparaître : par la carte, [aucune image ne dépasse 200 ms](#dix-minutes-de-jeu) en dix minutes de mission. Ceux de
llvmpipe disparaissent aussi quand la machine est tenue sur les cœurs rapides.

**Les risques, du plus lourd au plus léger.**

1. **La sécurité.** La carte lit la mémoire physique qu'on lui nomme. Un oubli du vérificateur donne tout le système à
   un programme. C'est la part à relire avec le plus de soin.
2. **Le processeur, et non la carte, qui limite.** wined3d attend son thread à chaque Lock et Unlock, et *Ghost Recon*
   calcule beaucoup. La carte n'y change rien. L'étape 4 devait le dire tôt : si `d3d9-fps` ne gagnait pas, s'arrêter
   là. [Il gagne](#le-débit). Dans *Ghost Recon*, c'est bien [le processeur qui limitait](#où-va-le-temps-dans-le-jeu) dans l'essai compté, et la
   carte gagne quand même.
3. **Les erreurs silencieuses.** Une commande fausse sur un objet ne rend rien. Garder la relecture de l'auto-test, et
   un mode de l'ICD qui attend chaque soumission.
4. **La CI aveugle.** Le rendu ne se vérifie que sur un PC avec VirtualBox. Un défaut entré par une autre PR s'y verra
   tard.
5. **wined3d et les versions d'OpenGL.** `svga` n'annonce pas les mêmes extensions que llvmpipe : wined3d prendra
   d'autres chemins, jamais essayés sous Mino.
6. **Mesa 21.3.9.** L'arbre de VirtualBox a la version 24.0.2 de `svga` (2026-12-24). Celle que Mino épingle est plus
   ancienne ; en changer relève de l'ADR-027.
7. **Le critère du M10** se mesure sous QEMU, dont la carte `vmware` n'a pas de 3D : cette voie ne le coche pas tel
   qu'il est écrit. QEMU a une autre carte 3D (`virtio-vga-gl`, virgl), pas essayée.
