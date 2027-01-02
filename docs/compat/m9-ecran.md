# M9 — l'écran d'un vrai PC

Sur un vrai PC, l'affichage passe par `gopfb` : le framebuffer que l'UEFI laisse au noyau. Les machines virtuelles du projet
prennent `bochs-dispi`, dont la mémoire vidéo est celle de l'hôte : rien n'y montrait ce que coûte la mémoire d'une vraie carte.

## Ce qui a amené ce travail

Le 2027-01-02, sur le Dell du mainteneur (Inspiron 15 3530), une vidéo lue dans Firefox 52 s'affichait, puis tout le bureau
s'est figé. La même vidéo va jusqu'au bout dans QEMU, avec la même image.

**La cause n'est pas établie** : ce démarrage n'a laissé aucune trace. Le code montrait seulement une différence entre les deux
machines : `gopfb` faisait dessiner GDI directement dans le framebuffer, sous un verrou à DISPATCH_LEVEL, par des pages sans cache.
Chaque pixel y traversait le bus un par un, et GDI **relisait** l'écran à chaque défilement, à chaque mélange et sous le pointeur.
Une vidéo repeint l'écran entier plusieurs fois par seconde.

## Ce que Mino fait maintenant

| Où | Quoi |
|---|---|
| `drivers/video/gopfb` | GDI dessine dans une image de l'écran en mémoire. Ce qu'il y change part aussitôt vers la carte, ligne par ligne ; rien ne relit la carte |
| `win32k::gdi::dib::Touched` | les colonnes changées de chaque ligne, que le moteur DIB note à chaque écriture (`Bitmap::noting`) |
| `mm::io_space::map_screen` | le framebuffer est projeté une seconde fois, ses écritures groupées (*write-combining*) |
| `hal::pat` | l'entrée 1 de la PAT de chaque processeur, celle de PWT seul, devient *write-combining* |
| `hal::fb::move_to` | la console de démarrage et l'écran STOP écrivent par cette projection aussi |

`[boot] the screen: written together at 0x…, N KiB` dit que la projection est faite ; `gopfb: 1920x1080 written in N us`, le temps
que prend un écran entier. C'est le chiffre à lire sur le Dell.

## Vérifié

- `gop-screen` (nouveau, AMD et Intel) : le programme du scénario `gui` sur une carte que seul `gopfb` sait servir, les mêmes pixels
  au même endroit.
- `vmsvga-2d`, `boot-splash` : inchangés.
- Tests hôte : les colonnes notées pour chaque opération du moteur DIB, la PAT, les drapeaux des pages.

**Ce que QEMU ne montre pas** : la mémoire de son framebuffer est celle de l'hôte, aussi rapide par une projection que par l'autre.
Le gain, et le lien avec le blocage, ne se verront que sur le Dell, avec le journal du noyau.

## Pas encore

- Un écran plus petit que l'image, ou tourné.
- Un changement de résolution : `gopfb` garde celle du micrologiciel.
- La copie par la carte graphique elle-même, qui demande un pilote de cette carte.
