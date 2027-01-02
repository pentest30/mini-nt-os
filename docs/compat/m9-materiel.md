# La liste du matériel (M9)

Le Gestionnaire de périphériques de ReactOS (`devmgmt.exe`, dans Panneau de configuration → Système → Matériel, ou `devmgmt` dans
« Exécuter ») montre ce que la machine a. Sous Mino, il s'ouvrait sur une seule ligne sans nom : c'est ce que le mainteneur a
vu sur son Dell le 2027-01-01.

## D'où vient la liste

Lu comme spécification : `devmgr`, `setupapi` et `umpnpmgr` de ReactOS 0.4.16.

| Ce que montre la fenêtre | D'où elle le tire |
|---|---|
| Les périphériques | les instances sous `SYSTEM\CurrentControlSet\Enum` (SetupDiGetClassDevs, puis PNP_GetDeviceList du service PlugPlay) |
| Leur nom | `FriendlyName`, sinon `DeviceDesc` |
| Leur groupe | `ClassGUID`, qui mène à `Control\Class\{GUID}` : le nom du groupe est la valeur par défaut, son icône `Icon` |
| La marque jaune, le texte de la page | CM_Get_DevNode_Status : NtPlugPlayControl(PlugPlayControlDeviceStatus) |

La vue par type n'a donc pas besoin d'un arbre des périphériques dans le noyau : il manquait des instances, des classes et
l'état. Le noyau n'inscrivait que la carte son et la carte réseau ; la ruche épinglée, celle d'un live CD, n'a pas la clé des
classes « Net », « Processor » ou « Unknown ».

## Ce que fait Mino

- **Chaque pilote dit ce qu'il sert** (`ntoskrnl::pnp::add`) : les contrôleurs de disques, les disques et les lecteurs de CD sous le
  nom qu'ils donnent, la carte graphique de l'écran, le son, le réseau, les contrôleurs USB, les claviers et les souris.
- **Le reste vient du bus PCI** (`pnp::register`) : chaque carte que personne ne sert est parmi les « Other Devices », avec la
  marque jaune et « The drivers for this device are not installed (code 28) ». Son nom vient de son code de classe (« Network
  controller ») : Mino n'a pas de table des modèles et n'en invente pas. Ses identifiants (`PCI\VEN_10EC&DEV_B852…`) sont dans
  sa page « Details ».
- **Un pont ou un composant de la carte mère** marche sans pilote : il est parmi les « System devices ».
- **Ce qu'on branche en USB** entre dans la liste, et en sort quand on le débranche. Un périphérique sans pilote y est aussi, sous
  le genre que dit sa première interface (« USB camera »). Il faut rouvrir la fenêtre : Mino n'annonce pas encore les
  changements (NtGetPlugPlayEvent).
- **Les classes** viennent des `.inf` de ReactOS (`mkhive::setup::class`), lus à la construction du disque : leur nom, leur icône, et
  l'installateur que nomme `Installer32`. Rien n'en est copié dans le dépôt.

Toute instance porte `Class` : sans elle, `umpnpmgr` l'installerait par `newdev.dll` ([`m8-son.md`](m8-son.md)).

## Vérifié (2027-01-02)

- `device-list` (`tests/native/hwlist1.c`) : chaque périphérique d'une machine de QEMU a un groupe nommé, un nom et un état.
- La vraie fenêtre, à l'œil, dans QEMU : chaque groupe a son icône. Pas encore sur un vrai PC.
- Les tests hôte d'`io` (`devices`) et de `mkhive` (`setup`).

## Pas encore

- **« Devices by connection » et les ressources** demandent l'arbre (PlugPlayControlGetRelatedDevice) : il dépend de l'ADR-039.
- Activer, désactiver, désinstaller un périphérique ; chercher un pilote : Mino n'installe pas de pilote (ADR-008).
- Le nom du modèle d'une carte que Mino ne sert pas, et la description qu'un périphérique USB donne de lui-même.
- La barre d'outils de la fenêtre n'est pas peinte tant qu'aucun périphérique n'est choisi (tous ses boutons sont cachés) : le bureau se voit
  à travers. La cause n'est pas cherchée.
- La batterie, le TPM, les capteurs : ils sont dans les tables ACPI, que Mino ne lit pas pour cela.
