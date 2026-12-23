# Les corrections de Mino dans les binaires de ReactOS

L'espace utilisateur est celui d'une version épinglée de ReactOS (ADR-002). Mino ne corrige un de ses binaires que si le
noyau ne peut pas rattraper le défaut, et toujours sur une copie
([ADR-032](../03-decisions.md#adr-032--espace-utilisateur--les-défauts-de-reactos-hors-de-portée-du-noyau-corrigés-sur-une-copie-des-binaires-épinglés)).
Le code est dans `xtask/src/reactos_fixes.rs`.

| Binaire | Fonction | Défaut | Signalé | Test |
|---|---|---|---|---|
| `user32.dll` 0.4.16 | EnumDisplayDevicesA | Écrit 256 octets après une structure de NT 4 | [CORE-12989](https://jira.reactos.org/browse/CORE-12989) (ticket de 2017, des effets semblables ; la cause reste à y ajouter) | `display-mode` |

## `user32` : EnumDisplayDevicesA ne lit pas `cb` (2026-12-23)

**Vu avec** *Ghost Recon* (GOG 1.4), installé sous VirtualBox. Le jeu écrit « Game running on primary display… » dans
son journal, puis meurt : une lecture en 0x214 par un pointeur nul (`0x45d662`), et une seconde faute dans le
répartiteur d'exceptions.

**La cause.** `DISPLAY_DEVICEA` a eu deux tailles : 168 octets jusqu'à NT 4 et Windows 98, puis 424 avec `DeviceID` et
`DeviceKey`. Le programme donne la sienne dans `cb`. EnumDisplayDevicesA de ReactOS
(`win32ss/user/user32/misc/display.c`, 0.4.16, et `master` le 2026-12-23) convertit les quatre textes sans lire `cb`.
Le jeu passe 168, avec sa structure au bout de ses variables locales. Dans le relevé de la pile :

- le `DeviceID` du moniteur est vide : son zéro final met à zéro l'octet bas de l'adresse de retour, `0x51533b` devient
  `0x515300`. Le jeu reprend au milieu d'une fonction, qui rend la main sans créer le moteur 3D ;
- le `DeviceKey` (« \Registry\Machine\… ») couvre les trames au-dessus ; son zéro final change un lien de la chaîne
  SEH, `0x13fefc` en `0x13fe00` : la seconde faute.

**Pourquoi pas dans le noyau.** `user32` appelle NtUserEnumDisplayDevices avec sa propre structure, complète.

**La correction**, celle de Wine, avant les deux dernières conversions :

```c
if (lpDisplayDevice->cb >= FIELD_OFFSET(DISPLAY_DEVICEA, DeviceKey))
    /* convertir DeviceID */
if (lpDisplayDevice->cb >= sizeof(DISPLAY_DEVICEA))
    /* convertir DeviceKey */
```

**Vérifié.** `tests/native/display1.c` remplit la structure de 0xCC, appelle avec 168, 296 et 424 octets, et compte ce
qui est écrit après `cb`. Avec la copie corrigée, le même jeu, sur le même disque installé, arrive à son menu principal
(VirtualBox, un processeur, 2026-12-23) ; `drvmgt.dll` de SafeDisc n'y est pas chargé et le service `secdrv` est absent.

## Ajouter une correction

1. Montrer le défaut dans le code de ReactOS et dans la documentation publique de la fonction, puis que le noyau ne
   peut pas le rattraper (ADR-032).
2. Le signaler à ReactOS (`jira.reactos.org` ; leur dépôt GitHub n'a pas de tickets). Leur `CONTRIBUTING.md` demande
   que tout texte écrit par une IA soit annoncé comme tel.
3. Une entrée de `FIXES` : le fichier et son SHA-256, les RVA remplacées, le code commenté.
4. Un scénario qui échoue sans elle, et une ligne dans la table ci-dessus.
