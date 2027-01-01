# La mémoire que voit un programme

## GlobalMemoryStatusEx (2027-01-01)

La [comparaison avec ReactOS](mino-vs-reactos.md) a montré que GlobalMemoryStatusEx échouait avec l'erreur 24
(ERROR_BAD_LENGTH). Un programme qui demande combien il y a de mémoire n'avait pas de réponse.

**La cause.** `kernel32` demande quatre choses : SystemBasicInformation et SystemPerformanceInformation
(NtQuerySystemInformation), puis ProcessQuotaLimits et ProcessVmCounters (NtQueryInformationProcess). Mino attendait 28 octets
pour ProcessQuotaLimits, alors que QUOTA_LIMITS en a 32 : son dernier champ, de 64 bits, est aligné sur 8. ProcessVmCounters
n'existait pas, et les compteurs du commit valaient zéro.

| Partie | Ce que fait Mino |
|---|---|
| `mm::commit` | le commit du système : les pages commitées de la mémoire privée de chaque processus et celles des sections du fichier d'échange, puis les pages que tient le noyau, d'après `mm::pfn` ; la pointe |
| `mm::commit::SpaceUsage` | la mémoire de chaque processus, tenue sous le verrou de sa VAD : taille virtuelle, commit, pages présentes, leurs pointes, fautes de page |
| ProcessQuotaLimits | QUOTA_LIMITS (32 octets) ou QUOTA_LIMITS_EX (56) : le jeu de travail par défaut, de 50 à 345 pages, et aucune autre limite |
| ProcessVmCounters | VM_COUNTERS (44 octets) ou VM_COUNTERS_EX (48) |
| SystemPerformanceInformation | `CommittedPages`, `CommitLimit`, `PeakCommitment` |

Les tailles et les limites sont celles de Windows 11, relevées par un programme de test.

**Ce qui est vrai.** La mémoire physique libre vient de `mm::pfn`, et la mémoire totale de la carte que donne le
chargeur : elle compte aussi ce que tiennent le noyau et le disque RAM, ce qui n'était pas le cas. La mémoire au-dessus de
4 Gio n'y est pas, parce que Mino ne s'en sert pas encore (scénario `high-memory`). La taille virtuelle et le commit d'un
processus suivent chaque réservation, commit, décommit et libération.

**Ce qui est approché** :

- la limite du commit est la mémoire physique, parce que Mino n'a pas de fichier d'échange. Elle n'est pas appliquée : si le
  commit la dépasse, la limite rendue le suit, et le commit libre tombe à 0 ;
- une page d'image qu'un programme peut modifier ne compte qu'une fois copiée ; NT la compte dès la projection ;
- la pointe du système se relève à chaque commit et à chaque lecture, pas à chaque page que prend le noyau ;
- les pages présentes d'un processus ne comptent pas `KUSER_SHARED_DATA`, et aucune limite du jeu de travail n'est appliquée ;
- les quotas de pool par processus valent 0, et les compteurs d'E/S (ProcessIoCounters) aussi.

Test : le scénario `memory-status` (`tests/native/memstat1.c`) lit ces valeurs, puis réserve, commite, touche et libère de la
mémoire et vérifie ce qui change ; les tests hôte de `mm` (`commit`, `vad`, `section`).
