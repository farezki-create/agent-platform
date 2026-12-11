# Changements Terraform potentiellement destructifs

| Changement dans le diff | Effet probable au `plan` | Parade |
|---|---|---|
| Renommage d'un bloc `resource` | destroy + create | Bloc `moved { from = ... to = ... }` |
| Déplacement dans un module | destroy + create | `moved` vers `module.x.resource.y` |
| Attribut `ForceNew` modifié (nom, région, AZ, moteur de base…) | replace | Vérifier la doc du provider ; migration planifiée |
| `count` → `for_each`, ou changement de clés | destroy/create par instance | `moved` par instance |
| Suppression de `lifecycle { prevent_destroy = true }` | Destruction possible | Refuser sans validation humaine |
| `create_before_destroy` absent sur ressource référencée | Indisponibilité | Ajouter si compatible |
| Changement de backend / workspace | State orphelin ou écrasé | Migration de state encadrée par un humain |

Sans plan JSON fourni, ces risques sont rapportés en `POTENTIAL` avec la
ressource concernée ; un humain confirme avec `terraform plan`.
