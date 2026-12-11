# Sécurité des migrations PostgreSQL

| Opération | Risque | Alternative sûre |
|---|---|---|
| `CREATE INDEX` sur une table volumineuse | Verrou bloquant les écritures pendant toute la construction | `CREATE INDEX CONCURRENTLY` (hors transaction) |
| `ALTER TABLE ... ADD COLUMN ... DEFAULT <volatile>` | Réécriture complète de la table | Ajouter la colonne sans défaut volatil, remplir par lots |
| `ALTER COLUMN ... SET NOT NULL` | Parcours complet sous `ACCESS EXCLUSIVE` | `ADD CONSTRAINT ... CHECK (col IS NOT NULL) NOT VALID`, puis `VALIDATE CONSTRAINT` |
| `ALTER COLUMN ... TYPE` | Réécriture + incompatibilité avec le code déployé | Nouvelle colonne, double écriture, bascule, suppression ultérieure |
| `ADD FOREIGN KEY` | Validation bloquante | `NOT VALID` puis `VALIDATE CONSTRAINT` |
| `DROP COLUMN` / `RENAME COLUMN` | Code déployé encore dépendant → erreurs | Expand/contract : retirer d'abord l'usage dans le code |
| `DROP TABLE` / `TRUNCATE` | Perte de données irréversible | Renommer/archiver, sauvegarde vérifiée, validation humaine |
| `UPDATE` / `DELETE` massif | Verrous longs, WAL important, perte | Par lots, `WHERE` explicite, sauvegarde |
| Modification d'une valeur de réglage existante | Écrase un choix d'administrateur | Valeur par défaut pour les nouvelles lignes uniquement |
| Nouvelle table sans RLS | Exposition via l'API PostgREST | `ENABLE ROW LEVEL SECURITY` + politiques dans la même migration |
| `SECURITY DEFINER` sans `search_path` | Détournement de fonction | `SET search_path = ''` (ou schéma explicite) + contrôle de l'appelant |

## Rollback / roll-forward

Chaque migration indique soit sa migration inverse, soit pourquoi un correctif
en avant est préférable (données déjà transformées), avec la procédure.
