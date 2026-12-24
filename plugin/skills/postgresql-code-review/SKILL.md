---
name: postgresql-code-review
description: 'Revue PostgreSQL/Supabase : requêtes, index, N+1, transactions, verrous, contraintes, RLS, requêtes paramétrées, migrations sûres et réversibles. Use when SQL, migrations, ORM, repositories or schemas change; never runs migrations.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# postgresql-code-review

Revue PostgreSQL/Supabase : requêtes, index, N+1, transactions, verrous, contraintes, RLS, requêtes paramétrées, migrations sûres et réversibles. Use when SQL, migrations, ORM, repositories or schemas change; never runs migrations.

## Objectifs

- Garantir des requêtes correctes, performantes et paramétrées.
- Garantir des migrations sûres en production (verrous, réécriture, rétrocompatibilité, perte de données).
- Garantir l'intégrité (contraintes) et la sécurité d'accès (RLS, GRANT).

## Déclencheurs

- Fichiers `.sql`, `supabase/migrations/**`, ORM, `supabase.from()/.rpc()`, repositories/DAO.
- `/review-postgresql`, `/review-full`, agent `postgresql-code-review`.

## Prérequis

- Liste des fichiers DB du diff (`detect-impact.py`).
- Accès en lecture au schéma existant (migrations antérieures, `types.ts` générés).

## Instructions opérationnelles

1. Adapter au dépôt : `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/detect-stack.py" --markdown` (gestionnaire de paquets, commandes de lint/typecheck/tests, base de données, infrastructure, règles agentiques existantes).
2. Reconstitue l'état du schéma concerné à partir des migrations existantes (`repo-read.py search` sur le nom de table).
3. Migrations : vérifie l'ordre/horodatage, l'idempotence (`IF NOT EXISTS`), les verrous (`ALTER TABLE ... ADD COLUMN ... DEFAULT` volatil, `SET NOT NULL`, changement de type, `CREATE INDEX` sans `CONCURRENTLY` sur grosse table), la réécriture de table.
4. Rétrocompatibilité : schéma expand/contract — le code déjà déployé doit fonctionner avant et après la migration ; pas de `DROP`/`RENAME` de colonne encore lue.
5. Perte de données : `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` sans `WHERE`, cast réducteur, contrainte ajoutée sans nettoyage préalable → HIGH/CRITICAL selon le volume.
6. Réglages : une migration ne réécrit jamais une valeur existante choisie par un administrateur (elle peut seulement fournir une valeur par défaut aux nouvelles lignes).
7. Rollback / roll-forward : stratégie explicite (migration inverse, ou correctif en avant documenté).
8. RLS : `ENABLE ROW LEVEL SECURITY` sur toute nouvelle table exposée ; politiques par commande (`SELECT/INSERT/UPDATE/DELETE`) avec `USING` et `WITH CHECK` ; pas de `USING (true)` hors données publiques ; fonctions `SECURITY DEFINER` avec `search_path` fixé et contrôle d'appelant.
9. Requêtes : paramètres liés (`$1`, `%L/%I` dans `format()`), index utilisables (pas de fonction sur colonne indexée, `LIKE '%x'`), pagination bornée, `SELECT *` évité sur les chemins chauds.
10. N+1 : boucle côté client/Edge Function émettant une requête par élément → regrouper (`in()`, jointure, RPC).
11. Transactions : périmètre minimal, ordre d'acquisition des verrous constant (deadlocks), niveau d'isolation adapté, pas d'appel réseau dans une transaction.
12. Contraintes : clés étrangères avec `ON DELETE` explicite, `NOT NULL`, `CHECK`, unicité ; index sur les colonnes de clé étrangère.
13. Outils : lire les résultats de SQLFluff et Squawk dans `static-analysis.json`, sans les relancer ; lis les tests pgTAP (`supabase/tests`) sans les exécuter contre une base réelle.

## Checklist

- [ ] Requêtes paramétrées
- [ ] Index / plans d'exécution
- [ ] N+1
- [ ] Transactions et verrous
- [ ] Contraintes et intégrité référentielle
- [ ] RLS et GRANT
- [ ] SECURITY DEFINER + search_path
- [ ] Migration sans verrou bloquant prolongé
- [ ] Rétrocompatibilité expand/contract
- [ ] Pas de perte de données
- [ ] Stratégie de rollback / roll-forward
- [ ] Tests pgTAP ou de non-régression

## Outils autorisés

- Résultats de Squawk, et de SQLFluff si l'utilisateur a choisi `--trust-config`, dans `static-analysis.json` (lancés par l'agent principal, jamais par le relecteur) ; pgTAP en lecture.
- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs.

## Contraintes

- Jamais de connexion à une base (production ou autre), jamais `supabase db push/reset`, jamais `psql`.
- Jamais d'exécution de migration.
- Plans d'exécution raisonnés, pas mesurés ; le préciser dans `limitations`.

## Critères de validation

- Chaque migration du diff est explicitement évaluée (verrous, compatibilité, réversibilité).
- Les risques de perte de données sont signalés au minimum HIGH.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `postgresql-code-review`, préfixe `PG-`), catégories sql, database, migration, performance, security.

## Références techniques

- PostgreSQL — Explicit locking : https://www.postgresql.org/docs/current/explicit-locking.html
- PostgreSQL — CREATE INDEX CONCURRENTLY : https://www.postgresql.org/docs/current/sql-createindex.html
- Supabase — RLS performance : https://supabase.com/docs/guides/database/postgres/row-level-security
- Squawk rules : https://squawkhq.com/docs/rules
- SQLFluff : https://docs.sqlfluff.com/
- pgTAP : https://pgtap.org/
- Détail : `references/migration-safety.md`
