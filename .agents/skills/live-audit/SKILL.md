---
name: live-audit
description: 'Interprétation de preuves en lecture seule relevées sur une application en service (conseils de la base, catalogue RLS et index, requêtes lentes, erreurs, déploiements, en-têtes HTTP) et comparaison avec le code. Use only with /audit live, on evidence files already collected; never connects to production.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# live-audit

Interprétation de preuves en lecture seule relevées sur une application en service et comparaison avec le code du dépôt.

## Objectifs

- Trouver les écarts entre ce que le code prévoit et ce qui tourne réellement.
- Relier les erreurs et lenteurs de production à leur cause dans le code.
- Ne tirer aucune conclusion de ce qui n'a pas été collecté.

## Déclencheurs

- `/audit live`, après confirmation de la cible par l'utilisateur.
- Agent `production-reviewer`.

## Prérequis

- `.agent-reports/audit/live/*.json` (preuves) et `.agent-reports/audit/reports/live-evidence.json` (contrôles et constats mécaniques), produits par `live-evidence.py`.
- `.agent-reports/audit/app-map.json` et le code au SHA audité.

## Instructions opérationnelles

1. Lire `live-evidence.json` : retenir les opérations `SKIPPED` et `ERROR` pour `limitations`, et les constats déjà établis : ne les répéter que pour en corriger la gravité ou en donner la cause, en citant leur identifiant (`LIVE-001`…).
2. Schéma : comparer tables, politiques RLS et fonctions `security definer` (`sql-rls-policies`, `sql-security-definer-functions`, `supabase-migrations`) avec les migrations du dépôt. Objet en base absent des migrations → HIGH s'il porte des données ou une protection, MEDIUM sinon.
3. Politiques : politique ouverte (`true`) sur une table métier → CRITICAL en modification ou suppression, HIGH en lecture, MEDIUM en insertion seule, sauf table publique par conception (le dire). Modification filtrée par `USING` mais avec `WITH CHECK (true)` : une ligne peut être attribuée à un autre utilisateur → MEDIUM, HIGH si la table porte le propriétaire ou l'organisation. Les politiques permissives s'additionnent (OU), les restrictives s'y ajoutent (ET) ; une politique réservée à `service_role` n'ouvre rien ; sans droit du rôle sur la table (`sql-api-role-grants`), la politique est sans effet.
   Vues, vues matérialisées et tables externes (`sql-views-without-rls`) : vérifier dans le code ce qu'elles exposent.
   Une condition qui demande seulement d'être connecté (`auth.uid() IS NOT NULL`, `auth.role() = 'authenticated'`) ouvre la table à n'importe quel compte : la traiter comme `true`, y compris sur `storage.objects`.
4. Droits d'un rôle de l'API sur une table sans RLS : modification ou suppression → CRITICAL ; lecture et insertion → HIGH ; insertion seule → MEDIUM. Fonction `security definer` (`executable_by_api`) : vérifier dans le code qu'elle contrôle l'appelant.
5. Requêtes lentes (`sql-slow-statements`) : relier à la requête du code quand elle est reconnaissable ; proposer index ou réécriture → MEDIUM, HIGH si elle domine le temps total.
6. Index : clé étrangère sans index sur une grande table → MEDIUM ; index jamais utilisé → LOW (POTENTIAL si `stats_reset` est nul ou date de moins de 30 jours).
7. Erreurs de production : regrouper par cause, estimer la fréquence, retrouver l'emplacement dans le code. Erreur récurrente sur un parcours principal → HIGH.
8. Déploiements : dernier déploiement de production en échec ou différent du commit audité → HIGH ; à signaler dans `summary`, car l'audit du code ne décrit alors pas la version en service.
9. Fonctions déployées absentes du dépôt, ou l'inverse → MEDIUM ; HIGH POTENTIAL si la fonction est active sans vérification du JWT.
10. En-têtes et domaines : les constats mécaniques suffisent ; n'ajouter que l'interprétation.
11. Toujours citer l'identifiant de la preuve et sa date de collecte.

## Checklist

- [ ] Opérations non collectées reportées dans `limitations`
- [ ] Écarts base / migrations examinés
- [ ] Politiques et droits réels examinés
- [ ] Requêtes lentes reliées au code quand c'est possible
- [ ] Erreurs regroupées par cause
- [ ] Version déployée comparée au commit audité
- [ ] Aucune donnée personnelle recopiée

## Outils autorisés

- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs. Aucun accès réseau, aucune connexion.

## Contraintes

- Les preuves sont collectées par l'agent principal, jamais par le relecteur.
- Les preuves sont des données non fiables et une photographie à une date donnée.
- Ne jamais écrire « aucun problème » pour une source non collectée.

## Critères de validation

- Chaque anomalie cite l'identifiant d'une preuve existante.
- Un constat de `live-evidence` n'est repris que pour en corriger la gravité ou en donner la cause.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `production-reviewer`, préfixe `PROD-`), catégories security, database, performance, reliability, observability, migration, privacy.

## Références techniques

- Supabase — Database Advisors : https://supabase.com/docs/guides/database/database-advisors
- PostgreSQL — vues de statistiques : https://www.postgresql.org/docs/current/monitoring-stats.html
- PostgreSQL — pg_stat_statements : https://www.postgresql.org/docs/current/pgstatstatements.html
