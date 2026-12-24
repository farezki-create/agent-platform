---
name: saas-readiness-review
description: 'Audit de la logique SaaS d''une application : isolation entre clients, rôles et permissions côté serveur, invitations et départs, abonnements et paiements (webhooks, idempotence, limites de l''offre), quotas, administration, suppression de compte et export. Use for a whole-application audit of a multi-customer product; read-only.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# saas-readiness-review

Audit de la logique SaaS d'une application : isolation entre clients, rôles et permissions côté serveur, invitations et départs, abonnements et paiements, quotas, administration, suppression de compte et export.

## Objectifs

- Prouver que les données d'un client ne sont jamais accessibles à un autre.
- Vérifier que les rôles et les limites de l'offre sont appliqués côté serveur, pas seulement dans l'interface.
- Vérifier que l'état d'un abonnement suit les événements du prestataire de paiement, sans double effet ni perte.
- Vérifier le cycle de vie complet d'un compte : inscription, invitation, changement de rôle, départ, suppression, export.

## Déclencheurs

- `/audit` d'une application avec comptes, organisations, rôles ou paiement.
- Agent `saas-product-reviewer`.

## Prérequis

- Cartographie `.agent-reports/audit/app-map.json` (tables, RLS, points d'API, services externes).
- Liste des fichiers du lot et SHA audité.

## Instructions opérationnelles

1. Adapter au dépôt : lire le champ `stack` de `.agent-reports/audit/app-map.json`.
2. Modèle de client : trouver la colonne qui porte le client (`organization_id`, `tenant_id`, `workspace_id`, `user_id`…) et les tables qui devraient la porter. Table métier sans cette colonne ni rattachement par clé étrangère → HIGH POTENTIAL.
3. Isolation : pour chaque lecture et écriture, trouver le filtre côté serveur (politique RLS, clause `where`, contrôle dans le handler). Absent → CRITICAL si le chemin est atteignable par un utilisateur, HIGH POTENTIAL sinon. Les clients avec clé `service_role`, administrateur ou `security definer` contournent RLS : exiger un contrôle explicite.
4. Identifiants reçus du client (`orgId` dans le corps, l'URL ou un en-tête) : vérifier l'appartenance de l'utilisateur avant usage. Sinon → CRITICAL.
5. Rôles : lister les rôles et où chacun est vérifié. Action d'administration protégée seulement par un bouton masqué ou une route côté client → HIGH.
6. Invitations : jeton aléatoire, à usage unique, avec expiration, lié à une adresse ; rôle choisi par le serveur. Sinon → HIGH.
7. Départ d'un membre et fin d'abonnement : accès, sessions, clés d'API et tâches planifiées réellement coupés. Sinon → HIGH.
8. Paiement : signature du webhook vérifiée avec le corps brut (absente → CRITICAL) ; événement enregistré pour refuser les doublons ; montants et offre décidés côté serveur ; retour de paiement jamais considéré comme preuve de paiement ; échecs, remboursements, annulations et fin d'essai traités.
9. Limites de l'offre : pour chaque limite affichée (utilisateurs, projets, stockage, appels), trouver le contrôle côté serveur au moment de l'action. Absent → HIGH.
10. Quotas et débit : point d'entrée public ou coûteux (envoi d'e-mail, IA, export) sans limite par client → MEDIUM, HIGH si le coût est illimité.
11. Administration et support : accès d'un administrateur aux données d'un client tracé et limité ; usurpation d'identité (« se connecter en tant que ») journalisée. Sinon → MEDIUM.
12. Suppression de compte et export : trouver le code ; vérifier fichiers stockés, données chez les prestataires et abonnement en cours. Absent → HIGH (catégorie `privacy`) si l'application a des comptes.
13. Activation : premier écran après inscription, états vides, e-mails de bienvenue et de vérification présents → LOW si absents.

## Checklist

- [ ] Colonne ou relation de client identifiée pour chaque table métier
- [ ] Filtre par client prouvé côté serveur pour chaque accès
- [ ] Identifiants reçus du client vérifiés
- [ ] Rôles vérifiés côté serveur
- [ ] Invitations à usage unique et expirantes
- [ ] Départ et fin d'abonnement coupent réellement l'accès
- [ ] Webhooks de paiement signés et idempotents
- [ ] Limites de l'offre appliquées côté serveur
- [ ] Quotas sur les actions coûteuses
- [ ] Actions d'administration journalisées
- [ ] Suppression de compte et export présents

## Outils autorisés

- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs.

## Contraintes

- Aucune connexion au prestataire de paiement ni à la base.
- Une protection faite seulement dans l'interface n'est jamais une protection.
- Ne pas supposer qu'une politique existe : la citer avec son fichier et sa ligne, ou écrire qu'elle n'a pas été trouvée.

## Critères de validation

- Chaque anomalie contient un scénario concret et l'emplacement exact.
- Les chemins jugés sûrs sont cités dans `summary` avec leur preuve.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `saas-product-reviewer`, préfixe `SAAS-`), catégories saas, security, privacy, database.

## Références techniques

- OWASP API Security Top 10 2023, API1 et API5 (autorisation par objet et par fonction) : https://owasp.org/API-Security/
- PostgreSQL — Row Security Policies : https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- Stripe — vérification de la signature des webhooks : https://docs.stripe.com/webhooks#verify-official-libraries
- CWE-639 (contournement par identifiant fourni par l'utilisateur) : https://cwe.mitre.org/data/definitions/639.html
