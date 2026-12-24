---
name: privacy-review
description: 'Audit technique des données personnelles : inventaire, stockage, envoi à des prestataires et pays, journaux et mesure d''audience, consentement, conservation, suppression, export, chiffrement, données de santé (HDS). Use for a whole-application audit; technical findings only, never a legal conclusion; read-only.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# privacy-review

Audit technique des données personnelles : inventaire, stockage, envoi à des prestataires, journaux et mesure d'audience, consentement, conservation, suppression, export, chiffrement, données de santé.

## Objectifs

- Dresser l'inventaire des données personnelles réellement manipulées par le code.
- Suivre chaque donnée jusqu'à ses destinations, y compris les journaux et les prestataires.
- Vérifier que consentement, conservation, suppression et export existent dans le code.
- Fournir des faits techniques exploitables par une analyse RGPD, sans conclure juridiquement.

## Déclencheurs

- `/audit` d'une application avec comptes utilisateurs.
- Agent `privacy-reviewer`.

## Prérequis

- Cartographie `.agent-reports/audit/app-map.json` (services externes, tables, variables d'environnement).
- Liste des fichiers du lot et SHA audité.

## Instructions opérationnelles

1. Adapter au dépôt : lire le champ `stack` de `.agent-reports/audit/app-map.json`.
2. Inventaire : relever les colonnes et champs de formulaire qui portent une donnée personnelle (nom, e-mail, téléphone, adresse, IP, localisation, photo, voix) ou sensible (santé, paiement, mineur, opinion). Le donner dans `summary`.
3. Collecte : donnée demandée sans usage visible dans le code → MEDIUM (minimisation).
4. Prestataires : pour chaque SDK ou appel HTTP externe, relever les données envoyées et le pays d'hébergement s'il est connu. Données de santé hors HDS ou hors UE sans pseudonymisation → HIGH, CRITICAL si l'envoi en clair est certain. Pays inconnu → `limitations`.
5. Journaux et suivi d'erreurs : `console.log`, journalisation serveur, Sentry (`user`, `extra`, corps des requêtes), analyse d'usage (`identify`, propriétés) contenant une donnée personnelle → HIGH.
6. Adresses et URL : donnée personnelle ou jeton dans une URL (paramètre, chemin) → MEDIUM.
7. Mesure d'audience, publicité, cartes et polices tierces chargées avant consentement → HIGH (cookies ou traceurs), MEDIUM (ressource tierce sans traceur).
8. Conservation : trouver une purge, une expiration ou une tâche planifiée. Absente pour des données qui s'accumulent (journaux, messages, fichiers) → MEDIUM.
9. Suppression : trouver la suppression de compte et vérifier qu'elle couvre base, fichiers stockés, sauvegardes applicatives et prestataires. Absente → HIGH.
10. Export des données de la personne : absent → MEDIUM.
11. Stockage : buckets publics contenant des fichiers de personnes, liens signés sans expiration, données sensibles en clair dans `localStorage` → HIGH.
12. Données de santé : hébergement HDS, chiffrement, traçabilité des accès → faits techniques, puis anomalie INFO « analyse humaine requise ».
13. Données réelles dans le dépôt (seed, fixtures, captures) → HIGH, sans jamais les recopier.

## Checklist

- [ ] Inventaire des données personnelles dans `summary`
- [ ] Destinataires externes et pays listés
- [ ] Aucune donnée personnelle dans les journaux ni le suivi d'erreurs
- [ ] Aucune donnée personnelle dans les URL
- [ ] Traceurs chargés après consentement
- [ ] Durées de conservation appliquées
- [ ] Suppression complète et export
- [ ] Fichiers et liens privés
- [ ] Aucune donnée réelle dans le dépôt

## Outils autorisés

- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs.

## Contraintes

- Aucune conclusion juridique ; les questions de base légale, de transfert et d'HDS vont à une analyse humaine.
- Ne jamais recopier une donnée personnelle réelle trouvée dans le code : citer le champ et le fichier.

## Critères de validation

- Inventaire présent, même vide (« aucune donnée personnelle trouvée dans ce lot »).
- Chaque anomalie nomme la donnée, sa destination et l'emplacement.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `privacy-reviewer`, préfixe `PRIV-`), catégories privacy, security, observability, ai.

## Références techniques

- CNIL — Guide RGPD du développeur : https://lincnil.github.io/Guide-RGPD-du-developpeur/
- RGPD, articles 5 (principes), 17 (effacement), 20 (portabilité), 32 (sécurité) : https://eur-lex.europa.eu/eli/reg/2016/679/oj
- CNIL — Cookies et traceurs : https://www.cnil.fr/fr/cookies-et-autres-traceurs
- Hébergement de données de santé (HDS), article L.1111-8 du Code de la santé publique.
