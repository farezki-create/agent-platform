---
name: terraform-iac-review
description: 'Revue Terraform et Infrastructure as Code (HCL, Dockerfile, compose, Kubernetes/Helm, manifestes PaaS) : modules, providers, state, IAM, réseau, chiffrement, secrets, HA, coûts, destructions. Use when IaC files change; never applies.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# terraform-iac-review

Revue Terraform et Infrastructure as Code (HCL, Dockerfile, compose, Kubernetes/Helm, manifestes PaaS) : modules, providers, state, IAM, réseau, chiffrement, secrets, HA, coûts, destructions. Use when IaC files change; never applies.

## Objectifs

- Prévenir les destructions et remplacements involontaires de ressources.
- Garantir moindre privilège, chiffrement, absence de secrets et exposition réseau minimale.
- Garantir des modules versionnés, un state protégé et une infrastructure observable et résiliente.

## Déclencheurs

- `.tf`, `.tfvars`, `.hcl`, Dockerfile, compose, k8s/helm, `scalingo.json`, `Procfile`, `supabase/config.toml`.
- `/review-terraform`, `/review-full`, agent `terraform-iac-reviewer`.

## Prérequis

- Liste des fichiers IaC du diff.
- Plan Terraform JSON seulement s'il est fourni (jamais généré contre un backend réel).

## Instructions opérationnelles

1. Adapter au dépôt : `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/detect-stack.py" --markdown` (gestionnaire de paquets, commandes de lint/typecheck/tests, base de données, infrastructure, règles agentiques existantes).
2. Providers et modules : versions contraintes (`required_providers` avec `~>`), modules externes épinglés (tag ou SHA), `.terraform.lock.hcl` commité.
3. State : backend distant chiffré et verrouillé, aucun state ni `.tfvars` sensible commité, pas de `terraform_remote_state` vers un périmètre plus privilégié.
4. Destructions : renommage de ressource sans bloc `moved`, changement d'attribut `ForceNew`, modification de `count`/`for_each`, `prevent_destroy` retiré → HIGH (CRITICAL pour des données).
5. IAM : pas de `*` sur actions/ressources, rôles dédiés par service, pas de clés d'accès longues durées.
6. Réseau : pas de `0.0.0.0/0` sur ports d'administration ou bases, endpoints privés, ports Docker exposés au strict nécessaire.
7. Chiffrement : au repos (stockage, bases, sauvegardes) et en transit (TLS), clés gérées.
8. Secrets : aucun secret en clair dans HCL, variables, Dockerfile (`ENV`, `ARG`), compose ; variables marquées `sensitive`.
9. Conteneurs : image de base épinglée (digest ou version), utilisateur non root, build multi-étapes, `HEALTHCHECK`, pas de `curl | sh`.
10. Haute disponibilité et résilience : multi-zone si requis, sauvegardes et rétention, limites de ressources.
11. Observabilité : logs, métriques et alertes provisionnés avec la ressource.
12. Coûts : tailles d'instances, autoscaling sans plafond, GPU, stockage sans cycle de vie → risque de coût signalé.
13. Conformité : exigences internes (hébergement HDS des données de santé, région UE), tags obligatoires.
14. Outils : lire les résultats de TFLint, Checkov et Trivy dans `static-analysis.json`, sans les relancer (ils chargent la configuration du dépôt analysé).

## Checklist

- [ ] Versions de providers/modules
- [ ] State distant chiffré et verrouillé
- [ ] Aucune destruction involontaire
- [ ] IAM moindre privilège
- [ ] Exposition réseau minimale
- [ ] Chiffrement au repos / en transit
- [ ] Aucun secret en clair
- [ ] Conteneurs durcis
- [ ] HA / sauvegardes
- [ ] Observabilité
- [ ] Coûts maîtrisés
- [ ] Conformité (HDS, région)

## Outils autorisés

- Résultats de Trivy, et de TFLint et Checkov si l'utilisateur a choisi `--trust-config`, dans `static-analysis.json` (lancés par l'agent principal, jamais par le relecteur).
- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs.

## Contraintes

- Jamais `terraform apply/destroy/import/state/taint`, jamais de déploiement ni d'accès cloud.
- Jamais `terraform init` sur le backend réel.
- Outil absent = `SKIPPED`.

## Critères de validation

- Toute ressource potentiellement détruite ou remplacée est listée.
- Chaque anomalie référence fichier et ligne.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `terraform-iac-reviewer`, préfixe `IAC-`), catégories iac, terraform, security, performance, observability.

## Références techniques

- Terraform — Style guide : https://developer.hashicorp.com/terraform/language/style
- Terraform — Refactoring (moved) : https://developer.hashicorp.com/terraform/language/modules/develop/refactoring
- TFLint : https://github.com/terraform-linters/tflint
- Checkov : https://www.checkov.io/
- OPA Conftest : https://www.conftest.dev/
- CIS Docker Benchmark
- Détail : `references/destructive-changes.md`
