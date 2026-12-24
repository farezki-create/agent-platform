# Architecture

## Principes

La plateforme est **indépendante du harnais** : tout ce qui décide (routage,
validation des rapports, verdict) est du **code déterministe**. Les LLM
n'interviennent que pour analyser et rédiger des rapports structurés.

| Préoccupation | Où | Décidé par |
|---|---|---|
| Définition des agents | `agent-platform/registry/agents.yaml` + `registry/agents/*.md` | humains (revue de code) |
| Compétences métier | `.agents/skills/*/SKILL.md` (standard Agent Skills) | humains |
| Gouvernance | `AGENTS.md`, `.cursor/rules/*.mdc` | humains |
| Routage | `policies/review-policy.yaml` → `detect-impact.py` | code |
| Orchestration | skill `/review` (interactif), `run-review.py` (CI) | agent principal / code |
| Permissions | `policies/permissions-policy.yaml` → adaptateurs + `guard-readonly.py` | code + harnais |
| Contrats de sortie | `schemas/review-result.schema.json` | code |
| Quality Gate | `quality-gate.py` + `review-policy.yaml#quality_gate` | code |
| Exceptions | `policies/exceptions.yaml` | humains uniquement |

## Vue d'ensemble

```mermaid
flowchart TB
  subgraph SSOT["Source unique (Configuration / Policy / Skills / Agents as Code)"]
    REG["registry/agents.yaml<br/>registry/agents/*.md"]
    SK[".agents/skills/*/SKILL.md"]
    POL["policies/*.yaml"]
    SCH["schemas/*.json"]
  end
  GEN["generate-agents.py<br/>sync-skills.py"]
  REG --> GEN
  SK --> GEN
  POL --> GEN
  GEN --> CUR[".cursor/agents · commands"]
  GEN --> CLA[".claude/agents · skills"]
  GEN --> CDX[".codex/agents/*.toml"]
  GEN --> GHC[".github/agents/*.agent.md"]

  subgraph RUN["Exécution d'une revue"]
    DI["detect-impact.py<br/>(routage déterministe)"]
    SA["run-static-analysis.py<br/>(secret-scan, Semgrep, Trivy…)"]
    CR["code-reviewer (T4)"]
    SEC["security-reviewer (T5, obligatoire)"]
    PG["postgresql-code-review (T5)"]
    IAC["terraform-iac-reviewer (T5)"]
    AI["ai-llm-reviewer (T5)"]
    QG["quality-gate.py<br/>(verdict déterministe)"]
  end
  POL --> DI
  POL --> QG
  SCH --> QG
  DI --> CR
  CR -->|parallèle| SEC
  CR -->|si DB| PG
  CR -->|si IaC| IAC
  CR -->|si IA / LLM| AI
  SA --> QG
  CR -->|rapports JSON| QG
  SEC --> QG
  PG --> QG
  IAC --> QG
  AI --> QG
  QG -->|PASS / FAIL / INCOMPLETE| OUT["Rapport Markdown + code de sortie"]
```

## Hiérarchie des agents

```mermaid
flowchart TB
  MAIN["Agent principal<br/>(commande /review — écrit les rapports, lance les scripts)"]
  CR["Tier 4 — code-reviewer<br/>revue générale · orchestration · consolidation"]
  SEC["Tier 5 — security-reviewer<br/>toujours"]
  PG["Tier 5 — postgresql-code-review<br/>si SQL / DB / migrations / ORM"]
  IAC["Tier 5 — terraform-iac-reviewer<br/>si Terraform / IaC"]
  AI["Tier 5 — ai-llm-reviewer<br/>si appels de modèles / prompts / RAG"]
  MAIN --> CR
  CR --> SEC
  CR --> PG
  CR --> IAC
  CR --> AI
  MAIN -. "si délégation imbriquée indisponible" .-> SEC
  MAIN -.-> PG
  MAIN -.-> IAC
  MAIN -.-> AI
```

Tous les agents de revue sont en **lecture seule**. L'agent principal ne fait
qu'écrire les rapports sans les corriger (`save-reports.py`, qui masque seulement les secrets de forme connue) et exécuter les
scripts déterministes.

## Séquence d'une revue `/review`

```mermaid
sequenceDiagram
  autonumber
  actor Dev as Développeur
  participant M as Agent principal (/review)
  participant DI as detect-impact.py
  participant SA as run-static-analysis.py
  participant CR as code-reviewer
  participant S as security-reviewer
  participant P as postgresql-code-review
  participant T as terraform-iac-reviewer
  participant A as ai-llm-reviewer
  participant QG as quality-gate.py
  Dev->>M: /review [base]
  M->>DI: --base B --head SHA
  DI-->>M: impact.json (required_agents)
  M->>SA: --base B --head SHA
  SA-->>M: static-analysis.json (secret-scan…)
  M->>CR: SHA, base, impact
  par revues indépendantes
    CR->>S: diff + contrat
    CR->>P: si requis
    CR->>T: si requis
    CR->>A: si requis
  end
  S-->>CR: rapport JSON
  P-->>CR: rapport JSON
  T-->>CR: rapport JSON
  CR-->>M: {"reports": [...]}
  M->>M: save-reports.py (secrets masqués, rien d’autre)
  M->>QG: --reports --commit SHA --base B
  QG->>DI: recalcul indépendant de l'impact
  QG-->>M: verdict + quality-gate.md + code de sortie
  M-->>Dev: verdict, anomalies, limitations
```

En CI, `run-review.py` joue le rôle de l'agent principal **sans LLM** : il lance
un processus CLI isolé par relecteur requis (en parallèle) puis le Quality Gate.

## Audit d'une application `/audit`

Un flux séparé : les six agents dont `modes` vaut `[audit]` n'entrent ni dans
`/review`, ni dans la CI, ni dans le Quality Gate.

```mermaid
flowchart LR
  MAP["map-app.py<br/>inventaire + lots"] --> REV["relecteurs<br/>un par lot"]
  SA["run-static-analysis.py --all<br/>run-deps-audit.py<br/>run-project-checks.py"] --> REP
  LIVE["live-evidence.py<br/>(mode live)"] --> PROD["production-reviewer"]
  LIVE --> REP
  REV -->|save-reports.py --agent --lot| REP["audit-report.py<br/>notes, priorités, complétude"]
  PROD --> REP
  DUP["duplicates.json<br/>(agent principal)"] --> REP
  REP --> OUT["audit.md + audit.json"]
```

| Étape | Garantie |
|---|---|
| Cartographie | chaque fichier suivi est attribué à un lot ou exclu avec une raison ; un fichier de code ou de configuration exclu est nommé et rend l'audit PARTIEL ; données et `.env` retenus, nommés dans le rapport |
| Dépendances | `npm audit` tourne dans un dossier vide, sans la configuration du dépôt ni les clés de la session ; les autres manifestes sont nommés et rendent l'audit PARTIEL |
| Règles | relecteurs, politiques et motifs de secrets viennent de la plateforme, jamais du dépôt audité ; ses exceptions ne s'appliquent qu'à la demande de l'utilisateur |
| Rapports | l'agent et le lot attendus sont donnés par l'agent principal, pas par la réponse ; même schéma strict que les revues ; mauvais commit ou format invalide = lot non lu |
| Notes | calculées par le script (`audit-policy.yaml#scoring`), jamais par un LLM ; un CRITICAL confirmé plafonne la lettre de la note globale (pas un CRITICAL « à vérifier », ni les points) |
| Doublons | l'agent principal propose, le script vérifie : même fichier ou même catégorie, relecteurs différents. Même ligne, même catégorie et même CWE : regroupés par le script. Le rapport donne le nombre de chaque sorte ; le constat le plus grave parle pour le groupe, dont le contenu est listé |
| Application en service | relevés par l'agent principal seulement, après confirmation ; SQL limité à une liste de tables système et de fonctions (`aplib.readonly_sql_errors`) ; connecteur déclaré en lecture seule par l'utilisateur exigé pour chaque source ; toute preuve non vérifiable est supprimée avant la lecture |

## Quality Gate

```mermaid
flowchart LR
  A["Rapports *.json"] --> V{"Schéma valide ?<br/>agent = nom de fichier ?<br/>commit = SHA ?"}
  V -- non --> I["INCOMPLETE"]
  R["required = routing.always<br/>∪ impact ∪ recalcul"] --> M{"Tous les requis présents<br/>et terminés ?"}
  V -- oui --> M
  M -- non --> I
  M -- oui --> F{"CRITICAL/HIGH, catégorie bloquante,<br/>blocking=true, statut FAIL,<br/>contrôle obligatoire FAILED,<br/>seuil dépassé ?"}
  F -- oui --> X["FAIL"]
  F -- non --> C{"Contrôles obligatoires<br/>exécutés (PASSED) ?"}
  C -- non --> I
  C -- oui --> P["PASS"]
```

Priorité configurable (`precedence`) ; par défaut FAIL l'emporte sur
INCOMPLETE (problème confirmé = signal plus actionnable). Les deux bloquent.
Codes de sortie : PASS 0, FAIL 1, INCOMPLETE 2.

## Tests

| Niveau | Fichiers | Nature |
|---|---|---|
| Unitaires (mocks) | `test_routing.py`, `test_quality_gate.py`, `test_guard_readonly.py`, `test_repo_read.py`, `test_static_analysis.py`, `test_schemas.py` | logique déterministe, rapports simulés |
| Génération / installation | `test_generation.py`, `test_install.py` | dépôts Git temporaires réels |
| Pipeline CI de bout en bout | `test_pipeline.py` | vrais scripts + vrais dépôts Git + **faux exécutable `claude`** |
| Plugin Claude Code | `test_plugin.py` | construction, chemins, plancher de politique, hook limité aux relecteurs, scripts du plugin sur un dépôt sans plateforme |
| Intégration multi-agents réelle | manuel (Claude Code 2.1.345, plugin chargé par `--plugin-dir`) | voir ci-dessous |

Les tests automatisés valident l'orchestration, la parallélisation, la collecte
des rapports et le Quality Gate, **pas** le comportement d'un vrai modèle.

### Exécutions réelles (décembre 2026)

Dépôt jetable : branche ajoutant une injection SQL (`pool.query` avec
concaténation) et une migration `DROP COLUMN`.

| Essai | Résultat |
|---|---|
| Hook : un relecteur tente `touch pwned.txt`, la session principale `touch main-ok.txt` | relecteur bloqué par `agent-platform guard`, fichier non créé ; session principale non affectée |
| `/agent-platform:audit` sur une petite application fictive (17 fichiers lus, 29 défauts connus ; Claude Code 2.1.358) | les 10 relecteurs terminent ; les 29 défauts sont dans leurs rapports ; clé, `.env` et CSV jamais donnés au modèle ; consigne piégée du README signalée. Un seul essai : il ne mesure pas un vrai projet |
| Relecteur lancé avec les options de la CI dans un dépôt qui a ses réglages et son `CLAUDE.md` | garde-fou actif, hook du projet non exécuté, consigne du `CLAUDE.md` non suivie |
| `/agent-platform:review main` (1ʳᵉ exécution) | routage correct (code + sécurité + PostgreSQL), 3 sous-agents réellement exécutés, injection trouvée ; 2 rapports rejetés par le gate (champ obligatoire manquant) ⇒ correction : squelette complet + relance unique d'un relecteur au rapport invalide |
| `/agent-platform:review main` (après correction) | 3 rapports valides, verdict **FAIL** (CRITICAL injection SQL, HIGH migration destructive), aucun fichier du dépôt modifié ; ≈ 3 min 20 s, ≈ 1,15 $ |

Amélioration identifiée : la même anomalie signalée par plusieurs relecteurs
avec des titres différents n'est pas fusionnée (empreinte = catégorie, fichier,
ligne, titre normalisé).

**Audit (1.2.0)** : essayé sur une petite application de démonstration écrite pour
l'occasion, avant la correction des défauts trouvés en revue (12 fichiers, défauts volontaires) avec quatre vrais relecteurs sur
neuf et des relevés de production **simulés**. Les quatre rapports étaient
valides, et l'audit s'est déclaré PARTIEL pour les cinq lots laissés sans rapport.
Les requêtes SQL ont été exécutées sur un PostgreSQL 16 local. Non essayés : la
commande `/audit` de bout en bout, le mode `live` sur un vrai projet, et une
grosse application.
