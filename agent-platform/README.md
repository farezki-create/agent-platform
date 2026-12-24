# agent-platform

Plateforme de revue de code multi-agents hiérarchique, indépendante du
fournisseur de LLM et du harnais (Cursor, Claude Code, Codex, GitHub Copilot,
OpenCode). Stdlib Python + PyYAML, aucun framework d'orchestration.

```
agent-platform/
├── registry/      agents.yaml, agents/*.md (instructions), skills.yaml   ← source unique
├── policies/      review-policy.yaml (routage + Quality Gate), security-policy.yaml,
│                  permissions-policy.yaml, exceptions.yaml (humains uniquement),
│                  audit-policy.yaml (audit : routage, notes, opérations en service)
├── schemas/       review-result, quality-gate, audit-report (.schema.json)
├── scripts/       voir ci-dessous
└── tests/         tests unitaires, génération, installation, pipeline CI
```

| Script | Rôle |
|---|---|
| `detect-impact.py` | routage déterministe des relecteurs à partir du diff |
| `run-static-analysis.py` | `secret-scan` obligatoire + Gitleaks / Semgrep / Trivy / Squawk si installés ; SQLFluff / TFLint / Checkov seulement avec `--trust-config` |
| `save-reports.py` | extraction et validation des rapports JSON des agents |
| `quality-gate.py` | verdict PASS / FAIL / INCOMPLETE (codes 0 / 1 / 2) |
| `run-review.py` | pipeline CI : impact → statique → relecteurs en parallèle (CLI) → gate |
| `map-app.py` | audit : inventaire de l'application et répartition des fichiers en lots |
| `run-deps-audit.py` | audit : `npm audit` isolé de la configuration du dépôt (réseau : agent principal seulement) |
| `run-project-checks.py` | audit : lint, types, tests et build du projet (exécute son code : agent principal seulement) |
| `live-evidence.py` | audit `live` : opérations autorisées, sonde HTTP, contrôle et nettoyage des preuves |
| `audit-report.py` | audit : notes par domaine, priorités, complétude, comparaison (sans LLM) |
| `generate-agents.py` | génère les configurations des 5 harnais, commandes et catalogues |
| `sync-skills.py` | miroir `.agents/skills` → `.claude/skills` |
| `validate-agents.py` | cohérence du registre, des politiques, des skills, lecture seule, dérive |
| `repo-read.py` | seul outil de lecture des relecteurs : fichiers, recherche, différences, historique, sans les secrets |
| `guard-readonly.py` | hook `PreToolUse` (Claude Code) : les relecteurs ne lancent que `repo-read.py` et les scripts permis |
| `detect-stack.py` | détection de la pile technique d'un dépôt |
| `install.py` | installation / mise à jour dans un autre dépôt (dry-run par défaut) |
| `build-plugin.py` | génère le plugin Claude Code `plugin/` et `.claude-plugin/marketplace.json` |

Documentation : `docs/agent-platform/` (architecture, prise en main,
catalogues, gouvernance, compatibilité des harnais).

```bash
python3 agent-platform/scripts/validate-agents.py && python3 -m unittest discover -s agent-platform/tests
```
