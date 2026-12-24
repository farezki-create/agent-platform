# Compatibilité des harnais

Formats vérifiés dans la documentation officielle de chaque harnais en
décembre 2026. Aucune propriété non documentée n'est utilisée. Les points non
confirmés sont signalés comme tels.

## Matrice

| Capacité | Cursor | Claude Code | Codex | GitHub Copilot | OpenCode |
|---|---|---|---|---|---|
| Instructions projet | `AGENTS.md`, `.cursor/rules/*.mdc` | `CLAUDE.md` (import `@AGENTS.md`) | `AGENTS.md` | `AGENTS.md` | `AGENTS.md` |
| Sous-agents | `.cursor/agents/*.md` | `.claude/agents/*.md` | `.codex/agents/*.toml` | `.github/agents/*.agent.md` | `.opencode/agents/*.md` |
| Skills (Agent Skills) | `.agents/skills` natif | miroir `.claude/skills` | `.agents/skills` natif | `.agents/skills` natif | `.agents/skills` natif |
| Commandes `/review*` | skills + `.cursor/commands` | skills | skills | skills | `.opencode/commands` + skills |
| Lecture seule technique | `readonly: true` | `tools` + `disallowedTools` + hook | sandbox `read-only` (CLI/config) | partielle (`execute` écrit) | `permissions` |
| Liste blanche shell | non (mode lecture seule) | oui (hook `guard-readonly.py`) | non (sandbox) | non | oui |
| Délégation imbriquée | oui (sous-agents directs) | oui (≤ 3 niveaux) | oui (threads, `max_concurrent_threads_per_session`) | oui (outil `agent`) | oui (`subagent`) |
| Exécution parallèle | oui | oui | oui | non garantie | oui |
| Modèle par agent | `model: inherit` | `opus` / `sonnet`… | `model_reasoning_effort` | `model` (non fixé) | `model` (non fixé) |
| CLI non interactive (CI) | non utilisée | `claude -p` ✅ | `codex exec` ✅ | non utilisée | non utilisée |
| Sortie JSON contrainte | non | `--json-schema` (si présent) | `--output-schema` | non | non |

## Écarts et alternatives

### Cursor
- La documentation Cursor consultée redirige vers `docs.grok.com` (marque
  « Grok Build ») ; les formats utilisés y sont décrits mais l'emplacement
  final de la documentation est à surveiller.
- `.cursor/commands/*.md` : les commandes ont été migrées vers les skills
  (`/migrate-to-skills`). La prise en charge des fichiers de commande n'est
  **pas confirmée** ; les mêmes commandes existent donc aussi en skills.
- Pas de liste blanche shell par sous-agent : `readonly: true` est la seule
  barrière technique, complétée par les instructions et le Quality Gate.
- Cursor n'est pas utilisé en CI.

### Claude Code

Deux modes de distribution :

| | Par dépôt (`.claude/`) | Plugin `agent-platform` (`plugin/`) |
|---|---|---|
| Portée | un dépôt, versionné avec lui | tous les dépôts de l'utilisateur |
| Noms | `/review`, `code-reviewer` | `/agent-platform:review`, `agent-platform:code-reviewer` |
| Garde lecture seule | `hooks` dans le frontmatter de chaque agent | `hooks/hooks.json` du plugin, filtré par `agent_type` (les agents de plugin ignorent `hooks` et `permissionMode`) |
| Scripts | `agent-platform/scripts/` du dépôt | `${CLAUDE_PLUGIN_ROOT}/scripts/` (substitué dans le texte des skills et agents ; absent de l'environnement du shell) |
| Politiques | celles du dépôt | celles du dépôt si présentes, sinon celles du plugin (plancher non abaissable) |
| CI | oui (`run-review.py`) | non |

Vérifié avec Claude Code 2.1.345 : `claude plugin validate` réussi, installation
via `claude plugin marketplace add <dossier>` + `claude plugin install`, et deux
exécutions réelles (voir architecture.md, « Tests »).

- `/review` est une skill projet ; elle **remplace** une éventuelle commande
  intégrée du même nom dans ce dépôt (comportement documenté pour les skills
  projet homonymes).
- L'import `@AGENTS.md` depuis `CLAUDE.md` est la méthode recommandée pour
  partager les instructions ; à vérifier dans votre version.
- Le hook `PreToolUse` exige `python3` sur la machine ; en cas d'erreur il
  bloque (fail-closed).

### Codex
- Les fichiers d'agent ne peuvent pas fixer `sandbox_mode` ni `mcp_servers` :
  la lecture seule repose sur `--sandbox read-only` (CI) ou la configuration
  de l'utilisateur. En interactif, l'utilisateur doit lancer Codex en
  lecture seule ou en mode approbation.
- Les sous-agents peuvent donc hériter des connecteurs MCP de la session (non
  vérifié) : débrancher ceux de production avant de lancer les relecteurs.
- La configuration projet `.codex/config.toml` n'est chargée que si le projet
  est marqué de confiance.

### GitHub Copilot
- L'emplacement `.github/agents/` pour les agents personnalisés au niveau dépôt
  est celui de la documentation consultée mais n'a pas été testé.
- L'alias d'outil `execute` donne un shell **non restreint** : la lecture seule
  n'est garantie que par les instructions ⇒ revue humaine de toute action.
- Pas de runner CI fourni (pas de CLI non interactive retenue).

### OpenCode
- Format de permissions V2 (liste ordonnée `{action, resource, effect}`, la
  dernière règle correspondante l'emporte). Les versions antérieures utilisent
  un autre format : vérifier votre version.

## Sources (consultées en décembre 2026)

- Cursor : documentation subagents, skills, rules (via docs.grok.com).
- Claude Code : code.claude.com/docs — sub-agents, skills, hooks, settings,
  headless / CLI reference.
- Codex : documentation custom agents, config, skills, `codex exec`.
- GitHub Copilot : documentation custom agents et agent skills.
- OpenCode : opencode.ai/docs — agents, permissions, commands, skills.
- Standard Agent Skills : agentskills.io.
