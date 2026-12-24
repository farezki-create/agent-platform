#!/usr/bin/env python3
"""Build the Claude Code plugin from the registry (single source of truth).

Output (generated, do not edit by hand):
  plugin/                         the plugin `agent-platform`
    .claude-plugin/plugin.json
    agents/<id>.md                review agents (namespaced agent-platform:<id>)
    skills/<skill>/...            domain skills + /agent-platform:review* and :audit workflows
    hooks/hooks.json              read-only guard, scoped to the review agents
    scripts/ policies/ schemas/ registry/   deterministic runtime
  .claude-plugin/marketplace.json  makes this repository a plugin marketplace

Install (once the repository is on GitHub):
  claude plugin marketplace add <owner>/<repo>
  claude plugin install agent-platform@agent-platform

Idempotent, same guarantees as generate-agents.py (manifest, --check, --dry-run).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

gen = aplib.load_script("generate-agents")

PLUGIN_DIR = "plugin"
PLUGIN_NAME = gen.PLUGIN_NAME
MARKETPLACE_NAME = "agent-platform"
# Runtime needed inside the plugin (no generators, no installer, no CI runner).
RUNTIME_SCRIPTS = ["aplib.py", "audit-report.py", "detect-impact.py", "detect-stack.py", "guard-readonly.py",
                   "live-evidence.py", "map-app.py", "quality-gate.py", "run-deps-audit.py", "run-project-checks.py",
                   "run-static-analysis.py", "save-reports.py"]
RUNTIME_DATA = ["policies/review-policy.yaml", "policies/security-policy.yaml",
                "policies/permissions-policy.yaml", "policies/exceptions.yaml", "policies/audit-policy.yaml",
                "schemas/review-result.schema.json", "schemas/quality-gate.schema.json",
                "schemas/audit-report.schema.json",
                "registry/agents.yaml", "registry/skills.yaml"]
GUARDED_TOOLS = "Bash|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|mcp__.*"

PLUGIN_MARK = (f"<!-- {aplib.GENERATED_MARKER} (build-plugin.py) — do not edit: edit the registry "
               "of the source repository, then run agent-platform/scripts/build-plugin.py -->")
_SCRIPT_REF = re.compile(r"python3 agent-platform/scripts/([\w.-]+\.py)")
_SCHEMA_REF = re.compile(r"agent-platform/schemas/")


def to_plugin_paths(text: str) -> str:
    """Repository-relative script paths -> paths inside the installed plugin.

    Claude Code substitutes ${CLAUDE_PLUGIN_ROOT} in skill and agent bodies
    (it is not set in the Bash tool's environment).
    """
    text = text.replace(gen.MARK_MD.format(marker=aplib.GENERATED_MARKER), PLUGIN_MARK)

    def script(m: re.Match[str]) -> str:
        if m.group(1) not in RUNTIME_SCRIPTS:
            raise ValueError(f"plugin text references {m.group(1)}, which the plugin does not ship")
        return f'python3 "${{CLAUDE_PLUGIN_ROOT}}/scripts/{m.group(1)}"'
    return _SCHEMA_REF.sub("${CLAUDE_PLUGIN_ROOT}/schemas/", _SCRIPT_REF.sub(script, text))


def plugin_version(root: Path) -> str:
    reg = aplib.load_yaml(root / "agent-platform" / "registry" / "agents.yaml")
    return str(reg.get("platform_version", "1.0.0"))


def build_outputs(root: Path) -> dict[str, str]:
    paths = aplib.platform_paths(root)
    reg = aplib.load_yaml(paths["agents_registry"])
    skills_reg = aplib.load_yaml(paths["skills_registry"])
    repo_outputs = gen.build_outputs(root, ["claude"])  # fills gen.PENDING (descriptions)
    perms = aplib.load_yaml(paths["permissions_policy"])
    profiles = {}
    for name, prof in perms["profiles"].items():
        merged = dict(perms["profiles"].get(prof.get("inherits"), {})) if prof.get("inherits") else {}
        merged.update({k: v for k, v in prof.items() if k != "inherits"})
        profiles[name] = merged
    ctx = {"profiles": profiles, "forbidden": perms["forbidden_actions"],
           "model_profiles": reg["model_profiles"], "finding_required": gen.finding_required()}
    version = plugin_version(root)
    out: dict[str, str] = {}
    P = PLUGIN_DIR

    out[f"{P}/.claude-plugin/plugin.json"] = json.dumps({
        "name": PLUGIN_NAME,
        "displayName": "Agent Platform — revue de code et audit d'application",
        "version": version,
        "description": ("Revue de code multi-agents en lecture seule (code, sécurité, PostgreSQL, IaC, IA) avec "
                        "Quality Gate déterministe, et audit complet d'une application ou d'un SaaS (notes par "
                        "domaine, priorités, feuille de route), code et application en service."),
        "author": {"name": "agent-platform"},
        "license": "UNLICENSED",
        "keywords": ["code-review", "audit", "saas", "security", "postgresql", "terraform", "quality-gate"],
    }, indent=2, ensure_ascii=False) + "\n"

    for agent in reg["agents"]:
        out[f"{P}/agents/{agent['id']}.md"] = to_plugin_paths(gen.render_claude_plugin(root, agent, ctx))

    commands = {c["id"] for c in reg.get("commands", [])}
    for cat, skills in skills_reg["categories"].items():
        for skill in skills:
            if skill in commands:
                continue
            src = root / ".agents" / "skills" / skill
            for f in sorted(p for p in src.rglob("*") if p.is_file()):
                rel = f.relative_to(src).as_posix()
                out[f"{P}/skills/{skill}/{rel}"] = to_plugin_paths(f.read_text(encoding="utf-8"))
    for cmd in reg.get("commands", []):
        out[f"{P}/skills/{cmd['id']}/SKILL.md"] = to_plugin_paths(gen.workflow_skill(cmd, reg["agents"], plugin=True))

    guard = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/guard-readonly.py" --only-review-agents'
    out[f"{P}/hooks/hooks.json"] = json.dumps({"hooks": {"PreToolUse": [
        {"matcher": GUARDED_TOOLS, "hooks": [{"type": "command", "command": guard, "timeout": 60}]}]}},
        indent=2) + "\n"

    platform = root / "agent-platform"
    for name in RUNTIME_SCRIPTS:
        out[f"{P}/scripts/{name}"] = (platform / "scripts" / name).read_text(encoding="utf-8")
    for rel in RUNTIME_DATA:
        out[f"{P}/{rel}"] = (platform / rel).read_text(encoding="utf-8")
    out[f"{P}/README.md"] = plugin_readme(reg, version)

    out[".claude-plugin/marketplace.json"] = json.dumps({
        "name": MARKETPLACE_NAME,
        "owner": {"name": "agent-platform"},
        "description": "Plateforme de revue de code multi-agents (plugin Claude Code).",
        "plugins": [{"name": PLUGIN_NAME, "source": f"./{P}",
                     "description": ("Revue de code multi-agents en lecture seule avec Quality Gate déterministe, "
                                     "et audit complet d'une application."),
                     "category": "code-review"}],
    }, indent=2, ensure_ascii=False) + "\n"
    del repo_outputs
    return out


def plugin_readme(reg: dict, version: str) -> str:
    mark = PLUGIN_MARK
    agents = "\n".join(f"- `{PLUGIN_NAME}:{a['id']}` (tier {a['tier']}) — {a['description']}" for a in reg["agents"])
    cmds = "\n".join(f"- `/{PLUGIN_NAME}:{c['id']}` — {c['description']}" for c in reg.get("commands", []))
    return f"""{mark}

# Plugin Claude Code `{PLUGIN_NAME}` (v{version})

Revue de code multi-agents en **lecture seule**, utilisable dans n'importe quel
dépôt Git une fois le plugin installé.

## Installation

```
/plugin install {PLUGIN_NAME} --marketplace <owner>/<repo>
```

(`<owner>/<repo>` = dépôt GitHub qui contient `.claude-plugin/marketplace.json`.)

## Commandes

{cmds}

## Agents

{agents}

## Garanties

- Les agents de revue n'ont que `Read`, `Grep`, `Glob`, `Bash` (+ `Agent` pour
  l'orchestrateur) ; un hook `PreToolUse` (`hooks/hooks.json`) n'autorise dans
  ces agents que des commandes shell de lecture (liste blanche). La session
  principale et les autres agents ne sont pas concernés par ce hook.
- Le verdict PASS / FAIL / INCOMPLETE est calculé par `scripts/quality-gate.py`,
  sans LLM.
- Politiques : celles du dépôt analysé (`agent-platform/policies/`) si elles
  existent, sinon celles du plugin. Un dépôt peut durcir les règles, jamais les
  assouplir (reviewers obligatoires, CRITICAL/HIGH bloquants, secret-scan).
- Audit : `/{PLUGIN_NAME}:audit` lit tous les fichiers suivis par Git (exclusions
  listées avec leur raison), calcule les notes par script et présente comme
  « non évalué » ce qui n'a pas été lu. Avec `live`, l'agent principal relève
  aussi des preuves en lecture seule sur l'application en service, après
  confirmation de la cible, avec les seules opérations de
  `policies/audit-policy.yaml` (catalogue et statistiques, jamais les lignes des
  tables métier). Cette politique vient toujours du plugin.
- Rapports : `.agent-reports/` dans le dépôt analysé (ajouté à
  `.git/info/exclude` s'il n'est pas déjà ignoré).

Prérequis : `python3` (≥ 3.10) et PyYAML sur la machine.
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true", help="exit 1 if the plugin is out of date")
    ap.add_argument("--force", action="store_true", help="overwrite customised files (dangerous)")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    dry = args.dry_run or args.check
    outputs = build_outputs(root)
    manifest = aplib.Manifest(root)
    actions = [(rel, aplib.write_managed(root, rel, content, manifest, dry_run=dry, force=args.force))
               for rel, content in sorted(outputs.items())]
    actions += aplib.remove_stale(root, set(outputs), f"{PLUGIN_DIR}/", manifest, dry_run=dry)
    manifest.save(dry)
    aplib.print_actions(actions, dry)
    if args.check and any(a != "unchanged" for _, a in actions):
        print("plugin is out of date: run build-plugin.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
