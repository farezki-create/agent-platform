#!/usr/bin/env python3
"""Detect the technical stack of a repository (read-only, deterministic).

Skills call this first so that their instructions adapt to the repository
actually being worked on (package manager, lint/typecheck/test commands,
database, infrastructure, CI, existing agentic configuration, tools).

  detect-stack.py [--root PATH] [--markdown]
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

FRAMEWORKS = {
    "react": "React", "next": "Next.js", "vite": "Vite", "vue": "Vue", "svelte": "Svelte",
    "@angular/core": "Angular", "express": "Express", "fastify": "Fastify", "@nestjs/core": "NestJS",
    "@supabase/supabase-js": "Supabase JS", "@tanstack/react-query": "TanStack Query",
    "tailwindcss": "Tailwind CSS", "zod": "Zod", "react-hook-form": "React Hook Form",
    "@prisma/client": "Prisma", "drizzle-orm": "Drizzle", "pg": "node-postgres", "knex": "Knex",
    "typeorm": "TypeORM", "sequelize": "Sequelize", "@capacitor/core": "Capacitor",
    "vitest": "Vitest", "jest": "Jest", "@playwright/test": "Playwright", "cypress": "Cypress",
    "msw": "MSW", "@sentry/react": "Sentry", "i18next": "i18next", "typescript": "TypeScript",
    "eslint": "ESLint",
}
SCRIPT_ROLES = {
    "lint": ["lint"], "typecheck": ["typecheck", "type-check", "tsc", "check:types"],
    "test": ["test:unit", "test", "test:unit:ci"], "coverage": ["test:coverage", "coverage"],
    "e2e": ["test:e2e", "e2e"], "build": ["build"], "dev": ["dev", "start"],
}
TOOLS = ["git", "node", "bun", "npm", "pnpm", "deno", "python3", "supabase", "psql", "terraform",
         "tflint", "checkov", "conftest", "semgrep", "gitleaks", "trivy", "sqlfluff", "squawk",
         "docker", "claude", "codex", "opencode", "cursor-agent", "gh"]


def detect(root: Path) -> dict:
    try:
        files = [f for f in aplib.git(root, "ls-files", "-z").split("\0") if f]
    except RuntimeError:
        files = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    exts = Counter(Path(f).suffix.lower() for f in files if Path(f).suffix)
    has = lambda p: (root / p).exists()  # noqa: E731

    pm = ("bun" if has("bun.lock") or has("bun.lockb") else "pnpm" if has("pnpm-lock.yaml")
          else "yarn" if has("yarn.lock") else "npm" if has("package-lock.json") or has("package.json") else None)
    pkg = {}
    if has("package.json"):
        try:
            pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
        except ValueError:
            pkg = {}

    def section(name: str) -> dict:  # a malformed manifest must not stop the script
        value = pkg.get(name) if isinstance(pkg, dict) else None
        return value if isinstance(value, dict) else {}
    deps = {**section("dependencies"), **section("devDependencies")}
    scripts = section("scripts")
    commands = {}
    for role, names in SCRIPT_ROLES.items():
        name = next((n for n in names if n in scripts), None)
        if name:
            commands[role] = f"{pm or 'npm'} run {name}"
    extra_checks = sorted(s for s in scripts if s.startswith(("check:", "bugbot", "test:pg", "test:edge")) or s == "bugbot")

    migrations = [f for f in files if "/migrations/" in f and f.endswith(".sql")]
    edge_functions = sorted({f.split("/")[2] for f in files
                             if f.startswith("supabase/functions/") and f.count("/") >= 3})
    infra = {
        "terraform_files": sum(1 for f in files if f.endswith((".tf", ".tfvars", ".hcl"))),
        "dockerfiles": sorted(f for f in files if Path(f).name.lower().startswith("dockerfile")),
        "compose_files": sorted(f for f in files if "compose" in Path(f).name and f.endswith((".yml", ".yaml"))),
        "paas": sorted(f for f in ("scalingo.json", "Procfile", "app.json", "fly.toml", "vercel.json",
                                   "netlify.toml") if has(f)),
        "kubernetes": any(("/k8s/" in f or "/helm/" in f or "/charts/" in f) for f in files),
    }
    agentic = {
        "AGENTS.md": has("AGENTS.md"), "CLAUDE.md": has("CLAUDE.md"),
        "cursor": sorted(str(p.relative_to(root)) for p in (root / ".cursor").rglob("*") if p.is_file())[:50]
        if has(".cursor") else [],
        "skills": sorted({f.split("/")[2] for f in files
                          if f.count("/") >= 3 and f.split("/")[1] == "skills"
                          and f.split("/")[0] in (".agents", ".claude", ".cursor", ".github", ".opencode")}),
        "codex": has(".codex"), "opencode": has(".opencode"), "copilot_agents": has(".github/agents"),
    }
    return {
        "root": str(root),
        "file_count": len(files),
        "languages": dict(exts.most_common(12)),
        "package_manager": pm,
        "node_frameworks": sorted(v for k, v in FRAMEWORKS.items() if k in deps),
        "commands": commands,
        "repository_checks": [f"{pm or 'npm'} run {s}" for s in extra_checks],
        "database": {
            "postgresql": bool(migrations) or has("supabase") or "pg" in deps or "@prisma/client" in deps,
            "supabase": has("supabase/config.toml") or "@supabase/supabase-js" in deps,
            "migrations": len(migrations),
            "pgtap_tests": sum(1 for f in files if f.startswith("supabase/tests/")),
            "orm": sorted(v for k, v in FRAMEWORKS.items() if k in deps and v in
                          ("Prisma", "Drizzle", "node-postgres", "Knex", "TypeORM", "Sequelize")),
        },
        "edge_functions": {"runtime": "deno" if edge_functions else None, "count": len(edge_functions)},
        "python": has("pyproject.toml") or any(f.startswith("requirements") for f in map(lambda x: Path(x).name, files)),
        "infrastructure": infra,
        "ci": sorted(f for f in files if f.startswith(".github/workflows/")),
        "agentic_config": agentic,
        "tools_available": sorted(t for t in TOOLS if shutil.which(t)),
    }


def to_markdown(s: dict) -> str:
    out = [f"# Stack de `{s['root']}`", "",
           f"- Gestionnaire de paquets : {s['package_manager'] or '—'}",
           f"- Frameworks : {', '.join(s['node_frameworks']) or '—'}",
           f"- Langages (extensions) : {', '.join(f'{k} ({v})' for k, v in s['languages'].items())}",
           f"- PostgreSQL : {s['database']['postgresql']} (Supabase : {s['database']['supabase']}, "
           f"migrations : {s['database']['migrations']}, ORM : {', '.join(s['database']['orm']) or '—'})",
           f"- Edge functions : {s['edge_functions']['count']} ({s['edge_functions']['runtime'] or '—'})",
           f"- Terraform : {s['infrastructure']['terraform_files']} fichier(s) ; Dockerfiles : "
           f"{len(s['infrastructure']['dockerfiles'])} ; PaaS : {', '.join(s['infrastructure']['paas']) or '—'}",
           f"- CI : {', '.join(s['ci']) or '—'}", "", "## Commandes", ""]
    out += [f"- {k} : `{v}`" for k, v in s["commands"].items()] or ["- aucune détectée"]
    if s["repository_checks"]:
        out += ["", "## Contrôles propres au dépôt", ""] + [f"- `{c}`" for c in s["repository_checks"]]
    out += ["", f"Outils disponibles : {', '.join(s['tools_available'])}"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--markdown", action="store_true")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    stack = detect(root)
    sys.stdout.write(to_markdown(stack) if args.markdown else aplib.dump_json(stack))
    return 0


if __name__ == "__main__":
    sys.exit(main())
