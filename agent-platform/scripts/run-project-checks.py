#!/usr/bin/env python3
"""Run the audited project's own checks: lint, type check, tests, build.

Audit only. The commands are those of the project (package.json scripts found
by detect-stack.py, or pytest): running them executes the project's code, so
this is run by the main agent or the CI, never by a review agent.

Nothing is installed: when the dependencies are missing the checks are
SKIPPED, never PASSED. Writes a review report (agent `project-checks`,
tier 0) whose findings are facts: a command that fails, an application
without tests.

  run-project-checks.py --out .agent-reports/audit/reports/project-checks.json
  run-project-checks.py --only lint,typecheck        # subset
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

ROLES = ["lint", "typecheck", "test", "build"]
TEST_GLOBS = ["**/*.test.*", "**/*.spec.*", "**/__tests__/**", "tests/**", "**/tests/**",
              "**/test_*.py", "**/*_test.py", "**/*_test.go", "e2e/**", "**/e2e/**", "supabase/tests/**"]
FAILURE = {
    "lint": ("LOW", "quality", "Le lint du projet échoue",
             "Des règles de qualité que le projet s'est données ne sont pas respectées.",
             "Corriger les erreurs signalées puis faire échouer la CI sur le lint.", "S"),
    "typecheck": ("MEDIUM", "quality", "La vérification de types échoue",
                  "Des erreurs de type sont présentes : des bugs détectables avant l'exécution ne le sont plus.",
                  "Corriger les erreurs de type et exécuter la vérification en CI.", "M"),
    "test": ("HIGH", "testing", "La suite de tests échoue",
             "Les tests ne protègent plus contre les régressions : un échec est devenu l'état normal.",
             "Réparer ou supprimer les tests en échec, puis rendre la suite bloquante en CI.", "M"),
    "build": ("HIGH", "quality", "Le build de production échoue",
              "L'application ne peut pas être construite depuis ce commit.",
              "Corriger les erreurs de build avant toute autre évolution.", "M"),
}


def tail(text: str, limit: int = 1500) -> str:
    text = text.strip()
    return text[-limit:] if len(text) > limit else text


def plan(root: Path, stack: dict) -> tuple[dict[str, list[str]], str | None]:
    """role -> command, and the reason why nothing can be run (if any)."""
    commands = {role: shlex.split(cmd) for role, cmd in stack.get("commands", {}).items() if role in ROLES}
    if "coverage" in stack.get("commands", {}):  # runs the tests too, and measures coverage
        commands["test"] = shlex.split(stack["commands"]["coverage"])
    blocker = None
    if (root / "package.json").exists():
        pm = stack.get("package_manager") or "npm"
        if not shutil.which(pm):
            blocker = f"{pm} is not installed"
        elif not (root / "node_modules").exists():
            blocker = f"dependencies are not installed (run `{pm} install` first; this script installs nothing)"
    elif stack.get("python") and shutil.which("pytest"):
        commands.setdefault("test", ["pytest", "-q"])
    return commands, blocker


def coverage_pct(root: Path) -> float | None:
    summary = root / "coverage" / "coverage-summary.json"
    if not summary.exists():
        return None
    try:
        return float(json.loads(summary.read_text(encoding="utf-8"))["total"]["lines"]["pct"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--only", help="comma-separated subset of: " + ", ".join(ROLES))
    ap.add_argument("--timeout", type=int, default=900, help="seconds per command")
    ap.add_argument("--commit")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    root = (args.root or Path.cwd()).resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    wanted = [r.strip() for r in args.only.split(",")] if args.only else ROLES
    unknown = [r for r in wanted if r not in ROLES]
    if unknown:
        print(f"unknown check(s): {', '.join(unknown)}", file=sys.stderr)
        return 3
    stack = aplib.load_script("detect-stack").detect(root)
    commands, blocker = plan(root, stack)
    try:
        tracked = [f for f in aplib.git(root, "ls-files", "-z").split("\0") if f]
    except RuntimeError:
        tracked = []
    test_files = [f for f in tracked if aplib.match_any(f, TEST_GLOBS)]

    findings: list[dict] = []
    checks: list[dict] = []
    limitations: list[str] = []

    def finding(severity, category, title, evidence, impact, recommendation, effort):
        findings.append({"id": f"PRJ-{len(findings) + 1:03d}", "severity": severity, "category": category,
                         "title": title, "file": None, "line": None, "evidence": evidence[:4000],
                         "impact": impact, "recommendation": recommendation, "confidence": "HIGH",
                         "finding_type": "CONFIRMED", "blocking": severity in ("CRITICAL", "HIGH"),
                         "effort": effort, "tool": "project-checks"})

    env = dict(os.environ, CI="1", FORCE_COLOR="0", NO_COLOR="1")
    for role in wanted:
        name = f"project-{role}"
        cmd = commands.get(role)
        if cmd is None:
            checks.append({"name": name, "status": "SKIPPED", "mandatory": False,
                           "details": f"the project defines no {role} command"})
            continue
        if blocker:
            checks.append({"name": name, "tool": cmd[0], "status": "SKIPPED", "mandatory": False, "details": blocker})
            continue
        try:
            p = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True,
                               timeout=args.timeout, check=False)
        except subprocess.TimeoutExpired:
            checks.append({"name": name, "tool": cmd[0], "status": "ERROR", "mandatory": False,
                           "details": f"`{' '.join(cmd)}` did not finish in {args.timeout} s"})
            limitations.append(f"{role}: command timed out, result unknown.")
            continue
        except OSError as exc:
            checks.append({"name": name, "tool": cmd[0], "status": "ERROR", "mandatory": False, "details": str(exc)[:300]})
            continue
        output = tail((p.stdout or "") + "\n" + (p.stderr or ""))
        details = f"`{' '.join(cmd)}` exit {p.returncode}"
        if role == "test" and (pct := coverage_pct(root)) is not None:
            details += f"; line coverage {pct:.1f} %"
        checks.append({"name": name, "tool": cmd[0], "status": "PASSED" if p.returncode == 0 else "FAILED",
                       "mandatory": False, "details": (details + "\n" + output)[:2000]})
        if p.returncode != 0:
            sev, cat, title, impact, reco, effort = FAILURE[role]
            finding(sev, cat, title, f"`{' '.join(cmd)}` exit {p.returncode}\n{output}", impact, reco, effort)
    if blocker:
        limitations.append(f"Project checks not run: {blocker}.")

    if "test" in wanted:
        if not test_files:
            finding("HIGH", "testing", "Aucun test automatisé dans le dépôt",
                    "aucun fichier de test parmi les fichiers suivis par git",
                    "Chaque modification peut casser l'application sans que rien ne le signale.",
                    "Commencer par des tests sur les parcours critiques (connexion, paiement, accès aux données).", "L")
        elif "test" not in commands:
            finding("MEDIUM", "testing", "Des tests existent mais aucune commande ne les lance",
                    f"{len(test_files)} fichier(s) de test, aucun script `test` détecté",
                    "Les tests ne sont probablement ni lancés en local ni en CI.",
                    "Déclarer un script `test` et l'exécuter en CI.", "S")

    failed = any(c["status"] == "FAILED" for c in checks)
    ran = sum(1 for c in checks if c["status"] in ("PASSED", "FAILED"))
    report = {
        "schema_version": "1.0", "agent": "project-checks", "tier": 0,
        "commit_sha": args.commit or aplib.head_sha(root) or "0000000",
        "status": "FAIL" if failed or any(f["blocking"] for f in findings) else "PASS",
        "summary": f"{ran} project check(s) run, {sum(1 for c in checks if c['status'] == 'FAILED')} failed, "
                   f"{sum(1 for c in checks if c['status'] == 'SKIPPED')} skipped; {len(test_files)} test file(s).",
        "scope": {"mode": "audit"},
        "findings": findings, "checks_executed": checks, "limitations": limitations,
    }
    text = aplib.dump_json(report)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"project checks: {report['summary']}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
