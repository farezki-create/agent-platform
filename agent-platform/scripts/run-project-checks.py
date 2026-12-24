#!/usr/bin/env python3
"""Run the audited project's own checks: lint, type check, tests, build.

Audit only. The commands are those of the project (package.json scripts found
by detect-stack.py, or pytest): running them executes the project's code, so
this is run by the main agent or the CI, never by a review agent.

Nothing is installed: when the dependencies are missing the checks are
SKIPPED, never PASSED, and the report is INCOMPLETE. The commands receive a
reduced environment (no key or token of the session; add a variable with
--pass-env), and secrets and personal identifiers of known formats are
removed from their output. They still run with the rights of the user: only
use this on a repository you trust. Writes a review report (agent
`project-checks`, tier 0) whose findings are facts: a command that fails, an
application without tests.

  run-project-checks.py --out .agent-reports/audit/reports/project-checks.json
  run-project-checks.py --only lint,typecheck        # subset
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

ROLES = ["lint", "typecheck", "test", "build"]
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


ENV_KEPT = re.compile(
    r"^(PATH|HOME|USER|LOGNAME|SHELL|TERM|TZ|TMPDIR|TEMP|TMP|LANG|LC_\w+|SYSTEMROOT|PATHEXT|VIRTUAL_ENV|JAVA_HOME"
    r"|GOPATH|GOROOT|GOCACHE|CARGO_HOME|RUSTUP_HOME|DENO_DIR|BUN_INSTALL|PNPM_HOME|COREPACK_HOME|NVM_\w+|NODE_\w+"
    r"|PLAYWRIGHT_\w+|(?:https?|no|all)_proxy|SSL_CERT_\w+|REQUESTS_CA_BUNDLE)$", re.I)
ENV_SECRET = re.compile(r"(TOKEN|SECRET|PASSW|API_?KEY|CREDENTIAL|_AUTH)", re.I)


def reduced_env(extra: list[str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in extra or (ENV_KEPT.match(k) and not ENV_SECRET.search(k))}
    return {**env, "CI": "1", "FORCE_COLOR": "0", "NO_COLOR": "1"}


def tail(text: str, limit: int = 1500) -> str:
    text = text.strip()
    return text[-limit:] if len(text) > limit else text


def run_command(cmd: list[str], root: Path, env: dict, timeout: int) -> tuple[int | None, str]:
    """(exit code or None when it timed out, output). A timeout stops the whole process group."""
    p = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()
        return None, ""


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
    elif stack.get("python"):
        commands.setdefault("test", ["pytest", "-q"])
        if not shutil.which("pytest"):
            blocker = "pytest is not installed"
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
    ap.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                    help="environment variable the project needs (repeatable; never a production secret)")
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
    test_files = [f for f in tracked if aplib.match_any(f, aplib.TEST_GLOBS)]

    findings: list[dict] = []
    checks: list[dict] = []
    limitations: list[str] = []

    def finding(severity, category, title, evidence, impact, recommendation, effort, ftype="CONFIRMED"):
        findings.append({"id": f"PRJ-{len(findings) + 1:03d}", "severity": severity, "category": category,
                         "title": title, "file": None, "line": None, "evidence": evidence[:4000],
                         "impact": impact, "recommendation": recommendation,
                         "confidence": "HIGH" if ftype == "CONFIRMED" else "MEDIUM",
                         "finding_type": ftype, "blocking": severity in ("CRITICAL", "HIGH"),
                         "effort": effort, "tool": "project-checks"})

    patterns = aplib.scrub_patterns(aplib.load_security_policy(aplib.platform_paths(root)))
    env = reduced_env(args.pass_env)
    if not test_files and not (root / "package.json").exists():
        commands.pop("test", None)  # nothing to run: the missing tests are reported below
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
            code, raw = run_command(cmd, root, env, args.timeout)
        except OSError as exc:
            checks.append({"name": name, "tool": cmd[0], "status": "ERROR", "mandatory": False, "details": str(exc)[:300]})
            continue
        if code is None:
            checks.append({"name": name, "tool": cmd[0], "status": "ERROR", "mandatory": False,
                           "details": f"`{' '.join(cmd)}` did not finish in {args.timeout} s"})
            limitations.append(f"{role}: command timed out, result unknown.")
            continue
        output = tail(aplib.scrub(raw, patterns))  # cleaned before it is cut: a cut secret is not recognised
        details = f"`{' '.join(cmd)}` exit {code}"
        if role == "test" and (pct := coverage_pct(root)) is not None:
            details += f"; line coverage {pct:.1f} %"
        checks.append({"name": name, "tool": cmd[0], "status": "PASSED" if code == 0 else "FAILED",
                       "mandatory": False, "details": (details + "\n" + output)[:2000]})
        if code != 0:
            sev, cat, title, impact, reco, effort = FAILURE[role]
            finding(sev, cat, title, f"`{' '.join(cmd)}` exit {code}\n{output}", impact, reco, effort)
    if blocker:
        limitations.append(f"Project checks not run: {blocker}.")

    if "test" in wanted:
        inline = any(f.endswith(".rs") for f in tracked)  # Rust tests live inside the source files
        if not test_files:
            finding("HIGH", "testing", "Aucun test automatisé dans le dépôt",
                    "aucun fichier suivi par git ne porte un nom de fichier de test connu",
                    "Chaque modification peut casser l'application sans que rien ne le signale.",
                    "Commencer par des tests sur les parcours critiques (connexion, paiement, accès aux données).", "L",
                    ftype="POTENTIAL" if inline else "CONFIRMED")
        elif "test" not in commands and not (root / "package.json").exists():
            limitations.append(f"{len(test_files)} test file(s) not run: no test command known for this project.")
        elif "test" not in commands:
            finding("MEDIUM", "testing", "Des tests existent mais aucune commande ne les lance",
                    f"{len(test_files)} fichier(s) de test, aucun script `test` détecté",
                    "Les tests ne sont probablement ni lancés en local ni en CI.",
                    "Déclarer un script `test` et l'exécuter en CI.", "S",
                    ftype="POTENTIAL")

    failed = any(c["status"] == "FAILED" for c in checks)
    ran = sum(1 for c in checks if c["status"] in ("PASSED", "FAILED"))
    unknown_result = (not ran and any(r in commands for r in wanted)) or any(c["status"] == "ERROR" for c in checks)
    report = {
        "schema_version": "1.0", "agent": "project-checks", "tier": 0,
        "commit_sha": args.commit or aplib.head_sha(root) or "0000000",
        # commands exist but were not run, or one gave no result: the audit is partial
        "status": "INCOMPLETE" if unknown_result else "FAIL" if failed or any(f["blocking"] for f in findings) else "PASS",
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
