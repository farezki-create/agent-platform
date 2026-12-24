#!/usr/bin/env python3
"""Run the audited project's own checks: lint, type check, tests, build.

Audit only. The commands are those of the project (package.json scripts found
by detect-stack.py, or pytest): running them executes the project's code, so
this is run by the main agent or the CI, never by a review agent.

Nothing is installed: when the dependencies are missing the checks are
SKIPPED, never PASSED, and the report is INCOMPLETE. The commands receive a
reduced environment (no key or token of the session; add a variable with
--pass-env), and secrets and personal identifiers of known formats are
removed from their output. They still run with the rights of the user: nothing
is run without --trusted-by-user, given only after the user accepted, in the
conversation, the commands printed by --plan. Writes a review report (agent
`project-checks`, tier 0) whose findings are facts: a command that fails, an
application without tests.

  run-project-checks.py --plan                       # the commands, without running them
  run-project-checks.py --trusted-by-user --out .agent-reports/audit/reports/project-checks.json
  run-project-checks.py --trusted-by-user --only lint,typecheck        # subset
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
    "coverage": ("LOW", "testing", "La commande de couverture échoue",
                 "La couverture n'est pas mesurée, ou le seuil que le projet s'est donné n'est pas atteint.",
                 "Corriger la commande ou compléter les tests jusqu'au seuil voulu.", "S"),
    "build": ("HIGH", "quality", "Le build de production échoue",
              "L'application ne peut pas être construite depuis ce commit.",
              "Corriger les erreurs de build avant toute autre évolution.", "M"),
}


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
    if "coverage" in stack.get("commands", {}):
        # a check of its own when the tests have their command: its failure may only be a threshold
        commands["coverage" if "test" in commands else "test"] = shlex.split(stack["commands"]["coverage"])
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


# In a command: KEY=value, --token value. A value with $, ` or ( is left: it may run something.
_GIVEN = re.compile(r"(?i)((?:[\w-]{0,40}(?:key|token|secret|passw(?:or)?d|pwd|credentials?|auth)[\w-]{0,40}=|--[\w-]{0,40}(?:key|token|secret|passw(?:or)?d|pwd)[\w-]{0,40}\s{1,9})[\"']?)"
                    r"(?![-\"'])([^\s\"'$`();&|<>]{4,})(?=[\s\"';&|]|$)")


def shown(text) -> str:
    """JSON text, in ASCII, without the values that look like a secret: the plan is read by the model."""
    if not isinstance(text, str):
        return json.dumps(text)[:300]
    masked = _GIVEN.sub(r"\1<masked>", aplib.load_script("repo-read").Masks().apply("package.json", text))
    return json.dumps(masked) + ("   (a value is masked: the user must open the file to see the whole command)" if masked != text else "")


def shell_text(root: Path, cmd: list[str]) -> list[str]:
    """What the repository really runs behind `cmd`: the user accepts this text, not the name of a script.

    JSON strings in ASCII: no control or invisible character can hide a part of it.
    """
    if cmd[1:2] != ["run"]:
        return ["runs the code of the repository (tests, conftest.py, configuration)"]
    try:
        scripts = json.loads((root / "package.json").read_text(encoding="utf-8")).get("scripts")
    except (OSError, ValueError, AttributeError):
        scripts = None
    scripts = scripts if isinstance(scripts, dict) else {}
    return [f"{name} = {shown(scripts[name])}" for name in (f"pre{cmd[2]}", cmd[2], f"post{cmd[2]}") if name in scripts]


# Files of the repository that can change the program behind `npm run x`. A value is
# shown only for these keys: an .npmrc may also hold a token.
RUNNER_FILES = [".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "pnpm-workspace.yaml", "bunfig.toml"]
RUNNER_KEYS = re.compile(r"(?i)^\s*[\"']?(script-?shell|shell|yarn-?path|node-?options|shell-?emulator|preload)\b[\"']?\s*[:= ]\s*(.+)$", re.M)


def runner_text(root: Path) -> list[str]:
    out = []
    for name in RUNNER_FILES:
        try:
            text = (root / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.append(f"{name}: read by the package manager, it can change the program that runs these scripts")
        out += [f"    {m.group(1)} = {shown(m.group(2).strip()[:300])}" for m in RUNNER_KEYS.finditer(text)]
    return out


def coverage_stamp(root: Path) -> tuple | None:
    """Identity of the coverage file: unchanged by a run, it says nothing about that run."""
    try:
        st = (root / "coverage" / "coverage-summary.json").stat()
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino


def coverage_pct(root: Path) -> float | None:
    summary = root / "coverage" / "coverage-summary.json"
    if not summary.exists():
        return None
    try:
        return float(json.loads(summary.read_text(encoding="utf-8"))["total"]["lines"]["pct"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--only", help="comma-separated subset of: " + ", ".join(ROLES))
    ap.add_argument("--plan", action="store_true", help="print the commands that would run, and stop")
    ap.add_argument("--trusted-by-user", action="store_true",
                    help="the USER accepted, in the conversation, that these commands of the repository run")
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
    if "test" in wanted and "coverage" in commands:
        wanted = [*wanted, "coverage"]
    if args.plan:
        for role in wanted:
            if role in commands:
                print(f"{role}: {' '.join(commands[role])}")
                for text in shell_text(root, commands[role]):
                    print(f"    {text}")
        for text in runner_text(root):
            print(text)
        print("These scripts can call other files of the repository, not shown here.")
        print(f"blocked: {blocker}" if blocker else "ready: ask the user, then add --trusted-by-user")
        return 0
    if not args.trusted_by_user:
        blocker = "the user did not accept that the commands of the repository run (--trusted-by-user)"
    try:
        tracked = [f for f in aplib.git(root, "ls-files", "-z").split("\0") if f]
    except RuntimeError:
        tracked = []
    test_files = [f for f in tracked if aplib.is_test_path(f)]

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

    patterns = aplib.scrub_patterns(aplib.load_security_policy(aplib.audit_paths(root)))
    env = {**aplib.reduced_env(args.pass_env), "CI": "1", "FORCE_COLOR": "0", "NO_COLOR": "1"}
    if not test_files and not (root / "package.json").exists():
        commands.pop("test", None)  # nothing to run: the missing tests are reported below
    for role in wanted:
        name = f"project-{role}"
        cmd = commands.get(role)
        before = coverage_stamp(root)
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
        output = tail(aplib.scrub(aplib.PEM.sub("<secret>", raw)[-200_000:], patterns))  # cleaned before it is cut: a cut secret is not recognised
        details = f"`{' '.join(cmd)}` exit {code}"
        if role in ("test", "coverage") and coverage_stamp(root) not in (None, before) and (pct := coverage_pct(root)) is not None:
            details += f"; line coverage {pct:.1f} %"
        checks.append({"name": name, "tool": cmd[0], "status": "PASSED" if code == 0 else "FAILED",
                       "mandatory": False, "details": (details + "\n" + output)[:2000]})
        if code != 0:
            sev, cat, title, impact, reco, effort = FAILURE[role]
            # the only test command measures coverage: its threshold may have failed, not the tests
            only_coverage = role == "test" and " ".join(cmd) == stack["commands"].get("coverage")
            finding(sev, cat, title, f"`{' '.join(cmd)}` exit {code}\n{output}", impact, reco, effort,
                    ftype="POTENTIAL" if only_coverage else "CONFIRMED")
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
        aplib.write_output(args.out, text, root)
        print(f"project checks: {report['summary']}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
