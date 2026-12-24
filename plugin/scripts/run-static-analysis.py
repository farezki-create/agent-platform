#!/usr/bin/env python3
"""Deterministic static analysis feeding the reviewers and the Quality Gate.

Always runs the built-in secret scanner (mandatory check `secret-scan`) on
the lines added by the change. Runs external tools only when installed and
relevant: Gitleaks, Semgrep, Trivy (security), SQLFluff, Squawk (PostgreSQL),
TFLint, Checkov (IaC). A missing tool is reported as SKIPPED, never PASSED.
Writes a review report (agent `static-analysis`, tier 0).

  run-static-analysis.py --base origin/main --head HEAD --out .agent-reports/static-analysis.json

Audit mode (`--all`): every file tracked by git is scanned, not only a diff.
Known vulnerabilities of the dependencies: see run-deps-audit.py.

  run-static-analysis.py --all --out .agent-reports/audit/reports/static-analysis.json
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

TIMEOUT = 600


def redact(value: str) -> str:
    return value[:4] + "***" if len(value) > 4 else "***"


def secret_scan(changes: list[dict], policy: dict, whole_files: bool = False) -> tuple[list[dict], dict]:
    patterns = [(p["id"], re.compile(p["regex"]), p["severity"]) for p in policy["secret_patterns"]]
    allow = policy.get("secret_scan_allowlist_paths", [])
    findings = []
    for ch in changes:
        if ch["status"] == "deleted" or aplib.match_any(ch["path"], allow):
            continue
        for idx, line in enumerate(ch.get("added", []), start=1):
            for pid, rx, sev in patterns:
                m = rx.search(line)
                if not m:
                    continue
                findings.append({
                    "id": f"SAST-{len(findings) + 1:03d}", "severity": sev, "category": "secrets",
                    "title": f"Possible secret committed ({pid})", "file": ch["path"],
                    "line": idx if whole_files else None,
                    "evidence": (f"line {idx} contains `{redact(m.group(0))}` (redacted)" if whole_files else
                                 f"added line #{idx} of the diff contains `{redact(m.group(0))}` (redacted)"),
                    "impact": "A credential in the repository history can be extracted by anyone with read access.",
                    "recommendation": "Remove it from the change, revoke/rotate the credential, load it from a secret manager or environment variable.",
                    "confidence": "MEDIUM", "finding_type": "POTENTIAL", "blocking": True,
                    "tool": "builtin-secret-scan", "cwe": "CWE-798",
                })
                break
    status = "FAILED" if findings else "PASSED"
    where = "tracked files" if whole_files else "added lines"
    return findings, {"name": "secret-scan", "tool": "builtin", "status": status, "mandatory": True,
                      "details": f"{len(findings)} potential secret(s) in {where}"}


_ENV_VALUE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*[\"']?[^\s\"'#]")


def env_files(changes: list[dict]) -> list[dict]:
    """Tracked .env files with values. The audit does not give them to a model: only this report names them."""
    out = []
    for ch in changes:
        names = sorted({m.group(1) for ln in ch["added"] if (m := _ENV_VALUE.match(ln))}) if aplib.is_env_file(ch["path"]) else []
        if names:
            out.append({
                "id": "SAST-000", "severity": "MEDIUM", "category": "security",
                "title": "Environment file tracked by git", "file": ch["path"], "line": None,
                "evidence": f"{len(names)} variable(s) with a value (values not shown): {', '.join(names)}"[:1000],
                "impact": "If one of these values is a key or a password, anyone who can read the repository has it, history included.",
                "recommendation": "Keep only an example file without values in git; rotate any real credential it held.",
                "confidence": "MEDIUM", "finding_type": "POTENTIAL", "blocking": False,
                "tool": "builtin-env-files", "cwe": "CWE-538"})
    return out


def collect_repo_content(root: Path, max_bytes: int = 1_000_000) -> tuple[list[dict], list[str]]:
    """Every tracked text file as a change whose added lines are its content."""
    changes, notes = [], []
    skipped = 0
    for rel in filter(None, aplib.git(root, "ls-files", "-z").split("\0")):
        path = root / rel
        if path.is_symlink() or not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            skipped += 1
            continue
        if len(data) > max_bytes or b"\0" in data[:8000]:
            skipped += 1
            continue
        changes.append({"status": "existing", "old_path": None, "path": rel,
                        "added": data.decode("utf-8", errors="replace").splitlines(), "removed": []})
    if skipped:
        notes.append(f"{skipped} binary or oversized file(s) not scanned for secrets")
    return changes, notes


TIMED_OUT = 124


def _run(cmd: list[str], cwd: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, errors="replace",
                              timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, TIMED_OUT, "", f"no answer after {TIMEOUT} s")


def _arg(path: str) -> str:
    """A file name of the repository as an argument: never read as an option by the tool."""
    return f"./{path}"


def run_external(root: Path, changed: list[str], tmp: Path,
                 whole_repo: bool = False, trusted: bool = False) -> tuple[list[dict], list[dict], list[str]]:
    """External tools, when installed.

    The tools get a reduced environment. Unless `trusted` (--trust-config), they do
    not get the configuration of the repository or of the reviewed branch; those
    that would still load it (it can name code to run) are skipped.
    whole_repo (audit): every file, not only the changed ones.
    """
    findings, checks, limits = [], [], []
    env = aplib.reduced_env()  # never the tokens of the session, even on a trusted branch
    if not trusted:
        for name in (".gitleaksignore", ".semgrepignore", ".squawk.toml"):
            if (root / name).exists():
                limits.append(f"The repository has a {name}: the paths, rules or results it leaves out may be missing here.")
    sql = [f for f in changed if f.endswith(".sql") and (root / f).exists()]
    migrations = [f for f in sql if "/migrations/" in f]
    tf_dirs = sorted({str(Path(f).parent) for f in changed if f.endswith((".tf", ".tfvars")) and (root / f).exists()})
    code = [f for f in changed if (root / f).exists() and f.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql", ".go", ".java"))]

    def skipped(name, tool, why):
        checks.append({"name": name, "tool": tool, "status": "SKIPPED", "mandatory": False, "details": why})

    # Gitleaks (whole working tree, redacted)
    if shutil.which("gitleaks"):
        out = tmp / "gitleaks.json"
        neutral = []
        if not trusted:  # else gitleaks reads the .gitleaks.toml of the repository
            (tmp / "gitleaks.toml").write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
            neutral = ["--config", str(tmp / "gitleaks.toml")]
        p = _run(["gitleaks", "detect", "--no-banner", "--redact", "--no-git", "--source", ".",
                  "--report-format", "json", "--report-path", str(out), *neutral], root, env)
        try:
            items = json.loads(out.read_text()) if out.exists() else []
            for it in items:
                if it.get("File") not in changed:
                    continue
                findings.append({"id": f"SAST-{100 + len(findings):03d}", "severity": "CRITICAL",
                                 "category": "secrets", "title": f"Gitleaks: {it.get('RuleID')}",
                                 "file": it.get("File"), "line": it.get("StartLine") or None,
                                 "evidence": "secret detected by gitleaks (value redacted)",
                                 "impact": "Credential exposure.", "recommendation": "Rotate the secret and remove it from the code.",
                                 "confidence": "HIGH", "finding_type": "CONFIRMED", "blocking": True, "tool": "gitleaks"})
            checks.append({"name": "secrets-gitleaks", "tool": "gitleaks",
                           "status": "FAILED" if p.returncode == 1 else ("PASSED" if p.returncode == 0 else "ERROR"),
                           "mandatory": False, "details": f"exit {p.returncode}"})
        except json.JSONDecodeError:
            checks.append({"name": "secrets-gitleaks", "tool": "gitleaks", "status": "ERROR", "mandatory": False,
                           "details": "unreadable report"})
    else:
        skipped("secrets-gitleaks", "gitleaks", "gitleaks not installed")

    # Semgrep on changed code files
    if shutil.which("semgrep") and code:
        p = _run(["semgrep", "scan", "--config", "p/default", "--json", "--quiet", "--metrics", "off",
                  *(["."] if whole_repo else map(_arg, code))], root, env)
        try:
            res = json.loads(p.stdout or "{}")
            sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
            for r in res.get("results", []):
                findings.append({"id": f"SAST-{200 + len(findings):03d}",
                                 "severity": sev.get(r.get("extra", {}).get("severity"), "MEDIUM"),
                                 "category": "security", "title": f"Semgrep: {r.get('check_id', '')[-120:]}",
                                 "file": (r.get("path") or "").removeprefix("./") or None, "line": r.get("start", {}).get("line"),
                                 # never the lines of code: they may be those of a key or data file
                                 "evidence": "semgrep: rule matched at this line (read the file for the code)",
                                 "impact": (r.get("extra", {}).get("message") or "")[:500] or "See rule.",
                                 "recommendation": "Apply the fix suggested by the rule or justify a false positive.",
                                 "confidence": "MEDIUM", "finding_type": "POTENTIAL", "blocking": False, "tool": "semgrep"})
            n, errs = len(res.get("results", [])), res.get("errors", [])
            broken = p.returncode not in (0, 1) or "results" not in res  # did not run: never PASSED
            checks.append({"name": "sast-semgrep", "tool": "semgrep",
                           "status": "ERROR" if broken else ("FAILED" if n else "PASSED"), "mandatory": False,
                           "details": f"exit {p.returncode}, {n} result(s), {len(errs)} error(s) {p.stderr[-200:]}".strip()})
            if broken or errs:
                limits.append(f"Semgrep did not analyse everything (exit {p.returncode}, {len(errs)} error(s)).")
        except json.JSONDecodeError:
            checks.append({"name": "sast-semgrep", "tool": "semgrep", "status": "ERROR", "mandatory": False,
                           "details": p.stderr[-300:]})
    else:
        skipped("sast-semgrep", "semgrep", "semgrep not installed" if code else "no code file changed")

    # Trivy (dependencies, misconfig)
    if shutil.which("trivy"):
        # trivy reads trivy.yaml and .trivyignore in the current directory
        p = _run(["trivy", "fs", "--format", "json", "--quiet", "--scanners", "vuln,misconfig",
                  # a pom.xml may name servers: not asked when the repository is not trusted
                  *(["."] if trusted else ["--offline-scan", str(root)])], root if trusted else tmp, env)
        try:
            res = json.loads(p.stdout or "{}")
            n = bad = 0
            for target in res.get("Results", []) or []:
                for v in target.get("Vulnerabilities", []) or []:
                    if v.get("Severity") not in ("CRITICAL", "HIGH"):
                        continue
                    n += 1
                    findings.append({"id": f"SAST-{300 + len(findings):03d}", "severity": v["Severity"],
                                     "category": "supply-chain",
                                     "title": f"{v.get('VulnerabilityID')} in {v.get('PkgName')} {v.get('InstalledVersion')}",
                                     "file": target.get("Target"), "line": None,
                                     "evidence": f"trivy: {v.get('Title', '')[:300]}",
                                     "impact": "Known vulnerability in a dependency.",
                                     "recommendation": f"Upgrade to {v.get('FixedVersion') or 'a fixed version'}.",
                                     "confidence": "HIGH", "finding_type": "CONFIRMED", "blocking": True, "tool": "trivy"})
                for v in target.get("Misconfigurations", []) or []:
                    if v.get("Severity") not in ("CRITICAL", "HIGH") or v.get("Status", "FAIL") != "FAIL" \
                            or target.get("Target") not in changed:
                        continue
                    bad += 1
                    findings.append({"id": f"SAST-{300 + len(findings):03d}", "severity": v["Severity"], "category": "iac",
                                     "title": f"{v.get('ID')}: {v.get('Title', '')}"[:200], "file": target.get("Target"),
                                     "line": (v.get("CauseMetadata") or {}).get("StartLine") or None,
                                     "evidence": f"trivy: {v.get('Message') or v.get('Title', '')}"[:500],
                                     "impact": (v.get("Description") or "Insecure infrastructure setting.")[:500],
                                     "recommendation": (v.get("Resolution") or "Apply the fix described by the rule.")[:500],
                                     "confidence": "HIGH", "finding_type": "POTENTIAL", "blocking": False, "tool": "trivy"})
            checks.append({"name": "deps-trivy", "tool": "trivy", "status": "FAILED" if n else ("PASSED" if p.returncode == 0 else "ERROR"),
                           "mandatory": False, "details": f"{n} HIGH/CRITICAL vulnerabilities"})
            checks.append({"name": "iac-trivy", "tool": "trivy", "status": "FAILED" if bad else ("PASSED" if p.returncode == 0 else "ERROR"),
                           "mandatory": False, "details": f"{bad} HIGH/CRITICAL misconfiguration(s) in the files examined"})
        except json.JSONDecodeError:
            checks.append({"name": "deps-trivy", "tool": "trivy", "status": "ERROR", "mandatory": False,
                           "details": p.stderr[-300:]})
    else:
        skipped("deps-trivy", "trivy", "trivy not installed")

    # Database and IaC linters: status only, interpreted by the specialists.
    not_trusted = "not run without --trust-config: it loads the configuration of the repository, which can name code to run"
    for name, tool, files, cmd in [
        # --library-path none: a comment of a .sql file can otherwise name Python modules to import
        ("sql-sqlfluff", "sqlfluff", sql, ["sqlfluff", "lint", "--dialect", "postgres", "--format", "json",
                                           "--library-path", "none"]),
        ("migration-squawk", "squawk", migrations, ["squawk", "--reporter", "json"]),
    ]:
        if not files:
            continue
        if not trusted and tool == "sqlfluff":  # comments of the .sql files are configuration too
            skipped(name, tool, not_trusted)
            limits.append(f"{tool} not run: it needs --trust-config (its configuration can name code to run).")
            continue
        if shutil.which(tool):
            p = _run(cmd + [_arg(f) for f in files], root, env)
            checks.append({"name": name, "tool": tool, "status": "ERROR" if p.returncode == TIMED_OUT else "PASSED" if p.returncode == 0 else "FAILED",
                           "mandatory": False, "details": (p.stdout or p.stderr)[-1500:]})
        else:
            skipped(name, tool, f"{tool} not installed")
    for name, tool, cmdf in [("iac-tflint", "tflint", lambda d: ["tflint", f"--chdir={_arg(d)}", "--format", "compact"]),
                             ("iac-checkov", "checkov", lambda d: ["checkov", "-d", _arg(d), "--compact", "--quiet"])]:
        if not tf_dirs:
            continue
        if not trusted:
            skipped(name, tool, not_trusted)
            limits.append(f"{tool} not run: it needs --trust-config (its configuration can name code to run).")
            continue
        if not shutil.which(tool):
            skipped(name, tool, f"{tool} not installed")
            continue
        outs, ok = [], True
        for d in tf_dirs:
            p = _run(cmdf(d), root, env)
            ok = ok and p.returncode == 0
            outs.append(f"[{d}] exit {p.returncode}: {(p.stdout or p.stderr)[-400:]}")
        checks.append({"name": name, "tool": tool, "status": "PASSED" if ok else "FAILED",
                       "mandatory": False, "details": "\n".join(outs)[-1500:]})
    limits.append("CodeQL is not run locally: use GitHub code scanning results.")
    return findings, checks, limits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--base")
    ap.add_argument("--head")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--changes-json", type=Path)
    ap.add_argument("--commit")
    ap.add_argument("--all", action="store_true", help="audit: scan every tracked file instead of a diff")
    ap.add_argument("--trust-config", action="store_true",
                    help="the USER trusts this branch: SQLFluff, TFLint and Checkov run with its configuration (it can name code to run)")
    ap.add_argument("--no-external", action="store_true", help="built-in checks only")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    paths = aplib.audit_paths(root) if args.all else aplib.platform_paths(root)
    sec_policy = aplib.load_security_policy(paths)
    review_policy = aplib.load_review_policy(paths)
    di = aplib.load_script("detect-impact")
    limitations: list[str] = []
    if args.all:
        changes, notes = collect_repo_content(root)
        limitations += notes
        commit = args.commit or aplib.head_sha(root)
    elif args.changes_json:
        data = aplib.load_json(args.changes_json)
        changes = data["changes"] if isinstance(data, dict) else data
        for ch in changes:
            ch.setdefault("status", "modified")
            ch.setdefault("added", [])
        commit = args.commit or (data.get("commit_sha") if isinstance(data, dict) else None)
    else:
        sec_policy, limitations = aplib.approved_security_policy(paths, args.base or "HEAD")
        changes, notes = di.collect_git_changes(root, args.base, args.head, args.staged,
                                                int(review_policy["routing"].get("max_diff_bytes", 5_000_000)))
        limitations += notes
        commit = args.commit or aplib.head_sha(root, args.head or "HEAD")
    findings, secret_check = secret_scan(changes, sec_policy, whole_files=args.all)
    if args.all:
        findings += env_files(changes)
    allow = sec_policy.get("secret_scan_allowlist_paths") or []
    left_out = [ch["path"] for ch in changes if ch["status"] != "deleted" and aplib.match_any(ch["path"], allow)]
    if notes_trunc := [n for n in limitations if "content not analysed" in n]:
        secret_check.update(status="ERROR", details="diff not scanned: " + notes_trunc[0])
    if binary := [ch["path"] for ch in changes if ch.get("binary")]:
        secret_check["details"] += f"; {len(binary)} binary or oversized file(s) not scanned"
    if left_out:
        secret_check["details"] += f"; {len(left_out)} file(s) left out by secret_scan_allowlist_paths"
    for names, why in ((binary, "binary or oversized"), (left_out, "secret_scan_allowlist_paths")):
        if names:  # a report accepts 2000 characters per line: ten names, and the end of the long ones
            shown = ", ".join(json.dumps(p if len(p) <= 90 else "..." + p[-90:], ensure_ascii=False) for p in names[:10])
            more = f" and {len(names) - 10} more" if len(names) > 10 else ""
            limitations.append(f"{len(names)} file(s) not scanned for secrets ({why}){more}: {shown}"[:1990])
    checks = [secret_check]
    if not args.no_external:
        with tempfile.TemporaryDirectory() as tmp:
            ext_f, ext_c, ext_l = run_external(root, [c["path"] for c in changes if c["status"] != "deleted"],
                                               Path(tmp), whole_repo=args.all, trusted=args.trust_config)
        if args.all:  # one key seen by both scanners is one finding, whatever is installed
            seen = {(f["file"], f["line"]) for f in ext_f if f["tool"] == "gitleaks"}
            findings = [f for f in findings if (f["file"], f["line"]) not in seen]
        findings += ext_f
        checks += ext_c
        limitations += ext_l
    # the reviewers read this report: what the tools quote is cleaned like production evidence
    patterns = aplib.scrub_patterns(sec_policy)
    for item, keys in [(f, ("evidence", "impact", "title", "recommendation")) for f in findings] + [(c, ("details",)) for c in checks]:
        item.update({k: aplib.scrub(item[k], patterns) for k in keys if item.get(k)})
    for i, f in enumerate(findings, start=1):
        f["id"] = f"SAST-{i:03d}"
    blocking = any(f["blocking"] or f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    report = {
        "schema_version": "1.0", "agent": "static-analysis", "tier": 0,
        "commit_sha": commit or "0000000",
        "status": "INCOMPLETE" if secret_check["status"] == "ERROR" else ("FAIL" if blocking else "PASS"),
        "summary": f"{len(findings)} finding(s) from deterministic tools; "
                   f"{sum(1 for c in checks if c['status'] == 'SKIPPED')} check(s) skipped.",
        "findings": findings, "checks_executed": checks, "limitations": limitations,
    }
    text = aplib.dump_json(report)
    if args.out:
        aplib.write_output(args.out, text, root)
        print(f"static analysis: {report['status']} ({len(findings)} finding(s))", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
