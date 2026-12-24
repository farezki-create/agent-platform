#!/usr/bin/env python3
"""Deterministic static analysis feeding the reviewers and the Quality Gate.

Always runs the built-in secret scanner (mandatory check `secret-scan`) on
the lines added by the change. Runs external tools only when installed and
relevant: Gitleaks, Semgrep, Trivy (security), SQLFluff, Squawk (PostgreSQL),
TFLint, Checkov (IaC). A missing tool is reported as SKIPPED, never PASSED.
Writes a review report (agent `static-analysis`, tier 0).

  run-static-analysis.py --base origin/main --head HEAD --out .agent-reports/static-analysis.json

Audit mode (`--all`): every file tracked by git is scanned, not only a diff.
`--deps-audit` adds `npm audit` (asks the npm registry about the versions of
the lock file; nothing else is sent).

  run-static-analysis.py --all --deps-audit --out .agent-reports/audit/reports/static-analysis.json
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


NPM_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW", "info": "INFO"}


def deps_audit(root: Path) -> tuple[list[dict], list[dict], list[str]]:
    """Known vulnerabilities of the locked dependencies (npm audit)."""
    findings, checks, limits = [], [], []
    name = "deps-npm-audit"
    if not (root / "package.json").exists():
        return findings, checks, limits
    if not (root / "package-lock.json").exists():
        checks.append({"name": name, "tool": "npm", "status": "SKIPPED", "mandatory": False,
                       "details": "no package-lock.json (pnpm, yarn or bun lock files are not audited here)"})
        limits.append("Dependency vulnerabilities not checked: no package-lock.json (Trivy covers other lock files when installed).")
        return findings, checks, limits
    if not shutil.which("npm"):
        checks.append({"name": name, "tool": "npm", "status": "SKIPPED", "mandatory": False, "details": "npm not installed"})
        return findings, checks, limits
    try:
        p = _run(["npm", "audit", "--json", "--package-lock-only"], root)
        res = json.loads(p.stdout or "{}")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        checks.append({"name": name, "tool": "npm", "status": "ERROR", "mandatory": False, "details": str(exc)[:300]})
        return findings, checks, limits
    if "error" in res or "vulnerabilities" not in res:
        detail = json.dumps(res.get("error") or res)[:300]
        checks.append({"name": name, "tool": "npm", "status": "ERROR", "mandatory": False, "details": detail})
        limits.append("Dependency vulnerabilities not checked: npm audit failed (registry unreachable?).")
        return findings, checks, limits
    vulns = res["vulnerabilities"]
    for pkg in sorted(vulns, key=lambda k: (aplib.SEVERITY_RANK[NPM_SEVERITY.get(vulns[k].get("severity"), "INFO")], k)):
        v = vulns[pkg]
        sev = NPM_SEVERITY.get(v.get("severity"), "INFO")
        if sev in ("LOW", "INFO") or len(findings) >= 50:
            continue
        titles = [x.get("title") for x in v.get("via", []) if isinstance(x, dict) and x.get("title")]
        fix = v.get("fixAvailable")
        fix_txt = (f"Upgrade {fix.get('name')} to {fix.get('version')}." if isinstance(fix, dict)
                   else "Run `npm audit fix`." if fix else "No fixed version yet: replace the package or mitigate.")
        findings.append({"id": "SAST-000", "severity": sev, "category": "supply-chain",
                         "title": f"Vulnerable dependency {pkg} ({v.get('range', '')})"[:300],
                         "file": "package-lock.json", "line": None,
                         "evidence": ("npm audit: " + ("; ".join(titles) or "transitive vulnerability"))[:1000],
                         "impact": "Known vulnerability in a " + ("direct" if v.get("isDirect") else "transitive") + " dependency.",
                         "recommendation": fix_txt, "confidence": "HIGH", "finding_type": "CONFIRMED",
                         "blocking": sev in ("CRITICAL", "HIGH"), "tool": "npm-audit"})
    total = res.get("metadata", {}).get("vulnerabilities", {})
    checks.append({"name": name, "tool": "npm", "status": "FAILED" if findings else "PASSED", "mandatory": False,
                   "details": ", ".join(f"{k} {v}" for k, v in total.items() if k != "total") or f"{len(vulns)} package(s)"})
    return findings, checks, limits


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT, check=False)


def run_external(root: Path, changed: list[str], tmp: Path,
                 whole_repo: bool = False) -> tuple[list[dict], list[dict], list[str]]:
    findings, checks, limits = [], [], []
    sql = [f for f in changed if f.endswith(".sql") and (root / f).exists()]
    migrations = [f for f in sql if "/migrations/" in f]
    tf_dirs = sorted({str(Path(f).parent) for f in changed if f.endswith((".tf", ".tfvars")) and (root / f).exists()})
    code = [f for f in changed if (root / f).exists() and f.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql", ".go", ".java"))]

    def skipped(name, tool, why):
        checks.append({"name": name, "tool": tool, "status": "SKIPPED", "mandatory": False, "details": why})

    # Gitleaks (whole working tree, redacted)
    if shutil.which("gitleaks"):
        out = tmp / "gitleaks.json"
        p = _run(["gitleaks", "detect", "--no-banner", "--redact", "--no-git", "--source", ".",
                  "--report-format", "json", "--report-path", str(out)], root)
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
        p = _run(["semgrep", "scan", "--config", "auto", "--json", "--quiet", "--metrics", "off",
                  *(["."] if whole_repo else code)], root)
        try:
            res = json.loads(p.stdout or "{}")
            sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
            for r in res.get("results", []):
                findings.append({"id": f"SAST-{200 + len(findings):03d}",
                                 "severity": sev.get(r.get("extra", {}).get("severity"), "MEDIUM"),
                                 "category": "security", "title": f"Semgrep: {r.get('check_id', '')[-120:]}",
                                 "file": r.get("path"), "line": r.get("start", {}).get("line"),
                                 "evidence": (r.get("extra", {}).get("lines") or "see semgrep output")[:500],
                                 "impact": (r.get("extra", {}).get("message") or "")[:500] or "See rule.",
                                 "recommendation": "Apply the fix suggested by the rule or justify a false positive.",
                                 "confidence": "MEDIUM", "finding_type": "POTENTIAL", "blocking": False, "tool": "semgrep"})
            checks.append({"name": "sast-semgrep", "tool": "semgrep", "status": "PASSED" if not res.get("results") else "FAILED",
                           "mandatory": False, "details": f"{len(res.get('results', []))} result(s)"})
        except json.JSONDecodeError:
            checks.append({"name": "sast-semgrep", "tool": "semgrep", "status": "ERROR", "mandatory": False,
                           "details": p.stderr[-300:]})
    else:
        skipped("sast-semgrep", "semgrep", "semgrep not installed" if code else "no code file changed")

    # Trivy (dependencies, misconfig)
    if shutil.which("trivy"):
        p = _run(["trivy", "fs", "--format", "json", "--quiet", "--scanners", "vuln,misconfig", "."], root)
        try:
            res = json.loads(p.stdout or "{}")
            n = 0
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
            checks.append({"name": "deps-trivy", "tool": "trivy", "status": "FAILED" if n else "PASSED",
                           "mandatory": False, "details": f"{n} HIGH/CRITICAL vulnerabilities"})
        except json.JSONDecodeError:
            checks.append({"name": "deps-trivy", "tool": "trivy", "status": "ERROR", "mandatory": False,
                           "details": p.stderr[-300:]})
    else:
        skipped("deps-trivy", "trivy", "trivy not installed")

    # Database and IaC linters: status only, interpreted by the specialists.
    for name, tool, files, cmd in [
        ("sql-sqlfluff", "sqlfluff", sql, ["sqlfluff", "lint", "--dialect", "postgres", "--format", "json"]),
        ("migration-squawk", "squawk", migrations, ["squawk", "--reporter", "json"]),
    ]:
        if not files:
            continue
        if shutil.which(tool):
            p = _run(cmd + files, root)
            checks.append({"name": name, "tool": tool, "status": "PASSED" if p.returncode == 0 else "FAILED",
                           "mandatory": False, "details": (p.stdout or p.stderr)[-1500:]})
        else:
            skipped(name, tool, f"{tool} not installed")
    for name, tool, cmdf in [("iac-tflint", "tflint", lambda d: ["tflint", "--chdir", d, "--format", "compact"]),
                             ("iac-checkov", "checkov", lambda d: ["checkov", "-d", d, "--compact", "--quiet"])]:
        if not tf_dirs:
            continue
        if not shutil.which(tool):
            skipped(name, tool, f"{tool} not installed")
            continue
        outs, ok = [], True
        for d in tf_dirs:
            p = _run(cmdf(d), root)
            ok = ok and p.returncode == 0
            outs.append(f"[{d}] exit {p.returncode}: {(p.stdout or p.stderr)[-400:]}")
        checks.append({"name": name, "tool": tool, "status": "PASSED" if ok else "FAILED",
                       "mandatory": False, "details": "\n".join(outs)[-1500:]})
    limits.append("CodeQL is not run locally: use GitHub code scanning results.")
    return findings, checks, limits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--base")
    ap.add_argument("--head")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--changes-json", type=Path)
    ap.add_argument("--commit")
    ap.add_argument("--all", action="store_true", help="audit: scan every tracked file instead of a diff")
    ap.add_argument("--deps-audit", action="store_true", help="also run `npm audit` (queries the npm registry)")
    ap.add_argument("--no-external", action="store_true", help="built-in checks only")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    paths = aplib.platform_paths(root)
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
        changes, notes = di.collect_git_changes(root, args.base, args.head, args.staged,
                                                int(review_policy["routing"].get("max_diff_bytes", 5_000_000)))
        limitations += notes
        commit = args.commit or aplib.head_sha(root, args.head or "HEAD")
    findings, secret_check = secret_scan(changes, sec_policy, whole_files=args.all)
    if notes_trunc := [n for n in limitations if "larger than" in n]:
        secret_check.update(status="ERROR", details="diff too large to scan: " + notes_trunc[0])
    checks = [secret_check]
    if not args.no_external:
        with tempfile.TemporaryDirectory() as tmp:
            ext_f, ext_c, ext_l = run_external(root, [c["path"] for c in changes if c["status"] != "deleted"],
                                               Path(tmp), whole_repo=args.all)
        findings += ext_f
        checks += ext_c
        limitations += ext_l
    if args.deps_audit:
        dep_f, dep_c, dep_l = deps_audit(root)
        findings += dep_f
        checks += dep_c
        limitations += dep_l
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
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"static analysis: {report['status']} ({len(findings)} finding(s))", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
