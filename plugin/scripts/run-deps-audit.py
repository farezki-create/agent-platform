#!/usr/bin/env python3
"""Known vulnerabilities of the locked npm dependencies (`npm audit`).

Audit only, run by the main agent. This is a separate script on purpose: it
uses the network, as live-evidence.py --probe and some tools of run-static-analysis.py
(Semgrep, Trivy) also do. Review agents may run none of them.

The audited repository is untrusted. npm reads the `.npmrc` of the directory
it runs in and expands ${VARIABLES} in it, so running it inside the repository
would let that repository send environment variables to a server it chooses.
Therefore:
- npm runs in an empty temporary directory that receives only package.json
  and package-lock.json;
- the registry is imposed (--registry, chosen by the user, never by the
  repository) and the user and global npm configurations are ignored;
- npm gets a minimal environment, without any key or token.
What leaves the machine: the names and versions of the locked packages.

  run-deps-audit.py --out .agent-reports/audit/reports/deps-audit.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

REGISTRY = "https://registry.npmjs.org/"
TIMEOUT = 180
MAX_FINDINGS = 50
NPM_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW", "info": "INFO"}
KEPT_ENV = ["PATH", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
            "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SYSTEMROOT"]


def npm_audit(root: Path, registry: str) -> dict:
    """Parsed output of npm audit. Raises RuntimeError when there is no usable answer."""
    with tempfile.TemporaryDirectory(prefix="deps-audit-") as tmp:
        work, home = Path(tmp) / "work", Path(tmp) / "home"
        work.mkdir()
        home.mkdir()
        for name in ("package.json", "package-lock.json"):
            src = root / name
            if src.is_symlink():
                raise RuntimeError(f"{name} is a symbolic link: refused")
            try:
                data = json.loads(src.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuntimeError(f"{name} is unreadable: {exc}") from exc
            (work / name).write_text(json.dumps(data), encoding="utf-8")
        for name in ("user.npmrc", "global.npmrc"):
            (home / name).write_text("", encoding="utf-8")
        env = {k: os.environ[k] for k in KEPT_ENV if k in os.environ}
        env.update(HOME=str(home), USERPROFILE=str(home))
        cmd = ["npm", "audit", "--json", "--package-lock-only", "--ignore-scripts", f"--registry={registry}",
               f"--userconfig={home / 'user.npmrc'}", f"--globalconfig={home / 'global.npmrc'}",
               f"--cache={home / 'cache'}"]
        try:
            p = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, errors="replace",
                               timeout=TIMEOUT, check=False)
            res = json.loads(p.stdout or "{}")
        except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(str(exc)[:300]) from exc
    if not isinstance(res, dict) or "vulnerabilities" not in res:
        raise RuntimeError(json.dumps(res.get("error") or res)[:300] if isinstance(res, dict) else "unexpected answer")
    return res


def findings_of(res: dict) -> tuple[list[dict], int]:
    """(findings of severity MEDIUM or more, number of findings left out by the limit)."""
    out = []
    vulns = res["vulnerabilities"]
    for pkg in sorted(vulns, key=lambda k: (aplib.SEVERITY_RANK[NPM_SEVERITY.get(vulns[k].get("severity"), "INFO")], k)):
        v = vulns[pkg]
        sev = NPM_SEVERITY.get(v.get("severity"), "INFO")
        if sev in ("LOW", "INFO"):
            continue
        titles = [x.get("title") for x in v.get("via", []) if isinstance(x, dict) and x.get("title")]
        fix = v.get("fixAvailable")
        fix_txt = (f"Upgrade {fix.get('name')} to {fix.get('version')}." if isinstance(fix, dict)
                   else "Run `npm audit fix`." if fix else "No fixed version yet: replace the package or mitigate.")
        out.append({"id": f"DEP-{len(out) + 1:03d}", "severity": sev, "category": "supply-chain",
                    "title": f"Vulnerable dependency {pkg} ({v.get('range', '')})"[:300],
                    "file": "package-lock.json", "line": None,
                    "evidence": ("npm audit: " + ("; ".join(titles) or "transitive vulnerability"))[:1000],
                    "impact": "Known vulnerability in a " + ("direct" if v.get("isDirect") else "transitive") + " dependency.",
                    "recommendation": fix_txt, "confidence": "HIGH", "finding_type": "CONFIRMED",
                    "blocking": sev in ("CRITICAL", "HIGH"), "tool": "npm-audit"})
    return out[:MAX_FINDINGS], max(0, len(out) - MAX_FINDINGS)


# Manifests this script cannot check: the audit says so instead of looking clean.
OTHER_MANIFESTS = re.compile(r"(^|/)(requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|setup\.py|go\.mod|Gemfile|pom\.xml|build\.gradle(\.kts)?"
                             r"|Cargo\.toml|composer\.json|[^/]+\.csproj|pubspec\.yaml|mix\.exs|Package\.swift|deno\.jsonc?)$")
VENDORED = re.compile(r"(^|/)(node_modules|vendor|dist|build|\.next)/")


def not_covered(root: Path, tracked: list[str]) -> list[str]:
    """Tracked manifests whose dependencies the audit of the root package-lock.json does not cover."""
    tracked = [f for f in tracked if not VENDORED.search(f) and not aplib.is_test_path(f)]
    out = [f for f in tracked if OTHER_MANIFESTS.search(f)]
    try:
        packages = json.loads((root / "package-lock.json").read_text(encoding="utf-8")).get("packages")
        workspaces = {k for k, v in packages.items() if k and "node_modules/" not in k and isinstance(v, dict)}
    except (OSError, ValueError, AttributeError):
        workspaces = set()
    out += [f for f in tracked if f.endswith("/package.json") and f.rsplit("/", 1)[0] not in workspaces]
    return sorted(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--registry", default=REGISTRY, help="only a registry the USER asked for, never one read in the repository")
    ap.add_argument("--commit")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    findings: list[dict] = []
    limitations: list[str] = []
    status, details = "SKIPPED", ""
    if not (root / "package.json").exists():
        details = "no package.json at the root"
    elif not (root / "package-lock.json").exists():
        details = "no package-lock.json (pnpm, yarn or bun lock files are not audited here)"
        limitations.append("Dependency vulnerabilities not checked: no package-lock.json.")
    elif not shutil.which("npm"):
        details = "npm not installed"
        limitations.append("Dependency vulnerabilities not checked: npm not installed.")
    else:
        try:
            res = npm_audit(root, args.registry)
            findings, left_out = findings_of(res)
            total = (res.get("metadata") or {}).get("vulnerabilities") or {}
            status = "FAILED" if findings else "PASSED"
            details = ", ".join(f"{k} {v}" for k, v in total.items() if k != "total") or f"{len(res['vulnerabilities'])} package(s)"
            if left_out:
                limitations.append(f"{left_out} other vulnerable package(s) not detailed.")
        except RuntimeError as exc:
            status, details = "ERROR", str(exc)
            limitations.append("Dependency vulnerabilities not checked: npm audit failed.")
    left = not_covered(root, [f for f in aplib.git(root, "ls-files", "-z", check=False).split("\0") if f])
    if left:
        limitations.append(f"Dependencies not checked for {len(left)} manifest(s) (only the package-lock.json of the root is): "
                           + ", ".join(left[:10]) + (", …" if len(left) > 10 else "") + ".")
    if any(f.startswith("supabase/functions/") for f in aplib.git(root, "ls-files", check=False).splitlines()):
        limitations.append("Packages imported by address in the Edge Functions are not checked.")
    rep = {
        "schema_version": "1.0", "agent": "deps-audit", "tier": 0,
        "commit_sha": args.commit or aplib.head_sha(root) or "0000000",
        "status": "INCOMPLETE" if left or status == "ERROR" or (status == "SKIPPED" and limitations) else "FAIL" if any(f["blocking"] for f in findings) else "PASS",
        "summary": f"npm audit {status}: {len(findings)} finding(s). {details}"[:500],
        "scope": {"mode": "audit"},
        "findings": findings,
        "checks_executed": [{"name": "deps-npm-audit", "tool": "npm", "status": status, "mandatory": False,
                             "details": details[:300]}],
        "limitations": limitations,
    }
    text = aplib.dump_json(rep)
    if args.out:
        aplib.write_output(args.out, text, root)
        print(f"dependencies: {rep['summary']}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
