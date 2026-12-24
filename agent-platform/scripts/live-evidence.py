#!/usr/bin/env python3
"""Evidence about the application in service, for `/audit live` (deterministic).

The audit normally reads code only. With `live`, the MAIN agent (never a
review agent) also collects read-only evidence from the running application,
through the connectors the user has connected, and only with the operations
listed in agent-platform/policies/audit-policy.yaml#live:

- connector operations described by their purpose (advisors, deployments,
  error logs...);
- SQL queries run verbatim: catalogue and statistics only, never a row of a
  business table (each one is re-checked here before it is printed);
- one HTTP GET on the public address (`--probe`).

Each result is saved as <dir>/live/<operation-id>.json. `--validate` then
checks that the user confirmed the target, removes personal data and secrets
from the evidence, and writes a review report (agent `live-evidence`, tier 0)
with one check per operation (an operation that was not collected is SKIPPED,
never PASSED) and the findings that follow mechanically from the evidence.

  live-evidence.py --plan                      # what may be collected, and how to save it
  live-evidence.py --sql sql-rls-policies      # the exact SQL of one query
  live-evidence.py --probe https://app.example.com --dir .agent-reports/audit
  live-evidence.py --validate --dir .agent-reports/audit --out .agent-reports/audit/reports/live-evidence.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

ID_RX = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SCRUBBERS = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"), "<jwt>"),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"), "Bearer <token>"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<email>"),
    ("ip", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "<ip>"),
]


def load_policy() -> tuple[dict, dict]:
    paths = aplib.platform_paths(aplib.DEFAULT_ROOT)
    return aplib.load_yaml(paths["audit_policy"]), aplib.load_security_policy(paths)


def operations(policy: dict, sources: list[str] | None = None) -> list[dict]:
    """Flat list of every allowed operation: {id, source, kind, what, sql?, finding?}."""
    out = []
    for source, cfg in policy["live"]["sources"].items():
        if sources is not None and source not in sources:
            continue
        for op in cfg.get("operations", []):
            out.append({"id": op["id"], "source": source, "kind": "probe" if source == "http" else "connector",
                        "what": op["what"]})
        for q in cfg.get("sql", []):
            out.append({"id": q["id"], "source": source, "kind": "sql", "what": q["what"], "sql": q["sql"],
                        "finding": q.get("finding")})
    return out


def plan_markdown(policy: dict) -> str:
    live = policy["live"]
    out = ["# Collecte en service : opérations autorisées", "",
           "Lecture seule. Rien d'autre que cette liste. Chaque résultat va dans",
           "`<dossier d'audit>/live/<id>.json`, sous la forme",
           '`{"id": "<id>", "collected_at": "<date ISO>", "result": <résultat>}` ;',
           'pour une requête SQL : `"rows": [ {colonne: valeur, ...}, ... ]` à la place de `result`.',
           "Une opération impossible (connecteur absent, droit refusé, erreur) se note dans",
           '`live/skipped.json` : `{"<id>": "<raison>"}`. N\'invente jamais un résultat.', ""]
    for source, cfg in live["sources"].items():
        out += [f"## `{source}` — {cfg['label']}", ""]
        for op in cfg.get("operations", []):
            out.append(f"- `{op['id']}` — {op['what']}")
        for q in cfg.get("sql", []):
            out += [f"- `{q['id']}` — {q['what']} SQL exact :", "", "  ```sql", f"  {q['sql']}", "  ```"]
        out.append("")
    out += ["Avant toute collecte : `live/target.json`, après confirmation explicite de l'utilisateur :",
            '`{"confirmed_by_user": true, "sources": ["supabase", ...], "targets": {"supabase": "<projet>", ...}}`.', ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# HTTP probe
# --------------------------------------------------------------------------- #
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - stop at the first response
        return None


def _get(url: str, follow: bool, timeout: int):
    handlers = [] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "agent-platform-audit"}, method="GET")
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as err:  # 3xx without follow, 4xx, 5xx: still an answer
        resp = err
    return resp.status, resp.geturl(), resp.headers


def probe(url: str, timeout: int = 15) -> dict:
    if not re.match(r"https?://[^\s/]+", url):
        raise ValueError("the address must start with http:// or https://")
    ev: dict = {"id": "http-probe", "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "result": {"url": url}}
    res = ev["result"]
    try:
        status, final, headers = _get(url, follow=True, timeout=timeout)
        res.update(status=status, final_url=final,
                   headers={k.lower(): v for k, v in headers.items() if k.lower() != "set-cookie"},
                   cookies=[re.sub(r"^([^=;]+)=[^;]*", r"\1=<redacted>", c) for c in headers.get_all("Set-Cookie") or []])
    except (urllib.error.URLError, OSError, ValueError) as exc:
        res["error"] = str(exc)[:300]
        return ev
    if final.startswith("https://"):
        plain = "http://" + re.sub(r"^https?://", "", url)
        try:
            status, _, headers = _get(plain, follow=False, timeout=timeout)
            location = headers.get("Location") or ""
            res["http_redirects_to_https"] = 300 <= status < 400 and location.startswith("https://")
        except (urllib.error.URLError, OSError):
            res["http_redirects_to_https"] = None  # port 80 closed: nothing is served in clear
    return ev


def probe_findings(res: dict, policy: dict) -> list[dict]:
    out = []
    if "error" in res:
        return out
    headers = res.get("headers", {})
    https = str(res.get("final_url", "")).startswith("https://")

    def add(severity, title, evidence, impact, recommendation, ftype="CONFIRMED", cwe=None):
        f = {"severity": severity, "category": "security", "title": title, "evidence": evidence, "impact": impact,
             "recommendation": recommendation, "finding_type": ftype, "effort": "S"}
        if cwe:
            f["cwe"] = cwe
        out.append(f)

    if not https:
        add("HIGH", "L'application est servie sans HTTPS", f"adresse finale : {res.get('final_url')}",
            "Les identifiants et les données circulent en clair.", "Servir l'application en HTTPS uniquement.",
            cwe="CWE-319")
    elif res.get("http_redirects_to_https") is False:
        add("HIGH", "La version HTTP ne redirige pas vers HTTPS", "GET http:// sans redirection vers https://",
            "Un visiteur arrivant en HTTP reste sur une connexion non chiffrée.",
            "Rediriger tout le trafic HTTP vers HTTPS (301).", cwe="CWE-319")
    for rule in policy.get("http_probe", {}).get("headers", []):
        if rule["header"] == "strict-transport-security" and not https:
            continue
        if rule["header"] not in headers:
            add(rule["severity"], rule["title"], f"en-tête `{rule['header']}` absent de la réponse de {res.get('final_url')}",
                "Protection du navigateur non activée.", rule["recommendation"], cwe="CWE-693")
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        add("LOW", "Aucune protection contre l'inclusion dans une page tierce (clickjacking)",
            "ni X-Frame-Options ni CSP frame-ancestors", "La page peut être affichée dans un cadre par un site malveillant.",
            "Envoyer Content-Security-Policy: frame-ancestors 'self' (ou X-Frame-Options: DENY).", cwe="CWE-1021")
    for cookie in res.get("cookies", []):
        name = cookie.split("=", 1)[0]
        attrs = cookie.lower()
        missing = [a for a, token in (("Secure", "; secure"), ("HttpOnly", "; httponly"), ("SameSite", "; samesite="))
                   if token not in attrs]
        if missing:
            add("MEDIUM", f"Cookie « {name} » sans {', '.join(missing)}", cookie[:300],
                "S'il s'agit d'un cookie de session, il peut être volé ou envoyé depuis un autre site.",
                "Ajouter les attributs Secure, HttpOnly et SameSite aux cookies de session.", ftype="POTENTIAL",
                cwe="CWE-614")
    return out


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def scrub(value, patterns: list[tuple[str, re.Pattern[str], str]], counts: dict[str, int]):
    """Copy of `value` without secrets nor personal identifiers."""
    if isinstance(value, str):
        for name, rx, repl in patterns:
            value, n = rx.subn(repl, value)
            if n:
                counts[name] = counts.get(name, 0) + n
        return value
    if isinstance(value, list):
        return [scrub(v, patterns, counts) for v in value]
    if isinstance(value, dict):
        return {k: scrub(v, patterns, counts) for k, v in value.items()}
    return value


class _Blank(dict):
    def __missing__(self, key):
        return "?"


def row_findings(op: dict, rows: list, limit: int) -> list[dict]:
    tpl = op.get("finding")
    if not tpl:
        return []
    out = []
    where = tpl.get("where") or {}
    for row in rows:
        if not isinstance(row, dict) or any(row.get(k) != v for k, v in where.items()):
            continue
        if len(out) >= limit:
            break
        f = {"severity": tpl["severity"], "category": tpl["category"],
             "title": tpl["title"].format_map(_Blank({k: str(v) for k, v in row.items()}))[:300],
             "evidence": f"{op['id']} : {json.dumps(row, ensure_ascii=False, default=str)}"[:1000],
             "impact": tpl["impact"], "recommendation": tpl["recommendation"],
             "finding_type": tpl.get("finding_type", "CONFIRMED")}
        for key in ("cwe", "effort"):
            if tpl.get(key):
                f[key] = tpl[key]
        out.append(f)
    return out


def validate(audit_dir: Path, policy: dict, security_policy: dict, commit: str | None) -> dict:
    live_dir = audit_dir / "live"
    live = policy["live"]
    findings: list[dict] = []
    checks: list[dict] = []
    limitations: list[str] = []
    incomplete: list[str] = []

    target = None
    try:
        target = json.loads((live_dir / "target.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    if not isinstance(target, dict) or target.get("confirmed_by_user") is not True:
        incomplete.append("live/target.json is missing or the user did not confirm the target")
        target = {}
    sources = [s for s in target.get("sources", []) if s in live["sources"]]
    checks.append({"name": "live-target-confirmed", "status": "PASSED" if not incomplete else "FAILED",
                   "mandatory": True, "details": ", ".join(sources) or "no source"})
    try:
        skipped = json.loads((live_dir / "skipped.json").read_text(encoding="utf-8"))
        skipped = skipped if isinstance(skipped, dict) else {}
    except (OSError, json.JSONDecodeError):
        skipped = {}

    patterns = [(p["id"], re.compile(p["regex"]), "<secret>") for p in security_policy.get("secret_patterns", [])]
    patterns += SCRUBBERS
    redactions: dict[str, int] = {}
    max_bytes = int(live.get("max_evidence_bytes", 500_000))
    limit = int(live.get("max_findings_per_query", 50))

    for op in operations(policy, sources):
        path = live_dir / f"{op['id']}.json"
        check = {"name": f"live-{op['id']}", "tool": op["source"], "mandatory": False}
        if not path.exists():
            reason = str(skipped.get(op["id"]) or "not collected")[:300]
            checks.append({**check, "status": "SKIPPED", "details": reason})
            limitations.append(f"{op['id']} : non collecté ({reason}).")
            continue
        if path.stat().st_size > max_bytes:
            checks.append({**check, "status": "ERROR",
                           "details": f"evidence larger than {max_bytes} bytes: collect less (errors only, fewer lines)"})
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            checks.append({**check, "status": "ERROR", "details": f"not valid JSON: {exc}"[:300]})
            continue
        if not isinstance(data, dict) or data.get("id") != op["id"]:
            checks.append({**check, "status": "ERROR", "details": 'expected an object with "id" equal to the operation id'})
            continue
        counts: dict[str, int] = {}
        clean = scrub(data, patterns, counts)
        if counts:
            path.write_text(aplib.dump_json(clean), encoding="utf-8")
            for k, v in counts.items():
                redactions[k] = redactions.get(k, 0) + v
        if op["kind"] == "sql":
            rows = clean.get("rows")
            if not isinstance(rows, list):
                checks.append({**check, "status": "ERROR", "details": 'a SQL result must be saved as "rows": [ {...}, ... ]'})
                continue
            new = row_findings(op, rows, limit)
            checks.append({**check, "status": "PASSED", "details": f"{len(rows)} row(s), {len(new)} finding(s)"})
            findings += new
        elif op["kind"] == "probe":
            res = clean.get("result") if isinstance(clean.get("result"), dict) else {}
            if "error" in res or "status" not in res:
                checks.append({**check, "status": "ERROR", "details": str(res.get("error", "no response"))[:300]})
                continue
            new = probe_findings(res, policy)
            checks.append({**check, "status": "PASSED", "details": f"HTTP {res['status']}, {len(new)} finding(s)"})
            findings += new
        else:
            checks.append({**check, "status": "PASSED", "details": "collected (interpreted by production-reviewer)"})

    for i, f in enumerate(findings, start=1):
        f.update(id=f"LIVE-{i:03d}", file=None, line=None,
                 confidence="HIGH" if f["finding_type"] == "CONFIRMED" else "MEDIUM",
                 blocking=f["severity"] in ("CRITICAL", "HIGH"), tool="live-evidence")
    if redactions:
        limitations.append("Valeurs retirées des preuves avant lecture : "
                           + ", ".join(f"{k} ({v})" for k, v in sorted(redactions.items())) + ".")
    collected = sum(1 for c in checks if c["status"] == "PASSED" and c["name"] != "live-target-confirmed")
    status = "INCOMPLETE" if incomplete else ("FAIL" if any(f["blocking"] for f in findings) else "PASS")
    return {
        "schema_version": "1.0", "agent": "live-evidence", "tier": 0, "commit_sha": commit or "0000000",
        "status": status,
        "summary": ("; ".join(incomplete) + ". " if incomplete else "")
        + f"{collected} read-only operation(s) collected from {', '.join(sources) or 'no source'}, "
          f"{sum(1 for c in checks if c['status'] == 'SKIPPED')} skipped, {len(findings)} finding(s).",
        "scope": {"mode": "audit"},
        "findings": findings, "checks_executed": checks, "limitations": limitations,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", action="store_true", help="print the operations allowed against a live application")
    ap.add_argument("--json", action="store_true", help="with --plan: machine-readable list")
    ap.add_argument("--sql", metavar="ID", help="print the exact SQL of one allowed query")
    ap.add_argument("--probe", metavar="URL", help="GET the public address and save its security headers")
    ap.add_argument("--validate", action="store_true", help="check and clean the evidence, write the report")
    ap.add_argument("--dir", type=Path, default=Path(".agent-reports/audit"), help="audit directory")
    ap.add_argument("--commit", help="audited commit (default: HEAD of the current repository)")
    ap.add_argument("--out", type=Path, help="with --validate: write the report here instead of stdout")
    args = ap.parse_args(argv)
    policy, security_policy = load_policy()

    if args.plan:
        sys.stdout.write(aplib.dump_json(operations(policy)) if args.json else plan_markdown(policy))
        return 0
    if args.sql:
        op = next((o for o in operations(policy) if o["kind"] == "sql" and o["id"] == args.sql), None)
        if op is None:
            print(f"unknown query '{args.sql}': only the queries of the audit policy may be run", file=sys.stderr)
            return 3
        errors = aplib.readonly_sql_errors(op["sql"], policy["live"])
        if errors:  # defence in depth: validate-agents.py already refuses such a policy
            print("query refused: " + "; ".join(errors), file=sys.stderr)
            return 3
        print(op["sql"])
        return 0
    if args.probe:
        try:
            ev = probe(args.probe)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        out = args.dir / "live" / "http-probe.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(aplib.dump_json(ev), encoding="utf-8")
        print(f"saved {out}" + (f" (error: {ev['result']['error']})" if "error" in ev["result"] else ""))
        return 0
    if args.validate:
        commit = args.commit or aplib.head_sha(Path.cwd())
        report = validate(args.dir, policy, security_policy, commit)
        text = aplib.dump_json(report)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(text, encoding="utf-8")
            print(f"live evidence: {report['status']} — {report['summary']}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    ap.print_help()
    return 3


if __name__ == "__main__":
    sys.exit(main())
