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
- a few HTTP GET on the confirmed public address (`--probe`).

Each result is saved as <dir>/live/<operation-id>.json. `--validate` then
checks that the user confirmed the target, removes secrets and personal
identifiers of known formats from the evidence, and DELETES from <dir>/live
every file it cannot vouch for (unexpected name, undeclared source, invalid or
too large content, no confirmation): after it, the folder holds only cleaned
files, which is what the reviewer reads. The cleaning is partial: a name or a
free text about a person is not recognised. The report (agent `live-evidence`,
tier 0) has one check per operation (an operation that was not collected is
SKIPPED, never PASSED) and the findings that follow mechanically from the
evidence. It is INCOMPLETE when an operation failed or nothing was collected.

  live-evidence.py --plan                      # what may be collected, and how to save it
  live-evidence.py --sql sql-rls-policies      # the exact SQL of one query
  live-evidence.py --probe https://app.example.com --dir .agent-reports/audit
  live-evidence.py --validate --dir .agent-reports/audit --out .agent-reports/audit/reports/live-evidence.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import re
import shutil
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

ID_RX = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

def load_policy() -> tuple[dict, dict]:
    paths = aplib.platform_paths(aplib.DEFAULT_ROOT)
    return aplib.load_yaml(paths["audit_policy"]), aplib.load_security_policy(paths)


def operations(policy: dict, sources: list[str] | None = None) -> list[dict]:
    """Flat list of every allowed operation: {id, source, kind, what, sql?, findings?}."""
    out = []
    for source, cfg in policy["live"]["sources"].items():
        if sources is not None and source not in sources:
            continue
        for op in cfg.get("operations", []):
            out.append({"id": op["id"], "source": source, "kind": "probe" if source == "http" else "connector",
                        "what": op["what"], "logs": bool(op.get("logs"))})
        for q in cfg.get("sql", []):
            out.append({"id": q["id"], "source": source, "kind": "sql", "what": q["what"], "sql": q["sql"],
                        "logs": bool(q.get("logs")), "findings": q.get("findings") or ([q["finding"]] if "finding" in q else []),
                        "limits": q.get("limits", [])})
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
            out.append(f"- `{op['id']}`{' (journal)' if op.get('logs') else ''} — {op['what']}")
        for q in cfg.get("sql", []):
            out += [f"- `{q['id']}`{' (journal)' if q.get('logs') else ''} — {q['what']} SQL exact :", "", "  ```sql", f"  {q['sql']}", "  ```"]
        out.append("")
    out += ["Avant toute collecte : `live/target.json`, après confirmation explicite de l'utilisateur :",
            '`{"confirmed_by_user": true, "sources": ["supabase", ...], "targets": {"supabase": "<projet>",',
            '"http": "https://..."}, "read_only": {"supabase": true, "vercel": false}, "logs_accepted": false}`.', "",
            "- `read_only` : par source, `true` seulement si l'utilisateur dit que son connecteur est en lecture seule (ou",
            "  que ses outils d'écriture sont désactivés) et limité au projet confirmé. Sans cela, la source n'est pas collectée.",
            "- `logs_accepted` : `true` seulement si l'utilisateur accepte que des journaux et des textes de requêtes, lus par",
            "  le modèle avant tout nettoyage, soient collectés. Jamais par défaut, surtout pour des données de santé.",
            f"- Une preuve de plus de {live.get('max_age_hours', 24)} h est refusée : la collecte et le contrôle se suivent.", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# HTTP probe
# --------------------------------------------------------------------------- #
MAX_HOPS = 5


class ProbeRefused(ValueError):
    """The address is not one the user confirmed, or is not a public one."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # every hop is checked by _follow
        return None


def _host(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")


def _same_site(a: str, b: str) -> bool:
    return a.removeprefix("www.") == b.removeprefix("www.")


def check_address(url: str, confirmed_host: str, allow_private: bool = False) -> None:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ProbeRefused("invalid address") from exc
    host = _host(url)
    if parts.scheme not in ("http", "https") or not host:
        raise ProbeRefused("the address must start with http:// or https://")
    if parts.username or parts.password:
        raise ProbeRefused("an address with credentials is refused")
    if not _same_site(host, confirmed_host):
        raise ProbeRefused(f"{host} is not the address confirmed by the user ({confirmed_host})")
    if allow_private:
        return
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)}
    except OSError:
        if urllib.request.getproxies():  # the proxy resolves the name; the host was confirmed by the user
            return
        raise ProbeRefused(f"{host} cannot be resolved") from None
    if any(not ipaddress.ip_address(a.split("%")[0]).is_global for a in addresses):
        raise ProbeRefused(f"{host} is a private or local address (use --allow-private if the user asked for it)")


def _connect_public(address, timeout=None, source_address=None):
    """Connect to the very address that was checked: a second resolution of the name could answer another one."""
    host, port = address
    error: OSError | None = None
    for *_, target in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(target[0].split("%")[0]).is_global:
            raise ProbeRefused(f"{host} is a private or local address (use --allow-private if the user asked for it)")
        try:
            return socket.create_connection(target[:2], timeout, source_address)
        except OSError as exc:
            error = exc
    raise error or OSError(f"{host} cannot be resolved")


def _public_only(cls):
    class Connection(cls):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._create_connection = _connect_public
    return Connection


class _PublicHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_public_only(http.client.HTTPConnection), req)


class _PublicHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_public_only(http.client.HTTPSConnection), req, context=self._context)


def _get(url: str, timeout: int, allow_private: bool = False):
    # through a proxy, the proxy resolves the name and is itself often a local address
    direct = not urllib.request.getproxies().get(urllib.parse.urlsplit(url).scheme) or urllib.request.proxy_bypass(_host(url))
    opener = urllib.request.build_opener(_NoRedirect(), *([_PublicHTTP, _PublicHTTPS] if direct and not allow_private else []))
    req = urllib.request.Request(url, headers={"User-Agent": "agent-platform-audit"}, method="GET")
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as err:  # 3xx, 4xx, 5xx: still an answer
        resp = err
    with resp:
        return resp.status, resp.headers


def _follow(url: str, confirmed_host: str, allow_private: bool, timeout: int):
    """(status, final address, headers) after at most MAX_HOPS redirects inside the confirmed site."""
    for _ in range(MAX_HOPS + 1):
        check_address(url, confirmed_host, allow_private)
        status, headers = _get(url, timeout, allow_private)
        location = headers.get("Location")
        if status not in (301, 302, 303, 307, 308) or not location:
            return status, url, headers
        url = urllib.parse.urljoin(url, location)
    raise ProbeRefused(f"more than {MAX_HOPS} redirects")


def _public(url: str) -> str:
    """Address without query nor fragment (they may hold a token)."""
    return urllib.parse.urlunsplit(urllib.parse.urlsplit(url)._replace(query="", fragment=""))


def probe(url: str, confirmed: str, allow_private: bool = False, timeout: int = 15) -> dict:
    host = _host(confirmed if "://" in confirmed else f"https://{confirmed}")
    check_address(url, host, allow_private)
    ev: dict = {"id": "http-probe", "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "result": {"url": _public(url)}}
    res = ev["result"]
    try:
        status, final, headers = _follow(url, host, allow_private, timeout)
        res.update(status=status, final_url=_public(final),
                   headers={k.lower(): v for k, v in headers.items() if k.lower() not in ("set-cookie", "location")},
                   cookies=[re.sub(r"^([^=;]+)=[^;]*", r"\1=<redacted>", c) for c in headers.get_all("Set-Cookie") or []])
    except (urllib.error.URLError, OSError, ValueError) as exc:
        res["error"] = str(exc)[:300]
        return ev
    if final.startswith("https://"):
        # is the page really served in clear, whatever the number of redirects?
        parts = urllib.parse.urlsplit(url)
        try:
            status, last, _ = _follow(urllib.parse.urlunsplit(("http", parts.hostname, parts.path, "", "")),
                                      host, allow_private, timeout)
            res["served_over_http"] = 200 <= status < 300 and last.startswith("http://")
        except (urllib.error.URLError, OSError, ValueError):
            res["served_over_http"] = None  # port 80 closed or chain refused: not observed
    return ev


def probe_findings(res: dict, policy: dict) -> list[dict]:
    out = []
    if "error" in res:
        return out
    headers, cookies = res.get("headers", {}), res.get("cookies", [])
    if not isinstance(headers, dict) or not isinstance(cookies, list) or not all(isinstance(c, str) for c in cookies):
        raise ValueError("headers must be an object and cookies a list of strings")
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
    elif res.get("served_over_http") is True:
        add("HIGH", "La version HTTP ne redirige pas vers HTTPS", "la page est servie (2xx) en http://",
            "Un visiteur arrivant en HTTP reste sur une connexion non chiffrée.",
            "Rediriger tout le trafic HTTP vers HTTPS (301).", cwe="CWE-319")
    for rule in policy.get("http_probe", {}).get("headers", []):
        if rule["header"] == "strict-transport-security" and not https:
            continue
        if rule["header"] not in headers:
            add(rule["severity"], rule["title"], f"en-tête `{rule['header']}` absent de la réponse de {res.get('final_url')}",
                "Protection du navigateur non activée.", rule["recommendation"], cwe="CWE-693")
    if "x-frame-options" not in headers and "frame-ancestors" not in str(headers.get("content-security-policy", "")):
        add("LOW", "Aucune protection contre l'inclusion dans une page tierce (clickjacking)",
            "ni X-Frame-Options ni CSP frame-ancestors", "La page peut être affichée dans un cadre par un site malveillant.",
            "Envoyer Content-Security-Policy: frame-ancestors 'self' (ou X-Frame-Options: DENY).", cwe="CWE-1021")
    for cookie in cookies:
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
class _Blank(dict):
    def __missing__(self, key):
        return "?"


_BOOL = {"true": True, "t": True, "false": False, "f": False}


def _bool(value):
    return _BOOL.get(value.lower(), value) if isinstance(value, str) else value


def row_findings(op: dict, rows: list, limit: int) -> tuple[list[dict], int, str | None]:
    """(findings, number of matching rows, error). A row without an expected column is an error, not a "no"."""
    templates = op.get("findings") or []
    needed = {c for t in templates for c in (*(t.get("where") or {}), *re.findall(r"\{(\w+)\}", t["title"]))}
    out, matching = [], 0
    for n, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            return [], 0, f"row {n} is not an object"
        if missing := sorted(needed - set(row)):
            return [], 0, f"row {n}: missing column(s) {', '.join(missing)}"
        tpl = None
        for t in templates:  # the first that fits
            hit = True
            for key, expected in (t.get("where") or {}).items():
                value = row[key]
                if isinstance(expected, bool):
                    value = _bool(value)
                    if not isinstance(value, bool):
                        return [], 0, f"row {n}: column {key} is not a boolean"
                hit = hit and value == expected
            tpl = tpl or (t if hit else None)
        if not tpl:
            continue
        matching += 1
        f = {"severity": tpl["severity"], "category": tpl["category"],
             "title": tpl["title"].format_map(_Blank({k: str(v) for k, v in row.items()}))[:300],
             "evidence": f"{op['id']} : {json.dumps(row, ensure_ascii=False, default=str)}"[:1000],
             "impact": tpl["impact"], "recommendation": tpl["recommendation"],
             "finding_type": tpl.get("finding_type", "CONFIRMED")}
        for key in ("cwe", "effort"):
            if tpl.get(key):
                f[key] = tpl[key]
        out.append(f)
    out.sort(key=lambda f: aplib.SEVERITIES.index(f["severity"]))  # the limit never hides the most serious ones
    return out[:limit], matching, None


_SQL_VALUES = re.compile(r'(?P<name>"(?:[^"]|"")*(?:"|\Z))'
                         r"|(?P<number>(?<![\w$.])(?:0[xXoObB][0-9A-Fa-f_]+|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?))"
                         r"|/\*|--[^\n]*|\b[eE]'(?:[^'\\]|\\.|'')*(?:'|\\?\Z)"
                         r"|'(?:[^']|'')*(?:'|\Z)|\$(?P<tag>(?:[A-Za-z_]\w*)?)\$.*?(?:\$(?P=tag)\$|\Z)", re.S)


def without_values(sql: str) -> str:
    """SQL text without comments nor literals: pg_stat_statements keeps the first in full, sometimes the second."""
    out, pos = [], 0
    while m := _SQL_VALUES.search(sql, pos):
        out.append(sql[pos:m.start()])
        pos = m.end()
        if m.group(0) == "/*":  # PostgreSQL comments nest
            pos = aplib.sql_comment_end(sql, pos)
            out.append(" ")
        elif m.group("name"):
            out.append(m.group(0))
        else:
            out.append("?" if m.group("number") else " " if m.group(0).startswith("--") else "'?'")
    return "".join(out) + sql[pos:]


# In a policy, a quoted value may be a shared key or an access code, whatever the names around it. Every one goes,
# except the name of a setting or of a JSON key, the name of a bucket, and these words (roles, states).
_POLICY_COLUMNS = ("qual", "with_check")
_POLICY_VALUE = re.compile(r'(?P<ident>"(?:[^"]|"")*")|'  # a name between quotes may hold an apostrophe
                           r"(?P<name>(?:->>?|#>>?|current_setting\(|\bbucket_id\)?(?:::text)?\s*=)\s*)?"
                           r"(?P<value>[eE]?'(?:[^']|'')*')|(?<![\w$.])\d{4,}(?![\w$])")
_POLICY_WORDS = frozenset("""
    anon authenticated service_role postgres supabase_admin aal1 aal2 true false public private admin administrator owner superadmin
    super_admin manager member user editor viewer moderator staff guest author client customer active inactive open closed draft published
    pending approved rejected accepted archived deleted cancelled completed sub role email phone aud user_id org_id tenant_id select
    insert update delete""".split()) | {""}


def clean_policy(sql: str, patterns: list, redactions: dict) -> str:
    def value(m: re.Match) -> str:
        if m.group("ident") or m.group("name") or m.group("value") and m.group("value").split("'", 1)[1][:-1].lower() in _POLICY_WORDS:
            return m.group(0)
        redactions["policy-value"] = redactions.get("policy-value", 0) + 1
        return "'<value>'" if m.group("value") else "<number>"
    return aplib.scrub(_POLICY_VALUE.sub(value, sql), [p for p in patterns if p[0] != "assigned-secret"], redactions)


def _read_json(path: Path, max_bytes: int):
    """(data, error) of an evidence file; a link or a huge file is never read."""
    if path.is_symlink() or not path.is_file():
        return None, "not a regular file"
    if path.stat().st_size > max_bytes:
        return None, f"evidence larger than {max_bytes} bytes: collect less (errors only, fewer lines)"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, ValueError, RecursionError) as exc:
        return None, f"not valid JSON: {type(exc).__name__}"  # never quote the content


def _age_error(value, max_hours: float) -> str | None:
    try:
        when = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 'missing or invalid "collected_at" (ISO date and time)'
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)
    hours = (dt.datetime.now(dt.timezone.utc) - when).total_seconds() / 3600
    if hours > max_hours or hours < -24:  # up to one day ahead: a local time without its zone
        return f"collected_at is not within the last {max_hours:g} h: collect it again"
    return None


def confirmed_target(live_dir: Path, live: dict, max_bytes: int) -> dict | None:
    data, _ = _read_json(live_dir / "target.json", max_bytes)
    if not isinstance(data, dict) or data.get("confirmed_by_user") is not True:
        return None
    raw = data.get("sources") if isinstance(data.get("sources"), list) else []
    return {
        "confirmed_by_user": True,
        "sources": [s for s in live["sources"] if s in raw],
        "targets": {k: str(v) for k, v in data["targets"].items() if k in live["sources"]}
        if isinstance(data.get("targets"), dict) else {},
        "read_only": {k: v is True for k, v in data["read_only"].items() if k in live["sources"]}
        if isinstance(data.get("read_only"), dict) else {},
        "logs_accepted": data.get("logs_accepted") is True,
    }


CLEANED = "live-cleaned.json"  # digests of the cleaned files: repo-read.py opens nothing else in live/


def check_audit_dir(audit_dir: Path) -> None:
    """Files are deleted in <dir>/live: only in the folder of an audit."""
    if ".agent-reports" not in audit_dir.resolve().parts:
        raise SystemExit(f"refused: {audit_dir} is not inside .agent-reports")


def purge(audit_dir: Path) -> int:
    """Delete the evidence folder (not the reports). Number of files removed."""
    live_dir = audit_dir / "live"
    aplib.check_output_path(live_dir)
    check_audit_dir(audit_dir)
    if live_dir.is_symlink() or not live_dir.is_dir():
        return 0
    n = sum(1 for p in live_dir.rglob("*") if not p.is_dir())
    aplib.check_output_path(audit_dir / CLEANED).unlink(missing_ok=True)
    shutil.rmtree(live_dir)
    return n


def validate(audit_dir: Path, policy: dict, security_policy: dict, commit: str | None) -> dict:
    """Report on the evidence. Whatever happens, no raw evidence stays: on an unexpected error all of it is deleted."""
    try:
        return _validate(audit_dir, policy, security_policy, commit)
    except BaseException:
        purge(audit_dir)
        raise


def _validate(audit_dir: Path, policy: dict, security_policy: dict, commit: str | None) -> dict:
    live_dir = audit_dir / "live"
    live = policy["live"]
    findings: list[dict] = []
    checks: list[dict] = []
    limitations: list[str] = []
    incomplete: list[str] = []
    patterns = aplib.scrub_patterns(security_policy)
    redactions: dict[str, int] = {}
    max_bytes = int(live.get("max_evidence_bytes", 500_000))
    limit = int(live.get("max_findings_per_query", 50))
    aplib.check_output_path(live_dir)
    check_audit_dir(audit_dir)
    keep: dict[str, object] = {}  # file name -> cleaned content; everything else is deleted

    def clean(value):
        return aplib.scrub(value, patterns, redactions)

    target = confirmed_target(live_dir, live, max_bytes)
    if target is None:
        incomplete.append("live/target.json is missing or the user did not confirm the target")
        target = {"sources": [], "read_only": {}, "logs_accepted": False}
    else:
        keep["target.json"] = clean(target)
        if not target["sources"]:
            incomplete.append("target.json names no known source")
    sources = target["sources"]
    for s in sources:
        limitations += live["sources"][s].get("limitations", [])
    checks.append({"name": "live-target-confirmed", "status": "FAILED" if "target.json" not in keep else "PASSED",
                   "mandatory": True, "details": ", ".join(sources) or "no source"})
    skipped, _ = _read_json(live_dir / "skipped.json", max_bytes)
    skipped = {str(k): str(v)[:300] for k, v in clean(skipped).items()} if isinstance(skipped, dict) and sources else {}
    if skipped:
        keep["skipped.json"] = skipped

    failed: list[str] = []
    def check_operation(op: dict) -> None:
        path = live_dir / f"{op['id']}.json"
        check = {"name": f"live-{op['id']}", "tool": op["source"], "mandatory": False}

        def fail(why: str) -> None:
            checks.append({**check, "status": "ERROR", "details": why[:300]})
            limitations.append(f"{op['id']} : preuve refusée et supprimée ({why[:200]}).")
            failed.append(op["id"])

        refused = None
        if live["sources"][op["source"]].get("requires_read_only") and not target["read_only"].get(op["source"]):
            refused = "accès en lecture seule limité au projet non attesté"
        elif op.get("logs") and not target["logs_accepted"]:
            refused = "lecture des journaux non acceptée par l'utilisateur"
        if refused or not path.exists():
            reason = refused or skipped.get(op["id"]) or "not collected"
            checks.append({**check, "status": "SKIPPED", "details": reason})
            limitations.append(f"{op['id']} : non collecté ({reason}).")
            return
        data, error = _read_json(path, max_bytes)
        if error is None and (not isinstance(data, dict) or data.get("id") != op["id"]):
            error = 'expected an object with "id" equal to the operation id'
        error = error or _age_error(data.get("collected_at"), float(live.get("max_age_hours", 24)))
        if error:
            fail(error)
            return
        if op["kind"] == "sql" and isinstance(data.get("rows"), list):
            for row in data["rows"]:
                if isinstance(row, dict) and isinstance(row.get("query"), str):
                    row["query"] = without_values(row["query"])
        raw_rows = data.get("rows")
        data = clean(data)
        if op["kind"] == "sql" and isinstance(raw_rows, list):
            for raw, row in zip(raw_rows, data["rows"]):
                for col in _POLICY_COLUMNS:
                    if isinstance(raw, dict) and isinstance(raw.get(col), str):
                        row[col] = clean_policy(raw[col], patterns, redactions)
        if op["kind"] == "sql":
            rows = data.get("rows")
            if not isinstance(rows, list):
                fail('a SQL result must be saved as "rows": [ {...}, ... ]')
                return
            new, matching, error = row_findings(op, rows, limit)
            if error:
                fail(error)
                return
            details = f"{len(rows)} row(s), {matching} finding(s)"
            for lim in op["limits"]:
                if any(all(_bool(r.get(k)) == v for k, v in lim["when"].items()) for r in rows):
                    limitations.append(f"{op['id']} : {lim['text']}")
            if matching > len(new):
                limitations.append(f"{op['id']} : {matching} constats, seuls les {len(new)} premiers sont détaillés "
                                   f"({matching - len(new)} autres dans la preuve).")
        elif op["kind"] == "probe":
            res = data.get("result") if isinstance(data.get("result"), dict) else {}
            status = res.get("status")
            if "error" in res or not isinstance(status, int):
                fail(str(res.get("error", "no response")))
                return
            if not 200 <= status < 300:
                fail(f"HTTP {status}: the page itself was not observed")
                return
            new = probe_findings(res, policy)
            details = f"HTTP {status}, {len(new)} finding(s)"
        else:
            new, details = [], "collected (interpreted by production-reviewer)"
        keep[path.name] = data
        checks.append({**check, "status": "PASSED", "details": details})
        findings.extend(new)

    for op in operations(policy, sources):
        try:
            check_operation(op)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:  # malformed evidence
            checks.append({"name": f"live-{op['id']}", "tool": op["source"], "mandatory": False, "status": "ERROR",
                           "details": f"malformed evidence ({type(exc).__name__})"})
            limitations.append(f"{op['id']} : preuve mal formée, supprimée.")
            failed.append(op["id"])

    removed = []
    for path in sorted(live_dir.iterdir()) if live_dir.is_dir() else []:
        if path.name in keep:
            aplib.write_output(path, aplib.dump_json(keep[path.name]))
        elif path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
            removed.append(path.name)
        else:
            path.unlink()
            removed.append(path.name)
    if live_dir.is_dir():
        aplib.write_output(audit_dir / CLEANED, aplib.dump_json({n: aplib.sha256_file(live_dir / n) for n in sorted(keep)
                                                                 if (live_dir / n).is_file()}))
    if removed:
        limitations.append(f"{len(removed)} fichier(s) supprimé(s) du dossier de preuves car non vérifiable(s) : "
                           + ", ".join(clean(n)[:80] for n in removed[:10]) + ".")

    for i, f in enumerate(findings, start=1):
        f.update(id=f"LIVE-{i:03d}", file=None, line=None,
                 confidence="HIGH" if f["finding_type"] == "CONFIRMED" else "MEDIUM",
                 blocking=f["severity"] in ("CRITICAL", "HIGH"), tool="live-evidence")
    if redactions:
        limitations.append("Valeurs retirées des preuves avant leur lecture par le relecteur (formats connus seulement) : "
                           + ", ".join(f"{k} ({v})" for k, v in sorted(redactions.items())) + ".")
    collected = sum(1 for c in checks if c["status"] == "PASSED" and c["name"] != "live-target-confirmed")
    if collected:
        limitations.append("Les résultats des connecteurs ont été recopiés par un modèle : revérifier à la source "
                           "avant d'agir sur un constat tiré de ces preuves.")
    elif sources:
        incomplete.append("no operation gave a usable result")
    if failed:
        incomplete.append(f"{len(failed)} operation(s) in error: {', '.join(failed[:10])}")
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
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", action="store_true", help="print the operations allowed against a live application")
    ap.add_argument("--json", action="store_true", help="with --plan: machine-readable list")
    ap.add_argument("--sql", metavar="ID", help="print the exact SQL of one allowed query")
    ap.add_argument("--probe", metavar="URL", help="GET the public address and save its security headers")
    ap.add_argument("--allow-private", action="store_true",
                    help="with --probe: accept a local or private address (only if the user asked for it)")
    ap.add_argument("--validate", action="store_true", help="check and clean the evidence, write the report")
    ap.add_argument("--purge", action="store_true", help="delete the evidence of this audit (live/), keep the reports")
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
        target = confirmed_target(args.dir / "live", policy["live"], 500_000)
        if not target or "http" not in target["sources"] or not target["targets"].get("http"):
            print('probe refused: live/target.json must confirm the source "http" and its address', file=sys.stderr)
            return 3
        try:
            ev = probe(args.probe, target["targets"]["http"], allow_private=args.allow_private)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        out = args.dir / "live" / "http-probe.json"
        aplib.write_output(out, aplib.dump_json(ev))
        print(f"saved {out}" + (f" (error: {ev['result']['error']})" if "error" in ev["result"] else ""))
        return 0
    if args.purge:
        if ".agent-reports" not in args.dir.resolve().parts:
            print("purge refused: --dir is not inside .agent-reports", file=sys.stderr)
            return 3
        print(f"{purge(args.dir)} evidence file(s) deleted")
        return 0
    if args.validate:
        commit = args.commit or aplib.head_sha(Path.cwd())
        report = validate(args.dir, policy, security_policy, commit)
        text = aplib.dump_json(report)
        if args.out:
            aplib.write_output(args.out, text)
            print(f"live evidence: {report['status']} — {report['summary']}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    ap.print_help()
    return 3


if __name__ == "__main__":
    sys.exit(main())
