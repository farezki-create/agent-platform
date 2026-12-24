#!/usr/bin/env python3
"""Deterministic Quality Gate (no LLM, no network).

Inputs : review reports (JSON, one file per agent: <agent>.json), the impact
         file produced by detect-impact.py and the policies of the repository.
Output : quality-gate.json (+ optional Markdown) and an exit code
         PASS=0, FAIL=1, INCOMPLETE=2, usage error=3 (configurable in policy).

Bypass resistance (by design):
- the mandatory reviewers of `routing.always` are re-applied here, whatever
  the impact file says; --base/--head recomputes the impact independently;
- the verdict is recomputed from the findings: a report claiming PASS while
  carrying blocking findings is treated as FAIL;
- severities in `blocking_severities` block even if the agent set
  "blocking": false (an agent can escalate, never de-escalate);
- reports with unknown fields, a wrong commit or a wrong agent name are
  INVALID/STALE -> INCOMPLETE;
- exceptions are read ONLY from agent-platform/policies/exceptions.yaml and
  must be approved by a human and not expired;
- there is no option, environment variable or report field that skips the gate.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

RESERVED_FILES = {"impact.json", "quality-gate.json"}


def fingerprint(f: dict) -> str:
    title = re.sub(r"\s+", " ", f.get("title", "")).strip().lower()
    return f"{f.get('category')}|{f.get('file')}|{f.get('line')}|{title}"


def sha_match(a: str, b: str) -> bool:
    """Same commit, by its full name: a short one can be chosen to fit another commit."""
    return a.lower() == b.lower()


def _load_exceptions(path: Path, today: dt.date) -> tuple[dict[str, dict], list[str]]:
    if not path.exists():
        return {}, []
    data = aplib.load_yaml(path) or {}
    valid, ignored = {}, []
    for exc in data.get("exceptions") or []:
        fp = exc.get("fingerprint")
        who = (exc.get("approved_by") or "").strip()
        reason = (exc.get("reason") or "").strip()
        try:
            expires = dt.date.fromisoformat(str(exc.get("expires")))
        except ValueError:
            expires = None
        if not fp or not who or not reason or expires is None:
            ignored.append(f"exception ignored (missing fingerprint/approved_by/reason/expires): {fp}")
        elif expires < today:
            ignored.append(f"exception expired on {expires}: {fp}")
        else:
            valid[fp] = exc
    return valid, ignored


def _recompute_impact(root: Path, base: str, head: str, full: bool) -> dict:
    cmd = [sys.executable, str(Path(__file__).with_name("detect-impact.py")),
           "--root", str(root), "--base", base, "--head", head]
    if full:
        cmd.append("--full")
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def evaluate(reports_dir: Path, commit: str, policy: dict, schema: dict,
             impact: dict | None, exceptions: dict[str, dict],
             exception_notes: list[str], extra_required: list[str] | None = None) -> dict:
    gate = policy["quality_gate"]
    blocking_sev = set(gate.get("blocking_severities", ["CRITICAL", "HIGH"]))
    blocking_cat = set(gate.get("blocking_categories", []))
    potential_blocks = gate.get("potential_findings_block", True)
    reasons: list[dict] = []

    def add(verdict: str, code: str, message: str) -> None:
        reasons.append({"verdict": verdict, "code": code, "message": message})

    # ---------------- required agents (never fewer than policy.always) -------
    required = list(policy["routing"]["always"])
    if impact is None:
        add("INCOMPLETE", "IMPACT_MISSING", "no impact analysis provided: specialist routing unknown")
    else:
        if impact.get("commit_sha") and not sha_match(str(impact["commit_sha"]), commit):
            add("INCOMPLETE", "IMPACT_STALE",
                f"impact computed for {impact.get('commit_sha')} but gate runs for {commit}")
        for a in impact.get("required_agents", []):
            if a not in required:
                required.append(a)
    for a in extra_required or []:
        if a not in required:
            required.append(a)

    # ---------------- load reports ------------------------------------------
    files = sorted(p for p in reports_dir.glob("*.json") if p.name not in RESERVED_FILES) \
        if reports_dir.is_dir() else []
    by_agent: dict[str, list[tuple[Path, dict | None, list[str]]]] = {}
    for path in files:
        errors: list[str] = []
        data = None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            errors.append(f"not valid JSON: {exc}")
        agent = path.stem
        if data is not None:
            errors.extend(aplib.validate(data, schema))
            if isinstance(data, dict) and data.get("agent") != agent:
                errors.append(f"agent field {data.get('agent')!r} does not match file name {path.name}")
        by_agent.setdefault(agent, []).append((path, data, errors))

    agents_out: list[dict] = []
    valid_reports: list[dict] = []
    for agent in sorted(set(required) | set(by_agent)):
        is_req = agent in required
        entries = by_agent.get(agent, [])
        row = {"agent": agent, "required": is_req, "state": "OK",
               "reported_status": None, "effective_status": "INCOMPLETE", "errors": []}
        if not entries:
            row["state"] = "MISSING"
            row["errors"].append("no report: the reviewer did not run or did not finish")
            if is_req:
                add("INCOMPLETE", "REVIEW_MISSING", f"mandatory review '{agent}' is missing")
            agents_out.append(row)
            continue
        path, data, errors = entries[0]
        if errors:
            row["state"] = "INVALID"
            row["errors"] = errors[:20]
            add("INCOMPLETE", "REPORT_INVALID", f"report of '{agent}' is invalid: {errors[0]}")
            agents_out.append(row)
            continue
        assert isinstance(data, dict)
        row["reported_status"] = data["status"]
        if not sha_match(data["commit_sha"], commit):
            row["state"] = "STALE"
            row["errors"].append(f"report is for commit {data['commit_sha']}, expected {commit}")
            add("INCOMPLETE", "REPORT_STALE", f"report of '{agent}' targets commit {data['commit_sha']}, not {commit}")
            agents_out.append(row)
            continue
        valid_reports.append(data)
        has_blocking = False
        for f in data["findings"]:
            sev_block = f["severity"] in blocking_sev and (potential_blocks or f.get("finding_type") != "POTENTIAL")
            if f["blocking"] or sev_block or f["category"] in blocking_cat:
                if fingerprint(f) not in exceptions:
                    has_blocking = True
        if data["status"] == "INCOMPLETE":
            row["effective_status"] = "INCOMPLETE"
            add("INCOMPLETE", "AGENT_INCOMPLETE", f"'{agent}' reported INCOMPLETE: {data['summary'][:200]}")
        elif data["status"] == "FAIL":
            row["effective_status"] = "FAIL"
            add("FAIL", "AGENT_FAILED", f"'{agent}' reported FAIL: {data['summary'][:200]}")
        elif has_blocking:
            row["effective_status"] = "FAIL"
            row["errors"].append("status PASS contradicts blocking findings: recomputed as FAIL")
            add("FAIL", "STATUS_INCONSISTENT", f"'{agent}' claimed PASS with blocking findings")
        else:
            row["effective_status"] = "PASS"
        agents_out.append(row)

    # ---------------- consolidate + deduplicate findings --------------------
    merged: dict[str, dict] = {}
    for rep in valid_reports:
        for f in rep["findings"]:
            fp = fingerprint(f)
            cur = merged.get(fp)
            if cur is None:
                merged[fp] = {
                    "fingerprint": fp, "severity": f["severity"], "category": f["category"],
                    "title": f["title"], "file": f["file"], "line": f["line"],
                    "finding_type": f.get("finding_type", "CONFIRMED"),
                    "confidence": f["confidence"], "recommendation": f["recommendation"],
                    "sources": [f"{rep['agent']}:{f['id']}"], "blocking": bool(f["blocking"]),
                    "excepted": False,
                }
            else:
                cur["sources"].append(f"{rep['agent']}:{f['id']}")
                cur["blocking"] = cur["blocking"] or bool(f["blocking"])
                if aplib.SEVERITY_RANK[f["severity"]] < aplib.SEVERITY_RANK[cur["severity"]]:
                    cur["severity"] = f["severity"]
                if f.get("finding_type", "CONFIRMED") == "CONFIRMED":
                    cur["finding_type"] = "CONFIRMED"
    counts = {s: 0 for s in aplib.SEVERITIES}
    for fp, f in merged.items():
        sev_block = f["severity"] in blocking_sev and (potential_blocks or f["finding_type"] != "POTENTIAL")
        f["blocking"] = f["blocking"] or sev_block or f["category"] in blocking_cat
        f["sources"] = sorted(set(f["sources"]))
        if fp in exceptions:
            f["excepted"] = True
            continue
        counts[f["severity"]] += 1
        if f["blocking"]:
            add("FAIL", "BLOCKING_FINDING",
                f"{f['severity']} {f['category']}: {f['title']} ({f['file']}:{f['line']})")
    if gate.get("max_medium") is not None and counts["MEDIUM"] > gate["max_medium"]:
        add("FAIL", "THRESHOLD_MEDIUM", f"{counts['MEDIUM']} MEDIUM findings > max_medium={gate['max_medium']}")
    if gate.get("max_low") is not None and counts["LOW"] > gate["max_low"]:
        add("FAIL", "THRESHOLD_LOW", f"{counts['LOW']} LOW findings > max_low={gate['max_low']}")

    # ---------------- mandatory checks --------------------------------------
    statuses: dict[str, list[str]] = {}
    for rep in valid_reports:
        for chk in rep["checks_executed"]:
            # "PASSED" only counts from the script that runs the check (as in audit-report.py); a failure from anyone
            if chk["status"] != "PASSED" or rep["agent"] == aplib.CHECK_OWNER.get(chk["name"], "static-analysis"):
                statuses.setdefault(chk["name"], []).append(chk["status"])
            if chk.get("mandatory") and chk["status"] == "FAILED":
                add("FAIL", "MANDATORY_CHECK_FAILED", f"{rep['agent']}: mandatory check '{chk['name']}' failed")
            elif chk.get("mandatory") and chk["status"] in ("SKIPPED", "ERROR"):
                add("INCOMPLETE", "MANDATORY_CHECK_NOT_RUN",
                    f"{rep['agent']}: mandatory check '{chk['name']}' was {chk['status']}")
    for name in gate.get("mandatory_checks", []):
        st = statuses.get(name, [])
        if "FAILED" in st:
            add("FAIL", "MANDATORY_CHECK_FAILED", f"mandatory check '{name}' failed")
        elif "PASSED" not in st:
            add("INCOMPLETE", "MANDATORY_CHECK_NOT_RUN",
                f"mandatory check '{name}' was not executed successfully ({', '.join(st) or 'absent'})")

    # ---------------- verdict -----------------------------------------------
    present = {r["verdict"] for r in reasons}
    verdict = next((v for v in gate.get("precedence", ["FAIL", "INCOMPLETE", "PASS"])
                    if v in present or v == "PASS"), "PASS")
    reasons.sort(key=lambda r: (0 if r["verdict"] == "FAIL" else 1, r["code"], r["message"]))
    findings = sorted(merged.values(), key=lambda f: (aplib.SEVERITY_RANK[f["severity"]],
                                                       str(f["file"]), f["line"] or 0, f["title"]))
    return {
        "verdict": verdict,
        "commit_sha": commit,
        "policy_version": int(policy.get("version", 1)),
        "required_agents": required,
        "agents": agents_out,
        "findings": findings,
        "reasons": reasons,
        "counts": counts,
    }


def inputs_digest(reports_dir: Path, extra: list[Path]) -> str:
    h = hashlib.sha256()
    paths = sorted(reports_dir.glob("*.json")) if reports_dir.is_dir() else []
    for p in paths + [e for e in extra if e and e.exists()]:
        if p.name == "quality-gate.json":
            continue
        h.update(p.name.encode())
        h.update(aplib.sha256_file(p).encode())
    return h.hexdigest()


def to_markdown(res: dict, exception_notes: list[str]) -> str:
    icon = {"PASS": "✅", "FAIL": "❌", "INCOMPLETE": "⚠️"}[res["verdict"]]
    lines = [f"# Quality Gate : {icon} {res['verdict']}", "",
             f"- Commit : `{res['commit_sha']}`",
             f"- Revues requises : {', '.join(f'`{a}`' for a in res['required_agents'])}",
             f"- Anomalies (hors exceptions) : " + ", ".join(f"{k} {v}" for k, v in res["counts"].items()),
             ""]
    if unread := res.get("unread_files"):
        names = ", ".join(aplib.md_code(f) for f in unread[:20])
        lines += [f"> **À relire par une personne : {len(unread)} fichier(s) modifié(s) que les relecteurs n'ouvrent pas** (données, secrets possibles, binaires ou trop gros) : "
                  + names + (f" et {len(unread) - 20} autres" if len(unread) > 20 else "") + ". Le verdict ne porte pas sur leur contenu.", ""]
    if res["reasons"]:
        lines += ["## Raisons du verdict", ""]
        lines += [f"- **{r['verdict']}** `{r['code']}` — {aplib.md_text(r['message'])}" for r in res["reasons"]]
        lines.append("")
    lines += ["## Revues", "", "| Agent | Requis | État | Statut déclaré | Statut retenu |",
              "|---|---|---|---|---|"]
    for a in res["agents"]:
        lines.append(f"| `{a['agent']}` | {'oui' if a['required'] else 'non'} | {a['state']} | "
                     f"{a['reported_status'] or '—'} | {a['effective_status']} |")
    lines.append("")
    if res["findings"]:
        lines += ["## Anomalies consolidées", "",
                  "| Sévérité | Type | Bloquante | Catégorie | Emplacement | Titre | Sources |",
                  "|---|---|---|---|---|---|---|"]
        for f in res["findings"]:
            loc = f"{f['file']}:{f['line']}" if f["file"] else "—"
            block = "exception" if f["excepted"] else ("oui" if f["blocking"] else "non")
            lines.append(f"| {f['severity']} | {f.get('finding_type', '')} | {block} | {f['category']} | "
                         f"{aplib.md_code(loc)} | {aplib.md_text(f['title'])} | {', '.join(f['sources'])} |")
        lines.append("")
    if exception_notes:
        lines += ["## Exceptions ignorées", ""] + [f"- {aplib.md_text(n)}" for n in exception_notes] + [""]
    lines.append("_Verdict calculé par `agent-platform/scripts/quality-gate.py` (déterministe, sans LLM)._")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--reports", type=Path, required=True, help="directory of <agent>.json reports")
    ap.add_argument("--commit", required=True, help="SHA of the analysed commit")
    ap.add_argument("--impact", type=Path, help="impact.json from detect-impact.py")
    ap.add_argument("--base", help="recompute the impact independently (recommended)")
    ap.add_argument("--head", help="head ref used with --base (default: --commit)")
    ap.add_argument("--full", action="store_true", help="require every reviewer (/review-full)")
    ap.add_argument("--out", type=Path, help="write verdict JSON (default: <reports>/quality-gate.json)")
    ap.add_argument("--markdown", type=Path, help="write a Markdown report")
    ap.add_argument("--today", help="ISO date used to evaluate exception expiry (tests)")
    args = ap.parse_args(argv)

    root = (args.root or Path.cwd()).resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    paths = aplib.platform_paths(root)
    policy = aplib.load_review_policy(paths)
    schema = aplib.load_json(paths["review_schema"])
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    exceptions, exc_notes = _load_exceptions(paths["exceptions"], today)

    impact = aplib.load_json(args.impact) if args.impact and args.impact.exists() else None
    if args.impact and not args.impact.exists():
        print(f"impact file not found: {args.impact}", file=sys.stderr)
    extra: list[str] = []
    recomputed: dict = {}
    if args.base:
        recomputed = _recompute_impact(root, args.base, args.head or args.commit, args.full)
        extra = recomputed["required_agents"]
        if impact is None:
            impact = recomputed
    elif args.full:
        registry = aplib.load_yaml(paths["agents_registry"])
        extra = [a["id"] for a in aplib.agents_for(registry, "review")]

    res = evaluate(args.reports, args.commit, policy, schema, impact, exceptions, exc_notes, extra)
    res["unread_files"] = sorted({f for i in (impact or {}, recomputed) for f in i.get("unread_files", [])})
    res["inputs_sha256"] = inputs_digest(args.reports, [args.impact, paths["review_policy"], paths["exceptions"]])
    gate_schema = aplib.load_json(paths["gate_schema"])
    errs = aplib.validate(res, gate_schema)
    if errs:  # programming error: never emit an unvalidated verdict
        print("internal error, gate output invalid: " + "; ".join(errs), file=sys.stderr)
        return 3
    out = args.out or (args.reports / "quality-gate.json")
    aplib.write_output(out, aplib.dump_json(res), root)
    md = to_markdown(res, exc_notes)
    if args.markdown:
        aplib.write_output(args.markdown, md, root)
    sys.stdout.write(md)
    return int(policy["quality_gate"].get("exit_codes", {}).get(res["verdict"], 1))


if __name__ == "__main__":
    sys.exit(main())
