#!/usr/bin/env python3
"""Deterministic audit report: scores, priorities, roadmap (no LLM, no network).

Inputs (directory written by the /audit workflow):
  <dir>/app-map.json                  from map-app.py (required reviewers, lots)
  <dir>/reports/<agent>--<lot>.json   one review report per lot
  <dir>/reports/static-analysis.json, deps-audit.json, project-checks.json, live-evidence.json
Output: <dir>/audit.json (+ Markdown), and a summary kept in <dir>/history/
so that the next audit can be compared with this one.

What a model cannot influence:
- a score is computed from the findings with the formula of
  audit-policy.yaml#scoring, never taken from a report;
- a domain whose reviewer did not deliver a valid report has NO score (it is
  never presented as good), and the audit is PARTIAL;
- a file counts as read only if the report of its lot lists it in
  `scope.files` (a declaration of the reviewer: it is not proof of a reading);
  the files not declared, and the source files excluded from the lots, are
  listed and make the audit PARTIAL;
- a check that did not run is shown as SKIPPED, never as passed;
- exceptions come only from agent-platform/policies/exceptions.yaml;
- duplicates: reviewers work in parallel and may describe one defect several
  times. The main agent may group them in <dir>/duplicates.json
  ({"groups": [["code-reviewer#1:CR-001", "saas-product-reviewer#1:SAAS-003"]]},
  names given by --list). A group is accepted only between different reviewers,
  each on the file or in the category of another one; the most severe finding speaks for the group,
  and the report lists what every group holds, so grouping can neither lower a
  severity nor hide a finding. It does raise the score, since a group counts
  once: the report says how many findings the main agent grouped.

Exit code 0 when the report is written (an audit is not a merge gate);
with --strict, 2 when the audit is PARTIAL.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

UNKNOWN = "inconnu"
CONTEXT = {"platform_version": "version de la plateforme", "policy_version": "politique d'audit",
           "harness": "outil", "model": "modèle", "scanners": "analyseurs lancés", "data": "fichiers de données"}
# Mandatory check -> deterministic report that runs it. A reviewer cannot declare it done.
CHECK_OWNER = {"secret-scan": "static-analysis"}
TIER0 = ["static-analysis", "deps-audit", "project-checks", "live-evidence"]
SCANNERS = {"gitleaks", "semgrep", "trivy", "npm"}  # their absence changes the notes, not the application
EFFORT_RANK = {"S": 0, "M": 1, "L": 2, None: 3}
CONFIDENCE_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
BUCKET = {"CRITICAL": "NOW", "HIGH": "NOW", "MEDIUM": "NEXT", "LOW": "LATER", "INFO": "LATER"}
STATE_FR = {"ASSESSED": "évalué", "PARTIAL": "partiel", "NOT_ASSESSED": "non évalué", "NOT_APPLICABLE": "sans objet"}

gate = aplib.load_script("quality-gate")


def grade_of(score: int | None, grades: dict[str, int]) -> str | None:
    if score is None:
        return None
    for letter, threshold in sorted(grades.items(), key=lambda kv: -kv[1]):
        if score >= threshold:
            return letter
    return min(grades, key=lambda k: grades[k])


def score_of(findings: list[dict], scoring: dict) -> tuple[int, float]:
    penalty = 0.0
    for f in findings:
        p = float(scoring["penalties"].get(f["severity"], 0))
        if f["finding_type"] == "POTENTIAL":
            p *= float(scoring.get("potential_factor", 0.5))
        penalty += p
    return round(100 / (1 + penalty / float(scoring.get("scale", 50)))), round(penalty, 1)


HEAD_FIELDS = ["fingerprint", "domain", "severity", "category", "title", "file", "line", "finding_type", "confidence",
               "evidence", "impact", "recommendation"]


def strength(f: dict) -> tuple:
    """Sort key: the finding that speaks for a group of duplicates comes first."""
    return (aplib.SEVERITY_RANK[f["severity"]], f["finding_type"] != "CONFIRMED", CONFIDENCE_RANK[f["confidence"]])


def reviewers_of(f: dict) -> set[str]:
    return {re.sub(r"#\d+$", "", s.rsplit(":", 1)[0]) for s in f["sources"]}


def merge_into(cur: dict, other: dict) -> None:
    """Merge a duplicate into `cur`.

    The most severe finding speaks for the group, whole: its title, evidence
    and CONFIRMED / POTENTIAL stay together, so that a confirmed minor
    finding never makes a critical hypothesis look confirmed.
    """
    weaker = cur if strength(other) < strength(cur) else other
    detail_other = {k: weaker[k] for k in ("title", "severity", "category", "file", "line", "evidence", "impact", "recommendation")}
    titles = set(cur["also"]) | set(other["also"]) | {cur["title"], other["title"]}
    place = (cur["file"], cur["line"]) if cur["file"] else (other["file"], other["line"])
    if strength(other) < strength(cur):
        cur.update({k: other[k] for k in HEAD_FIELDS})
    if not cur["file"]:
        cur["file"], cur["line"] = place
    cur["sources"] = sorted(set(cur["sources"]) | set(other["sources"]))
    cur["also"] = sorted(titles - {cur["title"]})
    if other["effort"] and (not cur["effort"] or EFFORT_RANK[other["effort"]] > EFFORT_RANK[cur["effort"]]):
        cur["effort"] = other["effort"]
    cur["merged"] = cur["merged"] + [detail_other] + other["merged"]
    # an exception covers one exact finding: never extend it to a duplicate
    cur["excepted"] = cur["excepted"] and other["excepted"]


_PACKAGE = {"static-analysis": re.compile(r"^\S+ in (\S+) "), "deps-audit": re.compile(r"^Vulnerable dependency (\S+) \(")}


def vulnerable_package(source: str, f: dict) -> tuple | None:
    """(file, package) of a finding of a dependency scanner (titles written by our own scripts)."""
    rx = _PACKAGE.get(source)
    m = rx.match(f["title"]) if rx and f["category"] == "supply-chain" else None
    return (f["file"], m.group(1)) if m else None


def apply_groups(findings: list[dict], groups, notes: list[dict]) -> list[dict]:
    """Merge the groups of duplicates.json that respect the rules, refuse the others."""
    def refuse(why: str) -> None:
        notes.append({"source": "duplicates", "text": f"regroupement refusé : {why}"})
    if not isinstance(groups, list):
        refuse("format invalide")
        return findings
    owner = {s: f for f in findings for s in f["sources"]}
    grouped = 0
    for group in groups:
        if not isinstance(group, list) or not all(isinstance(s, str) for s in group):
            refuse("format invalide")
            continue
        unknown = [s for s in group if s not in owner]
        if unknown:
            refuse(f"constat inconnu {', '.join(unknown)}")
            continue
        members: list[dict] = []
        for s in group:
            if not any(owner[s] is m for m in members):
                members.append(owner[s])
        if len(members) < 2:
            continue
        reviewers = [r for m in members for r in reviewers_of(m)]
        if len(reviewers) != len(set(reviewers)):
            refuse(f"deux constats du même relecteur ({', '.join(group)})")
            continue
        near, left = [members[0]], members[1:]
        while more := [m for m in left if any(m["category"] == n["category"] or (m["file"] and m["file"] == n["file"]) for n in near)]:
            near += more
            left = [m for m in left if not any(m is n for n in more)]
        if left:
            refuse(f"un constat n'a ni le même fichier ni la même catégorie qu'un autre du groupe ({', '.join(group)})")
            continue
        members.sort(key=strength)
        head = members[0]
        for m in members[1:]:
            merge_into(head, m)
            for s in m["sources"]:
                owner[s] = head
            findings = [f for f in findings if f is not m]
            grouped += 1
    if grouped:
        notes.append({"source": "duplicates", "text": f"{grouped} constat(s) regroupé(s) avec un autre par l'agent principal : "
                      "chaque groupe compte une fois, les notes sont donc plus hautes que sans regroupement."})
    return findings


def load_report(path: Path, schema: dict, agent: str, commit: str, lot: str | None = None) -> tuple[dict | None, str, list[str]]:
    """(report or None, state, errors). state: OK | INVALID | STALE."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, "INVALID", [f"not valid JSON: {exc}"]
    errors = aplib.validate(data, schema)
    if isinstance(data, dict) and data.get("agent") != agent:
        errors.append(f"agent field {data.get('agent')!r} does not match file name {path.name}")
    said = (data.get("scope") or {}).get("lot") if lot and not errors else None
    if said and said != lot:
        errors.append(f"report is for lot {said!r}, not {lot!r}")
    if errors:
        return None, "INVALID", errors[:10]
    if not gate.sha_match(data["commit_sha"], commit):
        return None, "STALE", [f"report is for commit {data['commit_sha']}, the audit is for {commit}"]
    return data, "OK", []


def evaluate(audit_dir: Path, app_map: dict, policy: dict, review_policy: dict, schema: dict,
             exceptions: dict[str, dict], previous: dict | None, today: dt.date, context: dict | None = None) -> dict:
    commit = app_map["commit_sha"]
    context = context or dict.fromkeys(CONTEXT, UNKNOWN)
    reports_dir = audit_dir / "reports"
    scoring = policy["scoring"]
    domains_cfg: dict[str, dict] = policy["domains"]
    domain_of = {cat: d for d, cfg in domains_cfg.items() for cat in cfg["categories"]}
    reasons: list[str] = []
    valid: list[tuple[str, dict]] = []  # (source label, report)
    limitations: list[dict] = []
    seen_files: set[str] = set()

    # ---------------- lots -------------------------------------------------
    lots_out = []
    single = {a: sum(1 for lot in app_map["lots"] if lot["agent"] == a) == 1 for a in app_map["required_agents"]}
    for lot in app_map["lots"]:
        agent, idx = lot["agent"], lot["index"]
        row = {"id": lot["id"], "agent": agent, "state": "MISSING", "files": len(lot["files"]),
               "files_read": 0, "unread": list(lot["files"]), "errors": []}
        path = reports_dir / f"{agent}--{idx}.json"
        if not path.exists() and single.get(agent) and (reports_dir / f"{agent}.json").exists():
            path = reports_dir / f"{agent}.json"
        if not path.exists():
            row["errors"].append("no report: the reviewer did not run or did not finish")
            reasons.append(f"lot {lot['id']} : aucun rapport")
            lots_out.append(row)
            continue
        seen_files.add(path.name)
        data, state, errors = load_report(path, schema, agent, commit, lot["id"])
        row["state"], row["errors"] = state, errors
        if data is None:
            reasons.append(f"lot {lot['id']} : rapport {'invalide' if state == 'INVALID' else 'd’un autre commit'}")
            lots_out.append(row)
            continue
        read = set((data.get("scope") or {}).get("files") or [])
        row["unread"] = [f for f in lot["files"] if f not in read]
        row["files_read"] = len(lot["files"]) - len(row["unread"])
        if data["status"] == "INCOMPLETE" or row["unread"]:
            row["state"] = "PARTIAL"
            why = "relecteur INCOMPLETE" if data["status"] == "INCOMPLETE" else f"{len(row['unread'])} fichier(s) non lu(s)"
            reasons.append(f"lot {lot['id']} : {why}")
        valid.append((lot["id"], data))
        limitations += [{"source": lot["id"], "text": t} for t in data["limitations"]]
        lots_out.append(row)

    for path in sorted((reports_dir / "replaced").glob("*.json")):
        agent, _, rest = path.stem.partition("--")
        try:
            n = f"{len(json.loads(path.read_text(encoding='utf-8'))['findings'])} constat(s)"
        except (OSError, ValueError, KeyError, TypeError):
            n = "illisible"
        now = next((f"a {len(d['findings'])} constat(s)" for lot, d in valid if lot == f"{agent}#{rest.split('--')[0]}"), "n'est pas valide")
        limitations.append({"source": "save-reports", "text": f"lot {agent}#{rest.split('--')[0]} : une réponse ({n}) a été remplacée ; "
                            f"le rapport retenu {now}. L'ancienne est dans reports/replaced/{path.name}."})

    # ---------------- deterministic reports --------------------------------
    checks_out: list[dict] = []
    for name in TIER0:
        path = reports_dir / f"{name}.json"
        expected = name != "live-evidence" or app_map.get("live")
        if not path.exists():
            if expected:
                reasons.append(f"rapport déterministe « {name} » absent")
            continue
        seen_files.add(path.name)
        data, state, errors = load_report(path, schema, name, commit)
        if data is None:
            reasons.append(f"rapport déterministe « {name} » {'invalide' if state == 'INVALID' else 'd’un autre commit'} : {errors[0]}")
            continue
        if data["status"] == "INCOMPLETE":
            reasons.append(f"« {name} » incomplet : {data['summary'][:200]}")
        valid.append((name, data))
        limitations += [{"source": name, "text": t} for t in data["limitations"]]
    extras = sorted(p.name for p in reports_dir.glob("*.json") if p.name not in seen_files) if reports_dir.is_dir() else []
    for name in extras:
        limitations.append({"source": "audit-report", "text": f"rapport {name} ignoré : il ne correspond à aucun lot de la cartographie"})

    statuses: dict[str, list[str]] = {}
    for source, rep in valid:
        for chk in rep["checks_executed"]:
            if source == CHECK_OWNER.get(chk["name"], "static-analysis"):
                statuses.setdefault(chk["name"], []).append(chk["status"])
            if source in TIER0:  # a check that a model says it ran proves nothing
                checks_out.append({"name": chk["name"], "status": chk["status"], "source": source,
                                   "details": (chk.get("details") or "").splitlines()[0][:300] if chk.get("details") else ""})
    for name in review_policy["quality_gate"].get("mandatory_checks", []):
        if not statuses.get(name) or set(statuses[name]) - {"PASSED", "FAILED"}:
            reasons.append(f"contrôle obligatoire « {name} » non exécuté")
    checks_out.sort(key=lambda c: (c["name"], c["source"]))

    ran = {c["tool"] for source, rep in valid if source in TIER0 for c in rep["checks_executed"]
           if c.get("tool") in SCANNERS and c["status"] in ("PASSED", "FAILED")}
    context = {**context, "scanners": ", ".join(sorted(ran))[:80] or "aucun",
               "data": "aucun repéré" if not app_map.get("data_files") else
               "attribués aux relecteurs (accord déclaré)" if app_map.get("data_included") else "non attribués aux relecteurs"}
    if n := len(app_map.get("test_data") or []):
        limitations.append({"source": "app-map", "text": f"{n} fichier(s) de données de test attribué(s) aux relecteurs : "
                            "le script ne sait pas s'ils viennent de vraies personnes."})

    if accepted := app_map.get("flagged_included"):
        limitations.append({"source": "app-map", "text": "fichiers où un secret est peut-être écrit attribués aux relecteurs (accord déclaré) : "
                            + ", ".join(accepted[:20]) + (f" et {len(accepted) - 20} autres" if len(accepted) > 20 else "") + "."})

    # ---------------- findings: merge, deduplicate --------------------------
    merged: dict[str, dict] = {}
    packages: dict[tuple, dict] = {}
    unique: list[dict] = []
    by_place: dict[tuple, list[dict]] = {}
    same_place = 0
    for source, rep in valid:
        for f in rep["findings"]:
            fp = gate.fingerprint(f)
            domain = domain_of.get(f["category"], "quality")
            new = {
                "fingerprint": fp, "domain": domain, "severity": f["severity"], "category": f["category"],
                "title": f["title"], "file": f["file"], "line": f["line"],
                "finding_type": f.get("finding_type", "CONFIRMED"), "confidence": f["confidence"],
                "effort": f.get("effort"), "cwe": f.get("cwe"), "evidence": f["evidence"][:1000], "impact": f["impact"],
                "recommendation": f["recommendation"], "sources": [f"{source}:{f['id']}"], "also": [], "merged": [],
                "excepted": fp in exceptions,
            }
            here = by_place.setdefault((f["category"], f["file"], f["line"], f["cwe"]), []) if f["file"] and f["line"] and f.get("cwe") else []
            # same place, category and CWE, another reviewer: the same defect. Without the same CWE, two defects may
            # share a line: the main agent decides. The same reviewer reporting twice on one line means two defects.
            same = merged.get(fp) or next((m for m in here if not reviewers_of(m) & reviewers_of(new)), None)
            # one vulnerable package is one defect, whatever the number of scanners and of advisories
            same_place += same is not None and not reviewers_of(same) >= reviewers_of(new)
            package = vulnerable_package(source, f)
            if package:
                same = same or packages.get(package)
            if same is None:
                same = new
                unique.append(new)
                here.append(new)
            elif same is not new:
                merge_into(same, new)
            merged[fp] = same  # also when absorbed: another lot may report it again
            if package:
                packages[package] = same
    for f in unique:
        del f["cwe"]
    if same_place:
        limitations.append({"source": "duplicates", "text": f"{same_place} constat(s) regroupé(s) par le script avec celui d'un autre relecteur : même "
                            "ligne, même catégorie et même CWE, ou même titre. Chaque groupe compte une fois ; voir « Constats regroupés »."})
    dup_path = audit_dir / "duplicates.json"
    if dup_path.exists():
        try:
            dup = json.loads(dup_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            dup = None
        unique = apply_groups(unique, dup.get("groups") if isinstance(dup, dict) else None, limitations)
    weights = {d: cfg.get("weight", 0) for d, cfg in domains_cfg.items()}
    findings = sorted(unique, key=lambda f: (
        f["excepted"], aplib.SEVERITY_RANK[f["severity"]], f["finding_type"] != "CONFIRMED",
        CONFIDENCE_RANK[f["confidence"]], EFFORT_RANK[f["effort"]], -weights.get(f["domain"], 0),
        str(f["file"]), f["line"] or 0, f["title"]))
    for rank, f in enumerate(findings, start=1):
        f["rank"] = rank
        f["bucket"] = BUCKET[f["severity"]]
    active = [f for f in findings if not f["excepted"]]
    counts = {s: sum(1 for f in active if f["severity"] == s) for s in aplib.SEVERITIES}

    # ---------------- domains ----------------------------------------------
    domains_out = []
    min_coverage = float(scoring["min_coverage_pct"])
    for d, cfg in domains_cfg.items():
        own = [f for f in active if f["domain"] == d]
        lead_lots = [lot for lot in lots_out if lot["agent"] == cfg["lead"]]
        # what the cap of lots left out was not read by the lead: it counts as not covered
        beyond = len(app_map.get("unassigned", {}).get(cfg["lead"], []))
        given = sum(lot["files"] for lot in lead_lots) + beyond
        coverage = round(100 * sum(lot["files_read"] for lot in lead_lots) / given, 1) if given else None
        if cfg["lead"] not in app_map["required_agents"] or not given:  # nothing to read is not a perfect score
            status = "PARTIAL" if own else "NOT_APPLICABLE"
        elif lead_lots and not beyond and all(lot["state"] == "OK" for lot in lead_lots):
            status = "ASSESSED"
        elif coverage is not None and coverage >= min_coverage:
            status = "PARTIAL"
        else:
            status = "NOT_ASSESSED"
        if beyond:
            reasons.append(f"domaine « {cfg['label']} » : {beyond} fichier(s) au-delà du plafond du relecteur {cfg['lead']}")
        score = penalty = None
        if status in ("ASSESSED", "PARTIAL"):
            score, penalty = score_of(own, scoring)
            most = scoring["max_score_without_tests"]
            if d == "tests" and app_map["inventory"]["tests"].get("untested") and score > most:
                score = most
                limitations.append({"source": "audit-report", "text": f"aucun fichier de test dans le dépôt : la note des tests ne dépasse pas {most}."})
        domains_out.append({
            "id": d, "label": cfg["label"], "lead": cfg["lead"], "status": status, "weight": cfg.get("weight", 0),
            "score": score, "grade": grade_of(score, scoring["grades"]), "penalty": penalty, "coverage_pct": coverage,
            # serious findings of the lead counted in another domain, where their category puts them
            "lead_elsewhere": sum(1 for f in active if f["domain"] != d and f["severity"] in ("CRITICAL", "HIGH")
                                  and any(s.split("#")[0] == cfg["lead"] for s in f["sources"]))
            if sum(c["lead"] == cfg["lead"] for c in domains_cfg.values()) == 1 else 0,
            "counts": {s: sum(1 for f in own if f["severity"] == s) for s in aplib.SEVERITIES},
        })
        if status == "NOT_ASSESSED":
            reasons.append(f"domaine « {cfg['label']} » non évalué (relecteur {cfg['lead']} : {coverage or 0:g} % des fichiers lus, "
                           f"minimum {min_coverage:g} %)")

    scored = [d for d in domains_out if d["score"] is not None and d["weight"] > 0]
    total_w = sum(d["weight"] for d in scored)
    applicable_w = sum(d["weight"] for d in domains_out if d["status"] != "NOT_APPLICABLE")
    # a global grade that rests on a minority of the domains would say nothing of the application
    enough = total_w and 100 * total_w >= min_coverage * applicable_w
    g_score = round(sum(d["score"] * d["weight"] for d in scored) / total_w) if enough else None
    g_grade = grade_of(g_score, scoring["grades"])
    cap = scoring.get("critical_caps_global_grade")
    capped = False
    if g_grade and cap and any(f["severity"] == "CRITICAL" and f["finding_type"] == "CONFIRMED" for f in active):
        if scoring["grades"][g_grade] > scoring["grades"][cap]:
            g_grade, capped = cap, True

    # ---------------- completeness -----------------------------------------
    for agent in policy["routing"]["always"]:
        if agent not in app_map["required_agents"]:
            reasons.append(f"relecteur obligatoire « {agent} » absent de la cartographie")
    if orphans := app_map.get("orphans"):
        reasons.append(f"{len(orphans)} fichier(s) à lire attribué(s) à aucun relecteur : {', '.join(orphans[:5])}")
    unread_source = [e["path"] for e in app_map.get("excluded", []) if e.get("unread_source")]
    if unread_source:
        reasons.append(f"{len(unread_source)} fichier(s) de code, de configuration ou de base de données lu(s) par personne "
                       "(trop volumineux, générés, données retenues, sous-module, dossier de construction…)")
    to_read = sorted({p for lot in app_map["lots"] for p in lot["files"]})
    read = {p for lot, src in zip(app_map["lots"], lots_out) for p in lot["files"] if p not in src["unread"]}
    coverage_all = round(100 * len(read) / len(to_read), 1) if to_read else 100.0
    completeness = {"status": "PARTIAL" if reasons else "COMPLETE", "files_to_read": len(to_read),
                    "files_read": len(read), "coverage_pct": coverage_all, "reasons": sorted(set(reasons))}

    # ---------------- comparison -------------------------------------------
    comparison = None
    if previous:
        prev_domains = {d["id"]: d for d in previous.get("domains", [])}
        before = previous.get("context") or {}
        now = {d["id"]: d["status"] for d in domains_out}
        same_status = {d: s["status"] == now.get(d) for d, s in prev_domains.items()}
        same_scope = previous["live"] == bool(app_map.get("live"))
        changed = [] if same_scope else ["périmètre : " + " → ".join(
            "code et application en service" if x else "code uniquement" for x in (previous["live"], app_map.get("live")))]
        if (previous["completeness"], previous["coverage_pct"]) != (completeness["status"], coverage_all):
            changed.append(f"complétude : {previous['completeness']} ({previous['coverage_pct']} % lus) → "
                           f"{completeness['status']} ({coverage_all} % lus)")
        comparison = {
            "warnings": changed + [f"{label} : {before.get(key, UNKNOWN)} → {context[key]}" for key, label in CONTEXT.items()
                         if before.get(key, UNKNOWN) != context[key]],
            "previous_commit": previous.get("commit_sha"), "previous_date": previous.get("generated_on"),
            "global_score_delta": (g_score - previous["global"]["score"])
            if g_score is not None and previous["global"]["score"] is not None and same_scope
            and len(same_status) == len(now) and all(same_status.values()) else None,
            "previous_global_score": previous.get("global", {}).get("score"),
            "domains": [{"id": d["id"], "previous": prev_domains.get(d["id"], {}).get("score"), "current": d["score"],
                         "delta": d["score"] - prev_domains[d["id"]]["score"]
                         if d["score"] is not None and same_status.get(d["id"])
                         and prev_domains[d["id"]]["score"] is not None else None}
                        for d in domains_out],
            "counts_delta": {s: counts[s] - int(previous.get("counts", {}).get(s, 0)) for s in aplib.SEVERITIES},
        }

    return {
        "schema": "audit-report/1", "commit_sha": commit, "generated_on": today.isoformat(),
        "policy_version": int(policy.get("version", 1)), "live": bool(app_map.get("live")),
        "context": context, "completeness": completeness,
        "global": {"score": g_score, "grade": g_grade, "capped": capped},
        "domains": domains_out, "lots": lots_out, "findings": findings, "counts": counts,
        "top_priorities": [f["rank"] for f in active[:int(scoring.get("top_priorities", 10))]],
        "checks": checks_out, "limitations": limitations, "comparison": comparison,
    }


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
_txt, _code = aplib.md_text, aplib.md_code


def _loc(f: dict) -> str:
    if not f["file"]:
        return "—"
    return _code(f"{f['file']}:{f['line']}" if f["line"] else f["file"])


def _signed(n) -> str:
    return "—" if n is None else (f"+{n}" if n > 0 else str(n))


def to_markdown(res: dict, app_map: dict, policy: dict) -> str:
    g, comp = res["global"], res["completeness"]
    head = f"{g['grade']} ({g['score']}/100)" if g["grade"] else "non calculable"
    out = [f"# Audit de l'application — note globale : {head}", "",
           f"- Commit : `{res['commit_sha']}` · date : {res['generated_on']}",
           "- Périmètre : " + ("code et application en service" if res["live"] else "code uniquement"),
           f"- Complétude : **{'COMPLET' if comp['status'] == 'COMPLETE' else 'PARTIEL'}** — "
           f"{comp['files_read']} fichier(s) déclaré(s) lu(s) par au moins un relecteur sur {comp['files_to_read']} ({comp['coverage_pct']} %)",
           "- Contexte : " + ", ".join(f"{label} {_txt(res['context'][key])}" for key, label in CONTEXT.items()),
           "- Constats (hors exceptions) : " + ", ".join(f"{k} {v}" for k, v in res["counts"].items())]
    out.append("- Une bonne note ne prouve pas la sûreté d'un dépôt inconnu : la lecture est déclarée par les relecteurs, "
               "que son contenu peut influencer.")
    if g["capped"]:
        out.append(f"- Note globale plafonnée à {g['grade']} : au moins un constat critique confirmé.")
    if comp["reasons"]:
        out += ["", "> **Audit partiel.** Les notes ci-dessous ne couvrent pas :"] + [f"> - {_txt(r)}" for r in comp["reasons"]]
    out += ["", "## Notes par domaine", "",
            "| Domaine | Note | Score | Critiques | Élevés | Moyens | Faibles | État |", "|---|---|---|---|---|---|---|---|"]
    for d in res["domains"]:
        c = d["counts"]
        out.append(f"| {d['label']} | {d['grade'] or '—'} | {d['score'] if d['score'] is not None else '—'} | "
                   f"{c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {STATE_FR[d['status']]}"
                   + (f" ({d['coverage_pct']:g} % lus)" if d["coverage_pct"] is not None and d["status"] != "ASSESSED" else "") + " |")
    if away := [d for d in res["domains"] if d["lead_elsewhere"] and d["grade"] in ("A", "B")]:
        out += ["", "Un constat ne compte que dans un domaine. Pour les domaines qui suivent, des constats critiques ou élevés du même relecteur "
                "sont comptés ailleurs : leur bonne note ne dit pas tout. " + " · ".join(f"{d['label']} : {d['lead_elsewhere']}" for d in away) + "."]
    cmp_ = res["comparison"]
    if cmp_:
        out += ["", "## Évolution depuis l'audit précédent", "",
                f"Audit précédent : {_code(cmp_['previous_commit'][:12])} du {_txt(cmp_['previous_date'])}. "
                f"Note globale : {cmp_['previous_global_score']} → {g['score']} ({_signed(cmp_['global_score_delta'])}).", ""]
        out += ["Le calcul est exact pour des rapports donnés, mais les constats sont écrits par un modèle : deux audits du même "
                "code peuvent donner des notes différentes. Un petit écart ne prouve ni progrès ni recul.", ""]
        if cmp_["previous_commit"] == res["commit_sha"]:
            out += ["Les deux audits portent sur le même commit : le code n'a pas changé.", ""]
        if cmp_["warnings"]:
            out += ["> Comparaison à prendre avec prudence, les conditions ont changé — "
                    + " ; ".join(_txt(w) for w in cmp_["warnings"]) + ".", ""]
        out += [
                "| Domaine | Avant | Maintenant | Écart |", "|---|---|---|---|"]
        labels = {d["id"]: d["label"] for d in res["domains"]}
        for d in cmp_["domains"]:
            if d["previous"] is None and d["current"] is None:
                continue
            out.append(f"| {labels[d['id']]} | {d['previous'] if d['previous'] is not None else '—'} | "
                       f"{d['current'] if d['current'] is not None else '—'} | {_signed(d['delta'])} |")
        out += ["", "Nombre de constats : " + ", ".join(f"{k} {_signed(v)}" for k, v in cmp_["counts_delta"].items()) + "."]

    by_rank = {f["rank"]: f for f in res["findings"]}
    labels = {d["id"]: d["label"] for d in res["domains"]}
    top = [by_rank[r] for r in res["top_priorities"]]
    out += ["", f"## Les {len(top)} priorités" if top else "## Priorités", ""]
    if not top:
        out.append("Aucun constat.")
    for i, f in enumerate(top, start=1):
        kind = "confirmé" if f["finding_type"] == "CONFIRMED" else "à vérifier"
        out += [f"### {i}. [{f['severity']}] {_txt(f['title'])}", "",
                f"- Domaine : {labels.get(f['domain'], f['domain'])} · {kind} · effort : {f['effort'] or 'non estimé'} · {_loc(f)}",
                f"- Impact : {_txt(f['impact'])}", f"- Recommandation : {_txt(f['recommendation'])}",
                f"- Sources : {_txt(', '.join(f['sources']))}"]
        if f["also"]:
            out.append(f"- Aussi décrit comme (détail dans `audit.json`) : {_txt(' ; '.join(f['also']))}")
        out.append("")

    active = [f for f in res["findings"] if not f["excepted"]]
    out += ["## Feuille de route", ""]
    for bucket, title in (("NOW", "Maintenant (critiques et élevés)"), ("NEXT", "Ensuite (moyens)"),
                          ("LATER", "Plus tard (faibles et informations)")):
        rows = [f for f in active if f["bucket"] == bucket]
        out += [f"### {title} — {len(rows)}", ""]
        if rows:
            out += ["| # | Sévérité | Domaine | Constat | Emplacement | Type | Effort |", "|---|---|---|---|---|---|---|"]
            out += [f"| {f['rank']} | {f['severity']} | {_txt(labels.get(f['domain'], f['domain']))} | {_txt(f['title'])} | "
                    f"{_loc(f)} | {'confirmé' if f['finding_type'] == 'CONFIRMED' else 'à vérifier'} | {f['effort'] or '—'} |"
                    for f in rows]
        out.append("")
    if groups := [f for f in active if f["merged"]]:
        out += ["### Constats regroupés", "", "Ce que chaque groupe contient. Un problème différent de celui qui donne son nom au groupe est aussi à corriger.", ""]
        for f in groups:
            out.append(f"- #{f['rank']} {_txt(f['title'])}")
            seen = {(f["title"], f["file"], f["line"])}
            out += [f"  - [{m['severity']}] {_txt(m['title'])} — {_loc(m)} : {_txt(m['recommendation'][:300])}"
                    for m in f["merged"] if (at := (m["title"], m["file"], m["line"])) not in seen and not seen.add(at)]
        out.append("")
    quick = [f for f in active if f["effort"] == "S" and f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
    if quick:
        out += ["### Gains rapides (effort faible, sévérité moyenne ou plus)", ""]
        out += [f"- #{f['rank']} [{f['severity']}] {_txt(f['title'])} — {_loc(f)}" for f in quick[:20]] + [""]
    excepted = [f for f in res["findings"] if f["excepted"]]
    if excepted:
        out += ["### Exceptions acceptées (hors notes)", ""] + [f"- [{f['severity']}] {_txt(f['title'])} — {_loc(f)}" for f in excepted] + [""]

    out += ["## Contrôles automatiques", ""]
    if res["checks"]:
        out += ["| Contrôle | Résultat | Source | Détail |", "|---|---|---|---|"]
        out += [f"| {_code(c['name'])} | {c['status']} | {c['source']} | {_txt(c['details'])} |" for c in res["checks"]]
    else:
        out.append("Aucun contrôle automatique n'a été exécuté.")
    out += ["", "## Couverture de lecture", "", "| Lot | État | Fichiers déclarés lus |", "|---|---|---|"]
    out += [f"| `{lot['id']}` | {lot['state']} | {lot['files_read']} / {lot['files']} |" for lot in res["lots"]]
    unread = sorted({p for lot in res["lots"] for p in lot["unread"]})
    if unread:
        out += ["", f"Fichiers d'un lot non lus ({len(unread)}) :", ""] + [f"- {_code(p)}" for p in unread[:60]]
        if len(unread) > 60:
            out.append(f"- … et {len(unread) - 60} autres (voir `audit.json`)")
    capped = {a: len(v) for a, v in app_map.get("unassigned", {}).items()}
    if capped:
        out += ["", "Fichiers au-delà du plafond d'un relecteur spécialisé (lus par les relecteurs exhaustifs) : "
                + ", ".join(f"`{a}` {n}" for a, n in sorted(capped.items())) + "."]
    exc = app_map.get("excluded", [])
    source = [e for e in exc if e.get("unread_source")]
    out += ["", f"Fichiers exclus de la lecture : {len(exc)}, dont {len(source)} de code, de configuration, de base de "
            "données ou d'infrastructure (les autres : ressources, documentation, fichiers dérivés)."]
    if withheld := [e for e in exc if e.get("withheld")]:
        out += ["", "Données, `.env`, clés, identifiants et fichiers où un secret est peut-être écrit, non attribués aux relecteurs (consigne donnée à chacun de ne pas les ouvrir) :", ""]
        out += [f"- {_code(e['path'])}" for e in withheld[:60]]
        if len(withheld) > 60:
            out.append(f"- … et {len(withheld) - 60} autres (voir `app-map.json`)")
    if source:
        out += ["", "Code ou configuration que personne n'a lu :", ""]
        out += [f"- {_code(e['path'])} — {_txt(e['reason'])}" for e in source[:60]]
        if len(source) > 60:
            out.append(f"- … et {len(source) - 60} autres (voir `app-map.json`)")
    out += ["", "## Ce qui n'a pas été vérifié", ""]
    lots = {lot["id"] for lot in res["lots"]}
    lims = sorted(res["limitations"], key=lambda x: x["source"] in lots)  # the list is cut: what the scripts say comes first
    out += [f"- ({_txt(item['source'])}) {_txt(item['text'])}" for item in lims[:80]] or ["Aucune limite signalée."]
    if len(lims) > 80:
        out.append(f"- … et {len(lims) - 80} autres (voir `audit.json`)")
    inv = app_map.get("inventory", {})
    if inv:
        db = inv.get("database", {})
        out += ["", "## Cartographie", "",
                f"- Pages : {len(inv.get('pages', []))} · points d'API : {len(inv.get('api_endpoints', []))} · "
                f"Edge Functions : {len(inv.get('edge_functions', []))}",
                f"- Tables : {len(db.get('tables', []))} · sans RLS dans les migrations : "
                f"{_txt(', '.join(db.get('tables_without_rls', [])[:20])) or 'aucune'}",
                f"- Services externes : {', '.join(inv.get('external_services', [])) or '—'}",
                f"- Variables d'environnement utilisées : {len(inv.get('environment_variables', []))}",
                f"- Tests : {inv.get('tests', {}).get('test_files', 0)} fichier(s) de test pour "
                f"{inv.get('tests', {}).get('code_files', 0)} fichier(s) de code",
                "", "Détail : `app-map.json` (relevé par motifs dans le code, indicatif)."]
    s = policy["scoring"]
    out += ["", "---", "",
            "_Notes calculées par `agent-platform/scripts/audit-report.py` (déterministe, sans LLM) : "
            f"score = 100 / (1 + pénalités / {s['scale']}), pénalités "
            + ", ".join(f"{k} {v}" for k, v in s["penalties"].items())
            + f", un constat « à vérifier » compte pour {s['potential_factor']}. "
            "Un domaine sans rapport valide n'a pas de note. La lecture d'un fichier est déclarée par le relecteur, "
            "elle n'est pas prouvée. Les constats sont rédigés par des modèles, que le contenu du dépôt peut influencer : "
            "une bonne note ne prouve pas qu'un dépôt inconnu est sûr, et "
            "un constat « à vérifier » est une hypothèse, pas un fait._"]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
def history_entry(res: dict) -> dict:
    return {"schema": "audit-history/1", "commit_sha": res["commit_sha"], "generated_on": res["generated_on"],
            "context": res["context"], "global": res["global"], "counts": res["counts"], "completeness": res["completeness"]["status"],
            "coverage_pct": res["completeness"]["coverage_pct"], "live": res["live"],
            "domains": [{"id": d["id"], "score": d["score"], "grade": d["grade"], "status": d["status"]}
                        for d in res["domains"]]}


def _score(value) -> int | None:
    if value is None or (type(value) is int and 0 <= value <= 100):
        return value
    raise ValueError("score")


def previous_audit(data) -> dict | None:
    """The fields used for the comparison, checked one by one; None when it is not the summary of an audit."""
    try:
        if data["schema"] not in ("audit-history/1", "audit-report/1"):
            return None
        if not re.fullmatch(r"[0-9a-f]{7,64}", data["commit_sha"]) or type(data["live"]) is not bool:
            return None
        done = data["completeness"]
        status, pct = (done["status"], done["coverage_pct"]) if isinstance(done, dict) else (done, data["coverage_pct"])
        if status not in ("COMPLETE", "PARTIAL"):
            return None
        return {
            "commit_sha": data["commit_sha"], "generated_on": dt.date.fromisoformat(data["generated_on"]).isoformat(),
            "live": data["live"], "completeness": status, "coverage_pct": float(pct),
            "context": {k: str(data["context"].get(k, UNKNOWN))[:80] for k in CONTEXT},
            "global": {"score": _score(data["global"]["score"])},
            "counts": {s: int(data["counts"][s]) for s in aplib.SEVERITIES},
            "domains": [{"id": str(d["id"]), "score": _score(d["score"]), "status": str(d["status"])} for d in data["domains"]],
        }
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def latest_history(history: Path, current_name: str, ignored: set[str] = frozenset()) -> dict | None:
    if not history.is_dir():
        return None
    for path in sorted(history.glob("*.json"), reverse=True):
        if path.name == current_name or path.name in ignored or path.is_symlink():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, RecursionError):
            continue
        if entry := previous_audit(data):
            return entry
    return None


def inputs_digest(audit_dir: Path, extra: list[Path]) -> str:
    h = hashlib.sha256()
    paths = [audit_dir / "app-map.json", audit_dir / "duplicates.json"] + sorted((audit_dir / "reports").glob("*.json"))
    paths += sorted((audit_dir / "reports" / "replaced").glob("*.json")) + extra
    for p in paths:
        if p.exists():
            h.update(p.name.encode())
            h.update(aplib.sha256_file(p).encode())
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--dir", type=Path, default=Path(".agent-reports/audit"), help="audit directory")
    ap.add_argument("--out", type=Path, help="audit JSON (default: <dir>/audit.json)")
    ap.add_argument("--markdown", type=Path, help="Markdown report (default: <dir>/audit.md)")
    ap.add_argument("--history-dir", type=Path, help="where audit summaries are kept (default: <dir>/history)")
    ap.add_argument("--previous", type=Path, help="compare with this summary or audit.json instead of the latest one")
    ap.add_argument("--no-history", action="store_true", help="do not record this audit")
    ap.add_argument("--list", action="store_true",
                    help="only print the findings, one per line, to prepare duplicates.json")
    ap.add_argument("--repository-exceptions", action="store_true",
                    help="apply the exceptions.yaml of the audited repository (only if the user asked for it)")
    ap.add_argument("--harness", default=UNKNOWN, help="tool that ran the audit, as declared (comparison between audits)")
    ap.add_argument("--model", default=UNKNOWN, help="model of the reviewers, as declared")
    ap.add_argument("--strict", action="store_true", help="exit 2 when the audit is PARTIAL")
    ap.add_argument("--today", help="ISO date of the audit (tests)")
    args = ap.parse_args(argv)

    root = (args.root or Path.cwd()).resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    paths = aplib.audit_paths(root)
    policy = aplib.load_yaml(paths["audit_policy"])
    review_policy = aplib.load_review_policy(paths)
    schema = aplib.load_json(paths["review_schema"])
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    map_path = args.dir / "app-map.json"
    if not map_path.exists():
        print(f"{map_path} not found: run map-app.py first", file=sys.stderr)
        return 3
    app_map = aplib.load_json(map_path)
    if app_map.get("schema") != "app-map/1" or not app_map.get("commit_sha"):
        print(f"{map_path} is not an application map", file=sys.stderr)
        return 3
    # exceptions written in the audited repository hide its own findings: the user decides
    foreign = paths["exceptions"].resolve() != (aplib.PLATFORM_DIR / "policies" / "exceptions.yaml").resolve()
    if foreign and not args.repository_exceptions:
        exceptions, exc_notes = {}, ["exceptions du dépôt audité non appliquées (--repository-exceptions, à la demande de l'utilisateur)"]
    else:
        exceptions, exc_notes = gate._load_exceptions(paths["exceptions"], today)
        if foreign:
            exc_notes.append(f"{len(exceptions)} exception(s) écrite(s) dans le dépôt audité appliquée(s) à la demande de l'utilisateur")

    history = args.history_dir or (args.dir / "history")
    # one entry per audit: running the report again for the same audit replaces its entry
    stamp = f"{today.isoformat()}T000000Z" if args.today or not app_map.get("started_at") else app_map["started_at"]
    name = f"{stamp}-{app_map['commit_sha'][:12]}.json"
    if args.previous:
        previous = previous_audit(aplib.load_json(args.previous))
        if previous is None:
            print(f"{args.previous} is not the summary of an audit", file=sys.stderr)
            return 3
    else:
        # entries delivered with the repository were not written by an audit of this user
        tracked = set() if args.history_dir else {
            Path(p).name for p in aplib.git(root, "ls-files", "-z", "--", ".agent-reports", check=False).split("\0") if p}
        previous = latest_history(history, name, tracked)

    res = evaluate(args.dir, app_map, policy, review_policy, schema, exceptions, previous, today, {
        "platform_version": str(aplib.load_yaml(paths["agents_registry"]).get("platform_version", UNKNOWN)),
        "policy_version": str(policy.get("version", 1)), "harness": args.harness[:80], "model": args.model[:80]})
    if args.list:
        for f in sorted(res["findings"], key=lambda f: (str(f["file"]), f["line"] or 0)):
            print(f"{' + '.join(f['sources'])} | {f['severity']} | {_txt(f['file'] or '-')}:{f['line'] or '-'} | {_txt(f['title'])}")
        return 0
    res["limitations"] += [{"source": "exceptions", "text": n} for n in exc_notes]
    res["limitations"] += [{"source": "map-app", "text": n} for n in app_map.get("notes", [])]
    res["inputs_sha256"] = inputs_digest(args.dir, [paths["audit_policy"], paths["exceptions"]])
    errs = aplib.validate(res, aplib.load_json(paths["audit_schema"]))
    if errs:  # programming error: never emit an unvalidated report
        print("internal error, audit output invalid: " + "; ".join(errs[:5]), file=sys.stderr)
        return 3
    out = args.out or (args.dir / "audit.json")
    aplib.write_output(out, aplib.dump_json(res), root)
    md = to_markdown(res, app_map, policy)
    aplib.write_output(args.markdown or (args.dir / "audit.md"), md, root)
    if not args.no_history:
        aplib.write_output(history / name, aplib.dump_json(history_entry(res)), root)
    aplib.load_script("map-app").close(args.dir, root)
    sys.stdout.write(md)
    return 2 if args.strict and res["completeness"]["status"] == "PARTIAL" else 0


if __name__ == "__main__":
    sys.exit(main())
