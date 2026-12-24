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
  names given by --list). A group is accepted only between different sources
  and on one file; the most severe finding speaks for the group, whole, and
  every title is listed, so grouping can neither lower a severity nor hide a finding.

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
           "harness": "outil", "model": "modèle"}
TIER0 = ["static-analysis", "deps-audit", "project-checks", "live-evidence"]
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
    # an exception covers one exact finding: never extend it to a duplicate
    cur["excepted"] = cur["excepted"] and other["excepted"]


def apply_groups(findings: list[dict], groups, notes: list[dict]) -> list[dict]:
    """Merge the groups of duplicates.json that respect the rules, refuse the others."""
    def refuse(why: str) -> None:
        notes.append({"source": "duplicates", "text": f"regroupement refusé : {why}"})
    if not isinstance(groups, list):
        refuse("format invalide")
        return findings
    owner = {s: f for f in findings for s in f["sources"]}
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
        if len({m["file"] for m in members if m["file"]}) > 1:
            refuse(f"fichiers différents ({', '.join(group)})")
            continue
        members.sort(key=strength)
        head = members[0]
        for m in members[1:]:
            merge_into(head, m)
            for s in m["sources"]:
                owner[s] = head
            findings = [f for f in findings if f is not m]
    return findings


def load_report(path: Path, schema: dict, agent: str, commit: str) -> tuple[dict | None, str, list[str]]:
    """(report or None, state, errors). state: OK | INVALID | STALE."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, "INVALID", [f"not valid JSON: {exc}"]
    errors = aplib.validate(data, schema)
    if isinstance(data, dict) and data.get("agent") != agent:
        errors.append(f"agent field {data.get('agent')!r} does not match file name {path.name}")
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
        data, state, errors = load_report(path, schema, agent, commit)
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
            statuses.setdefault(chk["name"], []).append(chk["status"])
            if rep["tier"] == 0 or chk.get("tool"):
                checks_out.append({"name": chk["name"], "status": chk["status"], "source": source,
                                   "details": (chk.get("details") or "").splitlines()[0][:300] if chk.get("details") else ""})
    for name in review_policy["quality_gate"].get("mandatory_checks", []):
        if not {"PASSED", "FAILED"} & set(statuses.get(name, [])):
            reasons.append(f"contrôle obligatoire « {name} » non exécuté")
    checks_out.sort(key=lambda c: (c["name"], c["source"]))

    # ---------------- findings: merge, deduplicate --------------------------
    merged: dict[str, dict] = {}
    by_place: dict[tuple, list[dict]] = {}
    for source, rep in valid:
        for f in rep["findings"]:
            fp = gate.fingerprint(f)
            domain = domain_of.get(f["category"], "quality")
            new = {
                "fingerprint": fp, "domain": domain, "severity": f["severity"], "category": f["category"],
                "title": f["title"], "file": f["file"], "line": f["line"],
                "finding_type": f.get("finding_type", "CONFIRMED"), "confidence": f["confidence"],
                "effort": f.get("effort"), "evidence": f["evidence"][:1000], "impact": f["impact"],
                "recommendation": f["recommendation"], "sources": [f"{source}:{f['id']}"], "also": [],
                "excepted": fp in exceptions,
            }
            here = by_place.setdefault((domain, f["file"], f["line"]), []) if f["file"] and f["line"] else []
            # same place, another reviewer: the same defect. The same reviewer
            # reporting two findings on one line means two defects.
            same = merged.get(fp) or next((m for m in here if not reviewers_of(m) & reviewers_of(new)), None)
            if same is None:
                merged[fp] = new
                here.append(new)
            else:
                merge_into(same, new)
    unique = list(merged.values())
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
    for d, cfg in domains_cfg.items():
        own = [f for f in active if f["domain"] == d]
        lead_lots = [lot for lot in lots_out if lot["agent"] == cfg["lead"]]
        if cfg["lead"] not in app_map["required_agents"]:
            status = "PARTIAL" if own else "NOT_APPLICABLE"
        elif lead_lots and all(lot["state"] == "OK" for lot in lead_lots):
            status = "ASSESSED"
        elif any(lot["state"] in ("OK", "PARTIAL") for lot in lead_lots):
            status = "PARTIAL"
        else:
            status = "NOT_ASSESSED"
        score = penalty = None
        if status in ("ASSESSED", "PARTIAL"):
            score, penalty = score_of(own, scoring)
        domains_out.append({
            "id": d, "label": cfg["label"], "lead": cfg["lead"], "status": status, "weight": cfg.get("weight", 0),
            "score": score, "grade": grade_of(score, scoring["grades"]), "penalty": penalty,
            "counts": {s: sum(1 for f in own if f["severity"] == s) for s in aplib.SEVERITIES},
        })
        if status == "NOT_ASSESSED":
            reasons.append(f"domaine « {cfg['label']} » non évalué (relecteur {cfg['lead']} sans rapport valide)")

    scored = [d for d in domains_out if d["score"] is not None and d["weight"] > 0]
    total_w = sum(d["weight"] for d in scored)
    g_score = round(sum(d["score"] * d["weight"] for d in scored) / total_w) if total_w else None
    g_grade = grade_of(g_score, scoring["grades"])
    cap = scoring.get("critical_caps_global_grade")
    capped = False
    if g_grade and cap and any(f["severity"] == "CRITICAL" and f["finding_type"] == "CONFIRMED" for f in active):
        if scoring["grades"][g_grade] > scoring["grades"][cap]:
            g_grade, capped = cap, True

    # ---------------- completeness -----------------------------------------
    unread_source = [e["path"] for e in app_map.get("excluded", []) if e.get("unread_source")]
    if unread_source:
        reasons.append(f"{len(unread_source)} fichier(s) de code, de configuration ou de base de données lu(s) par personne "
                       "(trop volumineux, générés ou dans un dossier de construction)")
    to_read = sorted({p for lot in app_map["lots"] for p in lot["files"]})
    read = {p for lot, src in zip(app_map["lots"], lots_out) for p in lot["files"] if p not in src["unread"]}
    coverage = round(100 * len(read) / len(to_read), 1) if to_read else 100.0
    completeness = {"status": "PARTIAL" if reasons else "COMPLETE", "files_to_read": len(to_read),
                    "files_read": len(read), "coverage_pct": coverage, "reasons": sorted(set(reasons))}

    # ---------------- comparison -------------------------------------------
    comparison = None
    if previous:
        prev_domains = {d["id"]: d for d in previous.get("domains", [])}
        before = previous.get("context") or {}
        comparison = {
            "warnings": [f"{label} : {before.get(key, UNKNOWN)} → {context[key]}" for key, label in CONTEXT.items()
                         if before.get(key, UNKNOWN) != context[key]],
            "previous_commit": previous.get("commit_sha"), "previous_date": previous.get("generated_on"),
            "global_score_delta": (g_score - previous["global"]["score"])
            if g_score is not None and previous.get("global", {}).get("score") is not None else None,
            "previous_global_score": previous.get("global", {}).get("score"),
            "domains": [{"id": d["id"], "previous": prev_domains.get(d["id"], {}).get("score"), "current": d["score"],
                         "delta": d["score"] - prev_domains[d["id"]]["score"]
                         if d["score"] is not None and prev_domains.get(d["id"], {}).get("score") is not None else None}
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
def _txt(text) -> str:
    """Free text (written by a model, a tool or the audited code) shown as text.

    One line, no HTML, no link, no image, no table cell: the content of the
    audited repository must not be able to shape the report.
    """
    s = " ".join(str(text).split())
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"([\\`*_\[\]|~])", r"\\\1", s)
    s = s.replace("://", ":&#47;&#47;")
    return re.sub(r"(?i)\bwww\.", "www&#46;", s)


def _code(text) -> str:
    return "`" + " ".join(str(text).split()).replace("`", "'").replace("|", "¦") + "`"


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
    if g["capped"]:
        out.append(f"- Note globale plafonnée à {g['grade']} : au moins un constat critique confirmé.")
    if comp["reasons"]:
        out += ["", "> **Audit partiel.** Les notes ci-dessous ne couvrent pas :"] + [f"> - {_txt(r)}" for r in comp["reasons"]]
    out += ["", "## Notes par domaine", "",
            "| Domaine | Note | Score | Critiques | Élevés | Moyens | Faibles | État |", "|---|---|---|---|---|---|---|---|"]
    for d in res["domains"]:
        c = d["counts"]
        out.append(f"| {d['label']} | {d['grade'] or '—'} | {d['score'] if d['score'] is not None else '—'} | "
                   f"{c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {STATE_FR[d['status']]} |")
    cmp_ = res["comparison"]
    if cmp_:
        out += ["", "## Évolution depuis l'audit précédent", "",
                f"Audit précédent : `{str(cmp_['previous_commit'])[:12]}` du {cmp_['previous_date']}. "
                f"Note globale : {cmp_['previous_global_score']} → {g['score']} ({_signed(cmp_['global_score_delta'])}).", ""]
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
            out.append(f"- Aussi décrit comme : {_txt(' ; '.join(f['also']))}")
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
    if source:
        out += ["", "Code ou configuration que personne n'a lu :", ""]
        out += [f"- {_code(e['path'])} — {_txt(e['reason'])}" for e in source[:60]]
        if len(source) > 60:
            out.append(f"- … et {len(source) - 60} autres (voir `app-map.json`)")
    out += ["", "## Ce qui n'a pas été vérifié", ""]
    lims = res["limitations"]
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
            "elle n'est pas prouvée. Les constats sont rédigés par des modèles : "
            "un constat « à vérifier » est une hypothèse, pas un fait._"]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
def history_entry(res: dict) -> dict:
    return {"schema": "audit-history/1", "commit_sha": res["commit_sha"], "generated_on": res["generated_on"],
            "context": res["context"], "global": res["global"], "counts": res["counts"], "completeness": res["completeness"]["status"],
            "domains": [{"id": d["id"], "score": d["score"], "grade": d["grade"], "status": d["status"]}
                        for d in res["domains"]]}


def latest_history(history: Path, current_name: str) -> dict | None:
    if not history.is_dir():
        return None
    for path in sorted(history.glob("*.json"), reverse=True):
        if path.name == current_name:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(data, dict) and data.get("schema") == "audit-history/1":
            return data
    return None


def inputs_digest(audit_dir: Path, extra: list[Path]) -> str:
    h = hashlib.sha256()
    paths = [audit_dir / "app-map.json", audit_dir / "duplicates.json"] + sorted((audit_dir / "reports").glob("*.json")) + extra
    for p in paths:
        if p.exists():
            h.update(p.name.encode())
            h.update(aplib.sha256_file(p).encode())
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--dir", type=Path, default=Path(".agent-reports/audit"), help="audit directory")
    ap.add_argument("--out", type=Path, help="audit JSON (default: <dir>/audit.json)")
    ap.add_argument("--markdown", type=Path, help="Markdown report (default: <dir>/audit.md)")
    ap.add_argument("--history-dir", type=Path, help="where audit summaries are kept (default: <dir>/history)")
    ap.add_argument("--previous", type=Path, help="compare with this summary or audit.json instead of the latest one")
    ap.add_argument("--no-history", action="store_true", help="do not record this audit")
    ap.add_argument("--list", action="store_true",
                    help="only print the findings, one per line, to prepare duplicates.json")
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
    paths = aplib.platform_paths(root)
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
    exceptions, exc_notes = gate._load_exceptions(paths["exceptions"], today)

    history = args.history_dir or (args.dir / "history")
    # one entry per audit: running the report again for the same audit replaces its entry
    stamp = f"{today.isoformat()}T000000Z" if args.today or not app_map.get("started_at") else app_map["started_at"]
    name = f"{stamp}-{app_map['commit_sha'][:12]}.json"
    previous = aplib.load_json(args.previous) if args.previous else latest_history(history, name)

    res = evaluate(args.dir, app_map, policy, review_policy, schema, exceptions, previous, today, {
        "platform_version": str(aplib.load_yaml(paths["agents_registry"]).get("platform_version", UNKNOWN)),
        "policy_version": str(policy.get("version", 1)), "harness": args.harness[:80], "model": args.model[:80]})
    if args.list:
        for f in sorted(res["findings"], key=lambda f: (str(f["file"]), f["line"] or 0)):
            print(f"{' + '.join(f['sources'])} | {f['severity']} | {f['file'] or '-'}:{f['line'] or '-'} | {f['title']}")
        return 0
    res["limitations"] += [{"source": "exceptions", "text": n} for n in exc_notes]
    res["limitations"] += [{"source": "map-app", "text": n} for n in app_map.get("notes", [])]
    res["inputs_sha256"] = inputs_digest(args.dir, [paths["audit_policy"], paths["exceptions"]])
    errs = aplib.validate(res, aplib.load_json(paths["audit_schema"]))
    if errs:  # programming error: never emit an unvalidated report
        print("internal error, audit output invalid: " + "; ".join(errs[:5]), file=sys.stderr)
        return 3
    out = args.out or (args.dir / "audit.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(aplib.dump_json(res), encoding="utf-8")
    md = to_markdown(res, app_map, policy)
    (args.markdown or (args.dir / "audit.md")).write_text(md, encoding="utf-8")
    if not args.no_history:
        history.mkdir(parents=True, exist_ok=True)
        (history / name).write_text(aplib.dump_json(history_entry(res)), encoding="utf-8")
    sys.stdout.write(md)
    return 2 if args.strict and res["completeness"]["status"] == "PARTIAL" else 0


if __name__ == "__main__":
    sys.exit(main())
