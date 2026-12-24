#!/usr/bin/env python3
"""Persist review reports returned by agents, then validate them.

Accepts on stdin (or --input) either one report object, a list of reports or
an envelope {"reports": [...]} and writes each (canonical JSON) to
<dir>/<agent>.json. Its texts lose the values that look like a secret or
personal data; nothing else is changed, repaired or completed: invalid reports are
still written so that the Quality Gate reports them as INVALID (fail closed).

  save-reports.py --dir .agent-reports --input reviewer-output.json
  save-reports.py --dir .agent-reports --validate-only --commit <SHA>

Audit (`--agent A --lot N`, both taken from the name of the lot file, never from
the answer): exactly one report, of that reviewer and that lot, is written to
<dir>/<A>--<N>.json. An answer can therefore not replace the report of another
reviewer, and a valid report is only replaced with `--retry`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

AGENT_RX = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
RESERVED = {"impact", "quality-gate"}
# Names and identifiers: a date or a number in them is not personal data. Secrets are masked there too.
NAMES = {"agent", "commit_sha", "file", "files", "id", "base", "head", "lot"}


def extract_json(text: str):
    """Accept raw JSON or JSON wrapped in a ```json fence (common LLM habit).

    The whole answer is tried first: a report may quote a fence in its evidence.
    """
    text = text.strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    fence = re.search(r"```(?:json)?\s*(\{.*\}|\[.*\])\s*```", text, re.S)
    if fence:
        text = fence.group(1)
    return json.loads(text)


def lot_refusal(reports: list, agent: str, lot: int, directory: Path, schema: dict, retry: bool) -> str | None:
    """Why this answer is not the report of `agent` for its lot (None: accepted)."""
    if len(reports) != 1 or not isinstance(reports[0], dict):
        return f"exactly one report is expected for a lot, got {len(reports)}"
    rep = reports[0]
    if rep.get("agent") != agent:
        return f"the report says agent {rep.get('agent')!r}, the lot was given to {agent!r}"
    scope = rep.get("scope")
    said = scope.get("lot") if isinstance(scope, dict) else None
    if said and said != f"{agent}#{lot}":
        return f"the report says lot {said!r}, expected '{agent}#{lot}'"
    old = directory / f"{agent}--{lot}.json"
    if old.exists() and not retry:
        try:
            valid = not aplib.validate(json.loads(old.read_text(encoding="utf-8")), schema)
        except ValueError:
            valid = False
        if valid:
            return f"{old.name} is already there and valid (use --retry for a second answer)"
    return None


def hide_secrets(report) -> int:
    """Replace, everywhere in a report, what looks like a secret or personal data. Number of replacements.

    Same masks as repo-read.py: they were written for code, so the code that proves a finding stays.
    """
    counts: dict[str, int] = {}
    masks, patterns = aplib.load_script("repo-read").Masks(), aplib.report_patterns()

    def hide(value, key=""):
        if isinstance(value, dict):
            return {k: hide(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [hide(v, key) for v in value]
        if not isinstance(value, str):
            return value
        masked = masks.apply("", value)
        counts["masked"] = counts.get("masked", 0) + max(0, masked.count("<masked>") - value.count("<masked>"))
        return masked if key in NAMES else aplib.scrub(masked, patterns, counts)
    if isinstance(report, dict):
        report.update(hide(report))
    return sum(counts.values())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=Path(".agent-reports"))
    ap.add_argument("--input", type=Path, help="file to read (default: stdin)")
    ap.add_argument("--commit", help="expected commit SHA (validation)")
    ap.add_argument("--validate-only", action="store_true")
    ap.add_argument("--agent", help="audit: reviewer the lot was given to")
    ap.add_argument("--lot", type=int, help="audit: lot number given to that reviewer (file <agent>--<lot>.json)")
    ap.add_argument("--retry", action="store_true", help="audit: replace a valid report (second answer for the same lot)")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args(argv)
    if (args.agent is None) != (args.lot is None):
        ap.error("--agent and --lot go together")
    schema = aplib.load_json(aplib.platform_paths(args.root)["review_schema"])

    if not args.validate_only:
        raw = args.input.read_text(encoding="utf-8") if args.input else sys.stdin.read()
        try:
            data = extract_json(raw)
        except json.JSONDecodeError as exc:
            print(f"input is not JSON: {exc}", file=sys.stderr)
            return 1
        reports = data["reports"] if isinstance(data, dict) and "reports" in data else data
        reports = reports if isinstance(reports, list) else [reports]
        if args.lot is not None:
            if why := lot_refusal(reports, args.agent, args.lot, args.dir, schema, args.retry):
                print(f"refused: {why}", file=sys.stderr)
                return 1
        names = [r.get("agent") for r in reports if isinstance(r, dict)]
        if len(set(map(str, names))) != len(names):
            print("refused: two reports of the same agent in one answer", file=sys.stderr)
            return 1
        if written := sorted(set(map(str, names)) & set(aplib.SCRIPT_REPORTS)):
            print(f"refused: {', '.join(written)}: written by a script of the platform, not by a reviewer", file=sys.stderr)
            return 1
        for rep in reports:
            hidden = hide_secrets(rep)
            agent = rep.get("agent") if isinstance(rep, dict) else None
            if not isinstance(agent, str) or not AGENT_RX.match(agent) or agent in RESERVED:
                print(f"refused report with invalid agent name: {agent!r}", file=sys.stderr)
                return 1
            name = f"{agent}--{args.lot}.json" if args.lot is not None else f"{agent}.json"
            if args.lot is not None and (args.dir / name).is_file():  # the first answer stays, audit-report.py names it
                kept = sum(1 for _ in (args.dir / "replaced").glob(f"{agent}--{args.lot}--*.json"))
                aplib.write_output(args.dir / "replaced" / f"{agent}--{args.lot}--{kept + 1}.json",
                                   (args.dir / name).read_text(encoding="utf-8", errors="replace"))
            aplib.write_output(args.dir / name, aplib.dump_json(rep))
            print(f"saved {args.dir / name}" + (f" ({hidden} value(s) that look like a secret or personal data replaced)" if hidden else ""))

    rc = 0
    for path in sorted(args.dir.glob("*.json")):
        if path.stem in RESERVED:
            continue
        try:
            rep = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"INVALID {path.name}: {exc}")
            rc = 1
            continue
        errors = aplib.validate(rep, schema)
        if isinstance(rep, dict) and rep.get("agent") != path.stem.split("--")[0]:
            errors.append("agent field does not match file name")
        if args.commit and isinstance(rep, dict) and str(rep.get("commit_sha", "")).lower() != args.commit.lower():
            errors.append(f"commit {rep.get('commit_sha')} != {args.commit}")
        if errors:
            rc = 1
            print(f"INVALID {path.name}: " + "; ".join(errors[:5]))
        else:
            n = len(rep["findings"])
            print(f"VALID   {path.name}: status={rep['status']} findings={n}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
