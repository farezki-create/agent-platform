#!/usr/bin/env python3
"""Persist review reports returned by agents, then validate them.

Accepts on stdin (or --input) either one report object, a list of reports or
an envelope {"reports": [...]} and writes each verbatim (canonical JSON) to
<dir>/<agent>.json. Nothing is repaired or completed: invalid reports are
still written so that the Quality Gate reports them as INVALID (fail closed).

  save-reports.py --dir .agent-reports --input reviewer-output.json
  save-reports.py --dir .agent-reports --validate-only --commit <SHA>

Audit (`--lot N`): a reviewer returns one report per lot of files, written to
<dir>/<agent>--<N>.json so that the lots of one reviewer do not overwrite
each other.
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


def extract_json(text: str):
    """Accept raw JSON or JSON wrapped in a ```json fence (common LLM habit)."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\}|\[.*\])\s*```", text, re.S)
    if fence:
        text = fence.group(1)
    return json.loads(text)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=Path(".agent-reports"))
    ap.add_argument("--input", type=Path, help="file to read (default: stdin)")
    ap.add_argument("--commit", help="expected commit SHA (validation)")
    ap.add_argument("--validate-only", action="store_true")
    ap.add_argument("--lot", type=int, help="audit: lot number of the report (file <agent>--<lot>.json)")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args(argv)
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
        args.dir.mkdir(parents=True, exist_ok=True)
        for rep in reports:
            agent = rep.get("agent") if isinstance(rep, dict) else None
            if not isinstance(agent, str) or not AGENT_RX.match(agent) or agent in RESERVED:
                print(f"refused report with invalid agent name: {agent!r}", file=sys.stderr)
                return 1
            name = f"{agent}--{args.lot}.json" if args.lot is not None else f"{agent}.json"
            (args.dir / name).write_text(aplib.dump_json(rep), encoding="utf-8")
            print(f"saved {args.dir / name}")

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
        if args.commit and isinstance(rep, dict) and not str(rep.get("commit_sha", "")).startswith(args.commit[:7]):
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
