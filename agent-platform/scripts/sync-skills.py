#!/usr/bin/env python3
"""Mirror the canonical skills (.agents/skills) to harnesses that do not
discover that directory natively.

Discovery of .agents/skills (see docs/agent-platform/harness-compatibility.md):
  Cursor, Codex, GitHub Copilot, OpenCode -> native, nothing to copy.
  Claude Code                             -> .claude/skills only: mirrored here.

Copies (no symlinks: portable on Windows and in CI checkouts). Idempotent;
never overwrites a skill customised in .claude/skills or one it did not
create. Only the skills of agent-platform/registry/skills.yaml are mirrored
unless --all is given.

  sync-skills.py --dry-run | --check | (write)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

TARGETS = {"claude": ".claude/skills"}
MARK = ("<!-- {marker}: mirror of .agents/skills/{skill}/SKILL.md — edit the source, "
        "then run python3 agent-platform/scripts/sync-skills.py -->")


def mirror_content(skill: str, rel_inside: str, data: bytes) -> bytes:
    if rel_inside != "SKILL.md":
        return data
    text = data.decode("utf-8")
    fm_end = text.find("\n---\n", 4) if text.startswith("---\n") else -1
    mark = MARK.format(marker=aplib.GENERATED_MARKER, skill=skill)
    if fm_end == -1:
        return (mark + "\n\n" + text).encode("utf-8")
    cut = fm_end + 5
    return (text[:cut] + mark + "\n" + text[cut:]).encode("utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--all", action="store_true", help="also mirror skills not in the registry")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    dry = args.dry_run or args.check
    paths = aplib.platform_paths(root)
    reg = aplib.load_yaml(paths["skills_registry"])
    wanted = {s for skills in reg["categories"].values() for s in skills}
    src_root = paths["skills_dir"]
    skills = sorted(p.name for p in src_root.iterdir() if (p / "SKILL.md").exists()) if src_root.exists() else []
    if not args.all:
        skills = [s for s in skills if s in wanted]
    manifest = aplib.Manifest(root)
    actions, produced = [], set()
    for target in TARGETS.values():
        for skill in skills:
            for f in sorted((src_root / skill).rglob("*")):
                if not f.is_file():
                    continue
                inside = f.relative_to(src_root / skill).as_posix()
                rel = f"{target}/{skill}/{inside}"
                produced.add(rel)
                actions.append((rel, aplib.write_managed(
                    root, rel, mirror_content(skill, inside, f.read_bytes()), manifest, dry, args.force)))
        actions += aplib.remove_stale(root, produced, target + "/", manifest, dry)
    manifest.save(dry)
    aplib.print_actions(actions, dry)
    if args.check and any(a != "unchanged" for _, a in actions):
        print("skill mirrors are out of date: run sync-skills.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
