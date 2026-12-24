#!/usr/bin/env python3
"""Install (or upgrade) the agent platform into another repository.

DRY-RUN BY DEFAULT: nothing is written without --apply.

  install.py --target ../my-repo            # show the plan
  install.py --target ../my-repo --apply    # install / upgrade

Guarantees:
- business code is never touched: only platform files are written;
- an existing file that the platform did not create, or that was customised
  since, is never overwritten (reported as skipped; --force to override);
- AGENTS.md / CLAUDE.md: only the block between `agent-platform:begin/end`
  markers is managed, the rest of the file is preserved;
- .claude/settings.json: permission rules are ADDED, existing ones kept;
- existing .codex/config.toml and workflow files are left alone (a snippet
  is printed instead);
- idempotent: a second run reports `unchanged`.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

SRC = aplib.DEFAULT_ROOT
BEGIN, END = "<!-- agent-platform:begin", "<!-- agent-platform:end -->"
COPY_ONLY_IF_ABSENT = {".codex/config.toml", ".github/workflows/agent-review.yml"}
STATIC_DOCS = ["README.md", "architecture.md", "getting-started.md", "governance.md", "harness-compatibility.md"]


def platform_files(src: Path) -> list[str]:
    files: list[str] = []
    for p in sorted((src / "agent-platform").rglob("*")):
        rel = p.relative_to(src).as_posix()
        if p.is_file() and not re.search(r"(^|/)(__pycache__|\.\w+_cache)/", rel) and not rel.endswith(".pyc") \
                and rel != aplib.MANIFEST_REL:
            files.append(rel)
    reg = aplib.load_yaml(src / "agent-platform/registry/skills.yaml")
    domain = [s for c, ss in reg["categories"].items() if c != "workflow" for s in ss]
    for s in domain:
        for p in sorted((src / ".agents/skills" / s).rglob("*")):
            if p.is_file():
                files.append(p.relative_to(src).as_posix())
    for name in ("agent-governance.mdc", "code-review.mdc", "security.mdc"):
        files.append(f".cursor/rules/{name}")
    files += [".codex/config.toml", ".github/workflows/agent-review.yml"]
    files += [f"docs/agent-platform/{d}" for d in STATIC_DOCS if (src / "docs/agent-platform" / d).exists()]
    return files


def merge_block(existing: str | None, block: str) -> str:
    if existing is None:
        return block
    if BEGIN in existing and END in existing:
        start = existing.index(BEGIN)
        end = existing.index(END) + len(END)
        return existing[:start] + block.strip("\n") + existing[end:]
    sep = "" if existing.endswith("\n\n") else ("\n" if existing.endswith("\n") else "\n\n")
    return existing + sep + block


def merge_settings(existing: str | None, ours: str) -> str:
    data = json.loads(existing) if existing else {}
    add = json.loads(ours)
    perms = data.setdefault("permissions", {})
    for key, rules in add["permissions"].items():
        current = perms.setdefault(key, [])
        for rule in rules:
            if rule not in current:
                current.append(rule)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def plan(src: Path, target: Path, force: bool, dry: bool) -> list[tuple[str, str]]:
    manifest = aplib.Manifest(target)
    actions: list[tuple[str, str]] = []
    for rel in platform_files(src):
        if rel in COPY_ONLY_IF_ABSENT and (target / rel).exists() and rel not in manifest.entries:
            actions.append((rel, "skipped-exists"))
            continue
        actions.append((rel, aplib.write_managed(target, rel, (src / rel).read_bytes(), manifest, dry, force)))
    # Managed blocks and merges (content-level, never whole-file overwrite).
    for rel in ("AGENTS.md", "CLAUDE.md"):
        block = (src / rel).read_text(encoding="utf-8")
        block = block[block.index(BEGIN):block.index(END) + len(END)] + "\n"
        cur = (target / rel).read_text(encoding="utf-8") if (target / rel).exists() else None
        if rel == "CLAUDE.md" and cur is not None and re.search(r"^@AGENTS\.md\s*$", cur, re.M) and BEGIN not in cur:
            actions.append((rel, "unchanged"))
            continue
        new = merge_block(cur, block)
        actions.append((rel, _write_text(target, rel, cur, new, dry, "block-")))
    cur = (target / ".claude/settings.json").read_text(encoding="utf-8") if (target / ".claude/settings.json").exists() else None
    try:
        new = merge_settings(cur, (src / ".claude/settings.json").read_text(encoding="utf-8"))
        actions.append((".claude/settings.json", _write_text(target, ".claude/settings.json", cur, new, dry, "merged-")))
    except json.JSONDecodeError:
        actions.append((".claude/settings.json", "skipped-invalid-json"))
    gi = (target / ".gitignore").read_text(encoding="utf-8") if (target / ".gitignore").exists() else None
    if gi is None or ".agent-reports/" not in gi:
        new = (gi or "") + ("" if not gi or gi.endswith("\n") else "\n") + "# agent-platform reports\n.agent-reports/\n"
        actions.append((".gitignore", _write_text(target, ".gitignore", gi, new, dry, "appended-")))
    manifest.save(dry)
    return actions


def _write_text(root: Path, rel: str, cur: str | None, new: str, dry: bool, prefix: str) -> str:
    if cur == new:
        return "unchanged"
    if not dry:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(new, encoding="utf-8")
    return prefix + ("created" if cur is None else "updated")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", type=Path, required=True)
    ap.add_argument("--apply", action="store_true", help="actually write (default: dry-run)")
    ap.add_argument("--force", action="store_true", help="overwrite customised platform files")
    args = ap.parse_args(argv)
    target = args.target.resolve()
    if not (target / ".git").exists():
        print(f"{target} is not the root of a git repository", file=sys.stderr)
        return 3
    if target == SRC.resolve():
        print("target is the platform repository itself", file=sys.stderr)
        return 3
    dry = not args.apply
    actions = plan(SRC, target, args.force, dry)

    # Generated adapters: computed from this registry, evaluated against the
    # target (dry-run) or produced by the copied scripts in the target (apply).
    if dry:
        gen = aplib.load_script("generate-agents")
        manifest = aplib.Manifest(target)
        for rel, content in sorted(gen.build_outputs(SRC, gen.HARNESSES).items()):
            actions.append((rel, aplib.write_managed(target, rel, content, manifest, dry_run=True)))
        for prefix in gen.GENERATED_PREFIXES:
            actions += aplib.remove_stale(target, set(gen.build_outputs(SRC, gen.HARNESSES)), prefix, manifest, dry_run=True,
                                          release=prefix in gen.NO_LONGER_SUPPORTED)
        aplib.print_actions(actions, True)
        print("\nDry-run only. Re-run with --apply to install. Skill mirrors (.claude/skills) "
              "are created at apply time by sync-skills.py.")
        return 0
    aplib.print_actions(actions, False)
    for script in ("generate-agents.py", "sync-skills.py"):
        p = subprocess.run([sys.executable, str(target / "agent-platform/scripts" / script), "--root", str(target)],
                           capture_output=True, text=True)
        print(f"\n$ {script}\n{p.stdout}{p.stderr}")
        if p.returncode != 0:
            return p.returncode
    for rel, action in actions:
        if action == "skipped-exists" and rel == ".codex/config.toml":
            print("NOTE: .codex/config.toml exists and was left untouched. To enable parallel reviews add:\n"
                  "  [agents]\n  max_concurrent_threads_per_session = 4")
    print("\nInstalled. Next: python3 agent-platform/scripts/validate-agents.py && review the diff before committing.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
