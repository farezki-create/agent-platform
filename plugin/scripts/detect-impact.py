#!/usr/bin/env python3
"""Deterministic impact detection and reviewer routing.

Reads the git diff (or a JSON list of changes for tests), applies
agent-platform/policies/review-policy.yaml and prints the list of reviewers
that MUST run, with the reasons. No LLM involved: an LLM may add reviewers
with --extra-agent, never remove one.

Examples:
  detect-impact.py --base origin/main --head HEAD --out .agent-reports/impact.json
  detect-impact.py                       # working tree vs HEAD (+ untracked)
  detect-impact.py --full                # /review-full: every reviewer
  detect-impact.py --scope repo          # whole-repository audit
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

MAX_REASONS_PER_AGENT = 25


# --------------------------------------------------------------------------- #
# Change collection
# --------------------------------------------------------------------------- #
def _parse_name_status(raw: str) -> list[dict]:
    """Parse `git diff --name-status -z -M` output."""
    parts = raw.split("\0")
    out, i = [], 0
    while i < len(parts) and parts[i]:
        status = parts[i]
        code = status[0]
        if code in ("R", "C"):
            out.append({"status": "renamed" if code == "R" else "copied",
                        "old_path": parts[i + 1], "path": parts[i + 2], "retyped": False})
            i += 3
        else:
            label = {"A": "added", "D": "deleted", "M": "modified",
                     "T": "modified", "U": "modified"}.get(code, "modified")
            out.append({"status": label, "old_path": None, "path": parts[i + 1], "retyped": code == "T"})
            i += 2
    return out


WHOLE_MAX_BYTES = 5_000_000
_HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def _parse_patch(raw: str) -> list[dict]:
    """One {added, removed, binary} per `diff --git` block, in order. Headers are only looked for outside the
    changed lines, whose number git announces: what a file contains cannot pass for a header."""
    blocks: list[dict] = []
    old = new = 0
    for line in raw.split("\n"):
        if old > 0 or new > 0:
            if line.startswith("+"):
                blocks[-1]["added"].append(line[1:])
                new -= 1
            elif line.startswith("-"):
                blocks[-1]["removed"].append(line[1:])
                old -= 1
            elif not line.startswith("\\"):  # context, if git is configured to give some
                old, new = old - 1, new - 1
        elif line.startswith("diff --git "):
            blocks.append({"added": [], "removed": [], "binary": False})
        elif blocks and (m := _HUNK.match(line)):
            old, new = (int(n) if n is not None else 1 for n in m.groups())
        elif blocks and line.startswith("Binary files "):
            blocks[-1]["binary"] = True
    return blocks


def _git_bytes(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    p = subprocess.run(["git", "-C", str(root), *args], env=aplib.git_env(root), input=stdin, capture_output=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return p.stdout


def _whole(root: Path, path: str, commit: str | None) -> list[str] | None:
    """Every line of a file (`commit`: "" for the index, None for the working tree); None: binary or not readable."""
    try:
        if commit is not None:
            data = _git_bytes(root, "cat-file", "blob", f"{commit}:{path}")
        elif (root / path).is_symlink() or (root / path).stat().st_size > WHOLE_MAX_BYTES:
            return None
        else:
            data = (root / path).read_bytes()
    except (OSError, RuntimeError):
        return None
    return None if b"\0" in data[:8000] or len(data) > WHOLE_MAX_BYTES else data.decode("utf-8", "replace").split("\n")


def collect_git_changes(root: Path, base: str | None, head: str | None,
                        staged: bool, max_bytes: int) -> tuple[list[dict], list[str]]:
    notes: list[str] = []
    if staged:
        rng = ["--cached"]
    elif base:
        # full SHA only: a name such as --output=x would be an option for git
        base = aplib.commit_sha(root, base)
        rng = [f"{base}...{aplib.commit_sha(root, head)}"] if head else [base]
    else:
        rng = ["HEAD"]
    names = aplib.git(root, "diff", "--name-status", "-z", "-M", *rng)
    patch = _git_bytes(root, "diff", "--no-ext-diff", "--no-textconv", "--submodule=short", "-U0", "--no-color", "-M", *rng)
    changes = _parse_name_status(names)
    if len(patch) > max_bytes:
        notes.append(f"diff larger than {max_bytes} bytes: content not analysed, "
                     "all specialists required (fail closed)")
        blocks = []
    else:
        blocks = _parse_patch(patch.decode("utf-8", "replace"))
        # by rank and not by name, which git may quote; a change of type (file to link) has two blocks
        if len(blocks) != sum(2 if ch["retyped"] else 1 for ch in changes):
            notes.append("diff not understood: content not analysed, all specialists required (fail closed)")
            blocks = []
    todo = iter(blocks)
    at = "" if staged else (rng[0].split("...")[1] if base and head else None)
    for ch in changes:
        own = [next(todo) for _ in range(2 if ch["retyped"] else 1)] if blocks else []
        del ch["retyped"]
        ch["added"] = [line for b in own for line in b["added"]]
        ch["removed"] = [line for b in own for line in b["removed"]]
        if any(b["binary"] for b in own) and ch["status"] != "deleted":
            # binary for git, maybe only because a .gitattributes of the branch says so
            whole = _whole(root, ch["path"], at)
            ch["added"], ch["binary"] = whole or [], whole is None
    if not base and not staged:  # working tree: include untracked files
        untracked = aplib.git(root, "ls-files", "--others", "--exclude-standard", "-z")
        for path in filter(None, untracked.split("\0")):
            whole = _whole(root, path, None)
            changes.append({"status": "added", "old_path": None, "path": path,
                            "added": whole or [], "removed": [], "binary": whole is None})
    return changes, notes


def _sizes(root: Path, names: list[str]) -> list[int]:
    """Sizes of `commit:path` objects (0 when absent)."""
    sizes = _git_bytes(root, "cat-file", "--batch-check=%(objectsize)", stdin="".join(f"{n}\n" for n in names).encode()).split(b"\n")[:-1]
    if len(sizes) != len(names):
        raise RuntimeError("git cat-file: one answer per file expected")
    return [int(size) if size.isdigit() else 0 for size in sizes]


def withhold(root: Path, changes: list[dict], base: str | None, head: str | None) -> list[str]:
    """Changed files that repo-read.py does not open in a review: secrets, data, binary, too large. Their lines are not
    analysed either (a rule of the repository could quote them); they are named, so that a person reads them.
    The values that look like a secret in the other files are masked, for the same reason."""
    before = aplib.git(root, "merge-base", base, head, check=False).strip() if base and head else base or "HEAD"
    odd = [ch for ch in changes if "\n" in f"{ch['path']}{ch.get('old_path')}"]  # git reads one name per line
    plain = [ch for ch in changes if ch not in odd]
    old = _sizes(root, [f"{before}:{ch.get('old_path') or ch['path']}" for ch in plain])
    new = _sizes(root, [f"{head}:{ch['path']}" for ch in plain]) if head else [
        (root / ch["path"]).stat().st_size if (root / ch["path"]).is_file() else 0 for ch in plain]
    reader = aplib.load_script("repo-read")
    masks, unread = reader.Masks(), [ch["path"] for ch in odd]
    for ch in odd:
        ch["added"], ch["removed"] = [], []
    for ch, *sizes in zip(plain, old, new):
        size = max(sizes)
        if ch.get("binary") or size > reader.MAX_BYTES or any(aplib.is_secret_file(p) or aplib.is_data(p, size) for p in (ch["path"], ch.get("old_path")) if p):
            ch["added"], ch["removed"] = [], []
            if ch["status"] != "deleted":
                unread.append(ch["path"])
        for side in ("added", "removed"):
            ch[side] = masks.apply(ch["path"], "\n".join(ch[side])).split("\n") if ch[side] else []
    return sorted(unread)


def collect_repo_files(root: Path) -> list[dict]:
    files = aplib.git(root, "ls-files", "-z")
    return [{"status": "existing", "old_path": None, "path": p, "added": [], "removed": []}
            for p in filter(None, files.split("\0"))]


# --------------------------------------------------------------------------- #
# Routing
# --------------------------------------------------------------------------- #
def _import_regexes(names: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    out = []
    for name in names:
        n = re.escape(name)
        js = (r"""(?:\bfrom\s+|\brequire\(\s*|\bimport\s*\(?\s*)['"]"""
              r"""(?:npm:|jsr:|https?://[^'"]*/)?""" + n + r"""(?:@[^'"/]*)?(?:/[^'"]*)?['"]""")
        py = r"^\s*(?:from|import)\s+" + n + r"(?:\.|\s|$)"
        out.append((name, re.compile(js + "|" + py)))
    return out


def _dependency_regex(names: list[str]) -> re.Pattern[str]:
    alt = "|".join(re.escape(n) for n in names)
    return re.compile(r"""^\s*["']?(?P<name>""" + alt + r""")["']?\s*(?:[:=<>~!@ ]|$)""")


def route(changes: list[dict], policy: dict, full: bool = False,
          extra_agents: list[str] | None = None, notes: list[str] | None = None) -> dict:
    routing = policy["routing"]
    always = list(routing["always"])
    conditional: dict = routing.get("conditional", {})
    reasons: dict[str, list[str]] = {a: ["mandatory for every review (policy routing.always)"]
                                     for a in always}
    uncertain: list[str] = []
    fail_closed = bool(notes)

    for agent, rule in conditional.items():
        found: list[str] = []
        exts = [e.lower() for e in rule.get("extensions", [])]
        content_rx = [re.compile(p, re.MULTILINE) for p in rule.get("content_patterns", [])]
        import_rx = _import_regexes(rule.get("imports", []))
        dep_rx = _dependency_regex(rule.get("imports", [])) if rule.get("imports") else None
        for ch in changes:
            paths = [p for p in (ch["path"], ch.get("old_path")) if p]
            for p in paths:
                if any(p.lower().endswith(e) for e in exts):
                    found.append(f"{ch['status']} {p}: extension")
                pat = aplib.match_any(p, rule.get("paths", []))
                if pat:
                    found.append(f"{ch['status']} {p}: path matches {pat}")
                upat = aplib.match_any(p, rule.get("uncertain_paths", []))
                if upat:
                    found.append(f"{ch['status']} {p}: uncertain impact ({upat}) -> review")
                    uncertain.append(f"{agent}:{p}")
            changed = ch.get("added", []) + ch.get("removed", [])
            if not changed:
                continue
            basename = ch["path"].rsplit("/", 1)[-1]
            if dep_rx and aplib.match_any(basename, rule.get("dependency_files", [])):
                for line in changed:
                    if m := dep_rx.search(line):  # never the line itself: it may hold a value
                        found.append(f"{ch['path']}: dependency change `{m.group('name')}`")
                        break
            for rx in content_rx:
                hit = next((ln for ln in changed if rx.search(ln)), None)
                if hit is not None:
                    found.append(f"{ch['path']}: changed line matches /{rx.pattern[:60]}/")
                    break
            for name, rx in import_rx:
                if any(rx.search(ln) for ln in changed):
                    found.append(f"{ch['path']}: import of {name}")
        if fail_closed:
            found.append("fail closed: " + "; ".join(notes or []))
        if full:
            found.append("--full requested (/review-full)")
        if found:
            reasons[agent] = sorted(set(found))[:MAX_REASONS_PER_AGENT]

    for agent in extra_agents or []:
        reasons.setdefault(agent, []).append("added by reviewer judgement (--extra-agent)")

    ordered = [a for a in always] + sorted(a for a in reasons if a not in always)
    domains = {rule.get("domain", agent): agent in reasons for agent, rule in conditional.items()}
    return {"required_agents": ordered, "reasons": reasons,
            "uncertain": sorted(set(uncertain)), "domains": domains}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None, help="repository root (default: auto)")
    ap.add_argument("--base", help="base ref (merge-base is used: BASE...HEAD)")
    ap.add_argument("--head", help="head ref (default HEAD)")
    ap.add_argument("--staged", action="store_true", help="analyse the index (pre-commit)")
    ap.add_argument("--scope", choices=["diff", "repo"], default="diff",
                    help="repo = whole-repository audit (paths only)")
    ap.add_argument("--changes-json", type=Path, help="read changes from JSON (tests / other VCS)")
    ap.add_argument("--full", action="store_true", help="require every reviewer (/review-full)")
    ap.add_argument("--extra-agent", action="append", default=[],
                    help="add a reviewer (LLM judgement may add, never remove)")
    ap.add_argument("--commit", help="commit SHA to record (default: resolved head)")
    ap.add_argument("--out", type=Path, help="write JSON here instead of stdout")
    args = ap.parse_args(argv)

    root = (args.root or Path.cwd()).resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        pass
    paths = aplib.platform_paths(root)
    policy = aplib.load_review_policy(paths)
    agents_reg = aplib.load_yaml(paths["agents_registry"])
    known = {a["id"] for a in aplib.agents_for(agents_reg, "review")}  # audit-only agents never review a diff
    unknown = [a for a in args.extra_agent if a not in known]
    if unknown:
        print(f"unknown agent(s): {', '.join(unknown)}", file=sys.stderr)
        return 3

    notes: list[str] = []
    if args.changes_json:
        data = aplib.load_json(args.changes_json)
        changes = data["changes"] if isinstance(data, dict) else data
        for ch in changes:
            ch.setdefault("old_path", None)
            ch.setdefault("added", [])
            ch.setdefault("removed", [])
            ch.setdefault("status", "modified")
        commit = args.commit or (data.get("commit_sha") if isinstance(data, dict) else None)
        mode = "changes-json"
    elif args.scope == "repo":
        changes = collect_repo_files(root)
        commit = args.commit or aplib.head_sha(root)
        mode = "repo"
    else:
        try:
            changes, notes = collect_git_changes(
                root, args.base, args.head, args.staged,
                int(policy["routing"].get("max_diff_bytes", 5_000_000)))
        except RuntimeError as exc:
            notes = [f"git diff failed ({exc})"]
            changes = []
        commit = args.commit or aplib.head_sha(root, args.head or "HEAD")
        mode = "staged" if args.staged else ("range" if args.base else "worktree")

    unread = []
    if mode not in ("changes-json", "repo") and changes:
        base, head = (aplib.commit_sha(root, r) if r else None for r in (args.base, args.head))
        unread = withhold(root, changes, base, head)
    routed = route(changes, policy, full=args.full,
                   extra_agents=args.extra_agent, notes=notes)
    result = {
        "schema": "impact/1",
        "policy_version": policy.get("version", 1),
        "commit_sha": commit,
        "base": args.base,
        "head": args.head or ("HEAD" if mode != "changes-json" else None),
        "mode": mode,
        "full": bool(args.full),
        "notes": notes,
        "files": [{"path": c["path"], "old_path": c.get("old_path"), "status": c["status"]}
                  for c in sorted(changes, key=lambda c: c["path"])],
        "unread_files": unread,
        **routed,
    }
    text = aplib.dump_json(result)
    if args.out:
        aplib.write_output(args.out, text, root)
        print(f"required agents: {', '.join(result['required_agents'])}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
