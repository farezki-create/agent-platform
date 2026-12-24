#!/usr/bin/env python3
"""Runtime guard for review agents (defence in depth, fail closed).

Used as a PreToolUse hook (Claude Code sub-agents) and usable from any
harness or script: `guard-readonly.py --check "git diff HEAD~1"`.

Hook contract: JSON on stdin with tool_name / tool_input. Exit 0 = allow,
exit 2 = block (the reason is written on stderr and shown to the agent).
Rules come from agent-platform/policies/permissions-policy.yaml.

--only-review-agents (Claude Code plugin): the hook is registered for the
whole session, so it only applies its rules when the event's `agent_type`
names one of the platform's review agents (`<id>` or `agent-platform:<id>`);
the main conversation and other agents are left alone. An event that cannot
be read is blocked (fail closed).
"""
from __future__ import annotations

import argparse
import fnmatch
import glob
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "edit", "write", "patch",
               "apply_patch", "create_file", "str_replace_editor"}
SHELL_TOOLS = {"Bash", "bash", "shell", "execute", "run_terminal_cmd"}
READ_TOOLS = {"Read", "read", "NotebookRead"}
SEARCH_TOOLS = {"Grep", "grep"}
# Harmless redirections stripped before analysis.
SAFE_REDIRECTS = re.compile(r"\s+2>\s*/dev/null|\s+2>&1")
FORBIDDEN_SYNTAX = [";", "&&", "||", ">", "<", "`", "$(", "${", "\n", "&"]
PLUGIN_NAME = "agent-platform"
# `python3 "<platform>/scripts/x.py"` (plugin install, absolute path) is
# normalised to `python3 agent-platform/scripts/x.py` before matching.
_OWN_SCRIPT = re.compile(r"""(["']?)""" + re.escape(str(aplib.SCRIPTS_DIR)) + r"""/([\w.-]+\.py)\1""")


def load_profile(root: Path, name: str) -> dict:
    pol = aplib.load_yaml(aplib.platform_paths(root)["permissions_policy"])
    prof = dict(pol["profiles"][name])
    if "inherits" in prof:
        base = dict(pol["profiles"][prof["inherits"]])
        base.update({k: v for k, v in prof.items() if k != "inherits"})
        prof = base
    return prof


def unquoted_errors(segment: str) -> str | None:
    """Expansions the shell does after our check, and that could make an option appear."""
    quote, start, escaped = "", True, False
    for i, c in enumerate(segment):
        if escaped:
            escaped = False
        elif c == "\\" and quote != "'":
            escaped = True
        elif quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "$" and segment[i + 1:i + 2] in ("'", '"'):
            return "$'...' or $\"...\" quoting"
        elif c == "{" and segment[i - 1:i] != "@":
            return "brace expansion (quote the word)"
        elif c in "*?[" and start:
            return "a word starting with a wildcard (write ./* or quote it)"
        start = not quote and c.isspace()
    return None


def _is(words: list[str], pattern: str) -> bool:
    """The command is the one named by the pattern (`git diff*` is not `git difftool`)."""
    base = pattern.rstrip("*").split()
    return words[:len(base)] == base


def argument_error(words: list[str], profile: dict) -> str | None:
    for command, regexes in profile.get("forbidden_args", {}).items():
        n = len(command.split())
        if words[:n] == command.split():
            for w in words[n:]:
                if any(re.search(rx, w) for rx in regexes):
                    return f"option {w.split('=')[0][:40]!r} of {command} can write a file or run a program"
    limit = profile.get("max_file_args", {}).get(words[0]) if words else None
    if limit is not None and sum(1 for w in words[1:] if not w.startswith("-") and not w.isdigit()) > limit:
        return f"{words[0]}: a second file would be written"
    return None


# --------------------------------------------------------------------------- #
# Files a reviewer does not read: .env, keys, credentials, and what the audit
# withheld (data files without the user's agreement). Best effort: it covers the
# commands of the allow list and the Read and Grep tools, not every trick.
# --------------------------------------------------------------------------- #
PRUNED_DIRS = {".git", "node_modules", ".venv", "venv"}
MAX_WALK = 200_000
EXCLUDE = (":!", ":^", ":(exclude)")
NAMES_ONLY = (["ls"], ["find"], ["git", "ls-files"], ["git", "status"], ["git", "rev-parse"], ["git", "merge-base"],
              ["git", "branch"], ["python3"])
HOW = "leave it out: name other files or folders, or filter by type (*.ts...)"


class Withheld:
    def __init__(self, cwd: Path):
        self.cwd = cwd
        top = _git(cwd, "rev-parse", "--show-toplevel")
        self.root = Path(top.strip()) if top else cwd
        self.listed: set[str] = set()
        try:
            m = json.loads((self.root / ".agent-reports/audit/app-map.json").read_text(encoding="utf-8"))
            if m.get("commit_sha") == (_git(cwd, "rev-parse", "HEAD") or "").strip():  # not the map of an old audit
                self.listed = {e["path"] for e in m.get("excluded", []) if e.get("withheld")}
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            pass

    def name(self, path: str) -> bool:
        """`path` is relative to the root of the repository, or only a name."""
        return aplib.is_secret_file(path) or path in self.listed

    def file(self, path: Path) -> bool:
        for p in (Path(os.path.normpath(self.cwd / path)), (self.cwd / path).resolve()):
            if self.name(p.relative_to(self.root).as_posix() if p.is_relative_to(self.root) else p.name):
                return True
        return False

    def under(self, folder: Path) -> list[str] | None:
        """Withheld files below a folder, relative to it (None: too many files to know)."""
        found, seen = [], 0
        top = self.cwd / folder
        for base, dirs, names in os.walk(top):
            dirs[:] = [d for d in dirs if d not in PRUNED_DIRS]
            seen += len(names)
            if seen > MAX_WALK:
                return None
            found += [os.path.relpath(os.path.join(base, n), top) for n in names if self.file(Path(base) / n)]
        return found


def _git(cwd: Path, *args: str) -> str | None:
    try:
        p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, errors="replace", timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def _match(path: str, pattern: str) -> bool:
    pattern = pattern.removeprefix("./")
    alternatives = [pattern]
    if m := re.search(r"\{([^{}]*)\}", pattern):
        alternatives = [pattern[:m.start()] + a + pattern[m.end():] for a in m.group(1).split(",")]
    return any(fnmatch.fnmatchcase(path, a) or fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], a)
               or fnmatch.fnmatchcase("/" + path, "/" + a.replace("**/", "*")) for a in alternatives)


def _search_error(w: Withheld, folders: list[str], only: list[str], without: list[str], types: list[str],
                  hidden: bool = True, tracked: bool = False) -> str | None:
    """A recursive search that would print lines of a withheld file."""
    known = set((_git(w.cwd, "ls-files", "-z") or "").split("\0")) if tracked else None
    for folder in folders:
        found = w.under(Path(folder))
        if found is None:
            return "too many files below this folder: search in a narrower one"
        for f in found:
            if known is not None and os.path.normpath(os.path.join(folder, f)) not in known:
                continue
            if not hidden and any(part.startswith(".") for part in f.split("/")):
                continue
            if (only and not any(_match(f, p) for p in only)) or any(_match(f, p) for p in without) \
                    or (types and Path(f).suffix.lstrip(".") not in types):
                continue
            return f"this search would read {f!r}, withheld from reviewers; {HOW}"
    return None


def withheld_error(segment: str, words: list[str], w: Withheld) -> str | None:
    if any(words[:len(n)] == n for n in NAMES_ONLY):
        return None
    git = words[0] == "git"
    options = [x for x in words[1:] if x.startswith("-") and x != "--"]
    # 1. files named by the command, wildcards included
    for x in words[1:]:
        for part in {x, x.split("=", 1)[-1]}:
            for p in glob.glob(str(w.cwd / part)) if re.search(r"[*?\[]", part) else [part]:
                if (w.cwd / p).is_file() and w.file(Path(p)):
                    return f"{Path(p).name!r} is withheld from reviewers (secrets or data); {HOW}"
        if git and ":" in x and not x.startswith(":") and w.name(os.path.normpath(x.split(":", 1)[1])):
            return f"{x!r} is withheld from reviewers (secrets or data)"
    if git and "--" in words and any(
            w.name(os.path.normpath(x)) for x in words[words.index("--") + 1:] if not x.startswith(EXCLUDE)):
        return f"a withheld file is named (secrets or data); {HOW}"
    # 2. patches: ask git which files this one touches
    patch = words[1:2] in (["diff"], ["show"]) or (words[1:2] == ["log"] and any(
        re.match(r"-[puULcm]|--(patch|unified|cc|remerge|diff-merges)", o) for o in options))
    if git and patch and not any(re.match(r"--(stat|shortstat|numstat|name-only|name-status|no-patch|summary)|-s$", o) for o in options):
        if words[1] == "show" and any(":" in x and not x.startswith((":", "-")) for x in words[2:]):
            return None  # one file, checked above
        cut = words.index("--") if "--" in words else len(words)
        drop = re.compile(r"-[puULcm]|--(patch|unified|cc|graph|oneline|pretty|format|color|word-diff|function-context)|-W$")
        kept = [x for x in words[1:cut] if not drop.match(x)]
        extra = ["--name-only", "-z", "--relative" if "--relative" in options else "--no-relative"]
        out = _git(w.cwd, *kept, *extra, *([] if words[1] == "diff" else ["--format="]), *words[cut:])
        if out is None:
            return None if _git(w.cwd, "rev-parse", "HEAD") is None else "the files of this patch could not be listed: narrow it"
        for f in filter(None, (x.strip() for x in out.split("\0"))):
            if w.name(f):
                return f"this patch holds {f!r}, withheld from reviewers; add -- . ':(exclude){f}'"
        return None
    # 3. recursive searches
    short = "".join(o[1:] for o in options if not o.startswith("--"))
    if any(re.match(r"--(files-with-matches|files-without-match|name-only|count|files|quiet)$", o) for o in options):
        return None
    recursive_grep = words[0] in ("grep",) and (re.search(r"[rR]", short) or any(
        o.startswith(("--rec", "--deref", "--dir")) for o in options) or "recurse" in words)
    if not (recursive_grep or words[0] == "rg" or words[1:2] == ["grep"] and git):
        return None
    listing = re.compile(r"-[^-efmABCgtdjMrET\s]*[lcq]" if words[0] == "rg" else r"-[^-efmABCd\s]*[lcqL]")
    if any(listing.match(x) for before, x in zip(words, words[1:]) if not re.fullmatch(r"-\w*[efmABCgt]", before)):
        return None
    only, without, types = [], [], []
    args = iter(words[1:])
    folders = []
    after = False
    for x in args:
        if x == "--":
            after = True
        elif m := re.match(r"(--include|--exclude|--exclude-dir|--glob|--iglob|--type)(?:=(.*))?$|(-g|-t)(.*)$", x):
            key, value = m.group(1) or m.group(3), m.group(2) if m.group(1) else m.group(4)
            value = value or next(args, "")
            if key in ("--type", "-t"):
                types.append(value)
            elif key == "--exclude-dir":
                without.append(f"{value}/*")
            elif key == "--exclude" or value.startswith("!"):
                without.append(value.lstrip("!"))
            else:
                only.append(value)
        elif git and x.startswith(EXCLUDE):
            without.append(re.sub(r"^:(!|\^|\(exclude\))", "", x))
        elif (w.cwd / x).is_dir() and not x.startswith("-"):
            folders.append(x)
        elif git and after and x != ".":
            only.append(x)
    hidden = words[0] != "rg" or any(o in ("--hidden", "-.") or re.match(r"--unres|--no-ign|-[a-z]*u", o) for o in options)
    if not folders and words[0] in ("rg", "grep") and any((w.cwd / x).is_file() for x in words[2:]):
        return None  # files named one by one, checked above
    return _search_error(w, folders or ["."], only, without, types, hidden, tracked=git)


def tool_error(tool: str, tool_input: dict, w: Withheld) -> str | None:
    if tool in READ_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        return f"{Path(path).name!r} is withheld from reviewers (secrets or data)" if path and w.file(Path(path)) else None
    if tool_input.get("output_mode") in (None, "files_with_matches", "count") and tool == "Grep":
        return None
    path = str(tool_input.get("path") or ".")
    if (w.cwd / path).is_file():
        return f"{Path(path).name!r} is withheld from reviewers (secrets or data)" if w.file(Path(path)) else None
    globs = str(tool_input.get("glob") or tool_input.get("include") or "").split()
    return _search_error(w, [path], [g for g in globs if not g.startswith("!")], [g[1:] for g in globs if g.startswith("!")],
                         [str(tool_input["type"])] if tool_input.get("type") else [])


def check_command(command: str, profile: dict, cwd: Path | None = None) -> tuple[bool, str]:
    cwd = (cwd or Path.cwd()).resolve()
    withheld = None
    cmd = SAFE_REDIRECTS.sub("", command.strip())
    # Typed as such, the relative path must be the platform itself, not a file of
    # the same name in the repository under review (plugin install).
    if "agent-platform/scripts/" in _OWN_SCRIPT.sub("", cmd) and re.match(r"\s*python3?\s", cmd) \
            and (cwd / "agent-platform/scripts").resolve() != aplib.SCRIPTS_DIR.resolve():
        return False, f"agent-platform/scripts/ is not the platform here: use {aplib.SCRIPTS_DIR}/"
    cmd = _OWN_SCRIPT.sub(r"agent-platform/scripts/\2", cmd)
    for token in FORBIDDEN_SYNTAX:
        if token in cmd:
            return False, f"forbidden shell syntax {token!r} (chaining, redirection or substitution)"
    for segment in (s.strip() for s in cmd.split("|")):
        if not segment:
            return False, "empty pipeline segment"
        for pat in profile.get("shell_deny", []):
            if fnmatch.fnmatchcase(segment, pat):
                return False, f"command denied by policy ({pat})"
        try:
            words = shlex.split(segment)
        except ValueError:
            return False, "unparsable command"
        if why := unquoted_errors(segment) or argument_error(words, profile):
            return False, why
        if not any(fnmatch.fnmatchcase(segment, pat) and _is(words, pat) for pat in profile.get("shell_allow", [])):
            return False, f"command not in the read-only allow list: {segment[:80]}"
        withheld = withheld or Withheld(cwd)
        if why := withheld_error(segment, words, withheld):
            return False, why
    return True, "allowed"


def decide(event: dict, profile: dict) -> tuple[bool, str]:
    tool = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or Path.cwd())
    if tool in WRITE_TOOLS:
        return False, f"tool {tool} is forbidden for review agents (read-only)"
    if tool in SHELL_TOOLS:
        return check_command(str(tool_input.get("command", "")), profile, cwd)
    if tool in {"WebFetch", "WebSearch", "webfetch", "websearch"} and profile.get("network") == "deny":
        return False, "network access is forbidden for review agents"
    if tool.startswith("mcp__"):
        return False, "connectors are forbidden for review agents (they may reach production)"
    if tool in READ_TOOLS | SEARCH_TOOLS and (why := tool_error(tool, tool_input, Withheld(cwd.resolve()))):
        return False, why
    return True, "allowed"


def review_agent_ids() -> set[str]:
    reg = aplib.load_yaml(aplib.PLATFORM_DIR / "registry" / "agents.yaml")
    ids = {a["id"] for a in reg["agents"]}
    return ids | {f"{PLUGIN_NAME}:{i}" for i in ids}


def profile_for(agent_type: str) -> str:
    reg = aplib.load_yaml(aplib.PLATFORM_DIR / "registry" / "agents.yaml")
    short = agent_type.split(":")[-1]
    for a in reg["agents"]:
        if a["id"] == short:
            return a["permission_profile"]
    return "reviewer"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default="reviewer")
    ap.add_argument("--check", help="check a shell command instead of reading a hook event")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--only-review-agents", action="store_true",
                    help="apply the rules only inside the platform's review agents (plugin hook)")
    args = ap.parse_args(argv)
    try:
        if args.check is not None:
            event = {"tool_name": "Bash", "tool_input": {"command": args.check}}
        else:
            event = json.loads(sys.stdin.read() or "{}")
            if not isinstance(event, dict):
                raise ValueError("hook event is not a JSON object")
        name = args.profile
        if args.only_review_agents:
            agent_type = str(event.get("agent_type") or "")
            if agent_type not in review_agent_ids():
                return 0
            name = profile_for(agent_type)
        profile = load_profile(args.root, name)
        ok, reason = decide(event, profile)
    except Exception as exc:  # fail closed on any error
        ok, reason = False, f"guard error ({exc}); blocked by default"
    if ok:
        return 0
    print(f"agent-platform guard: BLOCKED — {reason}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
