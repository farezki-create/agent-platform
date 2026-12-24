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
import json
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "edit", "write", "patch",
               "apply_patch", "create_file", "str_replace_editor"}
SHELL_TOOLS = {"Bash", "bash", "shell", "execute", "run_terminal_cmd"}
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


def check_command(command: str, profile: dict) -> tuple[bool, str]:
    cmd = SAFE_REDIRECTS.sub("", command.strip())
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
    return True, "allowed"


def decide(event: dict, profile: dict) -> tuple[bool, str]:
    tool = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    if tool in WRITE_TOOLS:
        return False, f"tool {tool} is forbidden for review agents (read-only)"
    if tool in SHELL_TOOLS:
        return check_command(str(tool_input.get("command", "")), profile)
    if tool in {"WebFetch", "WebSearch", "webfetch", "websearch"} and profile.get("network") == "deny":
        return False, "network access is forbidden for review agents"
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
