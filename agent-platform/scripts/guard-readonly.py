#!/usr/bin/env python3
"""Runtime guard for review agents (defence in depth, fail closed).

Used as a PreToolUse hook (Claude Code sub-agents) and usable from any
harness or script: `guard-readonly.py --check "python3 .../repo-read.py files"`.

Hook contract: JSON on stdin with tool_name / tool_input. Exit 0 = allow,
exit 2 = block (the reason is written on stderr and shown to the agent).

A review agent has one tool: a shell that starts one script of the platform,
nothing else. The guard does not guess what a command would read: repo-read.py
opens the files itself and refuses what must not be read. The guard only checks
that the line is `python3 <script of the platform> <plain words>`, where a word
has no character that a shell would transform (or is between quotes that keep it
as it is), so the shell passes to the script exactly what is written. Scripts and
options: agent-platform/policies/permissions-policy.yaml (`scripts`).

--only-review-agents (Claude Code plugin): the hook is registered for the
whole session, so it only applies its rules when the event's `agent_type`
names one of the platform's review agents (`<id>` or `agent-platform:<id>`);
the main conversation and other agents are left alone, except that the user is
asked again when the main agent writes that they agreed to something. An event
that cannot be read is blocked (fail closed).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

SHELL_TOOLS = {"Bash", "bash", "shell", "execute", "run_terminal_cmd"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "write", "edit"}
PLUGIN_NAME = "agent-platform"
# Any other parameter is refused: it may send the call to another machine, that this guard does not see.
SHELL_PARAMETERS = {"command", "description", "timeout", "run_in_background"}
READER = "repo-read.py"

# The words of a command. ASCII only outside quotes; no ~ at the start of a word nor after = or :
_PLAIN = r"(?:[A-Za-z0-9_./:@,+%-]|(?<=[\w^~])~|(?<=\w)=)+"
_QUOTED = r"'[^'\x00-\x1f\x7f]*'|\"[^\"$`\\!\x00-\x1f\x7f]*\""
_WORD = re.compile(rf"(?P<plain>{_PLAIN})?(?P<quoted>{_QUOTED})?(?= |\Z)", re.A)
# never `-` first: python3 would read the word as an option, whatever path it seems to be
_PROGRAM = re.compile(r"python3 +(?:\"(?!-)(?P<quoted>[^\"$`\\!\x00-\x1f\x7f]+)\"|(?!-)(?P<plain>[A-Za-z0-9_./+-]+))(?= |\Z)", re.A)


class Refused(Exception):
    """The command is not one a reviewer may run; the message says why."""


def load_profile(root: Path, name: str) -> dict:
    return aplib.permission_profile(aplib.load_yaml(aplib.platform_paths(root)["permissions_policy"]), name)


def split(command: str, cwd: Path, folders: tuple = ()) -> tuple[str, list[str]]:
    """(name of the script of the platform, its arguments). `folders`: other places of the scripts."""
    command = command.strip(" \n")
    m = _PROGRAM.match(command)
    if not m:
        raise Refused(f"review agents only run: python3 <platform>/scripts/{READER} <action> (one command, nothing before it)")
    path = cwd / (m.group("quoted") or m.group("plain"))
    real = path.resolve()
    if ".." in path.parts or not path.is_file() or path.name != real.name or real.parent not in (aplib.SCRIPTS_DIR, *folders):
        raise Refused(f"{path.name!r} is not a script of this platform ({aplib.SCRIPTS_DIR})")
    words, at = [], m.end()
    while at < len(command):
        if command[at] == " ":
            at += 1
            continue
        w = _WORD.match(command, at)
        if not w or w.end() == at:
            raise Refused(f"character {command[at]!r} or what follows it: put this word between single quotes; "
                          "one command only, without |, ;, > nor $")
        words.append((w.group("plain") or "") + (w.group("quoted") or "  ")[1:-1])
        at = w.end()
    return path.name, words


def check_command(command: str, profile: dict, cwd: Path | None = None, folders: tuple = ()) -> tuple[bool, str]:
    try:
        name, words = split(command, (cwd or Path.cwd()).resolve(), folders)
        scripts = profile.get("scripts") or {}
        if name not in scripts:
            raise Refused(f"{name} is not open to this profile")
        if name != READER:  # the reader checks its own arguments; the others take the listed options only
            check_options(name, words, str(scripts[name] or "").split(), (cwd or Path.cwd()).resolve())
    except Refused as why:
        return False, str(why)
    return True, "allowed"


def check_options(name: str, words: list[str], known: list[str], cwd: Path) -> None:
    at = 0
    while at < len(words):
        option, eq, value = words[at].partition("=")
        at += 1
        if option + "=" in known:
            if not eq:
                value = words[at] if at < len(words) else ""
                at += 1
            if not value or value.startswith("-"):
                raise Refused(f"{name}: {option} needs a value")
            if option in ("--reports", "--impact"):
                top = aplib.git(cwd, "rev-parse", "--show-toplevel", check=False).strip()
                folder = Path(top or cwd).resolve() / ".agent-reports"
                if not (cwd / value).resolve().is_relative_to(folder):
                    raise Refused(f"{name}: {option} must be in .agent-reports")
        elif eq or option not in known:
            raise Refused(f"{name}: {option[:40]!r} is not in the closed list ({' '.join(known) or 'no option'})")


def decide(event: dict, profile: dict, folders: tuple = ()) -> tuple[bool, str]:
    tool = str(event.get("tool_name", ""))
    tool_input = event.get("tool_input") or {}
    if tool in SHELL_TOOLS:
        if bad := next((k for k, v in tool_input.items() if k not in SHELL_PARAMETERS and v not in (None, "", False)), None):
            return False, f"parameter {str(bad)[:40]!r} of {tool} is not in the closed list"
        return check_command(str(tool_input.get("command", "")), profile, Path(event.get("cwd") or Path.cwd()), folders)
    if tool in ("Agent", "Task") and profile.get("delegate"):
        if tool_input.get("subagent_type") in review_agent_ids():
            return True, "allowed"
        return False, "only the review agents of this platform can be started (subagent_type)"
    if tool in profile.get("other_tools", []):
        return True, "allowed"
    return False, f"tool {tool[:60]!r} is not given to review agents: they read with {READER} (read, search, files, diff, show, log)"


# Options and fields that say that the user agreed. The main agent writes them: the coding tool asks the user again.
# A help against a mistake, not a barrier: a shell has other ways to write a word (variables, scripts).
_AGREEMENTS = re.compile(r"--(?:trusted-by-user|include-data|include-flagged|trust-config|repository-exceptions|allow-private|registry)\b"
                         r"|confirmed_by_user|logs_accepted|live/target\.json")


def agreement_question(event: dict) -> str | None:
    """Answer of the hook that makes Claude Code ask the user (main agent, plugin only)."""
    tool, given = event.get("tool_name"), event.get("tool_input")
    if not isinstance(given, dict):
        return None
    if tool in SHELL_TOOLS:
        text = re.sub(r"['\"]|\\\n?", "", str(given.get("command") or ""))  # as the shell joins the words
    elif tool in WRITE_TOOLS and re.search(r"(?i)audit[\\/]live[\\/]target\.json$", str(given.get("file_path") or "")):
        text = "live/target.json"  # any change: sources, targets, read_only, logs_accepted
    else:
        return None
    found = sorted(set(_AGREEMENTS.findall(text)))
    if not found:
        return None
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "ask",
        "permissionDecisionReason": f"agent-platform: {', '.join(found)} says that you agreed. Read what is written, and confirm only if you did."}})


def review_agent_ids() -> set[str]:
    reg = aplib.load_yaml(aplib.PLATFORM_DIR / "registry" / "agents.yaml")
    ids = {a["id"] for a in reg["agents"]}
    return ids | {f"{PLUGIN_NAME}:{i}" for i in ids}


def project_scripts(agent_type: str, cwd: Path) -> tuple:
    """Folder of scripts of the repository, for its own agent (`<id>`, not `agent-platform:<id>`) when the
    platform is installed there too: its instructions name those scripts, and its own hook checks them."""
    if ":" in agent_type:
        return ()
    top = Path(aplib.git(cwd, "rev-parse", "--show-toplevel", check=False).strip() or cwd).resolve()
    return (top / "agent-platform" / "scripts",) if (top / ".claude" / "agents" / f"{agent_type}.md").is_file() else ()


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
        name, folders = args.profile, ()
        if args.only_review_agents:
            agent_type = str(event.get("agent_type") or "")
            if agent_type not in review_agent_ids():
                if question := agreement_question(event):
                    print(question)
                return 0
            name = profile_for(agent_type)
            folders = project_scripts(agent_type, Path(event.get("cwd") or Path.cwd()))
        profile = load_profile(args.root, name)
        ok, reason = decide(event, profile, folders)
    except Exception as exc:  # fail closed on any error
        ok, reason = False, f"guard error ({exc}); blocked by default"
    if ok:
        return 0
    print(f"agent-platform guard: BLOCKED — {reason}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
