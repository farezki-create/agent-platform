#!/usr/bin/env python3
"""Runtime guard for review agents (defence in depth, fail closed).

Used as a PreToolUse hook (Claude Code sub-agents) and usable from any
harness or script: `guard-readonly.py --check "git diff HEAD~1"`.

Hook contract: JSON on stdin with tool_name / tool_input. Exit 0 = allow,
exit 2 = block (the reason is written on stderr and shown to the agent).
Rules come from agent-platform/policies/permissions-policy.yaml.

Closed list: a command is accepted only when it is a plain list of words (no
variable, substitution, home shortcut, chaining nor redirection) and when each
of its options is in `shell_options`. Everything else is refused, including
harmless commands: the agent writes them more simply. What a search or a patch
would print is not guessed: the same command, limited to file names, is run,
and any doubt about its answer is a refusal.
Known limits: a value copied into an ordinary file is not recognised, and a
count or a list of matching files says something about a withheld file.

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
import subprocess
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "edit", "write", "patch",
               "apply_patch", "create_file", "str_replace_editor"}
SHELL_TOOLS = {"Bash", "bash", "shell", "execute", "run_terminal_cmd"}
READ_TOOLS = {"Read", "read", "NotebookRead"}
SEARCH_TOOLS = {"Grep", "grep"}
LIST_TOOLS = {"Glob", "glob"}
PLUGIN_NAME = "agent-platform"


class Refused(Exception):
    """The command is not one a reviewer may run; the message says why."""


def load_profile(root: Path, name: str) -> dict:
    pol = aplib.load_yaml(aplib.platform_paths(root)["permissions_policy"])
    prof = dict(pol["profiles"][name])
    if "inherits" in prof:
        base = dict(pol["profiles"][prof["inherits"]])
        base.update({k: v for k, v in prof.items() if k != "inherits"})
        prof = base
    return prof


# --------------------------------------------------------------------------- #
# Reading the command line
# --------------------------------------------------------------------------- #
class Word:
    def __init__(self, text: str, pattern: str | None = None):
        self.text = text
        self.pattern = pattern  # glob pattern when a wildcard is not quoted

    @property
    def wild(self) -> bool:
        return self.pattern is not None


_NULL_REDIRECT = re.compile(r"2>(?:&1|[ \t]*/dev/null)(?=[ \t|]|$)")
_REFLOG = re.compile(r"\{(?![^}]*\.\.)[\w ./:+-]*\}")  # HEAD@{1}, @{upstream}: no comma, no a..b
_OPERATORS = {";": "chaining", "&": "chaining", "<": "redirection", ">": "redirection", "`": "substitution",
              "(": "subshell (quote it)", ")": "subshell (quote it)", "[": "[...] pattern (quote it)"}


def lex(command: str) -> list[list[Word]]:
    """The words of each command of a pipeline, exactly as the shell will pass them, or Refused.

    Only what reads the same in bash and zsh is accepted.
    """
    if bad := next((c for c in command if ord(c) < 32 and c != "\t"), None):
        raise Refused(f"control character or new line {bad!r}")
    segments: list[list[Word]] = [[]]
    text = pattern = ""
    started = wild = False

    def add(c: str) -> None:
        nonlocal text, pattern, started
        text += c
        pattern += glob.escape(c)
        started = True

    def close() -> None:
        nonlocal text, pattern, started, wild
        if started:
            segments[-1].append(Word(text, pattern if wild else None))
        text = pattern = ""
        started = wild = False

    i, n = 0, len(command)
    while i < n:
        c, after = command[i], command[i + 1:i + 2]
        if c in " \t":
            close()
        elif c == "|":
            if after in ("|", "&"):
                raise Refused(f"shell syntax {c + after!r} (chaining)")
            close()
            segments.append([])
        elif not started and (m := _NULL_REDIRECT.match(command, i)):
            i = m.end()
            continue
        elif c in _OPERATORS:
            raise Refused(f"shell syntax {c!r}: {_OPERATORS[c]}")
        elif c == "'":
            end = command.find("'", i + 1)
            if end < 0:
                raise Refused("quote not closed")
            started = True
            for ch in command[i + 1:end]:
                add(ch)
            i = end
        elif c == '"':
            started = True
            i += 1
            while True:
                if i >= n:
                    raise Refused("quote not closed")
                c, after = command[i], command[i + 1:i + 2]
                if c == '"':
                    break
                if c == "`" or (c == "$" and after not in tuple('" |)/.,:;')):
                    raise Refused("variable or substitution (use single quotes for a literal $)")
                if c == "\\" and after and after in '$`"\\':
                    i += 1
                    c = after
                add(c)
                i += 1
        elif c == "\\":
            if not after:
                raise Refused("command ends with a backslash")
            add(after)
            i += 1
        elif c == "$":
            if after not in ("", " ", "\t", "|"):
                raise Refused("variable or substitution (write the value itself, or single quotes for a literal $)")
            add(c)
        elif c in "~=#" and (not text or (c == "~" and text[-1] in ":=")):
            raise Refused(f"word starting with {c!r} (home shortcut, comment or expansion): write the path itself or quote it")
        elif c == "{":
            m = _REFLOG.match(command, i)
            if not text.endswith("@") or not m:
                raise Refused("brace expansion (quote the word)")
            for ch in m.group(0):
                add(ch)
            i = m.end()
            continue
        elif c in "*?":
            if not text:
                raise Refused("word starting with a wildcard (write ./* or quote it)")
            if pattern.endswith("*"):  # one level in bash, every level in zsh
                raise Refused("** is not read the same way by every shell: name the folder, or use find")
            text += c
            pattern += c
            wild = True
        else:
            add(c)
        i += 1
    close()
    if not all(segments):
        raise Refused("empty command")
    return segments


class Command:
    """A command whose options are all in the closed list."""

    def __init__(self, name: str, base: list[str]):
        self.name, self.base = name, base
        self.options: list[tuple[str, str, list[str]]] = []  # name, value, words as typed
        self.args: list[str] = []   # other words, wildcards expanded
        self.paths: list[str] = []  # those after `--`
        self.cut = False            # there is a `--`
        self.first_wild = False     # the first word is a wildcard: the shell may sort the names another way

    def has(self, *names: str) -> bool:
        return any(o[0] in names for o in self.options)

    def values(self, *names: str) -> list[str]:
        return [o[1] for o in self.options if o[0] in names]

    def words(self, *extra: str, without: frozenset = frozenset(), args: list[str] | None = None) -> list[str]:
        """The command again, with `extra` options first and some options left out."""
        kept = [w for name, _, words in self.options if name not in without for w in words]
        return [*self.base, *extra, *kept, *(self.args if args is None else args), *(["--", *self.paths] if self.cut else [])]


def matches(word: Word, cwd: Path) -> list[str]:
    if os.path.isabs(word.text):
        return sorted(glob.glob(word.pattern))
    top = str(cwd) + "/"
    return sorted(p[len(top):] for p in glob.glob(glob.escape(top) + word.pattern))


def expand(word: Word, cwd: Path) -> list[str]:
    if not word.wild:
        return [word.text]
    found = matches(word, cwd)
    if not found:
        raise Refused(f"{word.text[:80]!r} matches no file (quote it if it is not a list of files)")
    return found


def parse(words: list[Word], profile: dict, cwd: Path) -> Command:
    specs = profile.get("shell_options", {})
    texts = [w.text for w in words]
    if texts[0] in ("python3", "python") and len(texts) > 1:
        script = Path(os.path.normpath(cwd / texts[1]))
        if script.resolve().parent == aplib.SCRIPTS_DIR.resolve():  # the platform itself, not a copy in the reviewed repository
            texts[:2] = ["python3", f"agent-platform/scripts/{script.name}"]
        else:
            raise Refused(f"only the scripts of the platform may run, by their path: {aplib.SCRIPTS_DIR}/")
    name = next((" ".join(texts[:n]) for n in (3, 2, 1) if len(texts) >= n and " ".join(texts[:n]) in specs), None)
    if name is None:
        raise Refused(f"command not in the read-only list: {' '.join(texts[:2])[:80]}")
    size = len(name.split())
    if any(w.wild for w in words[:size]):
        raise Refused("wildcard in the name of the command")
    spec = specs[name]
    known = {m.group(1): m.group(2) or "" for m in re.finditer(r"(-[^\s=?]+)(=2|=|\?)?", spec.get("options", ""))}
    cmd = Command(name, [w.text for w in words[:size]])
    rest = words[size:]
    is_find, git = name == "find", name.startswith("git ")
    i = 0

    def value_of(option: str) -> Word:
        nonlocal i
        i += 1
        if i >= len(rest):
            raise Refused(f"option {option} needs a value")
        if rest[i].wild:
            raise Refused(f"quote the value of {option}")
        return rest[i]

    def unknown(option: str) -> Refused:
        return Refused(f"option {option[:40]!r} of {name} is not in the closed list of read-only options")

    while i < len(rest):
        word, x = rest[i], rest[i].text
        if cmd.cut:
            cmd.first_wild |= word.wild and not cmd.args and not cmd.paths
            cmd.paths += expand(word, cwd)
        elif x == "--" and not is_find:
            cmd.cut = True
        elif not x.startswith("-") or x == "-":
            cmd.first_wild |= word.wild and not cmd.args
            cmd.args += expand(word, cwd)
        elif word.wild and matches(word, cwd):
            raise Refused(f"quote {x[:40]!r}")
        elif spec.get("numeric") and re.fullmatch(r"-\d+", x):
            cmd.options.append(("-<n>", x[1:], [x]))
        elif is_find:
            if x not in known:
                raise unknown(x)
            cmd.options.append((x, value_of(x).text if known[x] else "", [x]))
        elif x.startswith("--"):
            option, eq, value = x.partition("=")
            kind = known.get(option)
            if kind is None or (eq and not kind):
                raise unknown(option)
            typed = [x]
            if kind == "=2":
                typed += [value_of(option).text, value_of(option).text]
            elif kind == "=" and not eq:
                if git:  # git does not always take the next word as the value
                    raise Refused(f"write {option}=<value>")
                value = value_of(option).text
                typed.append(value)
            cmd.options.append((option, value, typed))
        else:
            for at, letter in enumerate(x[1:], start=1):
                kind = known.get(f"-{letter}")
                if kind is None:
                    raise unknown(f"-{letter}")
                if not kind:
                    cmd.options.append((f"-{letter}", "", [f"-{letter}"]))
                    continue
                value, typed = x[at + 1:], [f"-{letter}{x[at + 1:]}"]
                if kind == "=" and not value:
                    if git and letter != "n" and name not in ("git grep", "git blame"):
                        raise Refused(f"write the value against the option: -{letter}<value>")
                    value = value_of(f"-{letter}").text
                    typed.append(value)
                cmd.options.append((f"-{letter}", value, typed))
                break
        i += 1
    if len(cmd.args) + len(cmd.paths) > spec.get("max_args", 10_000):
        raise Refused(f"{name}: too many arguments (a second file would be written, or it takes none)")
    return cmd


# --------------------------------------------------------------------------- #
# Files a reviewer does not read: .env, keys, credentials, what the audit
# withheld (data files without the user's agreement), and what is outside the
# repository under review.
# --------------------------------------------------------------------------- #
PRUNED_DIRS = {".git", "node_modules", ".venv", "venv"}
MAX_WALK = 200_000
MAX_SECONDS = 20
HOW = "leave it out: name other files or folders, or filter by type (*.ts...)"
_GIT_PRIVATE = re.compile(r"(^|/)\.git/(.*/)?(config(\.worktree)?$|logs/)", re.I)  # may hold an address with a token


_SPECIAL = re.compile(r"/(proc|sys|dev/(fd|std\w+))(/|$)")  # not the same for the guard and for the command


def _key(path: str) -> str:
    """The same file on a disk that ignores case or accents encoding."""
    return unicodedata.normalize("NFC", path).casefold()


class Withheld:
    def __init__(self, cwd: Path, session: str = ""):
        self.cwd, self.session = cwd, session
        top = _git(cwd, "rev-parse", "--show-toplevel")
        self.root = Path(top.strip()).resolve() if top else cwd
        self.listed: set[str] = set()   # withheld by the map of the audit
        self.sorted: set[str] = set()   # seen by the map and not withheld
        self.data_rule = False          # during an audit, a file the map does not know is judged by its name
        self.live = False               # the outputs of this session may hold production logs, not cleaned
        audit_map = self.root / ".agent-reports/audit/app-map.json"
        if not os.path.lexists(audit_map):
            return
        try:
            m = json.loads(audit_map.read_text(encoding="utf-8"))
            self.live = bool(m.get("live"))
            if (audit_map.parent / "closed").is_file():  # this audit is over (audit-report.py, map-app.py --close)
                return
            self.listed = {_key(e["path"]) for e in m["excluded"] if e.get("withheld")}
            current = m["commit_sha"] == (_git(cwd, "rev-parse", "HEAD") or "").strip()
            self.data_rule = True  # the data files the user accepted are in the lots
            if current:
                self.sorted = {_key(e["path"]) for e in m["excluded"] if not e.get("withheld")}
                self.sorted |= {_key(f) for lot in m["lots"] for f in lot["files"]}
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            raise Refused(f"{audit_map} cannot be read: the files withheld by the audit are unknown "
                          "(the main agent runs map-app.py again)") from None

    def name(self, path: str) -> bool:
        """`path` is relative to the root of the repository, or only a name."""
        if aplib.is_secret_file(path) or _GIT_PRIVATE.search(path):
            return True
        key = _key(path)
        if key in self.listed:
            return True
        if not self.data_rule or key in self.sorted or key.startswith(".agent-reports/"):
            return False
        try:
            size = (self.root / path).stat().st_size
        except (OSError, ValueError):
            size = 0  # a file of another commit: judged by its name
        return aplib.is_data(path, size)

    def _forms(self, path: str) -> list[Path]:
        joined = self.cwd / path
        try:
            return [Path(os.path.normpath(joined)), joined.resolve()]
        except (OSError, RuntimeError, ValueError):  # name too long, loop of links: no such file
            return [Path(os.path.normpath(joined))]

    def file(self, path: str) -> bool:
        return any(self.name(p.relative_to(self.root).as_posix() if p.is_relative_to(self.root) else p.as_posix())
                   for p in self._forms(path))

    def outside(self, path: str) -> bool:
        """Neither in the repository, nor in the platform, nor a tool output saved by this session. A path that does
        not exist is judged in the same way: it may exist when the command runs (/proc/<number>)."""
        if self._special(path):
            return True
        real = self._forms(path)[-1]
        if real.is_relative_to(self.root) or real.is_relative_to(aplib.PLATFORM_DIR.resolve()):
            return False
        projects = (Path.home() / ".claude/projects").resolve()
        return self.live or not (self.session and real.is_relative_to(projects)
                    and (self.session, "tool-results") in zip(real.parts, real.parts[1:]))

    def _special(self, path: str) -> bool:
        """The path, or a link on its way, names a place that depends on the process that reads it."""
        current = str(self.cwd / path)
        for _ in range(40):
            if _SPECIAL.match(os.path.normpath(current)) or _SPECIAL.match(current):
                return True
            parts = Path(current).parts
            try:
                at = next((n for n in range(2, len(parts) + 1) if os.path.islink(os.path.join(*parts[:n]))), None)
                if at is None:
                    return False
                current = os.path.join(*parts[:at - 1], os.readlink(os.path.join(*parts[:at])), *parts[at:])
            except (OSError, ValueError):
                return True
        return True

    def error(self, path: str) -> str | None:
        if self.file(path):
            return f"{path[-120:]!r} is withheld from reviewers (secrets or data); {HOW}"
        return self.outside_error(path)

    def outside_error(self, path: str) -> str | None:
        return f"{path[-120:]!r} is outside the repository under review" if self.outside(path) else None

    def _skipped(self, folder: Path) -> bool:
        """A folder that ripgrep does not enter: ignored by git, and no other file of rules brings it back."""
        parents = [p for p in folder.parents if p.is_relative_to(self.root)]
        if any(os.path.lexists(p / n) for p in parents for n in (".ignore", ".rgignore")):
            return False
        res = _run(self.cwd, ["git", "check-ignore", "-q", "--", str(folder)])
        return bool(res) and res[0] == 0

    def under(self, folder: str) -> list[str] | None:
        """Withheld files below a folder, relative to it (None: too many files to know)."""
        found, seen = [], 0
        top = self.cwd / folder
        for base, dirs, names in os.walk(top):
            dirs[:] = [d for d in dirs if d != ".git" and not (d in PRUNED_DIRS and self._skipped(Path(base) / d))]
            seen += len(names)
            if seen > MAX_WALK:
                return None
            found += [os.path.relpath(os.path.join(base, n), top) for n in names if self.file(os.path.join(base, n))]
        return found


def _run(cwd: Path, argv: list[str]) -> tuple[int, str] | None:
    try:
        p = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                           timeout=MAX_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        raise Refused("too long to check: narrow it to a folder") from None
    except (OSError, ValueError):
        return None
    return p.returncode, p.stdout


def _git(cwd: Path, *args: str) -> str | None:
    res = _run(cwd, ["git", *args])
    return res[1] if res and res[0] == 0 else None


# The Grep tool filters files its own way. Only filters that are certain to leave a file out are taken into
# account: `*.ts`, `src/**/*.{ts,md}`, and the types below, with every extension ripgrep gives them.
_SIMPLE_GLOB = re.compile(r"[^,{}!\[\]\\]*\*\.(\w+|\{\w+(?:,\w+)*\})")
_TYPES = {"ts": "ts tsx mts cts", "js": "js jsx mjs cjs vue", "py": "py pyi", "go": "go", "rust": "rs", "css": "css scss",
          "php": "php php3 php4 php5 php7 php8 pht phtml", "html": "htm html ejs"}


def glob_extensions(patterns: str) -> set[str] | None:
    """Extensions of the files these patterns can select (None: any file)."""
    found: set[str] = set()
    for p in patterns.split():
        if p.startswith("!"):  # only leaves files out
            continue
        m = _SIMPLE_GLOB.fullmatch(p)
        if not m:
            return None
        found |= set(m.group(1).strip("{}").lower().split(","))
    return found or None


def _search_error(w: Withheld, folders: list[str], only: list[set[str]]) -> str | None:
    """A search in folders that could print lines of a withheld file (used when the search itself cannot be run)."""
    for folder in folders:
        found = w.under(folder)
        if found is None:
            return "too many files below this folder: search in a narrower one"
        for f in found:
            if all(Path(f).suffix.lstrip(".").lower() in exts for exts in only):
                return f"this search could read {f!r}, withheld from reviewers; {HOW}"
    return None


# --------------------------------------------------------------------------- #
# What each command would print
# --------------------------------------------------------------------------- #
PATCH = frozenset("-p -u --patch -U --unified -W --function-context --word-diff --color-words --cc -c -m".split())
SUMMARY = frozenset("-s --no-patch --stat --numstat --shortstat --dirstat --compact-summary --summary --raw --name-only --name-status".split())
# left out of the listing of the files of a patch; -c, --cc and -m stay: they say how a merge is read
NOT_IN_LISTING = ((PATCH - {"-c", "--cc", "-m"}) | SUMMARY | frozenset(
    "-M --find-renames --no-renames --relative --no-relative --exit-code --quiet --diff-filter --graph --oneline --pretty --format "
    "--color --no-color --decorate --no-decorate --abbrev --abbrev-commit --no-abbrev-commit --full-index -z -a --text "
    "--left-right --source".split()))
NAMES = {"grep": ("-l", "-L", "-c", "-q", "--files-with-matches", "--files-without-match", "--count", "--quiet", "--silent"),
         "rg": ("-l", "-c", "-q", "--files", "--files-with-matches", "--files-without-match", "--count", "--count-matches", "--quiet"),
         "git grep": ("-l", "-L", "-c", "-q", "--files-with-matches", "--name-only", "--files-without-match", "--count", "--quiet")}
_JQ_READS = re.compile(r"(?<!\.)\b(env|ENV|import|include|modulemeta)\b|\.\.\s*env\b|\$\s*ENV")


def object_type(w: Withheld, name: str) -> str | None:
    """commit, tree or blob; None when it names no object. A tag counts as what it points at."""
    name = re.sub(r"\^[@!]$", "", name.removeprefix("^"))
    out = _git(w.cwd, "cat-file", "-t", name if ":" in name else name + "^{}")
    return out.strip() if out else None


def object_error(w: Withheld, arg: str, trees: bool = False) -> tuple[str | None, bool]:
    """(why this argument is refused, it is the content of one accepted file)."""
    kind = object_type(w, arg)
    if kind is None and ".." in arg:
        for part in filter(None, re.split(r"\.{2,3}", arg)):
            why, blob = object_error(w, part)
            if why or blob:
                return why or "write git show <commit>:<path> for the content of a file", False
        return None, False
    if kind == "tree" and not trees:
        return f"{arg!r} is a folder of a commit: write <commit> -- <folder>", False
    if kind != "blob":
        return None, False
    m = re.fullmatch(r"(?:[^:]+|:[0-3]|):([^:]+)", arg)
    if not m:
        return "a file is named by its identifier: write <commit>:<path>", False
    path = m.group(1)
    if path.startswith(("./", "../")):
        path = os.path.relpath(os.path.normpath(w.cwd / path), w.root)
    if w.name(os.path.normpath(path)):
        return f"{arg!r} is withheld from reviewers (secrets or data)", False
    return None, True


def patch_error(cmd: Command, w: Withheld) -> str | None:
    """git diff, log and show: every file of the patch, as git itself lists them."""
    sub = cmd.base[1]
    if sub == "diff":
        for x in (*cmd.args, *cmd.paths):  # two paths outside the repository: git compares them without being asked
            if why := w.outside_error(x):
                return why
    if any(re.search(r"%[-+ ]*G", v) for v in cmd.values("--format", "--pretty")):
        return "%G... starts the program that checks signatures"
    if sub == "show" and any(object_type(w, a) in ("blob", "tree") for a in cmd.args):
        if cmd.options or cmd.cut or any(object_type(w, a) not in ("blob", "tree") for a in cmd.args):
            return "write git show <commit>:<path> alone, without option nor commit"
        return next(filter(None, (object_error(w, a, trees=True)[0] for a in cmd.args)), None)
    commits = []
    for arg in cmd.args:
        why, blob = object_error(w, arg)
        if why:
            return why
        if blob:
            return "compare a file with: git diff <commit> <commit> -- <path>"
        commits.append(arg)
    if not cmd.has(*PATCH) and (sub == "log" or cmd.has(*SUMMARY)):
        return None
    extra = ["--no-color", "--name-only", "-z", "--no-renames", "--no-relative"] + ([] if sub == "diff" else ["--format="])
    if cmd.has("-S", "-G"):
        extra.append("--pickaxe-all")
    out = _git(w.cwd, *cmd.words(*extra, without=NOT_IN_LISTING, args=commits)[1:])
    if out is None:
        return "the files of this patch cannot be listed: check the commits and paths it names (git rev-parse --verify <name>)"
    for f in filter(None, (x.strip("\n") for x in out.split("\0"))):
        if unclear(f):
            return UNCLEAR
        if w.name(f):
            return f"this patch holds {f!r}, withheld from reviewers; add -- . ':(exclude){f}'"
    return None


UNCLEAR = "the names of the files it would print cannot be read with certainty: narrow it to a folder"


def unclear(name: str) -> bool:
    """A name with a control character (colour...) or a badly encoded one: not what the tests of names expect."""
    return any(ord(c) < 32 or 127 <= ord(c) < 160 or c == "\ufffd" for c in name)


def search_error(cmd: Command, w: Withheld, piped: bool) -> str | None:
    """grep, rg, git grep: the same search, limited to the names of the files, says what it would read."""
    given = cmd.has("-e", "--regexp") or (cmd.name == "rg" and cmd.has("--files"))
    places = cmd.args + cmd.paths
    if not given:
        if not places:
            return "no pattern"
        if cmd.first_wild:
            return "quote the pattern"
        places = places[1:]
    git = cmd.name == "git grep"
    commits = []
    if git:
        for x in cmd.args if given else cmd.args[1:]:
            if kind := object_type(w, x):
                if kind != "commit" or ":" in x:
                    return f"{x!r}: search in a commit with <commit> -- <folder>"
                commits.append(x)
    elif why := next(filter(None, (w.error(x) for x in places)), None):
        return why
    recursive = cmd.has("-r", "--recursive")
    if not git and (gone := next((x for x in places if x != "-" and not os.path.lexists(w.cwd / x)), None)):
        return f"no such file or folder: {gone[:80]!r}"
    if cmd.name == "grep" and not recursive and any((w.cwd / x).is_dir() for x in places):
        return "to search in a folder, add -r"
    if cmd.has(*NAMES[cmd.name]) or (cmd.name == "grep" and not recursive):
        return None
    if cmd.name == "rg" and (piped and not places or places and all((w.cwd / x).is_file() for x in places)):
        return None
    if git:
        res = _run(w.cwd, cmd.words("--no-color", "--name-only", "-z", "--full-name"))
    else:
        res = _run(w.cwd, cmd.words("--color=never", "-l", "--null"))
        if res is None:  # the shell of the agent may have it, not the guard
            if cmd.has("-u", "-.", "--hidden", "--unrestricted", *(o[0] for o in cmd.options if o[0].startswith("--no-ignore"))):
                return "ripgrep is not available to the guard: search without hidden or ignored files"
            return _search_error(w, places or ["."], [])
    if res is None or res[0] not in (0, 1):
        return "this search cannot be checked: check the pattern, the commits and the paths it names"
    for f in filter(None, res[1].split("\0")):
        if unclear(f) or (not git and not os.path.lexists(w.cwd / f)):
            return UNCLEAR
        for c in commits:
            f = f.removeprefix(f"{c}:")
        if w.name(f) if git else w.error(f):
            return f"this search would print lines of {f!r}, withheld from reviewers; {HOW}"
    return None


def content_error(cmd: Command, w: Withheld, piped: bool) -> str | None:
    if cmd.name in NAMES:
        return search_error(cmd, w, piped)
    if cmd.name in ("git diff", "git log", "git show"):
        return patch_error(cmd, w)
    if cmd.name == "git blame":
        for x in cmd.args + cmd.paths:
            if object_type(w, x) not in (None, "commit"):
                return f"{x!r}: write git blame <commit> -- <path>"
            if w.file(x):
                return w.error(x)
        return None
    if cmd.name.startswith("git "):
        return None  # names only
    if cmd.name in ("ls", "find"):  # names only, of the repository
        if cmd.name == "find" and (bad := [x for x in cmd.args if x.startswith(("(", ")", "!", ",")) and len(x) > 1]):
            return f"unexpected word {bad[0]!r}"
        return next(filter(None, (w.outside_error(x) for x in cmd.args + cmd.paths)), None)
    files = cmd.args + cmd.paths
    if cmd.name == "jq":
        if cmd.first_wild:
            return "quote the filter"
        if files and _JQ_READS.search(files[0]):
            return "this jq filter reads the environment or another file"
        files = files[1:]
    elif cmd.name.startswith("python3 "):
        if bad := next((o for o in cmd.options if o[1].startswith("-")), None):
            return f"the value of {bad[0]} looks like an option"
        files = cmd.values("--root", "--reports", "--impact")
        if any(not w._forms(x)[-1].is_relative_to(w.root / ".agent-reports") for x in cmd.values("--reports")):
            return "--reports must be .agent-reports or a folder below it"
    return next(filter(None, (w.error(x) for x in files if x != "-")), None)


# Parameters of the tools that say what is read, or that change nothing. Any other one is refused: it may send the call to
# another machine, that this guard does not see.
_PARAMETERS = {
    "shell": {"command", "description", "timeout", "run_in_background"},
    "read": {"file_path", "path", "notebook_path", "offset", "limit", "pages", "allow_large", "cell_id"},
    "search": {"pattern", "path", "glob", "include", "type", "output_mode", "-A", "-B", "-C", "context", "-i", "-n", "-o",
               "head_limit", "offset", "multiline"},
    "list": {"pattern", "path"}}


def parameter_error(tool: str, tool_input: dict) -> str | None:
    kind = "shell" if tool in SHELL_TOOLS else "read" if tool in READ_TOOLS else "search" if tool in SEARCH_TOOLS else "list"
    bad = next((k for k, v in tool_input.items() if k not in _PARAMETERS[kind] and v not in (None, "", False)), None)
    return f"parameter {str(bad)[:40]!r} of {tool} is not in the closed list" if bad is not None else None


def tool_error(tool: str, tool_input: dict, w: Withheld) -> str | None:
    if any(str(tool_input.get(k) or "").startswith("~") for k in ("file_path", "path", "notebook_path", "pattern") if tool not in SEARCH_TOOLS or k == "path"):
        return "home shortcut: write the path itself"
    if tool in LIST_TOOLS:  # names only, of the repository
        pattern, folder = str(tool_input.get("pattern") or ""), str(tool_input.get("path") or ".")
        if ".." in pattern.split("/"):
            return "'..' in a pattern: name the folder with path"
        fixed = re.split(r"[*?\[{]", pattern)[0].rpartition("/")
        return w.outside_error(folder) or w.outside_error(os.path.join(folder, fixed[0] + fixed[1]))
    if tool in READ_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path") or "")
        return w.error(path) if path else None
    path = str(tool_input.get("path") or ".")
    if why := w.error(path):
        return why
    if (w.cwd / path).is_file() or (tool_input.get("output_mode") in (None, "files_with_matches", "count") and tool == "Grep"):
        return None
    only = [glob_extensions(str(tool_input.get(k) or "")) for k in ("glob", "include")]
    only.append(set(_TYPES.get(str(tool_input.get("type")), "").split()))
    return _search_error(w, [path], [exts for exts in only if exts])


def check_command(command: str, profile: dict, cwd: Path | None = None, session: str = "") -> tuple[bool, str]:
    cwd = (cwd or Path.cwd()).resolve()
    try:
        segments = lex(command.strip())
        for words in segments:
            line = " ".join(w.text for w in words)
            if pat := next((p for p in profile.get("shell_deny", []) if fnmatch.fnmatchcase(line, p)), None):
                raise Refused(f"command denied by policy ({pat})")
        commands = [parse(words, profile, cwd) for words in segments]  # nothing is run before all are accepted
        withheld = Withheld(cwd, session)
        for n, cmd in enumerate(commands):
            if why := content_error(cmd, withheld, piped=n > 0):
                raise Refused(why)
    except Refused as why:
        return False, str(why)
    return True, "allowed"


def decide(event: dict, profile: dict) -> tuple[bool, str]:
    tool = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or Path.cwd())
    session = str(event.get("session_id") or "")
    if tool in WRITE_TOOLS:
        return False, f"tool {tool} is forbidden for review agents (read-only)"
    if tool in SHELL_TOOLS | READ_TOOLS | SEARCH_TOOLS | LIST_TOOLS and (why := parameter_error(tool, tool_input)):
        return False, why
    if tool in SHELL_TOOLS:
        return check_command(str(tool_input.get("command", "")), profile, cwd, session)
    if tool in {"WebFetch", "WebSearch", "webfetch", "websearch"} and profile.get("network") == "deny":
        return False, "network access is forbidden for review agents"
    if tool.startswith("mcp__"):
        return False, "connectors are forbidden for review agents (they may reach production)"
    if tool in READ_TOOLS | SEARCH_TOOLS | LIST_TOOLS:
        try:
            why = tool_error(tool, tool_input, Withheld(cwd.resolve(), session))
        except Refused as exc:
            why = str(exc)
        if why:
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
