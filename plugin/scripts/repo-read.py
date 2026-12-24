#!/usr/bin/env python3
"""The only way a review agent reads the repository (read-only, no network).

  repo-read.py files  [PATH...] [--glob '*.ts']            names of the files
  repo-read.py read   PATH... [--lines 10-80] [--commit C]  numbered lines
  repo-read.py search PATTERN [PATH...] [--glob '*.ts'] [-i] [--fixed] [--context 2] [--names | --count]
  repo-read.py diff   BASE HEAD [PATH...] [--names]         changes made by HEAD since it left BASE
  repo-read.py show   COMMIT [PATH...] [--names]            message and changes of a commit
  repo-read.py log    [COMMIT] [--path PATH] [--max 30] [--names]
  repo-read.py commit [REF] [--base REF]                    full identifier, and common ancestor

PATTERN is a Python regular expression, tested line by line; write it between
single quotes. Several patterns: --regexp='A' --regexp='B' (also when it starts
with `-`). Paths start at the root of the repository. A long answer stops with the option that gives what follows
(--skip N).

The script opens the files itself, so nothing has to be guessed about what a
shell or another tool would read:
- a file is read only if git knows it (tracked, or new and not ignored), or if
  it is in .agent-reports or among the documents of the platform; never through
  a symbolic link;
- .env, key, credentials and data files (csv, dump, seed, large JSON...) are named,
  never opened, in any commit; a data file is read only during an audit, if the
  user agreed (/audit asks);
- during an audit, only the files that its map has checked are read, as they
  were then, and other versions of the files are not;
- values that look like a secret are replaced by <masked>, before the search:
  known forms only, a secret written in another way is shown.
Exit code: 0 answer, 1 nothing found, 3 refused (the reason is written).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

MAX_CHARS = 24_000      # the coding tools cut an answer at about 30,000 characters
MAX_LINE = 4_000        # a longer line is written in several parts
MAX_SHOWN = 500         # line of a search, a message...
MAX_BYTES = 5_000_000
MAX_SECONDS = 50
MASK = "<masked>"
DATA = "data file: it may hold real data, and is read only in an audit where the user agreed"
REPORTS = ".agent-reports"
AUDIT = f"{REPORTS}/audit"
DOCUMENTS = ("schemas", "policies", "registry", "skills")  # of the platform
_GIT_PRIVATE = re.compile(r"(^|/)\.git(/|$)", re.I)
_REF = re.compile(r"[A-Za-z0-9_][\w./@~^{}+-]*", re.A)
# the name of the setting stays, its value goes
_ASSIGNED = {"generic-credential-assignment", "quoted-value", "unquoted-password", "unquoted-secret",
             "password-in-address", "connection-string-with-password"}
_NAME = re.compile(r"[^:=]*(?:=>|[:=])\s*[\"'`]?")


class Refused(Exception):
    """What was asked is not given; the message says why."""


class TooLong(BaseException):
    """Time limit: never taken for the refusal of one file."""


def key(path: str) -> str:
    """The same file on a disk that ignores case or the encoding of accents."""
    return unicodedata.normalize("NFC", path).casefold()


def clean(text: str) -> str:
    """No control character: a file must not write on the terminal, nor hide a line."""
    return "".join(c if c == "\t" or c.isprintable() or c == " " else "\ufffd" for c in text)


class Masks:
    def __init__(self) -> None:
        policy = aplib.load_yaml(aplib.PLATFORM_DIR / "policies" / "security-policy.yaml")
        more = policy.get("possible_secret_patterns", [])
        rules = [(p["id"], re.compile(p["regex"]), bool(p.get("config"))) for p in [*policy["secret_patterns"], *more]
                 if p["id"] != "private-key"]
        self.code = [r[:2] for r in rules if not r[2]]
        self.config = [r[:2] for r in rules]
        self.is_config = aplib.load_script("map-app").RX_CONFIG_VALUES

    def apply(self, path: str, text: str) -> str:
        """`text` without the values that look like a secret; the lines keep their numbers."""
        if "PRIVATE KEY" in text:
            text = aplib.PEM.sub(lambda m: MASK + "\n" * m.group(0).count("\n") if len(m.group(0)) > 120 else m.group(0), text)
        rules = self.config if self.is_config.search(path) else self.code
        lines = text.split("\n")
        for n, line in enumerate(lines):
            for name, rx in rules:
                if len(line) > 5 and rx.search(line):
                    line = lines[n] = rx.sub(lambda m, name=name: self._kept(name, m.group(0)) + MASK, line)
        return "\n".join(lines)

    @staticmethod
    def _kept(name: str, found: str) -> str:
        m = _NAME.match(found) if name in _ASSIGNED else None
        return m.group(0) if m else ""


class Repo:
    def __init__(self, cwd: Path):
        # GIT_*: another repository, a program to start...; no download of a missing object; paths are not patterns
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
                    "GIT_LITERAL_PATHSPECS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
                    "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C.UTF-8"}
        self.root = cwd
        top = self.git("rev-parse", "--show-toplevel", check=False).strip()
        if not top:
            raise Refused("not in a git repository")
        self.root = Path(top).resolve()
        home = next((p for p in (cwd, *cwd.parents) if os.path.lexists(p / ".git")), None)
        if self.root != home:  # core.worktree
            raise Refused(f"the configuration of git names another folder than {home}")
        self._masks: Masks | None = None
        self._known: dict[str, str] | None = None
        self._load_audit()

    def git_bytes(self, *args: str, check: bool = True) -> bytes:
        # nothing that starts a program named by a configuration: monitor of files, signature, conversion
        p = subprocess.run(["git", *args], cwd=self.root, env=aplib.git_env(self.root, self.env), stdin=subprocess.DEVNULL, capture_output=True, check=False)
        if p.returncode and check:
            raise Refused(f"git {args[0]}: {clean(p.stderr.decode(errors='replace').strip())[-200:]}")
        return b"" if p.returncode else p.stdout

    def git(self, *args: str, check: bool = True) -> str:
        return self.git_bytes(*args, check=check).decode("utf-8", errors="replace")

    # ---------------- what may be read -------------------------------------
    def _load_audit(self) -> None:
        self.audit = False
        self.checked: set[str] = set()
        self.withheld: set[str] = set()
        self.digests: dict[str, str] = {}
        folder = self.root / AUDIT
        if not os.path.lexists(folder / "app-map.json"):
            return
        try:
            m = json.loads((folder / "app-map.json").read_text(encoding="utf-8"))
            if (folder / "closed").is_file():  # this audit is over (audit-report.py, map-app.py --close)
                return
            self.withheld = {key(e["path"]) for e in m["excluded"] if e.get("withheld")}
            self.checked = {key(e["path"]) for e in m["excluded"] if not e.get("withheld") and not e.get("unscanned")}
            self.checked |= {key(f) for lot in m["lots"] for f in lot["files"]}
            self.digests = {key(k): v for k, v in json.loads((folder / "map-digests.json").read_text(encoding="utf-8")).items()}
            stale = m["commit_sha"] != self.git("rev-parse", "HEAD", check=False).strip()
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            raise Refused(f"{AUDIT}/app-map.json cannot be read: the main agent runs map-app.py again") from None
        self.audit = True
        if stale:
            self.checked = set()

    def known(self) -> dict[str, str]:
        """Files of the working tree that git knows: path -> mode ("" for a new file)."""
        if self._known is None:
            staged = (e.split("\t", 1) for e in self.git("ls-files", "-s", "-z").split("\0") if e)
            self._known = {path: meta.split(" ", 1)[0] for meta, path in staged}
            new = self.git("ls-files", "-o", "--exclude-standard", "-z").split("\0")
            self._known.update({p: "" for p in new if p and p not in self._known and not p.endswith("/")})
        return self._known

    @staticmethod
    def secret_name(path: str) -> bool:
        return aplib.is_secret_file(path) or bool(_GIT_PRIVATE.search(path))

    def data_name(self, path: str, size: int) -> None:
        """Outside an audit nobody asked the user whether data may go to the provider of the model."""
        if not self.audit and aplib.is_data(path, size):
            raise Refused(DATA)

    def refusal(self, path: str) -> str | None:
        """Why this file of the working tree is not opened."""
        if self.secret_name(path) or key(path) in self.withheld:
            return "withheld from reviewers (secrets or data)"
        if key(path).startswith(REPORTS + "/"):
            return self._report_refusal(path)
        if path not in self.known():
            return "git does not know this file (ignored, or no such file): it is not read"
        if self.audit and key(path) not in self.checked:
            return ("the audit map does not list this file as checked for secrets, or the repository has another commit since: "
                    "it is not read")
        if why := self._link(path):
            return why
        try:
            self.data_name(path, (self.root / path).stat().st_size)
        except Refused as why:
            return str(why)
        except OSError:
            return "cannot be read"
        return None

    def _link(self, path: str) -> str | None:
        full = self.root / path
        try:
            if full.resolve() != full:
                return "symbolic link: read the file it names, if it is in the repository"
        except (OSError, RuntimeError):
            return "cannot be resolved"
        return None

    def _report_refusal(self, path: str) -> str | None:
        if why := self._link(path):
            return why
        if key(path).startswith(f"{AUDIT}/live/"):  # production evidence: raw until live-evidence.py --validate
            try:  # digests of what it wrote: a file added or changed since is raw
                cleaned = json.loads((self.root / AUDIT / "live-cleaned.json").read_text(encoding="utf-8"))
                known = cleaned[path.rsplit("/", 1)[-1]] == aplib.sha256_file(self.root / path)
            except (OSError, ValueError, KeyError, TypeError):
                known = False
            if not known:
                return "production evidence that live-evidence.py --validate has not cleaned yet"
        return None

    def place(self, path: str) -> str:
        """`path` from the root of the repository, "" for the root itself."""
        full = Path(path) if os.path.isabs(path) else self.root / path
        full = Path(os.path.normpath(full))
        if not full.is_relative_to(self.root):
            raise Refused(f"{clean(path)[:120]!r} is outside the repository under review")
        rel = full.relative_to(self.root).as_posix()
        return "" if rel == "." else rel

    def select(self, paths: list[str], globs: list[str]) -> list[str]:
        """Names of the files below these paths, readable or not."""
        places = [self.place(p) for p in paths] or [""]
        names = set()
        for place in places:
            if key(place) == REPORTS or key(place).startswith(REPORTS + "/"):
                if why := self._link(place):  # its names are not those of the repository
                    raise Refused(f"{clean(place)[:120]}: {why}")
                for base, dirs, files in os.walk(self.root / place):
                    dirs.sort()
                    names |= {(Path(base) / f).relative_to(self.root).as_posix() for f in files}
                if (self.root / place).is_file():
                    names.add(place)
            else:
                found = {f for f in self.known() if not place or f == place or f.startswith(place + "/")}
                if place and not found:
                    raise Refused(f"no file that git knows at {clean(place)[:120]!r}")
                names |= found
        return sorted(f for f in names if matches(f, globs))

    # ---------------- contents ---------------------------------------------
    def mask(self, path: str, text: str) -> str:
        if self._masks is None:
            self._masks = Masks()
        return self._masks.apply(path, text)

    @staticmethod
    def decode(data: bytes) -> str:
        if len(data) > MAX_BYTES:
            raise Refused(f"too large ({len(data)} bytes)")
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return data.decode("utf-16", errors="replace").replace("\r\n", "\n")
        if b"\0" in data[:8000]:
            raise Refused("binary content")
        return data.decode("utf-8", errors="replace").replace("\r\n", "\n")

    def raw(self, path: str) -> str:
        if why := self.refusal(path):
            raise Refused(why)
        try:
            if (self.root / path).stat().st_size > MAX_BYTES:
                raise Refused("too large")
            data = (self.root / path).read_bytes()
            if self.audit and not key(path).startswith(REPORTS + "/") and hashlib.sha256(data).hexdigest() != self.digests.get(key(path)):
                raise Refused("changed since the map of the audit checked it: it is not read")
            return self.decode(data)
        except OSError as exc:
            raise Refused(f"cannot be read ({exc.strerror})") from None

    def commit(self, ref: str) -> str:
        if not _REF.fullmatch(ref) or ".." in ref or "{/" in ref:  # {/text} searches the messages, not masked
            raise Refused(f"{clean(ref)[:80]!r} is not the name of one commit")
        sha = self.git("rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}", check=False).strip()
        if not sha:
            raise Refused(f"no commit named {ref!r}")
        return sha

    def no_history(self) -> None:
        if self.audit:
            raise Refused("an audit is in progress: nobody looked for secrets in other versions of the files; "
                          "read the file itself, or add --names")

    def blob(self, sha: str, path: str) -> str:
        if self.secret_name(path):
            raise Refused("withheld from reviewers (secrets or data)")
        size = int(self.git("cat-file", "-s", sha))
        self.data_name(path, size)
        if size > MAX_BYTES:
            raise Refused("too large")
        return self.mask(path, self.decode(self.git_bytes("cat-file", "blob", sha)))


def matches(path: str, globs: list[str]) -> bool:
    return not globs or bool(aplib.match_any(path, [g if "/" in g else f"**/{g}" for g in globs]))


# --------------------------------------------------------------------------- #
# Actions: each one gives its lines, the caller stops when the answer is full
# --------------------------------------------------------------------------- #
def lines_of(text: str) -> list[str]:
    lines = text.split("\n")
    return lines[:-1] if lines[-1] == "" else lines


def files(repo: Repo, args):
    for f in repo.select(args.paths, args.glob):
        why = repo.refusal(f)
        yield clean(f) + (f"   [not readable: {why}]" if why else "")


def document(path: str, root: Path) -> str | None:
    """A document of the platform (schema, skill...) when it is a plugin; else it is a file of the repository."""
    home = aplib.PLATFORM_DIR.resolve()
    if home.is_relative_to(root):
        return None
    full = Path(os.path.normpath(path))
    if not full.is_absolute() or not full.is_relative_to(home) or full.relative_to(home).parts[:1] not in [(d,) for d in DOCUMENTS]:
        return None
    if full.resolve() != full or not full.is_file() or aplib.is_secret_file(full.name):
        return None
    return full.read_text(encoding="utf-8", errors="replace")


def read(repo: Repo, args):
    first, last = 1, None
    if args.lines:
        m = re.fullmatch(r"(\d+)(?:-(\d*))?", args.lines, re.A)
        if not m:
            raise Refused("write --lines 10-80, --lines 10- or --lines 10")
        first = max(1, int(m.group(1)))
        last = first if m.group(2) is None else int(m.group(2)) if m.group(2) else None
    for given in args.paths:
        try:
            if args.commit:
                repo.no_history()
                path = repo.place(given)
                entry = repo.git("ls-tree", "-z", repo.commit(args.commit), "--", path).split("\0")[0].split("\t")[0].split()
                if len(entry) != 3 or entry[1] != "blob" or entry[0] == "120000":
                    raise Refused("no such file in this commit")
                text = repo.blob(entry[2], path)
            else:
                text, path = document(given, repo.root), given
                if text is None:
                    path = repo.place(given)
                    text = repo.raw(path)
                text = repo.mask(path, text)
        except Refused as why:
            raise Refused(f"{clean(given)[:200]}: {why}") from None
        lines = lines_of(text)
        if len(args.paths) > 1:
            yield f"=== {clean(given)}"
        if args.lines and first > len(lines):
            yield f"[the file has {len(lines)} line(s)]"
        for n, line in enumerate(lines[first - 1:last], start=first):
            line = clean(line)
            for at in range(0, max(1, len(line)), MAX_LINE):  # the whole line, in parts
                yield f"{n}{'+' if at else ''}\t{line[at:at + MAX_LINE]}"


def search(repo: Repo, args):
    first = [args.pattern] if args.pattern is not None else []
    patterns, paths = (args.regexp, first + args.paths) if args.regexp else (first, args.paths)
    if not patterns:
        raise Refused("no pattern")
    try:
        rx = re.compile("|".join(re.escape(p) if args.fixed else f"(?:{p})" for p in patterns),
                        re.IGNORECASE if args.ignore_case else 0)
    except re.error as exc:
        raise Refused(f"pattern: {exc}") from None
    skipped = 0
    for f in repo.select(paths, args.glob):
        try:
            lines = lines_of(repo.mask(f, repo.raw(f)))  # the pattern never sees a masked value: neither result nor duration tells it
        except Refused:
            skipped += 1
            continue
        hits = [n for n, line in enumerate(lines) if rx.search(line)]
        if not hits:
            continue
        if args.names:
            yield clean(f)
        elif args.count:
            yield f"{clean(f)}: {len(hits)}"
        else:
            around = sorted({k for n in hits for k in range(max(0, n - args.context), min(len(lines), n + args.context + 1))})
            found, before = set(hits), None
            for n in around:
                if args.context and before is not None and n != before + 1:
                    yield "--"
                m = rx.search(lines[n])
                start = max(0, m.start() - 100) if m and len(lines[n]) > MAX_SHOWN else 0
                cut = clean(lines[n][start:start + MAX_SHOWN])
                yield f"{clean(f)}{':' if n in found else '-'}{n + 1}: {'...' if start else ''}{cut}{'...' if start + MAX_SHOWN < len(lines[n]) else ''}"
                before = n
    if skipped:
        yield f"[{skipped} file(s) not searched: withheld, binary or too large; `files` says which are withheld]"


def changes(repo: Repo, old: str | None, new: str) -> list[tuple[str, str, str, str, str, str, str]]:
    """(status, old mode, new mode, old blob, new blob, old path, new path)"""
    if old is None:  # first commit
        rows = [e.split("\t", 1) for e in repo.git("ls-tree", "-r", "-z", new).split("\0") if e]
        return [("A", "000000", m.split()[0], "", m.split()[2], p, p) for m, p in rows]
    out = repo.git("diff-tree", "-r", "-M", "-z", "--raw", "--no-abbrev", "--no-ext-diff", old, new).split("\0")
    rows, at = [], 0
    while at < len(out) and out[at].startswith(":"):
        m1, m2, b1, b2, status = out[at][1:].split(" ")
        two = status[0] in "RC"
        rows.append((status[0], m1, m2, b1, b2, out[at + 1], out[at + 2] if two else out[at + 1]))
        at += 3 if two else 2
    return rows


def unified(repo: Repo, before: str, after: str) -> list[str]:
    """The changed blocks, computed on masked texts, in a folder without any configuration of the repository."""
    try:
        with tempfile.TemporaryDirectory(prefix="repo-read-") as tmp:
            folder = os.path.realpath(tmp)
            for name, text in (("a", before), ("b", after)):
                Path(folder, name).write_text(text, encoding="utf-8", newline="\n")
            p = subprocess.run(["git", "diff", "--no-index", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--", "a", "b"],
                               cwd=folder, env={**repo.env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                                                "GIT_CEILING_DIRECTORIES": str(Path(folder).parent)},
                               stdin=subprocess.DEVNULL, capture_output=True, check=False)
        if p.returncode in (0, 1):
            out = p.stdout.decode("utf-8", errors="replace").split("\n")
            return out[next((n for n, line in enumerate(out) if line.startswith("@@")), len(out)):-1]
    except OSError:  # a sandbox without any folder to write in
        pass
    return list(difflib.unified_diff(before.split("\n"), after.split("\n"), lineterm=""))[2:]


def patch(repo: Repo, row):
    status, m1, m2, b1, b2, p1, p2 = row
    yield f"=== {status} {clean(p1)}" + (f" -> {clean(p2)}" if p1 != p2 else "")
    if {"160000", "120000"} & {m1, m2}:
        yield "[submodule or symbolic link: not shown]"
        return
    try:
        if repo.secret_name(p1) or repo.secret_name(p2):
            raise Refused("withheld from reviewers (secrets or data)")
        before = "" if status == "A" else repo.blob(b1, p1)
        after = "" if status == "D" else repo.blob(b2, p2)
    except Refused as why:
        yield f"[not shown: {why}]"
        return
    if status in "AD":
        for n, line in enumerate(lines_of(after or before), start=1):
            yield f"{n:>6} {'+' if status == 'A' else '-'}{clean(line)}"
        return
    if b1 == b2:
        yield "[same content]"
        return
    body = unified(repo, before, after)
    if not body:
        yield "[only masked values or line ends differ]"
    yield from map(clean, body)


def compare(repo: Repo, old: str | None, new: str, paths: list[str], names: bool):
    places = [repo.place(p) for p in paths]
    rows = [r for r in changes(repo, old, new)
            if not places or any(not p or q == p or q.startswith(p + "/") for p in places for q in r[5:7])]
    if names:
        for r in rows:
            yield f"{r[0]} {clean(r[5])}" + (f" -> {clean(r[6])}" if r[5] != r[6] else "")
        return
    repo.no_history()
    yield f"[{len(rows)} file(s) changed]"
    for r in rows:
        yield from patch(repo, r)


def diff(repo: Repo, args):
    old, new = repo.commit(args.base), repo.commit(args.head)
    # like a pull request: without what the base branch received since
    yield from compare(repo, repo.git("merge-base", old, new, check=False).strip() or old, new, args.paths, args.names)


def show(repo: Repo, args):
    sha = repo.commit(args.commit)
    parents, _, rest = repo.git("show", "-s", "--no-color", "--date=short", "--format=%P%x00commit %H%nauthor %an%ndate %ad%n%n%B", sha).partition("\0")
    for line in lines_of(repo.mask("message", rest)):  # with a mark: a message cannot imitate the lines of this tool
        yield f"    | {clean(line)}"
    first = parents.split()[:1]
    if len(parents.split()) > 1:
        yield "[merge: compared with its first parent]"
    yield from compare(repo, first[0] if first else None, sha, args.paths, args.names)


def log(repo: Repo, args):
    more = ["--name-status"] if args.names else []
    more += ["--", *(repo.place(p) or "." for p in args.path)] if args.path else []
    out = repo.git("log", "--no-color", "--no-ext-diff", "--date=short", f"--max-count={max(1, args.max)}",
                   "--format=%h %ad %an: %s", repo.commit(args.commit), *more)
    for line in lines_of(repo.mask("message", out)):
        yield clean(line)[:MAX_SHOWN]


def commit(repo: Repo, args):
    sha = repo.commit(args.ref)
    yield sha
    if args.base:
        yield "common ancestor: " + (repo.git("merge-base", sha, repo.commit(args.base), check=False).strip() or "none")
    changed = [x for x in repo.git("status", "--porcelain", "-z", "--ignore-submodules=all", "--no-renames").split("\0") if x]
    yield f"working tree: {len(changed)} file(s) changed and not committed"
    for x in changed[:50]:
        yield "  " + clean(x)


ACTIONS = {f.__name__: f for f in (files, read, search, diff, show, log, commit)}


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="action", required=True)

    def action(name: str, text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=text, allow_abbrev=False)
        p.add_argument("--skip", type=int, default=0, metavar="N", help="continue after the first N lines of the answer")
        return p

    p = action("files", "names of the files")
    p.add_argument("paths", nargs="*", metavar="PATH")
    p.add_argument("--glob", action="append", default=[])
    p = action("read", "numbered lines of files")
    p.add_argument("paths", nargs="+", metavar="PATH")
    p.add_argument("--lines")
    p.add_argument("--commit", help="read the file as it was in this commit")
    p = action("search", "lines that match a regular expression")
    p.add_argument("pattern", nargs="?")
    p.add_argument("paths", nargs="*", metavar="PATH")
    p.add_argument("-e", "--regexp", action="append", default=[], metavar="PATTERN")
    p.add_argument("--glob", action="append", default=[])
    p.add_argument("-i", "--ignore-case", action="store_true")
    p.add_argument("--fixed", action="store_true", help="the pattern is a plain text")
    p.add_argument("--context", type=int, default=0, metavar="N")
    p.add_argument("--names", action="store_true")
    p.add_argument("--count", action="store_true")
    p = action("diff", "changes made by HEAD since it left BASE")
    p.add_argument("base")
    p.add_argument("head")
    p.add_argument("paths", nargs="*", metavar="PATH")
    p.add_argument("--names", action="store_true")
    p = action("show", "message and changes of a commit")
    p.add_argument("commit")
    p.add_argument("paths", nargs="*", metavar="PATH")
    p.add_argument("--names", action="store_true")
    p = action("log", "list of commits")
    p.add_argument("commit", nargs="?", default="HEAD")
    p.add_argument("--path", action="append", default=[])
    p.add_argument("--max", type=int, default=30)
    p.add_argument("--names", action="store_true")
    p = action("commit", "full identifier of a commit")
    p.add_argument("ref", nargs="?", default="HEAD")
    p.add_argument("--base", metavar="REF", help="also give the common ancestor with this commit")
    ap.actions = sub.choices
    return ap


def arguments(argv: list[str]) -> argparse.Namespace:
    """Paths and options in any order (argparse alone refuses `search x -i src`)."""
    ap = parser()
    if argv and argv[0] in ap.actions:
        return ap.actions[argv[0]].parse_intermixed_args(argv[1:], argparse.Namespace(action=argv[0]))
    return ap.parse_args(argv)


def too_long(*_):
    raise TooLong


def main(argv=None) -> int:
    args = arguments(sys.argv[1:] if argv is None else argv)
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, too_long)
        signal.alarm(MAX_SECONDS)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    size = seen = 0
    try:
        for line in ACTIONS[args.action](Repo(Path.cwd().resolve()), args):
            seen += 1
            if seen <= args.skip:
                continue
            if size and size + len(line) > MAX_CHARS:
                print(f"[more: same command with --skip {seen - 1}]")
                break
            size += len(line) + 1
            print(line)
    except Refused as why:
        print(f"repo-read: refused: {why}", file=sys.stderr)
        return 3
    except TooLong:
        print("repo-read: refused: too long; name a folder, a filter (--glob) or a simpler pattern", file=sys.stderr)
        return 3
    except BrokenPipeError:  # the reader has enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
    if not seen:
        print("[nothing found]")
    return 0 if seen else 1


if __name__ == "__main__":
    sys.exit(main())
