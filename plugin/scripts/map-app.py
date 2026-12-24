#!/usr/bin/env python3
"""Map a whole application for an audit (read-only, deterministic, no LLM).

Reads every file tracked by git at the audited commit and writes:
- an inventory (pages, API endpoints, tables and RLS, environment variable
  names, external services, tests, CI) found by patterns;
- the reviewers required for this application (audit-policy.yaml#routing);
- for each reviewer, the files to read, split in lots small enough to be
  read in full;
- every file that is NOT handed to a reviewer, with the reason.

Nothing is skipped silently: a file is either in a lot, in `unassigned`
(beyond the cap of a focused reviewer, still covered by the exhaustive ones)
or in `excluded`.

With --out, each lot is also written to <out dir>/lots/<agent>--<n>.json: this
is the file handed to the reviewer of that lot.

  map-app.py --new-audit --out .agent-reports/audit/app-map.json [--live]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import mmap
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aplib  # noqa: E402

KINDS = ["code", "test", "config", "database", "infra", "prompt", "docs", "other"]

ASSET_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".svg", ".bmp", ".tiff",
             ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov",
             ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".jar", ".wasm", ".bin", ".exe", ".dll",
             ".so", ".dylib", ".pyc", ".class", ".psd", ".ai", ".sketch", ".fig", ".xlsx", ".docx", ".pptx"}
CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php", ".java", ".kt",
            ".cs", ".rs", ".swift", ".vue", ".svelte", ".astro", ".html", ".css", ".scss", ".sass",
            ".less", ".sh", ".bash", ".dart", ".ex", ".exs", ".scala", ".c", ".cc", ".cpp", ".h",
            ".graphql", ".gql", ".proto"}
DB_EXT = {".sql", ".psql", ".pgsql", ".plpgsql", ".prisma"}
DOC_EXT = {".md", ".mdx", ".txt", ".rst", ".adoc"}
CONFIG_EXT = {".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml"}
INFRA_GLOBS = ["**/Dockerfile", "**/Dockerfile.*", "**/*.dockerfile", "**/docker-compose*.yml",
               "**/docker-compose*.yaml", "**/compose*.yaml", "**/compose*.yml", "**/k8s/**",
               "**/kubernetes/**", "**/helm/**", "**/charts/**", ".github/workflows/**", ".gitlab-ci.yml",
               "**/*.tf", "**/*.tfvars", "**/*.hcl", "**/*.bicep", "Procfile", "scalingo.json", "app.json",
               "fly.toml", "vercel.json", "netlify.toml", "render.yaml", "supabase/config.toml",
               "infra/**", "infrastructure/**", "deploy/**", "deployment/**"]
DB_GLOBS = ["**/migrations/**", "**/migration/**", "**/schema.prisma", "supabase/seed.sql"]
# Instructions for a model stored in text files: read as source, not as documentation.
PROMPT_EXT = {".prompt", ".jinja2", ".j2"}
PROMPT_GLOBS = ["**/prompts/**", "**/prompt/**", "**/*prompt*"]
# Instructions for coding agents: a way to inject orders, so they are read too.
AGENT_FILES = ["**/AGENTS.md", "**/CLAUDE.md", "**/GEMINI.md", "**/SKILL.md", ".claude/**", ".cursor/**", ".codex/**",
               ".agents/**", ".opencode/**", ".github/agents/**", ".github/copilot-instructions.md", "**/.cursorrules"]
LOADED_BY_AGENTS = ["**/AGENTS.md", "**/CLAUDE.md", "**/CLAUDE.local.md", "**/GEMINI.md", "**/.mcp.json", "**/.claude/**",
                    "**/.cursor/**", "**/.cursorrules", "**/.codex/**", "**/.opencode/**", "**/opencode.json*",
                    "**/.agents/skills/**", ".github/copilot-instructions.md", ".github/agents/**"]
RX_FIXTURES = re.compile(r"(?i)(^|/)(__)?(fixtures?|mocks?|samples?|snapshots?|test[-_]?data)(__)?/")
TEXT_EXT = {".md", ".mdx", ".mdc", ".txt"}
DOC_GLOBS = ["docs/**", "**/docs/**", "LICENSE*", "CHANGELOG*", "**/CHANGELOG*"]

SERVICES = {
    "stripe": "Stripe (paiement)", "@stripe/stripe-js": "Stripe (paiement)", "@paddle/paddle-js": "Paddle (paiement)",
    "@lemonsqueezy/lemonsqueezy.js": "Lemon Squeezy (paiement)",
    "@supabase/supabase-js": "Supabase", "@supabase/ssr": "Supabase", "firebase": "Firebase",
    "firebase-admin": "Firebase", "next-auth": "Auth.js (authentification)", "@clerk/nextjs": "Clerk (authentification)",
    "@clerk/clerk-react": "Clerk (authentification)", "@auth0/auth0-react": "Auth0 (authentification)",
    "resend": "Resend (e-mail)", "@sendgrid/mail": "SendGrid (e-mail)", "nodemailer": "SMTP (e-mail)",
    "postmark": "Postmark (e-mail)", "twilio": "Twilio (SMS, téléphonie)",
    "@sentry/react": "Sentry (erreurs)", "@sentry/nextjs": "Sentry (erreurs)", "@sentry/node": "Sentry (erreurs)",
    "posthog-js": "PostHog (analyse d'usage)", "posthog-node": "PostHog (analyse d'usage)",
    "mixpanel-browser": "Mixpanel (analyse d'usage)", "@amplitude/analytics-browser": "Amplitude (analyse d'usage)",
    "@vercel/analytics": "Vercel Analytics", "openai": "OpenAI (IA)", "@anthropic-ai/sdk": "Anthropic (IA)",
    "@mistralai/mistralai": "Mistral (IA)", "@google/generative-ai": "Google Gemini (IA)", "ai": "Vercel AI SDK (IA)",
    "@aws-sdk/client-s3": "AWS S3 (stockage)", "aws-sdk": "AWS", "@upstash/redis": "Upstash Redis",
    "ioredis": "Redis", "redis": "Redis", "@elevenlabs/elevenlabs-js": "ElevenLabs (voix)",
    "algoliasearch": "Algolia (recherche)", "intercom-client": "Intercom (support)", "@hubspot/api-client": "HubSpot (CRM)",
    "pusher": "Pusher (temps réel)", "socket.io": "Socket.IO (temps réel)",
}

RX_ROUTE = re.compile(r"""\bpath\s*[=:]\s*\{?\s*["'`]([^"'`\s]{1,200})["'`]""")
RX_API = re.compile(r"""\b(?:app|router|server|api|route|fastify)\.(get|post|put|patch|delete|all)\(\s*["'`]([^"'`\s]{1,200})["'`]""", re.I)
RX_PY_API = re.compile(r"""@\w+\.(get|post|put|patch|delete|route)\(\s*["']([^"'\s]{1,200})["']""", re.I)
RX_NEXT_METHOD = re.compile(r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
_ID = r'(?:"(?:[^"]|"")+"|\w+)'
_NAME = rf"({_ID}(?:\s*\.\s*{_ID})?)"
RX_NAME = re.compile(_NAME)
RX_TABLE = re.compile(rf"(?i)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?{_NAME}")
RX_DROP_TABLE = re.compile(rf"(?i)\bdrop\s+table\s+(?:if\s+exists\s+)?({_NAME}(?:\s*,\s*{_NAME})*)")
RX_RENAME = re.compile(rf"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{_NAME}\s+rename\s+to\s+({_ID})")
RX_SCHEMA = re.compile(rf"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{_NAME}\s+set\s+schema\s+({_ID})")
RX_RLS = re.compile(rf"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{_NAME}\s(?:[^;]*?[\s,])??(enable|disable)\s+row\s+level\s+security")
RX_POLICY = re.compile(rf"(?i)\b(create|drop)\s+policy\s+(?:if\s+exists\s+)?({_ID})\s+on\s+{_NAME}")
RX_POLICY_RENAME = re.compile(rf"(?i)\balter\s+policy\s+({_ID})\s+on\s+{_NAME}\s+rename\s+to\s+({_ID})")
RX_SECDEF = re.compile(r"(?i)\bsecurity\s+definer\b")
RX_ENV = [re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]{2,})"),
          re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]{2,})"),
          re.compile(r"""\bDeno\.env\.get\(\s*["']([A-Z][A-Z0-9_]{2,})["']"""),
          re.compile(r"""\bos\.(?:environ(?:\.get)?|getenv)\s*[\[(]\s*["']([A-Z][A-Z0-9_]{2,})["']""")]
RX_IMPORT = re.compile(r"""(?:\bfrom\s+|\brequire\(\s*|\bimport\s*\(?\s*)['"]([^'"\s]{1,300})['"]""")
RX_PY_IMPORT = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_]\w*)", re.M)
RX_TEXT_NAME = re.compile(r"""["'`/]([\w. -]{1,120}\.(?:md|mdx|mdc|txt))["'`]""")
MANIFESTS = re.compile(r"(^|/)(package\.json|pyproject\.toml|requirements[\w.-]*\.txt)$")


def package_name(spec: str) -> str | None:
    """`@scope/pkg/sub`, `npm:pkg@2`, `https://esm.sh/pkg@1/x` -> package name."""
    spec = re.sub(r"^(npm:|jsr:|node:)", "", spec)
    if spec.startswith(("http://", "https://")):
        parts = spec.split("/", 3)
        spec = parts[3] if len(parts) > 3 else ""
        spec = re.sub(r"^v\d+/", "", spec)
    if not spec or spec.startswith((".", "/", "~", "#")):
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if parts[0].startswith("@") and len(parts) > 1 else parts[0]
    return re.sub(r"(?<=.)@[^/@]*$", "", name) or None


def imports_of(text: str) -> set[str]:
    names = {n for m in RX_IMPORT.finditer(text) if (n := package_name(m.group(1)))}
    return names | {m.group(1) for m in RX_PY_IMPORT.finditer(text)}


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #
def deployed(path: str) -> bool:
    """Route, endpoint or function served by its place in the tree, even in a folder named test/."""
    name = path.rsplit("/", 1)[-1]
    if re.search(r"\.(test|spec|stories)\.|_test\.", name):
        return False
    return (_file_api(path) is not None or _file_route(path) is not None
            or bool(re.match(r"supabase/functions/[^/_][^/]*/", path)))


def classify(path: str, ai_globs: list[str] | None = None) -> str:
    """Kind of a tracked file: one of KINDS, or 'asset'. ai_globs: paths of the review policy that mean "AI"."""
    p = Path(path)
    ext = p.suffix.lower()
    name = p.name.lower()
    if ext in ASSET_EXT:
        return "asset"
    if (aplib.is_test_path(path) or aplib.match_any(path, ["**/*.stories.*"])) and not deployed(path):
        return "test"
    if ext in DB_EXT or aplib.match_any(path, DB_GLOBS):
        return "database"
    if aplib.match_any(path, INFRA_GLOBS):
        return "infra"
    if name.startswith("requirements") and ext == ".txt":
        return "config"
    if ext not in CODE_EXT | CONFIG_EXT and (ext in PROMPT_EXT or aplib.match_any(path, PROMPT_GLOBS)):
        return "prompt"
    if aplib.match_any(path, AGENT_FILES):
        return "other"
    if ext in TEXT_EXT and not aplib.match_any(path, DOC_GLOBS) and aplib.match_any(path, ["**/agents/**", *(ai_globs or [])]):
        return "prompt"
    if ext in DOC_EXT:
        return "docs"
    if ext in CODE_EXT:  # before the documentation folders: code stays code wherever it is
        if re.search(r"\.config\.(m|c)?(j|t)s$", name) or name.startswith((".eslintrc", ".prettierrc")):
            return "config"
        return "code"
    if ext in CONFIG_EXT or name.startswith((".env", ".eslintrc", ".prettierrc", ".babelrc", ".npmrc", ".nvmrc")) \
            or name in ("makefile", ".gitignore", ".dockerignore", ".editorconfig"):
        return "config"
    return "docs" if aplib.match_any(path, DOC_GLOBS) else "other"


def read_text(path: Path) -> str | None:
    """File content, or None when it is not readable text."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8000]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")


MAX_SCANNED = 5_000_000
RX_CONFIG_VALUES = re.compile(r"(?i)\.(ya?ml|properties|ini|conf|cfg|toml|sh|env[\w.-]*)$|(^|/)([\w.-]*dockerfile[\w.-]*|\.?envrc?[\w.-]*)$")


def has_private_key(path: Path) -> bool:
    """In any file, even binary or too large to be given to a reviewer (mapped, not loaded)."""
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            at = data.find(b"PRIVATE KEY")
            while at >= 0:
                if aplib.PEM_BODY.search(data[max(0, at - 60):at + 4000].decode("latin-1")):
                    return True
                at = data.find(b"PRIVATE KEY", at + 1)
    except (OSError, ValueError):  # ValueError: empty file
        pass
    return False


class SecretPatterns:
    """The secret scan of the platform (security-policy.yaml), to know the files before a model reads them."""

    def __init__(self, policy: dict):
        # a header alone is code that handles keys: has_private_key() looks for the key itself
        more = policy.get("possible_secret_patterns", [])
        self.patterns = [re.compile(p["regex"]) for p in policy["secret_patterns"] if p["id"] != "private-key"]
        self.patterns += [re.compile(p["regex"]) for p in more if not p.get("config")]
        self.in_config = self.patterns + [re.compile(p["regex"]) for p in more if p.get("config")]
        self.allowed = policy.get("secret_scan_allowlist_paths", [])

    def lines(self, rel: str, text: str) -> list[int]:
        if aplib.match_any(rel, self.allowed):
            return []
        patterns = self.in_config if RX_CONFIG_VALUES.search(rel) else self.patterns
        return [n for n, line in enumerate(text.splitlines(), start=1) if any(p.search(line) for p in patterns)]


def list_files(root: Path) -> dict[str, str]:
    """Tracked path -> git mode (160000 = submodule)."""
    entries = (e.split("\t", 1) for e in aplib.git(root, "ls-files", "-s", "-z").split("\0") if e)
    return {path: meta.split(" ", 1)[0] for meta, path in sorted(entries, key=lambda e: e[1])}


_COMMENT = re.compile(r"^\s*(//|#|/\*|\*|<!--|--|;|\"\"\"|''\'|\{/\*)")
_SOURCE_KINDS = ("code", "test", "config", "database", "infra", "prompt")


def is_generated(text: str, markers: list[str]) -> bool:
    """A generator marker in a comment among the first lines (a string or a condition does not count)."""
    head = [ln for ln in text[:4000].splitlines() if ln.strip()][:5]
    return any(_COMMENT.match(ln) and any(m in ln for m in markers) for ln in head)


def scan(root: Path, policy: dict, ai_globs: list[str] | None = None,
         include_data: bool = False, secrets: SecretPatterns | None = None,
         accepted: dict | None = None, digests: dict | None = None) -> tuple[list[dict], list[dict]]:
    """(auditable files with their text, excluded files with the reason).

    An excluded file that is source code, configuration, SQL or
    infrastructure carries `unread_source`: nobody reads it, so the audit
    says so and is PARTIAL (a folder named build/ or a marker must not be a
    way to hide code). `withheld` marks what is not given to a model without
    the user's agreement: data files (include_data), and .env, key and
    credentials files (never). They are looked for first: a file of an
    excluded folder is not in a lot, but a reviewer could open it.
    `digests` receives the sha256 of each file as it was just before it was checked.
    `secret_lines`: lines where a secret may be written; the files that the
    user `accepted` (keys) are treated as the others, and marked True there.
    """
    exc = policy["exclude"]
    max_bytes = int(exc.get("max_file_bytes", 400_000))
    markers = exc.get("generated_markers", [])
    files, excluded = [], []
    docs: list[dict] = []

    unscanned: set[str] = set()

    def exclude(rel: str, reason: str, source: bool = False, withheld: bool = False) -> None:
        excluded.append({"path": rel, "reason": reason, **({"unread_source": True} if source else {}),
                         **({"withheld": True} if withheld else {})})

    for rel, mode in list_files(root).items():
        path = root / rel
        pat = aplib.match_any(rel, exc.get("paths", []))
        kind = classify(rel, ai_globs)
        source = kind in _SOURCE_KINDS and not aplib.match_any(rel, exc.get("derived_paths", []))
        if mode == "160000":
            exclude(rel, "git submodule: its code is in another repository", not pat)
            continue
        if path.is_symlink():
            exclude(rel, "symbolic link (its target is read if it is tracked)")
            continue
        if not path.is_file():
            exclude(rel, "deleted from the working tree", source and not pat)
            continue
        size = path.stat().st_size
        if aplib.is_secret_file(rel):
            exclude(rel, "environment, key or credentials file: only the secret scan reads it",
                    kind in ("code", "infra", "database") and not aplib.is_env_file(rel) and Path(rel).suffix.lower() != ".tfstate",
                    withheld=True)
            continue
        if not include_data and aplib.is_data(rel, size):
            exclude(rel, "data file, not given to a model without the user's agreement",
                    source and Path(rel).suffix.lower() in (".json", ".sql", ".xml", ".tfvars"), withheld=True)
            continue
        given = kind not in ("docs", "asset") and not aplib.match_any(rel, exc.get("derived_paths", []))  # to a reviewer
        if digests is not None and size <= MAX_SCANNED:
            digests[rel] = aplib.sha256_file(path)
        if has_private_key(path):
            exclude(rel, "holds a private key: only the secret scan reads it", given, withheld=True)
            continue
        text = None if size > MAX_SCANNED else read_text(path)
        if text is None or not secrets:  # repo-read.py does not open it: nobody looked for a secret
            unscanned.add(rel)
        lines = secrets.lines(rel, text) if text is not None and secrets else []
        if lines and accepted is not None and rel in accepted:
            accepted[rel] = True
        elif lines:
            exclude(rel, "possible secret, not given to a model without the user's agreement", given, withheld=True)
            excluded[-1]["secret_lines"] = lines[:20]
            continue
        if pat:
            exclude(rel, f"generated or vendored ({pat})", source)
            continue
        if kind == "asset":
            excluded.append({"path": rel, "reason": "asset (image, font, media or binary)"})
            continue
        if size > max_bytes:
            exclude(rel, f"too large to be read in full ({size} bytes > {max_bytes})", source)
            continue
        if text is None:
            exclude(rel, "binary content", source)
            continue
        if is_generated(text, markers):
            exclude(rel, "generated file (marker in its first lines)", source)
            continue
        entry = {"path": rel, "kind": kind, "bytes": size, "lines": text.count("\n") + 1, "text": text}
        (docs if kind == "docs" else files).append(entry)
    # a text file named by the code is loaded by it (instructions for a model, template)
    named = {m.group(1) for f in files if f["kind"] == "code" for m in RX_TEXT_NAME.finditer(f["text"])}
    for d in docs:
        if d["path"].rsplit("/", 1)[-1] in named:
            files.append({**d, "kind": "other"})
        else:
            exclude(d["path"], "documentation (inventoried, not reviewed as code)")
    for e in excluded:
        if e["path"] in unscanned:
            e["unscanned"] = True
        if e.get("withheld") and e["path"].rsplit("/", 1)[-1] in named:
            e["unread_source"] = True
    return sorted(files, key=lambda f: f["path"]), sorted(excluded, key=lambda e: e["path"])


# --------------------------------------------------------------------------- #
# Routing rules
# --------------------------------------------------------------------------- #
class Rule:
    """Compiled `files` / `signal` rule of the audit policy."""

    def __init__(self, rule: dict, kinds: list[str] | None = None):
        self.kinds = set(rule.get("kinds") or kinds or [])
        self.exts = [e.lower() for e in rule.get("extensions", [])]
        self.paths = list(rule.get("paths", [])) + list(rule.get("uncertain_paths", []))
        self.content = [re.compile(p, re.MULTILINE) for p in rule.get("content_patterns", [])]
        self.imports = set(rule.get("imports", []))
        self.always_kinds = set(rule.get("always_kinds", []))
        self.selective = bool(self.exts or self.paths or self.content or self.imports)

    def hits(self, f: dict) -> int:
        """Number of signals matched by a file (0 = not selected)."""
        if self.kinds and f["kind"] not in self.kinds:
            return 0
        if not self.selective or f["kind"] in self.always_kinds:
            return 1
        n = 0
        path = f["path"]
        if any(path.lower().endswith(e) for e in self.exts):
            n += 1
        if aplib.match_any(path, self.paths):
            n += 1
        n += sum(1 for rx in self.content if rx.search(f["text"]))
        if self.imports and self.imports & f["imports"]:
            n += 1
        return n


def dependency_names(files: list[dict]) -> set[str]:
    names: set[str] = set()
    for f in files:
        base = f["path"].rsplit("/", 1)[-1]
        if base == "package.json":
            try:
                pkg = json.loads(f["text"])
            except json.JSONDecodeError:
                continue
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                section = pkg.get(key) if isinstance(pkg, dict) else None
                names |= set(section) if isinstance(section, dict) else set()
        elif base.startswith("requirements") and base.endswith(".txt"):
            for line in f["text"].splitlines():
                m = re.match(r"\s*([A-Za-z0-9_.-]+)", line)
                if m and not line.lstrip().startswith("#"):
                    names.add(m.group(1).lower())
        elif base == "pyproject.toml":
            names |= {m.group(1).lower() for m in re.finditer(r"""^\s*["']?([A-Za-z0-9_.-]+)["']?\s*[=<>~!]""", f["text"], re.M)}
    return names


def build_lots(agent: str, selected: list[tuple[int, dict]], lots_policy: dict,
               max_lots: int | None) -> tuple[list[dict], list[str]]:
    """Pack files in lots; with a cap, the best-matching files come first."""
    max_bytes = int(lots_policy.get("max_bytes", 300_000))
    max_files = int(lots_policy.get("max_files", 80))
    if max_lots:
        ordered = [f for _, f in sorted(selected, key=lambda x: (-x[0], x[1]["path"]))]
    else:
        ordered = [f for _, f in sorted(selected, key=lambda x: x[1]["path"])]
    groups: list[list[dict]] = []
    cur: list[dict] = []
    size = 0
    for f in ordered:
        if cur and (size + f["bytes"] > max_bytes or len(cur) >= max_files):
            groups.append(cur)
            cur, size = [], 0
        cur.append(f)
        size += f["bytes"]
    if cur:
        groups.append(cur)
    kept = groups[:max_lots] if max_lots else groups
    dropped = [f["path"] for g in groups[len(kept):] for f in g]
    lots = [{"id": f"{agent}#{i}", "agent": agent, "index": i,
             "files": sorted(f["path"] for f in g), "bytes": sum(f["bytes"] for f in g)}
            for i, g in enumerate(kept, start=1)]
    return lots, sorted(dropped)


class UnknownAgent(ValueError):
    """A reviewer of the audit policy does not exist: never audit without it."""


def route(files: list[dict], policy: dict, review_policy: dict, known_agents: set[str],
          live: bool) -> dict:
    routing = policy["routing"]
    signals: dict[str, dict] = {}
    lots: list[dict] = []
    unassigned: dict[str, list[str]] = {}
    required: list[str] = []
    notes: list[str] = []

    def add(agent: str, cfg: dict, conditional: bool) -> None:
        if agent not in known_agents:
            raise UnknownAgent(agent)
        if cfg.get("from_review_policy"):
            base = review_policy["routing"].get("conditional", {}).get(agent)
            if base is None:
                raise UnknownAgent(f"{agent} (no routing rule in the review policy)")
            files_rule = Rule({**base, "always_kinds": cfg.get("always_kinds", [])}, cfg.get("kinds"))
            signal_rule = files_rule
        else:
            files_rule = Rule(cfg.get("files", {}))
            signal_rule = Rule(cfg["signal"]) if cfg.get("signal") else files_rule
        selected = [(n, f) for f in files if (n := files_rule.hits(f))]
        if conditional:
            evidence = [f["path"] for f in files if signal_rule.hits(f)]
            signals[agent] = {"required": bool(evidence), "files_matching": len(evidence),
                              "examples": evidence[:5]}
            if not evidence:
                return
        else:
            signals[agent] = {"required": True, "files_matching": len(selected), "examples": []}
        required.append(agent)
        agent_lots, dropped = build_lots(agent, selected, policy["lots"], cfg.get("max_lots"))
        if not agent_lots:  # required reviewer without any matching file: it still reports
            agent_lots = [{"id": f"{agent}#1", "agent": agent, "index": 1, "files": [], "bytes": 0}]
        lots.extend(agent_lots)
        if dropped:
            unassigned[agent] = dropped

    for agent, cfg in routing["always"].items():
        add(agent, cfg or {}, conditional=False)
    for agent, cfg in routing.get("conditional", {}).items():
        add(agent, cfg or {}, conditional=True)
    if live:
        for agent in routing.get("live", []):
            if agent not in known_agents:
                raise UnknownAgent(agent)
            signals[agent] = {"required": True, "files_matching": 0, "examples": []}
            required.append(agent)
            lots.append({"id": f"{agent}#1", "agent": agent, "index": 1, "files": [], "bytes": 0,
                         "evidence": True})
    return {"required_agents": required, "signals": signals, "lots": lots,
            "unassigned": unassigned, "notes": notes}


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #
def _ident(name: str) -> str:
    """Qualified name as PostgreSQL stores it: an unquoted identifier is folded to lower case."""
    parts = [p[1:-1].replace('""', '"') if p.startswith('"') else p.lower() for p in re.findall(_ID, name)]
    return ".".join(parts if len(parts) > 1 else ["public", *parts])


PAGES_ROUTERS = {"next", "nuxt", "astro", "gatsby"}  # frameworks where pages/ is the router


def _file_route(path: str) -> str | None:
    """Route of a file-based router (Next.js app/pages, SvelteKit, Astro)."""
    m = re.match(r"(?:.*/)?(?:src/)?app/(?:(.*)/)?page\.(?:tsx|jsx|ts|js|mdx)$", path)
    if m is not None:
        return "/" + re.sub(r"\([^)]*\)/?", "", m.group(1) or "").strip("/")
    m = re.match(r"(?:.*/)?(?:src/)?pages/(?!api/)(.+)\.(?:tsx|jsx|ts|js|mdx|astro|vue)$", path)
    if m is not None and not m.group(1).split("/")[-1].startswith("_"):
        return "/" + re.sub(r"(^|/)index$", "", m.group(1)).strip("/")
    m = re.match(r"(?:.*/)?src/routes/(.*?)/?\+page\.svelte$", path)
    if m is not None:
        return "/" + m.group(1).strip("/")
    return None


def _file_api(path: str) -> str | None:
    m = re.match(r"(?:.*/)?(?:src/)?app/(?:(.*)/)?route\.(?:ts|js)$", path)
    if m is not None:
        return "/" + (m.group(1) or "").strip("/")
    m = re.match(r"(?:.*/)?(?:src/)?pages/(api/.+)\.(?:ts|js)$", path)
    if m is not None:
        return "/" + re.sub(r"/index$", "", m.group(1))
    m = re.match(r"(?:.*/)?src/routes/(.*?)/?\+server\.(?:ts|js)$", path)
    if m is not None:
        return "/" + m.group(1).strip("/")
    return None


# Rollback part of a migration written in the same file (dbmate, goose, sql-migrate): not applied.
RX_DOWN = re.compile(r"^[ \t]*--[ \t]*(?:migrate:down|\+\w+[ \t]+down)\b.*?(?=^[ \t]*--[ \t]*(?:migrate:up|\+\w+[ \t]+up)\b|\Z)",
                     re.I | re.M | re.S)


def _bare(name: str) -> str:
    return _ident(name).partition(".")[2]


def sql_events(text: str) -> list[tuple[int, str, str, str]]:
    """(position, event, table, policy name or new full name of the table) of a SQL file, in the order of the statements."""
    text = RX_DOWN.sub(lambda m: " " * len(m.group(0)), text)
    text = aplib.blank_sql_comments(text, literals=True)
    ev = [(m.start(), "create", _ident(m.group(1)), "") for m in RX_TABLE.finditer(text)]
    ev += [(m.start(), "drop", _ident(t), "") for m in RX_DROP_TABLE.finditer(text) for t in RX_NAME.findall(m.group(1))]
    ev += [(m.start(), "rename", t := _ident(m.group(1)), f"{t.partition('.')[0]}.{_bare(m.group(2))}") for m in RX_RENAME.finditer(text)]
    ev += [(m.start(), "rename", t := _ident(m.group(1)), f"{_bare(m.group(2))}.{t.partition('.')[2]}") for m in RX_SCHEMA.finditer(text)]
    ev += [(m.start(), f"rls-{m.group(2).lower()}", _ident(m.group(1)), "") for m in RX_RLS.finditer(text)]
    ev += [(m.start(), f"policy-{m.group(1).lower()}", _ident(m.group(3)), _bare(m.group(2))) for m in RX_POLICY.finditer(text)]
    ev += [(m.start() + n, f"policy-{do}", _ident(m.group(2)), _bare(m.group(name)))
           for m in RX_POLICY_RENAME.finditer(text) for n, (do, name) in enumerate((("drop", 1), ("create", 3)))]
    return sorted(ev)


def inventory(files: list[dict], excluded: list[dict], deps: set[str]) -> dict:
    pages_router = bool(PAGES_ROUTERS & deps)
    routes: dict[str, str] = {}
    endpoints: set[tuple[str, str, str]] = set()
    created: dict[str, str] = {}
    rls: set[str] = set()
    policies: dict[str, set[str]] = {}
    secdef = 0
    env: dict[str, list[str]] = {}
    services: set[str] = {SERVICES[d] for d in deps if d in SERVICES}
    migrations = 0
    edge: set[str] = set()

    for f in files:
        path, text, kind = f["path"], f["text"], f["kind"]
        if kind in ("code", "config"):
            in_pages = bool(re.search(r"(^|/)pages/", path))
            fr = _file_route(path) if pages_router or not in_pages else None
            if fr is not None:
                routes.setdefault(fr or "/", path)
            fa = _file_api(path) if pages_router or not in_pages else None
            if fa is not None:
                methods = sorted(set(RX_NEXT_METHOD.findall(text))) or ["*"]
                for m in methods:
                    endpoints.add((m, fa, path))
            if path.endswith((".tsx", ".jsx", ".ts", ".js", ".vue", ".svelte")):
                for m in RX_ROUTE.finditer(text):
                    if m.group(1).startswith(("/", "*", ":")):
                        routes.setdefault(m.group(1), path)
            for m in RX_API.finditer(text):
                if m.group(2).startswith("/"):
                    endpoints.add((m.group(1).upper(), m.group(2), path))
            if path.endswith(".py"):
                for m in RX_PY_API.finditer(text):
                    endpoints.add((m.group(1).upper().replace("ROUTE", "*"), m.group(2), path))
            for name in f["imports"]:
                if name in SERVICES:
                    services.add(SERVICES[name])
        m = re.match(r"supabase/functions/([^/_][^/]*)/", path)
        if m:
            edge.add(m.group(1))
        if kind != "test" and (kind == "database" or path.endswith(".sql")):
            if "/migrations/" in path or "/migration/" in path:
                migrations += 1
            # files are sorted by path (the order of migrations): the last event wins
            for _, event, table, policy in [] if path.endswith((".down.sql", "/down.sql")) else sql_events(text):
                if event == "create":
                    created.setdefault(table, path)
                elif event == "drop":
                    created.pop(table, None)
                    policies.pop(table, None)
                    rls.discard(table)
                elif event == "rename":
                    new = policy
                    if table in created:
                        created[new] = created.pop(table)
                    if table in policies:
                        policies[new] = policies.pop(table)
                    if table in rls:
                        rls.remove(table)
                        rls.add(new)
                elif event == "rls-enable":
                    rls.add(table)
                elif event == "rls-disable":
                    rls.discard(table)
                elif event == "policy-create":
                    policies.setdefault(table, set()).add(policy)
                else:
                    policies.get(table, set()).discard(policy)
            secdef += len(RX_SECDEF.findall(aplib.blank_sql_comments(text)))
        if kind != "test":
            for rx in RX_ENV:
                for m in rx.finditer(text):
                    env.setdefault(m.group(1), [])
                    if path not in env[m.group(1)] and len(env[m.group(1)]) < 3:
                        env[m.group(1)].append(path)

    tables = sorted(created)
    code_files = [f for f in files if f["kind"] == "code"]
    test_files = [f for f in files if f["kind"] == "test"]
    all_paths = [f["path"] for f in files] + [e["path"] for e in excluded]
    return {
        "note": "found by patterns in the source code: indicative, not exhaustive",
        "pages": [{"route": r, "file": p} for r, p in sorted(routes.items())],
        "api_endpoints": [{"method": m, "path": p, "file": f} for m, p, f in sorted(endpoints)],
        "edge_functions": sorted(edge),
        "database": {
            "migrations": migrations,
            "tables": [{"name": t, "file": created[t], "rls_enabled": t in rls, "policies": len(policies.get(t, ()))}
                       for t in tables],
            "tables_without_rls": [t for t in tables if t not in rls],
            "tables_with_rls_without_policy": [t for t in tables if t in rls and not policies.get(t)],
            "security_definer_occurrences": secdef,
        },
        "environment_variables": [{"name": n, "files": env[n]} for n in sorted(env)],
        "external_services": sorted(services),
        "dependencies": len(deps),
        "tests": {
            "test_files": len(test_files),
            # no test at all, files left out of the reading included; Rust tests may live inside the source files
            "untested": bool(code_files) and not any(aplib.is_test_path(p) or p.endswith(".rs") for p in all_paths),
            "code_files": len(code_files),
            "test_lines": sum(f["lines"] for f in test_files),
            "code_lines": sum(f["lines"] for f in code_files),
            "e2e": any(aplib.match_any(p, ["e2e/**", "**/e2e/**", "**/cypress/**", "**/playwright.config.*"])
                       for p in all_paths),
        },
        "ci": sorted(p for p in all_paths if p.startswith(".github/workflows/") or p == ".gitlab-ci.yml"),
        "documentation": sorted(e["path"] for e in excluded if e["reason"].startswith("documentation"))[:200],
    }


# --------------------------------------------------------------------------- #
class NotFlagged(ValueError):
    """An agreement was given for a file that does not wait for one."""


def build(root: Path, live: bool = False, commit: str | None = None, include_data: bool = False,
          include_flagged: list[str] | None = None) -> dict:
    commit = aplib.commit_sha(root, commit or "HEAD")
    paths = aplib.audit_paths(root)
    policy = aplib.load_yaml(paths["audit_policy"])
    review_policy = aplib.load_review_policy(paths)
    known = {a["id"] for a in aplib.agents_for(aplib.load_yaml(paths["agents_registry"]), "audit")}
    ai = review_policy["routing"].get("conditional", {}).get("ai-llm-reviewer", {})
    secrets = SecretPatterns(aplib.load_yaml(aplib.PLATFORM_DIR / "policies/security-policy.yaml"))
    asked = dict.fromkeys(include_flagged or [], False)
    files, excluded = scan(root, policy, ai.get("paths", []) + ai.get("uncertain_paths", []), include_data,
                           secrets, asked, digests := {})
    if unknown := sorted(p for p, flagged in asked.items() if not flagged):
        raise NotFlagged(", ".join(unknown))
    accepted = [f["path"] for f in files if f["path"] in asked]  # the others are not in a lot: documentation, vendored...
    deps = dependency_names(files)
    for f in files:  # a dependency declared in a manifest counts as an import by that manifest
        f["imports"] = deps if MANIFESTS.search(f["path"]) else imports_of(f["text"])
    routed = route(files, policy, review_policy, known, live)
    dirty = [ln for ln in aplib.git(root, "status", "--porcelain", "--untracked-files=no").splitlines() if ln.strip()]
    if dirty:
        routed["notes"].append(f"{len(dirty)} tracked file(s) differ from the commit: the files read are those of "
                               "the working tree, not exactly those of the audited commit")
    stack = aplib.load_script("detect-stack").detect(root)
    stack.pop("root", None)
    by_kind = {k: {"files": 0, "lines": 0} for k in KINDS if k != "docs"}
    for f in files:
        by_kind[f["kind"]]["files"] += 1
        by_kind[f["kind"]]["lines"] += f["lines"]
    in_lots = {p for lot in routed["lots"] for p in lot["files"]}
    orphans = sorted(f["path"] for f in files if f["path"] not in in_lots)
    return {
        "schema": "app-map/1",
        "policy_version": int(policy.get("version", 1)),
        "commit_sha": commit,
        "live": bool(live),
        "data_included": bool(include_data),
        "flagged_included": accepted,
        # data files, given to the reviewers or not; then test data, always given
        "data_files": sorted([f["path"] for f in files if aplib.is_data(f["path"], f["bytes"])]
                             + [e["path"] for e in excluded if e["reason"].startswith("data file")]),
        "test_data": sorted(f for f in in_lots if RX_FIXTURES.search(f)
                            or aplib.is_test_path(f) and Path(f).suffix.lower() not in CODE_EXT - {".html"}),
        # files that a coding tool may load by itself as orders when it is started in this repository
        "agent_files": sorted(p for p in [f["path"] for f in files] + [e["path"] for e in excluded]
                              if aplib.match_any(p, LOADED_BY_AGENTS)),
        "summary": {
            "files_tracked": len(files) + len(excluded),
            "files_to_read": len(in_lots),
            "files_excluded": len(excluded),
            "lines_to_read": sum(f["lines"] for f in files if f["path"] in in_lots),
            "by_kind": by_kind,
        },
        "stack": stack,
        "inventory": inventory(files, excluded, deps),
        **routed,
        # auditable files that no reviewer receives (should stay empty: the
        # exhaustive reviewers take every code, config, database and infra file)
        "orphans": orphans,
        "excluded": excluded,
        # written apart (map-digests.json): repo-read.py refuses a file that changed since; none for a withheld file
        "digests": {k: v for k, v in digests.items() if k not in {e["path"] for e in excluded if e.get("withheld")}},
    }


# What one audit leaves and the next one must not read. The history stays.
STALE = ["reports", "live", "lots", "app-map.json", "duplicates.json", "envelope.json", "closed", "live-cleaned.json", "map-digests.json"]


def reset(directory: Path, root: Path) -> None:
    """Remove the inputs of the previous audit, without following a link of the repository."""
    full = aplib.check_output_path(directory, root)
    if ".agent-reports" not in full.parts:
        raise SystemExit(f"refused: {full} is not inside .agent-reports, nothing is deleted there")
    for path in sorted(full.iterdir()) if full.is_dir() else []:
        if path.is_symlink() and path.name in (*STALE, "history"):
            path.unlink()  # none is ever created here: it comes from the repository
        elif path.name in STALE:
            shutil.rmtree(path) if path.is_dir() else path.unlink()


def close(directory: Path, root: Path) -> None:
    """The audit is over: what it withheld no longer limits the next reviews (repo-read.py)."""
    aplib.write_output(directory / "closed", "audit over\n", root)


def write_lots(result: dict, directory: Path, root: Path) -> None:
    aplib.check_output_path(directory, root).mkdir(parents=True, exist_ok=True)
    for old in directory.glob("*--*.json"):
        old.unlink()
    for lot in result["lots"]:
        aplib.write_output(directory / f"{lot['agent']}--{lot['index']}.json",
                           aplib.dump_json({**lot, "commit_sha": result["commit_sha"]}), root)


def to_markdown(m: dict) -> str:
    inv, s = m["inventory"], m["summary"]
    out = ["# Cartographie de l'application", "",
           f"- Commit : `{m['commit_sha']}`",
           f"- Fichiers suivis : {s['files_tracked']} ; à lire : {s['files_to_read']} "
           f"({s['lines_to_read']} lignes) ; exclus : {s['files_excluded']}, dont "
           f"{sum(1 for e in m['excluded'] if e.get('unread_source'))} de code ou de configuration que personne ne lira",
           f"- Pages : {len(inv['pages'])} ; points d'API : {len(inv['api_endpoints'])} ; "
           f"Edge Functions : {len(inv['edge_functions'])}",
           f"- Tables : {len(inv['database']['tables'])} (sans RLS : {len(inv['database']['tables_without_rls'])}) ; "
           f"migrations : {inv['database']['migrations']}",
           f"- Services externes : {', '.join(inv['external_services']) or '—'}",
           f"- Tests : {inv['tests']['test_files']} fichier(s) pour {inv['tests']['code_files']} fichier(s) de code",
           "", "## Relecteurs et lots", "", "| Relecteur | Lots | Fichiers | Non attribués (plafond) |", "|---|---|---|---|"]
    for agent in m["required_agents"]:
        lots = [lot for lot in m["lots"] if lot["agent"] == agent]
        out.append(f"| `{agent}` | {len(lots)} | {sum(len(lot['files']) for lot in lots)} | "
                   f"{len(m['unassigned'].get(agent, []))} |")
    if m["agent_files"]:
        out += ["", f"## Consignes pour agents présentes dans le dépôt ({len(m['agent_files'])})", "",
                "Votre outil a pu les charger comme des ordres dès son démarrage dans ce dossier. Si ce dépôt n'est pas de "
                "confiance, arrêtez ici et relancez l'audit depuis un outil qui ne les charge pas :", ""]
        out += [f"- {json.dumps(f, ensure_ascii=False)}" for f in m["agent_files"][:20]]
        if len(m["agent_files"]) > 20:
            out.append(f"- … et {len(m['agent_files']) - 20} autres (`agent_files`)")
    fixtures = m["test_data"]
    if fixtures:
        out += ["", f"## Données de test qui seront lues ({len(fixtures)})", "",
                "À vérifier avant de lancer les relecteurs : elles ne doivent pas venir de vraies personnes.", ""]
        out += [f"- {json.dumps(f, ensure_ascii=False)}" for f in fixtures[:40]]
        if len(fixtures) > 40:
            out.append(f"- … et {len(fixtures) - 40} autres (`test_data`)")
    withheld = [e for e in m["excluded"] if e.get("withheld")]
    if withheld:
        out += ["", f"## Non attribués aux relecteurs ({len(withheld)})", "",
                "Fichiers de données (à transmettre avec `--include-data`, seulement si l'utilisateur l'accepte), fichiers "
                "`.env`, clés et identifiants (jamais), et fichiers où un secret est peut-être écrit (section suivante) :", ""]
        out += [f"- {json.dumps(e['path'], ensure_ascii=False)}" for e in withheld[:40]]
        if len(withheld) > 40:
            out.append(f"- … et {len(withheld) - 40} autres (`excluded`, champ `withheld`)")
    if flagged := [e for e in withheld if e.get("secret_lines")]:
        out += ["", f"## Secret possible ({len(flagged)})", "",
                "Le secret est à changer s'il est vrai. Ces fichiers ne sont lus par personne, sauf si l'utilisateur accepte que "
                "leur contenu parte au fournisseur du modèle (`--include-flagged <fichier>`, un par fichier accepté). "
                "Seules des formes connues sont repérées :", ""]
        out += [f"- {json.dumps(e['path'], ensure_ascii=False)}, ligne(s) {', '.join(map(str, e['secret_lines'][:5]))}" for e in flagged[:40]]
        if len(flagged) > 40:
            out.append(f"- … et {len(flagged) - 40} autres (`excluded`, champ `secret_lines`)")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=None, help="repository root (default: auto)")
    ap.add_argument("--live", action="store_true", help="also require the production reviewer (/audit live)")
    ap.add_argument("--commit", help="commit SHA to record (default: HEAD)")
    ap.add_argument("--out", type=Path, help="write JSON here instead of stdout")
    ap.add_argument("--new-audit", action="store_true",
                    help="with --out: first remove the reports, evidence and lots of the previous audit (its history stays)")
    ap.add_argument("--include-data", action="store_true",
                    help="the USER accepted, in the conversation, that the data files of the repository are read by the model")
    ap.add_argument("--include-flagged", action="append", default=[], metavar="PATH",
                    help="the USER accepted that this file, where a secret may be written, is read by the model (repeat for each file)")
    ap.add_argument("--close", type=Path, metavar="DIR", help="only mark the audit of this folder as over, if there is one")
    ap.add_argument("--markdown", action="store_true", help="print a summary instead of the JSON")
    args = ap.parse_args(argv)
    root = (args.root or Path.cwd()).resolve()
    try:
        root = Path(aplib.git(root, "rev-parse", "--show-toplevel").strip())
    except RuntimeError:
        print("map-app: not a git repository (the audit reads the files tracked by git)", file=sys.stderr)
        return 3
    if args.close:
        if (args.close / "app-map.json").is_file():
            close(args.close, root)
        return 0
    if args.new_audit and not args.out:
        ap.error("--new-audit needs --out")
    try:
        aplib.commit_sha(root, args.commit or "HEAD")
    except RuntimeError:
        print("map-app: the repository has no commit yet, or --commit names none", file=sys.stderr)
        return 3
    try:
        result = build(root, live=args.live, commit=args.commit, include_data=args.include_data, include_flagged=args.include_flagged)
    except UnknownAgent as exc:
        print(f"map-app: the audit policy names an unknown reviewer: {exc}", file=sys.stderr)
        return 3
    except NotFlagged as exc:
        print(f"map-app: --include-flagged names a file that is not waiting for an agreement: {exc}", file=sys.stderr)
        return 3
    result["started_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")  # identifies this audit
    digests = result.pop("digests")
    text = aplib.dump_json(result)
    if args.out:
        if args.new_audit:  # only now: a failure above keeps the previous audit
            reset(args.out.parent, root)
        aplib.write_output(args.out.with_name("map-digests.json"), aplib.dump_json(digests), root)
        aplib.write_output(args.out, text, root)
        (args.out.parent / "closed").unlink(missing_ok=True)
        write_lots(result, args.out.parent / "lots", root)
        sys.stderr.write(to_markdown(result))
    else:
        sys.stdout.write(to_markdown(result) if args.markdown else text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
