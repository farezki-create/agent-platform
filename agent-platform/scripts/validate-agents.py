#!/usr/bin/env python3
"""Validate the agent platform: registry, policies, skills, schemas,
generated files (drift) and read-only restrictions of review agents.

  validate-agents.py            # all checks, exit 1 on error
  validate-agents.py --no-drift # skip the generate/sync --check step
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

ID_RX = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# Options that must not enter the closed list of the read-only guard.
NEVER_ALLOWED = {"--output", "--ext-diff", "--textconv", "--no-index", "--open-files-in-pager", "--pre", "--hostname-bin", "--file",
                 "--from-file", "--files0-from", "--contents", "--compress-program", "--search-zip", "--rawfile", "--slurpfile",
                 "--out", "--markdown-out", "--changes-json", "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0",
                 "-fprintf", "-fls", "-O", "--null", "--null-data", "--follow", "--today"}
_CHOOSES_FILES = {"-S", "-G", "-C", "-L", "-R", "-a", "--text", "--relative", "--color", "-c", "--cc", "-m"}
NEVER_ALLOWED_FOR = {"sort": {"-o", "-T"}, "grep": {"-f", "-z", "-Z", "--color", "--colour", "-R", "--dereference-recursive", "-y"},
                     "git grep": {"-f", "-z", "--color"}, "ls": {"-L", "--dereference"},
                     "rg": {"-f", "-z", "-L", "--passthru", "-p", "--pretty", "-0", "--color", "-u", "-.", "--hidden", "--unrestricted", "--no-ignore"},
                     "jq": {"-f", "-L"}, "git status": {"-v"}, "tail": {"-f", "-F"},
                     "git diff": _CHOOSES_FILES | {"--diff-filter"},
                     "git log": _CHOOSES_FILES | {"-p", "-u", "--patch", "-U", "--unified", "-W", "--function-context", "--word-diff", "--color-words"},
                     "git show": _CHOOSES_FILES | {"--diff-filter", "--all", "--branches", "--tags", "--remotes"}}
MANDATORY = {"code-reviewer", "security-reviewer"}
MODES = {"review", "audit"}


class Report:
    def __init__(self):
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def err(self, msg):
        self.errors.append(msg)

    def warn(self, msg):
        self.warnings.append(msg)


def check_registry(root: Path, r: Report) -> dict:
    paths = aplib.platform_paths(root)
    reg = aplib.load_yaml(paths["agents_registry"])
    perms = aplib.load_yaml(paths["permissions_policy"])
    skills_reg = aplib.load_yaml(paths["skills_registry"])
    all_skills = {s for ss in skills_reg["categories"].values() for s in ss}
    ids = [a.get("id") for a in reg["agents"]]
    if len(ids) != len(set(ids)):
        r.err("duplicate agent ids in agents.yaml")
    for a in reg["agents"]:
        aid = a.get("id", "?")
        for key in ("id", "tier", "role", "permission_profile", "model_profile", "finding_prefix",
                    "description", "skills", "instructions"):
            if key not in a:
                r.err(f"agent {aid}: missing key '{key}'")
        if not ID_RX.match(aid):
            r.err(f"agent {aid}: invalid id")
        if a.get("tier") not in (4, 5):
            r.err(f"agent {aid}: tier must be 4 or 5")
        if not re.match(r"^[A-Z]{2,6}$", a.get("finding_prefix", "")):
            r.err(f"agent {aid}: finding_prefix must be 2-6 capital letters")
        if not (root / "agent-platform" / "registry" / a.get("instructions", "")).exists():
            r.err(f"agent {aid}: instructions file not found")
        if a.get("permission_profile") not in perms["profiles"]:
            r.err(f"agent {aid}: unknown permission profile")
        if a.get("model_profile") not in reg["model_profiles"]:
            r.err(f"agent {aid}: unknown model profile")
        for s in a.get("skills", []):
            if s not in all_skills or not (paths["skills_dir"] / s / "SKILL.md").exists():
                r.err(f"agent {aid}: skill '{s}' not found in skills.yaml or .agents/skills")
        for d in a.get("delegates_to", []):
            if d not in ids:
                r.err(f"agent {aid}: delegates to unknown agent '{d}'")
        if len(a.get("description", "")) > 1024:
            r.err(f"agent {aid}: description longer than 1024 characters")
        modes = a.get("modes", ["review"])
        if not isinstance(modes, list) or not modes or not set(modes) <= MODES:
            r.err(f"agent {aid}: modes must be a non-empty subset of {sorted(MODES)}")
    for cmd in reg.get("commands", []):
        if cmd.get("agent") and cmd["agent"] not in ids:
            r.err(f"command {cmd['id']}: unknown agent {cmd['agent']}")
    return reg


def check_policies(root: Path, reg: dict, r: Report) -> None:
    paths = aplib.platform_paths(root)
    pol = aplib.load_yaml(paths["review_policy"])
    ids = {a["id"] for a in aplib.agents_for(reg, "review")}
    always = set(pol["routing"]["always"])
    if not MANDATORY <= always:
        r.err(f"review-policy: routing.always must contain {sorted(MANDATORY)} (security review is mandatory)")
    for a in always | set(pol["routing"].get("conditional", {})):
        if a not in ids:
            r.err(f"review-policy: unknown agent '{a}' (or agent without mode 'review')")
    for agent, rule in pol["routing"].get("conditional", {}).items():
        for rx in rule.get("content_patterns", []):
            try:
                re.compile(rx)
            except re.error as exc:
                r.err(f"review-policy: invalid regex for {agent}: {rx} ({exc})")
    gate = pol["quality_gate"]
    if not {"CRITICAL", "HIGH"} <= set(gate.get("blocking_severities", [])):
        r.err("review-policy: CRITICAL and HIGH must stay in blocking_severities")
    if set(gate.get("precedence", [])) != {"PASS", "FAIL", "INCOMPLETE"} or gate["precedence"][-1] != "PASS":
        r.err("review-policy: precedence must list FAIL/INCOMPLETE before PASS")
    sec = aplib.load_yaml(paths["security_policy"])
    for p in sec.get("secret_patterns", []):
        try:
            re.compile(p["regex"])
        except re.error as exc:
            r.err(f"security-policy: invalid regex {p['id']} ({exc})")
    perms = aplib.load_yaml(paths["permissions_policy"])
    rev = perms["profiles"]["reviewer"]
    if rev.get("file_writes") != "deny":
        r.err("permissions-policy: reviewer profile must deny file writes")
    for needed in ("git push*", "git commit*", "terraform apply*", "terraform destroy*"):
        if needed not in rev.get("shell_deny", []):
            r.err(f"permissions-policy: reviewer shell_deny must contain '{needed}'")
    # the closed list of the guard and the patterns of the other harnesses name the same commands
    options = rev.get("shell_options") or {}
    allowed = {c.rstrip("*").strip() for c in rev.get("shell_allow", [])}
    if set(options) != allowed:
        r.err(f"permissions-policy: shell_options and shell_allow differ: {sorted(set(options) ^ allowed)}")
    for command, spec in options.items():
        listed = {o.split("=")[0].rstrip("?") for o in str((spec or {}).get("options", "")).split()}
        if bad := listed & (NEVER_ALLOWED | NEVER_ALLOWED_FOR.get(command, set())):
            r.err(f"permissions-policy: {command}: {sorted(bad)} writes a file, runs a program or reads an unnamed file")


def check_audit_policy(root: Path, reg: dict, r: Report) -> None:
    """Routing, scores and, above all, read-only live operations of /audit."""
    pol = aplib.load_yaml(root / "agent-platform" / "policies" / "audit-policy.yaml")
    ids = {a["id"] for a in aplib.agents_for(reg, "audit")}
    routing = pol["routing"]
    always, conditional = routing["always"], routing.get("conditional", {})
    routed = set(always) | set(conditional) | set(routing.get("live", []))
    if not MANDATORY <= set(always):
        r.err(f"audit-policy: routing.always must contain {sorted(MANDATORY)}")
    for a in sorted(routed - ids):
        r.err(f"audit-policy: unknown agent '{a}' (or agent without mode 'audit')")
    for a in sorted(ids - routed):
        r.err(f"audit-policy: agent '{a}' has mode 'audit' but is never routed")
    exhaustive: set[str] = set()
    for agent, cfg in {**always, **conditional}.items():
        for rule in (cfg.get("files") or {}, cfg.get("signal") or {}):
            for rx in rule.get("content_patterns", []):
                try:
                    re.compile(rx)
                except re.error as exc:
                    r.err(f"audit-policy: invalid regex for {agent}: {rx} ({exc})")
        files = cfg.get("files") or {}
        if agent in always and not cfg.get("max_lots") and set(files) == {"kinds"}:
            exhaustive |= set(files["kinds"])
    missing = {"code", "test", "config", "database", "infra", "prompt", "other"} - exhaustive
    if missing:
        r.err(f"audit-policy: files of kind {sorted(missing)} have no exhaustive reviewer: they could be left unread")

    schema = aplib.load_json(aplib.platform_paths(root)["review_schema"])
    categories = set(schema["$defs"]["finding"]["properties"]["category"]["enum"])
    seen: dict[str, str] = {}
    for domain, cfg in pol["domains"].items():
        if cfg.get("lead") not in ids:
            r.err(f"audit-policy: domain {domain}: unknown lead '{cfg.get('lead')}'")
        for c in cfg["categories"]:
            if c in seen:
                r.err(f"audit-policy: category '{c}' is in both {seen[c]} and {domain}")
            seen[c] = domain
    if set(seen) != categories:
        r.err(f"audit-policy: domains must cover exactly the finding categories (difference: {sorted(set(seen) ^ categories)})")
    if set(pol["scoring"]["penalties"]) != set(aplib.SEVERITIES):
        r.err("audit-policy: scoring.penalties must list every severity")

    op_ids: set[str] = set()
    for source, cfg in pol["live"]["sources"].items():
        for op in cfg.get("operations", []) + cfg.get("sql", []):
            if not ID_RX.match(op["id"]) or op["id"] in op_ids or op["id"] in ("target", "skipped"):
                r.err(f"audit-policy: live operation id '{op['id']}' is invalid, reserved or used twice")
            op_ids.add(op["id"])
        for q in cfg.get("sql", []):
            for e in aplib.readonly_sql_errors(q["sql"], pol["live"]):
                r.err(f"audit-policy: live query {q['id']} ({source}): {e}")
            for tpl in q.get("findings") or ([q["finding"]] if "finding" in q else []):
                if tpl["severity"] not in aplib.SEVERITIES or tpl["category"] not in categories:
                    r.err(f"audit-policy: live query {q['id']}: invalid finding severity or category")


def check_skills(root: Path, r: Report) -> None:
    paths = aplib.platform_paths(root)
    sreg = aplib.load_yaml(paths["skills_registry"])
    listed = {s: c for c, ss in sreg["categories"].items() for s in ss}
    for skill, cat in sorted(listed.items()):
        f = paths["skills_dir"] / skill / "SKILL.md"
        if not f.exists():
            r.err(f"skill {skill}: {f.relative_to(root)} missing")
            continue
        fm, body = aplib.split_frontmatter(f.read_text(encoding="utf-8"))
        if not fm:
            r.err(f"skill {skill}: missing or invalid YAML front matter")
            continue
        if fm.get("name") != skill:
            r.err(f"skill {skill}: front matter name '{fm.get('name')}' must equal the directory name")
        if not ID_RX.match(skill) or len(skill) > 64:
            r.err(f"skill {skill}: name must be lowercase-hyphenated, max 64 chars")
        desc = fm.get("description") or ""
        if not desc or len(desc) > 1024:
            r.err(f"skill {skill}: description required, max 1024 chars")
        if cat != "workflow":
            for section in sreg["required_sections"]:
                if f"## {section}" not in body:
                    r.err(f"skill {skill}: missing section '## {section}'")
    if paths["skills_dir"].exists():
        for d in sorted(paths["skills_dir"].iterdir()):
            if d.is_dir() and d.name not in listed:
                r.warn(f"skill {d.name} is not in skills.yaml (kept as-is, not mirrored)")


def check_schemas(root: Path, r: Report) -> None:
    paths = aplib.platform_paths(root)
    for key in ("review_schema", "gate_schema", "audit_schema"):
        try:
            schema = aplib.load_json(paths[key])
        except json.JSONDecodeError as exc:
            r.err(f"{paths[key].name}: invalid JSON ({exc})")
            continue
        bad = aplib.unsupported_keywords(schema)
        if bad:
            r.err(f"{paths[key].name}: keywords unsupported by the built-in validator: {bad}")


def check_readonly(root: Path, reg: dict, r: Report) -> None:
    """The generated definitions of review agents must not allow writes."""
    for a in reg["agents"]:
        aid = a["id"]
        f = root / ".cursor" / "agents" / f"{aid}.md"
        if f.exists():
            fm, _ = aplib.split_frontmatter(f.read_text(encoding="utf-8"))
            if not fm or fm.get("readonly") is not True:
                r.err(f"{f.relative_to(root)}: review agent must be readonly: true")
        f = root / ".claude" / "agents" / f"{aid}.md"
        if f.exists():
            fm, _ = aplib.split_frontmatter(f.read_text(encoding="utf-8"))
            tools = str((fm or {}).get("tools", ""))
            dis = str((fm or {}).get("disallowedTools", ""))
            if any(t in tools.split(", ") for t in ("Write", "Edit", "MultiEdit", "NotebookEdit")) or "Write" not in dis:
                r.err(f"{f.relative_to(root)}: review agent must not have write tools")
            if "guard-readonly.py" not in json.dumps(fm.get("hooks", {})):
                r.err(f"{f.relative_to(root)}: PreToolUse guard hook missing")
        f = root / ".github" / "agents" / f"{aid}.agent.md"
        if f.exists():
            fm, _ = aplib.split_frontmatter(f.read_text(encoding="utf-8"))
            if "edit" in [t.lower() for t in (fm or {}).get("tools", [])]:
                r.err(f"{f.relative_to(root)}: review agent must not have the edit tool")
        f = root / ".opencode" / "agents" / f"{aid}.md"
        if f.exists():
            fm, _ = aplib.split_frontmatter(f.read_text(encoding="utf-8"))
            perms = (fm or {}).get("permissions", [])
            if not perms or perms[0] != {"action": "*", "resource": "*", "effect": "deny"} \
                    or {"action": "edit", "resource": "*", "effect": "deny"} not in perms:
                r.err(f"{f.relative_to(root)}: permissions must start with deny-all and deny edit")
        f = root / ".codex" / "agents" / f"{aid}.toml"
        if f.exists():
            import tomllib
            data = tomllib.loads(f.read_text(encoding="utf-8"))
            if "sandbox_mode" in data and data["sandbox_mode"] != "read-only":
                r.err(f"{f.relative_to(root)}: sandbox_mode must be read-only")
            for k in ("name", "description", "developer_instructions"):
                if k not in data:
                    r.err(f"{f.relative_to(root)}: missing required key {k}")


def check_drift(root: Path, r: Report) -> None:
    scripts = ["generate-agents.py", "sync-skills.py"]
    if (root / "plugin" / ".claude-plugin" / "plugin.json").exists():
        scripts.append("build-plugin.py")  # source repository of the Claude Code plugin
    for script in scripts:
        p = subprocess.run([sys.executable, str(aplib.SCRIPTS_DIR / script), "--root", str(root), "--check"],
                           capture_output=True, text=True)
        if p.returncode != 0:
            r.err(f"{script} --check: generated files are out of date or customised:\n"
                  + "\n".join("    " + ln for ln in p.stdout.splitlines() if "unchanged" not in ln))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--no-drift", action="store_true")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    r = Report()
    reg = check_registry(root, r)
    check_policies(root, reg, r)
    check_audit_policy(root, reg, r)
    check_skills(root, r)
    check_schemas(root, r)
    check_readonly(root, reg, r)
    if not args.no_drift:
        check_drift(root, r)
    for w in r.warnings:
        print(f"WARN  {w}")
    for e in r.errors:
        print(f"ERROR {e}")
    print(f"validate-agents: {len(r.errors)} error(s), {len(r.warnings)} warning(s)")
    return 1 if r.errors else 0


if __name__ == "__main__":
    sys.exit(main())
