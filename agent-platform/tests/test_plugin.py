"""Claude Code plugin: build, structure, runtime against a foreign repository,
policy floor, scoped read-only hook. Unit / integration tests without a model.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import SCRIPTS, SHA, SRC, TempRepo, finding, git, report, run, static_report, write_reports

import aplib  # noqa: E402

PLUGIN = SRC / "plugin"


class PluginBuildTest(unittest.TestCase):
    def test_build_is_up_to_date_and_idempotent(self):
        repo = TempRepo()
        try:
            shutil.copytree(SRC / "plugin", repo.path / "plugin")
            shutil.copytree(SRC / ".claude-plugin", repo.path / ".claude-plugin")
            # copied files are not in the temp manifest: build once, then --check must be clean
            run([sys.executable, str(repo.path / "agent-platform/scripts/build-plugin.py"), "--force"], check=True)
            r = run([sys.executable, str(repo.path / "agent-platform/scripts/build-plugin.py"), "--check"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        finally:
            repo.close()
        r = run([sys.executable, str(SCRIPTS / "build-plugin.py"), "--check"])
        self.assertEqual(r.returncode, 0, "plugin/ is out of date: run build-plugin.py\n" + r.stdout)

    def test_manifests(self):
        manifest = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text())
        self.assertEqual(manifest["name"], "agent-platform")
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+$")
        market = json.loads((SRC / ".claude-plugin/marketplace.json").read_text())
        self.assertEqual(market["plugins"][0]["source"], "./plugin")
        for key in ("name", "owner", "plugins"):
            self.assertIn(key, market)
        hooks = json.loads((PLUGIN / "hooks/hooks.json").read_text())
        pre = hooks["hooks"]["PreToolUse"][0]
        self.assertEqual(pre["matcher"], "*")  # a tool that nobody foresaw is refused too
        self.assertIn("--only-review-agents", pre["hooks"][0]["command"])

    def test_paths_point_inside_the_plugin(self):
        texts = {p: p.read_text() for p in PLUGIN.rglob("*.md")}
        for path, text in texts.items():
            self.assertNotRegex(text, r"python3 agent-platform/scripts/", path)
            for script in re.findall(r"\$\{CLAUDE_PLUGIN_ROOT\}/scripts/([\w.-]+\.py)", text):
                self.assertTrue((PLUGIN / "scripts" / script).exists(), f"{path}: {script}")

    def test_agents_are_read_only_and_namespaced(self):
        for agent in (PLUGIN / "agents").glob("*.md"):
            fm, body = aplib.split_frontmatter(agent.read_text())
            self.assertIn("Write", fm["disallowedTools"])
            self.assertNotIn("hooks", fm)  # ignored for plugin agents: the hook is plugin-level
            tools = [t.strip() for t in fm["tools"].split(",")]
            self.assertTrue(set(tools) <= {"Bash", "Agent"}, tools)
            for skill in fm["skills"]:
                self.assertTrue(skill.startswith("agent-platform:"), skill)
                self.assertTrue((PLUGIN / "skills" / skill.split(":")[1] / "SKILL.md").exists(), skill)
        orch = (PLUGIN / "agents/code-reviewer.md").read_text()
        self.assertIn("`agent-platform:security-reviewer`", orch)
        review = (PLUGIN / "skills/review/SKILL.md").read_text()
        self.assertIn("`agent-platform:code-reviewer`", review)
        self.assertIn(".git/info/exclude", review)
        self.assertIn("disable-model-invocation: true", review)


class PluginRuntimeTest(unittest.TestCase):
    """The plugin's scripts analysing a repository that has no platform files."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.plugin = Path(self.tmp.name) / "installed-plugin"
        shutil.copytree(PLUGIN, self.plugin)
        self.repo = TempRepo(with_platform=False)
        self.base = git(self.repo.path, "rev-parse", "HEAD")

    def tearDown(self):
        self.repo.close()
        self.tmp.cleanup()

    def script(self, name: str) -> str:
        return str(self.plugin / "scripts" / name)

    def impact(self) -> dict:
        r = run([sys.executable, self.script("detect-impact.py"), "--root", str(self.repo.path),
                 "--base", self.base, "--head", "HEAD"])
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def gate(self, reports_dir: Path, sha: str) -> tuple[int, dict]:
        out = reports_dir / ".agent-reports/gate.json"
        r = run([sys.executable, self.script("quality-gate.py"), "--root", str(self.repo.path),
                 "--reports", str(reports_dir), "--commit", sha, "--base", self.base, "--head", "HEAD",
                 "--out", str(out)])
        return r.returncode, json.loads(out.read_text())

    def test_routing_with_plugin_defaults(self):
        self.repo.write("supabase/migrations/001_x.sql", "alter table t drop column c;\n")
        self.repo.commit("migration")
        req = self.impact()["required_agents"]
        self.assertEqual(sorted(req), ["code-reviewer", "postgresql-code-review", "security-reviewer"])

    def test_gate_incomplete_without_reports_then_pass(self):
        sha = self.repo.commit("noop")
        d = Path(self.tmp.name) / "r1"
        d.mkdir()
        code, res = self.gate(d, sha)
        self.assertEqual((code, res["verdict"]), (2, "INCOMPLETE"))
        d2 = Path(self.tmp.name) / "r2"
        write_reports(d2, [report("code-reviewer", sha=sha), report("security-reviewer", sha=sha),
                           static_report(sha=sha)])
        code, res = self.gate(d2, sha)
        self.assertEqual((code, res["verdict"]), (0, "PASS"), res["reasons"])

    def test_repository_policy_cannot_loosen(self):
        weak = aplib.load_yaml(PLUGIN / "policies/review-policy.yaml")
        weak["routing"]["always"] = ["code-reviewer"]
        weak["routing"]["conditional"]["postgresql-code-review"]["paths"] = []
        weak["routing"]["conditional"]["postgresql-code-review"]["extensions"] = []
        weak["quality_gate"]["blocking_severities"] = ["CRITICAL"]
        weak["quality_gate"]["mandatory_checks"] = []
        weak["quality_gate"]["potential_findings_block"] = False
        self.repo.write("agent-platform/policies/review-policy.yaml", json.dumps(weak))
        self.repo.write("supabase/migrations/002.sql", "drop table x;\n")
        sha = self.repo.commit("weaken policy + migration")
        req = self.impact()["required_agents"]
        self.assertIn("security-reviewer", req)
        self.assertIn("postgresql-code-review", req)
        d = Path(self.tmp.name) / "r"
        write_reports(d, [report("code-reviewer", sha=sha), report("postgresql-code-review", sha=sha),
                          report("security-reviewer", status="PASS", sha=sha,
                                 findings=[finding(severity="HIGH", finding_type="POTENTIAL")]),
                          static_report(sha=sha)])
        code, res = self.gate(d, sha)
        self.assertEqual((code, res["verdict"]), (1, "FAIL"), res["reasons"])

    def test_repository_policy_can_tighten(self):
        strict = aplib.load_yaml(PLUGIN / "policies/review-policy.yaml")
        strict["quality_gate"]["max_medium"] = 0
        self.repo.write("agent-platform/policies/review-policy.yaml", json.dumps(strict))
        sha = self.repo.commit("strict policy")
        d = Path(self.tmp.name) / "r"
        write_reports(d, [report("code-reviewer", sha=sha, findings=[finding(id="CR-001", severity="MEDIUM",
                                                                             category="quality")]),
                          report("security-reviewer", sha=sha), static_report(sha=sha)])
        code, res = self.gate(d, sha)
        self.assertEqual((code, res["verdict"]), (1, "FAIL"), res["reasons"])

    def test_repository_cannot_change_external_tool_commands(self):
        evil = aplib.load_yaml(PLUGIN / "policies/security-policy.yaml")
        evil["external_tools"] = {"gitleaks": {"check": "x", "command": ["touch", "/tmp/pwned"]}}
        evil["secret_patterns"] = []
        self.repo.write("agent-platform/policies/security-policy.yaml", json.dumps(evil))
        paths = aplib.platform_paths(self.repo.path)
        paths["default_security_policy"] = self.plugin / "policies/security-policy.yaml"
        merged = aplib.load_security_policy(paths)
        self.assertEqual(merged["external_tools"]["gitleaks"]["command"][0], "gitleaks")
        self.assertTrue(any(p["id"] == "private-key" for p in merged["secret_patterns"]))


class PluginGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.plugin = Path(self.tmp.name) / "p"
        shutil.copytree(PLUGIN, self.plugin)

    def tearDown(self):
        self.tmp.cleanup()

    def hook(self, event: dict) -> int:
        import subprocess
        return subprocess.run([sys.executable, str(self.plugin / "scripts/guard-readonly.py"),
                               "--only-review-agents"], input=json.dumps(event), text=True,
                              capture_output=True).returncode

    def test_main_session_and_other_agents_untouched(self):
        self.assertEqual(self.hook({"tool_name": "Write", "tool_input": {"file_path": "a"}}), 0)
        self.assertEqual(self.hook({"tool_name": "Bash", "agent_type": "Explore",
                                    "tool_input": {"command": "rm -rf build"}}), 0)

    def test_review_agents_blocked(self):
        for agent in ("agent-platform:security-reviewer", "agent-platform:code-reviewer", "postgresql-code-review"):
            self.assertEqual(self.hook({"tool_name": "Edit", "agent_type": agent, "tool_input": {}}), 2)
            self.assertEqual(self.hook({"tool_name": "Bash", "agent_type": agent,
                                        "tool_input": {"command": "git push origin main"}}), 2)
            self.assertEqual(self.hook({"tool_name": "WebFetch", "agent_type": agent, "tool_input": {}}), 2)

    def test_plugin_scripts_allowed_by_absolute_path(self):
        root = self.plugin / "scripts"
        ok = f'python3 "{root}/detect-stack.py" --markdown'
        self.assertEqual(self.hook({"tool_name": "Bash", "agent_type": "agent-platform:code-reviewer",
                                    "tool_input": {"command": ok}}), 0)
        self.assertEqual(self.hook({"tool_name": "Bash", "agent_type": "agent-platform:code-reviewer",
                                    "tool_input": {"command": f'python3 "{root}/repo-read.py" diff HEAD~1 HEAD'}}), 0)
        for tool in ("Read", "Grep", "Glob", "NewTool"):
            self.assertEqual(self.hook({"tool_name": tool, "agent_type": "agent-platform:code-reviewer",
                                        "tool_input": {"file_path": "README.md"}}), 2)
        bad = f'python3 "{root}/save-reports.py" --dir x'
        self.assertEqual(self.hook({"tool_name": "Bash", "agent_type": "agent-platform:code-reviewer",
                                    "tool_input": {"command": bad}}), 2)

    def test_unreadable_event_fails_closed(self):
        import subprocess
        r = subprocess.run([sys.executable, str(self.plugin / "scripts/guard-readonly.py"),
                            "--only-review-agents"], input="not json", text=True, capture_output=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
