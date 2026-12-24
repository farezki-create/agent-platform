"""Multi-harness generation: idempotence, dry-run, customisation safety,
read-only restrictions of every generated review agent."""
import fnmatch
import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path

from helpers import SCRIPTS, SRC, aplib, git, run

GEN = str(SCRIPTS / "generate-agents.py")
READER_EXAMPLES = aplib.load_script("generate-agents").READER_EXAMPLES
SYNC = str(SCRIPTS / "sync-skills.py")
AGENTS = ["code-reviewer", "security-reviewer", "postgresql-code-review", "terraform-iac-reviewer", "ai-llm-reviewer",
          "saas-product-reviewer", "privacy-reviewer", "reliability-reviewer", "performance-reviewer",
          "frontend-ux-reviewer", "production-reviewer"]


def snapshot(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*")
            if p.is_file() and ".git/" not in p.as_posix()}


class Generation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q")
        shutil.copytree(SRC / "agent-platform", self.root / "agent-platform",
                        ignore=shutil.ignore_patterns("__pycache__", ".generated-manifest.json"))
        reg = aplib.load_yaml(SRC / "agent-platform/registry/skills.yaml")
        for cat, skills in reg["categories"].items():
            if cat != "workflow":
                for s in skills:
                    shutil.copytree(SRC / ".agents/skills" / s, self.root / ".agents/skills" / s)

    def tearDown(self):
        self.tmp.cleanup()

    def gen(self, *args, script=GEN):
        return run(["python3", script, "--root", str(self.root), *args])

    def test_dry_run_writes_nothing(self):
        before = snapshot(self.root)
        p = self.gen("--dry-run")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("[dry-run] created", p.stdout)
        self.assertEqual(before, snapshot(self.root))

    def test_idempotent(self):
        self.assertEqual(self.gen().returncode, 0)
        self.assertEqual(self.gen(script=SYNC).returncode, 0)
        first = snapshot(self.root)
        p = self.gen()
        self.assertIn("summary: unchanged=", p.stdout)
        self.assertNotIn("created", p.stdout.replace("summary", ""))
        self.assertEqual(self.gen(script=SYNC).returncode, 0)
        self.assertEqual(first, snapshot(self.root))
        self.assertEqual(self.gen("--check").returncode, 0)
        self.assertEqual(self.gen("--check", script=SYNC).returncode, 0)

    def test_customised_and_unmanaged_files_are_preserved(self):
        self.gen()
        custom = self.root / ".cursor/agents/security-reviewer.md"
        custom.write_text(custom.read_text() + "\nlocal tweak\n")
        mine = self.root / ".opencode/agents/my-own-agent.md"
        mine.parent.mkdir(parents=True, exist_ok=True)
        mine.write_text("---\ndescription: mine\n---\n")
        foreign = self.root / ".github/agents/code-reviewer.agent.md"
        foreign.unlink()
        foreign.write_text("hand written\n")
        aplib.Manifest(self.root)  # manifest still knows the original hash
        p = self.gen()
        self.assertIn("skipped-custom", p.stdout)
        self.assertIn("local tweak", custom.read_text())
        self.assertEqual(mine.read_text(), "---\ndescription: mine\n---\n")
        self.assertEqual(foreign.read_text(), "hand written\n")
        self.assertEqual(self.gen("--check").returncode, 1, "drift must be reported")

    def test_registry_change_propagates_to_all_harnesses(self):
        self.gen()
        reg = self.root / "agent-platform/registry/agents.yaml"
        reg.write_text(reg.read_text().replace("Tier-5 security reviewer", "Tier-5 SECURITY reviewer"))
        p = self.gen()
        self.assertEqual(sum(ln.startswith("updated") for ln in p.stdout.splitlines()), 5 + 1, p.stdout)  # 5 harness files + catalogue

    def test_generated_review_agents_are_read_only(self):
        self.gen()
        for a in AGENTS:
            fm, body = aplib.split_frontmatter((self.root / f".cursor/agents/{a}.md").read_text())
            self.assertIs(fm["readonly"], True)
            self.assertIn("Données non fiables", body)
            fm, _ = aplib.split_frontmatter((self.root / f".claude/agents/{a}.md").read_text())
            self.assertNotIn("Write", fm["tools"])
            self.assertIn("Edit", fm["disallowedTools"])
            fm, _ = aplib.split_frontmatter((self.root / f".github/agents/{a}.agent.md").read_text())
            self.assertNotIn("edit", fm["tools"])
            fm, _ = aplib.split_frontmatter((self.root / f".opencode/agents/{a}.md").read_text())
            self.assertIn({"action": "edit", "resource": "*", "effect": "deny"}, fm["permissions"])

            def effect(command):  # last match wins
                return [r["effect"] for r in fm["permissions"] if r["action"] in ("*", "shell") and fnmatch.fnmatchcase(command, r["resource"])][-1]
            for line in READER_EXAMPLES:
                command = re.sub(r"<\w+>", "a1b2c3", line.split("  ")[0])
                self.assertEqual(effect("python3 agent-platform/scripts/repo-read.py " + command), "allow", line)
            for bad in ("detect-impact.py --out x", "repo-read.py files; id", "save-reports.py --dir x"):
                self.assertEqual(effect("python3 agent-platform/scripts/" + bad), "deny", bad)
            data = tomllib.loads((self.root / f".codex/agents/{a}.toml").read_text())
            self.assertEqual(data["name"], a)
        self.gen(script=SYNC)
        p = run(["python3", str(self.root / "agent-platform/scripts/validate-agents.py"), "--root", str(self.root)])
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_workflow_commands_generated_for_every_harness(self):
        self.gen()
        for cmd in ["review", "review-full", "review-security", "review-postgresql", "review-terraform", "review-ai", "audit"]:
            fm, body = aplib.split_frontmatter((self.root / f".agents/skills/{cmd}/SKILL.md").read_text())
            self.assertEqual(fm["name"], cmd)
            self.assertTrue(fm["disable-model-invocation"])
            self.assertTrue((self.root / f".cursor/commands/{cmd}.md").exists())
            self.assertTrue((self.root / f".opencode/commands/{cmd}.md").exists())
        full = (self.root / ".agents/skills/review-full/SKILL.md").read_text()
        self.assertIn("--full", full)
        self.gen(script=SYNC)
        self.assertTrue((self.root / ".claude/skills/review/SKILL.md").exists())


if __name__ == "__main__":
    unittest.main()
