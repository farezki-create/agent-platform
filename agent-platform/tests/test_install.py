"""Installer: dry-run by default, preserves existing configuration and
business code, idempotent."""
import json
import unittest

from helpers import SCRIPTS, TempRepo, aplib, run

INSTALL = str(SCRIPTS / "install.py")


class Install(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo(with_platform=False)
        r = self.repo
        r.write("src/main.ts", "export const business = 42;\n")
        r.write("AGENTS.md", "# Team rules\n\nNever touch the billing module.\n")
        r.write(".claude/settings.json", json.dumps({"permissions": {"allow": ["Bash(git push:*)"]}}))
        r.write(".agents/skills/code-review/SKILL.md", "---\nname: code-review\ndescription: team skill\n---\nmine\n")
        r.write(".github/workflows/ci.yml", "name: CI\n")
        r.commit("existing project")

    def tearDown(self):
        self.repo.close()

    def files(self):
        return {p.relative_to(self.repo.path).as_posix(): p.read_bytes()
                for p in self.repo.path.rglob("*") if p.is_file() and "/.git/" not in p.as_posix()}

    def test_dry_run_is_default_and_writes_nothing(self):
        old = self.repo.path / ".opencode/agents/security-reviewer.md"
        manifest = aplib.Manifest(self.repo.path)
        old.parent.mkdir(parents=True)
        aplib.write_managed(self.repo.path, ".opencode/agents/security-reviewer.md", "old\n", manifest)
        manifest.save(False)
        before = self.files()
        p = run(["python3", INSTALL, "--target", str(self.repo.path)])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Dry-run only", p.stdout)
        self.assertRegex(p.stdout, r"removed +\.opencode/agents/security-reviewer\.md")
        self.assertEqual(before, self.files())

    def test_apply_preserves_existing_and_is_idempotent(self):
        p = run(["python3", INSTALL, "--target", str(self.repo.path), "--apply"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        root = self.repo.path
        self.assertEqual((root / "src/main.ts").read_text(), "export const business = 42;\n")
        agents = (root / "AGENTS.md").read_text()
        self.assertTrue(agents.startswith("# Team rules"))
        self.assertIn("agent-platform:begin", agents)
        settings = json.loads((root / ".claude/settings.json").read_text())
        self.assertIn("Bash(git push:*)", settings["permissions"]["allow"])
        self.assertIn("Bash(terraform destroy:*)", settings["permissions"]["deny"])
        self.assertIn("mine", (root / ".agents/skills/code-review/SKILL.md").read_text())
        self.assertIn("skipped-unmanaged", p.stdout)
        self.assertEqual((root / ".github/workflows/ci.yml").read_text(), "name: CI\n")
        self.assertTrue((root / ".cursor/agents/code-reviewer.md").exists())
        self.assertTrue((root / ".claude/skills/security-review/SKILL.md").exists())
        self.assertIn(".agent-reports/", (root / ".gitignore").read_text())
        snap = self.files()
        p2 = run(["python3", INSTALL, "--target", str(root), "--apply"])
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        self.assertEqual(snap, self.files(), "second install must change nothing")


if __name__ == "__main__":
    unittest.main()
