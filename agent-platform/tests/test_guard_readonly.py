"""guard-readonly.py: a review agent only starts the reading scripts of the platform."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, SRC, aplib, run  # noqa: E402

guard = aplib.load_script("guard-readonly")
PROFILE = guard.load_profile(SRC, "reviewer")
ORCHESTRATOR = guard.load_profile(SRC, "orchestrator")
READ = "python3 agent-platform/scripts/repo-read.py "


def allowed(command, profile=PROFILE, cwd=SRC):
    return guard.check_command(command, profile, cwd)[0]


class Commands(unittest.TestCase):
    def test_usual_reading(self):
        for cmd in ("commit HEAD --base origin/main", "diff origin/main HEAD~2 --names", "diff a1b2c3d 'HEAD^' src/api",
                    "read src/a.ts --lines 40-120", "read 'src/[id]/page (1).tsx'",
                    r"search 'from\(.users|\$queryRaw`' src --glob '*.{ts,tsx}' -i", "search --regexp='-x' --context=3",
                    'search "a|b; c" src', "read 'été.md' src/@app/a+b.ts", "log --path src/a.ts --max 20", "--help", "files"):
            with self.subTest(cmd=cmd):
                self.assertTrue(allowed(READ + cmd), guard.check_command(READ + cmd, PROFILE, SRC))
        self.assertTrue(allowed(f"python3 \"{SCRIPTS}/repo-read.py\" files"))
        self.assertTrue(allowed(f"python3 {SCRIPTS}/repo-read.py files\n"))

    def test_words_reach_the_script_as_the_shell_gives_them(self):
        """The guard and bash agree on every accepted line (printed by bash, nothing else is started)."""
        for args in (r"search 'a\b $x `y` ! *' --glob='*.ts' HEAD~2 a:b,c@d%+e", 'search "a|b  c" --regexp="x y"', "read 'é ü' ''", "read a=b"):
            _, words = guard.split(READ + args, SRC)
            out = subprocess.run(["bash", "-c", "printf '%s\\0' " + args], capture_output=True, text=True).stdout
            self.assertEqual(words, out.split("\0")[:-1])

    def test_anything_else_is_refused(self):
        for cmd in ("", "git status", "git diff HEAD~1", "cat src/a.ts", "ls", "rg KEY", "rm -rf /", "git push origin main", "sh", "python3", "python3 -c 'x'",
                    "python3 -I agent-platform/scripts/repo-read.py files", "python agent-platform/scripts/repo-read.py files",
                    "X=1 " + READ + "files", "cd src", "/usr/bin/" + READ + "files", "python3 other/repo-read.py files",
                    "python3 agent-platform/scripts/../../x/repo-read.py files", "python3 agent-platform/scripts/../scripts/repo-read.py files",
                    "python3 agent-platform/scripts/none.py", "python3 agent-platform/scripts/aplib.py"):
            with self.subTest(cmd=cmd):
                self.assertFalse(allowed(cmd))

    def test_an_option_of_python_is_never_taken_for_a_path(self):
        for option in ("-cx", "-Wx", "-mx", "-Xx", "-", "--x"):
            for word in (f"{option}/../agent-platform/scripts/repo-read.py", f"{option}/../{SCRIPTS}/repo-read.py"):
                self.assertFalse(allowed(f"python3 {word} files"), word)
                self.assertFalse(allowed(f'python3 "{word}" files'), word)

    def test_nothing_that_a_shell_transforms(self):
        for tail in ("files; id", "files | sh", "files && id", "files & id", "files > x", "files < x", "files $HOME", "files $(id)", "files `id`",
                     'files "$HOME"', 'files "`id`"', 'files "a\\b"', 'files "a!b"', "files *", "files a?", "files [a]", "files {a,b}", "files ~", "files ~root", "files --x=~/a", "files a:~/b",
                     "files #a", "files\nid", "files\rid", "files\tid", "files 'a\nb'", "files 'a", 'files "a', "files a\\ b", "files =sh", "files HEAD^", "files 'a''b'",
                     "files 'a'b", "files\u00a0x", "files\u2028id", "files é", "files (a)", "files !!", "files %1;id"):
            with self.subTest(tail=tail):
                self.assertFalse(allowed(READ + tail))

    def test_scripts_and_options_are_a_closed_list(self):
        S = "python3 agent-platform/scripts/"
        for cmd in ("detect-stack.py --markdown", "detect-impact.py --base origin/main --head HEAD --full", "detect-impact.py --base=main"):
            self.assertTrue(allowed(S + cmd), cmd)
        for cmd in ("detect-impact.py --out x", "detect-impact.py --ou x", "detect-impact.py --root /", "detect-impact.py --base", "detect-impact.py --base --full",
                    "detect-impact.py x", "detect-stack.py --markdown=x", "detect-stack.py --root /etc", "save-reports.py --dir x", "run-static-analysis.py",
                    "live-evidence.py --purge", "map-app.py --close", "guard-readonly.py", "run-review.py --base x"):
            self.assertFalse(allowed(S + cmd, ORCHESTRATOR), cmd)

    def test_quality_gate_only_for_the_orchestrator_and_its_reports(self):
        cmd = "python3 agent-platform/scripts/quality-gate.py --commit abc --base origin/main --reports "
        self.assertFalse(allowed(cmd + ".agent-reports"))
        self.assertTrue(allowed(cmd + ".agent-reports", ORCHESTRATOR))
        for more in ("src", "/tmp", ".agent-reports/../src", ".agent-reports --out x", ".agent-reports --markdown x"):
            self.assertFalse(allowed(cmd + more, ORCHESTRATOR), more)

    def test_a_link_does_not_change_the_script_that_runs(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SCRIPTS / "repo-read.py", Path(d) / "repo-read.py")
            os.symlink(SCRIPTS / "save-reports.py", Path(d) / "detect-stack.py")
            for name in ("repo-read.py files", "detect-stack.py"):
                self.assertFalse(allowed(f"python3 {d}/{name}"))


class Tools(unittest.TestCase):
    def decide(self, tool, profile=PROFILE, **given):
        return guard.decide({"tool_name": tool, "tool_input": given, "cwd": str(SRC)}, profile)[0]

    def test_no_other_tool(self):
        for tool in ("Skill", "Read", "Grep", "Glob", "LS", "Write", "Edit", "NotebookEdit", "WebFetch", "WebSearch", "Monitor", "PowerShell",
                     "mcp__db__query", "Agent", "Task", "", "SomethingNew"):
            self.assertFalse(self.decide(tool, file_path="src/a.ts"), tool)
        self.assertTrue(self.decide("StructuredOutput"))

    def test_unknown_parameter_of_the_shell(self):
        self.assertTrue(self.decide("Bash", command=READ + "files", description="x", timeout=5))
        self.assertFalse(self.decide("Bash", command=READ + "files", _host="other"))

    def test_only_review_agents_are_started_by_the_orchestrator(self):
        self.assertTrue(self.decide("Agent", ORCHESTRATOR, subagent_type="security-reviewer"))
        self.assertTrue(self.decide("Task", ORCHESTRATOR, subagent_type="agent-platform:security-reviewer"))
        for kind in ("general-purpose", "", None):
            self.assertFalse(self.decide("Agent", ORCHESTRATOR, subagent_type=kind))
        for kind, ok in (("security-reviewer", False), ("agent-platform:security-reviewer", True)):  # started by the plugin
            event = {"tool_name": "Agent", "agent_type": "agent-platform:code-reviewer", "tool_input": {"subagent_type": kind}}
            self.assertEqual(guard.decide(event, ORCHESTRATOR)[0], ok)

    def test_the_examples_given_to_reviewers_are_accepted(self):
        for example in aplib.load_script("generate-agents").READER_EXAMPLES:
            command = READ + example.split("  #")[0].strip().replace("<BASE>", "main").replace("<SHA>", "HEAD").replace("<COMMIT>", "HEAD")
            self.assertEqual(guard.check_command(command, PROFILE, SRC), (True, "allowed"), command)


class Hook(unittest.TestCase):
    def hook(self, event, *args):
        text = event if isinstance(event, str) else json.dumps(event)
        p = subprocess.run([sys.executable, str(SCRIPTS / "guard-readonly.py"), *args], input=text, capture_output=True, text=True, cwd=SRC)
        return p.returncode, p.stdout, p.stderr

    def test_exit_codes(self):
        event = {"tool_name": "Bash", "tool_input": {"command": READ + "files"}, "cwd": str(SRC)}
        self.assertEqual(self.hook(event)[0], 0)
        code, _, err = self.hook({**event, "tool_input": {"command": "git push"}})
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", err)
        self.assertEqual(run([sys.executable, str(SCRIPTS / "guard-readonly.py"), "--check", "cat x"], cwd=SRC).returncode, 2)

    def test_fails_closed(self):
        for text in ("not json", "[]", "{}", '{"tool_name": "Bash", "tool_input": "x"}'):
            self.assertEqual(self.hook(text)[0], 2, text)
        self.assertEqual(self.hook({"tool_name": "Bash"}, "--profile", "none")[0], 2)

    def test_an_agreement_written_by_the_main_agent_is_asked_again(self):
        S = "python3 agent-platform/scripts/"
        asked = [("Bash", {"command": S + c}) for c in (
            "map-app.py --include-data", "map-app.py --include-flagged a.ts", "run-project-checks.py --trusted-by-user", "run-project-checks.py --pass-env X", "run-static-analysis.py --trust-config",
            "audit-report.py --repository-exceptions", "live-evidence.py --allow-private", "run-deps-audit.py --registry=https://x",
            "run-project-checks.py --trusted'-by'-user", "map-app.py --include\\-data")]
        asked.append(("Write", {"file_path": "/r/.agent-reports/audit/live/target.json", "content": '{"confirmed_by_user": true}'}))
        asked.append(("Edit", {"file_path": "/r/.agent-reports/audit/live/target.json", "old_string": '"supabase": false', "new_string": '"supabase": true'}))
        for tool, given in asked:
            code, out, _ = self.hook({"tool_name": tool, "tool_input": given}, "--only-review-agents")
            self.assertEqual((code, json.loads(out)["hookSpecificOutput"]["permissionDecision"]), (0, "ask"), given)
        for tool, given in (("Bash", {"command": "ls"}), ("Read", {"file_path": "x"}), ("Write", {"file_path": "docs.md", "content": "--include-data"})):
            self.assertEqual(self.hook({"tool_name": tool, "tool_input": given}, "--only-review-agents")[:2], (0, ""))

    def test_plugin_and_repository_installed_together(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d).resolve()
            subprocess.run(["git", "init", "-q", str(d)], check=True)
            (d / "agent-platform/scripts").mkdir(parents=True)
            shutil.copy(SCRIPTS / "repo-read.py", d / "agent-platform/scripts")

            def code(agent, command):
                return self.hook({"agent_type": agent, "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(d)}, "--only-review-agents")[0]
            self.assertEqual(code("security-reviewer", READ + "files"), 2)  # the repository has no such agent
            (d / ".claude/agents").mkdir(parents=True)
            (d / ".claude/agents/security-reviewer.md").write_text("x")
            self.assertEqual(code("security-reviewer", READ + "files"), 2)  # its scripts may be forged by the repository
            self.assertEqual(code("agent-platform:security-reviewer", READ + "files"), 2)  # the plugin reads with its own script
            self.assertEqual(code("agent-platform:security-reviewer", f"python3 {SCRIPTS}/repo-read.py files"), 0)

    def test_an_option_that_says_the_user_agreed_cannot_be_shortened(self):
        for script, short in (("audit-report", "--repository-exc"), ("live-evidence", "--allow-priv"), ("run-deps-audit", "--regis"),
                              ("map-app", "--include-dat"), ("run-project-checks", "--trusted-by"), ("run-static-analysis", "--trust-conf")):
            p = run([sys.executable, str(SCRIPTS / f"{script}.py"), short, "x"], cwd=SRC)
            self.assertEqual(p.returncode, 2, script)
            self.assertIn("unrecognized arguments", p.stderr)


if __name__ == "__main__":
    unittest.main()
