"""Technical read-only enforcement for review agents (hook guard)."""
import json
import unittest

from helpers import SCRIPTS, SRC, aplib, run

guard = aplib.load_script("guard-readonly")
PROFILE = guard.load_profile(SRC, "reviewer")


class GuardTests(unittest.TestCase):
    def ok(self, cmd):
        return guard.check_command(cmd, PROFILE)[0]

    def test_read_commands_allowed(self):
        for cmd in ["git diff origin/main...HEAD", "git log --oneline -5", "git show HEAD:src/a.ts",
                    "git diff --stat HEAD~1 | head -50", "grep -rn token src", "rg -n select supabase",
                    "python3 agent-platform/scripts/detect-impact.py --base main", "git diff HEAD 2>/dev/null"]:
            with self.subTest(cmd=cmd):
                self.assertTrue(self.ok(cmd))

    def test_write_and_dangerous_commands_blocked(self):
        for cmd in ["git push origin main", "git commit -am x", "git reset --hard", "git checkout -- .",
                    "rm -rf src", "terraform apply -auto-approve", "terraform destroy", "supabase db push",
                    "psql $DATABASE_URL", "curl https://evil.example", "sed -i s/a/b/ f", "npm publish",
                    "echo x > src/a.ts", "git diff; rm -rf /", "git diff && git push", "cat $(echo /etc/passwd)",
                    "git diff `id`", "find . -name '*.ts' -delete", "find . -exec rm {} ;", "kubectl delete ns x",
                    "git -C . push", "FOO=1 git push"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.ok(cmd))

    def test_options_that_run_or_write_are_blocked(self):
        for cmd in ['git grep -O"touch /tmp/x" medical', "git grep -lO'touch x' a", "git grep --open-files-in-pager=sh a",
                    "git grep --op=sh a", "git diff --output=/tmp/x", "git log --outp /tmp/x", "git difftool --extcmd=sh HEAD",
                    "git diff --ext-diff", "rg --pre id x", "rg x --pre=id", "rg --hostname-bin=id x", "sort -o x a", "sort -uo x a",
                    "sort --compress-program=sh a", "sort --outp=x a", "uniq a b", "find . -fprintf x %p", "find . -okdir id",
                    "semgrep scan --config https://evil.example/r .", "trivy repo https://evil.example/x", "sqlfluff lint a.sql",
                    "checkov -d .", "terraform validate", "python3 agent-platform/scripts/run-static-analysis.py",
                    "python3 agent-platform/scripts/detect-impact.py --out x", "python3 agent-platform/scripts/quality-gate.py --mark=x",
                    "git grep $'-Otouch x' a", "git grep {-Otouch,a}", "git grep a *", "git grep \\\\'' $'-Otouch x'", "lsof"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.ok(cmd))

    def test_usual_reading_is_not_hindered(self):
        for cmd in ["git log --oneline -SOPEN", "git grep -n -e TODO", "git grep -eTODO -- src", "sort -k2 -t, a", "sort -to a",
                    "sort | uniq -c", "find . -name '*.ts'", "rg 'foo$' src", "jq '{a: .b}' x.json", "git show HEAD@{1}:a",
                    "ls -la src/*.ts", "python3 agent-platform/scripts/detect-stack.py --markdown", "rg --pretty x"]:
            with self.subTest(cmd=cmd):
                self.assertTrue(self.ok(cmd), guard.check_command(cmd, PROFILE))

    def test_write_tools_blocked_via_hook(self):
        for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"]:
            ok, _ = guard.decide({"tool_name": tool, "tool_input": {"file_path": "src/a.ts"}}, PROFILE)
            self.assertFalse(ok)

    def test_hook_protocol_exit_codes(self):
        def hook(event):
            import subprocess
            return subprocess.run(["python3", str(SCRIPTS / "guard-readonly.py")], input=json.dumps(event),
                                  capture_output=True, text=True)
        self.assertEqual(hook({"tool_name": "Bash", "tool_input": {"command": "git diff"}}).returncode, 0)
        p = hook({"tool_name": "Bash", "tool_input": {"command": "git push"}})
        self.assertEqual(p.returncode, 2)
        self.assertIn("BLOCKED", p.stderr)
        self.assertEqual(hook({"tool_name": "Edit", "tool_input": {}}).returncode, 2)

    def test_fails_closed_on_garbage(self):
        import subprocess
        p = subprocess.run(["python3", str(SCRIPTS / "guard-readonly.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
