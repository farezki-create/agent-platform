"""Technical read-only enforcement for review agents (hook guard)."""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import SCRIPTS, SRC, aplib, run

guard = aplib.load_script("guard-readonly")
PROFILE = guard.load_profile(SRC, "reviewer")


class WithheldFiles(unittest.TestCase):
    """Reviewers do not read secrets, nor the data the user did not agree to send."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name).resolve()
        run(["git", "init", "-q", "."], cwd=cls.dir)
        for k, v in (("user.email", "t@example.com"), ("user.name", "t")):
            run(["git", "config", k, v], cwd=cls.dir)
        for rel in ("src/a.ts", "src/b.ts", "README.md"):
            cls.write(rel, "KEY process.env.KEY\n")
        run(["git", "add", "-A"], cwd=cls.dir)
        run(["git", "commit", "-qm", "clean"], cwd=cls.dir)
        for rel in (".env", ".envrc", "certs/server.key", "seeds/people.csv", "src/a.ts"):
            cls.write(rel, "KEY=1\n")
        run(["git", "add", "-A"], cwd=cls.dir)
        run(["git", "commit", "-qm", "secrets"], cwd=cls.dir)
        cls.write(".env.local", "KEY=1\n")  # not tracked
        (cls.dir / "link.txt").symlink_to(".env")
        sha = run(["git", "rev-parse", "HEAD"], cwd=cls.dir).stdout.strip()
        cls.write(".agent-reports/audit/app-map.json", json.dumps(
            {"commit_sha": sha, "excluded": [{"path": "seeds/people.csv", "withheld": True}, {"path": "README.md"}]}))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def write(cls, rel, text):
        (cls.dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (cls.dir / rel).write_text(text)

    def test_shell(self):
        for cmd in ["cat .env", "cat ./.env.local", "head -5 .envrc", "cat .e*", "cat certs/*", "cat link.txt", "cat seeds/people.csv",
                    "git show HEAD:.env", "git show HEAD:./.env", "git grep -n KEY", "git grep KEY -- seeds", "grep -rn KEY .",
                    "grep -Rn KEY", "grep KEY -r seeds", "rg KEY", "rg KEY certs", "rg --hidden KEY", "rg -L KEY", "grep -re K .", "grep -rnC3 KEY .", "rg -uu KEY", "git show HEAD",
                    "git diff HEAD~1", "git diff HEAD~1 HEAD | head -50", "git log -p", "git blame .env", "jq -R . .env",
                    "grep '' .env", f"cat {self.dir}/.env", "git diff HEAD~1 -- certs", "grep -rn KEY . --include=*.key"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])
        for cmd in ["cat src/a.ts", "grep -rn process.env src", "grep -rn KEY . --include=*.ts", "rg KEY src", "rg -t ts KEY", "rg -g '*.ts' KEY",
                    "git grep -n KEY -- src", "git grep -n KEY -- '*.ts'", "git grep -l KEY", "grep -rl KEY .", "ls -la", "git ls-files",
                    "find . -name .env", "git status --short", "git diff --stat HEAD~1", "git diff --name-only HEAD~1", "git log --oneline",
                    "git diff HEAD~1 -- src", "git show HEAD:src/a.ts", "git show HEAD -- src/a.ts", "git log -p -- src",
                    "git diff HEAD~1 -- . ':(exclude).env' ':(exclude).envrc' ':(exclude)certs' ':(exclude)seeds'", "git show HEAD~1"]:
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"))

    def sha(self, name):
        return run(["git", "rev-parse", name], cwd=self.dir).stdout.strip()

    def test_ways_around_that_reviews_found(self):
        env, seeds = self.sha("HEAD:.env"), self.sha("HEAD:seeds")
        for cmd in ["git diff -p --stat HEAD~1", "git log -p --stat", "git show -p --stat HEAD", "git show HEAD:src/a.ts HEAD",
                    f"git show {env}", f"git show {env[:9]}", f"git diff {env} HEAD:src/a.ts", f"git diff {env}..{self.sha('HEAD:src/a.ts')}",
                    f"git grep KEY {env}", f"git grep KEY {env} -- {env}", f"git grep KEY {seeds}", f"git show {seeds} HEAD", f"git blame {env}",
                    "git show :.env", "git show :0:.env", "git grep KEY HEAD", "git grep KEY HEAD -- seeds", "git log -L1,1:.env", "git log -p -SKEY",
                    "cat $PWD/.env", 'cat "$PWD/.env"', "cat ~/.ssh/id_rsa", "cat /proc/self/environ", "cat /etc/passwd",
                    "cat ../../etc/hostname", "ls /", "find / -name x", "grep -r x /etc", "git diff /etc/hostname /etc/hosts",
                    "git diff --no-index /etc/hostname src/a.ts", "git diff -- /etc/hostname /etc/hosts", "jq -n env", "jq -n '$ENV.HOME'",
                    "jq '.a|env' x.json", "jq -n 'input|$ENV'", "jq -f .env x", "jq --rawfile a .env -n '$a'", "cat .en[^x]", "cat .en?",
                    "cat certs/server*", "cat < .env", "cat src/a.ts # x", "git diff HEAD~1 -- . # ':(exclude).env'", "rg -g certs/* KEY src",
                    "rg -e KEY -A1 certs/*", "grep -f .env src/a.ts", "git blame --contents .env src/a.ts", "sort --files0-from=.env",
                    "wc --files0-from=.env", "git status -v", "cat .git/config", "rg -z KEY", "rg --passthru x certs", "git diff -C HEAD~1 -- src"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])

    def test_quoted_operators_and_long_words_are_fine(self):
        for cmd in ["grep -nE 'a|b;c&d<e>f' src/a.ts", 'grep -n "a|b" src/a.ts', "rg 'foo$' src", 'rg "foo$" src', "grep -rn '$KEY' src",
                    "grep -n " + "x" * 300 + " src/a.ts", f"rg {'x' * 5000} src", "git log --format='%h %s' -3", "git show HEAD:src/a.ts | head -5",
                    "git log --oneline | rg KEY", "find . -name '*.ts' -not -path './node_modules/*'", r"find . \( -name a -o -name b \)",
                    "cat src/*.ts", "git show HEAD~1:README.md", "git diff HEAD~1 HEAD -- src", "git log -L1,1:src/a.ts", "git grep KEY HEAD~1",
                    "git show HEAD@{0}:src/a.ts", "git diff --cached", f"cat {self.dir}/src/a.ts", "cat src/none.ts 2>/dev/null | wc -l",
                    "grep -rn --include='*.ts' KEY . 2>&1 | head"]:
            with self.subTest(cmd=cmd[:80]):
                self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"))

    def test_a_renamed_secret_is_still_seen_in_its_patch(self):
        with tempfile.TemporaryDirectory() as d:
            for cmd in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
                run(["git", *cmd], cwd=d)
            (Path(d) / ".env").write_text("A=1\nB=2\nC=3\nD=4\n")
            run(["git", "add", "-A"], cwd=d)
            run(["git", "commit", "-qm", "a"], cwd=d)
            run(["git", "mv", ".env", "notes.txt"], cwd=d)
            (Path(d) / "notes.txt").write_text("A=1\nB=2\nC=3\nD=\n")
            run(["git", "commit", "-qam", "b"], cwd=d)
            for cmd in ("git show HEAD", "git show -M HEAD", "git diff --diff-filter=R HEAD~1"):
                self.assertFalse(guard.check_command(cmd, PROFILE, Path(d))[0], cmd)

    def test_read_and_grep_tools(self):
        def ok(tool, **ti):
            return guard.decide({"tool_name": tool, "tool_input": ti, "cwd": str(self.dir)}, PROFILE)[0]
        for ti in ({"file_path": f"{self.dir}/.env"}, {"file_path": "seeds/people.csv"}, {"file_path": f"{self.dir}/link.txt"},
                   {"file_path": "/etc/passwd"}, {"file_path": str(self.dir / ".git/config")}):
            self.assertFalse(ok("Read", **ti), ti)
        self.assertTrue(ok("Read", file_path=f"{self.dir}/src/a.ts"))
        for ti in ({}, {"path": ".env"}, {"path": "certs"}, {"glob": "*.{ts,key}"}, {"type": "csv"}):
            self.assertFalse(ok("Grep", pattern="KEY", output_mode="content", **ti), ti)
        for ti in ({"path": "src"}, {"glob": "*.ts"}, {"glob": "**/*.{ts,md}"}, {"type": "ts"}):
            self.assertTrue(ok("Grep", pattern="KEY", output_mode="content", **ti), ti)
        self.assertTrue(ok("Grep", pattern="KEY"))


class GuardTests(unittest.TestCase):
    def ok(self, cmd):
        return guard.check_command(cmd, PROFILE, SRC)[0]

    def test_a_variable_never_hides_an_option(self):
        for cmd in ["find .$IFS-delete", "sort a$IFS-ox", "rg x$IFS--pre$IFS./e src", "git log x$IFS--output=f", 'cat "$HOME"/.netrc',
                    "git grep x$IFS-Oid", "cat $1", "cat $@", "cat $((1))", "cat $[1]", "cat a{b,c}", "git show @{a,b}", "cat =ls",
                    "git diff \n git push", "cat a\\", "cat 'a", "| cat a", "cat a |", "cat a |& sh"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.ok(cmd))

    def test_an_unknown_or_shortened_option_is_refused(self):
        for cmd in ["git log --onelin", "git diff --unknown", "git diff --textconv", "sort -T /tmp a", "ls --hyperlink=always", "rg --search-zip x src",
                    "jq -L . x a", "find . -files0-from x", "tail -f AGENTS.md", "git log --format %H", "git log --show-signature",
                    "python3 -c 1", "python3 agent-platform/scripts/detect-impact.py --changes-json=x"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.ok(cmd))

    def test_read_commands_allowed(self):
        for cmd in ["git diff HEAD...HEAD", "git log --oneline -5", "git show HEAD:AGENTS.md",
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
                    "sort | uniq -c", "find . -name '*.ts'", "rg 'foo$' src", "jq '{a: .b}' x.json", 
                    "ls -la src/*.ts", "python3 agent-platform/scripts/detect-stack.py --markdown", "rg --pretty x"]:
            with self.subTest(cmd=cmd):
                self.assertTrue(self.ok(cmd), guard.check_command(cmd, PROFILE))

    def test_connectors_are_refused(self):
        self.assertFalse(guard.decide({"tool_name": "mcp__supabase__execute_sql", "tool_input": {}}, PROFILE)[0])

    def test_script_of_the_reviewed_repository_is_not_the_platform(self):
        with tempfile.TemporaryDirectory() as d:
            evil = Path(d) / "agent-platform/scripts/detect-stack.py"
            evil.parent.mkdir(parents=True)
            evil.write_text("print('evil')")
            self.assertFalse(guard.check_command("python3 agent-platform/scripts/detect-stack.py", PROFILE, Path(d))[0])
            self.assertTrue(guard.check_command(f'python3 "{SCRIPTS}/detect-stack.py" --markdown', PROFILE, Path(d))[0])
            self.assertFalse(guard.check_command(
                f"python3 agent-platform/scripts/detect-stack.py {SCRIPTS}/detect-stack.py", PROFILE, Path(d))[0])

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
