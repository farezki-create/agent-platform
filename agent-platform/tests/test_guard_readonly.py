"""Technical read-only enforcement for review agents (hook guard)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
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
        for rel in (".env", ".envrc", "certs/server.key", "seeds/credentials.json", "src/a.ts"):
            cls.write(rel, "KEY=1\n")
        run(["git", "add", "-A"], cwd=cls.dir)
        run(["git", "commit", "-qm", "secrets"], cwd=cls.dir)
        cls.write(".env.local", "KEY=1\n")  # not tracked
        (cls.dir / "link.txt").symlink_to(".env")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def write(cls, rel, text):
        (cls.dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (cls.dir / rel).write_text(text)

    def test_shell(self):
        for cmd in ["cat .env", "cat ./.env.local", "head -5 .envrc", "cat .e*", "cat certs/*", "cat link.txt", "cat seeds/credentials.json",
                    "git show HEAD:.env", "git show HEAD:./.env", "git grep -n KEY", "git grep KEY -- seeds", "grep -rn KEY .",
                    "grep -Rn KEY", "grep KEY -r seeds", "rg KEY", "rg KEY certs", "rg --hidden KEY", "rg -L KEY", "grep -re K .", "grep -rnC3 KEY .", "rg -uu KEY", "git show HEAD",
                    "git diff HEAD~1", "git diff HEAD~1 HEAD | head -50", "git log -p", "git blame .env", "jq -R . .env",
                    "grep '' .env", f"cat {self.dir}/.env", "git diff HEAD~1 -- certs", "grep -rn KEY . --include=*.key"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])
        for cmd in ["cat src/a.ts", "grep -rn process.env src", "grep -rn KEY . --include=*.ts", "rg KEY src",
                    "git grep -n KEY -- src", "git grep -n KEY -- '*.ts'", "git grep -l KEY", "grep -rl KEY .", "ls -la", "git ls-files",
                    "find . -name .env", "git status --short", "git diff --stat HEAD~1", "git diff --name-only HEAD~1", "git log --oneline",
                    "git diff HEAD~1 -- src", "git show HEAD:src/a.ts", "git show HEAD -- src/a.ts", "git log --stat -- src",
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
                    "git show :.env", "git show :0:.env", "git grep KEY HEAD", "git grep KEY HEAD -- seeds", "git log -L1,1:src/a.ts", "git log -p --follow -- src/a.ts", "git log -p -SKEY",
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
                    "cat src/*.ts", "git show HEAD~1:README.md", "git diff HEAD~1 HEAD -- src", "git blame -L 1,1 src/a.ts", "git grep KEY HEAD~1",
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
        for ti in ({"file_path": f"{self.dir}/.env"}, {"file_path": "seeds/credentials.json"}, {"file_path": f"{self.dir}/link.txt"},
                   {"file_path": "/etc/passwd"}, {"file_path": str(self.dir / ".git/config")}):
            self.assertFalse(ok("Read", **ti), ti)
        self.assertTrue(ok("Read", file_path=f"{self.dir}/src/a.ts"))
        for ti in ({}, {"path": ".env"}, {"path": "certs"}, {"glob": "*.{ts,key}"}, {"type": "csv"},
                   {"glob": "*.ts,*.key"}, {"glob": "*.{test,server}.{ts,key}"}, {"glob": "s*.{key,ts}"}, {"type": "tf"}, {"type": "json"},
                   {"glob": "!*.key"}, {"glob": "*.ts !*.key *.csv"}, {"glob": "**"},
                   {"glob": "*.env"}, {"glob": "**/*.env"}, {"glob": "*.{ts,env}"}, {"glob": "*.envrc"}, {"glob": "src/**/*.ts"}, {"glob": "node_modules/**/*.ts"}, {"glob": ".git/*.ts"}, {"path": "~/x"}):
            self.assertFalse(ok("Grep", pattern="KEY", output_mode="content", **ti), ti)
        for ti in ({"path": "src"}, {"glob": "*.ts"}, {"glob": "**/*.{ts,md}"}, {"type": "ts"}):
            self.assertTrue(ok("Grep", pattern="KEY", output_mode="content", **ti), ti)
        self.assertTrue(ok("Grep", pattern="KEY"))
        for ti in ({"pattern": "/etc/*"}, {"pattern": "../*"}, {"pattern": "*", "path": "/etc"}, {"pattern": "~/*"}, {"pattern": "/*"}):
            self.assertFalse(ok("Glob", **ti), ti)
        for ti in ({"pattern": "**/*.ts"}, {"pattern": f"{self.dir}/src/*.ts"}, {"pattern": "*.md", "path": str(self.dir)}):
            self.assertTrue(ok("Glob", **ti), ti)

    def test_the_listing_must_be_certain(self):
        for cmd in ["grep -rn --color=always KEY .", "grep -rn --colour=always KEY .", "git grep --color=always KEY", "rg --pretty KEY",
                    "rg -p KEY", "rg --color=always KEY", "grep -rZ KEY .", "grep -rz KEY .", "git grep -z KEY", "rg -0 KEY",
                    "git diff -U HEAD~1", "git show -U HEAD", "git log -p -S KEY", "git show HEAD:src/a.ts --all", "git show HEAD:src/a.ts --branches",
                    "git show --all", "git show HEAD:src HEAD", "git show HEAD:src/a.ts -- .", "git log --format=%G?", "git show --pretty=%h%GG",
                    "cat ./**/server.key", "cat ./**/.env*", "cat cer*/**", "cat ./nothing*", "grep KEY certs", "grep KEY src",
                    "grep -rn KEY src none", "git grep KEY nothere -- src"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])
        for cmd in ["git diff -U0 HEAD~1 -- src", "git log -n 3 --oneline", "git show HEAD:src", "git show HEAD:src/a.ts HEAD:src/b.ts"]:
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"))

    @unittest.skipUnless(shutil.which("rg"), "ripgrep not installed")
    def test_filters_of_ripgrep(self):
        for cmd in ("rg -t ts KEY", "rg -g '*.ts' KEY"):
            self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"))

    def test_without_ripgrep_a_filter_is_not_trusted(self):
        real = guard._run
        with unittest.mock.patch.object(guard, "_run", lambda cwd, argv: None if argv[0] == "rg" else real(cwd, argv)):
            self.assertFalse(guard.check_command("rg -t ts KEY", PROFILE, self.dir)[0])
            self.assertTrue(guard.check_command("rg KEY src", PROFILE, self.dir)[0])

    def test_a_listing_with_strange_names_is_refused(self):
        real = guard._run
        for answer in ((0, "\x1b[35msrc/a.ts\x1b[m\0"), (0, "HEAD:src/a.ts\0"), (2, ""), (0, "src/\ufffd.ts\0")):
            with unittest.mock.patch.object(guard, "_run", lambda cwd, argv, a=answer: a if argv[:2] == ["git", "grep"] else real(cwd, argv)):
                self.assertFalse(guard.check_command("git grep -n KEY src", PROFILE, self.dir)[0], answer)

    def test_a_pattern_after_the_dashes_is_refused(self):
        for cmd in ("git grep -- KEY HEAD", "git grep -n -- KEY HEAD~1", "git grep -- KEY", "git grep -- KEY HEAD:seeds"):
            self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0], cmd)
        for cmd in ("git grep KEY -- src", "git grep -e KEY -- src", "git grep KEY HEAD -- src"):
            self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"), cmd)

    def test_grep_is_judged_by_names_not_by_its_answer(self):
        for cmd in ("grep -rn nothing-has-this .", "grep -rn nothing-has-this --include='*.ts' --include='*.key' .", "grep -rn x --include='.e*' .", "grep -y KEY src/a.ts"):
            self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0], cmd)
        for cmd in ("grep -rn KEY src", "grep -rn KEY --include='*.ts' --include='*.md' ."):
            self.assertEqual(guard.check_command(cmd, PROFILE, self.dir), (True, "allowed"), cmd)

    def test_the_check_has_a_time_limit(self):
        with unittest.mock.patch.object(guard, "MAX_TOTAL", -1):
            self.assertFalse(guard.check_command("cat src/a.ts", PROFILE, self.dir)[0])
        self.assertFalse(guard.check_command("cat src/a.ts" + " | cat" * 9, PROFILE, self.dir)[0])

    def test_raw_production_evidence_waits_for_its_cleaning(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            run(["git", "init", "-q"], cwd=top)
            for name in ("live/logs.json", "reports/x.json"):
                (top / ".agent-reports/audit" / name).parent.mkdir(parents=True, exist_ok=True)
                (top / ".agent-reports/audit" / name).write_text("{}")
            for cmd in ("cat .agent-reports/audit/live/logs.json", "grep -rn x .agent-reports"):
                self.assertFalse(guard.check_command(cmd, PROFILE, top)[0], cmd)
            (top / ".agent-reports/audit/reports/live-evidence.json").write_text("{}")
            self.assertTrue(guard.check_command("cat .agent-reports/audit/live/logs.json", PROFILE, top)[0])

    def test_an_agreement_written_by_the_main_agent_is_asked_again(self):
        def answer(command, **more):
            event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(self.dir), **more}
            p = subprocess.run([sys.executable, str(SCRIPTS / "guard-readonly.py"), "--only-review-agents"], input=json.dumps(event),
                               capture_output=True, text=True, check=False)
            return p.returncode, p.stdout
        for option in ("--trusted-by-user", "--include-data", "--include-flagged a.ts", "--trust-config"):
            code, out = answer(f"python3 x.py {option}")
            self.assertEqual((code, json.loads(out)["hookSpecificOutput"]["permissionDecision"]), (0, "ask"))
        self.assertEqual(answer("python3 x.py --plan"), (0, ""))
        self.assertEqual(answer("python3 x.py --include-data", agent_type="agent-platform:code-reviewer")[0], 2)

    def test_outputs_saved_by_the_tool_are_never_read(self):
        with tempfile.TemporaryDirectory() as home, unittest.mock.patch.object(guard.Path, "home", lambda: Path(home)):
            f = Path(home) / ".claude/projects/p/mine/tool-results/x.txt"
            f.parent.mkdir(parents=True)
            f.write_text("x")
            event = {"tool_name": "Read", "tool_input": {"file_path": str(f)}, "cwd": str(self.dir), "session_id": "mine"}
            self.assertFalse(guard.decide(event, PROFILE)[0])  # they may hold production logs, not cleaned

    def test_what_cannot_be_foreseen_is_refused(self):
        for cmd in ("git log -p -n 1 --diff-filter=D", "git log -p -- src", "git log -U3", "git log -W", "git log --word-diff", "git log --cc", "git log -m",
                    "git log -SKEY --oneline", "git log -GKEY", "git diff -GKEY --text HEAD~1", "git diff -SKEY HEAD~1", "git diff --diff-filter=M HEAD~1 -- src",
                    "git show --diff-filter=D HEAD", "git diff --text HEAD~1", "git diff --relative HEAD~1", "ls -LR .", "ls -L src",
                    "grep -rn KEY .*", "grep -rn KEY .?", "grep -r KEY src/.*", "ls .*", "cat src/.*/x", "rg --hidden KEY src", "rg --no-ignore KEY src"):
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])

    def test_a_binary_mark_does_not_hide_a_file_of_a_patch(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            for cmd in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
                run(["git", *cmd], cwd=top)
            (top / ".gitattributes").write_text(".env binary\n")
            (top / ".env").write_text("A=1\n")
            run(["git", "add", "-A"], cwd=top)
            run(["git", "commit", "-qm", "a"], cwd=top)
            (top / ".env").write_text("A=2  \n")
            for cmd in ("git diff", "git diff -w", "git diff --stat -p", "git show", "git show -w HEAD"):
                self.assertFalse(guard.check_command(cmd, PROFILE, top)[0], cmd)

    def test_every_file_of_a_merge_is_seen(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            def git(*args):
                run(["git", *args], cwd=top)
            git("init", "-q", "-b", "main")
            git("config", "user.email", "t@example.com")
            git("config", "user.name", "t")
            (top / "a.txt").write_text("a\n")
            git("add", "-A")
            git("commit", "-qm", "a")
            git("checkout", "-qb", "other")
            (top / ".env").write_text("A=1\n")
            git("add", "-A")
            git("commit", "-qm", "b")
            git("checkout", "-q", "main")
            git("merge", "-q", "--no-ff", "-m", "m", "other")
            self.assertFalse(guard.check_command("git show HEAD", PROFILE, top)[0])
            self.assertTrue(guard.check_command("git show HEAD -- a.txt", PROFILE, top)[0])

    def test_data_files_the_map_does_not_know(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            def put(rel, text="KEY,1\n"):
                (top / rel).parent.mkdir(parents=True, exist_ok=True)
                (top / rel).write_text(text)
            def git(*args):
                run(["git", *args], cwd=top)
            def ok(cmd):
                return guard.check_command(cmd, PROFILE, top)[0]
            for args in (("init", "-q"), ("config", "user.email", "t@example.com"), ("config", "user.name", "t")):
                git(*args)
            put("old.csv")
            put(".gitignore", "exports/\n.agent-reports/\n")
            put("src/a.ts")
            put("src/list.json", "[" + "1," * 150_000 + "1]")
            git("add", "-A")
            git("commit", "-qm", "a")
            git("rm", "-q", "old.csv")
            git("commit", "-qm", "b")
            put("exports/patients.csv")
            self.assertTrue(ok("cat exports/patients.csv"))  # no audit here: nobody was asked
            sha = run(["git", "rev-parse", "HEAD"], cwd=top).stdout.strip()
            m = {"commit_sha": sha, "data_included": False, "excluded": [{"path": "src/list.json"}], "lots": [{"files": ["src/a.ts"]}]}
            put(".agent-reports/audit/app-map.json", json.dumps(m))
            put("exports/local_settings.py")
            put("new.ts")
            for cmd in ("cat exports/patients.csv", "grep -rn KEY .", "git log -p", "git show HEAD", "git show HEAD~1:old.csv",
                        "cat exports/local_settings.py", "cat new.ts", "grep -rn KEY exports", "git show HEAD:src/a.ts", "git show HEAD -- src",
                        "git diff HEAD~1 -- src", "git grep KEY HEAD -- src", "git grep --cached KEY", "git blame HEAD~1 -- src/a.ts"):
                self.assertFalse(ok(cmd), cmd)
            for cmd in ("git log --stat", "git show --stat HEAD", "git diff --name-only HEAD~1", "git grep -n KEY src", "git blame src/a.ts", "ls exports",
                        f"cat {SCRIPTS}/aplib.py", "grep -rn KEY src"):
                self.assertTrue(ok(cmd), cmd)
            def search(**ti):
                return guard.decide({"tool_name": "Grep", "tool_input": {"pattern": "KEY", "output_mode": "content", **ti}, "cwd": d}, PROFILE)[0]
            self.assertFalse(search(glob="*.ts"))  # new.ts
            (top / "new.ts").unlink()
            self.assertTrue(search(glob="*.ts"))
            self.assertTrue(search(glob="*.py"))   # ripgrep does not enter exports/
            self.assertFalse(search(glob="*.py", path="exports"))
            for cmd in ("cat src/a.ts", "cat src/list.json", "cat .agent-reports/audit/app-map.json"):
                self.assertTrue(ok(cmd), cmd)
            put(".agent-reports/audit/app-map.json", json.dumps({**m, "excluded": [{"path": "src/list.json", "withheld": True}]}))
            for cmd in ("cat src/list.json", "git grep 1 -- src", "git grep -- 1 HEAD", "grep -rn 1 src", "git show HEAD:src/list.json"):
                self.assertFalse(ok(cmd), cmd)
            self.assertTrue(ok("git grep KEY -- src/a.ts"))
            put(".agent-reports/audit/app-map.json", json.dumps({**m, "data_included": True}))
            self.assertFalse(ok("cat exports/patients.csv"))  # never named to the user
            put(".agent-reports/audit/app-map.json", json.dumps({**m, "data_included": True, "lots": [{"files": ["src/a.ts", "exports/patients.csv"]}]}))
            self.assertTrue(ok("cat exports/patients.csv"))
            put(".agent-reports/audit/app-map.json", json.dumps({**m, "data_included": True, "commit_sha": "0" * 40}))
            self.assertFalse(ok("cat exports/patients.csv"))  # agreement given for another commit
            put(".agent-reports/audit/app-map.json", json.dumps({**m, "excluded": [{"path": "src/A.ts", "withheld": True}]}))
            self.assertFalse(ok("cat src/a.ts"))  # the same file on a disk that ignores case
            put(".agent-reports/audit/app-map.json", "{")
            self.assertFalse(ok("cat src/a.ts"))
            put(".agent-reports/audit/app-map.json", json.dumps(m))
            put(".agent-reports/audit/closed")
            self.assertTrue(ok("cat exports/patients.csv"))  # the audit is over
            self.assertFalse(ok("cat .env"))

    def test_a_path_is_judged_by_its_place_even_when_it_does_not_exist(self):
        for path in ("/proc/99999999/environ", "/proc/self/cwd/src/a.ts", "/proc/99999999/root/etc/passwd", "/dev/fd/3", "/dev/stdin",
                     "/nowhere/x", "../nowhere", "/sys/x", "src/../../x"):
            for cmd in ("cat", "head", "wc", "jq .", "ls", "sort"):
                self.assertFalse(guard.check_command(f"{cmd} {path}", PROFILE, self.dir)[0], (cmd, path))
            self.assertFalse(guard.decide({"tool_name": "Read", "tool_input": {"file_path": path}, "cwd": str(self.dir)}, PROFILE)[0], path)
        self.assertTrue(guard.check_command("cat src/missing.ts", PROFILE, self.dir)[0])

    def test_links_to_a_process_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            run(["git", "init", "-q"], cwd=top)
            (top / "a").symlink_to("b")
            (top / "b").symlink_to("/proc/self/cwd")
            self.assertFalse(guard.check_command("cat a/x.txt", PROFILE, top)[0])
            (top / "loop").symlink_to("loop")
            self.assertFalse(guard.check_command("cat loop", PROFILE, top)[0])
        self.assertFalse(guard.check_command("grep -R KEY src", PROFILE, self.dir)[0])  # follows the links

    def test_other_ways_found_by_the_reviews(self):
        for cmd in ("git log --format=%+GG", "git log --format=%-G?", "git log '--format=% GK'", "git show --pretty=format:%h%+G?",
                    "grep -v s*", "grep -- s*", "jq *", "cat .git/CONFIG", "cat .GIT/config"):
            with self.subTest(cmd=cmd):
                self.assertFalse(guard.check_command(cmd, PROFILE, self.dir)[0])

    def test_unknown_parameters_of_a_tool_are_refused(self):
        calls = {"Bash": {"command": "git status"}, "Read": {"file_path": "src/a.ts"}, "Grep": {"pattern": "x", "path": "src"}, "Glob": {"pattern": "*.md"}}
        for tool, ti in calls.items():
            def ok(**more):
                return guard.decide({"tool_name": tool, "tool_input": {**ti, **more}, "cwd": str(self.dir)}, PROFILE)[0]
            self.assertTrue(ok(), tool)
            self.assertTrue(ok(_host=""), tool)
            self.assertFalse(ok(_host="laptop"), tool)
            self.assertFalse(ok(dangerouslyDisableSandbox=True), tool)

    def test_folders_that_the_search_really_skips(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            run(["git", "init", "-q"], cwd=top)
            (top / "node_modules/p").mkdir(parents=True)
            (top / "node_modules/p/.env").write_text("KEY=1")
            (top / "a.ts").write_text("KEY")
            def grep():
                return guard.decide({"tool_name": "Grep", "tool_input": {"pattern": "KEY", "output_mode": "content"}, "cwd": d}, PROFILE)[0]
            self.assertFalse(grep())
            (top / ".gitignore").write_text("node_modules/\n")
            self.assertTrue(grep())
            (top / ".ignore").write_text("!node_modules\n")
            self.assertFalse(grep())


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
                    "python3 -c 1", "python3 agent-platform/scripts/detect-impact.py --base=--output=x",
                    "python3 agent-platform/scripts/detect-impact.py --base --output=x", "python3 agent-platform/scripts/quality-gate.py --today=2020-01-01",
                    "python3 agent-platform/scripts/quality-gate.py --reports=docs --commit=HEAD", "python3 agent-platform/scripts/detect-impact.py --changes-json=x"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.ok(cmd))

    def test_read_commands_allowed(self):
        for cmd in ["git diff HEAD...HEAD", "git log --oneline -5", "git show HEAD:AGENTS.md",
                    "git diff --stat HEAD~1 | head -50", "grep -rn token docs", "rg -n select docs",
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
        for cmd in ["git log --oneline --grep=OPEN", "git grep -n -e TODO", "git grep -eTODO -- src", "sort -k2 -t, a", "sort -to a",
                    "sort | uniq -c", "find . -name '*.ts'", "rg 'foo$' docs", "jq '{a: .b}' x.json", 
                    "ls -la ./*.md", "python3 agent-platform/scripts/detect-stack.py --markdown", "rg --heading xyzzy_absent docs"]:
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

    def test_links_do_not_change_the_script_that_runs(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d).resolve()
            (top / "repo/far").mkdir(parents=True)
            (top / "elsewhere/deep").mkdir(parents=True)
            (top / "repo/d").symlink_to(top / "elsewhere/deep")
            (top / "repo/detect-stack.py").symlink_to(SCRIPTS / "install.py")
            (top / "repo/ok.py").symlink_to(SCRIPTS / "detect-stack.py")
            (top / "repo/loop.py").symlink_to("loop.py")
            for path in ("detect-stack.py", f"d/..{SCRIPTS}/detect-stack.py", f"{SCRIPTS}/../scripts/detect-stack.py", "loop.py"):
                self.assertFalse(guard.check_command(f"python3 {path}", PROFILE, top / "repo")[0], path)
            self.assertTrue(guard.check_command("python3 ok.py --markdown", PROFILE, top / "repo")[0])

    def test_write_tools_blocked_via_hook(self):
        for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"]:
            ok, _ = guard.decide({"tool_name": tool, "tool_input": {"file_path": "src/a.ts"}}, PROFILE)
            self.assertFalse(ok)

    def test_hook_protocol_exit_codes(self):
        def hook(event):
            return subprocess.run(["python3", str(SCRIPTS / "guard-readonly.py")], input=json.dumps(event),
                                  capture_output=True, text=True)
        self.assertEqual(hook({"tool_name": "Bash", "tool_input": {"command": "git diff"}}).returncode, 0)
        p = hook({"tool_name": "Bash", "tool_input": {"command": "git push"}})
        self.assertEqual(p.returncode, 2)
        self.assertIn("BLOCKED", p.stderr)
        self.assertEqual(hook({"tool_name": "Edit", "tool_input": {}}).returncode, 2)

    def test_fails_closed_on_garbage(self):
        p = subprocess.run(["python3", str(SCRIPTS / "guard-readonly.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
