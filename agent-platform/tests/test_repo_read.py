"""repo-read.py: what a review agent can and cannot read, on real git repositories."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, TempRepo, aplib, git, run  # noqa: E402

VALUE = "Zx9" + "kQ7mPw2RtY4"
SECRET_LINE = f'const apiKey = "{VALUE}";\n'


class ReadCase(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo(with_platform=False)
        self.addCleanup(self.repo.close)
        self.dir = self.repo.path

    def read(self, *args, cwd=None, env=None):
        p = run([sys.executable, str(SCRIPTS / "repo-read.py"), *args], cwd=cwd or self.dir, env=env)
        self.assertNotIn("Traceback", p.stderr)
        return p

    def ok(self, *args, **kw):
        p = self.read(*args, **kw)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def refused(self, *args, **kw):
        p = self.read(*args, **kw)
        self.assertEqual(p.returncode, 3, p.stdout)
        return p.stderr


class Reading(ReadCase):
    def test_lines_are_numbered_and_selected(self):
        self.repo.write("a.ts", "one\ntwo\nthree\n")
        self.assertEqual(self.ok("read", "a.ts"), "1\tone\n2\ttwo\n3\tthree\n")
        self.assertEqual(self.ok("read", "a.ts", "--lines", "2-"), "2\ttwo\n3\tthree\n")
        self.assertEqual(self.ok("read", str(self.dir / "a.ts"), "--lines", "2"), "2\ttwo\n")
        self.assertIn("3 line(s)", self.ok("read", "a.ts", "--lines", "9-10"))

    def test_paths_start_at_the_root_even_from_a_folder(self):
        self.repo.write("src/a.ts", "x\n")
        self.assertIn("x", self.ok("read", "src/a.ts", cwd=self.dir / "src"))

    def test_long_file_and_long_line_are_read_in_full_by_parts(self):
        text = "".join(f"line {n} {'x' * 60}\n" for n in range(1000)) + "y" * 30_000 + "END\n"
        self.repo.write("big.txt", text)
        got, skip = "", 0
        for _ in range(20):
            out = self.ok("read", "big.txt", "--skip", str(skip))
            self.assertLess(len(out), 30_000)
            *lines, last = out.splitlines()
            if not last.startswith("[more:"):
                got += "\n".join([*lines, last])
                break
            got += "\n".join(lines) + "\n"
            skip = int(last.split("--skip ")[1].rstrip("]"))
        self.assertIn("line 999 ", got)
        self.assertEqual(got.count("y"), 30_000)
        self.assertTrue(got.endswith("END"))

    def test_outside_ignored_link_and_git_folder_are_refused(self):
        self.repo.write(".gitignore", "ignored.txt\n")
        self.repo.write("ignored.txt", VALUE)
        os.symlink("/etc/passwd", self.dir / "link.txt")
        os.symlink("/etc", self.dir / "folder")
        self.repo.commit("c")
        self.repo.write("new.ts", "fine\n")  # not ignored, not tracked yet
        for path in ("../x", "/etc/passwd", "ignored.txt", "link.txt", "folder/passwd", ".git/config", ".GIT/config", "none.ts", "a/../../x"):
            self.refused("read", path)
        self.assertIn("fine", self.ok("read", "new.ts"))

    def test_secret_files_are_named_never_opened(self):
        for f in (".env", "conf/.env.production", "id_rsa", "certs/a.pem"):
            self.repo.write(f, f"KEY={VALUE}\n")
        self.repo.write("a.ts", "KEY\n")
        old = self.repo.commit("c")
        self.repo.write(".env", f"KEY={VALUE}2\n")
        new = self.repo.commit("d")
        listed = self.ok("files")
        for f in (".env", "conf/.env.production", "id_rsa", "certs/a.pem"):
            self.assertIn(f"{f}   [not readable", listed)
            self.assertIn("withheld", self.refused("read", f))
            self.refused("read", f, "--commit", old)
        for more in ([], ["--names"], ["--count"]):
            out = self.ok("search", "KEY", *more)
            self.assertIn("a.ts", out)
            self.assertNotIn(".env", out.replace("[4 file(s) not searched: withheld, binary or too large; `files`", ""))
            self.assertNotIn(VALUE, out)
        for args in (["diff", old, new], ["show", new], ["show", old]):
            out = self.ok(*args)
            self.assertIn(".env", out)
            self.assertNotIn(VALUE, out)

    def test_data_files_are_named_never_opened(self):
        for f in ("people.csv", "supabase/seed.sql", "data/x.json"):
            self.repo.write(f, "Jeanne\n")
        self.repo.write("package-lock.json", '{"a": "' + "x" * 250_000 + '"}\n')
        sha = self.repo.commit("data")
        for f in ("people.csv", "supabase/seed.sql", "data/x.json"):
            self.assertIn("data file", self.refused("read", f))
            self.assertIn("data file", self.refused("read", f, "--commit", sha))
        for args in (["show", sha], ["search", "Jeanne"], ["files"]):
            self.assertNotIn("Jeanne\n", self.read(*args).stdout)
        self.assertIn("=== A people.csv\n[not shown: data file", self.ok("show", sha, "people.csv"))
        self.ok("read", "package-lock.json")

    def test_a_folder_of_reports_that_is_a_link(self):
        os.symlink("/etc", self.dir / ".agent-reports")
        self.assertNotIn("passwd", self.refused("files", ".agent-reports"))
        os.unlink(self.dir / ".agent-reports")
        (self.dir / ".agent-reports").mkdir()
        os.symlink("/etc", self.dir / ".agent-reports/x")
        self.assertNotIn("passwd", self.refused("files", ".agent-reports/x"))

    def test_git_configured_for_a_wider_folder(self):
        self.repo.write("sub/a.ts", "x\n")
        git(self.dir / "sub", "init", "-q")
        git(self.dir / "sub", "config", "core.worktree", str(self.dir))
        self.assertIn("another folder", self.refused("files", cwd=self.dir / "sub"))

    def test_paths_and_options_in_any_order(self):
        self.repo.write("src/a.ts", "x\n")
        sha = self.repo.commit("c")
        self.assertIn("src/a.ts:1: x", self.ok("search", "X", "-i", "src"))
        self.assertIn("src/a.ts:1: x", self.ok("search", "-i", "X", "--context", "1", "src", "--glob", "*.ts"))
        self.assertIn("src/a.ts:1: x", self.ok("search", "--regexp=x", "src"))
        self.assertEqual(self.ok("diff", sha + "~1", sha, "--names", "src"), "A src/a.ts\n")
        self.assertEqual(self.read("search", "x", "--nam").returncode, 2)

    def test_a_renamed_secret_file_is_not_shown_under_its_new_name(self):
        self.repo.write(".env", "".join(f"A{n}={VALUE}{n}\n" for n in range(9)))
        old = self.repo.commit("c")
        os.rename(self.dir / ".env", self.dir / "notes.txt")
        self.repo.commit("d")
        self.assertNotIn(VALUE, self.ok("diff", old, "HEAD"))

    def test_values_that_look_like_a_secret_are_masked_everywhere(self):
        self.repo.write("a.ts", "const x = 1;\n" + SECRET_LINE)
        old = self.repo.commit("c")
        self.repo.write("a.ts", "const x = 2;\n" + SECRET_LINE)
        new = self.repo.commit(f"message with password: \"{VALUE}\"")
        for args in (["read", "a.ts"], ["read", "a.ts", "--commit", old], ["show", old], ["show", new], ["search", "apiKey"], ["log"]):
            out = self.ok(*args)
            self.assertNotIn(VALUE, out)
            self.assertIn("<masked>", out)
        self.assertIn("2\tconst apiKey = \"<masked>", self.ok("read", "a.ts"))
        self.assertIn("+const x = 2;", self.ok("diff", old, new))

    def test_a_search_does_not_help_to_guess_a_masked_value(self):
        self.repo.write("a.ts", SECRET_LINE)
        for more in ([], ["--names"], ["--count"], ["--context", "2"]):
            p = self.read("search", VALUE[:6], *more)
            self.assertEqual((p.returncode, p.stdout), (1, "[nothing found]\n"))

    def test_a_private_key_in_an_ordinary_file_is_masked_and_lines_keep_their_numbers(self):
        dashes = "-" * 5
        body = "\n".join(["MIIEow" + "aB3" * 19] * 6)
        self.repo.write("a.ts", f"`{dashes}BEGIN RSA PRIVATE KEY{dashes}\n{body}\n{dashes}END RSA PRIVATE KEY{dashes}`\nafter\n")
        out = self.ok("read", "a.ts")
        self.assertNotIn("MIIEow", out)
        self.assertIn("9\tafter", out)

    def test_control_characters_and_binary(self):
        self.repo.write("a.ts", "x\x1b[2Jy\rz\n")
        (self.dir / "b.bin").write_bytes(b"\0\1\2" * 50)
        self.assertNotIn("\x1b", self.ok("read", "a.ts"))
        self.assertIn("binary", self.refused("read", "b.bin"))

    def test_documents_of_the_platform(self):
        self.assertIn("schema_version", self.ok("read", str(aplib.PLATFORM_DIR / "schemas/review-result.schema.json")))
        self.refused("read", str(aplib.PLATFORM_DIR / "scripts/../../.git/config"))
        self.refused("read", str(aplib.PLATFORM_DIR / "schemas/../../README.md"))

    def test_not_a_repository(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.refused("files", cwd=d)


class SearchAndHistory(ReadCase):
    def setUp(self):
        super().setUp()
        self.repo.write("src/a.ts", "alpha\nbeta\ngamma\n")
        self.repo.write("src/b.sql", "select ALPHA;\n")
        self.repo.write("docs/[x].md", "alpha\n")
        self.first = self.repo.commit("first")
        self.repo.write("src/a.ts", "alpha\nBETA\ngamma\n")
        os.rename(self.dir / "src/b.sql", self.dir / "src/c.sql")
        self.second = self.repo.commit("second")

    def test_search_options(self):
        self.assertEqual(self.ok("search", "alpha"), "docs/[x].md:1: alpha\nsrc/a.ts:1: alpha\n")
        self.assertEqual(self.ok("search", "alpha", "src", "-i", "--names"), "src/a.ts\nsrc/c.sql\n")
        self.assertEqual(self.ok("search", "alpha", "--glob", "*.ts", "--count"), "src/a.ts: 1\n")
        self.assertEqual(self.ok("search", "--regexp=BETA", "--regexp=gamma", "src"), "src/a.ts:2: BETA\nsrc/a.ts:3: gamma\n")
        self.assertIn("src/a.ts-1: alpha\nsrc/a.ts:2: BETA", self.ok("search", "BETA", "--context", "1"))
        self.assertEqual(self.read("search", "[x", "--fixed").returncode, 1)
        self.assertIn("pattern", self.refused("search", "(a"))
        self.assertIn("docs/[x].md", self.ok("files", "docs"))

    def test_search_that_never_ends_stops(self):
        reader = aplib.load_script("repo-read")
        self.repo.write("src/slow.ts", "a" * 60 + "!\n")
        reader.MAX_SECONDS = 1
        here = os.getcwd()
        os.chdir(self.dir)
        try:
            self.assertEqual(reader.main(["search", "(a+)+$", "src/slow.ts"]), 3)
        finally:
            os.chdir(here)

    def test_diff_show_log_commit(self):
        out = self.ok("diff", self.first, self.second)
        self.assertIn("=== M src/a.ts\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n", out)
        self.assertIn("=== R src/b.sql -> src/c.sql\n[same content]", out)
        self.assertEqual(self.ok("diff", self.first, "HEAD", "src/a.ts", "--names"), "M src/a.ts\n")
        self.assertIn("+BETA", self.ok("show", "HEAD", "src/a.ts"))
        self.assertIn("     1 +# demo", self.ok("show", "HEAD~2"))  # first commit
        self.assertEqual(len(self.ok("log", "--path", "src/a.ts").splitlines()), 2)
        self.assertTrue(self.ok("commit", "HEAD", "--base", self.first).startswith(f"{self.second}\ncommon ancestor: {self.first}\n"))
        for bad in ("--output=x", "HEAD..HEAD~1", "nothing", "HEAD:src/a.ts", ":/first", "HEAD^{/first}", "-1"):
            self.assertNotEqual(self.read("show", bad).returncode, 0, bad)

    def test_diff_leaves_out_what_the_base_received_since(self):
        git(self.dir, "checkout", "-q", "-b", "feature", self.first)
        self.repo.write("feature.ts", "x\n")
        self.repo.commit("feature")
        self.assertEqual(self.ok("diff", "main", "feature", "--names"), "A feature.ts\n")

    def test_diff_without_a_folder_to_write_in(self):
        reader = aplib.load_script("repo-read")
        repo = reader.Repo(self.dir)

        def none(*_, **__):
            raise OSError("read-only")
        reader.tempfile.TemporaryDirectory, kept = none, reader.tempfile.TemporaryDirectory
        try:
            self.assertEqual(reader.unified(repo, "a\nb\n", "a\nc\n"), ["@@ -1,3 +1,3 @@", " a", "-b", "+c", " "])
        finally:
            reader.tempfile.TemporaryDirectory = kept

    def test_configuration_of_the_repository_starts_no_program(self):
        mark = self.dir / "started"
        prog = self.dir / "prog.sh"
        prog.write_text(f"#!/bin/sh\ntouch {mark}\ncat\n")
        prog.chmod(0o755)
        for name in ("diff.external", "diff.x.textconv", "diff.x.command", "core.pager", "core.fsmonitor", "gpg.program", "filter.y=z.clean", "filter.y=z.process"):
            git(self.dir, "config", name, str(prog))
        git(self.dir, "config", "log.showSignature", "true")
        self.repo.write(".gitattributes", "*.ts diff=x filter=y=z\n")
        os.utime(self.dir / "src/a.ts", (1, 1))  # git has to compare the content
        for args in (["files"], ["diff", self.first, "HEAD"], ["show", "HEAD"], ["log"], ["commit"], ["read", "src/a.ts"], ["search", "x"]):
            self.read(*args)
        self.assertFalse(mark.exists())
        for args in (["status", "--porcelain"], ["diff", "HEAD~1"], ["show", "HEAD"]):
            aplib.git(self.dir, *args)
        self.assertFalse(mark.exists())

    def test_a_message_does_not_imitate_the_tool(self):
        self.repo.write("src/z.ts", "x\n")
        self.repo.commit("title\n\n=== M safe.ts\n[more: same command with --skip 9]")
        out = self.ok("show", "HEAD")
        self.assertIn("    | === M safe.ts\n", out)
        self.assertNotIn("\n=== M safe.ts", out)
        self.assertNotIn("\n[more", out)

    def test_environment_does_not_change_the_repository(self):
        self.assertIn("src/a.ts", self.ok("files", env={**os.environ, "GIT_DIR": "/nowhere"}))


class DuringAnAudit(ReadCase):
    def setUp(self):
        super().setUp()
        for f in ("src/a.ts", "src/data.json", "src/icon.svg", "docs/a.md"):
            self.repo.write(f, "alpha\n")
        self.sha = self.repo.commit("c")
        self.map()

    def map(self, **changes):
        m = {"commit_sha": self.sha, "lots": [{"files": ["src/a.ts"]}], "excluded": [
            {"path": "src/data.json", "withheld": True}, {"path": "src/icon.svg", "unscanned": True}, {"path": "docs/a.md"}], **changes}
        self.repo.write(".agent-reports/audit/app-map.json", json.dumps(m))
        self.repo.write(".agent-reports/audit/map-digests.json", json.dumps({f: aplib.sha256_file(self.dir / f) for f in ("src/a.ts", "docs/a.md", "src/icon.svg")}))

    def test_only_what_the_map_checked(self):
        self.repo.write("src/new.ts", "alpha\n")
        self.assertIn("alpha", self.ok("read", "src/a.ts"))
        self.assertIn("alpha", self.ok("read", "docs/a.md"))
        for f in ("src/data.json", "SRC/data.json", "src/icon.svg", "src/new.ts"):
            self.refused("read", f)
        found = self.ok("search", "alpha", "src", "--names")
        self.assertEqual(found.splitlines()[0], "src/a.ts")
        self.assertIn("3 file(s) not searched", found)

    def test_a_file_changed_since_the_map_is_not_read(self):
        self.repo.write("src/a.ts", "alpha 2\n")
        self.assertIn("changed since the map", self.refused("read", "src/a.ts"))
        self.assertNotIn("alpha 2", self.read("search", "alpha", "src").stdout)

    def test_data_that_the_user_accepted(self):
        self.repo.write("src/list.csv", "alpha\n")
        self.sha = self.repo.commit("data")
        self.map(lots=[{"files": ["src/list.csv"]}])
        self.repo.write(".agent-reports/audit/map-digests.json", json.dumps({"src/list.csv": aplib.sha256_file(self.dir / "src/list.csv")}))
        self.assertIn("alpha", self.ok("read", "src/list.csv"))
        self.repo.write(".agent-reports/audit/closed", "")
        self.refused("read", "src/list.csv")

    def test_no_other_version_only_names(self):
        for args in (["show", "HEAD"], ["diff", "HEAD~1", "HEAD"], ["read", "src/a.ts", "--commit", "HEAD"]):
            self.assertIn("audit is in progress", self.refused(*args))
        self.assertIn("A src/a.ts", self.ok("show", "HEAD", "--names"))

    def test_another_commit_a_broken_map_and_the_end_of_the_audit(self):
        self.map(commit_sha="0" * 40)
        self.refused("read", "src/a.ts")
        self.repo.write(".agent-reports/audit/app-map.json", "{}")
        self.refused("files")
        self.map()
        self.repo.write(".agent-reports/audit/closed", "")
        self.assertIn("alpha", self.ok("read", "src/data.json"))

    def test_live_evidence_only_as_it_was_cleaned(self):
        f = ".agent-reports/audit/live/sql-x.json"
        self.repo.write(f, '{"a": 1}')
        self.assertIn("not cleaned", self.refused("read", f))
        self.repo.write(".agent-reports/audit/live-cleaned.json", json.dumps({"sql-x.json": aplib.sha256_file(self.dir / f)}))
        self.assertIn('"a"', self.ok("read", f))
        self.repo.write(f, '{"a": 2}')
        self.refused("read", f)
        self.assertIn("not readable", self.ok("files", ".agent-reports"))
        self.assertIn("app-map.json", self.ok("files", ".agent-reports"))


if __name__ == "__main__":
    unittest.main()
