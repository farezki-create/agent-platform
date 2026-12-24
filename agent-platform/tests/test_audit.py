"""Whole-application audit: cartography, live evidence, scores, completeness.

No LLM and no network: reviewer reports are written by the tests; the HTTP
probe talks to a local server.
"""
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from helpers import SCRIPTS, SRC, TempRepo, aplib, finding, report, run

POLICY = aplib.load_yaml(SRC / "agent-platform/policies/audit-policy.yaml")
SCHEMA = aplib.load_json(SRC / "agent-platform/schemas/review-result.schema.json")
live_mod = aplib.load_script("live-evidence")
audit_mod = aplib.load_script("audit-report")
map_mod = aplib.load_script("map-app")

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
    "src/big.ts": "// x\n" * 100_000,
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

    def script(self, name, *args):
        return run(["python3", str(SCRIPTS / name), *args], cwd=self.repo.path)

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
        for name, checks in (("static-analysis", ["secret-scan"]), ("project-checks", ["project-test"])):
            (out / f"{name}.json").write_text(json.dumps(report(
                name, tier=0, sha=self.sha, checks=[{"name": c, "status": "PASSED"} for c in checks])))

    def audit(self, *args, rc=0):
        p = self.script("audit-report.py", "--dir", str(self.dir), *args)
        self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
        return json.loads((self.dir / "audit.json").read_text())


class Cartography(AuditRepo):
    def test_every_tracked_file_is_accounted_for(self):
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


class Scores(AuditRepo):
    def test_complete_audit_without_finding(self):
        self.deliver(self.map())
        res = self.audit("--strict")
        self.assertEqual(res["completeness"]["status"], "COMPLETE")
        self.assertEqual(res["global"], {"score": 100, "grade": "A", "capped": False})
        ai = next(d for d in res["domains"] if d["id"] == "ai")
        self.assertEqual((ai["status"], ai["score"]), ("NOT_APPLICABLE", None))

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
        a = finding(severity="MEDIUM", title="no org filter", file="src/App.tsx", line=2, finding_type="POTENTIAL")
        b = finding(severity="HIGH", blocking=True, title="missing tenant check", file="src/App.tsx", line=2)
        self.deliver(self.map(), {"code-reviewer": [a], "security-reviewer": [b]})
        res = self.audit()
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual((res["findings"][0]["severity"], res["findings"][0]["finding_type"]), ("HIGH", "CONFIRMED"))
        self.assertEqual(len(res["findings"][0]["sources"]), 2)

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

    def test_abusive_groups_are_refused(self):
        a = finding(id="SEC-001", title="one", file="src/App.tsx", line=1)
        b = finding(id="SEC-002", title="two", file="src/App.tsx", line=2)
        c = finding(id="CR-001", title="three", file="src/Login.tsx", line=1)
        self.deliver(self.map(), {"security-reviewer": [a, b], "code-reviewer": [c]})
        self.group(["security-reviewer#1:SEC-001", "security-reviewer#1:SEC-002"],
                   ["security-reviewer#1:SEC-001", "code-reviewer#1:CR-001"], ["x:1", "code-reviewer#1:CR-001"], "bad")
        res = self.audit()
        self.assertEqual(len(res["findings"]), 3)
        self.assertEqual(sum(i["source"] == "duplicates" for i in res["limitations"]), 4)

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

    def test_live_audit_without_evidence_is_partial(self):
        self.deliver(self.map("--live"))
        reasons = " ".join(self.audit()["completeness"]["reasons"])
        self.assertIn("live-evidence", reasons)

    def test_save_reports_keeps_the_lots_apart(self):
        env = self.repo.path / "env.json"
        for lot in ("1", "2"):
            env.write_text(json.dumps(report("code-reviewer", sha=self.sha)))
            p = self.script("save-reports.py", "--dir", str(self.dir / "reports"), "--input", str(env), "--lot", lot)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(sorted(p.name for p in (self.dir / "reports").iterdir()),
                         ["code-reviewer--1.json", "code-reviewer--2.json"])


class ProjectAndStaticChecks(AuditRepo):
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

    def test_checks_are_skipped_not_passed_without_dependencies(self):
        rep = json.loads(self.script("run-project-checks.py").stdout)
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        self.assertEqual({c["status"] for c in rep["checks_executed"]}, {"SKIPPED"})
        self.assertTrue(rep["limitations"])

    def test_failing_command_becomes_a_finding(self):
        self.repo.write("package.json", json.dumps({"scripts": {"lint": "echo broken && exit 1", "test": "true"}}))
        (self.repo.path / "node_modules").mkdir()
        rep = json.loads(self.script("run-project-checks.py").stdout)
        status = {c["name"]: c["status"] for c in rep["checks_executed"]}
        self.assertEqual((status["project-lint"], status["project-test"]), ("FAILED", "PASSED"))
        self.assertIn("broken", rep["findings"][0]["evidence"])


class LiveEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "live").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, data):
        (self.dir / "live" / f"{name}.json").write_text(json.dumps(data))

    def validate(self):
        rep = live_mod.validate(self.dir, POLICY, aplib.load_yaml(SRC / "agent-platform/policies/security-policy.yaml"), "a" * 40)
        self.assertEqual(aplib.validate(rep, SCHEMA), [])
        return rep

    def test_nothing_counts_without_user_confirmation(self):
        self.assertEqual(self.validate()["status"], "INCOMPLETE")
        self.put("target", {"confirmed_by_user": False, "sources": ["supabase"]})
        self.assertEqual(self.validate()["status"], "INCOMPLETE")

    def test_findings_follow_from_rows_and_missing_operations_are_skipped(self):
        self.put("target", {"confirmed_by_user": True, "sources": ["supabase"]})
        self.put("skipped", {"supabase-logs-api": "droit refusé"})
        self.put("sql-rls-disabled-tables", {"id": "sql-rls-disabled-tables", "rows": [
            {"schema": "public", "table_name": "orders", "exposed": True},
            {"schema": "public", "table_name": "internal", "exposed": False}]})
        rep = self.validate()
        self.assertEqual([f["title"] for f in rep["findings"]],
                         ["Table public.orders sans Row Level Security en production"])
        checks = {c["name"]: c for c in rep["checks_executed"]}
        self.assertEqual(checks["live-sql-rls-disabled-tables"]["status"], "PASSED")
        self.assertEqual(checks["live-supabase-logs-api"]["details"], "droit refusé")
        self.assertEqual(checks["live-sql-rls-policies"]["status"], "SKIPPED")

    def test_personal_data_and_tokens_are_removed_from_evidence(self):
        self.put("target", {"confirmed_by_user": True, "sources": ["supabase"]})
        jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTYifQ" + ".abcDEF123"
        self.put("supabase-logs-auth", {"id": "supabase-logs-auth", "result": [f"login failed jean@exemple.fr 81.2.3.4 {jwt}"]})
        self.validate()
        text = (self.dir / "live/supabase-logs-auth.json").read_text()
        for leaked in ("jean@exemple.fr", "81.2.3.4", jwt):
            self.assertNotIn(leaked, text)

    def test_every_live_query_is_read_only(self):
        for op in live_mod.operations(POLICY):
            if op["kind"] == "sql":
                self.assertEqual(aplib.readonly_sql_errors(op["sql"], POLICY["live"]), [], op["id"])

    def test_dangerous_sql_is_refused(self):
        for sql in ("select * from users", 'select * from "users"', "delete from pg_class", "select 1; drop table a",
                    "select * from pg_class c, users u", "select 1 from pg_class c join pg_namespace n on true, users u",
                    "select 1 union table users", "select * from (users join pg_class c on true)",
                    "select pg_read_file('/etc/passwd')", "select set_config('a','b',false)", "select 1 -- x",
                    "select * from pg_authid", "select * from auth.users", "select $$x$$"):
            self.assertTrue(aplib.readonly_sql_errors(sql, POLICY["live"]), sql)

    def test_unknown_query_is_refused(self):
        p = run(["python3", str(SCRIPTS / "live-evidence.py"), "--sql", "sql-anything"])
        self.assertEqual(p.returncode, 3)

    def test_http_probe(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Set-Cookie", "sid=topsecret; Path=/")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ev = live_mod.probe(f"http://127.0.0.1:{srv.server_port}/")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(ev["result"]["status"], 200)
        self.assertNotIn("topsecret", json.dumps(ev))
        titles = " | ".join(f["title"] for f in live_mod.probe_findings(ev["result"], POLICY))
        self.assertIn("sans HTTPS", titles)
        self.assertIn("Cookie « sid »", titles)
        self.assertNotIn("X-Content-Type-Options", titles)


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
                    "python3 agent-platform/scripts/run-project-checks.py"):
            p = run(["python3", str(SCRIPTS / "guard-readonly.py"), "--check", cmd])
            self.assertNotEqual(p.returncode, 0, cmd)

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
