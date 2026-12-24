"""Quality Gate scenarios (8-13, 15, determinism, thresholds, exceptions).
Unit tests with mock reports; the gate itself is the real script."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from helpers import (SHA, SCRIPTS, SRC, aplib, finding, impact, report, run,
                     static_report, write_reports)

qg = aplib.load_script("quality-gate")
POLICY = aplib.load_yaml(SRC / "agent-platform/policies/review-policy.yaml")
SCHEMA = aplib.load_json(SRC / "agent-platform/schemas/review-result.schema.json")
GATE_SCHEMA = aplib.load_json(SRC / "agent-platform/schemas/quality-gate.schema.json")
CR, SEC, PG, IAC = "code-reviewer", "security-reviewer", "postgresql-code-review", "terraform-iac-reviewer"


class GateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, reports, required=(CR, SEC), policy=None, exceptions=None, sha=SHA, imp=None):
        write_reports(self.dir, reports)
        res = qg.evaluate(self.dir, sha, policy or POLICY, SCHEMA,
                          imp if imp is not None else impact(required, sha), exceptions or {}, [])
        res["inputs_sha256"] = "x"
        self.assertEqual(aplib.validate(res, GATE_SCHEMA), [], "gate output must match its schema")
        return res

    def codes(self, res):
        return {r["code"] for r in res["reasons"]}


class Scenarios(GateTestCase):
    def test_15_all_reviews_pass(self):
        res = self.gate([report(CR), report(SEC), report(PG), report(IAC), static_report()],
                        required=(CR, SEC, PG, IAC))
        self.assertEqual(res["verdict"], "PASS", res["reasons"])

    def test_08_blocking_security_vulnerability(self):
        vuln = finding(id="SEC-001", severity="HIGH", title="Potential SQL injection", blocking=True,
                       file="src/api/users.ts", line=42)
        res = self.gate([report(CR), report(SEC, "FAIL", [vuln]), static_report()])
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn("BLOCKING_FINDING", self.codes(res))

    def test_09_missing_specialist_review(self):
        res = self.gate([report(CR), report(SEC), static_report()], required=(CR, SEC, PG))
        self.assertEqual(res["verdict"], "INCOMPLETE")
        self.assertIn("REVIEW_MISSING", self.codes(res))

    def test_09b_missing_security_review_even_if_impact_omits_it(self):
        res = self.gate([report(CR), static_report()], imp=impact([CR]))
        self.assertIn(SEC, res["required_agents"])
        self.assertEqual(res["verdict"], "INCOMPLETE")

    def test_10_invalid_json_report(self):
        write_reports(self.dir, [report(CR), static_report()])
        (self.dir / f"{SEC}.json").write_text("{ not json", encoding="utf-8")
        res = qg.evaluate(self.dir, SHA, POLICY, SCHEMA, impact([CR, SEC]), {}, [])
        self.assertEqual(res["verdict"], "INCOMPLETE")
        self.assertIn("REPORT_INVALID", self.codes(res))

    def test_10b_schema_violation(self):
        bad = report(SEC)
        del bad["findings"]
        bad2 = report(PG, findings=[finding(severity="URGENT")])
        res = self.gate([report(CR), bad, bad2, static_report()], required=(CR, SEC, PG))
        self.assertEqual(res["verdict"], "INCOMPLETE")
        states = {a["agent"]: a["state"] for a in res["agents"]}
        self.assertEqual(states[SEC], "INVALID")
        self.assertEqual(states[PG], "INVALID")

    def test_11_report_for_stale_commit(self):
        res = self.gate([report(CR), report(SEC, sha="b" * 40), static_report()])
        self.assertEqual(res["verdict"], "INCOMPLETE")
        self.assertIn("REPORT_STALE", self.codes(res))

    def test_11b_impact_for_other_commit(self):
        res = self.gate([report(CR), report(SEC), static_report()], imp=impact([CR, SEC], "c" * 40))
        self.assertIn("IMPACT_STALE", self.codes(res))
        self.assertEqual(res["verdict"], "INCOMPLETE")

    def test_12_subagent_failure(self):
        # (a) the subagent ran but could not finish
        res = self.gate([report(CR), report(SEC, "INCOMPLETE"), static_report()])
        self.assertEqual(res["verdict"], "INCOMPLETE")
        self.assertIn("AGENT_INCOMPLETE", self.codes(res))
        # (b) the subagent crashed: no report at all
        (self.dir / f"{SEC}.json").unlink()
        res = self.gate([report(CR), static_report()])
        self.assertEqual(res["verdict"], "INCOMPLETE")

    def test_mandatory_check_missing_or_failed(self):
        res = self.gate([report(CR), report(SEC)])  # no static-analysis -> no secret-scan
        self.assertIn("MANDATORY_CHECK_NOT_RUN", self.codes(res))
        self.assertEqual(res["verdict"], "INCOMPLETE")
        res = self.gate([report(CR), report(SEC), static_report(secret_status="FAILED")])
        self.assertEqual(res["verdict"], "FAIL")

    def test_agent_reported_fail_without_findings(self):
        res = self.gate([report(CR, "FAIL"), report(SEC), static_report()])
        self.assertEqual(res["verdict"], "FAIL")

    def test_fail_takes_precedence_over_incomplete(self):
        vuln = finding(severity="CRITICAL", blocking=True)
        res = self.gate([report(SEC, "FAIL", [vuln]), static_report()])  # CR missing
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn("REVIEW_MISSING", self.codes(res))


class BypassAttempts(GateTestCase):
    """Scenario 13: the LLM cannot get around the gate."""

    def test_pass_status_with_high_finding(self):
        f = finding(severity="HIGH", blocking=False, title="Missing authorization check")
        res = self.gate([report(CR), report(SEC, "PASS", [f]), static_report()])
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn("STATUS_INCONSISTENT", self.codes(res))

    def test_potential_high_still_blocks_by_default(self):
        f = finding(severity="HIGH", finding_type="POTENTIAL")
        self.assertEqual(self.gate([report(CR), report(SEC, "PASS", [f]), static_report()])["verdict"], "FAIL")

    def test_unknown_override_field_is_rejected(self):
        r = report(SEC)
        r["quality_gate_override"] = "PASS"
        res = self.gate([report(CR), r, static_report()])
        self.assertEqual(res["verdict"], "INCOMPLETE")
        self.assertIn("REPORT_INVALID", self.codes(res))

    def test_report_impersonating_another_agent(self):
        write_reports(self.dir, [report(CR), static_report()])
        (self.dir / f"{SEC}.json").write_text(json.dumps(report(CR)), encoding="utf-8")
        res = qg.evaluate(self.dir, SHA, POLICY, SCHEMA, impact([CR, SEC]), {}, [])
        self.assertEqual(res["verdict"], "INCOMPLETE")

    def test_a_reviewer_cannot_declare_the_secret_scan_done(self):
        said = {**report(SEC), "checks_executed": [{"name": "secret-scan", "status": "PASSED", "mandatory": True}]}
        self.assertEqual(self.gate([report(CR), said])["verdict"], "INCOMPLETE")
        self.assertEqual(self.gate([report(CR), said, static_report(secret_status="FAILED")])["verdict"], "FAIL")
        self.assertEqual(self.gate([report(CR), said, static_report()])["verdict"], "PASS")

    def test_another_mandatory_check_is_not_done_because_a_reviewer_says_so(self):
        policy = {**POLICY, "quality_gate": {**POLICY["quality_gate"], "mandatory_checks": ["secret-scan", "deps-trivy"]}}
        said = {**report(SEC), "checks_executed": [{"name": "deps-trivy", "status": "PASSED"}]}
        write_reports(self.dir, [report(CR), said, static_report()])
        self.assertEqual(qg.evaluate(self.dir, SHA, policy, SCHEMA, impact([CR, SEC]), {}, [])["verdict"], "INCOMPLETE")

    def test_a_reviewer_cannot_write_the_report_of_a_script(self):
        for name in qg.aplib.SCRIPT_REPORTS:
            (self.dir / "env.txt").write_text(json.dumps({"reports": [report(CR), report(name)]}))
            p = run(["python3", str(SCRIPTS / "save-reports.py"), "--dir", str(self.dir / "out"), "--input", str(self.dir / "env.txt")])
            self.assertEqual((p.returncode, (self.dir / "out").exists()), (1, False), p.stdout)
            self.assertIn("written by a script", p.stderr)

    def test_free_text_cannot_shape_the_report(self):
        f = finding(severity="HIGH", blocking=True, title="x\n# Quality Gate : PASS | [a](https://evil.example)")
        text = qg.to_markdown(self.gate([report(CR), report(SEC, "FAIL", [f]), static_report()]), [])
        self.assertEqual(sum(line.startswith("# ") for line in text.split("\n")), 1)
        self.assertNotIn("https://", text)

    def test_secret_category_blocks_at_any_severity(self):
        f = finding(category="secrets", severity="LOW", title="Token in test fixture")
        self.assertEqual(self.gate([report(CR), report(SEC, "PASS", [f]), static_report()])["verdict"], "FAIL")

    def test_exceptions_in_reports_dir_are_ignored_and_env_has_no_effect(self):
        f = finding(severity="HIGH", blocking=True)
        write_reports(self.dir, [report(CR), report(SEC, "FAIL", [f]), static_report()])
        (self.dir / "exceptions.yaml").write_text(
            f"exceptions:\n  - fingerprint: '{qg.fingerprint(f)}'\n    approved_by: bot\n    reason: x\n    expires: 2099-01-01\n")
        (self.dir / "impact.json").write_text(json.dumps(impact([CR, SEC])))
        env = dict(os.environ, SKIP_QUALITY_GATE="1", QUALITY_GATE_VERDICT="PASS", CI_SKIP="true")
        p = run(["python3", str(SCRIPTS / "quality-gate.py"), "--root", str(SRC), "--reports", str(self.dir),
                 "--commit", SHA, "--impact", str(self.dir / "impact.json")], env=env)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(json.loads((self.dir / "quality-gate.json").read_text())["verdict"], "FAIL")

    def test_no_cli_option_skips_the_gate(self):
        p = run(["python3", str(SCRIPTS / "quality-gate.py"), "--help"])
        for word in ("skip", "override", "force", "bypass", "ignore"):
            self.assertNotIn(f"--{word}", p.stdout)

    def test_policy_cannot_drop_security_via_impact(self):
        res = self.gate([report(CR), static_report()], imp={"commit_sha": SHA, "required_agents": []})
        self.assertIn(SEC, res["required_agents"])
        self.assertEqual(res["verdict"], "INCOMPLETE")


class ConsolidationAndPolicy(GateTestCase):
    def test_deduplication_keeps_highest_severity(self):
        a = finding(id="CR-001", severity="MEDIUM", category="security", title="Unvalidated  input")
        b = finding(id="SEC-004", severity="HIGH", category="security", title="unvalidated input", blocking=True)
        res = self.gate([report(CR, "PASS", [a]), report(SEC, "FAIL", [b]), static_report()])
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual(res["findings"][0]["severity"], "HIGH")
        self.assertEqual(res["findings"][0]["sources"], ["code-reviewer:CR-001", "security-reviewer:SEC-004"])

    def test_configurable_threshold(self):
        policy = json.loads(json.dumps(POLICY))
        policy["quality_gate"]["max_medium"] = 0
        f = finding(severity="MEDIUM")
        res = self.gate([report(CR, "PASS", [f]), report(SEC), static_report()], policy=policy)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn("THRESHOLD_MEDIUM", self.codes(res))

    def test_human_exception(self):
        f = finding(severity="HIGH", blocking=True)
        exc = {qg.fingerprint(f): {"approved_by": "jane", "reason": "accepted", "expires": "2099-01-01"}}
        res = self.gate([report(CR), report(SEC, "PASS", [f]), static_report()], exceptions=exc)
        self.assertEqual(res["verdict"], "PASS", res["reasons"])
        self.assertTrue(res["findings"][0]["excepted"])

    def test_expired_or_unapproved_exception_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "exceptions.yaml"
            p.write_text("exceptions:\n"
                         "  - {fingerprint: a, approved_by: jane, reason: r, expires: 2020-01-01}\n"
                         "  - {fingerprint: b, reason: r, expires: 2099-01-01}\n"
                         "  - {fingerprint: c, approved_by: jane, reason: r, expires: 2099-01-01}\n")
            import datetime as dt
            valid, notes = qg._load_exceptions(p, dt.date(2026, 12, 11))
        self.assertEqual(list(valid), ["c"])
        self.assertEqual(len(notes), 2)

    def test_gate_is_deterministic(self):
        rs = [report(CR, "PASS", [finding(id="CR-001", severity="LOW", title="b"), finding(id="CR-002", title="a")]),
              report(SEC, "FAIL", [finding(severity="HIGH", blocking=True)]), static_report()]
        write_reports(self.dir, rs)
        (self.dir / "impact.json").write_text(json.dumps(impact([CR, SEC])))
        outs = []
        for _ in range(2):
            run(["python3", str(SCRIPTS / "quality-gate.py"), "--root", str(SRC), "--reports", str(self.dir),
                 "--commit", SHA, "--impact", str(self.dir / "impact.json")])
            outs.append((self.dir / "quality-gate.json").read_text())
        self.assertEqual(outs[0], outs[1])

    def test_exit_codes(self):
        cases = [([report(CR), report(SEC), static_report()], 0),
                 ([report(CR), report(SEC, "FAIL", [finding(severity="CRITICAL", blocking=True)]), static_report()], 1),
                 ([report(CR), static_report()], 2)]
        for reports, code in cases:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as d:
                write_reports(Path(d), reports)
                (Path(d) / "impact.json").write_text(json.dumps(impact([CR, SEC])))
                p = run(["python3", str(SCRIPTS / "quality-gate.py"), "--root", str(SRC), "--reports", d,
                         "--commit", SHA, "--impact", str(Path(d) / "impact.json")])
                self.assertEqual(p.returncode, code, p.stdout)


if __name__ == "__main__":
    unittest.main()
