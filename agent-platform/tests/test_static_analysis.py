"""Built-in deterministic secret scan."""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import SCRIPTS, SRC, aplib, run

sa = aplib.load_script("run-static-analysis")
SEC_POLICY = aplib.load_yaml(SRC / "agent-platform/policies/security-policy.yaml")
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"          # built at runtime: no literal secret in the repo
FAKE_PG = "postgres://admin:" + "s3cretpass@db.internal:5432/app"


class SecretScan(unittest.TestCase):
    def test_detects_and_redacts(self):
        changes = [{"path": "src/config.ts", "status": "modified",
                    "added": [f"const k = '{FAKE_AWS}';", f"const url = '{FAKE_PG}';"]}]
        findings, check = sa.secret_scan(changes, SEC_POLICY)
        self.assertEqual(check["status"], "FAILED")
        self.assertEqual(len(findings), 2)
        blob = json.dumps(findings)
        self.assertNotIn(FAKE_AWS, blob)
        self.assertNotIn("s3cretpass", blob)
        self.assertTrue(all(f["category"] == "secrets" and f["blocking"] for f in findings))

    def test_clean_change_passes(self):
        _, check = sa.secret_scan([{"path": "a.ts", "status": "added",
                                    "added": ["const key = process.env.API_KEY;"]}], SEC_POLICY)
        self.assertEqual(check["status"], "PASSED")

    def test_cli_report_is_schema_valid(self):
        with tempfile.TemporaryDirectory() as d:
            changes = Path(d) / "c.json"
            changes.write_text(json.dumps({"commit_sha": "a" * 40, "changes": [
                {"path": "src/a.ts", "status": "added", "added": [f"x = '{FAKE_AWS}'"]}]}))
            out = Path(d) / "static-analysis.json"
            p = run(["python3", str(SCRIPTS / "run-static-analysis.py"), "--root", str(SRC),
                     "--changes-json", str(changes), "--no-external", "--out", str(out)])
            self.assertEqual(p.returncode, 0, p.stderr)
            rep = json.loads(out.read_text())
            schema = aplib.load_json(SRC / "agent-platform/schemas/review-result.schema.json")
            self.assertEqual(aplib.validate(rep, schema), [])
            self.assertEqual(rep["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
