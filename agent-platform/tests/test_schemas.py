"""JSON contracts: schemas are valid, and the built-in validator agrees with
the reference `jsonschema` implementation (when installed)."""
import copy
import unittest

from helpers import SRC, aplib, finding, report, static_report

REVIEW = aplib.load_json(SRC / "agent-platform/schemas/review-result.schema.json")
GATE = aplib.load_json(SRC / "agent-platform/schemas/quality-gate.schema.json")
try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None


def samples():
    good = [report("code-reviewer"), static_report(),
            report("security-reviewer", "FAIL", [finding(severity="HIGH", blocking=True, cwe="CWE-89")])]
    bad = []
    for mutate in (lambda r: r.pop("summary"), lambda r: r.update(status="OK"),
                   lambda r: r.update(extra=1), lambda r: r.update(tier=9),
                   lambda r: r.update(commit_sha="not-a-sha"),
                   lambda r: r["findings"].append(finding(severity="SEVERE")),
                   lambda r: r["findings"].append(dict(finding(), line=0)),
                   lambda r: r["checks_executed"].append({"name": "x", "status": "DONE"})):
        r = copy.deepcopy(report("security-reviewer"))
        mutate(r)
        bad.append(r)
    return good, bad


class Schemas(unittest.TestCase):
    def test_only_supported_keywords(self):
        self.assertEqual(aplib.unsupported_keywords(REVIEW), [])
        self.assertEqual(aplib.unsupported_keywords(GATE), [])

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_schemas_are_valid_draft_2020_12(self):
        jsonschema.Draft202012Validator.check_schema(REVIEW)
        jsonschema.Draft202012Validator.check_schema(GATE)

    def test_builtin_validator(self):
        good, bad = samples()
        for r in good:
            self.assertEqual(aplib.validate(r, REVIEW), [])
        for r in bad:
            self.assertTrue(aplib.validate(r, REVIEW), r)

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_builtin_agrees_with_reference(self):
        good, bad = samples()
        v = jsonschema.Draft202012Validator(REVIEW)
        for r in good + bad:
            self.assertEqual(v.is_valid(r), not aplib.validate(r, REVIEW), r)


if __name__ == "__main__":
    unittest.main()
