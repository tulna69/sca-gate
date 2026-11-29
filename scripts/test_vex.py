"""Unit test cho vexlint. Chạy: ./run.sh test"""
import copy
import datetime as dt
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import vexlint  # noqa: E402

OK = {"@context": "https://openvex.dev/ns/v0.2.0", "author": "security-team", "timestamp": "2026-11-28T00:00:00Z",
      "statements": [{"vulnerability": {"name": "CVE-2016-10541", "aliases": ["GHSA-qg8p-v9q4-gh34"]},
                      "products": [{"@id": "pkg:npm/shell-quote@1.6.0"}], "status": "not_affected",
                      "justification": "vulnerable_code_not_in_execute_path",
                      "impact_statement": "Chỉ dùng trong script build, không nhận input người dùng", "timestamp": "2026-11-28T00:00:00Z"}]}
MATCH = {"vulnerability": {"id": "GHSA-qg8p-v9q4-gh34"}, "relatedVulnerabilities": [{"id": "CVE-2016-10541"}],
         "artifact": {"name": "shell-quote", "version": "1.6.0", "purl": "pkg:npm/shell-quote@1.6.0"},
         "appliedIgnoreRules": [{"namespace": "vex", "vex-status": "not_affected"}]}


def bad(**kw):
    d = copy.deepcopy(OK)
    d["statements"][0].update(kw)
    return d


class Lint(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(vexlint.lint(OK), [])

    def test_affected_rejected(self):
        self.assertTrue(vexlint.lint(bad(status="affected")))

    def test_bad_justification(self):
        self.assertTrue(vexlint.lint(bad(justification="because")))

    def test_needs_evidence(self):
        self.assertTrue(vexlint.lint(bad(impact_statement="ok")))

    def test_product_must_pin_version(self):
        self.assertTrue(vexlint.lint(bad(products=[{"@id": "pkg:npm/shell-quote"}])))

    def test_empty(self):
        self.assertTrue(vexlint.lint({"@context": "https://openvex.dev/ns/v0.2.0", "author": "a", "timestamp": "t", "statements": []}))


class Report(unittest.TestCase):
    def test_applied(self):
        lines, stale, old = vexlint.report(OK, {"ignoredMatches": [MATCH]}, dt.date(2026, 12, 1))
        self.assertEqual((len(lines), stale, old), (1, [], []))

    def test_stale_when_version_changed(self):
        lines, stale, _ = vexlint.report(OK, {"ignoredMatches": []}, dt.date(2026, 12, 1))
        self.assertEqual((lines, len(stale)), ([], 1))

    def test_review_after_180_days(self):
        _, _, old = vexlint.report(OK, {"ignoredMatches": [MATCH]}, dt.date(2027, 6, 1))
        self.assertEqual(len(old), 1)


if __name__ == "__main__":
    unittest.main()
