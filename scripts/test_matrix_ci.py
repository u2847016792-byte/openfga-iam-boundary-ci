"""Tests for the CI gate, independent of historical OpenFGA evidence."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import matrix_ci


class MatrixCITest(unittest.TestCase):
    def test_matrix_edit_requires_fresh_mutation_binding(self):
        catalog = matrix_ci.load_json(matrix_ci.CATALOG)
        self.assertEqual(matrix_ci.validate(catalog)["scenarios"], 51)
        catalog["matrices"][0]["obligation"] += " Changed rule."
        with self.assertRaisesRegex(ValueError, "stale mutation probe"):
            matrix_ci.validate(catalog)

    def test_missing_result_cannot_pass(self):
        catalog = matrix_ci.load_json(matrix_ci.CATALOG)
        ids = list(matrix_ci.scenario_index(catalog))
        revision = catalog["project"]["commit"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for index, name in enumerate(matrix_ci.EVIDENCE_FILES):
                results = [{"scenario_id": sid, "verdict": "PASS", "reason": "synthetic unit fixture"}
                           for sid in ids] if index == 0 else []
                matrix_ci.write_json(root / name, {"commit": revision, "results": results})
            args = argparse.Namespace(evidence_dir=str(root), revision=revision,
                                      out=str(root / "report.json"), markdown=str(root / "report.md"))
            self.assertTrue(matrix_ci.aggregate(args)["passed"])
            doc = matrix_ci.load_json(root / matrix_ci.EVIDENCE_FILES[0])
            doc["results"].pop()
            matrix_ci.write_json(root / matrix_ci.EVIDENCE_FILES[0], doc)
            result = matrix_ci.aggregate(args)
            self.assertFalse(result["complete"])
            self.assertFalse(result["passed"])
            self.assertIn("missing scenarios", " ".join(result["errors"]))

    def test_exact_source_change_needs_decision(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base, head = root / "base", root / "head"
            for directory, contents in ((base, "original"), (head, "modified")):
                (directory / "pkg/server").mkdir(parents=True)
                (directory / "pkg/server/stores.go").write_text(contents)
                subprocess.run(["git", "init", "-q", str(directory)], check=True)
                subprocess.run(["git", "-C", str(directory), "add", "pkg/server/stores.go"], check=True)
            decisions = root / "decisions.json"
            matrix_ci.write_json(decisions, {"schema_version": "1.0", "decisions": []})
            args = argparse.Namespace(base_source=str(base), head_source=str(head),
                                      base_revision="b" * 40, head_revision="h" * 40,
                                      base_catalog=str(matrix_ci.CATALOG), decisions=str(decisions),
                                      out=str(root / "review.json"))
            review = matrix_ci.review(args)
            self.assertEqual(review["review_required_count"], 1)
            change = review["changes"][0]
            matrix_ci.write_json(decisions, {"schema_version": "1.0", "decisions": [{
                "path": change["path"], "kind": change["kind"],
                "before_sha256": change["before_sha256"], "after_sha256": change["after_sha256"],
                "resolution": "existing_rule", "rationale": "The ListStores negative scenario checks empty permitted IDs.",
                "matrix_ids": ["FGA-LIST-STORES-01"], "scenario_ids": ["FGA-LIST-STORES-01-N1"]
            }]})
            self.assertTrue(matrix_ci.review(args)["complete"])
            (head / "pkg/server/stores.go").write_text("changed again")
            self.assertEqual(matrix_ci.review(args)["review_required_count"], 1)


if __name__ == "__main__":
    unittest.main()
