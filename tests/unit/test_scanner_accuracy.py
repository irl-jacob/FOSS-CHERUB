"""Regression gate for scanner fixture accuracy."""

import tempfile
from pathlib import Path
import unittest

from scanner.native_python import scan_python

from tests.benchmark.scanner_accuracy import evaluate


class TestScannerAccuracy(unittest.TestCase):
    def test_coverage_for_empty_and_partial_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(scan_python(directory)[1]["python_files_found"], 0)
            (root / "broken.py").write_text("def (")
            (root / "ok.py").write_text("pass")
            (root / "example.js").touch()
            (root / ".venv").mkdir()
            (root / ".venv" / "ignored.py").touch()
            findings, coverage, warnings = scan_python(directory)
            self.assertEqual(findings, [])
            self.assertEqual(coverage["python_files_found"], 2)
            self.assertEqual(coverage["python_files_scanned"], 1)
            self.assertEqual(coverage["python_files_skipped"], 1)
            self.assertEqual(coverage["unsupported_languages"], ["js"])
            self.assertEqual(len(warnings), 2)

    def test_native_python_fixtures(self):
        result = evaluate()
        self.assertEqual(result["true_positives"], 7)
        self.assertEqual(result["false_positives"], 0, result["unexpected"])
        self.assertEqual(result["false_negatives"], 0, result["missed"])
        self.assertEqual(set(result["engines"].values()), {"native-python"})


if __name__ == "__main__":
    unittest.main()
