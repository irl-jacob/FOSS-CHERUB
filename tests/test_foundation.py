"""Foundation smoke tests for imports, security module, extractor, and benchmarks."""

import os
import unittest


class TestFoundation(unittest.TestCase):
    def test_crag_security_not_shadowed(self):
        import crag.security as sec

        self.assertTrue(sec.__file__.endswith(os.path.join("crag", "security.py")))
        self.assertTrue(hasattr(sec, "is_authorized_root"))
        self.assertTrue(hasattr(sec, "validate_path"))
        self.assertTrue(hasattr(sec, "redact_snippet"))
        self.assertTrue(hasattr(sec, "sanitize_for_telemetry"))

    def test_tree_sitter_extractor_handles_missing_parsers_gracefully(self):
        from crag.indexing.tree_sitter_extractor import (
            TREE_SITTER_AVAILABLE,
            TreeSitterExtractor,
        )

        extractor = TreeSitterExtractor()
        if not TREE_SITTER_AVAILABLE:
            self.assertFalse(extractor.available)
            self.assertIsNotNone(extractor.unavailable_reason)
            self.assertIn("Tree-sitter parsers are unavailable", extractor.unavailable_reason)

    def test_cli_imports_cleanly(self):
        try:
            import cli.__main__ as cli_main
        except ModuleNotFoundError as exc:
            self.skipTest(f"Runtime dependency not installed in active Python: {exc}")

        self.assertTrue(callable(cli_main.main))

    def test_benchmark_fixture_dir_exists(self):
        try:
            from tests.benchmark.baselines import FIXTURE_DIR, FIXTURES
        except ModuleNotFoundError as exc:
            self.skipTest(f"Runtime dependency not installed in active Python: {exc}")

        self.assertTrue(os.path.isdir(FIXTURE_DIR), f"Missing FIXTURE_DIR: {FIXTURE_DIR}")
        for name in FIXTURES:
            self.assertTrue(
                os.path.isdir(os.path.join(FIXTURE_DIR, name)),
                f"Missing fixture: {name}",
            )

    def test_recall_at_k_matches_file_path(self):
        # Test compute_recall_at_k directly without requiring optional pydantic/rag deps
        # by importing only if available; otherwise verify the implementation logic
        try:
            from tests.benchmark.harness import RetrievalBenchmark
        except ImportError:
            self.skipTest("Optional CRAG dependencies (e.g. pydantic) not installed")

        bench = RetrievalBenchmark.__new__(RetrievalBenchmark)
        retrieved = [
            {"path": "app.py", "start_line": 10, "end_line": 20},
            {"path": "db.py", "start_line": 1, "end_line": 5},
        ]
        recall = bench.compute_recall_at_k(retrieved, ["app.py::get_user"], k=2)
        self.assertEqual(recall, 1.0)


if __name__ == "__main__":
    unittest.main()
