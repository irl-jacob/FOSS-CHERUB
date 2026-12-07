"""Unit tests for app.services.result dataclasses."""

import unittest

from app.services.result import (
    CodeUnitResult,
    FindingResult,
    IndexResult,
    LLMReviewResult,
    ReviewRecord,
    ReviewResult,
    ScanResult,
)


class TestResultDataclasses(unittest.TestCase):
    """Test that result dataclasses instantiate correctly with defaults."""

    def test_code_unit_result_defaults(self):
        unit = CodeUnitResult(
            repository_id="repo-1",
            path="app.py",
            language="python",
            unit_type="function",
            start_line=1,
            end_line=10,
            content="def foo(): pass",
        )
        self.assertEqual(unit.repository_id, "repo-1")
        self.assertEqual(unit.path, "app.py")
        self.assertEqual(unit.unit_type, "function")
        self.assertEqual(unit.selection_reasons, [])
        self.assertEqual(unit.score_lexical, 0.0)
        self.assertEqual(unit.score_semantic, 0.0)
        self.assertEqual(unit.score_structural, 0.0)
        self.assertEqual(unit.score_historical, 0.0)
        self.assertEqual(unit.rank_rrf, 0.0)

    def test_llm_review_result_defaults(self):
        review = LLMReviewResult()
        self.assertEqual(review.verdict, "uncertain")
        self.assertEqual(review.confidence, 0.0)
        self.assertEqual(review.reasoning, "")
        self.assertEqual(review.evidence_citations, [])
        self.assertEqual(review.conclusion, "")
        self.assertFalse(review.is_supported_by_evidence)

    def test_review_result_defaults(self):
        review = ReviewResult()
        self.assertEqual(review.workflow, "")
        self.assertEqual(review.retrieval_state, "NOT_RETRIEVED")
        self.assertEqual(review.retrieval_score, 0.0)
        self.assertEqual(review.correction_rounds, 0)
        self.assertEqual(review.context, [])
        self.assertEqual(review.evidence_citations, [])
        self.assertEqual(review.evaluation, {})

    def test_review_result_now(self):
        review = ReviewResult.now()
        self.assertIsNotNone(review.created_at)
        self.assertIsInstance(review.created_at, str)

    def test_scan_result_defaults(self):
        scan = ScanResult()
        self.assertEqual(scan.status, "running")
        self.assertEqual(scan.findings, [])
        self.assertEqual(scan.stats, {})

    def test_index_result_defaults(self):
        index = IndexResult()
        self.assertEqual(index.files_total, 0)
        self.assertEqual(index.files_indexed, 0)
        self.assertEqual(index.files_skipped, 0)
        self.assertEqual(index.files_deleted, 0)
        self.assertEqual(index.units_created, 0)
        self.assertEqual(index.symbols_created, 0)
        self.assertEqual(index.imports_created, 0)
        self.assertEqual(index.calls_created, 0)
        self.assertEqual(index.fts_rows, 0)

    def test_finding_result_defaults(self):
        finding = FindingResult()
        self.assertEqual(finding.source, "")
        self.assertEqual(finding.retrieval_state, "NOT_RETRIEVED")
        self.assertEqual(finding.evidence_ids, [])
        self.assertEqual(finding.verification_status, "unverified")

    def test_review_record_defaults(self):
        record = ReviewRecord()
        self.assertEqual(record.workflow, "")
        self.assertEqual(record.status, "")
        self.assertIsNone(record.severity)
        self.assertIsNone(record.cwe_id)
        self.assertIsNone(record.file_path)
        self.assertIsNone(record.line_number)


if __name__ == "__main__":
    unittest.main()
