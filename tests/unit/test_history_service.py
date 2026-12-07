"""Unit tests for app.services.history_service.HistoryService."""

import unittest
from unittest.mock import MagicMock

try:
    from app.services.history_service import HistoryService
    from crag.db import CRAGDatabase
    HISTORY_SERVICE_AVAILABLE = True
except ImportError:
    HistoryService = None
    CRAGDatabase = None
    HISTORY_SERVICE_AVAILABLE = False


@unittest.skipUnless(HISTORY_SERVICE_AVAILABLE, "HistoryService requires crag dependencies")
class TestHistoryService(unittest.TestCase):
    """Unit tests for HistoryService."""

    def setUp(self):
        self.db = MagicMock(spec=CRAGDatabase)
        self.service = HistoryService(db=self.db)

    def test_list_reviews(self):
        """Test list_reviews returns reviews from the database."""
        mock_rows = [
            {
                "id": "rev-1",
                "repository_id": "repo-1",
                "repository_path": "/tmp/repo",
                "workflow": "diff",
                "verdict": "vulnerable",
                "confidence": 0.9,
                "severity": "HIGH",
                "cwe_id": "CWE-89",
                "file_path": "app.py",
                "line_number": 10,
                "llm_reasoning": "SQL injection",
                "llm_conclusion": "Fix it",
                "evidence_citations": '["app.py:10-20"]',
                "verification_status": "unverified",
                "created_at": "2026-12-07T10:00:00",
            },
            {
                "id": "rev-2",
                "repository_id": "repo-1",
                "repository_path": "/tmp/repo",
                "workflow": "finding",
                "verdict": "false_positive",
                "confidence": 0.7,
                "severity": "LOW",
                "cwe_id": "CWE-79",
                "file_path": "server.js",
                "line_number": 50,
                "llm_reasoning": "Input is sanitized",
                "llm_conclusion": "Not a vulnerability",
                "evidence_citations": '["server.js:50-60"]',
                "verification_status": "verified",
                "created_at": "2026-12-07T09:00:00",
            },
        ]
        self.db.list_reviews.return_value = mock_rows

        reviews = self.service.list_reviews(repository_id="repo-1", limit=10)

        self.assertEqual(len(reviews), 2)
        self.assertEqual(reviews[0].review_id, "rev-1")
        self.assertEqual(reviews[1].review_id, "rev-2")
        self.assertEqual(reviews[0].llm_review.verdict, "vulnerable")
        self.assertEqual(reviews[1].llm_review.verdict, "false_positive")

        self.db.list_reviews.assert_called_once_with(
            repository_id="repo-1", limit=10, offset=0
        )

    def test_get_review(self):
        """Test get_review retrieves a persisted review."""
        mock_row = {
            "id": "rev-789",
            "repository_id": "repo-1",
            "repository_path": "/tmp/test-repo",
            "workflow": "finding",
            "verdict": "vulnerable",
            "confidence": 0.88,
            "severity": "HIGH",
            "cwe_id": "CWE-89",
            "file_path": "app.py",
            "line_number": 42,
            "llm_reasoning": "SQL injection detected",
            "llm_conclusion": "Fix with parameterized query",
            "evidence_citations": '["app.py:10-20"]',
            "verification_status": "unverified",
            "created_at": "2026-12-07T10:00:00",
        }
        self.db.get_review.return_value = mock_row

        result = self.service.get_review("rev-789")

        self.assertIsNotNone(result)
        self.assertEqual(result.review_id, "rev-789")
        self.assertEqual(result.repository_id, "repo-1")
        self.assertEqual(result.workflow, "finding")
        self.assertEqual(result.llm_review.verdict, "vulnerable")
        self.assertEqual(result.llm_review.confidence, 0.88)
        self.assertEqual(result.llm_review.evidence_citations, ["app.py:10-20"])

    def test_get_review_not_found(self):
        """Test get_review returns None for non-existent review."""
        self.db.get_review.return_value = None
        result = self.service.get_review("rev-nonexistent")
        self.assertIsNone(result)
