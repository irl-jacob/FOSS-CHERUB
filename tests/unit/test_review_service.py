"""Unit tests for app.services.review_service.ReviewService."""

import json
import unittest
from unittest.mock import MagicMock

# ReviewService imports crag.pipeline which imports crag.schemas which needs pydantic.
# Skip if pydantic is not installed.
try:
    from app.services.review_service import ReviewService
    from app.services.result import LLMReviewResult, ReviewResult
    REVIEW_SERVICE_AVAILABLE = True
except ImportError:
    LLMReviewResult = None
    ReviewResult = None
    REVIEW_SERVICE_AVAILABLE = False


@unittest.skipUnless(REVIEW_SERVICE_AVAILABLE, "ReviewService requires pydantic")
class TestReviewService(unittest.TestCase):
    """Unit tests for ReviewService."""

    def setUp(self):
        self.db = MagicMock()
        self.db.get_or_create_repository.return_value = "repo-1"
        self.pipeline = MagicMock()
        self.service = ReviewService(db=self.db, pipeline=self.pipeline)

    def test_review_diff_by_path(self):
        """Test review_diff_by_path calls pipeline and builds result."""
        mock_result = {
            "review_id": "rev-123",
            "repository_id": "repo-1",
            "workflow": "diff",
            "query_terms": ["sql", "injection"],
            "retrieval_state": "CORRECT",
            "retrieval_score": 0.85,
            "correction_rounds": 1,
            "context": [
                {
                    "unit_id": 1,
                    "repository_id": "repo-1",
                    "snapshot_id": "snap-1",
                    "path": "app.py",
                    "language": "python",
                    "unit_type": "function",
                    "name": "login",
                    "qualified_name": "app.login",
                    "scope": None,
                    "start_line": 10,
                    "end_line": 20,
                    "content": "def login(): pass",
                    "content_hash": "abc123",
                    "file_hash": "file123",
                    "ast_type": "function_definition",
                    "parent_unit_id": None,
                    "selection_reasons": ["semantic:match"],
                    "source_path": "semantic",
                    "score_lexical": 0.8,
                    "score_semantic": 0.9,
                    "score_structural": 0.7,
                    "score_historical": 0.5,
                    "rank_rrf": 0.85,
                },
            ],
            "llm_review": {
                "verdict": "vulnerable",
                "confidence": 0.92,
                "reasoning": "SQL injection via string concatenation",
                "evidence_citations": ["app.py:10-20"],
                "is_supported_by_evidence": True,
            },
            "evidence_citations": ["app.py:10-20"],
            "evaluation": {
                "state": "CORRECT",
                "signals": {"lexical": 0.8, "semantic": 0.9},
                "coverage_ratio": 0.9,
                "provenance_complete": True,
            },
            "created_at": "2026-12-07T10:00:00",
        }
        self.pipeline.review_diff.return_value = mock_result

        result = self.service.review_diff_by_path(
            repo_path="/tmp/test-repo",
            diff_text="+ cursor.execute(query)",
            changed_files=["app.py"],
        )

        self.assertIsInstance(result, ReviewResult)
        self.assertEqual(result.review_id, "rev-123")
        self.assertEqual(result.workflow, "diff")
        self.assertEqual(result.retrieval_state, "CORRECT")
        self.assertEqual(len(result.context), 1)
        self.assertEqual(result.context[0].path, "app.py")
        self.assertEqual(result.llm_review.verdict, "vulnerable")
        self.assertFalse(result.llm_review.is_supported_by_evidence)

        # Verify pipeline was called correctly
        self.pipeline.review_diff.assert_called_once()
        call_kwargs = self.pipeline.review_diff.call_args[1]
        self.assertEqual(call_kwargs["repository_id"], "repo-1")
        self.assertEqual(call_kwargs["diff_text"], "+ cursor.execute(query)")
        self.assertEqual(call_kwargs["changed_files"], ["app.py"])

    def test_review_finding_by_path(self):
        """Test review_finding_by_path calls pipeline and builds result."""
        mock_result = {
            "review_id": "rev-456",
            "repository_id": "repo-1",
            "workflow": "finding",
            "query_terms": ["sql", "injection"],
            "retrieval_state": "AMBIGUOUS",
            "retrieval_score": 0.55,
            "correction_rounds": 2,
            "context": [],
            "llm_review": {
                "verdict": "uncertain",
                "confidence": 0.45,
                "reasoning": "Insufficient evidence",
                "evidence_citations": [],
                "is_supported_by_evidence": False,
            },
            "evidence_citations": [],
            "evaluation": {
                "state": "AMBIGUOUS",
                "signals": {"lexical": 0.4, "semantic": 0.3},
                "coverage_ratio": 0.4,
                "provenance_complete": False,
            },
            "created_at": "2026-12-07T11:00:00",
        }
        self.pipeline.review_finding.return_value = mock_result

        finding = {
            "cwe_id": "CWE-89",
            "message": "SQL injection via string concatenation",
            "code_snippet": "cursor.execute(query)",
            "taint_flow": "user_input -> cursor.execute",
        }

        result = self.service.review_finding_by_path(
            repo_path="/tmp/test-repo",
            finding=finding,
        )

        self.assertIsInstance(result, ReviewResult)
        self.assertEqual(result.review_id, "rev-456")
        self.assertEqual(result.workflow, "finding")
        self.assertEqual(result.retrieval_state, "AMBIGUOUS")

        # Verify pipeline was called correctly
        self.pipeline.review_finding.assert_called_once()
        call_kwargs = self.pipeline.review_finding.call_args[1]
        self.assertEqual(call_kwargs["repository_id"], "repo-1")
        self.assertEqual(call_kwargs["finding"], finding)

    def test_persist_review(self):
        """Test persist_review persists to the reviews table."""
        review = ReviewResult(
            review_id="rev-999",
            repository_id="repo-1",
            repository_path="/tmp/test-repo",
            workflow="diff",
            query_terms=["sql"],
            retrieval_state="CORRECT",
            retrieval_score=0.85,
            correction_rounds=1,
            context=[],
            llm_review=LLMReviewResult(
                verdict="vulnerable",
                confidence=0.95,
                reasoning="SQL injection via string concatenation",
                evidence_citations=["app.py:10-20"],
                conclusion="SQL injection via string concatenation",
                is_supported_by_evidence=True,
            ),
            evidence_citations=["app.py:10-20"],
            evaluation={"state": "CORRECT"},
            created_at="2026-12-07T10:00:00",
        )

        review_id = self.service.persist_review(review)

        self.assertEqual(review_id, "rev-999")
        self.db.update_review.assert_called_once()
        call_kwargs = self.db.update_review.call_args[1]
        self.assertEqual(call_kwargs["verdict"], "vulnerable")
        self.assertEqual(call_kwargs["confidence"], 0.95)
        self.assertEqual(call_kwargs["evidence_citations"], ["app.py:10-20"])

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
            "evidence_citations": json.dumps(["app.py:10-20"]),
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

    def test_list_reviews(self):
        """Test list_reviews returns a list of ReviewResult."""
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
                "evidence_citations": json.dumps(["app.py:10-20"]),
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
                "evidence_citations": json.dumps(["server.js:50-60"]),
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


if __name__ == "__main__":
    unittest.main()


class TestReviewGenerationLimit(unittest.TestCase):
    def test_review_has_a_finite_output_budget(self):
        from unittest.mock import AsyncMock
        from crag.review import Reviewer
        model = MagicMock()
        model.complete = AsyncMock(return_value="VERDICT: uncertain\nREASONING: Needs more evidence")
        Reviewer(MagicMock(), chat_model=model).review({}, [], "repository")
        self.assertEqual(model.complete.await_args.kwargs["max_tokens"], 1500)

    def test_invalid_live_model_verdict_is_uncertain(self):
        from crag.review import Reviewer
        result = Reviewer(MagicMock())._parse_response(
            "VERDICT: vulnerable / false_positive / uncertain\n"
            "CONFIDENCE: 0.75\nREASONING: Contradictory output\nSUPPORTED_BY_EVIDENCE: true"
        )
        self.assertEqual(result["verdict"], "uncertain")
        self.assertEqual(result["confidence"], 0)
        self.assertFalse(result["is_supported_by_evidence"])

    def test_unstructured_live_response_reports_missing_reasoning(self):
        from crag.review import Reviewer
        result = Reviewer(MagicMock())._parse_response("I cannot provide the requested format.")
        self.assertEqual(result["verdict"], "uncertain")
        self.assertIn("reasoning", result["reasoning"].lower())
        self.assertFalse(result["is_supported_by_evidence"])
