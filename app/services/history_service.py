"""History service: review session history from SQLite.

Provides listing and retrieval of persisted review sessions for the history
screen. Reviews are distinct from scans (one-off static analysis) and
retrieval evaluation logs (telemetry).
"""

import json
from typing import Any, Dict, List, Optional

from crag.db import CRAGDatabase

from .result import ReviewResult


class HistoryService:
    """Read-only access to persisted review sessions."""

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def list_reviews(
        self,
        repository_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[ReviewResult]:
        rows = self.db.list_reviews(
            repository_id=repository_id, limit=limit, offset=offset
        )
        return [self._row_to_review_result(r) for r in rows]

    def get_review(self, review_id: str) -> Optional[ReviewResult]:
        row = self.db.get_review(review_id)
        if not row:
            return None
        return self._row_to_review_result(row)

    @staticmethod
    def _row_to_review_result(row: Dict[str, Any]) -> ReviewResult:
        from .result import LLMReviewResult

        evidence_citations = row.get("evidence_citations") or []
        if isinstance(evidence_citations, str):
            try:
                evidence_citations = json.loads(evidence_citations)
            except json.JSONDecodeError:
                evidence_citations = []

        return ReviewResult(
            review_id=row.get("id", ""),
            repository_id=row.get("repository_id", ""),
            repository_path=row.get("repository_path", ""),
            workflow=row.get("workflow", ""),
            query_terms=[],
            retrieval_state="",
            retrieval_score=row.get("confidence", 0.0) or 0.0,
            correction_rounds=0,
            context=[],
            llm_review=LLMReviewResult(
                verdict=row.get("verdict", "uncertain"),
                confidence=row.get("confidence", 0.0) or 0.0,
                reasoning=row.get("llm_reasoning", ""),
                evidence_citations=evidence_citations,
                conclusion=row.get("llm_conclusion", ""),
                is_supported_by_evidence=row.get("verification_status")
                == "verified",
            ),
            evidence_citations=evidence_citations,
            evaluation={},
            created_at=row.get("created_at", ""),
        )
