"""Review service: orchestrates CRAG review pipelines and persists sessions.

Both the CLI and the TUI call into this service. Neither presentation layer
instantiates the scanner, CRAG pipeline, or database adapter directly.
"""

import json
from typing import Any, Dict, List, Optional

from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline

from .result import CodeUnitResult, LLMReviewResult, ReviewResult


class ReviewService:
    """High-level review orchestration.

    Wraps ``CRAGPipeline.review_diff`` / ``review_finding`` and persists each
    review session to the dedicated ``reviews`` table (decision #8: review
    sessions are distinct from scans and retrieval telemetry).
    """

    def __init__(self, db: CRAGDatabase, pipeline: CRAGPipeline):
        self.db = db
        self.pipeline = pipeline

    # ------------------------------------------------------------------
    # Workflow A: diff-driven general review
    # ------------------------------------------------------------------
    def review_diff(
        self,
        repository_id: str,
        repository_path: str,
        diff_text: str,
        changed_files: List[str],
    ) -> ReviewResult:
        result = self.pipeline.review_diff(
            repository_id=repository_id,
            diff_text=diff_text,
            changed_files=changed_files,
        )
        return self._build_review_result(
            repository_id=repository_id,
            repository_path=repository_path,
            workflow="diff",
            result=result,
        )

    # ------------------------------------------------------------------
    # Workflow B: finding-driven investigation
    # ------------------------------------------------------------------
    def review_finding(
        self,
        repository_id: str,
        repository_path: str,
        finding: Dict[str, Any],
    ) -> ReviewResult:
        result = self.pipeline.review_finding(
            repository_id=repository_id,
            finding=finding,
        )
        return self._build_review_result(
            repository_id=repository_id,
            repository_path=repository_path,
            workflow="finding",
            result=result,
        )

    def review_diff_by_path(
        self,
        repo_path: str,
        diff_text: str,
        changed_files: List[str],
    ) -> ReviewResult:
        """Review changed code by repository path (convenience wrapper)."""
        repository_id = self.db.get_or_create_repository(repo_path)
        return self.review_diff(
            repository_id=repository_id,
            repository_path=repo_path,
            diff_text=diff_text,
            changed_files=changed_files,
        )

    def review_finding_by_path(
        self,
        repo_path: str,
        finding: Dict[str, Any],
    ) -> ReviewResult:
        """Review a finding by repository path (convenience wrapper)."""
        repository_id = self.db.get_or_create_repository(repo_path)
        return self.review_finding(
            repository_id=repository_id,
            repository_path=repo_path,
            finding=finding,
        )

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def persist_review(self, review: ReviewResult) -> str:
        """Persist a review session to the ``reviews`` table.

        Returns the review id.
        """
        review_id = self.db.create_review(
            repository_id=review.repository_id,
            repository_path=review.repository_path,
            workflow=review.workflow,
            status="completed",
            title=None,
            verdict=review.llm_review.verdict,
            confidence=review.llm_review.confidence,
            evidence_citations=review.evidence_citations,
            verification_status="unverified",
            completed_at=review.created_at,
        )
        review.review_id = review_id
        return review_id

    def get_review(self, review_id: str) -> Optional[ReviewResult]:
        row = self.db.get_review(review_id)
        if not row:
            return None
        return self._row_to_review_result(row)

    def list_reviews(
        self,
        repository_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[ReviewResult]:
        rows = self.db.list_reviews(repository_id=repository_id, limit=limit, offset=offset)
        return [self._row_to_review_result(r) for r in rows]

    # ------------------------------------------------------------------
    # Internal mapping
    # ------------------------------------------------------------------
    def _build_review_result(
        self,
        repository_id: str,
        repository_path: str,
        workflow: str,
        result: Dict[str, Any],
    ) -> ReviewResult:
        context = [
            CodeUnitResult(
                id=c.get("unit_id"),
                repository_id=c.get("repository_id", repository_id),
                snapshot_id="",
                path=c.get("path", ""),
                language="",
                unit_type=c.get("unit_type", ""),
                name=c.get("name"),
                qualified_name=c.get("qualified_name"),
                scope=c.get("scope"),
                start_line=c.get("start_line", 0),
                end_line=c.get("end_line", 0),
                content=c.get("source_evidence", {}).get("content", ""),
                selection_reasons=c.get("selection_reasons", []),
                source_path=c.get("source_path", ""),
                score_lexical=c.get("retrieval_scores", {}).get("lexical", 0.0),
                score_semantic=c.get("retrieval_scores", {}).get("semantic", 0.0),
                score_structural=c.get("retrieval_scores", {}).get("structural", 0.0),
                score_historical=c.get("retrieval_scores", {}).get("historical", 0.0),
                rank_rrf=c.get("retrieval_scores", {}).get("rrf", 0.0),
            )
            for c in result.get("context", [])
        ]

        llm = result.get("llm_review", {})
        llm_review = LLMReviewResult(
            verdict=llm.get("verdict", "uncertain"),
            confidence=llm.get("confidence", 0.0),
            reasoning=llm.get("reasoning", ""),
            evidence_citations=llm.get("evidence_citations", []),
            conclusion=llm.get("conclusion", ""),
            is_supported_by_evidence=llm.get("is_supported_by_evidence", False),
        )

        return ReviewResult(
            review_id=result.get("review_id", ""),
            repository_id=repository_id,
            repository_path=repository_path,
            workflow=workflow,
            query_terms=result.get("query_terms", []),
            retrieval_state=result.get("retrieval_state", "NOT_RETRIEVED"),
            retrieval_score=result.get("retrieval_score", 0.0),
            correction_rounds=result.get("correction_rounds", 0),
            context=context,
            llm_review=llm_review,
            evidence_citations=result.get("evidence_citations", []),
            evaluation=result.get("evaluation", {}),
            created_at=result.get("created_at", ""),
        )

    @staticmethod
    def _row_to_review_result(row: Dict[str, Any]) -> ReviewResult:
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
