"""Review service: orchestrates CRAG review pipelines and persists sessions.

Both the CLI and the TUI call into this service. Neither presentation layer
instantiates the scanner, CRAG pipeline, or database adapter directly.
"""

import json
from dataclasses import asdict
from datetime import datetime, timezone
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

    def __init__(self, db: Optional[CRAGDatabase] = None, pipeline: Optional[CRAGPipeline] = None):
        self.db = db
        self.pipeline = pipeline

    def review_range(
        self,
        repo_path: str,
        base_sha: str,
        head_sha: str,
        *,
        enable_inference: bool = True,
        checkpoint=None,
    ):
        """Run an immutable commit-range review behind the unified ReviewService interface."""
        from app.services.range_review import review_range as run_range_review

        return run_range_review(
            repo_path,
            base_sha,
            head_sha,
            enable_inference=enable_inference,
            checkpoint=checkpoint,
        )

    # ------------------------------------------------------------------
    # Workflow A: diff-driven general review
    # ------------------------------------------------------------------
    def review_diff(
        self,
        repository_id: str,
        repository_path: str,
        diff_text: str,
        changed_files: List[str],
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> ReviewResult:
        result = self.pipeline.review_diff(
            repository_id=repository_id,
            diff_text=diff_text,
            changed_files=changed_files,
            instructions=instructions,
            enable_inference=enable_inference,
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
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> ReviewResult:
        result = self.pipeline.review_finding(
            repository_id=repository_id,
            finding=finding,
            instructions=instructions,
            enable_inference=enable_inference,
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
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> ReviewResult:
        """Review changed code by repository path (convenience wrapper)."""
        repository_id = self.db.get_or_create_repository(repo_path)
        return self.review_diff(
            repository_id=repository_id,
            repository_path=repo_path,
            diff_text=diff_text,
            changed_files=changed_files,
            instructions=instructions,
            enable_inference=enable_inference,
        )

    def review_finding_by_path(
        self,
        repo_path: str,
        finding: Dict[str, Any],
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> ReviewResult:
        """Review a finding by repository path (convenience wrapper)."""
        repository_id = self.db.get_or_create_repository(repo_path)
        return self.review_finding(
            repository_id=repository_id,
            repository_path=repo_path,
            finding=finding,
            instructions=instructions,
            enable_inference=enable_inference,
        )

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def persist_review(self, review: ReviewResult) -> str:
        """Persist a review session to the ``reviews`` table.

        Returns the review id.
        """
        review.llm_review.is_supported_by_evidence = False
        review.llm_review.verification_status = "unverified"
        review_id_before, created_at_before = review.review_id, review.created_at
        try:
            with self.db.transaction():
                review_id = review.review_id or self.db.create_review(
                    repository_id=review.repository_id,
                    repository_path=review.repository_path,
                    workflow=review.workflow,
                    status="running",
                )
                review.review_id = review_id
                review.created_at = review.created_at or datetime.now(timezone.utc).isoformat()
                self.db.update_review(
                    review_id, status="completed", verdict=review.llm_review.verdict,
                    confidence=review.llm_review.confidence,
                    llm_reasoning=review.llm_review.reasoning,
                    llm_conclusion=review.llm_review.conclusion,
                    evidence_citations=review.evidence_citations,
                    verification_status="unverified", completed_at=review.created_at,
                    result_payload=json.dumps(asdict(review)),
                )
        except BaseException:
            review.review_id, review.created_at = review_id_before, created_at_before
            raise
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
                snapshot_id=c.get("snapshot_id", ""),
                path=c.get("path", ""),
                language=c.get("language", ""),
                unit_type=c.get("unit_type", ""),
                name=c.get("name"),
                qualified_name=c.get("qualified_name"),
                scope=c.get("scope"),
                start_line=c.get("start_line", 0),
                end_line=c.get("end_line", 0),
                content=c.get("source_evidence", {}).get("content", ""),
                content_hash=c.get("source_evidence", {}).get("content_hash", ""),
                file_hash=c.get("file_hash", ""),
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
            conclusion=llm.get("conclusion") or llm.get("llm_conclusion") or "",
            is_supported_by_evidence=False,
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
        payload = row.get("result_payload")
        if isinstance(payload, str) and payload:
            data = json.loads(payload)
            data["context"] = [CodeUnitResult(**item) for item in data.get("context", [])]
            data["llm_review"] = LLMReviewResult(**data.get("llm_review", {}))
            review = ReviewResult(**data)
            snapshots = {c.snapshot_id for c in review.context}
            scope = review.evaluation.get("snapshot_id")
            if not scope and len(snapshots) == 1:
                scope = next(iter(snapshots))
            safe_context = [c for c in review.context if c.repository_id == review.repository_id
                            and scope and c.snapshot_id == scope]
            if len(safe_context) != len(review.context):
                review.context = safe_context
                review.evidence_citations = [
                    f"{c.repository_id}:{c.path}:{c.start_line}-{c.end_line}" for c in safe_context
                ]
                review.evaluation["provenance_complete"] = False
                review.evaluation.setdefault("retrieval_errors", {})["history"] = "UnverifiableEvidence"
            return review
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
                is_supported_by_evidence=False,
            ),
            evidence_citations=evidence_citations,
            evaluation={},
            created_at=row.get("created_at", ""),
        )
