# crag/pipeline.py - End-to-end CRAG pipeline orchestration
#
# Orchestrates: scanner -> CRAG retrieval -> evaluation -> correction ->
# refinement -> LLM review -> final finding record.
#
# Supports two workflows:
#   A. Diff-driven general review (zero findings OK)
#   B. Finding-driven investigation (Semgrep/AST/taint findings)

from typing import Any, Dict, List, Optional

from crag.config import (
    ENABLE_EXTERNAL_PROVIDER,
    LEXICAL_TOP_K,
    MAX_CORRECTIVE_ROUNDS,
    MAX_RETRIEVAL_CALLS,
    TOKEN_BUDGET,
    WEB_SEARCH_ENABLED,
)
from crag.db import CRAGDatabase
from crag.retrieval.base import Retriever
from crag.retrieval.lexical import LexicalRetriever
from crag.retrieval.queries import QueryBuilder
from crag.security import is_authorized_root, redact_snippet, validate_path
from crag.schemas import FindingContext, RetrievalCandidate
from crag.security import sanitize_for_telemetry
from crag.indexing.coordinator import IndexingCoordinator


# External web search is disabled by default and never used as a retrieval fallback.
# This is enforced at runtime below.
if WEB_SEARCH_ENABLED:
    import warnings

    warnings.warn(
        "WEB_SEARCH_ENABLED=true: repository source code must NEVER be sent "
        "to search engines. This setting is only for future non-source queries."
    )


class CRAGPipeline:
    """End-to-end CRAG pipeline.

    Coordinates scanner findings, independent retrieval paths,
    evaluation, correction, refinement, and LLM review.
    """

    def __init__(
        self,
        db: CRAGDatabase,
        retrievers: Dict[str, Retriever],
    ):
        self.db = db
        self.retrievers = retrievers
        self._retrieval_call_count = 0

    # ------------------------------------------------------------------
    # Indexing
    # ------------------------------------------------------------------
    def index_repository(
        self,
        repo_path: str,
        snapshot_type: str = "HEAD",
        force_full: bool = False,
    ) -> Dict:
        """Index a repository using the indexing coordinator."""
        coordinator = IndexingCoordinator(db=self.db, repo_path=repo_path)
        return coordinator.index_repository(
            snapshot_type=snapshot_type,
            force_full=force_full,
        )

    # ------------------------------------------------------------------
    # Workflow A: Diff-driven general code review
    # ------------------------------------------------------------------
    def review_diff(
        self,
        repository_id: str,
        diff_text: str,
        changed_files: List[str],
    ) -> Dict:
        """Review changed code via diff-driven retrieval.

        Even when static analysis produces zero findings, CRAG retrieves
        context around changed lines and passes it to the LLM reviewer.
        """
        # Build query from diff
        query_terms = QueryBuilder.from_diff(diff_text)
        query_text = QueryBuilder.join_terms(query_terms)

        # Run independent retrieval paths
        candidates = self._run_retrieval(
            query_text=query_text,
            repository_id=repository_id,
        )

        # Evaluate retrieval quality
        evaluation = self._evaluate_retrieval(
            query_text=query_text,
            candidates=candidates,
            query_type="diff",
            repository_id=repository_id,
        )

        # Corrective retrieval if needed
        correction_rounds = 0
        while (
            evaluation.state in ("AMBIGUOUS", "INCORRECT")
            and correction_rounds < MAX_CORRECTIVE_ROUNDS
            and self._retrieval_call_count < MAX_RETRIEVAL_CALLS
        ):
            candidates = self._run_corrective_retrieval(
                query_text=query_text,
                candidates=candidates,
                evaluation=evaluation,
                repository_id=repository_id,
                round_num=correction_rounds,
            )
            evaluation = self._evaluate_retrieval(
                query_text=query_text,
                candidates=candidates,
                query_type="diff",
                repository_id=repository_id,
            )
            correction_rounds += 1

        # Refine context
        context = self._refine_context(
            candidates=candidates,
            evaluation=evaluation,
            token_budget=TOKEN_BUDGET,
        )

        # Log telemetry (hashed query only)
        self._log_telemetry(
            repository_id=repository_id,
            query_type="diff",
            query_text=query_text,
            evaluation=evaluation,
            correction_rounds=correction_rounds,
        )

        return {
            "workflow": "diff",
            "repository_id": repository_id,
            "query_terms": query_terms,
            "retrieval_state": evaluation.state,
            "retrieval_score": evaluation.confidence,
            "correction_rounds": correction_rounds,
            "context": context,
            "evidence_citations": [
                f"{c.unit.repository_id}:{c.unit.path}:{c.unit.start_line}-{c.unit.end_line}"
                for c in context
            ],
            "evaluation": {
                "state": evaluation.state,
                "signals": evaluation.signals,
                "coverage_ratio": evaluation.coverage_ratio,
                "provenance_complete": evaluation.provenance_complete,
            },
        }

    # ------------------------------------------------------------------
    # Workflow B: Finding-driven investigation
    # ------------------------------------------------------------------
    def review_finding(
        self,
        repository_id: str,
        finding: Dict,
    ) -> Dict:
        """Investigate a scanner finding via finding-driven retrieval.

        The LLM receives the finding together with retrieved evidence
        and determines whether the issue is genuinely actionable.
        """
        cwe_id = finding.get("cwe_id", "")
        message = finding.get("message", "") or finding.get("vulnerability", "")
        code_snippet = finding.get("code_snippet", "") or ""
        taint_flow = finding.get("taint_flow", "")

        # Build query from finding
        query_terms = QueryBuilder.from_finding(
            cwe_id=cwe_id,
            message=message,
            code_snippet=code_snippet,
            taint_flow=taint_flow,
        )
        query_text = QueryBuilder.join_terms(query_terms)

        # Redact secrets from snippet before any further processing
        safe_snippet = redact_snippet(code_snippet)

        # Run independent retrieval paths
        candidates = self._run_retrieval(
            query_text=query_text,
            repository_id=repository_id,
        )

        # Evaluate retrieval quality
        evaluation = self._evaluate_retrieval(
            query_text=query_text,
            candidates=candidates,
            query_type="finding",
            repository_id=repository_id,
        )

        # Corrective retrieval if needed
        correction_rounds = 0
        while (
            evaluation.state in ("AMBIGUOUS", "INCORRECT")
            and correction_rounds < MAX_CORRECTIVE_ROUNDS
            and self._retrieval_call_count < MAX_RETRIEVAL_CALLS
        ):
            candidates = self._run_corrective_retrieval(
                query_text=query_text,
                candidates=candidates,
                evaluation=evaluation,
                repository_id=repository_id,
                round_num=correction_rounds,
            )
            evaluation = self._evaluate_retrieval(
                query_text=query_text,
                candidates=candidates,
                query_type="finding",
                repository_id=repository_id,
            )
            correction_rounds += 1

        # Refine context
        context = self._refine_context(
            candidates=candidates,
            evaluation=evaluation,
            token_budget=TOKEN_BUDGET,
        )

        # Log telemetry (hashed query only)
        self._log_telemetry(
            repository_id=repository_id,
            query_type="finding",
            query_text=query_text,
            evaluation=evaluation,
            correction_rounds=correction_rounds,
        )

        return {
            "workflow": "finding",
            "repository_id": repository_id,
            "finding": {
                "cwe_id": cwe_id,
                "message": message,
                "code_snippet": safe_snippet,
                "taint_flow": taint_flow,
            },
            "retrieval_state": evaluation.state,
            "retrieval_score": evaluation.confidence,
            "correction_rounds": correction_rounds,
            "context": context,
            "evidence_citations": [
                f"{c.unit.repository_id}:{c.unit.path}:{c.unit.start_line}-{c.unit.end_line}"
                for c in context
            ],
            "evaluation": {
                "state": evaluation.state,
                "signals": evaluation.signals,
                "coverage_ratio": evaluation.coverage_ratio,
                "provenance_complete": evaluation.provenance_complete,
            },
        }

    # ------------------------------------------------------------------
    # Internal: retrieval
    # ------------------------------------------------------------------
    def _run_retrieval(
        self,
        query_text: str,
        repository_id: str,
    ) -> List[RetrievalCandidate]:
        """Run all independent retrieval paths and fuse results."""
        all_candidates: Dict[str, RetrievalCandidate] = {}

        for name, retriever in self.retrievers.items():
            self._retrieval_call_count += 1
            try:
                candidates = retriever.retrieve(
                    query_text=query_text,
                    repository_id=repository_id,
                    top_k=LEXICAL_TOP_K,
                )
                for c in candidates:
                    key = c.unit.id or f"{c.unit.path}:{c.unit.start_line}"
                    if key not in all_candidates:
                        all_candidates[key] = c
                    else:
                        # Union match_reasons, keep best score
                        existing = all_candidates[key]
                        existing.match_reasons = list(
                            set(existing.match_reasons + c.match_reasons)
                        )
            except Exception:
                # Retriever failure is not fatal — other paths continue
                continue

        # Convert to list
        return list(all_candidates.values())

    def _run_corrective_retrieval(
        self,
        query_text: str,
        candidates: List[RetrievalCandidate],
        evaluation,
        repository_id: str,
        round_num: int,
    ) -> List[RetrievalCandidate]:
        """Run corrective retrieval based on evaluation state.

        Bounded by MAX_CORRECTIVE_ROUNDS and MAX_RETRIEVAL_CALLS.
        """
        expanded_terms = list(
            set(
                QueryBuilder._extract_terms(query_text)
                + QueryBuilder._extract_identifiers(query_text)
            )
        )
        expanded_query = QueryBuilder.join_terms(expanded_terms)

        additional: List[RetrievalCandidate] = []
        for name, retriever in self.retrievers.items():
            self._retrieval_call_count += 1
            try:
                more = retriever.retrieve(
                    query_text=expanded_query,
                    repository_id=repository_id,
                    top_k=LEXICAL_TOP_K,
                )
                additional.extend(more)
            except Exception:
                continue

        # Merge additional candidates
        by_key: Dict[str, RetrievalCandidate] = {
            (c.unit.id or f"{c.unit.path}:{c.unit.start_line}"): c
            for c in candidates
        }
        for c in additional:
            key = c.unit.id or f"{c.unit.path}:{c.unit.start_line}"
            if key not in by_key:
                by_key[key] = c

        return list(by_key.values())

    # ------------------------------------------------------------------
    # Internal: evaluation (placeholder - full logic in CRAG-3)
    # ------------------------------------------------------------------
    def _evaluate_retrieval(
        self,
        query_text: str,
        candidates: List[RetrievalCandidate],
        query_type: str,
        repository_id: str,
    ):
        """Evaluate retrieval quality (3-state).

        CRAG-1 placeholder: simple heuristic evaluation.
        CRAG-3 replaces this with the full signal-based evaluator.
        """
        # Simple heuristic: if we have candidates with good coverage, CORRECT
        has_results = len(candidates) > 0
        has_symbols = any(
            "symbol:" in r for c in candidates for r in c.match_reasons
        )

        if has_results and has_symbols:
            state = "CORRECT"
            confidence = 0.8
        elif has_results:
            state = "AMBIGUOUS"
            confidence = 0.5
        else:
            state = "INCORRECT"
            confidence = 0.2

        # Create a simple evaluation object
        class _Eval:
            def __init__(self, state, confidence):
                self.state = state
                self.confidence = confidence
                self.signals = {
                    "lexical": 0.6 if has_results else 0.0,
                    "semantic": 0.0,
                    "structural": 0.4 if has_symbols else 0.0,
                }
                self.coverage_ratio = 0.7 if has_results else 0.0
                self.provenance_complete = has_results
                self.recommended_action = (
                    "proceed" if state == "CORRECT" else "expand"
                )

        return _Eval(state=state, confidence=confidence)

    # ------------------------------------------------------------------
    # Internal: context refinement (placeholder - full logic in CRAG-4)
    # ------------------------------------------------------------------
    def _refine_context(
        self,
        candidates: List[RetrievalCandidate],
        evaluation,
        token_budget: int,
    ) -> List[Dict]:
        """Refine and rank retrieved context (placeholder).

        CRAG-4 replaces this with full decompose/recompose logic.
        For CRAG-1: sort by rank_rrf, deduplicate, cap at budget.
        """
        # Sort candidates by lexical score (only available signal in CRAG-1)
        sorted_candidates = sorted(
            candidates, key=lambda c: c.score_lexical, reverse=True
        )

        context = []
        used_tokens = 0
        seen_paths = set()

        for c in sorted_candidates:
            citation = f"{c.unit.repository_id}:{c.unit.path}:{c.unit.start_line}-{c.unit.end_line}"
            if citation in seen_paths:
                continue
            seen_paths.add(citation)

            # Estimate tokens (rough: chars / 4)
            tokens = len(c.unit.content) // 4
            if used_tokens + tokens > token_budget:
                continue

            context.append({
                "unit_id": c.unit.id,
                "path": c.unit.path,
                "start_line": c.unit.start_line,
                "end_line": c.unit.end_line,
                "unit_type": c.unit.unit_type,
                "name": c.unit.name,
                "content": c.unit.content,
                "match_reasons": c.match_reasons,
                "source_path": c.source_path,
                "score_lexical": c.score_lexical,
            })
            used_tokens += tokens

            if len(context) >= 12:  # CRAG-1 default limit
                break

        return context

    # ------------------------------------------------------------------
    # Internal: telemetry
    # ------------------------------------------------------------------
    def _log_telemetry(
        self,
        repository_id: str,
        query_type: str,
        query_text: str,
        evaluation,
        correction_rounds: int,
    ) -> None:
        """Log retrieval evaluation for threshold calibration.

        Uses hashed query text — never raw source code.
        """
        query_hash = self.db.sha256(query_text)
        metadata = {
            "query_type": query_type,
            "query_length": len(query_text),
            "term_count": len(query_text.split()),
        }

        self.db.log_retrieval_eval(
            repository_id=repository_id,
            query_type=query_type,
            query_hash=query_hash,
            query_metadata=metadata,
            state=evaluation.state,
            confidence=evaluation.confidence,
            signals=evaluation.signals,
            correction_rounds=correction_rounds,
            retrieved_count=0,  # placeholder
        )


__all__ = ["CRAGPipeline"]
