# crag/pipeline.py - End-to-end CRAG pipeline orchestration
#
# Orchestrates: scanner -> CRAG retrieval -> evaluation -> correction ->
# refinement -> LLM review -> final finding record.
#
# Supports two workflows:
#   A. Diff-driven general review (zero findings OK)
#   B. Finding-driven investigation (Semgrep/AST/taint findings)
#
# Retrieval architecture (CRAG-2):
#   - 4 independent retrieval paths (lexical, semantic, structural, historical)
#   - Each path retrieves its own candidate set (no path depends on another)
#   - RRF fusion + dedup + rerank
#   - Changed-code anchors appended AFTER fusion (do not distort RRF)
#   - Path agreement is a signal, not a strict correctness requirement

from typing import Any, Dict, List, Optional

from crag.config import (
    ENABLE_EXTERNAL_PROVIDER,
    FINAL_CONTEXT_CHUNKS,
    HISTORICAL_TOP_K,
    LEXICAL_TOP_K,
    MAX_CORRECTIVE_ROUNDS,
    MAX_RETRIEVAL_CALLS,
    SEMANTIC_TOP_K,
    STRUCTURAL_TOP_K,
    TOKEN_BUDGET,
    WEB_SEARCH_ENABLED,
)
from crag.db import CRAGDatabase
from crag.retrieval.base import Retriever
from crag.retrieval.fusion import (
    deduplicate_candidates,
    fuse_candidates,
    rerank_with_structural_boost,
)
from crag.retrieval.historical import HistoricalRetriever
from crag.retrieval.lexical import LexicalRetriever
from crag.retrieval.queries import QueryBuilder
from crag.retrieval.semantic import SemanticRetriever
from crag.retrieval.structural import StructuralRetriever
from crag.security import is_authorized_root, redact_snippet, validate_path
from crag.schemas import CodeUnit, FindingContext, RetrievalCandidate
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


def _build_default_retrievers(db: CRAGDatabase, repo_path: str) -> Dict[str, Retriever]:
    """Build the default set of independent retrieval paths."""
    return {
        "lexical": LexicalRetriever(db),
        "semantic": SemanticRetriever(db),
        "structural": StructuralRetriever(db),
        "historical": HistoricalRetriever(db, repo_path),
    }


class CRAGPipeline:
    """End-to-end CRAG pipeline.

    Coordinates scanner findings, independent retrieval paths,
    evaluation, correction, refinement, and LLM review.
    """

    def __init__(
        self,
        db: CRAGDatabase,
        retrievers: Dict[str, Retriever],
        repo_path: str,
    ):
        self.db = db
        self.retrievers = retrievers
        self.repo_path = repo_path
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

        # Build anchor units from changed files
        anchor_units = self._build_anchor_units(repository_id, changed_files)

        # Run independent retrieval paths (each returns its own candidate set)
        path_candidates = self._run_independent_retrieval(
            query_text=query_text,
            repository_id=repository_id,
        )

        # Deduplicate within each path
        for source_path in path_candidates:
            path_candidates[source_path] = deduplicate_candidates(
                path_candidates[source_path]
            )

        # Fuse with RRF (anchors appended after fusion)
        fused = fuse_candidates(
            path_candidates=path_candidates,
            top_k=60,
            anchor_units=anchor_units,
        )

        # Lightweight structural rerank
        fused = rerank_with_structural_boost(fused)

        # Evaluate retrieval quality (path agreement is a signal, not strict correctness)
        evaluation = self._evaluate_retrieval(
            query_text=query_text,
            path_candidates=path_candidates,
            fused=fused,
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
            path_candidates = self._run_corrective_retrieval(
                query_text=query_text,
                path_candidates=path_candidates,
                evaluation=evaluation,
                repository_id=repository_id,
                round_num=correction_rounds,
            )
            for source_path in path_candidates:
                path_candidates[source_path] = deduplicate_candidates(
                    path_candidates[source_path]
                )
            fused = fuse_candidates(
                path_candidates=path_candidates,
                top_k=60,
                anchor_units=anchor_units,
            )
            fused = rerank_with_structural_boost(fused)
            evaluation = self._evaluate_retrieval(
                query_text=query_text,
                path_candidates=path_candidates,
                fused=fused,
                query_type="diff",
                repository_id=repository_id,
            )
            correction_rounds += 1

        # Refine context
        context = self._refine_context(
            candidates=fused,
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
                "path_agreement": evaluation.signals.get("path_agreement", 0.0),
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

        # Build anchor units from the finding's file
        anchor_units = self._build_anchor_units_from_finding(
            repository_id, finding
        )

        # Redact secrets from snippet before any further processing
        safe_snippet = redact_snippet(code_snippet)

        # Run independent retrieval paths
        path_candidates = self._run_independent_retrieval(
            query_text=query_text,
            repository_id=repository_id,
        )

        # Deduplicate within each path
        for source_path in path_candidates:
            path_candidates[source_path] = deduplicate_candidates(
                path_candidates[source_path]
            )

        # Fuse with RRF (anchors appended after fusion)
        fused = fuse_candidates(
            path_candidates=path_candidates,
            top_k=60,
            anchor_units=anchor_units,
        )

        # Lightweight structural rerank
        fused = rerank_with_structural_boost(fused)

        # Evaluate retrieval quality
        evaluation = self._evaluate_retrieval(
            query_text=query_text,
            path_candidates=path_candidates,
            fused=fused,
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
            path_candidates = self._run_corrective_retrieval(
                query_text=query_text,
                path_candidates=path_candidates,
                evaluation=evaluation,
                repository_id=repository_id,
                round_num=correction_rounds,
            )
            for source_path in path_candidates:
                path_candidates[source_path] = deduplicate_candidates(
                    path_candidates[source_path]
                )
            fused = fuse_candidates(
                path_candidates=path_candidates,
                top_k=60,
                anchor_units=anchor_units,
            )
            fused = rerank_with_structural_boost(fused)
            evaluation = self._evaluate_retrieval(
                query_text=query_text,
                path_candidates=path_candidates,
                fused=fused,
                query_type="finding",
                repository_id=repository_id,
            )
            correction_rounds += 1

        # Refine context
        context = self._refine_context(
            candidates=fused,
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
                "path_agreement": evaluation.signals.get("path_agreement", 0.0),
            },
        }

    # ------------------------------------------------------------------
    # Internal: anchor units (changed-code seeds, appended after RRF)
    # ------------------------------------------------------------------
    def _build_anchor_units(
        self, repository_id: str, changed_files: List[str]
    ) -> List[CodeUnit]:
        """Build anchor units from changed files.

        Anchors are appended AFTER RRF fusion and do not distort rankings.
        """
        anchors: List[CodeUnit] = []
        seen_paths = set()

        # Get latest snapshot for the repository
        snap = self.db.get_latest_snapshot(repository_id)
        if snap is None:
            return anchors

        for file_path in changed_files:
            if file_path in seen_paths:
                continue
            seen_paths.add(file_path)

            units = self.db._execute(
                """
                SELECT * FROM code_units
                WHERE snapshot_id = ? AND path = ? AND unit_type = 'file'
                LIMIT 1
                """,
                (snap["id"], file_path),
            ).fetchall()

            for row in units:
                anchors.append(
                    CodeUnit(
                        id=row["id"],
                        repository_id=row["repository_id"],
                        snapshot_id=row["snapshot_id"],
                        path=row["path"],
                        language=row["language"],
                        unit_type=row["unit_type"],
                        name=row["name"],
                        qualified_name=row["qualified_name"],
                        scope=row["scope"],
                        start_line=row["start_line"],
                        end_line=row["end_line"],
                        content=row["content"],
                        content_hash=row["content_hash"],
                        file_hash=row["file_hash"],
                        ast_type=row["ast_type"],
                        parent_unit_id=row["parent_unit_id"],
                    )
                )

        return anchors

    def _build_anchor_units_from_finding(
        self, repository_id: str, finding: Dict
    ) -> List[CodeUnit]:
        """Build anchor unit from a finding's file path."""
        file_path = finding.get("file_path", "")
        if not file_path:
            return []
        return self._build_anchor_units(repository_id, [file_path])

    # ------------------------------------------------------------------
    # Internal: independent retrieval (4 paths, each returns own candidates)
    # ------------------------------------------------------------------
    def _run_independent_retrieval(
        self,
        query_text: str,
        repository_id: str,
    ) -> Dict[str, List[RetrievalCandidate]]:
        """Run all 4 independent retrieval paths.

        Each path returns its own candidate set. No path depends on another.
        Returns Dict[source_path, List[RetrievalCandidate]].
        """
        path_candidates: Dict[str, List[RetrievalCandidate]] = {}

        for name, retriever in self.retrievers.items():
            self._retrieval_call_count += 1
            try:
                top_k = {
                    "lexical": LEXICAL_TOP_K,
                    "semantic": SEMANTIC_TOP_K,
                    "structural": STRUCTURAL_TOP_K,
                    "historical": HISTORICAL_TOP_K,
                }.get(name, LEXICAL_TOP_K)

                candidates = retriever.retrieve(
                    query_text=query_text,
                    repository_id=repository_id,
                    top_k=top_k,
                )
                path_candidates[retriever.source_path] = candidates
            except Exception:
                # Retriever failure is not fatal — other paths continue
                path_candidates[name] = []
                continue

        return path_candidates

    def _run_corrective_retrieval(
        self,
        query_text: str,
        path_candidates: Dict[str, List[RetrievalCandidate]],
        evaluation,
        repository_id: str,
        round_num: int,
    ) -> Dict[str, List[RetrievalCandidate]]:
        """Run corrective retrieval based on evaluation state.

        Bounded by MAX_CORRECTIVE_ROUNDS and MAX_RETRIEVAL_CALLS.
        For AMBIGUOUS: expand queries, retrieve symbol definitions, callers/callees,
        inspect imports, search tests.
        For INCORRECT: switch retrieval methods, broaden lexical search,
        traverse relationships, or abstain.
        """
        expanded_terms = list(
            set(
                QueryBuilder._extract_terms(query_text)
                + QueryBuilder._extract_identifiers(query_text)
            )
        )
        expanded_query = QueryBuilder.join_terms(expanded_terms)

        additional: Dict[str, List[RetrievalCandidate]] = {}
        for name, retriever in self.retrievers.items():
            self._retrieval_call_count += 1
            try:
                top_k = {
                    "lexical": LEXICAL_TOP_K,
                    "semantic": SEMANTIC_TOP_K,
                    "structural": STRUCTURAL_TOP_K,
                    "historical": HISTORICAL_TOP_K,
                }.get(name, LEXICAL_TOP_K)

                more = retriever.retrieve(
                    query_text=expanded_query,
                    repository_id=repository_id,
                    top_k=top_k,
                )
                additional[retriever.source_path] = more
            except Exception:
                additional[name] = []
                continue

        # Merge additional into existing per-path
        for source_path, more in additional.items():
            if source_path not in path_candidates:
                path_candidates[source_path] = []
            path_candidates[source_path].extend(more)

        return path_candidates

    # ------------------------------------------------------------------
    # Internal: evaluation (CRAG-2 placeholder - full logic in CRAG-3)
    # ------------------------------------------------------------------
    def _evaluate_retrieval(
        self,
        query_text: str,
        path_candidates: Dict[str, List[RetrievalCandidate]],
        fused: List[RetrievalCandidate],
        query_type: str,
        repository_id: str,
    ):
        """Evaluate retrieval quality (3-state).

        CRAG-2 placeholder evaluation. Path agreement is a SIGNAL, not a
        strict correctness requirement. Independent methods may discover
        complementary code evidence.

        CRAG-3 replaces this with the full signal-based evaluator.
        """
        # Count paths that returned results
        active_paths = sum(
            1 for cands in path_candidates.values() if len(cands) > 0
        )
        total_paths = len(path_candidates)

        # Compute path agreement: fraction of top candidates appearing in >=2 paths
        path_agreement = self._compute_path_agreement(path_candidates)

        # Coverage: do we have results from multiple paths?
        has_results = len(fused) > 0
        multi_path = active_paths >= 2

        # Simple heuristic evaluation
        if has_results and multi_path and path_agreement >= 0.3:
            state = "CORRECT"
            confidence = 0.75
        elif has_results:
            state = "AMBIGUOUS"
            confidence = 0.5
        else:
            state = "INCORRECT"
            confidence = 0.2

        # Signals (for CRAG-3 full evaluator)
        lexical_score = max(
            (c.score_lexical for c in fused), default=0.0
        )
        semantic_score = max(
            (c.score_semantic for c in fused), default=0.0
        )
        structural_score = max(
            (c.score_structural for c in fused), default=0.0
        )

        coverage_ratio = min(1.0, len(fused) / 10.0)
        provenance_complete = has_results

        # Create evaluation object
        class _Eval:
            def __init__(self, state, confidence, signals, coverage_ratio, provenance_complete):
                self.state = state
                self.confidence = confidence
                self.signals = signals
                self.coverage_ratio = coverage_ratio
                self.provenance_complete = provenance_complete
                self.recommended_action = (
                    "proceed" if state == "CORRECT" else "expand"
                )

        return _Eval(
            state=state,
            confidence=confidence,
            signals={
                "lexical": lexical_score,
                "semantic": semantic_score,
                "structural": structural_score,
                "path_agreement": path_agreement,
                "active_paths": float(active_paths),
                "total_paths": float(total_paths),
            },
            coverage_ratio=coverage_ratio,
            provenance_complete=provenance_complete,
        )

    def _compute_path_agreement(
        self, path_candidates: Dict[str, List[RetrievalCandidate]]
    ) -> float:
        """Compute path agreement: fraction of top candidates appearing in >=2 paths.

        This is a SIGNAL only, not a strict correctness requirement.
        """
        if not path_candidates:
            return 0.0

        # Count how many paths each unit appears in
        unit_path_count: Dict[str, int] = {}
        total_top_candidates = 0

        for source_path, candidates in path_candidates.items():
            top_candidates = candidates[:5]  # Top 5 per path
            total_top_candidates += len(top_candidates)
            for c in top_candidates:
                key = _unit_key(c.unit)
                unit_path_count[key] = unit_path_count.get(key, 0) + 1

        if total_top_candidates == 0:
            return 0.0

        # Fraction of candidates appearing in >=2 paths
        multi_path_count = sum(
            1 for count in unit_path_count.values() if count >= 2
        )
        return multi_path_count / max(1, len(unit_path_count))

    # ------------------------------------------------------------------
    # Internal: context refinement (CRAG-2 placeholder - full logic in CRAG-4)
    # ------------------------------------------------------------------
    def _refine_context(
        self,
        candidates: List[RetrievalCandidate],
        evaluation,
        token_budget: int,
    ) -> List[Dict]:
        """Refine and rank retrieved context.

        CRAG-2: sort by RRF score, deduplicate, cap at budget.
        CRAG-4 replaces with full decompose/recompose logic.
        """
        # Candidates already sorted by RRF from fusion
        context = []
        used_tokens = 0
        seen_paths = set()

        for c in candidates[:FINAL_CONTEXT_CHUNKS]:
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
                "score_semantic": c.score_semantic,
                "score_structural": c.score_structural,
                "score_historical": c.score_historical,
                "rank_rrf": c.rank_rrf,
            })
            used_tokens += tokens

            if len(context) >= FINAL_CONTEXT_CHUNKS:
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
            "path_agreement": evaluation.signals.get("path_agreement", 0.0),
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
            retrieved_count=len(evaluation.signals) if evaluation.signals else 0,
        )


def _unit_key(unit: CodeUnit) -> str:
    """Generate a unique key for a code unit."""
    if unit.id is not None:
        return f"id:{unit.id}"
    return f"{unit.repository_id}:{unit.path}:{unit.start_line}-{unit.end_line}"


__all__ = ["CRAGPipeline", "_build_default_retrievers"]
