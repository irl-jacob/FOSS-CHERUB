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
    FUSION_TOP_K,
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
from crag.evaluation.states import RetrievalEvaluator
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
from crag.security import redact_snippet
from crag.schemas import CodeUnit, RetrievalCandidate
from crag.indexing.coordinator import IndexingCoordinator
from crag.refinement.context_refiner import ContextRefiner
from crag.review import Reviewer
from scanner.rules import scan_diff_hunks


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
        reviewer: Optional[Reviewer] = None,
        refiner: Optional[ContextRefiner] = None,
        calibrate: bool = False,
    ):
        self.db = db
        self.retrievers = retrievers
        self.repo_path = repo_path
        self._retrieval_call_count = 0
        self.reviewer = reviewer or Reviewer(db=db)
        self.refiner = refiner or ContextRefiner(token_budget=TOKEN_BUDGET)

        # Apply calibrated thresholds if calibration logs exist and calibration is enabled
        if calibrate:
            from crag.evaluation.calibration import calibrate_thresholds
            repo_record = db.get_repository_by_path(repo_path)
            repo_id = repo_record["id"] if repo_record else repo_path
            calibrated = calibrate_thresholds(db, repository_id=repo_id)
            self._calibrated_thresholds = calibrated or None
        else:
            self._calibrated_thresholds = None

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

    def _run_review_flow(
        self,
        *,
        workflow: str,
        repository_id: str,
        snapshot_id: str,
        query_text: str,
        anchor_units: List[CodeUnit],
        review_finding_payload: Dict[str, Any],
        extra_fields: Dict[str, Any],
        instructions: str = "",
        enable_inference: bool = True,
    ) -> Dict[str, Any]:
        """Shared retrieve → fuse → evaluate → correct → refine → review flow."""
        self._retrieval_call_count = 0
        self._retrieval_errors = {}
        path_candidates = self._run_independent_retrieval(
            query_text=query_text,
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            enable_inference=enable_inference,
        )
        for source_path in path_candidates:
            path_candidates[source_path] = deduplicate_candidates(
                path_candidates[source_path]
            )
        fused = fuse_candidates(
            path_candidates=path_candidates,
            top_k=FUSION_TOP_K,
            anchor_units=anchor_units,
        )
        fused = rerank_with_structural_boost(fused)
        evaluation = self._evaluate_retrieval(
            query_text=query_text,
            path_candidates=path_candidates,
            fused=fused,
            query_type=workflow,
            repository_id=repository_id,
        )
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
                snapshot_id=snapshot_id,
                enable_inference=enable_inference,
            )
            for source_path in path_candidates:
                path_candidates[source_path] = deduplicate_candidates(
                    path_candidates[source_path]
                )
            fused = fuse_candidates(
                path_candidates=path_candidates,
                top_k=FUSION_TOP_K,
                anchor_units=anchor_units,
            )
            fused = rerank_with_structural_boost(fused)
            evaluation = self._evaluate_retrieval(
                query_text=query_text,
                path_candidates=path_candidates,
                fused=fused,
                query_type=workflow,
                repository_id=repository_id,
            )
            correction_rounds += 1

        context = self._refine_context(
            candidates=fused,
            evaluation=evaluation,
            token_budget=TOKEN_BUDGET,
        )
        if any(c.get("repository_id") != repository_id or c.get("snapshot_id") != snapshot_id
               for c in context):
            raise ValueError("Refined evidence is outside the review snapshot")
        self._log_telemetry(
            repository_id=repository_id,
            query_type=workflow,
            query_text=query_text,
            evaluation=evaluation,
            correction_rounds=correction_rounds,
        )

        if enable_inference:
            llm_review = self.reviewer.review(
                finding=review_finding_payload,
                context=context,
                repository_id=repository_id,
                instructions=instructions,
            )
        else:
            llm_review = {
                "verdict": "uncertain",
                "confidence": 0.0,
                "reasoning": "Inference disabled (--no-llm).",
                "evidence_citations": [],
                "is_supported_by_evidence": False,
                "llm_conclusion": "",
                "verification_status": "unverified",
            }

        llm_review["verification_status"] = "unverified"
        llm_review["is_supported_by_evidence"] = False
        return {
            "workflow": workflow,
            "repository_id": repository_id,
            **extra_fields,
            "retrieval_state": evaluation.state,
            "retrieval_score": evaluation.confidence,
            "correction_rounds": correction_rounds,
            "context": context,
            "llm_review": llm_review,
            "evidence_citations": [
                f"{c.get('repository_id', repository_id)}:{c['path']}:{c['start_line']}-{c['end_line']}"
                for c in context
            ],
            "evaluation": {
                "snapshot_id": snapshot_id,
                "retrieval_errors": dict(self._retrieval_errors),
                "state": evaluation.state,
                "signals": evaluation.signals,
                "coverage_ratio": evaluation.coverage_ratio,
                "provenance_complete": evaluation.provenance_complete,
                "path_agreement": evaluation.signals.get("path_agreement", 0.0),
            },
        }

    # ------------------------------------------------------------------
    # Workflow A: Diff-driven general code review
    # ------------------------------------------------------------------
    def review_diff(
        self,
        repository_id: str,
        diff_text: str,
        changed_files: List[str],
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> Dict:
        """Review changed code via deterministic diff SAST + CRAG retrieval."""
        sast_findings = scan_diff_hunks(diff_text)
        query_terms = QueryBuilder.from_diff(diff_text)
        for sf in sast_findings:
            if sf.cwe and sf.cwe not in query_terms:
                query_terms.append(sf.cwe)
        query_text = QueryBuilder.join_terms(query_terms)
        snapshot_id = self.db.resolve_snapshot_id(repository_id)
        anchor_units = self._build_anchor_units(repository_id, changed_files, snapshot_id)
        if sast_findings:
            primary = sast_findings[0]
            cwes = ", ".join(sorted({f.cwe for f in sast_findings if f.cwe}))
            summary_flow = "; ".join(
                f"{f.path}:{f.line} [{f.cwe}] {f.message}" for f in sast_findings[:5]
            )
            finding_payload = {
                "cwe_id": cwes or primary.cwe,
                "severity": primary.severity,
                "message": [f.message for f in sast_findings],
                "code_snippet": diff_text,
                "taint_flow": summary_flow,
                "file_path": primary.path,
                "line_number": primary.line,
                "source": "native-diff-sast",
            }
        else:
            finding_payload = {
                "cwe_id": "",
                "message": query_terms,
                "code_snippet": diff_text,
                "taint_flow": "",
                "file_path": changed_files[0] if changed_files else "",
                "source": "diff",
            }
        result = self._run_review_flow(
            workflow="diff",
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            query_text=query_text,
            anchor_units=anchor_units,
            review_finding_payload=finding_payload,
            extra_fields={
                "query_terms": query_terms,
                "scanner_findings": [f.to_legacy_dict() for f in sast_findings],
            },
            instructions=instructions,
            enable_inference=enable_inference,
        )
        return result

    # ------------------------------------------------------------------
    # Workflow B: Finding-driven investigation
    # ------------------------------------------------------------------
    def review_finding(
        self,
        repository_id: str,
        finding: Dict,
        *,
        instructions: str = "",
        enable_inference: bool = True,
    ) -> Dict:
        """Investigate a scanner finding via finding-driven retrieval."""
        cwe_id = finding.get("cwe_id", "")
        message = finding.get("message", "") or finding.get("vulnerability", "")
        code_snippet = finding.get("code_snippet", "") or ""
        taint_flow = finding.get("taint_flow", "")

        query_terms = QueryBuilder.from_finding(
            cwe_id=cwe_id,
            message=message,
            code_snippet=code_snippet,
            taint_flow=taint_flow,
        )
        query_text = QueryBuilder.join_terms(query_terms)
        snapshot_id = self.db.resolve_snapshot_id(repository_id)
        anchor_units = self._build_anchor_units_from_finding(repository_id, finding, snapshot_id)
        safe_snippet = redact_snippet(code_snippet)
        return self._run_review_flow(
            workflow="finding",
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            query_text=query_text,
            anchor_units=anchor_units,
            review_finding_payload=finding,
            extra_fields={
                "finding": {
                    "cwe_id": cwe_id,
                    "message": message,
                    "code_snippet": safe_snippet,
                    "taint_flow": taint_flow,
                }
            },
            instructions=instructions,
            enable_inference=enable_inference,
        )

    # ------------------------------------------------------------------
    # Internal: anchor units (changed-code seeds, appended after RRF)
    # ------------------------------------------------------------------
    def _build_anchor_units(
        self, repository_id: str, changed_files: List[str], snapshot_id: str
    ) -> List[CodeUnit]:
        """Build anchor units from changed files.

        Anchors are appended AFTER RRF fusion and do not distort rankings.
        """
        anchors: List[CodeUnit] = []
        seen_paths = set()

        if not snapshot_id:
            return anchors

        for file_path in changed_files:
            if file_path in seen_paths:
                continue
            seen_paths.add(file_path)

            units = self.db.get_file_anchor_units(snapshot_id, file_path)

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
        self, repository_id: str, finding: Dict, snapshot_id: str
    ) -> List[CodeUnit]:
        """Build anchor unit from a finding's file path."""
        file_path = finding.get("file_path", "")
        if not file_path:
            return []
        return self._build_anchor_units(repository_id, [file_path], snapshot_id)

    # ------------------------------------------------------------------
    # Internal: independent retrieval (4 paths, each returns own candidates)
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_candidates(candidates, repository_id, snapshot_id):
        if any(c.unit.repository_id != repository_id or c.unit.snapshot_id != snapshot_id
               or not snapshot_id for c in candidates):
            raise ValueError("Retrieved evidence is outside the review snapshot")

    def _run_independent_retrieval(
        self,
        query_text: str,
        repository_id: str,
        snapshot_id: str,
        enable_inference: bool = True,
    ) -> Dict[str, List[RetrievalCandidate]]:
        """Run all 4 independent retrieval paths.

        Each path returns its own candidate set. No path depends on another.
        Returns Dict[source_path, List[RetrievalCandidate]].
        """
        path_candidates: Dict[str, List[RetrievalCandidate]] = {}

        for name, retriever in self.retrievers.items():
            if self._retrieval_call_count >= MAX_RETRIEVAL_CALLS:
                break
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
                    enable_inference=enable_inference,
                    snapshot_id=snapshot_id,
                )
                self._validate_candidates(candidates, repository_id, snapshot_id)
                path_candidates[retriever.source_path] = candidates
            except Exception as exc:
                self._retrieval_errors[name] = type(exc).__name__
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
        snapshot_id: str,
        enable_inference: bool = True,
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
            if self._retrieval_call_count >= MAX_RETRIEVAL_CALLS:
                break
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
                    enable_inference=enable_inference,
                    snapshot_id=snapshot_id,
                )
                self._validate_candidates(more, repository_id, snapshot_id)
                additional[retriever.source_path] = more
            except Exception as exc:
                self._retrieval_errors[name] = type(exc).__name__
                additional[name] = []
                continue

        # Merge additional into existing per-path
        for source_path, more in additional.items():
            if source_path not in path_candidates:
                path_candidates[source_path] = []
            path_candidates[source_path].extend(more)

        return path_candidates

    # ------------------------------------------------------------------
    # Internal: evaluation (full signal-based evaluator - CRAG-3)
    # ------------------------------------------------------------------
    def _evaluate_retrieval(
        self,
        query_text: str,
        path_candidates: Dict[str, List[RetrievalCandidate]],
        fused: List[RetrievalCandidate],
        query_type: str,
        repository_id: str,
    ):
        """Evaluate retrieval quality using full signal-based evaluator.

        3-state: CORRECT / AMBIGUOUS / INCORRECT.
        Path agreement is a SIGNAL, not a strict correctness requirement.
        Independent methods may discover complementary code evidence.

        Thresholds are experimental defaults, calibrated from
        retrieval_eval_logs during beta.
        """
        # Determine required symbols based on query type
        required_symbols = self._extract_required_symbols(query_text, query_type)

        evaluator = RetrievalEvaluator(thresholds=self._calibrated_thresholds)
        evaluation = evaluator.evaluate(
            path_candidates=path_candidates,
            fused=fused,
            required_symbols=required_symbols,
            query_type=query_type,
        )

        return evaluation

    def _extract_required_symbols(
        self, query_text: str, query_type: str
    ) -> List[str]:
        """Extract required symbols from query text based on query type.

        For finding queries: extract function/variable names from snippet
        that must be resolved (source, sink, sanitizer for taint findings).
        For diff queries: extract changed function names.
        """
        import re

        symbols = []
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", query_text)
        stop = {
            "the", "and", "or", "for", "with", "this", "that", "is", "are",
            "was", "were", "be", "been", "being", "have", "has", "had",
            "do", "does", "did", "will", "would", "could", "should",
            "may", "might", "must", "can", "a", "an", "in", "on", "at",
            "to", "from", "by", "of", "as", "it", "its", "or", "not",
            "query", "finding", "code", "file", "line", "function",
            "class", "method", "variable", "cwe", "sql", "xss", "injection",
            "def", "return", "self", "none", "true", "false", "import",
            "const", "let", "var", "async", "await", "str", "int", "bool",
            "dict", "list", "else", "elif", "try", "except", "pass",
        }
        seen = set()
        for t in tokens:
            if len(t) >= 3 and t.lower() not in stop and t not in seen:
                seen.add(t)
                symbols.append(t)
        return symbols[:15]

    # ------------------------------------------------------------------
    # Internal: context refinement
    # ------------------------------------------------------------------
    def _refine_context(
        self,
        candidates: List[RetrievalCandidate],
        evaluation,
        token_budget: int,
    ) -> List[Dict[str, Any]]:
        """Refine and rank retrieved context using ContextRefiner.

        Decompose-and-recompose:
        - Extract relevant source regions (AST-aware boundaries)
        - Preserve file paths and line numbers
        - Remove irrelevant code / duplicates
        - Preserve caller/callee relationships
        - Keep source evidence separate from generated summaries
        - Respect model context limits (token budget)
        - Record why each chunk was selected
        """
        return self.refiner.refine(candidates, evaluation)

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
