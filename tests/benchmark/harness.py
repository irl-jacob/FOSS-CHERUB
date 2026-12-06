# tests/benchmark/harness.py - Retrieval benchmark harness
#
# Defines metrics and A/B/C comparison framework for retrieval quality.
# Metrics are computed per query and aggregated across all queries.
#
# Configs compared:
#   A: Scanner + LLM, no retrieval context (baseline)
#   B: Standard hybrid RAG (lexical + semantic, no evaluator/correction)
#   C: CRAG (hybrid + evaluator + corrective + refiner)
#
# Retrieval metrics are tracked separately from final review quality metrics.

import json
import math
import os
import statistics
from typing import Any, Dict, List, Optional

from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline
from crag.retrieval.historical import HistoricalRetriever
from crag.retrieval.lexical import LexicalRetriever
from crag.retrieval.semantic import SemanticRetriever
from crag.retrieval.structural import StructuralRetriever
from crag.retrieval.fusion import fuse_candidates, deduplicate_candidates, rerank_with_structural_boost
from crag.indexing.coordinator import IndexingCoordinator


class RetrievalBenchmark:
    """Benchmark for retrieval quality across fixture repositories."""

    def __init__(self, db: CRAGDatabase, repo_path: str):
        self.db = db
        self.repo_path = repo_path
        self.pipeline = None

    def index_fixture(self) -> Dict:
        """Index the fixture repository."""
        coordinator = IndexingCoordinator(db=self.db, repo_path=self.repo_path)
        stats = coordinator.index_repository(snapshot_type="HEAD", force_full=True)
        return stats

    def build_pipeline(self) -> CRAGPipeline:
        """Build CRAG pipeline with all 4 retrievers."""
        from crag.pipeline import _build_default_retrievers
        retrievers = _build_default_retrievers(self.db, self.repo_path)
        self.pipeline = CRAGPipeline(db=self.db, retrievers=retrievers, repo_path=self.repo_path)
        return self.pipeline

    def run_lexical_only(self, query_text: str, top_k: int = 10) -> List[Dict]:
        """Config B baseline: lexical-only retrieval (standard RAG without semantic)."""
        retriever = LexicalRetriever(self.db)
        candidates = retriever.retrieve(query_text, self.db.get_repository_by_path(self.repo_path)["id"], top_k=top_k)
        return [self._candidate_to_dict(c) for c in candidates]

    def run_hybrid_rag(self, query_text: str, top_k: int = 10) -> List[Dict]:
        """Config B: Standard hybrid RAG (lexical + semantic, no evaluator/correction)."""
        repo_row = self.db.get_repository_by_path(self.repo_path)
        repo_id = repo_row["id"]

        path_candidates: Dict[str, List] = {}
        for name, retriever in [("lexical", LexicalRetriever(self.db)), ("semantic", SemanticRetriever(self.db))]:
            cands = retriever.retrieve(query_text, repo_id, top_k=top_k)
            path_candidates[retriever.source_path] = cands

        fused = fuse_candidates(path_candidates, top_k=top_k)
        return [self._candidate_to_dict(c) for c in fused]

    def run_crag(self, query_text: str, query_type: str = "finding", top_k: int = 10) -> Dict:
        """Config C: Full CRAG with evaluator + corrective + refiner.

        Note: Full CRAG evaluation is executed in CRAG-3. This method is a
        placeholder stub for future use.
        """
        if self.pipeline is None:
            self.build_pipeline()

        repo_row = self.db.get_repository_by_path(self.repo_path)
        repo_id = repo_row["id"]

        finding = {
            "cwe_id": "",
            "message": query_text,
            "code_snippet": "",
            "taint_flow": "",
            "file_path": "",
        }

        result = self.pipeline.review_finding(repo_id, finding)
        return result

    def _candidate_to_dict(self, candidate) -> Dict:
        return {
            "unit_id": candidate.unit.id,
            "path": candidate.unit.path,
            "start_line": candidate.unit.start_line,
            "end_line": candidate.unit.end_line,
            "unit_type": candidate.unit.unit_type,
            "name": candidate.unit.name,
            "source_path": candidate.source_path,
            "score": candidate.rank_rrf,
        }

    def compute_recall_at_k(
        self, retrieved_units: List[Dict], ground_truth_units: List[str], k: int
    ) -> float:
        """Compute Recall@K: fraction of ground truth units in top-K retrieved."""
        if not ground_truth_units:
            return 1.0  # Vacuously true for empty ground truth

        retrieved_paths = set()
        for u in retrieved_units[:k]:
            retrieved_paths.add(f"{u['path']}:{u['start_line']}-{u['end_line']}")

        gt_paths = set()
        for gt in ground_truth_units:
            # gt is like "app.py::get_db_connection" - need to map to path:line
            # For simplicity, match by file path
            parts = gt.split("::")
            if len(parts) >= 1:
                gt_paths.add(parts[0])

        if not gt_paths:
            return 1.0

        matched = len(retrieved_paths & gt_paths)
        return matched / len(gt_paths)

    def compute_mrr(
        self, retrieved_units: List[Dict], ground_truth_units: List[str]
    ) -> float:
        """Compute Mean Reciprocal Rank."""
        if not ground_truth_units:
            return 1.0

        gt_paths = set()
        for gt in ground_truth_units:
            parts = gt.split("::")
            if len(parts) >= 1:
                gt_paths.add(parts[0])

        for rank, u in enumerate(retrieved_units, start=1):
            if u["path"] in gt_paths:
                return 1.0 / rank
        return 0.0

    def compute_ndcg_at_k(
        self, retrieved_units: List[Dict], ground_truth_units: List[str], k: int
    ) -> float:
        """Compute nDCG@K with binary relevance."""
        if not ground_truth_units:
            return 1.0

        gt_paths = set()
        for gt in ground_truth_units:
            parts = gt.split("::")
            if len(parts) >= 1:
                gt_paths.add(parts[0])

        dcg = 0.0
        for rank, u in enumerate(retrieved_units[:k], start=1):
            rel = 1.0 if u["path"] in gt_paths else 0.0
            dcg += rel / math.log2(rank + 1)

        # Ideal DCG
        idcg = sum(1.0 / math.log2(i + 1) for i in range(1, min(len(gt_paths), k) + 1))
        if idcg == 0:
            return 1.0
        return dcg / idcg

    def compute_context_precision(
        self, retrieved_units: List[Dict], ground_truth_units: List[str]
    ) -> float:
        """Compute context precision: fraction of retrieved units that are relevant."""
        if not retrieved_units:
            return 1.0  # Vacuously true

        gt_paths = set()
        for gt in ground_truth_units:
            parts = gt.split("::")
            if len(parts) >= 1:
                gt_paths.add(parts[0])

        if not gt_paths:
            return 0.0  # Retrieved something but ground truth is empty

        relevant = sum(1 for u in retrieved_units if u["path"] in gt_paths)
        return relevant / len(retrieved_units)

    def compute_evidence_coverage(
        self, retrieved_units: List[Dict], ground_truth_units: List[str]
    ) -> float:
        """Compute evidence coverage: fraction of ground truth files covered."""
        if not ground_truth_units:
            return 1.0

        gt_paths = set()
        for gt in ground_truth_units:
            parts = gt.split("::")
            if len(parts) >= 1:
                gt_paths.add(parts[0])

        retrieved_paths = set(u["path"] for u in retrieved_units)
        if not gt_paths:
            return 1.0

        covered = len(retrieved_paths & gt_paths)
        return covered / len(gt_paths)


def aggregate_metrics(metric_lists: Dict[str, List[float]]) -> Dict[str, float]:
    """Aggregate metric lists into mean, std, and 95% CI."""
    result = {}
    for metric, values in metric_lists.items():
        if not values:
            continue
        mean = statistics.mean(values)
        std = statistics.stdev(values) if len(values) > 1 else 0.0
        # 95% CI: mean +/- 1.96 * std / sqrt(n)
        n = len(values)
        ci_half_width = 1.96 * std / math.sqrt(n) if n > 1 else 0.0
        result[metric] = {
            "mean": round(mean, 4),
            "std": round(std, 4),
            "ci_half_width": round(ci_half_width, 4),
            "ci_lower": round(mean - ci_half_width, 4),
            "ci_upper": round(mean + ci_half_width, 4),
            "n": n,
        }
    return result


__all__ = ["RetrievalBenchmark", "aggregate_metrics"]
