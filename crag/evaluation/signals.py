# crag/evaluation/signals.py - Retrieval quality signals
#
# Computes individual signals used by the 3-state evaluator:
#   - Lexical relevance
#   - Semantic relevance
#   - Structural relevance
#   - Required-context coverage
#   - Provenance completeness
#   - Retrieval-path agreement
#
# Path agreement is a SIGNAL, not a strict correctness requirement.
# Independent retrieval methods may discover complementary code evidence.

from typing import Any, Dict, List

from crag.schemas import RetrievalCandidate


def compute_lexical_signal(candidates: List[RetrievalCandidate]) -> float:
    """Lexical relevance signal: max BM25 score from FTS5 results."""
    if not candidates:
        return 0.0
    return max((c.score_lexical for c in candidates), default=0.0)


def compute_semantic_signal(candidates: List[RetrievalCandidate]) -> float:
    """Semantic relevance signal: max cosine similarity from embeddings."""
    if not candidates:
        return 0.0
    return max((c.score_semantic for c in candidates), default=0.0)


def compute_structural_signal(candidates: List[RetrievalCandidate]) -> float:
    """Structural relevance signal: max structural score from AST/call graph."""
    if not candidates:
        return 0.0
    return max((c.score_structural for c in candidates), default=0.0)


def compute_historical_signal(candidates: List[RetrievalCandidate]) -> float:
    """Historical relevance signal: max historical score from git metadata."""
    if not candidates:
        return 0.0
    return max((c.score_historical for c in candidates), default=0.0)


def compute_coverage_ratio(
    candidates: List[RetrievalCandidate],
    required_symbols: List[str],
) -> float:
    """Required-context coverage: fraction of required symbols resolved.

    required_symbols: symbol names that must be found in retrieved context
    (e.g., source, sink, sanitizer for a taint finding).
    """
    if not required_symbols:
        return 1.0  # Vacuously true when no symbols required

    resolved = set()
    for c in candidates:
        unit_name = c.unit.name or ""
        qualified = c.unit.qualified_name or ""
        for symbol in required_symbols:
            if symbol in unit_name or symbol in qualified:
                resolved.add(symbol)

    return len(resolved) / len(required_symbols)


def compute_provenance_complete(candidates: List[RetrievalCandidate]) -> bool:
    """Provenance completeness: every retrieved unit has path:line citation."""
    if not candidates:
        return False
    for c in candidates:
        if not c.unit.path or not c.unit.start_line:
            return False
    return True


def compute_path_agreement(
    path_candidates: Dict[str, List[RetrievalCandidate]],
) -> float:
    """Retrieval-path agreement signal.

    Fraction of top-5 candidates (per path) that appear in >=2 paths.
    This is a SIGNAL only — independent methods may discover complementary
    evidence, so lack of agreement does not force INCORRECT.

    Returns value in [0, 1].
    """
    if not path_candidates:
        return 0.0

    unit_path_count: Dict[str, int] = {}
    for source_path, candidates in path_candidates.items():
        for c in candidates[:5]:  # Top 5 per path
            key = f"{c.unit.repository_id}:{c.unit.path}:{c.unit.start_line}-{c.unit.end_line}"
            unit_path_count[key] = unit_path_count.get(key, 0) + 1

    if not unit_path_count:
        return 0.0

    multi_path_count = sum(1 for count in unit_path_count.values() if count >= 2)
    return multi_path_count / len(unit_path_count)


def compute_all_signals(
    path_candidates: Dict[str, List[RetrievalCandidate]],
    fused: List[RetrievalCandidate],
    required_symbols: List[str],
) -> Dict[str, float]:
    """Compute all evaluation signals at once."""
    lexical = compute_lexical_signal(fused)
    semantic = compute_semantic_signal(fused)
    structural = compute_structural_signal(fused)
    historical = compute_historical_signal(fused)
    coverage = compute_coverage_ratio(fused, required_symbols)
    provenance = compute_provenance_complete(fused)
    agreement = compute_path_agreement(path_candidates)

    return {
        "lexical": round(lexical, 4),
        "semantic": round(semantic, 4),
        "structural": round(structural, 4),
        "historical": round(historical, 4),
        "coverage_ratio": round(coverage, 4),
        "path_agreement": round(agreement, 4),
        "provenance_complete": 1.0 if provenance else 0.0,
    }


__all__ = [
    "compute_lexical_signal",
    "compute_semantic_signal",
    "compute_structural_signal",
    "compute_historical_signal",
    "compute_coverage_ratio",
    "compute_provenance_complete",
    "compute_path_agreement",
    "compute_all_signals",
]
