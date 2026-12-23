# crag/retrieval/fusion.py - Reciprocal Rank Fusion + dedup + rerank
#
# Fuses candidates from independent retrieval paths using RRF.
# Changed-code anchors are appended AFTER fusion (do not distort RRF).
# Path agreement is a signal, not a strict correctness requirement.

from typing import Dict, List, Optional

from crag.config import FUSION_TOP_K, RRF_K
from crag.schemas import CodeUnit, RetrievalCandidate


def rrf_score(ranks: Dict[str, int], k: int = RRF_K) -> float:
    """Compute Reciprocal Rank Fusion score.

    score = sum(1 / (k + rank_i)) across all paths where the candidate appears.
    """
    return sum(1.0 / (k + rank) for rank in ranks.values())


def fuse_candidates(
    path_candidates: Dict[str, List[RetrievalCandidate]],
    top_k: int = FUSION_TOP_K,
    anchor_units: Optional[List[CodeUnit]] = None,
) -> List[RetrievalCandidate]:
    """Fuse candidates from independent retrieval paths using RRF.

    Args:
        path_candidates: Dict mapping source_path -> list of candidates from that path
        top_k: Maximum number of fused candidates to return
        anchor_units: Changed-code anchors (appended after fusion, do not affect RRF)

    Returns:
        Fused, deduplicated candidate list sorted by RRF score.
        Anchors are appended at the end without RRF scores.
    """
    # Collect all candidates by unit identity
    by_unit: Dict[str, RetrievalCandidate] = {}
    path_ranks: Dict[str, Dict[str, int]] = {}  # unit_key -> {source_path: rank}

    for source_path, candidates in path_candidates.items():
        for rank, candidate in enumerate(candidates, start=1):
            unit_key = _unit_key(candidate.unit)
            if unit_key not in by_unit:
                by_unit[unit_key] = candidate.model_copy(deep=True)
                # Reset scores for non-source_path fields
                by_unit[unit_key].score_lexical = 0.0
                by_unit[unit_key].score_semantic = 0.0
                by_unit[unit_key].score_structural = 0.0
                by_unit[unit_key].score_historical = 0.0
                by_unit[unit_key].match_reasons = []
                path_ranks[unit_key] = {}

            # Set the score for this specific path
            if source_path == "fts5":
                by_unit[unit_key].score_lexical = candidate.score_lexical
            elif source_path == "embedding":
                by_unit[unit_key].score_semantic = candidate.score_semantic
            elif source_path == "ast":
                by_unit[unit_key].score_structural = candidate.score_structural
            elif source_path == "git":
                by_unit[unit_key].score_historical = candidate.score_historical

            # Union match_reasons
            existing_reasons = set(by_unit[unit_key].match_reasons)
            existing_reasons.update(candidate.match_reasons)
            by_unit[unit_key].match_reasons = list(existing_reasons)

            # Track rank for RRF
            path_ranks[unit_key][source_path] = rank

    # Compute RRF scores
    fused: List[RetrievalCandidate] = []
    for unit_key, candidate in by_unit.items():
        ranks = path_ranks.get(unit_key, {})
        candidate.rank_rrf = rrf_score(ranks, k=RRF_K)
        fused.append(candidate)

    # Sort by RRF score (descending)
    fused.sort(key=lambda c: c.rank_rrf, reverse=True)

    # Take top_k
    result = fused[:top_k]

    # Append anchors after fusion (do not distort RRF rankings)
    if anchor_units:
        existing_keys = {_unit_key(c.unit) for c in result}
        for anchor in anchor_units:
            anchor_key = _unit_key(anchor)
            if anchor_key not in existing_keys:
                result.append(
                    RetrievalCandidate(
                        unit=anchor,
                        rank_rrf=0.0,
                        match_reasons=["anchor:changed-code"],
                        source_path="anchor",
                    )
                )
                existing_keys.add(anchor_key)

    return result


def deduplicate_candidates(
    candidates: List[RetrievalCandidate],
) -> List[RetrievalCandidate]:
    """Remove duplicate candidates by unit identity.

    Keeps the candidate with the highest RRF score.
    Unions match_reasons across duplicates.
    """
    by_key: Dict[str, RetrievalCandidate] = {}
    for c in candidates:
        key = _unit_key(c.unit)
        if key not in by_key:
            by_key[key] = c.model_copy(deep=True)
        else:
            existing = by_key[key]
            # Keep higher RRF score
            if c.rank_rrf > existing.rank_rrf:
                existing.rank_rrf = c.rank_rrf
            # Union match_reasons
            existing_reasons = set(existing.match_reasons)
            existing_reasons.update(c.match_reasons)
            existing.match_reasons = list(existing_reasons)
            # Union path scores
            if c.score_lexical > existing.score_lexical:
                existing.score_lexical = c.score_lexical
            if c.score_semantic > existing.score_semantic:
                existing.score_semantic = c.score_semantic
            if c.score_structural > existing.score_structural:
                existing.score_structural = c.score_structural
            if c.score_historical > existing.score_historical:
                existing.score_historical = c.score_historical

    return list(by_key.values())


def rerank_with_structural_boost(
    candidates: List[RetrievalCandidate],
) -> List[RetrievalCandidate]:
    """Apply a lightweight structural boost after RRF.

    Boosts candidates that are in the same file or have direct caller/callee
    relationships. This is a lightweight rerank — no cross-encoder model.
    """
    # Build a set of file paths present in candidates
    file_paths = {c.unit.path for c in candidates}

    # Build a map of unit qualified_name -> candidate for relationship lookup
    by_qname: Dict[str, RetrievalCandidate] = {}
    for c in candidates:
        if c.unit.qualified_name:
            by_qname[c.unit.qualified_name] = c

    for c in candidates:
        boost = 0.0

        # Same-file boost: candidates in the same file as a high-RRF candidate
        high_rrf_files = {
            fc.unit.path
            for fc in candidates
            if fc.rank_rrf > 0.1
        }
        if c.unit.path in high_rrf_files:
            boost += 0.05

        # Direct relationship boost: if this unit's name appears in another
        # candidate's match_reasons as a caller/callee
        for other in candidates:
            if other is c:
                continue
            for reason in other.match_reasons:
                if c.unit.name and c.unit.name in reason:
                    boost += 0.03
                    break

        c.rank_rrf += boost

    # Re-sort
    candidates.sort(key=lambda c: c.rank_rrf, reverse=True)
    return candidates


def _unit_key(unit: CodeUnit) -> str:
    """Generate a unique key for a code unit."""
    if unit.id is not None:
        return f"{unit.repository_id}:{unit.snapshot_id}:id:{unit.id}"
    return f"{unit.repository_id}:{unit.snapshot_id}:{unit.path}:{unit.start_line}-{unit.end_line}"


__all__ = [
    "rrf_score",
    "fuse_candidates",
    "deduplicate_candidates",
    "rerank_with_structural_boost",
    "_unit_key",
]
