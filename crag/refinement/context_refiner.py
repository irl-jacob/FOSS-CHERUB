# crag/refinement/context_refiner.py - Context refinement (decompose-and-recompose)
#
# Takes retrieved candidates and produces a refined context for the LLM reviewer:
#   - Extract relevant source regions (AST-aware boundaries, not arbitrary splits)
#   - Preserve file paths and line numbers
#   - Remove irrelevant code
#   - Avoid duplicate context
#   - Preserve caller/callee relationships
#   - Keep source evidence separate from generated summaries
#   - Respect model context limits (token budget)
#   - Record why each chunk was selected
#
# A generated summary is NEVER treated as proof of a security vulnerability.

from typing import Any, Dict, List, Optional

from crag.schemas import CodeUnit, RetrievalCandidate


class ContextRefiner:
    """Decompose-and-recompose retrieved context for LLM review."""

    def __init__(self, token_budget: int = 4096, max_chunks: int = 12):
        self.token_budget = token_budget
        self.max_chunks = max_chunks

    # ------------------------------------------------------------------
    # Main refinement entry point
    # ------------------------------------------------------------------
    def refine(
        self,
        candidates: List[RetrievalCandidate],
        evaluation,
    ) -> List[Dict[str, Any]]:
        """Refine retrieved candidates into a review-ready context.

        Steps:
        1. Decompose: split into AST-aware regions (already done by indexer)
        2. Deduplicate: remove near-duplicate content
        3. Filter: drop chunks with empty match_reasons
        4. Preserve: caller/callee relationships as inline references
        5. Budget: pack highest-RRF chunks until token budget
        6. Cite: every chunk tagged with selection reason + path:line

        Returns list of context chunks, each with source evidence separated
        from any generated content.
        """
        # Step 1: Deduplicate repeated evidence at the same source location
        deduped = self._deduplicate(candidates)

        # Step 2: Filter out chunks with no match_reasons
        filtered = [c for c in deduped if c.match_reasons]

        # Step 3: Sort by RRF score (already sorted from fusion, but re-sort
        # after dedup/filter)
        filtered.sort(key=lambda c: c.rank_rrf, reverse=True)

        # Step 4: Preserve caller/callee relationships as inline references
        enriched = self._enrich_relationships(filtered)

        # Step 5: Budget-aware packing
        context = self._pack_within_budget(enriched)

        return context

    # ------------------------------------------------------------------
    # Step 1: Deduplicate
    # ------------------------------------------------------------------
    def _deduplicate(
        self, candidates: List[RetrievalCandidate]
    ) -> List[RetrievalCandidate]:
        """Remove repeated evidence without merging distinct source locations.

        Keeps the candidate with the highest RRF score, unions match_reasons.
        """
        by_hash: Dict[tuple, RetrievalCandidate] = {}
        for c in candidates:
            key = (c.unit.repository_id, c.unit.snapshot_id, c.unit.path,
                   c.unit.start_line, c.unit.end_line, c.unit.content_hash)
            if key not in by_hash:
                by_hash[key] = c.model_copy(deep=True)
            else:
                existing = by_hash[key]
                if c.rank_rrf > existing.rank_rrf:
                    existing.rank_rrf = c.rank_rrf
                existing_reasons = set(existing.match_reasons)
                existing_reasons.update(c.match_reasons)
                existing.match_reasons = list(existing_reasons)

        return list(by_hash.values())

    # ------------------------------------------------------------------
    # Step 4: Enrich relationships
    # ------------------------------------------------------------------
    def _enrich_relationships(
        self, candidates: List[RetrievalCandidate]
    ) -> List[RetrievalCandidate]:
        """Add caller/callee relationship references as inline context.

        Does not modify the underlying code units — just adds relationship
        metadata to match_reasons for the LLM to see.
        """
        # Build a set of all qualified names present
        qnames = {
            c.unit.qualified_name for c in candidates if c.unit.qualified_name
        }

        for c in candidates:
            # Check if any match_reasons reference another candidate's unit
            enriched_reasons = list(c.match_reasons)
            for reason in c.match_reasons:
                for other_qname in qnames:
                    if other_qname and other_qname in reason:
                        # This candidate references another in the set
                        if other_qname not in enriched_reasons:
                            enriched_reasons.append(
                                f"references:{other_qname}"
                            )
            c.match_reasons = enriched_reasons

        return candidates

    # ------------------------------------------------------------------
    # Step 5: Budget-aware packing
    # ------------------------------------------------------------------
    def _pack_within_budget(
        self, candidates: List[RetrievalCandidate]
    ) -> List[Dict[str, Any]]:
        """Pack candidates into context within token budget.

        Each chunk preserves:
          - file path, start/end line numbers
          - unit type, name, qualified name
          - verbatim source content
          - match_reasons (why this chunk was selected)
          - source_path (which retrieval path found it)
          - rank_rrf score

        Source evidence is kept separate from any generated content.
        """
        context: List[Dict[str, Any]] = []
        used_tokens = 0
        seen_citations = set()

        for c in candidates[: self.max_chunks]:
            citation = self._make_citation(c.unit)
            if citation in seen_citations:
                continue
            seen_citations.add(citation)

            # Estimate tokens (rough: chars / 4)
            content_tokens = len(c.unit.content) // 4
            overhead_tokens = 50  # metadata overhead per chunk
            total_tokens = content_tokens + overhead_tokens

            if used_tokens + total_tokens > self.token_budget:
                continue

            # Estimate tokens for this chunk
            context.append({
                "unit_id": c.unit.id,
                "repository_id": c.unit.repository_id,
                "snapshot_id": c.unit.snapshot_id,
                "language": c.unit.language,
                "file_hash": c.unit.file_hash,
                "path": c.unit.path,
                "start_line": c.unit.start_line,
                "end_line": c.unit.end_line,
                "unit_type": c.unit.unit_type,
                "name": c.unit.name,
                "qualified_name": c.unit.qualified_name,
                "scope": c.unit.scope,
                # Source evidence (verbatim code) — kept separate from generated
                "source_evidence": {
                    "content": c.unit.content,
                    "content_hash": c.unit.content_hash,
                },
                # Why this chunk was selected
                "selection_reasons": c.match_reasons,
                "source_path": c.source_path,
                "retrieval_scores": {
                    "lexical": c.score_lexical,
                    "semantic": c.score_semantic,
                    "structural": c.score_structural,
                    "historical": c.score_historical,
                    "rrf": c.rank_rrf,
                },
                "estimated_tokens": total_tokens,
            })
            used_tokens += total_tokens

        return context

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _make_citation(unit: CodeUnit) -> str:
        """Create a unique citation for a code unit."""
        return f"{unit.repository_id}:{unit.snapshot_id}:{unit.path}:{unit.start_line}-{unit.end_line}"

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Rough token estimate: chars / 4."""
        return max(1, len(text) // 4)


__all__ = ["ContextRefiner"]
