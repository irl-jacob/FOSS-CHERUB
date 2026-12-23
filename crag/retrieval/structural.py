# crag/retrieval/structural.py - Independent structural retrieval
#
# Retrieves candidates via symbol resolution and call-graph traversal
# (1-2 hops, bounded). Independent path — does not depend on lexical or
# semantic results.

from typing import List

from crag.db import CRAGDatabase
from crag.retrieval.base import Retriever
from crag.schemas import CodeUnit, RetrievalCandidate


class StructuralRetriever(Retriever):
    """Structural retrieval through symbol resolution and call-graph traversal.

    Resolves symbol names appearing in the query to their defining code units,
    then traverses callers/callees (1-2 hops, bounded) to find related code.
    """

    name = "structural"
    source_path = "ast"

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def retrieve(
        self,
        query_text: str,
        repository_id: str,
        top_k: int = 50,
        **kwargs,
    ) -> List[RetrievalCandidate]:
        """Retrieve structurally related code units.

        Steps:
        1. Extract symbol names from query text
        2. Resolve each symbol to its defining code unit via symbols table
        3. Traverse callers/callees (bounded to 2 hops)
        4. Return independent candidate set
        """
        snapshot_id = self.db.resolve_snapshot_id(repository_id, kwargs.get("snapshot_id"))
        if not snapshot_id:
            return []
        symbol_names = self._extract_symbol_names(query_text)
        if not symbol_names:
            return []

        # Step 2: Resolve symbols to code units
        resolved_units: List[CodeUnit] = []
        seen_unit_ids = set()

        for symbol_name in symbol_names:
            units = self._resolve_symbol(repository_id, symbol_name, snapshot_id)
            for unit in units:
                if unit.id not in seen_unit_ids:
                    seen_unit_ids.add(unit.id)
                    resolved_units.append(unit)

        # Step 3: Traverse callers/callees (bounded)
        expanded_units = list(resolved_units)
        for unit in resolved_units:
            if unit.id is None:
                continue
            # Find callers and callees (1 hop)
            neighbors = self._get_call_neighbors(repository_id, unit.id, snapshot_id)
            for neighbor in neighbors:
                if neighbor.id not in seen_unit_ids:
                    seen_unit_ids.add(neighbor.id)
                    expanded_units.append(neighbor)

        # Step 4: Build candidates
        candidates: List[RetrievalCandidate] = []
        for rank, unit in enumerate(expanded_units[:top_k], start=1):
            match_reasons = []
            if unit.id in seen_unit_ids:
                match_reasons.append(f"symbol:{unit.qualified_name or unit.name or 'unknown'}")
            candidates.append(
                RetrievalCandidate(
                    unit=unit,
                    score_structural=1.0 / rank,
                    match_reasons=match_reasons,
                    source_path=self.source_path,
                )
            )

        return candidates

    def _extract_symbol_names(self, query_text: str) -> List[str]:
        """Extract potential symbol names from query text.

        Looks for identifiers that look like function names, class names,
        variable names in the query.
        """
        import re

        # Extract CamelCase and snake_case identifiers (length >= 3)
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", query_text)
        # Filter common English stop words and very short tokens
        stop = {
            "the", "and", "or", "for", "with", "this", "that", "is", "are",
            "was", "were", "be", "been", "being", "have", "has", "had",
            "do", "does", "did", "will", "would", "could", "should",
            "may", "might", "must", "can", "a", "an", "in", "on", "at",
            "to", "from", "by", "of", "as", "it", "its", "or", "not",
            "query", "finding", "code", "file", "line", "function",
            "class", "method", "variable",
        }
        symbols = []
        seen = set()
        for t in tokens:
            if len(t) >= 3 and t.lower() not in stop and t not in seen:
                seen.add(t)
                symbols.append(t)
        return symbols[:20]

    def _resolve_symbol(
        self, repository_id: str, symbol_name: str, snapshot_id: str
    ) -> List[CodeUnit]:
        """Resolve a symbol name to its defining code unit(s).

        Tries exact qualified_name match first, then symbol_name match.
        """
        rows = self.db.get_units_by_symbol_name(repository_id, symbol_name, snapshot_id)

        units: List[CodeUnit] = []
        for row in rows:
            units.append(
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
        return units

    def _get_call_neighbors(
        self, repository_id: str, unit_id: int, snapshot_id: str
    ) -> List[CodeUnit]:
        """Get callers and callees of a code unit (1 hop, bounded)."""
        neighbor_rows = self.db.get_call_neighbor_units(repository_id, unit_id, snapshot_id)

        units: List[CodeUnit] = []
        seen = set()
        for row in neighbor_rows:
            if row["id"] in seen or row["id"] == unit_id:
                continue
            seen.add(row["id"])
            units.append(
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

        return units[:10]  # Bound traversal


__all__ = ["StructuralRetriever"]
