# crag/retrieval/lexical.py - Lexical retrieval via SQLite FTS5
#
# Independent retrieval path: constructs its own query from finding/diff
# terms and searches the FTS5 external-content table.
# Does NOT depend on any other retrieval path.

import re
from typing import List

from crag.db import CRAGDatabase
from crag.retrieval.base import Retriever
from crag.schemas import CodeUnit, RetrievalCandidate


class LexicalRetriever(Retriever):
    """Lexical (BM25) retrieval using SQLite FTS5."""

    name = "lexical"
    source_path = "fts5"

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def retrieve(
        self,
        query_text: str,
        repository_id: str,
        top_k: int = 50,
        **kwargs,
    ) -> List[RetrievalCandidate]:
        """Search FTS5 for lexical matches.

        Query is constructed from finding/diff identifiers and terms.
        Returns an independent candidate set.
        """
        snapshot_id = self.db.resolve_snapshot_id(repository_id, kwargs.get("snapshot_id"))
        if not snapshot_id:
            return []
        fts_query = self._build_fts_query(query_text)
        if not fts_query:
            return []

        rows = self.db.fts_search(fts_query, repository_id, snapshot_id, limit=top_k)

        candidates: List[RetrievalCandidate] = []
        for row in rows:
            unit = CodeUnit(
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
            # BM25 rank: lower is better. Normalize to 0-1 score.
            raw_rank = row.get("rank", 0.0)
            score = self._normalize_bm25(raw_rank)

            match_reasons = [f"fts5:{term}" for term in self._extract_terms(query_text)]

            candidates.append(
                RetrievalCandidate(
                    unit=unit,
                    score_lexical=score,
                    match_reasons=match_reasons,
                    source_path=self.source_path,
                )
            )

        return candidates

    def _build_fts_query(self, query_text: str) -> str:
        """Convert raw query text into an FTS5-compatible query.

        Extracts identifiers and significant terms, joins with OR.
        FTS5 uses AND/OR/NOT and prefix matching with *.
        """
        terms = self._extract_terms(query_text)
        if not terms:
            return ""
        # Quote terms that contain special chars, otherwise use as-is
        quoted = []
        for t in terms:
            if re.match(r"^[a-zA-Z0-9_]+$", t):
                quoted.append(t)
            else:
                quoted.append(f'"{t}"')
        return " OR ".join(quoted)

    def _extract_terms(self, query_text: str) -> List[str]:
        """Extract significant terms from query text."""
        # Simple tokenization: split on non-alphanumeric, keep identifiers
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", query_text)
        # Filter out very short tokens and common stop words
        stop = {"the", "and", "or", "for", "with", "this", "that", "is", "are"}
        terms = [t for t in tokens if len(t) >= 3 and t.lower() not in stop]
        # Deduplicate while preserving order
        seen = set()
        unique = []
        for t in terms:
            if t not in seen:
                seen.add(t)
                unique.append(t)
        return unique[:20]

    def _normalize_bm25(self, raw_rank: float) -> float:
        """Normalize BM25 rank to a 0-1 score (higher = better).

        FTS5 bm25() returns lower values for better matches.
        We use a sigmoid-like normalization: 1 / (1 + rank).
        """
        if raw_rank is None:
            return 0.0
        return 1.0 / (1.0 + abs(raw_rank))


__all__ = ["LexicalRetriever"]
