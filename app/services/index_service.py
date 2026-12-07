"""Index service: orchestrates repository indexing for CRAG retrieval."""

from typing import Any, Dict, Optional

from crag.db import CRAGDatabase
from crag.indexing.coordinator import IndexingCoordinator

from .result import IndexResult


class IndexService:
    """Repository indexing for CRAG retrieval.

    Wraps ``crag.indexing.coordinator.IndexingCoordinator`` and translates its
    stats into an :class:`IndexResult`.
    """

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def index_repository(
        self,
        repo_path: str,
        snapshot_type: str = "HEAD",
        force_full: bool = False,
    ) -> IndexResult:
        """Index a repository (incremental by default)."""
        coordinator = IndexingCoordinator(db=self.db, repo_path=repo_path)
        stats = coordinator.index_repository(
            snapshot_type=snapshot_type,
            force_full=force_full,
        )

        return IndexResult(
            repository_id=stats.get("repository_id", ""),
            snapshot_id=stats.get("snapshot_id", ""),
            snapshot_type=stats.get("snapshot_type", snapshot_type),
            files_total=stats.get("files_total", 0),
            files_indexed=stats.get("files_indexed", 0),
            files_skipped=stats.get("files_skipped", 0),
            files_deleted=stats.get("files_deleted", 0),
            units_created=stats.get("units_created", 0),
            symbols_created=stats.get("symbols_created", 0),
            imports_created=stats.get("imports_created", 0),
            calls_created=stats.get("calls_created", 0),
            fts_rows=stats.get("fts_rows", 0),
        )
