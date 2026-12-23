# crag/indexing/fts_sync.py - FTS5 synchronization for CRAG indexing
#
# Manages the external-content FTS5 table (code_fts) that mirrors code_units.
# Provides trigger management, initial rebuild, and stale-result detection.

from crag.db import CRAGDatabase


class FTSSync:
    """Synchronizes the code_fts FTS5 table with code_units."""

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def ensure_triggers(self) -> None:
        """Create FTS5 triggers if they don't exist."""
        self.db.ensure_fts_triggers()

    def rebuild(self) -> int:
        """Full rebuild of code_fts from code_units."""
        return self.db.rebuild_fts()

    def check_stale(self) -> bool:
        """Detect if FTS5 index is out of sync with code_units."""
        return self.db.count_code_units() != self.db.count_fts_rows()

    def sync(self) -> int:
        """Ensure triggers exist and rebuild if stale."""
        self.ensure_triggers()
        if self.check_stale():
            self.rebuild()
        return self.db.count_fts_rows()


__all__ = ["FTSSync"]
