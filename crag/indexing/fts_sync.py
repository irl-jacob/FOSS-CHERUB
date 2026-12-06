# crag/indexing/fts_sync.py - FTS5 synchronization for CRAG indexing
#
# Manages the external-content FTS5 table (code_fts) that mirrors code_units.
# Provides trigger management, initial rebuild, and stale-result detection.

from typing import Any

from crag.db import CRAGDatabase


class FTSSync:
    """Synchronizes the code_fts FTS5 table with code_units."""

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def ensure_triggers(self) -> None:
        """Create FTS5 triggers if they don't exist."""
        self.db._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_ai AFTER INSERT ON code_units BEGIN
                INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
                VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
            END;
            """
        )
        self.db._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_ad AFTER DELETE ON code_units BEGIN
                INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
                VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
            END;
            """
        )
        self.db._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_au AFTER UPDATE ON code_units BEGIN
                INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
                VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
                INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
                VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
            END;
            """
        )

    def rebuild(self) -> int:
        """Full rebuild of code_fts from code_units.

        Called inside migration transaction and on-demand when FTS index
        is suspected to be out of sync.
        """
        return self.db.rebuild_fts()

    def check_stale(self) -> bool:
        """Detect if FTS5 index is out of sync with code_units.

        Compares row counts; if they differ, the index is stale.
        """
        units_count = self.db._execute(
            "SELECT COUNT(*) FROM code_units"
        ).fetchone()[0]
        fts_count = self.db._execute(
            "SELECT COUNT(*) FROM code_fts"
        ).fetchone()[0]
        return units_count != fts_count

    def sync(self) -> int:
        """Ensure triggers exist and rebuild if stale.

        Returns the number of rows in the FTS table after sync.
        """
        self.ensure_triggers()
        if self.check_stale():
            self.rebuild()
        cur = self.db._execute("SELECT COUNT(*) FROM code_fts")
        return cur.fetchone()[0]


__all__ = ["FTSSync"]
