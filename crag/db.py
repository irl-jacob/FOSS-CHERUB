# crag/db.py - CRAG-specific database access layer
#
# Builds on db.adapter.DatabaseAdapter with CRAG-focused accessors:
#   - code_units (AST-aware chunks, snapshot-scoped)
#   - symbols, imports, calls
#   - code_embeddings (multi-model)
#   - code_fts (FTS5 external-content table)
#   - retrieval_eval_logs (for threshold calibration)

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from db.adapter import DatabaseAdapter


class CRAGDatabase(DatabaseAdapter):
    """Database accessor for CRAG tables.

    Extends DatabaseAdapter with indexing, retrieval, and telemetry operations.
    """

    # ------------------------------------------------------------------
    # Repository / snapshot helpers
    # ------------------------------------------------------------------
    def get_or_create_repository(self, root_path: str) -> str:
        """Get existing repository id or create a new one."""
        existing = self.get_repository_by_path(root_path)
        if existing:
            return existing["id"]
        return self.create_repository(root_path)

    def resolve_snapshot_id(self, repository_id: str, snapshot_id: Optional[str] = None) -> str:
        """Resolve latest once, or validate an explicitly captured retrieval scope."""
        if snapshot_id == "":
            return ""
        snapshot = (self.get_latest_snapshot(repository_id) if snapshot_id is None
                    else self.get_snapshot(snapshot_id))
        if snapshot is None:
            if snapshot_id is not None:
                raise ValueError("Snapshot does not exist")
            return ""
        if snapshot["repository_id"] != repository_id:
            raise ValueError("Snapshot belongs to another repository")
        return snapshot["id"]

    def set_snapshot_working_tree_sha(self, snapshot_id: str, digest: str) -> None:
        """Record the hash of the bounded working-tree contents actually indexed."""
        self._execute("UPDATE snapshots SET working_tree_sha = ? WHERE id = ?", (digest, snapshot_id))

    def create_head_snapshot(
        self, repository_id: str, head_commit: Optional[str] = None
    ) -> str:
        """Create a HEAD snapshot."""
        return self.create_snapshot(
            repository_id=repository_id,
            snapshot_type="HEAD",
            head_commit=head_commit,
            is_dirty=0,
        )

    def create_working_tree_snapshot(
        self,
        repository_id: str,
        working_tree_sha: str,
        is_dirty: int = 1,
    ) -> str:
        """Create a working-tree snapshot (for uncommitted changes)."""
        return self.create_snapshot(
            repository_id=repository_id,
            snapshot_type="WORKING_TREE",
            working_tree_sha=working_tree_sha,
            is_dirty=is_dirty,
        )

    # ------------------------------------------------------------------
    # Code units
    # ------------------------------------------------------------------
    def upsert_code_unit(
        self,
        repository_id: str,
        snapshot_id: str,
        path: str,
        language: str,
        unit_type: str,
        start_line: int,
        end_line: int,
        content: str,
        content_hash: str,
        file_hash: str,
        name: Optional[str] = None,
        qualified_name: Optional[str] = None,
        scope: Optional[str] = None,
        ast_type: Optional[str] = None,
        parent_unit_id: Optional[int] = None,
    ) -> int:
        """Insert a code unit. Returns the new row id."""
        return self.insert_code_unit(
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            path=path,
            language=language,
            unit_type=unit_type,
            start_line=start_line,
            end_line=end_line,
            content=content,
            content_hash=content_hash,
            file_hash=file_hash,
            name=name,
            qualified_name=qualified_name,
            scope=scope,
            ast_type=ast_type,
            parent_unit_id=parent_unit_id,
        )

    def delete_code_units_by_snapshot(self, snapshot_id: str) -> int:
        """Delete all code units for a snapshot (used during reindex)."""
        cur = self._execute(
            "DELETE FROM code_units WHERE snapshot_id = ?", (snapshot_id,)
        )
        return cur.rowcount if hasattr(cur, "rowcount") else 0

    def delete_code_units_by_path_and_snapshot(
        self, snapshot_id: str, path: str
    ) -> int:
        """Delete code units for a specific file within a snapshot."""
        cur = self._execute(
            "DELETE FROM code_units WHERE snapshot_id = ? AND path = ?",
            (snapshot_id, path),
        )
        return cur.rowcount if hasattr(cur, "rowcount") else 0

    def get_code_units_by_path(
        self, snapshot_id: str, path: str, limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """Get code units for a file path within a snapshot."""
        if limit is not None:
            cur = self._execute(
                """
                SELECT * FROM code_units
                WHERE snapshot_id = ? AND path = ?
                ORDER BY start_line
                LIMIT ?
                """,
                (snapshot_id, path, limit),
            )
        else:
            cur = self._execute(
                """
                SELECT * FROM code_units
                WHERE snapshot_id = ? AND path = ?
                ORDER BY start_line
                """,
                (snapshot_id, path),
            )
        return self._fetchall(cur)

    def get_file_anchor_units(self, snapshot_id: str, path: str) -> List[Dict[str, Any]]:
        """Get the file-level anchor unit for a path within a snapshot."""
        cur = self._execute(
            """
            SELECT * FROM code_units
            WHERE snapshot_id = ? AND path = ? AND unit_type = 'file'
            LIMIT 1
            """,
            (snapshot_id, path),
        )
        return self._fetchall(cur)

    def get_indexed_file_hashes(self, snapshot_id: str) -> Dict[str, str]:
        """Return ``{path: file_hash}`` for file-level units in a snapshot."""
        cur = self._execute(
            """
            SELECT path, file_hash FROM code_units
            WHERE snapshot_id = ? AND unit_type = 'file'
            """,
            (snapshot_id,),
        )
        return {row["path"]: row["file_hash"] for row in self._fetchall(cur)}

    def get_indexed_file_paths(self, snapshot_id: str) -> set[str]:
        """Return distinct file paths with file-level units in a snapshot."""
        cur = self._execute(
            """
            SELECT DISTINCT path FROM code_units
            WHERE snapshot_id = ? AND unit_type = 'file'
            """,
            (snapshot_id,),
        )
        return {row["path"] for row in self._fetchall(cur)}

    def get_units_by_symbol_name(
        self, repository_id: str, symbol_name: str, snapshot_id: str
    ) -> List[Dict[str, Any]]:
        """Return code units defining ``symbol_name`` in a repository."""
        cur = self._execute(
            """
            SELECT cu.* FROM code_units cu
            JOIN symbols s ON s.code_unit_id = cu.id
            WHERE cu.repository_id = ? AND cu.snapshot_id = ?
              AND s.repository_id = cu.repository_id AND s.symbol_name = ?
            """,
            (repository_id, snapshot_id, symbol_name),
        )
        return self._fetchall(cur)

    def get_call_neighbor_units(
        self, repository_id: str, unit_id: int, snapshot_id: str
    ) -> List[Dict[str, Any]]:
        """Return 1-hop caller and callee code units for ``unit_id``."""
        origin = self.get_code_unit(unit_id)
        if not origin or origin["repository_id"] != repository_id or origin["snapshot_id"] != snapshot_id:
            return []
        caller_rows = self._fetchall(
            self._execute(
                """
                SELECT cu.* FROM code_units cu
                JOIN calls c ON c.callee_unit_id = cu.id
                WHERE c.repository_id = ? AND c.caller_unit_id = ?
                  AND cu.repository_id = ? AND cu.snapshot_id = ?
                """,
                (repository_id, unit_id, repository_id, snapshot_id),
            )
        )
        callee_rows = self._fetchall(
            self._execute(
                """
                SELECT cu.* FROM code_units cu
                JOIN calls c ON c.caller_unit_id = cu.id
                WHERE c.repository_id = ? AND c.callee_unit_id = ?
                  AND cu.repository_id = ? AND cu.snapshot_id = ?
                """,
                (repository_id, unit_id, repository_id, snapshot_id),
            )
        )
        return caller_rows + callee_rows

    def get_findings_for_repository(self, repository_id: str) -> List[Dict[str, Any]]:
        """Return persisted scanner findings for a repository, newest first."""
        return self._fetchall(
            self._execute(
                "SELECT * FROM findings WHERE repository_id = ? ORDER BY created_at DESC",
                (repository_id,),
            )
        )

    def get_index_counts(self, repository_id: str) -> Dict[str, int]:
        """Return distinct indexed file count and total code unit count."""
        row = self._fetchone(
            self._execute(
                "SELECT COUNT(DISTINCT path) AS files, COUNT(*) AS units FROM code_units WHERE repository_id = ?",
                (repository_id,),
            )
        )
        return {"files": int(row["files"] or 0), "units": int(row["units"] or 0)} if row else {"files": 0, "units": 0}

    def list_retrieval_eval_logs(
        self, repository_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Load retrieval evaluation logs, optionally filtered by repository."""
        if repository_id:
            cur = self._execute(
                """
                SELECT * FROM retrieval_eval_logs
                WHERE repository_id = ?
                ORDER BY created_at DESC
                """,
                (repository_id,),
            )
        else:
            cur = self._execute(
                """
                SELECT * FROM retrieval_eval_logs
                ORDER BY created_at DESC
                """
            )
        return self._fetchall(cur)

    # ------------------------------------------------------------------
    # Symbols
    # ------------------------------------------------------------------
    def upsert_symbol(
        self,
        repository_id: str,
        code_unit_id: int,
        symbol_name: str,
        qualified_name: str,
        symbol_type: str,
        language: str,
        defined_in: str,
        defined_line: int,
        scope: Optional[str] = None,
    ) -> int:
        return self.insert_symbol(
            repository_id=repository_id,
            code_unit_id=code_unit_id,
            symbol_name=symbol_name,
            qualified_name=qualified_name,
            symbol_type=symbol_type,
            language=language,
            scope=scope,
            defined_in=defined_in,
            defined_line=defined_line,
        )

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------
    def upsert_import(
        self,
        repository_id: str,
        snapshot_id: str,
        source_file: str,
        imported_module: str,
        line: int,
        imported_names: Optional[List[str]] = None,
    ) -> int:
        return self.insert_import(
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            source_file=source_file,
            imported_module=imported_module,
            line=line,
            imported_names=imported_names,
        )

    # ------------------------------------------------------------------
    # Calls
    # ------------------------------------------------------------------
    def upsert_call(
        self,
        repository_id: str,
        caller_file: str,
        callee_name: str,
        line: int,
        caller_unit_id: Optional[int] = None,
        caller_unit: Optional[str] = None,
        callee_unit_id: Optional[int] = None,
        callee_file: Optional[str] = None,
        resolved: int = 0,
    ) -> int:
        return self.insert_call(
            repository_id=repository_id,
            caller_unit_id=caller_unit_id,
            caller_file=caller_file,
            caller_unit=caller_unit,
            callee_unit_id=callee_unit_id,
            callee_name=callee_name,
            callee_file=callee_file,
            line=line,
            resolved=resolved,
        )

    def resolve_call_target(
        self, call_id: int, callee_unit_id: int, callee_file: str
    ) -> None:
        """Bind an unresolved call record to its resolved target code unit."""
        self._execute(
            """
            UPDATE calls
            SET callee_unit_id = ?, callee_file = ?, resolved = 1
            WHERE id = ?
            """,
            (callee_unit_id, callee_file, call_id),
        )

    def get_imported_units_for_file(
        self, repository_id: str, source_file: str, snapshot_id: str
    ) -> List[Dict[str, Any]]:
        """Return code units in files imported by ``source_file`` within ``snapshot_id``."""
        imports = self._fetchall(
            self._execute(
                """
                SELECT imported_module, imported_names FROM imports
                WHERE repository_id = ? AND snapshot_id = ? AND source_file = ?
                """,
                (repository_id, snapshot_id, source_file),
            )
        )
        if not imports:
            return []
        all_units = self._fetchall(
            self._execute(
                """
                SELECT * FROM code_units
                WHERE repository_id = ? AND snapshot_id = ? AND unit_type != 'file'
                """,
                (repository_id, snapshot_id),
            )
        )
        if not all_units:
            return []
        matched: List[Dict[str, Any]] = []
        seen_ids = set()
        for imp in imports:
            mod = (imp.get("imported_module") or "").strip()
            if not mod:
                continue
            mod_path = mod.lstrip(".").replace(".", "/")
            raw_names = imp.get("imported_names")
            names: set[str] = set()
            if isinstance(raw_names, str) and raw_names:
                try:
                    import json
                    parsed = json.loads(raw_names)
                    if isinstance(parsed, list):
                        names = {str(x) for x in parsed}
                except ValueError:
                    pass
            for unit in all_units:
                if unit["id"] in seen_ids:
                    continue
                upath = unit["path"]
                stem = upath.rsplit(".", 1)[0]
                if stem == mod_path or stem.endswith("/" + mod_path) or upath == mod or upath.endswith("/" + mod):
                    if not names or unit.get("name") in names:
                        seen_ids.add(unit["id"])
                        matched.append(unit)
        return matched

    # ------------------------------------------------------------------
    # Embeddings
    # ------------------------------------------------------------------
    def ensure_embedding_model(
        self,
        model_id: str,
        name: str,
        provider: str,
        dimensions: int,
        revision: str,
        is_default: int = 0,
    ) -> None:
        """Insert an embedding model if it doesn't already exist."""
        cur = self._execute(
            "SELECT id FROM embedding_models WHERE id = ?", (model_id,)
        )
        if cur.fetchone():
            return
        self.insert_embedding_model(
            model_id=model_id,
            name=name,
            provider=provider,
            dimensions=dimensions,
            revision=revision,
            is_default=is_default,
        )

    def upsert_code_embedding(
        self,
        code_unit_id: int,
        embedding_model_id: str,
        embedding: bytes,
    ) -> int:
        """Insert or replace a code embedding for a unit + model."""
        # Delete existing for this unit+model
        self._execute(
            """
            DELETE FROM code_embeddings
            WHERE code_unit_id = ? AND embedding_model_id = ?
            """,
            (code_unit_id, embedding_model_id),
        )
        return self.insert_code_embedding(
            code_unit_id=code_unit_id,
            embedding_model_id=embedding_model_id,
            embedding=embedding,
        )

    def get_all_embeddings_for_model(
        self, embedding_model_id: str, repository_id: str, snapshot_id: str, limit: int = 10000
    ) -> List[Dict[str, Any]]:
        """Get all embeddings for a model (for exhaustive cosine search)."""
        return self.get_embeddings_by_model(
            embedding_model_id=embedding_model_id, repository_id=repository_id,
            snapshot_id=snapshot_id, limit=limit
        )

    # ------------------------------------------------------------------
    # FTS5 operations
    # ------------------------------------------------------------------
    def ensure_fts_triggers(self) -> None:
        """Create FTS5 sync triggers if they do not already exist."""
        self._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_ai AFTER INSERT ON code_units BEGIN
                INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
                VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
            END;
            """
        )
        self._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_ad AFTER DELETE ON code_units BEGIN
                INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
                VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
            END;
            """
        )
        self._execute(
            """
            CREATE TRIGGER IF NOT EXISTS code_fts_au AFTER UPDATE ON code_units BEGIN
                INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
                VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
                INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
                VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
            END;
            """
        )

    def count_code_units(self) -> int:
        return int(self._execute("SELECT COUNT(*) FROM code_units").fetchone()[0])

    def count_fts_rows(self) -> int:
        return int(self._execute("SELECT COUNT(*) FROM code_fts").fetchone()[0])

    def rebuild_fts(self) -> int:
        """Rebuild the FTS5 external-content table from code_units.

        This is called inside the migration transaction and on-demand
        when the FTS index is suspected to be out of sync.
        """
        cur = self._execute(
            """
            INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
            SELECT id, content, path, unit_type, name, qualified_name FROM code_units
            """
        )
        return cur.rowcount if hasattr(cur, "rowcount") else -1

    def sync_fts(self) -> int:
        """Ensure FTS5 triggers exist and rebuild if stale."""
        self.ensure_fts_triggers()
        if self.count_code_units() != self.count_fts_rows():
            self.rebuild_fts()
        return self.count_fts_rows()

    def fts_search(
        self, query: str, repository_id: str, snapshot_id: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Lexical search using FTS5 BM25. Returns code unit rows with rank."""
        cur = self._execute(
            """
            SELECT cu.*, bm25(code_fts) AS rank
            FROM code_fts
            JOIN code_units cu ON cu.id = code_fts.rowid
            WHERE code_fts MATCH ? AND cu.repository_id = ? AND cu.snapshot_id = ?
            ORDER BY rank, cu.id
            LIMIT ?
            """,
            (query, repository_id, snapshot_id, limit),
        )
        return self._fetchall(cur)

    # ------------------------------------------------------------------
    # Telemetry
    # ------------------------------------------------------------------
    def log_retrieval_eval(
        self,
        repository_id: str,
        query_type: str,
        query_hash: str,
        query_metadata: Optional[Dict[str, Any]],
        state: str,
        confidence: Optional[float],
        signals: Optional[Dict[str, Any]],
        correction_rounds: int,
        retrieved_count: int,
    ) -> int:
        return super().log_retrieval_eval(
            repository_id=repository_id,
            query_type=query_type,
            query_hash=query_hash,
            query_metadata=query_metadata,
            state=state,
            confidence=confidence,
            signals=signals,
            correction_rounds=correction_rounds,
            retrieved_count=retrieved_count,
        )

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------
    @staticmethod
    def sha256(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()


__all__ = ["CRAGDatabase"]
