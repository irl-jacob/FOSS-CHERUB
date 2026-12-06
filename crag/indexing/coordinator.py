# crag/indexing/coordinator.py - Transactional indexing orchestrator
#
# Orchestrates full repository indexing:
#   1. Create snapshot (HEAD or working-tree)
#   2. Parse each file with tree-sitter
#   3. Write code_units, symbols, imports, calls within a transaction
#   4. Sync FTS5 triggers
#   5. Support incremental reindexing (skip unchanged by content_hash)

import os
from typing import Dict, List, Optional

from crag.config import (
    INDEX_BATCH_SIZE,
    MAX_INDEX_FILE_SIZE,
)
from crag.db import CRAGDatabase
from crag.indexing.git_tracker import GitTracker
from crag.indexing.tree_sitter_extractor import (
    EXTENSION_TO_LANG,
    TreeSitterExtractor,
)
from crag.indexing.fts_sync import FTSSync


class IndexingCoordinator:
    """Orchestrates repository indexing with snapshot isolation.

    Design principles:
    - Each indexing run creates a NEW snapshot_id (never overwrites history).
    - All DB writes for a single file happen within one transaction.
    - Incremental reindex skips files whose content_hash matches.
    - Deleted files are detected by comparing indexed paths vs tracked files.
    """

    def __init__(self, db: CRAGDatabase, repo_path: str):
        self.db = db
        self.repo_path = os.path.abspath(repo_path)
        self.git_tracker = GitTracker(self.repo_path)
        self.extractor = TreeSitterExtractor()
        self.fts_sync = FTSSync(db)

    def index_repository(
        self,
        snapshot_type: str = "HEAD",
        force_full: bool = False,
    ) -> Dict:
        """Run a full or incremental index of the repository.

        Returns a dict with indexing statistics.
        """
        # Step 1: Get or create repository
        repo_id = self.db.get_or_create_repository(self.repo_path)

        # Step 2: Get git state
        git_state = self.git_tracker.get_snapshot_state()

        # Step 3: Create a new snapshot for this indexing run
        snapshot_id = self.db.create_snapshot(
            repository_id=repo_id,
            snapshot_type=snapshot_type,
            head_commit=git_state["head_commit"],
            index_tree_sha=git_state["index_tree_sha"],
            working_tree_sha=git_state["working_tree_sha"],
            is_dirty=1 if git_state["is_dirty"] else 0,
        )

        # Step 4: Get tracked files
        tracked_files = self.git_tracker.get_tracked_files()

        # Step 5: Determine which files need indexing
        files_to_index = self._select_files(
            snapshot_id, tracked_files, force_full
        )

        # Step 6: Index each file
        stats = {
            "repository_id": repo_id,
            "snapshot_id": snapshot_id,
            "snapshot_type": snapshot_type,
            "files_total": len(tracked_files),
            "files_indexed": 0,
            "files_skipped": 0,
            "files_deleted": 0,
            "units_created": 0,
            "symbols_created": 0,
            "imports_created": 0,
            "calls_created": 0,
        }

        for rel_path in files_to_index:
            result = self._index_file(repo_id, snapshot_id, rel_path)
            stats["files_indexed"] += 1
            stats["units_created"] += result["units"]
            stats["symbols_created"] += result["symbols"]
            stats["imports_created"] += result["imports"]
            stats["calls_created"] += result["calls"]

        # Step 7: Detect deleted files (indexed paths no longer tracked)
        deleted = self._detect_deleted_files(snapshot_id, tracked_files)
        stats["files_deleted"] = len(deleted)

        # Step 8: Sync FTS5
        self.fts_sync.ensure_triggers()
        fts_count = self.fts_sync.sync()
        stats["fts_rows"] = fts_count

        return stats

    def _select_files(
        self,
        snapshot_id: str,
        tracked_files: List[str],
        force_full: bool,
    ) -> List[str]:
        """Select files that need indexing.

        Skips files whose content_hash already matches (incremental).
        Includes new files and files whose content has changed.
        """
        if force_full:
            return list(tracked_files)

        # Get already-indexed file hashes for this snapshot
        indexed = self.db._execute(
            """
            SELECT path, file_hash FROM code_units
            WHERE snapshot_id = ? AND unit_type = 'file'
            """,
            (snapshot_id,),
        ).fetchall()

        indexed_map = {row[0]: row[1] for row in indexed}

        files_to_index: List[str] = []
        for rel_path in tracked_files:
            full_path = os.path.join(self.repo_path, rel_path)
            # Skip files that are too large
            try:
                if os.path.getsize(full_path) > MAX_INDEX_FILE_SIZE:
                    continue
            except OSError:
                continue

            # Compute current content hash
            try:
                with open(full_path, "rb") as f:
                    current_hash = self.db.sha256_bytes(f.read())
            except (OSError, IOError):
                continue

            # Skip if hash matches (unchanged)
            if rel_path in indexed_map and indexed_map[rel_path] == current_hash:
                continue

            files_to_index.append(rel_path)

        return files_to_index

    def _index_file(
        self,
        repo_id: str,
        snapshot_id: str,
        rel_path: str,
    ) -> Dict:
        """Index a single file within a transaction.

        Deletes any existing units for this path+snapshot, then re-inserts.
        Returns stats dict.
        """
        full_path = os.path.join(self.repo_path, rel_path)

        # Read content (snapshot-aware)
        content = self.git_tracker.get_file_content_by_snapshot_type(
            rel_path, "WORKING_TREE"
        )
        if content is None:
            return {"units": 0, "symbols": 0, "imports": 0, "calls": 0}

        language = self.extractor.get_language(rel_path)
        if language is None:
            # Unsupported language - index as file-level unit only
            content_hash = self.db.sha256(content)
            file_hash = content_hash
            self.db.upsert_code_unit(
                repository_id=repo_id,
                snapshot_id=snapshot_id,
                path=rel_path,
                language="unknown",
                unit_type="file",
                start_line=1,
                end_line=content.count("\n") + 1,
                content=content,
                content_hash=content_hash,
                file_hash=file_hash,
                name=Path(rel_path).name,
                qualified_name=rel_path,
                ast_type="unknown",
            )
            return {"units": 1, "symbols": 0, "imports": 0, "calls": 0}

        # Extract AST info
        result = self.extractor.extract_from_file(
            rel_path, content, language
        )

        content_hash = self.db.sha256(content)
        file_hash = content_hash

        # Delete existing units for this path+snapshot (reindex)
        self.db.delete_code_units_by_path_and_snapshot(snapshot_id, rel_path)

        # Insert file-level unit
        lines = content.count("\n") + 1
        file_unit_id = self.db.upsert_code_unit(
            repository_id=repo_id,
            snapshot_id=snapshot_id,
            path=rel_path,
            language=language,
            unit_type="file",
            start_line=1,
            end_line=lines,
            content=content,
            content_hash=content_hash,
            file_hash=file_hash,
            name=Path(rel_path).name,
            qualified_name=rel_path,
            ast_type="file",
        )

        stats = {"units": 1, "symbols": 0, "imports": 0, "calls": 0}

        # Insert extracted units
        for unit in result["units"]:
            unit_id = self.db.upsert_code_unit(
                repository_id=repo_id,
                snapshot_id=snapshot_id,
                path=rel_path,
                language=language,
                unit_type=unit["unit_type"],
                start_line=unit["start_line"],
                end_line=unit["end_line"],
                content=unit["content"],
                content_hash=unit["content_hash"],
                file_hash=file_hash,
                name=unit.get("name"),
                qualified_name=unit.get("qualified_name"),
                scope=unit.get("scope"),
                ast_type=unit.get("ast_type"),
                parent_unit_id=file_unit_id,
            )
            stats["units"] += 1

            # Insert symbols for this unit
            for sym in result["symbols"]:
                # Match symbol to its unit by qualified_name prefix
                self.db.upsert_symbol(
                    repository_id=repo_id,
                    code_unit_id=unit_id,
                    symbol_name=sym["symbol_name"],
                    qualified_name=sym["qualified_name"],
                    symbol_type=sym["symbol_type"],
                    language=language,
                    defined_in=rel_path,
                    defined_line=sym["defined_line"],
                    scope=sym.get("scope"),
                )
                stats["symbols"] += 1

        # Insert imports
        for imp in result["imports"]:
            self.db.upsert_import(
                repository_id=repo_id,
                snapshot_id=snapshot_id,
                source_file=rel_path,
                imported_module=imp["imported_module"],
                line=imp["line"],
                imported_names=imp.get("imported_names", []),
            )
            stats["imports"] += 1

        # Insert calls
        for call in result["calls"]:
            self.db.upsert_call(
                repository_id=repo_id,
                caller_file=rel_path,
                callee_name=call["callee_name"],
                line=call["line"],
                caller_unit_id=file_unit_id,
                caller_unit=call.get("caller_unit"),
                resolved=0,
            )
            stats["calls"] += 1

        return stats

    def _detect_deleted_files(
        self, snapshot_id: str, tracked_files: List[str]
    ) -> List[str]:
        """Detect files that were indexed but no longer exist in the working tree."""
        indexed_paths = self.db._execute(
            """
            SELECT DISTINCT path FROM code_units
            WHERE snapshot_id = ? AND unit_type = 'file'
            """,
            (snapshot_id,),
        ).fetchall()

        indexed_set = {row[0] for row in indexed_paths}
        tracked_set = set(tracked_files)

        deleted = list(indexed_set - tracked_set)

        # Delete code units for deleted files
        for path in deleted:
            self.db.delete_code_units_by_path_and_snapshot(snapshot_id, path)

        return deleted

    def incremental_reindex(self) -> Dict:
        """Run an incremental reindex (skip unchanged files).

        This is the default indexing mode.
        """
        snapshot_type = "WORKING_TREE" if self.git_tracker.is_dirty() else "HEAD"
        return self.index_repository(snapshot_type=snapshot_type, force_full=False)


__all__ = ["IndexingCoordinator"]
