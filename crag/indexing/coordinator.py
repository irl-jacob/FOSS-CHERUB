# crag/indexing/coordinator.py - Transactional indexing orchestrator
#
# Orchestrates full repository indexing:
#   1. Create snapshot (HEAD or working-tree)
#   2. Parse each file with tree-sitter
#   3. Write code_units, symbols, imports, calls within a transaction
#   4. Sync FTS5 triggers
#   5. Preserve complete evidence in every historical snapshot

import hashlib
import os
from pathlib import Path
from typing import Dict

from crag.config import MAX_INDEX_FILE_SIZE
from crag.db import CRAGDatabase
from crag.git_reader import git, read_blob
from crag.security import resolve_repo_file
from crag.indexing.git_tracker import GitTracker
from crag.indexing.tree_sitter_extractor import TreeSitterExtractor
from crag.indexing.fts_sync import FTSSync


class IndexingCoordinator:
    """Build complete immutable snapshots in one atomic database transaction."""

    def __init__(self, db: CRAGDatabase, repo_path: str):
        self.db = db
        self.repo_path = os.path.abspath(repo_path)
        self.git_tracker = GitTracker(self.repo_path)
        self.extractor = TreeSitterExtractor()
        self.fts_sync = FTSSync(db)

    def index_repository(self, snapshot_type: str = "HEAD", force_full: bool = False) -> Dict:
        """Index the requested source; each new snapshot includes unchanged files.

        ``force_full`` remains accepted for callers; new snapshots always need
        their own complete evidence, so every eligible file is parsed.
        """
        if snapshot_type not in ("HEAD", "INDEX", "WORKING_TREE", "UNTRACKED"):
            raise ValueError("Unknown snapshot type: " + snapshot_type)
        with self.db.transaction():
            return self._index_repository(snapshot_type)

    def _index_repository(self, snapshot_type: str) -> Dict:
        repo_id = self.db.get_or_create_repository(self.repo_path)
        previous = self.db.get_latest_snapshot(repo_id)
        previous_paths = self.db.get_indexed_file_paths(previous["id"]) if previous else set()
        # Capture mutable Git references once; all object reads use these identities.
        head = self.git_tracker.get_head_commit()
        index = self.git_tracker.get_index_tree_sha()
        tree = head if snapshot_type == "HEAD" else index
        if snapshot_type in ("HEAD", "INDEX"):
            if tree is None:
                raise ValueError(f"{snapshot_type} snapshot is unavailable")
            tracked = git(self.repo_path, "ls-tree", "-r", "--name-only", "-z", tree)
        elif snapshot_type == "UNTRACKED":
            tracked = git(self.repo_path, "ls-files", "--others", "--exclude-standard", "-z")
        else:
            tracked = git(self.repo_path, "ls-files", "-z")
        paths = sorted(set(os.fsdecode(path) for path in tracked.split(b"\0") if path))
        snapshot_id = self.db.create_snapshot(
            repository_id=repo_id, snapshot_type=snapshot_type,
            head_commit=head, index_tree_sha=index,
            is_dirty=int(self.git_tracker.is_dirty()),
        )
        stats = dict(repository_id=repo_id, snapshot_id=snapshot_id, snapshot_type=snapshot_type,
                     files_total=len(paths), files_indexed=0, files_skipped=0,
                     files_deleted=len(previous_paths - set(paths)), units_created=0,
                     symbols_created=0, imports_created=0, calls_created=0)
        working_hash = hashlib.sha256()
        for path in paths:
            try:
                if snapshot_type in ("HEAD", "INDEX"):
                    raw = read_blob(self.repo_path, tree, path, limit=MAX_INDEX_FILE_SIZE)
                else:
                    target = resolve_repo_file(self.repo_path, path, max_bytes=MAX_INDEX_FILE_SIZE)
                    with target.open("rb") as stream:
                        raw = stream.read(MAX_INDEX_FILE_SIZE + 1)
                if len(raw) > MAX_INDEX_FILE_SIZE:
                    raise ValueError("exceeds size limit")
            except (OSError, ValueError):
                stats["files_skipped"] += 1
                continue
            working_hash.update(os.fsencode(path) + b"\0" + raw + b"\0")
            content = raw.decode("utf-8", errors="replace")
            result = self._index_file(repo_id, snapshot_id, path, content)
            stats["files_indexed"] += 1
            for key in ("units", "symbols", "imports", "calls"):
                stats[key + "_created"] += result[key]
        if snapshot_type in ("WORKING_TREE", "UNTRACKED"):
            self.db.set_snapshot_working_tree_sha(snapshot_id, working_hash.hexdigest())
        stats["fts_rows"] = self.fts_sync.sync()
        return stats

    def _index_file(
        self,
        repo_id: str,
        snapshot_id: str,
        rel_path: str,
        content: str,
    ) -> Dict:
        """Index a single file within a transaction.

        Deletes any existing units for this path+snapshot, then re-inserts.
        Returns stats dict.
        """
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

    def incremental_reindex(self) -> Dict:
        """Index the current state into a new, complete historical snapshot."""
        snapshot_type = "WORKING_TREE" if self.git_tracker.is_dirty() else "HEAD"
        return self.index_repository(snapshot_type=snapshot_type, force_full=False)


__all__ = ["IndexingCoordinator"]
