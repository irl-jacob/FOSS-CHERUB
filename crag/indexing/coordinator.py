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


class IndexingCoordinator:
    """Build complete immutable snapshots in one atomic database transaction."""

    def __init__(self, db: CRAGDatabase, repo_path: str):
        self.db = db
        self.repo_path = os.path.abspath(repo_path)
        self.git_tracker = GitTracker(self.repo_path)
        self.extractor = TreeSitterExtractor()

    def index_repository(
        self,
        snapshot_type: str = "HEAD",
        force_full: bool = False,
        *,
        enable_embeddings: bool = False,
    ) -> Dict:
        """Index the requested source; each new snapshot includes unchanged files.

        ``force_full`` remains accepted for callers; new snapshots always need
        their own complete evidence, so every eligible file is parsed.
        """
        if snapshot_type not in ("HEAD", "INDEX", "WORKING_TREE", "UNTRACKED"):
            raise ValueError("Unknown snapshot type: " + snapshot_type)
        with self.db.transaction():
            return self._index_repository(snapshot_type, enable_embeddings=enable_embeddings)

    def _index_repository(self, snapshot_type: str, *, enable_embeddings: bool = False) -> Dict:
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
                     symbols_created=0, imports_created=0, calls_created=0, calls_resolved=0,
                     embeddings_created=0)
        snapshot_units: list[dict] = []
        snapshot_imports: dict[str, list[dict]] = {}
        inserted_calls: list[dict] = []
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
            result = self._index_file(
                repo_id,
                snapshot_id,
                path,
                content,
                snapshot_units=snapshot_units,
                snapshot_imports=snapshot_imports,
                inserted_calls=inserted_calls,
            )
            stats["files_indexed"] += 1
            for key in ("units", "symbols", "imports", "calls"):
                stats[key + "_created"] += result[key]
        stats["calls_resolved"] = self._resolve_snapshot_calls(
            snapshot_units, snapshot_imports, inserted_calls
        )
        if snapshot_type in ("WORKING_TREE", "UNTRACKED"):
            self.db.set_snapshot_working_tree_sha(snapshot_id, working_hash.hexdigest())
        if enable_embeddings and snapshot_units:
            stats["embeddings_created"] = self._generate_unit_embeddings(snapshot_units)
        stats["fts_rows"] = self.db.sync_fts()
        return stats

    def _generate_unit_embeddings(self, snapshot_units: list[dict]) -> int:
        """Incrementally compute and persist embeddings for indexed non-file units."""
        import numpy as np
        from crag.llm.providers import create_embedding_model
        from crag.provider_config import ConfigService
        from crag.security import redact_secrets

        try:
            config = ConfigService().load()
            embedder = create_embedding_model(config=config)
            model_id = embedder.model_id()
            provider = config.get("embedding_provider", "sentence-transformers")
            model_name = config.get("embedding_model") or model_id
            dims = embedder.dimensions()
            self.db.ensure_embedding_model(
                model_id=model_id,
                name=model_name,
                provider=provider,
                dimensions=dims,
                revision="1",
                is_default=1,
            )
            texts = [redact_secrets(u.get("content", "")) for u in snapshot_units]
            vectors = embedder.embed(texts)
        except Exception:
            return 0

        created = 0
        for unit, vec in zip(snapshot_units, vectors):
            arr = np.asarray(vec, dtype=np.float32)
            if arr.size == 0:
                continue
            self.db.upsert_code_embedding(unit["id"], model_id, arr.tobytes())
            created += 1
        return created

    def _index_file(
        self,
        repo_id: str,
        snapshot_id: str,
        rel_path: str,
        content: str,
        *,
        snapshot_units: list[dict] | None = None,
        snapshot_imports: dict[str, list[dict]] | None = None,
        inserted_calls: list[dict] | None = None,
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
        unit_id_by_qname: Dict[str, int] = {}
        unit_id_by_name: Dict[str, int] = {}

        # Insert extracted non-file units
        for unit in result["units"]:
            if unit.get("unit_type") == "file":
                continue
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
            if unit.get("qualified_name"):
                unit_id_by_qname[unit["qualified_name"]] = unit_id
            if unit.get("name"):
                unit_id_by_name.setdefault(unit["name"], unit_id)
            if snapshot_units is not None:
                snapshot_units.append({
                    "id": unit_id,
                    "path": rel_path,
                    "name": unit.get("name"),
                    "qualified_name": unit.get("qualified_name"),
                    "content": unit.get("content", ""),
                })

        # Insert each symbol once, bound to its owning unit
        for sym in result["symbols"]:
            owner_unit_id = (
                unit_id_by_qname.get(sym["qualified_name"])
                or unit_id_by_name.get(sym["symbol_name"])
                or file_unit_id
            )
            self.db.upsert_symbol(
                repository_id=repo_id,
                code_unit_id=owner_unit_id,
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
            if snapshot_imports is not None:
                snapshot_imports.setdefault(rel_path, []).append(imp)

        # Insert calls linked to their enclosing caller unit
        for call in result["calls"]:
            caller_key = call.get("caller_unit")
            caller_unit_id = (
                unit_id_by_qname.get(caller_key)
                or unit_id_by_name.get(caller_key)
                or file_unit_id
            )
            call_id = self.db.upsert_call(
                repository_id=repo_id,
                caller_file=rel_path,
                callee_name=call["callee_name"],
                line=call["line"],
                caller_unit_id=caller_unit_id,
                caller_unit=caller_key,
                resolved=0,
            )
            stats["calls"] += 1
            if inserted_calls is not None and call_id:
                inserted_calls.append({
                    "id": call_id,
                    "caller_file": rel_path,
                    "caller_unit_id": caller_unit_id,
                    "callee_name": call["callee_name"],
                })

        return stats

    def _resolve_snapshot_calls(
        self,
        snapshot_units: list[dict],
        snapshot_imports: dict[str, list[dict]],
        inserted_calls: list[dict],
    ) -> int:
        """Resolve intra-file and cross-file call edges within the current snapshot."""
        if not inserted_calls or not snapshot_units:
            return 0
        by_qname: Dict[str, dict] = {}
        by_file_and_name: Dict[tuple[str, str], dict] = {}
        by_name: Dict[str, list[dict]] = {}
        for unit in snapshot_units:
            if unit.get("qualified_name"):
                by_qname[unit["qualified_name"]] = unit
            if unit.get("name"):
                by_file_and_name[(unit["path"], unit["name"])] = unit
                by_name.setdefault(unit["name"], []).append(unit)

        resolved_count = 0
        for call in inserted_calls:
            callee = (call.get("callee_name") or "").strip()
            if not callee or callee == "unknown":
                continue
            caller_file = call["caller_file"]
            bare = callee.split(".")[-1]
            target = None

            # 1. Exact same-file qualified match or same-file helper (e.g. self.helper)
            if f"{caller_file}::{callee}" in by_qname:
                target = by_qname[f"{caller_file}::{callee}"]
            elif (caller_file, bare) in by_file_and_name:
                target = by_file_and_name[(caller_file, bare)]
            else:
                # 2. Match via imports declared in caller_file
                for imp in snapshot_imports.get(caller_file, ()):
                    mod = (imp.get("imported_module") or "").lstrip(".").replace(".", "/")
                    names = set(imp.get("imported_names") or [])
                    if bare not in names and not (mod and callee.startswith(mod.split("/")[-1] + ".")):
                        continue
                    for cand in by_name.get(bare, ()):
                        stem = cand["path"].rsplit(".", 1)[0]
                        if mod and (stem == mod or stem.endswith("/" + mod)):
                            target = cand
                            break
                    if target is not None:
                        break

                # 3. Unambiguous single match across the snapshot
                if target is None:
                    matches = by_name.get(bare, [])
                    if len(matches) == 1:
                        target = matches[0]

            if target is not None and target["id"] != call["caller_unit_id"]:
                self.db.resolve_call_target(call["id"], target["id"], target["path"])
                resolved_count += 1

        return resolved_count

    def incremental_reindex(self, *, enable_embeddings: bool = False) -> Dict:
        """Index the current state into a new, complete historical snapshot."""
        snapshot_type = "WORKING_TREE" if self.git_tracker.is_dirty() else "HEAD"
        return self.index_repository(
            snapshot_type=snapshot_type,
            force_full=False,
            enable_embeddings=enable_embeddings,
        )


__all__ = ["IndexingCoordinator"]
