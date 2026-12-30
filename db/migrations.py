# db/migrations.py - Versioned SQLite migrations for FOSS-CHERUB
#
# Requirements:
#   - Existing scan data must be preserved.
#   - Schema upgrades must be transactional.
#   - Backups must precede migrations.
#   - Failed migrations must not leave partial database state.
#   - Migration tests must cover an existing database.

import os
import shutil
import sqlite3
from datetime import datetime, timezone
from typing import List, Tuple

# Each migration: (version, description, sql)
# SQL is executed inside a single transaction per migration.
MIGRATIONS: List[Tuple[int, str, str]] = [
    (
        1,
        "Initial schema: repositories, scans, findings, snapshots, code_units, "
        "symbols, imports, calls, file_versions, embedding_models, code_embeddings, "
        "code_fts + triggers, retrieval_eval_logs, schema_version",
        """
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            description TEXT
        );

        CREATE TABLE IF NOT EXISTS repositories (
            id TEXT PRIMARY KEY,
            root_path TEXT NOT NULL UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS snapshots (
            id TEXT PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            snapshot_type TEXT NOT NULL,
            head_commit TEXT,
            index_tree_sha TEXT,
            working_tree_sha TEXT,
            is_dirty INTEGER DEFAULT 0,
            indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            snapshot_id TEXT REFERENCES snapshots(id),
            repo_url TEXT,
            scan_name TEXT,
            status TEXT DEFAULT 'running',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL REFERENCES scans(id),
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            source TEXT NOT NULL,
            cwe_id TEXT,
            severity TEXT,
            file_path TEXT NOT NULL,
            line_number INTEGER NOT NULL,
            code_snippet TEXT,
            taint_flow TEXT,
            retrieval_state TEXT,
            retrieval_score REAL,
            evidence_ids TEXT,
            llm_conclusion TEXT,
            llm_confidence REAL,
            verification_status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS code_units (
            id INTEGER PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
            path TEXT NOT NULL,
            language TEXT NOT NULL,
            unit_type TEXT NOT NULL,
            name TEXT,
            qualified_name TEXT,
            scope TEXT,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            content TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            ast_type TEXT,
            parent_unit_id INTEGER REFERENCES code_units(id),
            indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_code_units_repo_snapshot
            ON code_units(repository_id, snapshot_id);
        CREATE INDEX IF NOT EXISTS idx_code_units_path ON code_units(path);
        CREATE INDEX IF NOT EXISTS idx_code_units_hash ON code_units(content_hash);
        CREATE INDEX IF NOT EXISTS idx_code_units_qualified ON code_units(qualified_name);

        CREATE TABLE IF NOT EXISTS symbols (
            id INTEGER PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            code_unit_id INTEGER NOT NULL REFERENCES code_units(id),
            symbol_name TEXT NOT NULL,
            qualified_name TEXT NOT NULL,
            symbol_type TEXT NOT NULL,
            language TEXT NOT NULL,
            scope TEXT,
            defined_in TEXT NOT NULL,
            defined_line INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_symbols_qualified ON symbols(qualified_name);
        CREATE INDEX IF NOT EXISTS idx_symbols_repo ON symbols(repository_id);

        CREATE TABLE IF NOT EXISTS imports (
            id INTEGER PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
            source_file TEXT NOT NULL,
            imported_module TEXT NOT NULL,
            imported_names TEXT,
            line INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_imports_module ON imports(imported_module);
        CREATE INDEX IF NOT EXISTS idx_imports_source ON imports(source_file);

        CREATE TABLE IF NOT EXISTS calls (
            id INTEGER PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            caller_unit_id INTEGER REFERENCES code_units(id),
            caller_file TEXT NOT NULL,
            caller_unit TEXT,
            callee_unit_id INTEGER REFERENCES code_units(id),
            callee_name TEXT NOT NULL,
            callee_file TEXT,
            line INTEGER NOT NULL,
            resolved INTEGER DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_calls_callee ON calls(callee_name);
        CREATE INDEX IF NOT EXISTS idx_calls_caller ON calls(caller_file);

        CREATE TABLE IF NOT EXISTS file_versions (
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
            path TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (repository_id, snapshot_id, path)
        );

        CREATE TABLE IF NOT EXISTS embedding_models (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            provider TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            revision TEXT NOT NULL,
            is_default INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS code_embeddings (
            id INTEGER PRIMARY KEY,
            code_unit_id INTEGER NOT NULL REFERENCES code_units(id),
            embedding_model_id TEXT NOT NULL REFERENCES embedding_models(id),
            embedding BLOB NOT NULL,
            indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(code_unit_id, embedding_model_id)
        );

        CREATE INDEX IF NOT EXISTS idx_code_embeddings_model
            ON code_embeddings(embedding_model_id);
        CREATE INDEX IF NOT EXISTS idx_code_embeddings_unit
            ON code_embeddings(code_unit_id);

        CREATE VIRTUAL TABLE IF NOT EXISTS code_fts USING fts5(
            content, path, unit_type, name, qualified_name,
            content=code_units, content_rowid=id
        );

        CREATE TRIGGER IF NOT EXISTS code_fts_ai AFTER INSERT ON code_units BEGIN
            INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
            VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
        END;
        CREATE TRIGGER IF NOT EXISTS code_fts_ad AFTER DELETE ON code_units BEGIN
            INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
            VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
        END;
        CREATE TRIGGER IF NOT EXISTS code_fts_au AFTER UPDATE ON code_units BEGIN
            INSERT INTO code_fts(code_fts, rowid, content, path, unit_type, name, qualified_name)
            VALUES ('delete', old.id, old.content, old.path, old.unit_type, old.name, old.qualified_name);
            INSERT INTO code_fts(rowid, content, path, unit_type, name, qualified_name)
            VALUES (new.id, new.content, new.path, new.unit_type, new.name, new.qualified_name);
        END;

        CREATE TABLE IF NOT EXISTS retrieval_eval_logs (
            id INTEGER PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            query_type TEXT NOT NULL,
            query_hash TEXT NOT NULL,
            query_metadata TEXT,
            state TEXT NOT NULL,
            confidence REAL,
            signals TEXT,
            correction_rounds INTEGER DEFAULT 0,
            retrieved_count INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """,
    ),
    (
        2,
        "Review sessions: dedicated persistent review history separate from "
        "scans and retrieval eval logs",
        """
        CREATE TABLE IF NOT EXISTS reviews (
            id TEXT PRIMARY KEY,
            repository_id TEXT NOT NULL REFERENCES repositories(id),
            repository_path TEXT NOT NULL,
            snapshot_id TEXT REFERENCES snapshots(id),
            workflow TEXT NOT NULL,              -- diff | finding
            status TEXT NOT NULL,                -- running | completed | failed
            title TEXT,
            base_commit TEXT,
            head_commit TEXT,
            changed_files TEXT,                  -- JSON array
            verdict TEXT,                        -- vulnerable | false_positive | uncertain | unverified
            confidence REAL,
            severity TEXT,
            cwe_id TEXT,
            file_path TEXT,
            line_number INTEGER,
            llm_reasoning TEXT,
            llm_conclusion TEXT,
            evidence_citations TEXT,             -- JSON array
            verification_status TEXT,            -- unverified | verified | false_positive
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_reviews_repo ON reviews(repository_id);
        CREATE INDEX IF NOT EXISTS idx_reviews_status ON reviews(status);
        CREATE INDEX IF NOT EXISTS idx_reviews_verdict ON reviews(verdict);
        CREATE INDEX IF NOT EXISTS idx_reviews_created_at ON reviews(created_at DESC);
        """,
    ),
    (3, "Complete review payloads", "ALTER TABLE reviews ADD COLUMN result_payload TEXT;"),
    (4, "Explicit CVE association", "ALTER TABLE findings ADD COLUMN cve_id TEXT;"),
    (
        5,
        "Advisory cache and plain-English AI finding verification table",
        """
        CREATE TABLE IF NOT EXISTS advisory_cache (
            source TEXT NOT NULL,
            cache_key TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            PRIMARY KEY (source, cache_key)
        );
        CREATE TABLE IF NOT EXISTS finding_ai_reviews (
            finding_id TEXT PRIMARY KEY REFERENCES findings(id),
            ai_verdict TEXT NOT NULL,
            one_line_summary TEXT NOT NULL,
            why_not_to_use TEXT NOT NULL,
            suggested_fix_code TEXT,
            suggested_fix_steps_json TEXT,
            why_fix_works TEXT,
            evidence_lines_json TEXT,
            plain_confidence TEXT,
            missing_context TEXT,
            ai_model_id TEXT,
            ai_checked_at TEXT NOT NULL
        );
        """,
    ),
]


def get_db_path(conn: sqlite3.Connection) -> str:
    """Return the database file path from a connection."""
    return conn.execute("PRAGMA database_list").fetchone()[2]


def _is_memory_db(db_path: str) -> bool:
    return not db_path or db_path == ":memory:" or db_path.startswith("file::memory:")


def backup_database(db_path: str) -> str:
    """Create a timestamped backup of the database file before migration.

    Returns the backup path. Raises if the source file does not exist.
    """
    if _is_memory_db(db_path) or not os.path.exists(db_path):
        raise FileNotFoundError(f"Database file not found: {db_path}")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    backup_path = f"{db_path}.bak.{timestamp}"
    shutil.copy2(db_path, backup_path)
    return backup_path


def restore_backup(db_path: str, backup_path: str) -> None:
    """Restore a SQLite database file from a backup."""
    if not os.path.exists(backup_path):
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    shutil.copy2(backup_path, db_path)


def get_current_version(conn: sqlite3.Connection) -> int:
    """Return the current schema version, or 0 if not initialized."""
    table_exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'"
    ).fetchone()
    if not table_exists:
        return 0
    row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    return row[0] if row and row[0] is not None else 0


def apply_migrations(
    conn: sqlite3.Connection,
    db_path: str,
    target_version: int | None = None,
    migrations: List[Tuple[int, str, str]] | None = None,
) -> int:
    """Apply pending migrations up to target_version (or latest if None).

    Each migration runs inside its own transaction. A backup is taken before
    the first migration in a batch for file-backed databases. On failure, the
    transaction is rolled back (and the file backup is restored if present)
    before re-raising.

    Returns the new schema version.
    """
    migration_list = MIGRATIONS if migrations is None else migrations
    current = get_current_version(conn)
    pending = [m for m in migration_list if m[0] > current]

    if target_version is not None:
        pending = [m for m in pending if m[0] <= target_version]

    if not pending:
        return current

    # Backup before any migration in this batch (skip for :memory: or brand-new empty files)
    backup_path: str | None = None
    if not _is_memory_db(db_path) and os.path.exists(db_path) and os.path.getsize(db_path) > 0:
        backup_path = backup_database(db_path)

    for version, description, sql in pending:
        try:
            # Ensure no lingering transaction before executescript, then run atomically
            if conn.in_transaction:
                conn.commit()
            conn.executescript(f"BEGIN IMMEDIATE;\n{sql}\nCOMMIT;")
            conn.execute(
                "INSERT INTO schema_version (version, description) VALUES (?, ?)",
                (version, description),
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            if backup_path and os.path.exists(backup_path) and not _is_memory_db(db_path):
                restore_backup(db_path, backup_path)
            raise
    return get_current_version(conn)


def migrate(db_path: str, target_version: int | None = None) -> int:
    """Open the database, apply migrations, and return the new version.

    The connection uses WAL journal mode for safer concurrent access.
    """
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        return apply_migrations(conn, db_path, target_version)
    finally:
        conn.close()


__all__ = [
    "MIGRATIONS",
    "backup_database",
    "restore_backup",
    "get_current_version",
    "apply_migrations",
    "migrate",
]
