-- schema.sql
-- FOSS-CHERUB Canonical Database Schema
-- PostgreSQL 14+ / SQLite compatible
-- Versioned via db/migrations.py and schema_version table

-- Enable required extensions (PostgreSQL only; no-ops on SQLite)
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- For text search

-- ==================== Schema Versioning ====================
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    description TEXT
);

-- ==================== Repository Identity ====================
CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,                    -- uuid4
    root_path TEXT NOT NULL UNIQUE,         -- absolute local path, canonicalized
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ==================== Git Snapshots ====================
-- Differentiates HEAD commit, git index/staged state, and unstaged working-tree state.
-- Reindexing uncommitted changes writes to a NEW snapshot_id; never overwrites
-- historical indexed representations.
CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,                    -- uuid4
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    snapshot_type TEXT NOT NULL,            -- HEAD | INDEX | WORKING_TREE | UNTRACKED
    head_commit TEXT,                       -- HEAD commit SHA (may be NULL for untracked)
    index_tree_sha TEXT,                    -- git index / staged tree SHA
    working_tree_sha TEXT,                  -- unstaged working-tree content hash
    is_dirty INTEGER DEFAULT 0,             -- 1 if uncommitted changes present
    indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ==================== Scans ====================
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    snapshot_id TEXT REFERENCES snapshots(id),   -- which snapshot was reviewed
    repo_url TEXT,
    scan_name TEXT,
    status TEXT DEFAULT 'running',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
);

-- ==================== Findings ====================
-- code_snippet is a limited excerpt only (~500 chars), never a full source file.
-- evidence_ids is a JSON array of evidence_id strings referencing retrieved code units.
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    source TEXT NOT NULL,                   -- semgrep | ast | taint | llm
    cwe_id TEXT,
    severity TEXT,
    file_path TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    code_snippet TEXT,                      -- limited snippet only; NOT full file
    taint_flow TEXT,
    -- CRAG linkage
    retrieval_state TEXT,                   -- CORRECT | AMBIGUOUS | INCORRECT | NOT_RETRIEVED
    retrieval_score REAL,
    evidence_ids TEXT,                      -- JSON array of evidence_id strings
    llm_conclusion TEXT,
    llm_confidence REAL,
    verification_status TEXT,               -- unverified | evidence_supported | evidence_contradicted
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ==================== Code Units (AST-aware chunks) ====================
-- Stores extracted code-unit content (not complete source files).
-- Chunks are bounded by function/class boundaries, not arbitrary text splits.
-- Rows are keyed by snapshot_id so reindexing never overwrites history.
CREATE TABLE IF NOT EXISTS code_units (
    id INTEGER PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    path TEXT NOT NULL,
    language TEXT NOT NULL,
    unit_type TEXT NOT NULL,                -- function | class | method | import_block | doc | test | file
    name TEXT,                              -- symbol short name
    qualified_name TEXT,                    -- fully qualified (e.g. "module.Class.method")
    scope TEXT,                             -- enclosing class/module scope
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    content TEXT NOT NULL,                  -- extracted code-unit content
    content_hash TEXT NOT NULL,             -- sha256 of content (change detection)
    file_hash TEXT NOT NULL,                -- sha256 of whole file at index time
    ast_type TEXT,
    parent_unit_id INTEGER REFERENCES code_units(id),
    indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_code_units_repo_snapshot ON code_units(repository_id, snapshot_id);
CREATE INDEX idx_code_units_path ON code_units(path);
CREATE INDEX idx_code_units_hash ON code_units(content_hash);
CREATE INDEX idx_code_units_qualified ON code_units(qualified_name);

-- ==================== Symbols (with scope) ====================
CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    code_unit_id INTEGER NOT NULL REFERENCES code_units(id),
    symbol_name TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    symbol_type TEXT NOT NULL,              -- function | class | method | variable | import
    language TEXT NOT NULL,
    scope TEXT,
    defined_in TEXT NOT NULL,
    defined_line INTEGER NOT NULL
);
CREATE INDEX idx_symbols_qualified ON symbols(qualified_name);
CREATE INDEX idx_symbols_repo ON symbols(repository_id);

-- ==================== Imports / Dependency Edges ====================
-- Associated with the correct snapshot via snapshot_id.
CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    source_file TEXT NOT NULL,
    imported_module TEXT NOT NULL,
    imported_names TEXT,                    -- JSON array
    line INTEGER NOT NULL
);
CREATE INDEX idx_imports_module ON imports(imported_module);
CREATE INDEX idx_imports_source ON imports(source_file);

-- ==================== Call Edges (with unit references) ====================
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
CREATE INDEX idx_calls_callee ON calls(callee_name);
CREATE INDEX idx_calls_caller ON calls(caller_file);

-- ==================== File Versions / Git Metadata ====================
-- Stores hashes and commit metadata only (supplementary context).
-- Genuine historical code snapshot indexing is deferred; this table does NOT
-- store historical code units.
CREATE TABLE IF NOT EXISTS file_versions (
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    path TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (repository_id, snapshot_id, path)
);

-- ==================== Embedding Model Identity ====================
-- id is a composite natural key: "{provider}:{name}:{revision}"
-- (e.g. "sentence-transformers:all-MiniLM-L6-v2:sha256:abc123")
-- No embedding identity fields are duplicated on code_units; they live here.
CREATE TABLE IF NOT EXISTS embedding_models (
    id TEXT PRIMARY KEY,                    -- composite: provider:name:revision
    name TEXT NOT NULL,
    provider TEXT NOT NULL,                 -- ollama | openai-compat | sentence-transformers
    dimensions INTEGER NOT NULL,
    revision TEXT NOT NULL,                 -- model revision / hash
    is_default INTEGER DEFAULT 0
);

-- ==================== Code Embeddings ====================
-- Composite key via UNIQUE(code_unit_id, embedding_model_id). A code unit can
-- have embeddings for multiple models/revisions. Cache invalidation occurs by
-- changing embedding_models.id (new revision), which requires re-indexing.
CREATE TABLE IF NOT EXISTS code_embeddings (
    id INTEGER PRIMARY KEY,                 -- surrogate PK
    code_unit_id INTEGER NOT NULL REFERENCES code_units(id),
    embedding_model_id TEXT NOT NULL REFERENCES embedding_models(id),
    embedding BLOB NOT NULL,                -- serialized float32 array
    indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(code_unit_id, embedding_model_id)
);
CREATE INDEX idx_code_embeddings_model ON code_embeddings(embedding_model_id);
CREATE INDEX idx_code_embeddings_unit ON code_embeddings(code_unit_id);

-- ==================== FTS5 External-Content Table ====================
-- Synchronized with code_units via triggers (insert/update/delete).
-- Initial rebuild performed inside the migration transaction.
CREATE VIRTUAL TABLE IF NOT EXISTS code_fts USING fts5(
    content, path, unit_type, name, qualified_name,
    content=code_units, content_rowid=id
);

-- ==================== FTS5 Triggers ====================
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

-- ==================== Retrieval Evaluation Logs ====================
-- query_hash is SHA-256 of normalized query text (irreversible; no raw source).
-- query_metadata contains sanitized fields only (language, query_type, counts).
-- No raw source code is stored in telemetry by default.
CREATE TABLE IF NOT EXISTS retrieval_eval_logs (
    id INTEGER PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    query_type TEXT NOT NULL,               -- diff | finding
    query_hash TEXT NOT NULL,               -- SHA-256 of normalized query
    query_metadata TEXT,                    -- JSON: sanitized fields only
    state TEXT NOT NULL,                    -- CORRECT | AMBIGUOUS | INCORRECT | NOT_RETRIEVED
    confidence REAL,
    signals TEXT,                           -- JSON: semantic/lexical/structural/coverage/provenance/agreement
    correction_rounds INTEGER DEFAULT 0,
    retrieved_count INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ==================== Review Sessions ====================
-- Dedicated persistent review history, separate from scans (one-off static
-- analysis runs) and retrieval_eval_logs (telemetry). A review session is the
-- user-facing unit of work: a diff-driven or finding-driven review with an
-- LLM verdict, evidence citations, and a verification status.
CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,                    -- uuid4
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    repository_path TEXT NOT NULL,          -- denormalized for UI convenience
    snapshot_id TEXT REFERENCES snapshots(id),
    workflow TEXT NOT NULL,                 -- diff | finding
    status TEXT NOT NULL,                   -- running | completed | failed
    title TEXT,
    base_commit TEXT,                       -- for diff reviews
    head_commit TEXT,                       -- for diff reviews
    changed_files TEXT,                     -- JSON array
    verdict TEXT,                           -- vulnerable | false_positive | uncertain | unverified
    confidence REAL,
    severity TEXT,
    cwe_id TEXT,
    file_path TEXT,
    line_number INTEGER,
    llm_reasoning TEXT,
    llm_conclusion TEXT,
    evidence_citations TEXT,                -- JSON array
    verification_status TEXT,               -- unverified | verified | false_positive
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_reviews_repo ON reviews(repository_id);
CREATE INDEX IF NOT EXISTS idx_reviews_status ON reviews(status);
CREATE INDEX IF NOT EXISTS idx_reviews_verdict ON reviews(verdict);
CREATE INDEX IF NOT EXISTS idx_reviews_created_at ON reviews(created_at DESC);

-- ==================== Advisory Cache (Migration 5) ====================
CREATE TABLE IF NOT EXISTS advisory_cache (
    source TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (source, cache_key)
);

-- ==================== Plain-English AI Finding Reviews (Migration 5) ====================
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
