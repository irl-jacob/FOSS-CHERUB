# db/adapter.py - Canonical database layer for FOSS-CHERUB
#
# SQLite is the local application backend; PostgreSQL access requires an existing schema.
# Provides CRUD accessors for all canonical schema tables.
# Migration management is delegated to db/migrations.py.

import json
import os
from pathlib import Path
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor

    HAS_POSTGRES = True
except ImportError:  # pragma: no cover - PostgreSQL optional
    HAS_POSTGRES = False


def default_db_path() -> str:
    """Return the user-scoped default SQLite DB path outside any repository CWD."""
    data_home = os.getenv("XDG_DATA_HOME")
    base = Path(data_home).expanduser() if data_home else Path.home() / ".local" / "share"
    return str(base / "foss-cherub" / "foss_cherub.db")


class DatabaseAdapter:
    """Unified database adapter for FOSS-CHERUB.

    Uses SQLite by default (local-first, zero-config). Explicit PostgreSQL
    access requires psycopg2, DB_* settings, and an existing compatible schema.
    Application migrations and FTS are SQLite-specific.
    """

    def __init__(self, db_path: Optional[str] = None, use_postgres: bool = False):
        self.use_postgres = use_postgres and HAS_POSTGRES
        env_db = os.getenv("FOSS_CHERUB_DB_PATH", "").strip()
        self.db_path = str(db_path) if db_path is not None else (env_db or default_db_path())
        self.conn: Optional[Any] = None
        self._connect()

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------
    def _connect(self):
        if self.use_postgres:
            self.conn = psycopg2.connect(
                host=os.getenv("DB_HOST", "localhost"),
                port=int(os.getenv("DB_PORT", "5432")),
                database=os.getenv("DB_NAME", "foss_cherub"),
                user=os.getenv("DB_USER", "postgres"),
                password=os.getenv("DB_PASSWORD", ""),
            )
            self.conn.autocommit = True
        else:
            if self.db_path != ":memory:" and not self.db_path.startswith("file:"):
                Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(self.db_path)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.row_factory = sqlite3.Row
            from db.migrations import apply_migrations

            apply_migrations(self.conn, self.db_path)

    def get_connection(self):
        return self.conn

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _new_id() -> str:
        return str(uuid.uuid4())

    @staticmethod
    def _parse_json(value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (str, bytes)):
            try:
                return json.loads(value)
            except (json.JSONDecodeError, TypeError):
                return value
        return value

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.conn.commit()
            else:
                self.conn.rollback()
        finally:
            self.close()
        return False

    @contextmanager
    def transaction(self):
        """Own a transaction, or isolate our writes in an existing one."""
        nested = (self.conn.get_transaction_status() != 0 if self.use_postgres
                  else self.conn.in_transaction)
        savepoint = "sp_" + uuid.uuid4().hex
        self._execute(f"SAVEPOINT {savepoint}" if nested else "BEGIN")
        try:
            yield self
            self._execute(f"RELEASE SAVEPOINT {savepoint}" if nested else "COMMIT")
        except BaseException:
            if nested:
                self._execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                self._execute(f"RELEASE SAVEPOINT {savepoint}")
            else:
                self._execute("ROLLBACK")
            raise

    def commit(self) -> None:
        self.conn.commit()

    def rollback(self) -> None:
        self.conn.rollback()

    def _execute(self, sql: str, params: tuple = ()) -> Any:
        if self.use_postgres:
            cur = self.conn.cursor(cursor_factory=RealDictCursor)
            cur.execute(sql.replace("?", "%s"), params)
            return cur
        else:
            cur = self.conn.cursor()
            cur.execute(sql, params)
            return cur

    def _fetchall(self, cur: Any) -> List[Dict[str, Any]]:
        if self.use_postgres:
            return [dict(r) for r in cur.fetchall()]
        else:
            return [dict(r) for r in cur.fetchall()]

    def _fetchone(self, cur: Any) -> Optional[Dict[str, Any]]:
        if self.use_postgres:
            row = cur.fetchone()
            return dict(row) if row else None
        else:
            row = cur.fetchone()
            return dict(row) if row else None

    def _lastrowid(self, cur: Any) -> Optional[int]:
        if self.use_postgres:
            return None
        else:
            return cur.lastrowid

    # ------------------------------------------------------------------
    # Repositories
    # ------------------------------------------------------------------
    def create_repository(self, root_path: str) -> str:
        repo_id = self._new_id()
        self._execute(
            "INSERT INTO repositories (id, root_path) VALUES (?, ?)",
            (repo_id, root_path),
        )
        return repo_id

    def get_repository(self, repo_id: str) -> Optional[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM repositories WHERE id = ?", (repo_id,)
        )
        return self._fetchone(cur)

    def get_repository_by_path(self, root_path: str) -> Optional[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM repositories WHERE root_path = ?", (root_path,)
        )
        return self._fetchone(cur)

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    def create_snapshot(
        self,
        repository_id: str,
        snapshot_type: str,
        head_commit: Optional[str] = None,
        index_tree_sha: Optional[str] = None,
        working_tree_sha: Optional[str] = None,
        is_dirty: int = 0,
    ) -> str:
        snap_id = self._new_id()
        self._execute(
            """
            INSERT INTO snapshots
                (id, repository_id, snapshot_type, head_commit,
                 index_tree_sha, working_tree_sha, is_dirty, indexed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snap_id,
                repository_id,
                snapshot_type,
                head_commit,
                index_tree_sha,
                working_tree_sha,
                is_dirty,
                self._now(),
            ),
        )
        return snap_id

    def get_snapshot(self, snap_id: str) -> Optional[Dict[str, Any]]:
        cur = self._execute("SELECT * FROM snapshots WHERE id = ?", (snap_id,))
        return self._fetchone(cur)

    def get_latest_snapshot(self, repository_id: str) -> Optional[Dict[str, Any]]:
        cur = self._execute(
            """
            SELECT * FROM snapshots
            WHERE repository_id = ?
            ORDER BY indexed_at DESC
            LIMIT 1
            """,
            (repository_id,),
        )
        return self._fetchone(cur)

    # ------------------------------------------------------------------
    # Scans
    # ------------------------------------------------------------------
    def create_scan(
        self,
        repository_id: str,
        repo_url: Optional[str] = None,
        scan_name: Optional[str] = None,
        snapshot_id: Optional[str] = None,
    ) -> str:
        scan_id = self._new_id()
        self._execute(
            """
            INSERT INTO scans (id, repository_id, snapshot_id, repo_url, scan_name)
            VALUES (?, ?, ?, ?, ?)
            """,
            (scan_id, repository_id, snapshot_id, repo_url, scan_name),
        )
        return scan_id

    def update_scan_status(
        self, scan_id: str, status: str, completed_at: Optional[str] = None
    ) -> None:
        if completed_at is None:
            completed_at = self._now()
        self._execute(
            "UPDATE scans SET status = ?, completed_at = ? WHERE id = ?",
            (status, completed_at, scan_id),
        )

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        cur = self._execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return self._fetchone(cur)

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------
    def insert_finding(
        self,
        scan_id: str,
        repository_id: str,
        source: str,
        file_path: str,
        line_number: int,
        cwe_id: Optional[str] = None,
        cve_id: Optional[str] = None,
        severity: Optional[str] = None,
        code_snippet: Optional[str] = None,
        taint_flow: Optional[str] = None,
        retrieval_state: str = "NOT_RETRIEVED",
        retrieval_score: Optional[float] = None,
        evidence_ids: Optional[List[str]] = None,
        llm_conclusion: Optional[str] = None,
        llm_confidence: Optional[float] = None,
        verification_status: str = "unverified",
    ) -> str:
        finding_id = self._new_id()
        self._execute(
            """
            INSERT INTO findings
                (id, scan_id, repository_id, source, cwe_id, severity,
                 file_path, line_number, code_snippet, taint_flow,
                 retrieval_state, retrieval_score, evidence_ids,
                 llm_conclusion, llm_confidence, verification_status, cve_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding_id,
                scan_id,
                repository_id,
                source,
                cwe_id,
                severity,
                file_path,
                line_number,
                code_snippet,
                taint_flow,
                retrieval_state,
                retrieval_score,
                json.dumps(evidence_ids) if evidence_ids else None,
                llm_conclusion,
                llm_confidence,
                verification_status,
                cve_id,
            ),
        )
        return finding_id

    def get_findings_by_scan(self, scan_id: str) -> List[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY created_at",
            (scan_id,),
        )
        results = self._fetchall(cur)
        for r in results:
            r["evidence_ids"] = self._parse_json(r.get("evidence_ids"))
        return results

    def update_finding_retrieval(
        self,
        finding_id: str,
        retrieval_state: str,
        retrieval_score: Optional[float] = None,
        evidence_ids: Optional[List[str]] = None,
        llm_conclusion: Optional[str] = None,
        llm_confidence: Optional[float] = None,
        verification_status: Optional[str] = None,
    ) -> None:
        fields = ["retrieval_state = ?"]
        params: List[Any] = [retrieval_state]
        if retrieval_score is not None:
            fields.append("retrieval_score = ?")
            params.append(retrieval_score)
        if evidence_ids is not None:
            fields.append("evidence_ids = ?")
            params.append(json.dumps(evidence_ids))
        if llm_conclusion is not None:
            fields.append("llm_conclusion = ?")
            params.append(llm_conclusion)
        if llm_confidence is not None:
            fields.append("llm_confidence = ?")
            params.append(llm_confidence)
        if verification_status is not None:
            fields.append("verification_status = ?")
            params.append(verification_status)
        params.append(finding_id)
        self._execute(
            f"UPDATE findings SET {', '.join(fields)} WHERE id = ?",
            tuple(params),
        )

    # ------------------------------------------------------------------
    # Code units
    # ------------------------------------------------------------------
    def insert_code_unit(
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
        cur = self._execute(
            """
            INSERT INTO code_units
                (repository_id, snapshot_id, path, language, unit_type,
                 name, qualified_name, scope, start_line, end_line,
                 content, content_hash, file_hash, ast_type, parent_unit_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                repository_id,
                snapshot_id,
                path,
                language,
                unit_type,
                name,
                qualified_name,
                scope,
                start_line,
                end_line,
                content,
                content_hash,
                file_hash,
                ast_type,
                parent_unit_id,
            ),
        )
        return self._lastrowid(cur)

    def get_code_unit(self, unit_id: int) -> Optional[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM code_units WHERE id = ?", (unit_id,)
        )
        return self._fetchone(cur)

    def get_code_units_by_snapshot(
        self, snapshot_id: str, limit: int = 1000
    ) -> List[Dict[str, Any]]:
        cur = self._execute(
            """
            SELECT * FROM code_units
            WHERE snapshot_id = ?
            ORDER BY path, start_line
            LIMIT ?
            """,
            (snapshot_id, limit),
        )
        return self._fetchall(cur)

    def find_code_units_by_qualified_name(
        self, repository_id: str, qualified_name: str
    ) -> List[Dict[str, Any]]:
        cur = self._execute(
            """
            SELECT * FROM code_units
            WHERE repository_id = ? AND qualified_name = ?
            """,
            (repository_id, qualified_name),
        )
        return self._fetchall(cur)

    # ------------------------------------------------------------------
    # Symbols
    # ------------------------------------------------------------------
    def insert_symbol(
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
        cur = self._execute(
            """
            INSERT INTO symbols
                (repository_id, code_unit_id, symbol_name, qualified_name,
                 symbol_type, language, scope, defined_in, defined_line)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                repository_id,
                code_unit_id,
                symbol_name,
                qualified_name,
                symbol_type,
                language,
                scope,
                defined_in,
                defined_line,
            ),
        )
        return self._lastrowid(cur)

    def find_symbols_by_qualified_name(
        self, repository_id: str, qualified_name: str
    ) -> List[Dict[str, Any]]:
        cur = self._execute(
            """
            SELECT s.*, cu.path, cu.start_line, cu.end_line
            FROM symbols s
            JOIN code_units cu ON s.code_unit_id = cu.id
            WHERE s.repository_id = ? AND s.qualified_name = ?
            """,
            (repository_id, qualified_name),
        )
        return self._fetchall(cur)

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------
    def insert_import(
        self,
        repository_id: str,
        snapshot_id: str,
        source_file: str,
        imported_module: str,
        line: int,
        imported_names: Optional[List[str]] = None,
    ) -> int:
        cur = self._execute(
            """
            INSERT INTO imports
                (repository_id, snapshot_id, source_file, imported_module,
                 imported_names, line)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                repository_id,
                snapshot_id,
                source_file,
                imported_module,
                json.dumps(imported_names) if imported_names else None,
                line,
            ),
        )
        return self._lastrowid(cur)

    # ------------------------------------------------------------------
    # Calls
    # ------------------------------------------------------------------
    def insert_call(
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
        cur = self._execute(
            """
            INSERT INTO calls
                (repository_id, caller_unit_id, caller_file, caller_unit,
                 callee_unit_id, callee_name, callee_file, line, resolved)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                repository_id,
                caller_unit_id,
                caller_file,
                caller_unit,
                callee_unit_id,
                callee_name,
                callee_file,
                line,
                resolved,
            ),
        )
        return self._lastrowid(cur)

    # ------------------------------------------------------------------
    # Embedding models
    # ------------------------------------------------------------------
    def insert_embedding_model(
        self,
        model_id: str,
        name: str,
        provider: str,
        dimensions: int,
        revision: str,
        is_default: int = 0,
    ) -> None:
        # Unset previous default if this one is default
        if is_default:
            self._execute(
                "UPDATE embedding_models SET is_default = 0 WHERE is_default = 1"
            )
        self._execute(
            """
            INSERT INTO embedding_models
                (id, name, provider, dimensions, revision, is_default)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (model_id, name, provider, dimensions, revision, is_default),
        )

    def get_default_embedding_model(self) -> Optional[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM embedding_models WHERE is_default = 1 LIMIT 1"
        )
        return self._fetchone(cur)

    # ------------------------------------------------------------------
    # Code embeddings
    # ------------------------------------------------------------------
    def insert_code_embedding(
        self,
        code_unit_id: int,
        embedding_model_id: str,
        embedding: bytes,
    ) -> int:
        cur = self._execute(
            """
            INSERT INTO code_embeddings
                (code_unit_id, embedding_model_id, embedding)
            VALUES (?, ?, ?)
            """,
            (code_unit_id, embedding_model_id, embedding),
        )
        return self._lastrowid(cur)

    def get_embeddings_by_model(
        self, embedding_model_id: str, repository_id: str, snapshot_id: str, limit: int = 10000
    ) -> List[Dict[str, Any]]:
        cur = self._execute(
            """
            SELECT cu.*, ce.code_unit_id, ce.embedding_model_id, ce.embedding
            FROM code_embeddings ce
            JOIN code_units cu ON ce.code_unit_id = cu.id
            WHERE ce.embedding_model_id = ? AND cu.repository_id = ? AND cu.snapshot_id = ?
            ORDER BY cu.id
            LIMIT ?
            """,
            (embedding_model_id, repository_id, snapshot_id, limit),
        )
        return self._fetchall(cur)

    # ------------------------------------------------------------------
    # Retrieval eval logs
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
        cur = self._execute(
            """
            INSERT INTO retrieval_eval_logs
                (repository_id, query_type, query_hash, query_metadata,
                 state, confidence, signals, correction_rounds, retrieved_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                repository_id,
                query_type,
                query_hash,
                json.dumps(query_metadata) if query_metadata else None,
                state,
                confidence,
                json.dumps(signals) if signals else None,
                correction_rounds,
                retrieved_count,
            ),
        )
        return self._lastrowid(cur)

    # ------------------------------------------------------------------
    # Review sessions
    # ------------------------------------------------------------------
    def create_review(
        self,
        repository_id: str,
        repository_path: str,
        snapshot_id: Optional[str] = None,
        workflow: str = "finding",
        status: str = "running",
        title: Optional[str] = None,
        base_commit: Optional[str] = None,
        head_commit: Optional[str] = None,
        changed_files: Optional[List[str]] = None,
    ) -> str:
        review_id = self._new_id()
        self._execute(
            """
            INSERT INTO reviews
                (id, repository_id, repository_path, snapshot_id, workflow,
                 status, title, base_commit, head_commit, changed_files)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                review_id,
                repository_id,
                repository_path,
                snapshot_id,
                workflow,
                status,
                title,
                base_commit,
                head_commit,
                json.dumps(changed_files) if changed_files else None,
            ),
        )
        return review_id

    def update_review(
        self,
        review_id: str,
        status: Optional[str] = None,
        verdict: Optional[str] = None,
        confidence: Optional[float] = None,
        severity: Optional[str] = None,
        cwe_id: Optional[str] = None,
        file_path: Optional[str] = None,
        line_number: Optional[int] = None,
        llm_reasoning: Optional[str] = None,
        llm_conclusion: Optional[str] = None,
        evidence_citations: Optional[List[str]] = None,
        verification_status: Optional[str] = None,
        completed_at: Optional[str] = None,
        result_payload: Optional[str] = None,
    ) -> None:
        fields: List[str] = []
        params: List[Any] = []
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if verdict is not None:
            fields.append("verdict = ?")
            params.append(verdict)
        if confidence is not None:
            fields.append("confidence = ?")
            params.append(confidence)
        if severity is not None:
            fields.append("severity = ?")
            params.append(severity)
        if cwe_id is not None:
            fields.append("cwe_id = ?")
            params.append(cwe_id)
        if file_path is not None:
            fields.append("file_path = ?")
            params.append(file_path)
        if line_number is not None:
            fields.append("line_number = ?")
            params.append(line_number)
        if llm_reasoning is not None:
            fields.append("llm_reasoning = ?")
            params.append(llm_reasoning)
        if llm_conclusion is not None:
            fields.append("llm_conclusion = ?")
            params.append(llm_conclusion)
        if evidence_citations is not None:
            fields.append("evidence_citations = ?")
            params.append(json.dumps(evidence_citations))
        if verification_status is not None:
            fields.append("verification_status = ?")
            params.append(verification_status)
        if completed_at is not None:
            fields.append("completed_at = ?")
            params.append(completed_at)
        if result_payload is not None:
            fields.append("result_payload = ?")
            params.append(result_payload)
        if not fields:
            return
        params.append(review_id)
        self._execute(
            f"UPDATE reviews SET {', '.join(fields)} WHERE id = ?",
            tuple(params),
        )

    def get_review(self, review_id: str) -> Optional[Dict[str, Any]]:
        cur = self._execute("SELECT * FROM reviews WHERE id = ?", (review_id,))
        row = self._fetchone(cur)
        if row and row.get("evidence_citations"):
            row["evidence_citations"] = self._parse_json(row.get("evidence_citations"))
        if row and row.get("changed_files"):
            row["changed_files"] = self._parse_json(row.get("changed_files"))
        return row

    def list_reviews(
        self,
        repository_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        if repository_id is not None:
            cur = self._execute(
                """
                SELECT * FROM reviews
                WHERE repository_id = ?
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (repository_id, limit, offset),
            )
        else:
            cur = self._execute(
                """
                SELECT * FROM reviews
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
        results = self._fetchall(cur)
        for r in results:
            r["evidence_citations"] = self._parse_json(r.get("evidence_citations"))
            r["changed_files"] = self._parse_json(r.get("changed_files"))
        return results

    # ------------------------------------------------------------------
    # Schema version
    # ------------------------------------------------------------------
    def get_schema_version(self) -> int:
        cur = self._execute("SELECT MAX(version) FROM schema_version")
        row = cur.fetchone()
        return row[0] if row and row[0] is not None else 0

    def set_schema_version(self, version: int, description: str) -> None:
        self._execute(
            "INSERT INTO schema_version (version, description) VALUES (?, ?)",
            (version, description),
        )

    # ------------------------------------------------------------------
    # Advisory cache & plain-English AI finding reviews
    # ------------------------------------------------------------------
    def get_advisory_cache(self, source: str, cache_key: str) -> Optional[Dict[str, Any]]:
        return self._fetchone(
            self._execute(
                "SELECT * FROM advisory_cache WHERE source = ? AND cache_key = ?",
                (source, cache_key),
            )
        )

    def put_advisory_cache(
        self,
        source: str,
        cache_key: str,
        payload_json: str,
        fetched_at: str,
        expires_at: str,
    ) -> None:
        self._execute(
            """
            INSERT INTO advisory_cache (source, cache_key, payload_json, fetched_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(source, cache_key) DO UPDATE SET
                payload_json = excluded.payload_json,
                fetched_at = excluded.fetched_at,
                expires_at = excluded.expires_at
            """,
            (source, cache_key, payload_json, fetched_at, expires_at),
        )

    def upsert_finding_ai_review(
        self,
        finding_id: str,
        *,
        ai_verdict: str,
        one_line_summary: str,
        why_not_to_use: str,
        suggested_fix_code: Optional[str] = None,
        suggested_fix_steps: Optional[List[str]] = None,
        why_fix_works: Optional[str] = None,
        evidence_lines: Optional[List[Dict[str, Any]]] = None,
        plain_confidence: str = "low_signal_missing_context",
        missing_context: Optional[str] = None,
        ai_model_id: Optional[str] = None,
        ai_checked_at: Optional[str] = None,
    ) -> None:
        checked_at = ai_checked_at or self._now()
        self._execute(
            """
            INSERT INTO finding_ai_reviews (
                finding_id, ai_verdict, one_line_summary, why_not_to_use,
                suggested_fix_code, suggested_fix_steps_json, why_fix_works,
                evidence_lines_json, plain_confidence, missing_context,
                ai_model_id, ai_checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET
                ai_verdict = excluded.ai_verdict,
                one_line_summary = excluded.one_line_summary,
                why_not_to_use = excluded.why_not_to_use,
                suggested_fix_code = excluded.suggested_fix_code,
                suggested_fix_steps_json = excluded.suggested_fix_steps_json,
                why_fix_works = excluded.why_fix_works,
                evidence_lines_json = excluded.evidence_lines_json,
                plain_confidence = excluded.plain_confidence,
                missing_context = excluded.missing_context,
                ai_model_id = excluded.ai_model_id,
                ai_checked_at = excluded.ai_checked_at
            """,
            (
                finding_id,
                ai_verdict,
                one_line_summary,
                why_not_to_use,
                suggested_fix_code,
                json.dumps(suggested_fix_steps or []),
                why_fix_works,
                json.dumps(evidence_lines or []),
                plain_confidence,
                missing_context,
                ai_model_id,
                checked_at,
            ),
        )

    def get_finding_ai_reviews_for_repository(self, repository_id: str) -> Dict[str, Dict[str, Any]]:
        rows = self._fetchall(
            self._execute(
                """
                SELECT r.* FROM finding_ai_reviews r
                JOIN findings f ON f.id = r.finding_id
                WHERE f.repository_id = ?
                """,
                (repository_id,),
            )
        )
        result: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            row["suggested_fix_steps"] = self._parse_json(row.get("suggested_fix_steps_json")) or []
            row["evidence_lines"] = self._parse_json(row.get("evidence_lines_json")) or []
            result[row["finding_id"]] = row
        return result


__all__ = ["DatabaseAdapter"]
