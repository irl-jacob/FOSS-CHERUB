"""Unit tests for SQLite database migrations, data preservation, and rollback."""

import glob
import os
import sqlite3
import tempfile
import unittest

from db.adapter import DatabaseAdapter
from db.migrations import (
    MIGRATIONS,
    apply_migrations,
    get_current_version,
    migrate,
    restore_backup,
)


class TestDatabaseMigrations(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_cherub.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_fresh_database_initializes_via_adapter(self):
        adapter = DatabaseAdapter(db_path=self.db_path)
        try:
            version = get_current_version(adapter.conn)
            self.assertEqual(version, len(MIGRATIONS))

            tables = {
                row[0]
                for row in adapter.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for expected in ("schema_version", "repositories", "scans", "findings", "code_units"):
                self.assertIn(expected, tables)
        finally:
            adapter.close()

    def test_existing_scan_data_preserved_on_upgrade_and_backup_created(self):
        # Create a pre-migration database with existing scan data and no schema_version table
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE repositories (
                id TEXT PRIMARY KEY,
                root_path TEXT NOT NULL UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE scans (
                id TEXT PRIMARY KEY,
                repository_id TEXT NOT NULL REFERENCES repositories(id),
                snapshot_id TEXT,
                repo_url TEXT,
                scan_name TEXT,
                status TEXT DEFAULT 'running',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
            CREATE TABLE findings (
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
            INSERT INTO repositories (id, root_path) VALUES ('repo-1', '/tmp/demo');
            INSERT INTO scans (id, repository_id, scan_name, status)
                VALUES ('scan-1', 'repo-1', 'Initial Scan', 'completed');
            INSERT INTO findings (id, scan_id, repository_id, source, cwe_id, severity, file_path, line_number)
                VALUES ('find-1', 'scan-1', 'repo-1', 'semgrep', 'CWE-89', 'HIGH', 'app.py', 42);
            """
        )
        conn.close()

        adapter = DatabaseAdapter(db_path=self.db_path)
        try:
            self.assertEqual(get_current_version(adapter.conn), len(MIGRATIONS))
            scan = adapter.get_scan("scan-1")
            self.assertIsNotNone(scan)
            self.assertEqual(scan["scan_name"], "Initial Scan")

            findings = adapter.get_findings_by_scan("scan-1")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["cwe_id"], "CWE-89")

            backups = glob.glob(f"{self.db_path}.bak.*")
            self.assertGreaterEqual(len(backups), 1)
        finally:
            adapter.close()

    def test_failed_migration_rolls_back_and_preserves_state(self):
        migrate(self.db_path)

        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO repositories (id, root_path) VALUES ('repo-2', '/tmp/r2')")
        conn.execute(
            "INSERT INTO scans (id, repository_id, scan_name, status) VALUES ('scan-2', 'repo-2', 'KeepMe', 'completed')"
        )
        conn.commit()

        bad_migrations = list(MIGRATIONS) + [
            (
                len(MIGRATIONS) + 1,
                "Failing migration",
                """
                CREATE TABLE should_not_persist (id INTEGER PRIMARY KEY);
                INSERT INTO non_existent_table_xyz VALUES (1);
                """,
            )
        ]

        with self.assertRaises(sqlite3.Error):
            apply_migrations(conn, self.db_path, migrations=bad_migrations)
        conn.close()

        # Re-open and verify version stayed at 2, partial table is absent, and scan data survived
        verify_conn = sqlite3.connect(self.db_path)
        try:
            self.assertEqual(get_current_version(verify_conn), len(MIGRATIONS))
            partial = verify_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='should_not_persist'"
            ).fetchone()
            self.assertIsNone(partial)

            row = verify_conn.execute("SELECT scan_name FROM scans WHERE id='scan-2'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], "KeepMe")
        finally:
            verify_conn.close()

    def test_explicit_restore_backup_rollback(self):
        migrate(self.db_path)
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO repositories (id, root_path) VALUES ('repo-3', '/tmp/r3')")
        conn.commit()
        conn.close()

        from db.migrations import backup_database

        backup_path = backup_database(self.db_path)

        # Mutate DB after backup
        conn = sqlite3.connect(self.db_path)
        conn.execute("DELETE FROM repositories WHERE id='repo-3'")
        conn.commit()
        conn.close()

        restore_backup(self.db_path, backup_path)

        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute("SELECT root_path FROM repositories WHERE id='repo-3'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], "/tmp/r3")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
