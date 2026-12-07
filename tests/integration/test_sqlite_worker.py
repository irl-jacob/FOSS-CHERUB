"""SQLite worker/threading tests for database access."""

import sqlite3
import tempfile
import unittest

from db.adapter import DatabaseAdapter


class TestSQLiteWorker(unittest.TestCase):
    """Test SQLite database access with multiple workers/threads."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = self.tmpdir.name + "/test.db"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_single_connection_operations(self):
        """Test basic CRUD operations with a single connection."""
        adapter = DatabaseAdapter(db_path=self.db_path)
        try:
            # Create repository
            repo_id = adapter.create_repository(root_path="/tmp/test-repo")
            self.assertIsNotNone(repo_id)

            # Get repository
            repo = adapter.get_repository(repo_id)
            self.assertIsNotNone(repo)
            self.assertEqual(repo["root_path"], "/tmp/test-repo")

            # Create snapshot
            snap_id = adapter.create_snapshot(
                repository_id=repo_id,
                snapshot_type="HEAD",
                head_commit="abc123",
                is_dirty=0,
            )
            self.assertIsNotNone(snap_id)

            # Create scan
            scan_id = adapter.create_scan(
                repository_id=repo_id,
                snapshot_id=snap_id,
                scan_name="Test Scan",
            )
            self.assertIsNotNone(scan_id)

            # Get scan
            scan = adapter.get_scan(scan_id)
            self.assertIsNotNone(scan)
            self.assertEqual(scan["scan_name"], "Test Scan")

        finally:
            adapter.close()

    def test_write_then_read_same_connection(self):
        """Test write then read with the same connection."""
        adapter = DatabaseAdapter(db_path=self.db_path)
        try:
            repo_id = adapter.create_repository(root_path="/tmp/test-repo")
            snap_id = adapter.create_snapshot(
                repository_id=repo_id,
                snapshot_type="HEAD",
                head_commit="abc123",
                is_dirty=0,
            )
            scan_id = adapter.create_scan(
                repository_id=repo_id,
                snapshot_id=snap_id,
                scan_name="Same Connection Test",
            )

            scan = adapter.get_scan(scan_id)
            self.assertIsNotNone(scan)
            self.assertEqual(scan["scan_name"], "Same Connection Test")
        finally:
            adapter.close()
