"""Unit tests for app.services.index_service.IndexService."""

import unittest
from unittest.mock import MagicMock, patch

try:
    from app.services.index_service import IndexService
    from app.services.result import IndexResult
    from crag.db import CRAGDatabase
    INDEX_SERVICE_AVAILABLE = True
except ImportError:
    IndexService = None
    CRAGDatabase = None
    IndexResult = None
    INDEX_SERVICE_AVAILABLE = False


@unittest.skipUnless(INDEX_SERVICE_AVAILABLE, "IndexService requires crag dependencies")
class TestIndexService(unittest.TestCase):
    """Unit tests for IndexService."""

    def setUp(self):
        self.db = MagicMock(spec=CRAGDatabase)
        self.service = IndexService(db=self.db)

    @patch("app.services.index_service.IndexingCoordinator")
    def test_index_repository(self, mock_coordinator_class):
        """Test index_repository calls coordinator and returns IndexResult."""
        mock_coordinator = MagicMock()
        mock_coordinator.index_repository.return_value = {
            "repository_id": "repo-1",
            "snapshot_id": "snap-1",
            "snapshot_type": "HEAD",
            "files_total": 10,
            "files_indexed": 8,
            "files_skipped": 2,
            "files_deleted": 0,
            "units_created": 50,
            "symbols_created": 20,
            "imports_created": 10,
            "calls_created": 5,
            "fts_rows": 50,
        }
        mock_coordinator_class.return_value = mock_coordinator

        result = self.service.index_repository(
            repo_path="/tmp/test-repo",
            snapshot_type="HEAD",
            force_full=False,
        )

        self.assertIsInstance(result, IndexResult)
        self.assertEqual(result.repository_id, "repo-1")
        self.assertEqual(result.snapshot_id, "snap-1")
        self.assertEqual(result.files_total, 10)
        self.assertEqual(result.files_indexed, 8)
        self.assertEqual(result.files_skipped, 2)
        self.assertEqual(result.units_created, 50)

        # Verify coordinator was created with correct args
        mock_coordinator_class.assert_called_once_with(
            db=self.db,
            repo_path="/tmp/test-repo",
        )
        mock_coordinator.index_repository.assert_called_once_with(
            snapshot_type="HEAD",
            force_full=False,
        )

    @patch("app.services.index_service.IndexingCoordinator")
    def test_index_repository_force_full(self, mock_coordinator_class):
        """Test index_repository with force_full=True."""
        mock_coordinator = MagicMock()
        mock_coordinator.index_repository.return_value = {
            "repository_id": "repo-1",
            "snapshot_id": "snap-2",
            "snapshot_type": "WORKING_TREE",
            "files_total": 10,
            "files_indexed": 10,
            "files_skipped": 0,
            "files_deleted": 0,
            "units_created": 50,
            "symbols_created": 20,
            "imports_created": 10,
            "calls_created": 5,
            "fts_rows": 50,
        }
        mock_coordinator_class.return_value = mock_coordinator

        result = self.service.index_repository(
            repo_path="/tmp/test-repo",
            snapshot_type="WORKING_TREE",
            force_full=True,
        )

        self.assertEqual(result.snapshot_type, "WORKING_TREE")
        self.assertEqual(result.files_indexed, 10)
        mock_coordinator.index_repository.assert_called_once_with(
            snapshot_type="WORKING_TREE",
            force_full=True,
        )
