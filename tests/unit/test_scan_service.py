"""Unit tests for app.services.scan_service.ScanService."""

import unittest
from unittest.mock import MagicMock, patch
from app.services.result import ScanResult

# ScanService imports FOSSCHERUBScanner which needs tree_sitter.
# Skip if tree_sitter is not available.
try:
    from scanner.foss_scanner import FOSSCHERUBScanner
    from app.services.scan_service import ScanService
    SCAN_SERVICE_AVAILABLE = True
except ImportError:
    FOSSCHERUBScanner = None
    ScanService = None
    SCAN_SERVICE_AVAILABLE = False


@unittest.skipUnless(SCAN_SERVICE_AVAILABLE, "ScanService requires scanner dependencies")
class TestScanService(unittest.TestCase):
    """Unit tests for ScanService."""

    def setUp(self):
        self.service = ScanService(model_path="/tmp/test-model")

    def test_initialization(self):
        self.assertEqual(self.service.model_path, "/tmp/test-model")
        self.assertIsNone(self.service._scanner)

    def test_lazy_scanner_creation(self):
        """Test that scanner is lazily loaded."""
        self.assertIsNone(self.service._scanner)
        scanner = self.service.scanner
        self.assertIsNotNone(scanner)
        self.assertIs(self.service._scanner, scanner)

    def test_scan_path(self):
        """Test scan_path runs scanner and returns ScanResult."""
        mock_scanner = MagicMock()
        mock_df = MagicMock()
        mock_df.empty = False
        mock_df.__iter__ = MagicMock(return_value=iter([]))
        mock_df.__len__ = MagicMock(return_value=0)
        mock_df.to_dict.return_value = [
            {
                "id": "find-1",
                "source": "semgrep",
                "cwe_id": "CWE-89",
                "severity": "HIGH",
                "file_path": "app.py",
                "line_number": 42,
                "code_snippet": "cursor.execute(query)",
                "taint_flow": "user_input -> cursor.execute",
                "primary_language": "python",
                "retrieval_state": "NOT_RETRIEVED",
                "retrieval_score": None,
                "evidence_ids": [],
                "llm_conclusion": None,
                "verification_status": "unverified",
            }
        ]
        mock_scanner.scan_path.return_value = mock_df

        self.service._scanner = mock_scanner

        result = self.service.scan_path(
            repository_id="repo-1",
            repository_path="/tmp/test-repo",
        )

        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.repository_id, "repo-1")
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].cwe_id, "CWE-89")
        self.assertEqual(result.findings[0].file_path, "app.py")

        # Verify scanner was called with correct path
        mock_scanner.scan_path.assert_called_once_with("/tmp/test-repo")

    def test_scan_path_empty(self):
        """Test scan_path with no findings."""
        mock_scanner = MagicMock()
        mock_df = MagicMock()
        mock_df.empty = True
        mock_scanner.scan_path.return_value = mock_df

        self.service._scanner = mock_scanner

        result = self.service.scan_path(
            repository_id="repo-1",
            repository_path="/tmp/test-repo",
        )

        self.assertEqual(result.findings, [])
        self.assertEqual(result.stats["total"], 0)


if __name__ == "__main__":
    unittest.main()
