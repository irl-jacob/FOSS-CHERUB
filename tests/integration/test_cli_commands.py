"""Integration tests for CLI commands using Typer's CliRunner."""

import json
import unittest
from unittest.mock import MagicMock, patch

try:
    from click.testing import CliRunner
    from app.cli.main import app
    CLI_AVAILABLE = True
except ImportError:
    CliRunner = None
    app = None
    CLI_AVAILABLE = False


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIReview(unittest.TestCase):
    """Integration tests for the review CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_review_diff_help(self):
        """Test review diff command help."""
        result = self.runner.invoke(app, ["review", "--help"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Review changed code", result.output)

    def test_review_diff_no_args(self):
        """Test review diff command with no arguments."""
        result = self.runner.invoke(app, ["review", "diff"])
        # Should fail because repo_path is required
        self.assertNotEqual(result.exit_code, 0)

    @patch("app.cli.commands.review._build_review_service")
    def test_review_diff_with_mock(self, mock_build_service):
        """Test review diff command with mocked service."""
        mock_service = MagicMock()
        mock_build_service.return_value = mock_service

        mock_result = {
            "review_id": "rev-1",
            "repository_id": "repo-1",
            "workflow": "diff",
            "query_terms": ["sql"],
            "retrieval_state": "CORRECT",
            "retrieval_score": 0.85,
            "correction_rounds": 1,
            "context": [],
            "llm_review": {
                "verdict": "vulnerable",
                "confidence": 0.9,
                "reasoning": "SQL injection",
                "evidence_citations": ["app.py:10-20"],
                "is_supported_by_evidence": True,
            },
            "evidence_citations": ["app.py:10-20"],
            "evaluation": {"state": "CORRECT"},
            "created_at": "2026-12-07T10:00:00",
        }
        mock_service.review_diff_by_path.return_value = mock_result

        result = self.runner.invoke(
            app,
            [
                "review",
                "diff",
                "/tmp/test-repo",
                "--diff-text",
                "+ cursor.execute(query)",
            ],
        )

        self.assertEqual(result.exit_code, 0)
        # When piped (not a TTY in test), should output JSON
        output = json.loads(result.output)
        self.assertEqual(output["review_id"], "rev-1")
        self.assertEqual(output["workflow"], "diff")


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIScan(unittest.TestCase):
    """Integration tests for the scan CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_scan_help(self):
        """Test scan command help."""
        result = self.runner.invoke(app, ["scan", "--help"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Scan a repository", result.output)

    def test_scan_no_args(self):
        """Test scan command with no arguments."""
        result = self.runner.invoke(app, ["scan"])
        self.assertNotEqual(result.exit_code, 0)


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIIndex(unittest.TestCase):
    """Integration tests for the index CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_index_help(self):
        """Test index command help."""
        result = self.runner.invoke(app, ["index", "--help"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Index a repository", result.output)

    def test_index_no_args(self):
        """Test index command with no arguments."""
        result = self.runner.invoke(app, ["index"])
        self.assertNotEqual(result.exit_code, 0)


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIConfig(unittest.TestCase):
    """Integration tests for the config CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_config_show(self):
        """Test config show command."""
        result = self.runner.invoke(app, ["config", "show"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Configuration", result.output)

    def test_config_set(self):
        """Test config set command."""
        result = self.runner.invoke(app, ["config", "set", "LOG_LEVEL", "DEBUG"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("LOG_LEVEL=DEBUG", result.output)


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIModels(unittest.TestCase):
    """Integration tests for the models CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_models_list(self):
        """Test models list command."""
        result = self.runner.invoke(app, ["models", "list"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Model Providers", result.output)

    def test_models_status(self):
        """Test models status command."""
        result = self.runner.invoke(app, ["models", "status"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Model Configuration", result.output)


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLICalibrate(unittest.TestCase):
    """Integration tests for the calibrate CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_calibrate_help(self):
        """Test calibrate command help."""
        result = self.runner.invoke(app, ["calibrate", "--help"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Calibrate evaluator thresholds", result.output)
