"""Integration tests for CLI commands using Typer's CliRunner."""

import json
import unittest
from unittest.mock import MagicMock, patch

try:
    from typer.testing import CliRunner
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
        self.assertIn("Review code", result.output)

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
        from app.services.result import ReviewResult, LLMReviewResult
        mock_result["llm_review"] = LLMReviewResult(**mock_result["llm_review"])
        mock_service.review_diff_by_path.return_value = ReviewResult(**mock_result)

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
        self.assertIn("Run vulnerability scanner", result.output)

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
        self.assertIn("chat_provider", result.output)

    def test_config_set(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"FOSS_CHERUB_SETTINGS_PATH": directory + "/settings.json"}):
                result = self.runner.invoke(app, ["config", "set", "chat_model", "test-model"])
                self.assertEqual(result.exit_code, 0)
                with open(directory + "/settings.json") as stream:
                    self.assertEqual(json.load(stream)["chat_model"], "test-model")


@unittest.skipUnless(CLI_AVAILABLE, "CLI requires typer/click")
class TestCLIModels(unittest.TestCase):
    """Integration tests for the models CLI command."""

    def setUp(self):
        self.runner = CliRunner()

    def test_models_list(self):
        """Test models list command."""
        result = self.runner.invoke(app, ["models", "list"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("providers", result.output)

    def test_models_status(self):
        """Test models status command."""
        result = self.runner.invoke(app, ["models", "status"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("chat_provider", result.output)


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


class TestCLIRegressions(unittest.TestCase):
    def test_unauthorized_root_diagnostics_only_use_stderr(self):
        import importlib
        runner = CliRunner()
        cases = [
            (["calibrate", "calibrate", "."]),
            (["index", "index", "."]),
            (["history", "list", "."]),
            (["scan", "scan", "."]),
            (["review", "diff", ".", "--diff-text", "+x"]),
        ]
        for args in cases:
            with self.subTest(command=args), patch("crag.security.is_authorized_root", return_value=False):
                result = runner.invoke(app, args)
                self.assertEqual(result.exit_code, 1, result.output)
                self.assertEqual(result.stdout, "")
                self.assertIn("Repository path not authorized", result.stderr)
                self.assertIn("Authorized roots:", result.stderr)

    def test_tty_export_is_plain_json_with_non_native_values(self):
        from datetime import datetime
        from pathlib import Path
        payload = {"text": "[red]literal[/red] " + "x" * 200, "path": Path("review.json"), "created": datetime(2026, 12, 8)}
        with patch("app.cli.commands.export.ReviewService") as reviews, \
             patch("app.cli.commands.export.CRAGDatabase"), \
             patch("app.cli.commands.export.to_json", return_value=payload):
            reviews.return_value.get_review.return_value = object()
            result = CliRunner().invoke(app, ["export", "export", "review-id"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout), json.loads(json.dumps(payload, default=str)))

    def test_config_set_does_not_save_environment_overrides(self):
        import tempfile, os
        from pathlib import Path
        from app.services.config_service import ConfigService
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            with patch.dict(os.environ, {"FOSS_CHERUB_SETTINGS_PATH": str(path)}):
                service = ConfigService()
                saved = service.load_saved()
                saved["chat_model"] = "saved-model"
                service.save(saved)
                with patch.dict(os.environ, {"FOSS_CHERUB_CHAT_MODEL": "runtime-model"}):
                    result = CliRunner().invoke(app, ["config", "set", "embedding_model", "new-embedding"])
                    self.assertEqual(result.exit_code, 0, result.output)
                    self.assertEqual(service.load()["chat_model"], "runtime-model")
                self.assertEqual(service.load_saved()["chat_model"], "saved-model")
                self.assertEqual(service.load_saved()["embedding_model"], "new-embedding")

    def test_models_switch_persists_choice(self):
        import tempfile, os
        from pathlib import Path
        from app.services.config_service import ConfigService
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            with patch.dict(os.environ, {"FOSS_CHERUB_SETTINGS_PATH": str(path)}):
                result = CliRunner().invoke(app, ["models", "switch", "ollama", "--model", "qwen-test"])
                self.assertEqual(result.exit_code, 0, result.output)
                saved = ConfigService(path).load_saved()
                self.assertEqual(saved["chat_provider"], "ollama")
                self.assertEqual(saved["chat_model"], "qwen-test")


class TestBetaInferenceOptIn(unittest.TestCase):
    def test_diff_defaults_off_and_llm_flag_opts_in(self):
        from app.services.result import ReviewResult
        for flags, enabled in (([], False), (["--no-llm"], False), (["--llm"], True)):
            with self.subTest(flags=flags), patch("app.cli.commands.review._build_review_service") as build:
                service = build.return_value
                service.review_diff_by_path.return_value = ReviewResult()
                response = CliRunner().invoke(app, ["review", "diff", ".", "--diff-text", "+x", *flags])
                self.assertEqual(response.exit_code, 0, response.output)
                self.assertEqual(service.review_diff_by_path.call_args.kwargs["enable_inference"], enabled)
