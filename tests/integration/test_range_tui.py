"""Smoke & state-transition tests for the FOSS-CHERUB v1.0.0 4-view commit-range TUI."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from textual.widgets import ContentSwitcher, DataTable, Label, OptionList, Static

from app.tui.range_app import RangeReviewApp
from app.tui.range_widgets import ConfirmOverwriteModal, FindingDetailModal, LogsModal, RangeSettingsModal


class TestRangeReviewTUI(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "fixture"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
        (self.repo / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")

        (self.repo / "app.py").write_text(
            "def greet():\n    return 'hi'\n\n"
            "def danger(expr):\n    return eval(expr)\n",
            encoding="utf-8",
        )
        (self.repo / "clean.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "head")
        self.head = self.git("rev-parse", "HEAD")

        self.env_patch = patch.dict(
            os.environ,
            {
                "FOSS_CHERUB_AUTHORIZED_ROOTS": str(self.repo),
                "FOSS_CHERUB_DB_PATH": str(Path(self.temp.name) / "workspace.db"),
                "FOSS_CHERUB_SETTINGS_PATH": str(Path(self.temp.name) / "settings.json"),
                "OPENAI_API_KEY": "",
                "FOSS_CHERUB_OPENAI_API_KEY": "",
                "GEMINI_API_KEY": "",
                "ANTHROPIC_API_KEY": "",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.temp.cleanup()

    def git(self, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    async def test_fallback_mode_routes_to_view4_and_cycles_all_views(self) -> None:
        app = RangeReviewApp(repo_path=str(self.repo), base=self.base, head=self.head, enable_inference=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            # Inference disabled cleanly routes to View 4 (fallback) with amber banner
            self.assertEqual(app.active_view, "fallback")
            self.assertTrue(app.query_one("#rr-fallback-banner", Static).display)
            self.assertIn("FALLBACK", str(app.query_one("#rr-mode-pill", Static).render()))
            self.assertIn("WARN: LLM Inference Disabled", str(app.query_one("#rr-fallback-banner", Static).render()))
            self.assertIn("native-multilang", str(app.query_one("#fb-scanner-list", Static).render()))
            self.assertIn("llm-reviewer", str(app.query_one("#fb-scanner-list", Static).render()))
            wf_visual = app.query_one("#fb-workflow-view", Static).render()
            wf_code = getattr(getattr(wf_visual, "_renderable", None), "code", str(wf_visual))
            self.assertIn("FOSS-CHERUB PR review", wf_code)

            # Logs modal opens with [v] and closes with Escape
            await pilot.press("v")
            await pilot.pause()
            self.assertIsInstance(app.screen, LogsModal)
            await pilot.press("escape")
            await pilot.pause()

            # Write workflow file [w], then overwrite prompts ConfirmOverwriteModal
            wf_path = self.repo / ".github" / "workflows" / "foss-cherub.yml"
            await pilot.press("w")
            await pilot.pause()
            self.assertTrue(wf_path.exists())
            await pilot.press("w")
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmOverwriteModal)
            await pilot.press("n")
            await pilot.pause()

            # Tab -> View 1 (3-pane PR Review)
            await pilot.press("tab")
            await pilot.pause()
            self.assertEqual(app.query_one("#rr-views", ContentSwitcher).current, "view-review")
            self.assertEqual(app.query_one("#pr-files-list", OptionList).option_count, 2)
            self.assertIn("CWE-95", str(app.query_one("#pr-finding-title", Label).render()))
            self.assertIn("eval(", str(app.query_one("#pr-diff-view", Static).render()))

            # Toggle diff [d] hides bottom-right finding pane
            await pilot.press("d")
            await pilot.pause()
            self.assertFalse(app.query_one("#pr-finding-pane").display)
            await pilot.press("d")
            await pilot.pause()
            self.assertTrue(app.query_one("#pr-finding-pane").display)

            # Filter [f] narrows files to CRITICAL/HIGH
            await pilot.press("f")
            await pilot.pause()
            self.assertEqual(len(app.visible_files), 1)
            self.assertEqual(app.visible_files[0], "app.py")

            # Export SARIF [e], then verify overwrite confirmation
            sarif_path = self.repo / "foss-cherub.sarif"
            await pilot.press("e")
            await pilot.pause()
            self.assertTrue(sarif_path.exists())
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertTrue(sarif_doc["runs"][0]["results"])
            await pilot.press("e")
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmOverwriteModal)
            await pilot.press("escape")
            await pilot.pause()

            # Enter -> View 3 FindingDetailModal, Escape closes
            await pilot.press("enter")
            await pilot.pause()
            self.assertIsInstance(app.screen, FindingDetailModal)
            self.assertIn("CWE-95", str(app.screen.query_one("#fd-chips", Static).render()))
            await pilot.press("escape")
            await pilot.pause()

            # Tab -> View 2 Dashboard Summary
            await pilot.press("tab")
            await pilot.pause()
            self.assertEqual(app.query_one("#rr-views", ContentSwitcher).current, "view-dashboard")
            self.assertEqual(app.query_one("#dash-table", DataTable).row_count, 1)
            self.assertIn("Files Scanned: 2", str(app.query_one("#dash-metrics-bar", Static).render()))
            self.assertIn("CWE-95", str(app.query_one("#dash-preview-text", Static).render()))

            # Settings modal [s]
            await pilot.press("s")
            await pilot.pause()
            self.assertIsInstance(app.screen, RangeSettingsModal)
            await pilot.press("escape")
            await pilot.pause()

    async def test_inference_active_mode_opens_3pane_review_without_banner(self) -> None:
        mock_model = type("MockModel", (), {})()
        mock_model.complete = AsyncMock(
            return_value=json.dumps([
                {
                    "category": "security",
                    "severity": "medium",
                    "line": 5,
                    "evidence": "Dynamic expression evaluation accepts unvalidated input.",
                }
            ])
        )
        with patch("app.services.range_review.configured_model", return_value=mock_model):
            app = RangeReviewApp(repo_path=str(self.repo), base=self.base, head=self.head, enable_inference=True)
            async with app.run_test(size=(120, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertEqual(app.active_view, "review")
                self.assertFalse(app.query_one("#rr-fallback-banner", Static).display)
                self.assertIn("LLM", str(app.query_one("#rr-mode-pill", Static).render()))
                self.assertTrue(any(vm.source_tag == "LLM" for vm in app.bundle.findings))
                self.assertTrue(any(vm.source_tag == "Static" for vm in app.bundle.findings))

    async def test_missing_api_key_routes_gracefully_to_fallback_view(self) -> None:
        cfg_file = Path(self.temp.name) / "settings.json"
        cfg_file.write_text(
            json.dumps({
                "chat_provider": "anthropic",
                "external_provider_enabled": True,
                "onboarding_completed": True,
            }),
            encoding="utf-8",
        )
        app = RangeReviewApp(repo_path=str(self.repo), base=self.base, head=self.head, enable_inference=True)
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(app.active_view, "fallback")
            self.assertTrue(app.bundle.fallback_active)
            self.assertTrue(app.query_one("#rr-fallback-banner", Static).display)
            self.assertIn("configuration", app.bundle.result.coverage.inference_errors)


if __name__ == "__main__":
    unittest.main()
