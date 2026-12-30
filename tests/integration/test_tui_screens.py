"""Terminal workspace behavior, real SQLite persistence, and layout checks."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from textual.widgets import ContentSwitcher, DataTable, Input, Select, TextArea
from app.tui.app import FossCherubApp
from app.services.result import CodeUnitResult, LLMReviewResult, ReviewResult
from app.services.review_service import ReviewService
from crag.db import CRAGDatabase


class TestTUIApp(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {
            "FOSS_CHERUB_DB_PATH": self.temp.name + "/workspace.db",
            "FOSS_CHERUB_SETTINGS_PATH": self.temp.name + "/settings.json",
            "FOSS_CHERUB_SKIP_ONBOARDING": "1",
        })
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    async def test_navigation_and_command_palette(self):
        app = FossCherubApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            for name in ("findings", "history", "intelligence", "settings", "review"):
                app.show_page(name)
                await pilot.pause()
                self.assertEqual(app.query_one("#pages", ContentSwitcher).current, name)
                self.assertEqual(len(app.screen_stack), 1)
            await pilot.press("ctrl+k")
            await pilot.pause()
            self.assertEqual(app.screen.id, "--command-palette")

    async def test_layout_sizes_and_evidence_toggle(self):
        app = FossCherubApp()
        async with app.run_test(size=(160, 48)) as pilot:
            for width, height in ((160, 48), (120, 36), (80, 24)):
                await pilot.resize_terminal(width, height)
                await pilot.pause()
                self.assertEqual(app.query_one("#navigation").display, width >= 120)
                self.assertEqual(app.query_one("#inspector").display, width >= 90)
                self.assertLessEqual(app.query_one("#primary").region.right, width)
                directory = os.getenv("FOSS_CHERUB_SCREENSHOT_DIR")
                if directory:
                    Path(directory).mkdir(parents=True, exist_ok=True)
                    app.save_screenshot(f"workspace-{width}x{height}.svg", path=directory)
            app.action_evidence()
            self.assertTrue(app.query_one("#inspector").display)
            self.assertFalse(app.query_one("#primary").display)
            app.show_page("review")
            self.assertTrue(app.query_one("#primary").display)

    async def test_persisted_review_and_finding_selection(self):
        repo = Path(self.temp.name)
        (repo / "README.md").write_text("# FOSS-CHERUB fixture\n")
        os.environ["FOSS_CHERUB_AUTHORIZED_ROOTS"] = str(repo)
        db = CRAGDatabase()
        rid = db.get_or_create_repository(str(repo))
        snapshot_id = db.create_snapshot(rid, "HEAD")
        db.commit()
        result = ReviewResult(repository_id=rid, repository_path=str(repo), workflow="diff",
            context=[CodeUnitResult(repository_id=rid, snapshot_id=snapshot_id, path="README.md", start_line=1, end_line=3, content="saved source")],
            llm_review=LLMReviewResult(reasoning="A grounded explanation", conclusion="Check this"),
            evaluation={"state": "CORRECT"})
        ReviewService(db, None).persist_review(result)
        scan = db.create_scan(rid)
        db.insert_finding(scan, rid, "semgrep", "README.md", 1, severity="HIGH", cwe_id="CWE-89")
        db.conn.commit()
        db.close()
        app = FossCherubApp(repo_path=str(repo))
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual(app.query_one("#history-table", DataTable).row_count, 1)
            self.assertEqual(app.query_one("#findings-table", DataTable).row_count, 1)
            app.query_one("#severity", Select).value = "LOW"
            await pilot.pause()
            self.assertEqual(app.query_one("#findings-table", DataTable).row_count, 0)
            app.display_review(app.data["reviews"][0])
            await pilot.pause()
            self.assertEqual(app.query_one("#source", TextArea).text, "saved source")
            self.assertEqual(app.selected.llm_review.reasoning, "A grounded explanation")

    async def test_slow_task_navigation_and_cancel(self):
        from app.services.workspace import TaskCancelled
        import time
        def delayed(task, payload, emit):
            emit("Scanning fixture")
            while not task.cancel.wait(.01):
                pass
            task.status = "cancelled"
            raise TaskCancelled("Cancelled")
        app = FossCherubApp()
        with patch.object(app.workspace, "run", side_effect=delayed):
            async with app.run_test(size=(120, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                app.start_task()
                app.show_page("history")
                await pilot.pause()
                self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "history")
                self.assertIsNotNone(app.active_task)
                app.action_cancel_task()
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertIsNone(app.active_task)
                self.assertFalse(app.query_one("#run").disabled)

    async def test_plain_language_preserves_instructions(self):
        app = FossCherubApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            composer = app.query_one("#command-input", Input)
            composer.value = "Check authentication changes"
            composer.focus()
            await pilot.press("enter")
            await pilot.pause()
            self.assertEqual(app.query_one("#instructions", Input).value, "Check authentication changes")

    async def test_commands_share_palette_sidebar_and_slash_actions(self):
        from app.tui.commands import COMMANDS, SLASH_COMMANDS
        from textual.widgets import Button
        app = FossCherubApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            palette = {command.title for command in app.get_system_commands(app.screen)}
            for command in COMMANDS:
                self.assertIn(command.title, palette)
                self.assertIn("/" + command.key, SLASH_COMMANDS)
                if command.sidebar:
                    button_id = "nav-" + command.key if command.page else command.key
                    self.assertEqual(str(app.query_one("#" + button_id, Button).label), command.title)
            composer = app.query_one("#command-input", Input)
            self.assertEqual(await composer.suggester.get_suggestion("/conf"), "/config")
            composer.value = "/config"
            composer.focus()
            await pilot.press("enter")
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "settings")
            with patch.object(app, "start_task") as start:
                for workflow in ("scan", "index"):
                    composer.value = "/" + workflow
                    composer.focus()
                    await pilot.press("enter")
                    await pilot.pause()
                    self.assertEqual(app.query_one("#workflow", Select).value, workflow)
                self.assertEqual(start.call_count, 2)

    async def test_workflow_controls_and_saved_settings_under_override(self):
        from textual.widgets import Button
        from crag.provider_config import ConfigService
        config = ConfigService()
        saved = config.load_saved()
        saved["chat_model"] = "saved-model"
        config.save(saved)
        with patch.dict(os.environ, {"FOSS_CHERUB_CHAT_MODEL": "runtime-model"}):
            app = FossCherubApp()
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause()
                for workflow in ("finding", "scan", "index", "diff"):
                    app.query_one("#workflow", Select).value = workflow
                    await pilot.pause()
                    self.assertEqual(app.query_one("#staged").display, workflow == "diff")
                    self.assertEqual(app.query_one("#instructions").display, workflow in ("diff", "finding"))
                self.assertEqual(app.query_one("#chat-model", Input).value, "saved-model")
                app.query_one("#embedding-model", Input).value = "new-embedding"
                app.on_button_pressed(Button.Pressed(app.query_one("#save", Button)))
                self.assertEqual(config.load_saved()["chat_model"], "saved-model")
                self.assertEqual(config.load_saved()["embedding_model"], "new-embedding")
                self.assertEqual(config.load()["chat_model"], "runtime-model")
                with patch.object(app, "test_provider") as probe:
                    app.on_button_pressed(Button.Pressed(app.query_one("#test-provider", Button)))
                    self.assertEqual(probe.call_args.args[0]["chat_model"], "runtime-model")

    async def test_correction_preview_and_explicit_apply(self):
        from textual.widgets import Button, Markdown
        path = Path(self.temp.name) / "sample.py"
        path.write_text("value = unsafe()\n")
        with patch.dict(os.environ, {"FOSS_CHERUB_AUTHORIZED_ROOTS": self.temp.name}):
            app = FossCherubApp(repo_path=self.temp.name)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            app.selected = {"file_path": "sample.py", "line_number": 1,
                            "code_snippet": "unsafe()", "cwe_id": "CWE-20"}
            app.query_one("#replacement", TextArea).load_text("safe()")
            app.preview_correction()
            await pilot.pause()
            self.assertEqual(path.read_text(), "value = unsafe()\n")
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "correction")
            self.assertFalse(app.query_one("#apply-correction", Button).disabled)
            app.apply_correction()
            self.assertEqual(path.read_text(), "value = safe()\n")
            self.assertTrue(app.query_one("#apply-correction", Button).disabled)

    async def test_range_command_uses_range_review_engine(self):
        from textual.widgets import Markdown
        from app.services.range_review import (
            RangeCoverage,
            RangeFinding,
            RangeReviewResult,
            markdown_report,
        )

        expected = RangeReviewResult(
            base_sha="a" * 40,
            head_sha="b" * 40,
            comparison_sha="a" * 40,
            summary="1 changed files, 1 Python files scanned, 0 skipped. 1 findings on changed lines.",
            coverage=RangeCoverage(scanned=["app.py"], inference_enabled=False),
            findings=[
                RangeFinding(
                    category="security",
                    severity="high",
                    path="app.py",
                    line=4,
                    evidence="Dynamic code execution through eval()",
                    origin="scanner",
                    rule="CWE-95",
                )
            ],
            changes=[{"path": "app.py", "status": "M", "previous_path": None}],
        )
        app = FossCherubApp()
        with patch("app.services.range_review.review_range", return_value=expected) as run_range, \
             patch.object(app, "notify") as notify:
            async with app.run_test(size=(120, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                composer = app.query_one("#command-input", Input)
                composer.value = "/range onlyone"
                composer.focus()
                await pilot.press("enter")
                await pilot.pause()
                self.assertIsNone(app.active_task)
                run_range.assert_not_called()
                notify.assert_any_call("Use /range BASE HEAD [--llm|--no-llm] while the workspace is idle")

                composer.value = "/range base123 head456 --no-llm"
                composer.focus()
                await pilot.press("enter")
                await app.workers.wait_for_complete()
                await pilot.pause()
                run_range.assert_called_once()
                call = run_range.call_args
                self.assertEqual(call.args, (app.workspace.repo_path, "base123", "head456"))
                self.assertFalse(call.kwargs["enable_inference"])
                self.assertTrue(callable(call.kwargs["checkpoint"]))
                self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "review")
                self.assertEqual(
                    app.query_one("#result", Markdown).source,
                    markdown_report(expected),
                )
                self.assertIsNone(app.active_task)
                run_range.reset_mock()
                composer.value = "/range base123 head456 --llm"
                composer.focus()
                await pilot.press("enter")
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertTrue(run_range.call_args.kwargs["enable_inference"])

    async def test_real_index_offline_reviews_reopen_export_and_range_cancel(self):
        import subprocess
        from textual.widgets import Markdown, Static
        from app.services.workspace import Task
        from crag.git_reader import read_blob
        repo = Path(self.temp.name) / "repo"
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args]).decode().strip()
        git("init", "-q")
        git("config", "user.name", "Fixture")
        git("config", "user.email", "fixture@example.invalid")
        (repo / "old.py").write_text("def old():\n    return 1\n" + "# context\n" * 20)
        git("add", ".")
        git("commit", "-qm", "base")
        base = git("rev-parse", "HEAD")
        git("mv", "old.py", "new.py")
        with (repo / "new.py").open("a") as stream:
            stream.write("\ndef check(expression):\n    return eval(expression)\n")
        git("add", ".")
        git("commit", "-qm", "head")
        head = git("rev-parse", "HEAD")
        with patch.dict(os.environ, {"FOSS_CHERUB_AUTHORIZED_ROOTS": str(repo)}), \
             patch("crag.review.create_chat_model", side_effect=AssertionError("model forbidden")), \
             patch("requests.sessions.Session.request", side_effect=AssertionError("network forbidden")):
            app = FossCherubApp(repo_path=str(repo))
            async with app.run_test(size=(120, 36)) as pilot:
                await app.workers.wait_for_complete()
                app.execute_command("index")
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertEqual(app.data["files"], 1)
                for kind, payload in (("diff", {"diff": "+++ b/new.py\n+eval(x)"}),
                                      ("finding", {"finding": '{"file_path":"new.py","message":"eval"}'})):
                    app.execute_task(Task(kind), dict(payload, enable_inference=False))
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    self.assertIn("Inference disabled", app.selected.llm_review.reasoning)
                self.assertEqual(len(app.data["reviews"]), 2)
                export_path = Path(self.temp.name) / "review.json"
                app.query_one("#export-path", Input).value = str(export_path)
                app.export_review()
                import json
                self.assertEqual(json.loads(export_path.read_text())["review_id"], app.selected.review_id)
                composer = app.query_one("#command-input", Input)
                composer.value = f"/range {base} {head} --no-llm"
                composer.focus()
                await pilot.press("enter")
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertIn("1 findings on changed lines", app.query_one("#result", Markdown).source)
                def cancel_after_blob(*args, **kwargs):
                    app.active_task.cancel.set()
                    return read_blob(*args, **kwargs)
                with patch("app.services.range_review.read_blob", side_effect=cancel_after_blob):
                    composer.value = f"/range {base} {head} --no-llm"
                    composer.focus()
                    await pilot.press("enter")
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                self.assertIn("Cancelled", str(app.query_one("#task-status", Static).render()))
                self.assertIsNone(app.active_task)
            reopened = FossCherubApp(repo_path=str(repo))
            async with reopened.run_test(size=(120, 36)) as pilot:
                await reopened.workers.wait_for_complete()
                await pilot.pause()
                self.assertEqual(len(reopened.data["reviews"]), 2)
                reopened.display_review(reopened.data["reviews"][0])
                self.assertIn("Inference disabled", reopened.selected.llm_review.reasoning)


    async def test_ai_defaults_off_and_requires_explicit_switch(self):
        from textual.widgets import Switch
        app = FossCherubApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            self.assertFalse(app.query_one("#enable-inference", Switch).value)
            with patch.object(app, "execute_task") as execute:
                app.start_task()
                self.assertFalse(execute.call_args.args[1]["enable_inference"])
                app.active_task = None
                app.query_one("#enable-inference", Switch).value = True
                app.start_task()
                self.assertTrue(execute.call_args.args[1]["enable_inference"])
                app.active_task = None

    async def test_same_path_reviews_refresh_exact_saved_snapshot(self):
        app = FossCherubApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            for snapshot, content in (("first", "old saved source"), ("second", "new saved source")):
                result = ReviewResult(repository_id='fixture', workflow='diff',
                    context=[CodeUnitResult(repository_id='fixture', snapshot_id=snapshot,
                                            path='README.md', start_line=4, end_line=4, content=content)])
                app.display_review(result)
                await pilot.pause()
                self.assertEqual(app.query_one('#source', TextArea).text, content)
                self.assertIn(snapshot, str(app.query_one('#source-label').render()))

    async def test_nvim_modes_bufferline_vim_keys_and_colon_commands(self):
        from textual.widgets import Button, Static

        repo = Path(self.temp.name)
        os.environ["FOSS_CHERUB_AUTHORIZED_ROOTS"] = str(repo)
        db = CRAGDatabase()
        rid = db.get_or_create_repository(str(repo))
        scan = db.create_scan(rid)
        db.insert_finding(scan, rid, "native", "a.py", 1, severity="HIGH", cwe_id="CWE-89")
        db.insert_finding(scan, rid, "native", "b.py", 2, severity="MEDIUM", cwe_id="CWE-78")
        db.conn.commit()
        db.close()

        app = FossCherubApp(repo_path=str(repo), vim_mode=True)
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.show_page("review")
            await pilot.pause()
            self.assertEqual(app.vim_mode, "NORMAL")
            self.assertEqual(str(app.query_one("#mode-badge", Static).render()), "NORMAL")
            self.assertEqual(str(app.query_one("#lualine-buffer", Static).render()), "1:review.md")

            # 'i' enters INSERT mode; Escape returns to NORMAL mode
            await pilot.press("i")
            await pilot.pause()
            self.assertEqual(app.vim_mode, "INSERT")
            self.assertEqual(app.focused.id, "task-input")
            await pilot.press("escape")
            await pilot.pause()
            self.assertEqual(app.vim_mode, "NORMAL")

            # ':' enters COMMAND mode and executes :findings
            await pilot.press(":")
            await pilot.pause()
            self.assertEqual(app.vim_mode, "COMMAND")
            self.assertEqual(app.focused.id, "command-input")
            app.query_one("#command-input", Input).value = ":findings"
            await pilot.press("enter")
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "findings")
            self.assertEqual(str(app.query_one("#lualine-buffer", Static).render()), "2:findings.qf")
            self.assertEqual(app.vim_mode, "NORMAL")

            # j/k move DataTable row cursor in NORMAL mode
            table = app.query_one("#findings-table", DataTable)
            self.assertEqual(table.cursor_row, 0)
            await pilot.press("j")
            await pilot.pause()
            self.assertEqual(table.cursor_row, 1)
            await pilot.press("k")
            await pilot.pause()
            self.assertEqual(table.cursor_row, 0)

            # Bufferline tab click & H/L/number shortcuts
            app.on_button_pressed(Button.Pressed(app.query_one("#buf-history", Button)))
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "history")
            await pilot.press("L")
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "intelligence")
            await pilot.press("H")
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "history")
            await pilot.press("6")
            await pilot.pause()
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "settings")

            # '/' pre-fills command input with '/'
            await pilot.press("/")
            await pilot.pause()
            self.assertEqual(app.vim_mode, "COMMAND")
            self.assertEqual(app.query_one("#command-input", Input).value, "/")

    async def test_beginner_defaults_disable_vim_keys(self):
        from textual.widgets import ContentSwitcher, Static
        app = FossCherubApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertFalse(app.vim_mode_enabled)
            self.assertEqual(app.vim_mode, "READY")
            self.assertEqual(str(app.query_one("#mode-badge", Static).render()), "READY")
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "home")
            await pilot.press("2")
            await pilot.pause()
            # Without vim_mode enabled, single-key '2' must not hijack navigation.
            self.assertEqual(app.query_one("#pages", ContentSwitcher).current, "home")

    async def test_home_kpi_cards_and_plain_english_finding_card(self):
        from app.tui.widgets.kpi_card import KpiCard
        from textual.widgets import Collapsible, Label, Static

        repo = Path(self.temp.name)
        os.environ["FOSS_CHERUB_AUTHORIZED_ROOTS"] = str(repo)
        db = CRAGDatabase()
        rid = db.get_or_create_repository(str(repo))
        scan = db.create_scan(rid)
        fid = db.insert_finding(
            scan,
            rid,
            "native",
            "app.py",
            10,
            severity="CRITICAL",
            cwe_id="CWE-89",
            code_snippet="cursor.execute(f'SELECT * FROM u WHERE id={uid}')",
        )
        db.upsert_finding_ai_review(
            fid,
            ai_verdict="likely_vulnerable",
            one_line_summary="User input is pasted straight into a database query.",
            why_not_to_use="Attackers can sneak extra database commands into the input box.",
            suggested_fix_code="cursor.execute('SELECT * FROM u WHERE id=?', (uid,))",
            suggested_fix_steps=["Replace the f-string with a placeholder.", "Pass uid as a tuple."],
            why_fix_works="Placeholders keep user text separate from SQL commands.",
            evidence_lines=[{"path": "app.py", "start_line": 10, "end_line": 10, "role": "flagged_sink"}],
            plain_confidence="high_signal",
            missing_context=None,
            ai_model_id="gemini-2.5-flash",
        )
        db.conn.commit()
        db.close()

        app = FossCherubApp(repo_path=str(repo))
        async with app.run_test(size=(120, 36)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertIn("1", str(app.query_one("#kpi-critical", KpiCard).render()))
            self.assertIn("1", str(app.query_one("#kpi-verified", KpiCard).render()))
            self.assertIn("User input is pasted straight", str(app.query_one("#top-issues", Static).render()))
            app.show_page("findings")
            await pilot.pause()
            row = app.data["findings"][0]
            from app.tui.widgets.finding_card import FindingCard
            app.query_one("#finding-card", FindingCard).show_finding(
                row,
                cwe_info=app._advisory_offline.get_cwe_info("CWE-89", fetch_examples=False),
            )
            await pilot.pause()
            self.assertTrue(app.query_one("#fc-tech", Collapsible).collapsed)
            self.assertIn("likely risky", str(app.query_one("#fc-header", Label).render()))
            self.assertIn("SELECT * FROM u WHERE id=?", str(app.query_one("#fc-after", Static).render()))
            self.assertIn("not a library CVE", str(app.query_one("#fc-refs", Static).render()))

    async def test_onboarding_wizard_offline_skip_and_provider_steps(self):
        from app.tui.screens.onboarding import OnboardingModal
        from crag.provider_config import ConfigService
        from textual.widgets import Button, Checkbox

        with patch.dict(os.environ, {"FOSS_CHERUB_SKIP_ONBOARDING": ""}):
            app = FossCherubApp()
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause()
                await pilot.pause()
                self.assertIsInstance(app.screen, OnboardingModal)
                modal = app.screen
                # Advance to Step 2 (provider picker + cloud consent)
                modal.on_button_pressed(Button.Pressed(modal.query_one("#ob-next", Button)))
                await pilot.pause()
                self.assertEqual(modal.step, 2)
                self.assertTrue(modal.query_one("#ob-consent", Checkbox).display)
                # Skip to offline mode persists onboarding_completed=True and chat_provider="none"
                modal.on_button_pressed(Button.Pressed(modal.query_one("#ob-skip", Button)))
                await pilot.pause()
                saved = ConfigService().load_saved()
                self.assertTrue(saved["onboarding_completed"])
                self.assertEqual(saved["chat_provider"], "none")
                self.assertEqual(len(app.screen_stack), 1)
