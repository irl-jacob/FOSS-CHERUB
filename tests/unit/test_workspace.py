import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from app.services.config_service import ConfigService
from app.services.workspace import Workspace, Task, TaskCancelled
from app.services.review_service import ReviewService
from app.services.result import ReviewResult, LLMReviewResult, CodeUnitResult
from crag.db import CRAGDatabase


class TestWorkspace(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"FOSS_CHERUB_DB_PATH": self.temp.name + "/db",
            "FOSS_CHERUB_SETTINGS_PATH": self.temp.name + "/settings.json"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_review_round_trip_after_reconnect(self):
        db = CRAGDatabase()
        rid = db.get_or_create_repository(str(Path.cwd()))
        snapshot_id = db.create_snapshot(rid, "HEAD")
        db.commit()
        result = ReviewResult(repository_id=rid, repository_path=str(Path.cwd()), workflow="diff",
            context=[CodeUnitResult(repository_id=rid, snapshot_id=snapshot_id, path="a.py", content="print(1)", start_line=1)],
            llm_review=LLMReviewResult(reasoning="Reason", conclusion="Conclusion"), evaluation={"signals": [1]})
        review_id = ReviewService(db, None).persist_review(result)
        db.close()
        db = CRAGDatabase()
        saved = ReviewService(db, None).get_review(review_id)
        self.assertEqual(saved, result)
        db.close()

    def test_preferences_persistence_override_and_reset(self):
        config = ConfigService()
        values = config.load()
        values["chat_model"] = "saved-model"
        config.save(values)
        self.assertEqual(ConfigService().load()["chat_model"], "saved-model")
        with patch.dict(os.environ, {"FOSS_CHERUB_CHAT_MODEL": "env-model"}):
            self.assertEqual(config.load()["chat_model"], "env-model")
        config.reset()
        self.assertEqual(config.load()["chat_model"], "")
        with self.assertRaises(ValueError):
            config.save({"api_key": "must-not-save"})

    def test_cancelled_before_work(self):
        task = Task("scan")
        task.cancel.set()
        with self.assertRaises(TaskCancelled):
            Workspace().run(task, {})
        self.assertEqual(task.status, "cancelled")

    def test_scan_persists_real_findings(self):
        from app.services.result import ScanResult, FindingResult
        result = ScanResult(findings=[FindingResult(source="semgrep", file_path="a.py", line_number=2, severity="HIGH")])
        with patch("app.services.scan_service.ScanService.scan_path", return_value=result):
            saved = Workspace().run(Task("scan"), {})
        self.assertTrue(saved.scan_id)
        data = Workspace().read()
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["id"], saved.findings[0].id)

    def test_failed_review_is_recorded(self):
        with patch("crag.pipeline.CRAGPipeline", side_effect=RuntimeError("Provider unavailable")):
            with self.assertRaises(RuntimeError):
                Workspace().run(Task("diff"), {"diff": "+x"})
        db = CRAGDatabase()
        row = db.list_reviews()[0]
        self.assertEqual(row["status"], "failed")
        self.assertIn("Provider unavailable", row["llm_reasoning"])
        db.close()

    def test_source_cannot_escape_repository(self):
        with self.assertRaises(ValueError):
            Workspace().source("../../../../etc/passwd")

    def test_provider_probe_uses_selected_settings_and_timeout(self):
        from app.services.model_service import ModelService
        values = ConfigService().load()
        values.update(chat_model="selected", chat_base_url="http://localhost:11434")
        with patch("requests.post") as post:
            self.assertTrue(ModelService().test_connection("ollama", values))
            self.assertEqual(post.call_args.kwargs["timeout"], 10)
            self.assertEqual(post.call_args.kwargs["json"]["model"], "selected")
