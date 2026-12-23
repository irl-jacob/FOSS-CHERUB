"""Real Git/SQLite regressions for snapshot evidence and transaction ownership."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from app.services.result import ReviewResult
from app.services.review_service import ReviewService
from app.services.workspace import Task, Workspace
from crag.db import CRAGDatabase
from crag.indexing.coordinator import IndexingCoordinator
from crag.pipeline import CRAGPipeline
from crag.provider_config import ConfigService
from crag.security import authorize_repo_path


class ArchitectureRepairs(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.db_path = self.root / "db.sqlite"
        self.settings = self.root / "settings.json"
        env = patch.dict(os.environ, {
            "FOSS_CHERUB_AUTHORIZED_ROOTS": str(self.repo),
            "FOSS_CHERUB_DB_PATH": str(self.db_path),
            "FOSS_CHERUB_SETTINGS_PATH": str(self.settings),
        })
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Fixture")
        (self.repo / "a.py").write_text("def committed():\n    return 1\n")
        (self.repo / "notes.txt").write_text("committed notes\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.db = CRAGDatabase()
        self.addCleanup(lambda: self.db.close())

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args]).decode().strip()

    def files(self, snapshot_id):
        return {row["path"]: row["content"] for row in self.db.get_code_units_by_snapshot(snapshot_id)
                if row["unit_type"] == "file"}

    def test_workspace_index_survives_reconnect(self):
        result = Workspace(str(self.repo)).run(Task("index"), {})
        with CRAGDatabase() as reopened:
            self.assertEqual(len(reopened.get_indexed_file_paths(result.snapshot_id)), 2)

    def test_snapshot_sources_and_repeat_history(self):
        coordinator = IndexingCoordinator(self.db, str(self.repo))
        original = coordinator.index_repository()
        (self.repo / "a.py").write_text("def staged():\n    return 2\n")
        self.git("add", "a.py")
        (self.repo / "a.py").write_text("def unstaged():\n    return 3\n")
        staged = coordinator.index_repository("INDEX")
        working = coordinator.index_repository("WORKING_TREE")
        committed = coordinator.index_repository("HEAD")
        self.assertIn("committed", self.files(committed["snapshot_id"])["a.py"])
        self.assertIn("staged", self.files(staged["snapshot_id"])["a.py"])
        for result, kind in ((committed, "HEAD"), (staged, "INDEX"), (working, "WORKING_TREE")):
            self.assertEqual(self.db.get_snapshot(result["snapshot_id"])["snapshot_type"], kind)
        self.assertTrue(self.db.get_snapshot(working["snapshot_id"])["working_tree_sha"])
        self.assertIn("unstaged", self.files(working["snapshot_id"])["a.py"])
        self.assertEqual(self.files(original["snapshot_id"]), self.files(committed["snapshot_id"]))
        self.assertEqual(len(self.files(working["snapshot_id"])), 2)
        self.db.close()
        self.db = CRAGDatabase()
        self.assertEqual(len(self.files(original["snapshot_id"])), 2)

    def test_renamed_deleted_and_removed_files_preserve_history(self):
        coordinator = IndexingCoordinator(self.db, str(self.repo))
        first = coordinator.index_repository()
        self.git("mv", "a.py", "renamed.py")
        self.git("rm", "notes.txt")
        (self.repo / "renamed.py").unlink()
        head = coordinator.index_repository("HEAD")
        staged = coordinator.index_repository("INDEX")
        working = coordinator.index_repository("WORKING_TREE")
        self.assertEqual(set(self.files(head["snapshot_id"])), {"a.py", "notes.txt"})
        self.assertEqual(set(self.files(staged["snapshot_id"])), {"renamed.py"})
        self.assertEqual(self.files(working["snapshot_id"]), {})
        self.assertEqual(set(self.files(first["snapshot_id"])), {"a.py", "notes.txt"})

    def test_index_rollback_and_standalone_commit(self):
        coordinator = IndexingCoordinator(self.db, str(self.repo))
        original = coordinator._index_file
        def fail_second(*args, **kwargs):
            if args[2] == "notes.txt":
                raise RuntimeError("halfway")
            return original(*args, **kwargs)
        with patch.object(coordinator, "_index_file", side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError, "halfway"):
                coordinator.index_repository()
        self.assertIsNone(self.db.get_repository_by_path(str(self.repo)))
        result = coordinator.index_repository()
        with CRAGDatabase() as reopened:
            self.assertIsNotNone(reopened.get_snapshot(result["snapshot_id"]))

    def test_nested_transaction_rollback(self):
        with self.db.transaction():
            rid = self.db.create_repository("outer")
            with self.assertRaises(RuntimeError):
                with self.db.transaction():
                    self.db.create_repository("inner")
                    raise RuntimeError("rollback inner")
            self.assertIsNotNone(self.db.get_repository(rid))
            self.assertIsNone(self.db.get_repository_by_path("inner"))
        with CRAGDatabase() as reopened:
            self.assertIsNotNone(reopened.get_repository(rid))

    def test_index_participates_in_pending_work(self):
        self.db.create_repository("unrelated")
        result = IndexingCoordinator(self.db, str(self.repo)).index_repository()
        self.db.rollback()
        self.assertIsNone(self.db.get_snapshot(result["snapshot_id"]))
        self.assertIsNone(self.db.get_repository_by_path("unrelated"))

    def test_review_persistence_failure_and_outer_rollback(self):
        rid = self.db.create_repository(str(self.repo))
        self.db.commit()
        service = ReviewService(self.db, None)
        result = ReviewResult(repository_id=rid, repository_path=str(self.repo), workflow="diff")
        with patch.object(self.db, "update_review", side_effect=RuntimeError("write failed")):
            with self.assertRaises(RuntimeError):
                service.persist_review(result)
        self.assertEqual(self.db.list_reviews(), [])
        self.assertEqual(result.review_id, "")
        self.db.create_repository("unrelated")
        service.persist_review(result)
        self.db.rollback()
        self.assertEqual(self.db.list_reviews(), [])
        self.assertIsNone(self.db.get_repository_by_path("unrelated"))

    def test_explicit_roots_override_environment(self):
        self.assertEqual(authorize_repo_path(str(self.root), roots=[str(self.root)]), str(self.root))
        with self.assertRaises(ValueError):
            authorize_repo_path(str(self.repo / ".."), roots=[str(self.root)])

    def test_malformed_saved_configuration_has_value_error(self):
        for payload in ([], None, "settings", {"chat_base_url": 123}, {"chat_model": []},
                        {"chat_provider": {}}, {"embedding_model": False}):
            with self.subTest(payload=payload):
                self.settings.write_text(json.dumps(payload))
                with self.assertRaisesRegex(ValueError, "[Cc]onfiguration|[Ss]ettings|chat_|embedding_"):
                    ConfigService().load_saved()

    def test_disabled_inference_does_not_construct_models(self):
        self.settings.write_text('{"chat_provider": "invalid"}')
        with patch("crag.review.create_chat_model", side_effect=AssertionError("model forbidden")), \
             patch("requests.sessions.Session.request", side_effect=AssertionError("network forbidden")):
            for kind, payload in (("diff", {"diff": "+++ b/a.py\n+print(1)"}),
                                  ("finding", {"finding": '{"file_path":"a.py","message":"eval"}'})):
                result = Workspace(str(self.repo)).run(Task(kind), dict(payload, enable_inference=False))
                self.assertIn("Inference disabled", result.llm_review.reasoning)
                self.assertIsNotNone(ReviewService(self.db, None).get_review(result.review_id))

    def test_retrieval_budget_resets_and_bounds_every_call(self):
        retrievers = {str(i): MagicMock(source_path=str(i)) for i in range(4)}
        for retriever in retrievers.values():
            retriever.retrieve.return_value = []
        for budget in (2, 5):
            with self.subTest(budget=budget), patch("crag.pipeline.MAX_RETRIEVAL_CALLS", budget), \
                 patch("crag.pipeline.MAX_CORRECTIVE_ROUNDS", 10):
                pipeline = CRAGPipeline(self.db, retrievers, str(self.repo), reviewer=MagicMock())
                for _ in range(2):
                    before = sum(r.retrieve.call_count for r in retrievers.values())
                    pipeline.review_diff("repo", "+eval(expression)", [], enable_inference=False)
                    self.assertEqual(sum(r.retrieve.call_count for r in retrievers.values()) - before, budget)

    def test_captured_git_identities_survive_reference_changes(self):
        from crag.git_reader import read_blob
        for kind in ("HEAD", "INDEX"):
            with self.subTest(kind=kind):
                self.git("reset", "--hard", "-q", "HEAD")
                expected = (self.repo / "a.py").read_text()
                expected_notes = (self.repo / "notes.txt").read_text()
                mutated = False
                def mutate_then_read(repo, tree, path, **kwargs):
                    nonlocal mutated
                    if mutated:
                        return read_blob(repo, tree, path, **kwargs)
                    mutated = True
                    (self.repo / "a.py").write_text("def changed():\n    return 99\n")
                    (self.repo / "notes.txt").write_text("changed during indexing\n")
                    self.git("add", ".")
                    if kind == "HEAD":
                        self.git("commit", "-qm", "reference moved")
                    return read_blob(repo, tree, path, **kwargs)
                with patch("crag.indexing.coordinator.read_blob", side_effect=mutate_then_read):
                    result = IndexingCoordinator(self.db, str(self.repo)).index_repository(kind)
                self.assertEqual(self.files(result["snapshot_id"])["a.py"], expected)
                self.assertEqual(self.files(result["snapshot_id"])["notes.txt"], expected_notes)

    def test_index_skip_limits_and_symlink_containment(self):
        (self.repo / "large.txt").write_bytes(b"x" * 1_000_001)
        (self.root / "outside.txt").write_text("private")
        (self.repo / "escape.txt").symlink_to(self.root / "outside.txt")
        self.git("add", ".")
        self.git("commit", "-qm", "skipped files")
        for kind in ("HEAD", "INDEX", "WORKING_TREE"):
            with self.subTest(kind=kind):
                result = IndexingCoordinator(self.db, str(self.repo)).index_repository(kind, force_full=True)
                self.assertEqual(result["files_skipped"], 2)
                self.assertEqual(set(self.files(result["snapshot_id"])), {"a.py", "notes.txt"})
        # A large or removed worktree file must not hide the committed blob.
        (self.repo / "a.py").write_bytes(b"x" * 1_000_001)
        (self.repo / "notes.txt").unlink()
        result = IndexingCoordinator(self.db, str(self.repo)).index_repository("HEAD")
        self.assertIn("committed", self.files(result["snapshot_id"])["a.py"])
        self.assertIn("notes.txt", self.files(result["snapshot_id"]))

    def test_history_listing_pagination_and_reopen(self):
        rid = self.db.create_repository(str(self.repo))
        self.db.commit()
        service = ReviewService(self.db, None)
        results = [ReviewResult(repository_id=rid, repository_path=str(self.repo), workflow=kind)
                   for kind in ("diff", "finding", "diff")]
        for result in results:
            service.persist_review(result)
        self.db.close()
        self.db = CRAGDatabase()
        service = ReviewService(self.db, None)
        self.assertEqual({r.review_id for r in service.list_reviews(rid)}, {r.review_id for r in results})
        self.assertEqual(len(service.list_reviews(rid, limit=1, offset=1)), 1)
        self.assertEqual(service.list_reviews("absent"), [])
        self.assertIsNone(service.get_review("absent"))
        for result in results:
            self.assertEqual(service.get_review(result.review_id), result)

    def test_failed_nested_index_preserves_outer_work(self):
        with self.db.transaction():
            rid = self.db.create_repository("outer")
            with patch.object(IndexingCoordinator, "_index_file", side_effect=RuntimeError("failed")):
                with self.assertRaises(RuntimeError):
                    IndexingCoordinator(self.db, str(self.repo)).index_repository()
            self.assertIsNotNone(self.db.get_repository(rid))
            self.assertIsNone(self.db.get_repository_by_path(str(self.repo)))

    def test_real_cli_index_review_history_and_exports(self):
        from typer.testing import CliRunner
        from app.cli.main import app
        runner = CliRunner()
        def invoke(*args):
            response = runner.invoke(app, list(args))
            self.assertEqual(response.exit_code, 0, response.output + str(response.exception))
            return json.loads(response.stdout)
        indexed = invoke("index", "index", str(self.repo))
        self.assertEqual(indexed["files_indexed"], 2)
        self.settings.write_text('{"chat_provider":"invalid"}')
        finding_file = self.root / "finding.json"
        finding_file.write_text('{"file_path":"a.py","message":"eval","line_number":1}')
        with patch("crag.review.create_chat_model", side_effect=AssertionError("model forbidden")), \
             patch("requests.sessions.Session.request", side_effect=AssertionError("network forbidden")):
            reviews = [invoke("review", "diff", str(self.repo), "--diff-text", "+++ b/a.py\n+eval(x)"),
                       invoke("review", "finding", str(self.repo), str(finding_file), "--no-llm")]
        history = invoke("history", "list", str(self.repo))
        self.assertEqual(len(history["reviews"]), 2)
        for review in reviews:
            rid = review["review_id"]
            self.assertEqual(invoke("history", "show", rid)["review_id"], rid)
            self.assertEqual(invoke("export", "export", rid)["review_id"], rid)
            self.assertEqual(invoke("export", "export", rid, "--format", "sarif")["version"], "2.1.0")

    def test_disabled_inference_skips_query_embedding_with_existing_vectors(self):
        import numpy as np
        snapshot = IndexingCoordinator(self.db, str(self.repo)).index_repository()
        unit = self.db.get_code_units_by_snapshot(snapshot["snapshot_id"])[0]
        self.db.ensure_embedding_model("vectors", "model", "openai-compat", 2, "1", is_default=1)
        self.db.upsert_code_embedding(unit["id"], "vectors", np.array([1, 0], dtype=np.float32).tobytes())
        self.db.commit()
        with patch("crag.retrieval.semantic.SemanticRetriever._embed_query") as embed, \
             patch("crag.review.create_chat_model") as chat:
            for kind, payload in (("diff", {"diff": "+++ b/a.py\n+eval(x)"}),
                                  ("finding", {"finding": '{"file_path":"a.py","message":"eval"}'})):
                Workspace(str(self.repo)).run(Task(kind), dict(payload, enable_inference=False))
            embed.assert_not_called()
            chat.assert_not_called()
