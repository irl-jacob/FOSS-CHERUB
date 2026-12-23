"""Opt-in live checks; run only against a disposable local model/SQL service."""
import asyncio
import os
import unittest
from uuid import uuid4

from crag.llm.providers import create_chat_model
from crag.provider_config import DEFAULTS
from db.adapter import DatabaseAdapter


@unittest.skipUnless(os.getenv("FOSS_CHERUB_TEST_OLLAMA_URL"), "Live Ollama URL not configured")
class TestLiveOllama(unittest.TestCase):
    def test_native_and_openai_compatible_generation(self):
        endpoint = os.environ["FOSS_CHERUB_TEST_OLLAMA_URL"]
        name = os.environ.get("FOSS_CHERUB_TEST_OLLAMA_MODEL", "qwen2.5-coder:0.5b")
        for provider, url in (("ollama", endpoint), ("openai-compat", endpoint + "/v1")):
            with self.subTest(provider=provider):
                config = dict(DEFAULTS, chat_provider=provider, chat_model=name,
                              chat_base_url=url, external_provider_enabled=True)
                model = create_chat_model(config=config, api_key="local-test")
                result = asyncio.run(model.complete(
                    [{"role": "user", "content": "Reply with exactly OK."}],
                    max_tokens=8, temperature=0, timeout=120,
                ))
                self.assertTrue(result.strip())
                self.assertNotIn("error", result.lower())


@unittest.skipUnless(os.getenv("FOSS_CHERUB_TEST_POSTGRES") == "1", "Disposable PostgreSQL not configured")
class TestLivePostgres(unittest.TestCase):
    def setUp(self):
        self.db = DatabaseAdapter(use_postgres=True)
        self.addCleanup(self.db.close)
        self.assertTrue(self.db.use_postgres, "PostgreSQL driver missing; SQLite fallback is invalid here")
        self.schema = "cherub_test_" + uuid4().hex
        with self.db.conn.cursor() as cursor:
            cursor.execute(f'CREATE SCHEMA "{self.schema}"')
            cursor.execute(f'SET search_path TO "{self.schema}"')
            cursor.execute("CREATE TABLE repositories (id TEXT PRIMARY KEY, root_path TEXT NOT NULL UNIQUE)")
        self.addCleanup(self.drop_schema)

    def drop_schema(self):
        self.db.rollback()
        with self.db.conn.cursor() as cursor:
            cursor.execute(f'DROP SCHEMA "{self.schema}" CASCADE')

    def test_bound_values_and_nested_transaction_rollback(self):
        with self.db.transaction():
            rid = self.db.create_repository("/example/question?percent%")
            self.assertEqual(self.db.get_repository(rid)["root_path"], "/example/question?percent%")
            with self.assertRaisesRegex(RuntimeError, "inner"):
                with self.db.transaction():
                    self.db.create_repository("/rollback-inner")
                    raise RuntimeError("inner")
            self.assertIsNone(self.db.get_repository_by_path("/rollback-inner"))
        self.assertIsNotNone(self.db.get_repository(rid))
        with self.assertRaisesRegex(RuntimeError, "outer"):
            with self.db.transaction():
                self.db.create_repository("/rollback-outer")
                raise RuntimeError("outer")
        self.assertIsNone(self.db.get_repository_by_path("/rollback-outer"))

    def test_enclosing_transaction_is_not_committed(self):
        self.db.conn.autocommit = False
        self.db.create_repository("/unrelated")
        with self.db.transaction():
            self.db.create_repository("/nested")
        self.db.rollback()
        self.assertIsNone(self.db.get_repository_by_path("/unrelated"))
        self.assertIsNone(self.db.get_repository_by_path("/nested"))
        self.db.rollback()
        self.db.conn.autocommit = True
