"""Unit tests for unified provider configuration, factory gating, and ModelService."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from app.services.model_service import ModelService
from crag.llm.ollama import OllamaChatModel, OllamaEmbeddingModel
from crag.llm.openai_compat import OpenAICompatChatModel, OpenAICompatEmbeddingModel
from crag.llm.providers import create_chat_model, create_embedding_model, test_chat_connection
from crag.provider_config import ConfigService, get_openai_api_key


class TestProviderConfigAndModelService(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings_path = Path(self.temp.name) / "settings.json"
        self.env_patch = patch.dict(
            os.environ,
            {
                "FOSS_CHERUB_SETTINGS_PATH": str(self.settings_path),
                "FOSS_CHERUB_CHAT_PROVIDER": "",
                "FOSS_CHERUB_CHAT_MODEL": "",
                "FOSS_CHERUB_CHAT_BASE_URL": "",
                "FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER": "false",
                "FOSS_CHERUB_OPENAI_API_KEY": "",
                "OPENAI_API_KEY": "",
                "OPENAI_BASE_URL": "",
                "OPENAI_MODEL": "",
            },
            clear=False,
        )
        self.env_patch.start()
        # Ensure empty overrides don't shadow defaults in tests that want defaults.
        for key in (
            "FOSS_CHERUB_CHAT_PROVIDER",
            "FOSS_CHERUB_CHAT_MODEL",
            "FOSS_CHERUB_CHAT_BASE_URL",
            "OPENAI_BASE_URL",
            "OPENAI_MODEL",
        ):
            os.environ.pop(key, None)
        self.config = ConfigService(self.settings_path)
        self.service = ModelService(config_service=self.config)

    def tearDown(self):
        self.env_patch.stop()
        self.temp.cleanup()

    def test_defaults_and_env_aliases(self):
        self.assertEqual(self.service.chat_provider, "ollama")
        self.assertFalse(self.service.external_provider_enabled)
        with patch.dict(
            os.environ,
            {"OPENAI_MODEL": "alias-model", "OPENAI_BASE_URL": "http://localhost:8000/v1", "OPENAI_API_KEY": "k1"},
            clear=False,
        ):
            cfg = self.config.load()
            self.assertEqual(cfg["chat_model"], "alias-model")
            self.assertEqual(cfg["chat_base_url"], "http://localhost:8000/v1")
            self.assertEqual(get_openai_api_key(), "k1")

    def test_external_provider_opt_in_enforced_in_factory(self):
        with self.assertRaises(ValueError):
            create_chat_model(provider="openai-compat", config=self.config.load())
        with self.assertRaises(ValueError):
            create_embedding_model(provider="openai-compat", config=self.config.load())
        self.assertFalse(test_chat_connection("openai-compat", config=self.config.load()))

        enabled = dict(self.config.load(), external_provider_enabled=True, chat_base_url="http://localhost:9000/v1")
        chat = create_chat_model(provider="openai-compat", model="m1", config=enabled, api_key="secret")
        embed = create_embedding_model(provider="openai-compat", model_id="openai-compat:e1:latest", config=enabled, api_key="secret")
        self.assertIsInstance(chat, OpenAICompatChatModel)
        self.assertEqual(chat.base_url, "http://localhost:9000/v1")
        self.assertIsInstance(embed, OpenAICompatEmbeddingModel)
        self.assertEqual(embed.base_url, "http://localhost:9000/v1")

    def test_ollama_adapters_respect_configured_base_url(self):
        cfg = dict(self.config.load(), chat_base_url="http://127.0.0.1:22434/")
        chat = create_chat_model(provider="ollama", model="local-m", config=cfg)
        embed = create_embedding_model(provider="ollama", model_id="ollama:embed-m:latest", config=cfg)
        self.assertIsInstance(chat, OllamaChatModel)
        self.assertEqual(chat.base_url, "http://127.0.0.1:22434")
        self.assertIsInstance(embed, OllamaEmbeddingModel)
        self.assertEqual(embed.base_url, "http://127.0.0.1:22434")

    def test_list_providers_marks_active(self):
        providers = self.service.list_providers()
        self.assertEqual(len(providers), 8)
        names = {p["name"] for p in providers}
        self.assertTrue({"gemini", "openai", "anthropic", "ollama", "none", "openai-compat", "qwen-local", "sentence-transformers"}.issubset(names))
        active = [p["name"] for p in providers if p["active_chat"]]
        self.assertEqual(active, ["ollama"])

    def test_switch_provider_persists_and_respects_policy(self):
        self.service.switch_provider("ollama", model="custom-qwen", base_url="http://127.0.0.1:11434")
        saved = self.config.load_saved()
        self.assertEqual(saved["chat_provider"], "ollama")
        self.assertEqual(saved["chat_model"], "custom-qwen")
        self.assertEqual(saved["chat_base_url"], "http://127.0.0.1:11434")

        with self.assertRaises(ValueError):
            self.service.switch_provider("openai-compat", model="gpt-4o-mini")
        self.assertEqual(self.config.load_saved()["chat_provider"], "ollama")

    def test_probe_delegates_to_adapter(self):
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        cfg = dict(self.config.load(), chat_model="selected", chat_base_url="http://localhost:11434")
        with patch("requests.post", return_value=mock_response) as post:
            self.assertTrue(self.service.test_connection("ollama", cfg))
            self.assertEqual(post.call_args.kwargs["timeout"], 10)
            self.assertEqual(post.call_args.kwargs["json"]["model"], "selected")
            self.assertTrue(post.call_args.args[0].endswith("/api/chat"))

        cfg_ext = dict(cfg, external_provider_enabled=True, chat_base_url="http://localhost:8000/v1")
        with patch.dict(os.environ, {"OPENAI_API_KEY": "tok"}), patch("requests.post", return_value=mock_response) as post:
            self.assertTrue(self.service.test_connection("openai-compat", cfg_ext))
            self.assertEqual(post.call_args.kwargs["headers"]["Authorization"], "Bearer tok")
            self.assertTrue(post.call_args.args[0].endswith("/chat/completions"))


if __name__ == "__main__":
    unittest.main()


class TestOptionalLocalAdapter(unittest.TestCase):
    def test_qwen_import_and_construction_need_no_optional_dependencies(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, "-c", (
            "import sys; sys.modules['torch'] = None; sys.modules['transformers'] = None; "
            "from crag.llm.qwen_adapter import QwenLocalChatModel; "
            "model = QwenLocalChatModel('/missing-model'); assert not model._ensure_loaded()"
        )], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


class TestOllamaRequest(unittest.TestCase):
    def test_generation_options_use_ollama_options_object(self):
        import asyncio
        response = MagicMock()
        response.json.return_value = {"message": {"content": "OK"}}
        with patch("crag.llm.ollama.requests.post", return_value=response) as post:
            model = OllamaChatModel("small", "http://127.0.0.1:11439")
            self.assertEqual(asyncio.run(model.complete(
                [{"role": "user", "content": "Hello"}], temperature=0, max_tokens=8, seed=1,
            )), "OK")
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["options"], {"temperature": 0, "num_predict": 8, "seed": 1})
        self.assertNotIn("temperature", payload)
        self.assertNotIn("max_tokens", payload)

    def test_explicit_num_predict_takes_precedence(self):
        import asyncio
        response = MagicMock()
        response.json.return_value = {"message": {"content": "OK"}}
        with patch("crag.llm.ollama.requests.post", return_value=response) as post:
            asyncio.run(OllamaChatModel("small").complete([], num_predict=4, max_tokens=8))
        self.assertEqual(post.call_args.kwargs["json"]["options"]["num_predict"], 4)
