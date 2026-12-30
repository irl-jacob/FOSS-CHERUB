"""Unit tests for safe API key lookup and storage."""

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from crag.provider_config import ConfigService
from crag.secret_store import (
    clear_session_keys,
    delete_api_key,
    get_api_key,
    save_api_key,
)


class TestSecretStore(unittest.TestCase):
    def setUp(self):
        clear_session_keys()
        self.temp = tempfile.TemporaryDirectory()
        self.settings_path = Path(self.temp.name) / "settings.json"
        self.creds_path = Path(self.temp.name) / "credentials.json"

    def tearDown(self):
        clear_session_keys()
        self.temp.cleanup()

    def test_env_var_takes_precedence_over_session_and_file(self):
        save_api_key("gemini", "file-key", storage="file", creds_path=self.creds_path)
        save_api_key("gemini", "session-key", storage="session")
        with patch.dict(os.environ, {"GEMINI_API_KEY": "env-key"}, clear=False):
            self.assertEqual(get_api_key("gemini", creds_path=self.creds_path), "env-key")

    def test_keyring_storage_refuses_silent_plaintext_fallback(self):
        with patch("crag.secret_store.keyring_available", return_value=False):
            with self.assertRaises(RuntimeError):
                save_api_key("openai", "sk-secret", storage="keyring", creds_path=self.creds_path)
        self.assertFalse(self.creds_path.exists())

    def test_opt_in_file_uses_0600_and_never_touches_settings_json(self):
        cfg = ConfigService(self.settings_path)
        cfg.save({"chat_provider": "anthropic"})
        backend = save_api_key("anthropic", "sk-ant-123", storage="file", creds_path=self.creds_path)
        self.assertEqual(backend, "file")
        mode = stat.S_IMODE(self.creds_path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        settings_mode = stat.S_IMODE(self.settings_path.stat().st_mode)
        self.assertEqual(settings_mode, 0o600)
        self.assertNotIn("sk-ant-123", self.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(self.creds_path.read_text(encoding="utf-8"))["anthropic"], "sk-ant-123")

        clear_session_keys()
        self.assertEqual(get_api_key("anthropic", env={}, creds_path=self.creds_path), "sk-ant-123")
        delete_api_key("anthropic", creds_path=self.creds_path)
        self.assertFalse(self.creds_path.exists())


if __name__ == "__main__":
    unittest.main()
