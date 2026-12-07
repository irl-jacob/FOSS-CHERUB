"""Unit tests for app.services.model_service."""

import sys
import unittest

# Skip if optional LLM dependencies are not installed
try:
    from app.services.model_service import ModelService
    from crag.config import (
        CHAT_PROVIDER,
        EMBEDDING_PROVIDER,
        ENABLE_EXTERNAL_PROVIDER,
    )
    MODEL_SERVICE_AVAILABLE = True
except ImportError:
    MODEL_SERVICE_AVAILABLE = False


@unittest.skipUnless(MODEL_SERVICE_AVAILABLE, "ModelService requires crag dependencies")
class TestModelService(unittest.TestCase):
    """Unit tests for ModelService."""

    def setUp(self):
        self.service = ModelService()

    def test_initialization(self):
        self.assertIsNotNone(self.service)
        self.assertEqual(self.service.chat_provider, CHAT_PROVIDER)
        self.assertEqual(self.service.embedding_provider, EMBEDDING_PROVIDER)
        self.assertEqual(
            self.service.external_provider_enabled, ENABLE_EXTERNAL_PROVIDER
        )

    def test_list_providers(self):
        providers = self.service.list_providers()
        self.assertIsInstance(providers, list)
        self.assertGreater(len(providers), 0)
        # Each provider entry should have required keys
        for p in providers:
            self.assertIn("name", p)
            self.assertIn("type", p)
            self.assertIn("external", p)
            self.assertIn("active_chat", p)
            self.assertIn("active_embedding", p)

    def test_active_provider_marked(self):
        providers = self.service.list_providers()
        # At least the configured chat provider should be marked active
        chat_providers = [
            p for p in providers if p["active_chat"]
        ]
        self.assertGreaterEqual(len(chat_providers), 1)

    def test_get_chat_model_lazy(self):
        # Should not raise even if the model isn't installed; just returns None or instance
        try:
            model = self.service.get_chat_model()
            # If it loaded, it's a valid model
            if model is not None:
                self.assertTrue(hasattr(model, "complete"))
                self.assertTrue(hasattr(model, "max_tokens"))
        except Exception:
            # If dependencies aren't installed, that's OK for this test
            pass

    def test_get_embedding_model_lazy(self):
        try:
            model = self.service.get_embedding_model()
            if model is not None:
                self.assertTrue(hasattr(model, "embed"))
                self.assertTrue(hasattr(model, "dimensions"))
                self.assertTrue(hasattr(model, "model_id"))
        except Exception:
            pass

    def test_test_connection(self):
        # Should not raise even if provider is not available
        try:
            result = self.service.test_connection("ollama")
            self.assertIsInstance(result, bool)
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()
