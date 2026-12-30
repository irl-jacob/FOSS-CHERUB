"""Model service: delegates live configuration, factory creation, and probing to crag."""

from typing import Any, Dict, List, Mapping, Optional

from crag.llm.providers import (
    ChatModel,
    EmbeddingModel,
    create_chat_model,
    create_embedding_model,
    test_chat_connection,
)
from crag.provider_config import ConfigService


class ModelService:
    """Model provider selection and status backed by ``crag.provider_config``."""

    def __init__(self, config_service: Optional[ConfigService] = None) -> None:
        self._config_service = config_service or ConfigService()
        self._chat_model: Optional[ChatModel] = None
        self._embedding_model: Optional[EmbeddingModel] = None

    def current_config(self) -> Dict[str, Any]:
        return self._config_service.load()

    @property
    def chat_provider(self) -> str:
        return self.current_config()["chat_provider"]

    @property
    def chat_model(self) -> Optional[str]:
        return self.current_config()["chat_model"] or None

    @property
    def chat_base_url(self) -> Optional[str]:
        return self.current_config()["chat_base_url"] or None

    @property
    def embedding_provider(self) -> str:
        return self.current_config()["embedding_provider"]

    @property
    def embedding_model(self) -> Optional[str]:
        return self.current_config()["embedding_model"] or None

    @property
    def external_provider_enabled(self) -> bool:
        return bool(self.current_config()["external_provider_enabled"])

    def get_chat_model(self) -> Optional[ChatModel]:
        if self._chat_model is None:
            self._chat_model = create_chat_model(config=self.current_config())
        return self._chat_model

    def get_embedding_model(self) -> Optional[EmbeddingModel]:
        if self._embedding_model is None:
            self._embedding_model = create_embedding_model(config=self.current_config())
        return self._embedding_model

    def list_providers(self) -> List[Dict[str, Any]]:
        cfg = self.current_config()
        chat = cfg["chat_provider"]
        embed = cfg["embedding_provider"]
        return [
            {
                "name": "gemini",
                "type": "chat",
                "external": True,
                "active_chat": chat == "gemini",
                "active_embedding": False,
            },
            {
                "name": "openai",
                "type": "chat",
                "external": True,
                "active_chat": chat == "openai",
                "active_embedding": False,
            },
            {
                "name": "anthropic",
                "type": "chat",
                "external": True,
                "active_chat": chat == "anthropic",
                "active_embedding": False,
            },
            {
                "name": "ollama",
                "type": "chat + embeddings",
                "external": False,
                "active_chat": chat == "ollama",
                "active_embedding": embed == "ollama",
            },
            {
                "name": "none",
                "type": "offline",
                "external": False,
                "active_chat": chat == "none",
                "active_embedding": False,
            },
            {
                "name": "openai-compat",
                "type": "chat + embeddings",
                "external": True,
                "active_chat": chat == "openai-compat",
                "active_embedding": embed == "openai-compat",
            },
            {
                "name": "qwen-local",
                "type": "chat",
                "external": False,
                "active_chat": chat == "qwen-local",
                "active_embedding": False,
            },
            {
                "name": "sentence-transformers",
                "type": "embeddings",
                "external": False,
                "active_chat": False,
                "active_embedding": embed == "sentence-transformers",
            },
        ]

    def switch_provider(
        self,
        provider: str,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        *,
        persist: bool = True,
    ) -> Dict[str, Any]:
        """Switch and optionally persist the active chat provider preferences."""
        saved = self._config_service.load_saved()
        saved["chat_provider"] = provider
        if model is not None:
            saved["chat_model"] = model
        if base_url is not None:
            saved["chat_base_url"] = base_url
        resolved = self._config_service.resolve(saved)
        # Validate opt-in policy before persisting.
        self._chat_model = create_chat_model(
            provider=provider,
            model=model,
            base_url=base_url,
            config=resolved,
        )
        if persist:
            self._config_service.save(saved)
        return resolved

    def test_connection(self, provider: str, values: Optional[Mapping[str, Any]] = None) -> bool:
        """Delegate bounded connection probing to the adapter seam."""
        return test_chat_connection(provider, config=values or self.current_config())
