"""Model service: manages LLM provider selection and status.

Exposes available chat/embedding providers and the currently active model to
the presentation layers.
"""

from typing import Any, Dict, List, Optional

from crag.config import (
    CHAT_BASE_URL,
    CHAT_MODEL,
    CHAT_PROVIDER,
    ENABLE_EXTERNAL_PROVIDER,
    EMBEDDING_MODEL_ID,
    EMBEDDING_PROVIDER,
)
from crag.llm.providers import (
    ChatModel,
    EmbeddingModel,
    create_chat_model,
    create_embedding_model,
)


class ModelService:
    """Model provider selection and status."""

    def __init__(self) -> None:
        self._chat_model: Optional[ChatModel] = None
        self._embedding_model: Optional[EmbeddingModel] = None

    @property
    def chat_provider(self) -> str:
        return CHAT_PROVIDER

    @property
    def chat_model(self) -> Optional[str]:
        return CHAT_MODEL

    @property
    def chat_base_url(self) -> Optional[str]:
        return CHAT_BASE_URL

    @property
    def embedding_provider(self) -> str:
        return EMBEDDING_PROVIDER

    @property
    def embedding_model(self) -> Optional[str]:
        return EMBEDDING_MODEL_ID

    @property
    def external_provider_enabled(self) -> bool:
        return ENABLE_EXTERNAL_PROVIDER

    def get_chat_model(self) -> Optional[ChatModel]:
        """Lazily create and cache the chat model."""
        if self._chat_model is None:
            self._chat_model = create_chat_model(
                provider=CHAT_PROVIDER,
                model=CHAT_MODEL,
                base_url=CHAT_BASE_URL,
            )
        return self._chat_model

    def get_embedding_model(self) -> Optional[EmbeddingModel]:
        """Lazily create and cache the embedding model."""
        if self._embedding_model is None:
            self._embedding_model = create_embedding_model(
                provider=EMBEDDING_PROVIDER,
                model_id=EMBEDDING_MODEL_ID,
            )
        return self._embedding_model

    def list_providers(self) -> List[Dict[str, Any]]:
        """List available providers with their status."""
        providers: List[Dict[str, Any]] = [
            {
                "name": "ollama",
                "type": "chat + embeddings",
                "external": False,
                "active_chat": CHAT_PROVIDER == "ollama",
                "active_embedding": EMBEDDING_PROVIDER == "ollama",
            },
            {
                "name": "openai-compat",
                "type": "chat + embeddings",
                "external": True,
                "active_chat": CHAT_PROVIDER == "openai-compat",
                "active_embedding": EMBEDDING_PROVIDER == "openai-compat",
            },
            {
                "name": "qwen-local",
                "type": "chat",
                "external": False,
                "active_chat": CHAT_PROVIDER == "qwen-local",
                "active_embedding": False,
            },
            {
                "name": "sentence-transformers",
                "type": "embeddings",
                "external": False,
                "active_chat": False,
                "active_embedding": EMBEDDING_PROVIDER == "sentence-transformers",
            },
        ]
        return providers

    def switch_provider(
        self,
        provider: str,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> None:
        """Switch the active chat provider (clears cached instance)."""
        self._chat_model = create_chat_model(
            provider=provider, model=model, base_url=base_url
        )

    def test_connection(self, provider: str) -> bool:
        """Best-effort connectivity check for a provider (non-blocking hint)."""
        try:
            if provider == "ollama":
                self.get_chat_model()
                return True
            if provider == "openai-compat":
                self.get_chat_model()
                return True
            if provider == "qwen-local":
                self.get_chat_model()
                return True
            if provider == "sentence-transformers":
                self.get_embedding_model()
                return True
        except Exception:
            return False
        return False
