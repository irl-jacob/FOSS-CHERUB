# crag/llm/providers.py - LLM provider architecture
#
# Single seam for chat/embedding adapter creation, external-provider opt-in
# gating, and bounded connection probing.
#
# No mandatory model downloads at startup — models load lazily on first use.

from abc import abstractmethod
from typing import Any, Dict, List, Mapping, Optional, Protocol

from crag.provider_config import ConfigService


class ChatModel(Protocol):
    """Interface for chat/reasoning models."""

    @abstractmethod
    async def complete(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Generate a chat completion."""
        ...

    @abstractmethod
    def max_tokens(self) -> int:
        """Return the maximum context window size in tokens."""
        ...


class EmbeddingModel(Protocol):
    """Interface for embedding models."""

    @abstractmethod
    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed a list of texts."""
        ...

    @abstractmethod
    def dimensions(self) -> int:
        """Return the embedding dimensionality."""
        ...

    @abstractmethod
    def model_id(self) -> str:
        """Return the model identifier."""
        ...


def _enforce_external_policy(provider: str, config: Mapping[str, Any]) -> None:
    if provider == "openai-compat" and not config.get("external_provider_enabled"):
        raise ValueError(
            "Enable external providers in Settings (or set FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=true) "
            "before using OpenAI-compatible providers"
        )


def create_chat_model(
    provider: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    *,
    api_key: Optional[str] = None,
    config: Optional[Mapping[str, Any]] = None,
) -> ChatModel:
    """Create a chat model adapter using live validated configuration."""
    resolved = dict(config) if config is not None else ConfigService().load()
    provider = provider or resolved["chat_provider"]
    model = model or resolved["chat_model"] or None
    base_url = base_url or resolved["chat_base_url"] or None
    _enforce_external_policy(provider, resolved)

    if provider == "ollama":
        from crag.llm.ollama import OllamaChatModel
        return OllamaChatModel(model=model, base_url=base_url)

    if provider == "openai-compat":
        from crag.llm.openai_compat import OpenAICompatChatModel
        return OpenAICompatChatModel(model=model, base_url=base_url, api_key=api_key)

    if provider == "qwen-local":
        from crag.llm.qwen_adapter import QwenLocalChatModel
        return QwenLocalChatModel(model=model)

    raise ValueError(f"Unknown chat provider: {provider}")


def create_embedding_model(
    provider: Optional[str] = None,
    model_id: Optional[str] = None,
    base_url: Optional[str] = None,
    *,
    api_key: Optional[str] = None,
    config: Optional[Mapping[str, Any]] = None,
) -> EmbeddingModel:
    """Create an embedding model adapter using live validated configuration."""
    resolved = dict(config) if config is not None else ConfigService().load()
    provider = provider or resolved["embedding_provider"]
    model_id = model_id or resolved["embedding_model"] or None
    base_url = base_url or resolved["chat_base_url"] or None
    _enforce_external_policy(provider, resolved)

    if provider == "ollama":
        from crag.llm.ollama import OllamaEmbeddingModel
        return OllamaEmbeddingModel(model_id=model_id, base_url=base_url)

    if provider == "openai-compat":
        from crag.llm.openai_compat import OpenAICompatEmbeddingModel
        return OpenAICompatEmbeddingModel(model_id=model_id, base_url=base_url, api_key=api_key)

    if provider == "sentence-transformers":
        from crag.llm.sentence_transformers_adapter import (
            SentenceTransformersEmbeddingModel,
        )
        return SentenceTransformersEmbeddingModel(model_id=model_id)

    raise ValueError(f"Unknown embedding provider: {provider}")


def test_chat_connection(
    provider: str,
    config: Optional[Mapping[str, Any]] = None,
    *,
    timeout: int = 10,
) -> bool:
    """Perform a bounded probe via the selected chat adapter."""
    import requests

    resolved = dict(config) if config is not None else ConfigService().load()
    try:
        adapter = create_chat_model(
            provider=provider,
            model=resolved.get("chat_model") or None,
            base_url=resolved.get("chat_base_url") or None,
            config=resolved,
        )
        probe = getattr(adapter, "probe", None)
        if probe is None:
            # Local model loading/inference cannot promise a bounded probe.
            return False
        return bool(probe(timeout=timeout))
    except (requests.RequestException, ValueError):
        return False


__all__ = [
    "ChatModel",
    "EmbeddingModel",
    "create_chat_model",
    "create_embedding_model",
    "test_chat_connection",
]
