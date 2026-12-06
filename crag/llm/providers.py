# crag/llm/providers.py - LLM provider architecture
#
# Separates chat model interface from embedding model interface.
# A user can use local retrieval with a hosted reasoning model, or local
# reasoning with local embeddings.
#
# No mandatory model downloads at startup — models load lazily on first use.

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Protocol

from crag.config import (
    CHAT_BASE_URL,
    CHAT_MODEL,
    CHAT_PROVIDER,
    ENABLE_EXTERNAL_PROVIDER,
    EMBEDDING_DIMENSIONS,
    EMBEDDING_MODEL_ID,
    EMBEDDING_PROVIDER,
)


class ChatModel(Protocol):
    """Interface for chat/reasoning models."""

    @abstractmethod
    async def complete(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Generate a chat completion.

        Args:
            messages: List of {role, content} dicts
            **kwargs: Provider-specific options (temperature, max_tokens, etc.)

        Returns:
            The generated text response.
        """
        ...

    @abstractmethod
    def max_tokens(self) -> int:
        """Return the maximum context window size in tokens."""
        ...


class EmbeddingModel(Protocol):
    """Interface for embedding models."""

    @abstractmethod
    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed a list of texts.

        Returns:
            List of embedding vectors, one per input text.
        """
        ...

    @abstractmethod
    def dimensions(self) -> int:
        """Return the embedding dimensionality."""
        ...

    @abstractmethod
    def model_id(self) -> str:
        """Return the model identifier."""
        ...


# ------------------------------------------------------------------
# Provider factory
# ------------------------------------------------------------------
def create_chat_model(
    provider: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
) -> ChatModel:
    """Create a chat model provider.

    Args:
        provider: "ollama", "openai-compat", or "qwen-local"
        model: Model name (provider-specific)
        base_url: Base URL for OpenAI-compatible endpoints

    Returns:
        A ChatModel implementation.
    """
    provider = provider or CHAT_PROVIDER or "ollama"
    model = model or CHAT_MODEL
    base_url = base_url or CHAT_BASE_URL

    if provider == "ollama":
        from crag.llm.ollama import OllamaChatModel
        return OllamaChatModel(model=model, base_url=base_url)

    elif provider == "openai-compat":
        from crag.llm.openai_compat import OpenAICompatChatModel
        return OpenAICompatChatModel(model=model, base_url=base_url)

    elif provider == "qwen-local":
        from crag.llm.qwen_adapter import QwenLocalChatModel
        return QwenLocalChatModel(model=model)

    else:
        raise ValueError(f"Unknown chat provider: {provider}")


def create_embedding_model(
    provider: Optional[str] = None,
    model_id: Optional[str] = None,
) -> EmbeddingModel:
    """Create an embedding model provider.

    Args:
        provider: "ollama", "openai-compat", or "sentence-transformers"
        model_id: Model identifier (composite: provider:name:revision)

    Returns:
        An EmbeddingModel implementation.
    """
    provider = provider or EMBEDDING_PROVIDER or "sentence-transformers"
    model_id = model_id or EMBEDDING_MODEL_ID

    if provider == "ollama":
        from crag.llm.ollama import OllamaEmbeddingModel
        return OllamaEmbeddingModel(model_id=model_id)

    elif provider == "openai-compat":
        from crag.llm.openai_compat import OpenAICompatEmbeddingModel
        return OpenAICompatEmbeddingModel(model_id=model_id)

    elif provider == "sentence-transformers":
        from crag.llm.sentence_transformers_adapter import (
            SentenceTransformersEmbeddingModel,
        )
        return SentenceTransformersEmbeddingModel(model_id=model_id)

    else:
        raise ValueError(f"Unknown embedding provider: {provider}")


__all__ = [
    "ChatModel",
    "EmbeddingModel",
    "create_chat_model",
    "create_embedding_model",
]
