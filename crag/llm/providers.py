# crag/llm/providers.py - LLM provider architecture
#
# Single seam for chat/embedding adapter creation, external-provider opt-in
# gating, and bounded connection probing.
#
# No mandatory model downloads at startup — models load lazily on first use.

from abc import abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Protocol

from crag.provider_config import ConfigService, is_loopback_url, validate_provider_url

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENAI_MODEL = "gpt-4.1-mini"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5"

CLOUD_PROVIDERS = frozenset({"gemini", "openai", "anthropic", "openai-compat"})

PROVIDER_PRESETS: Dict[str, Dict[str, Any]] = {
    "gemini": {
        "label": "Google Gemini",
        "description": "Fast, affordable, clear plain-English explanations (cloud)",
        "base_url": DEFAULT_GEMINI_BASE_URL,
        "default_model": DEFAULT_GEMINI_MODEL,
        "models": (
            ("Fast & low-cost (recommended)", "gemini-2.5-flash"),
            ("Deeper reasoning", "gemini-2.5-pro"),
        ),
        "key_url": "https://aistudio.google.com/apikey",
        "external": True,
    },
    "openai": {
        "label": "OpenAI",
        "description": "Popular coding and reasoning models (cloud)",
        "base_url": DEFAULT_OPENAI_BASE_URL,
        "default_model": DEFAULT_OPENAI_MODEL,
        "models": (
            ("Fast & low-cost (recommended)", "gpt-4.1-mini"),
            ("Thorough analysis", "gpt-4.1"),
        ),
        "key_url": "https://platform.openai.com/api-keys",
        "external": True,
    },
    "anthropic": {
        "label": "Anthropic Claude",
        "description": "Strong code-reasoning models (cloud)",
        "base_url": DEFAULT_ANTHROPIC_BASE_URL,
        "default_model": DEFAULT_ANTHROPIC_MODEL,
        "models": (
            ("Balanced (recommended)", "claude-sonnet-4-5"),
            ("Fast & low-cost", "claude-haiku-4-5"),
        ),
        "key_url": "https://console.anthropic.com/settings/keys",
        "external": True,
    },
    "ollama": {
        "label": "Local Ollama",
        "description": "Runs on your computer — private and free (requires Ollama)",
        "base_url": "http://127.0.0.1:11434",
        "default_model": "qwen2.5-coder:7b",
        "models": (
            ("Qwen 2.5 Coder 7B", "qwen2.5-coder:7b"),
            ("Llama 3.1 8B", "llama3.1:8b"),
        ),
        "key_url": "",
        "external": False,
    },
    "none": {
        "label": "Offline only (no AI)",
        "description": "Fast local rule scan only — no account or internet needed",
        "base_url": "",
        "default_model": "",
        "models": (),
        "key_url": "",
        "external": False,
    },
}


@dataclass(frozen=True)
class LLMResponse:
    """Normalized completion response preserving finish/refusal metadata."""

    content: str
    finish_reason: Optional[str] = None
    refusal: Optional[str] = None
    model: Optional[str] = None


def friendly_connection_error(exc: Exception, provider: str = "the AI provider") -> str:
    """Translate HTTP/network exceptions into plain-English guidance (no keys leaked)."""
    label = PROVIDER_PRESETS.get(provider, {}).get("label", provider)
    resp = getattr(exc, "response", None)
    status = getattr(resp, "status_code", None)
    if status in (401, 403):
        return f"That API key wasn't accepted by {label}. Double-check that you copied the whole key."
    if status == 404:
        return f"That model name wasn't found on {label}. Try the recommended preset."
    if status == 429:
        return f"{label} reported a rate limit or empty quota. Check your billing or try again in a minute."
    if isinstance(exc, ValueError):
        return str(exc)
    name = type(exc).__name__
    if "Timeout" in name:
        return f"{label} took too long to reply. Check your internet connection or try again."
    if "Connection" in name:
        return f"Couldn't reach {label}. Check your internet connection or switch to Offline mode."
    return f"Could not connect to {label} ({name}). Check your settings and try again."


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


def _enforce_external_policy(
    provider: str,
    config: Mapping[str, Any],
    base_url: Optional[str] = None,
) -> None:
    effective_url = (base_url or config.get("chat_base_url") or "").strip()
    if effective_url:
        validate_provider_url(effective_url)
    if config.get("external_provider_enabled"):
        return
    if provider in CLOUD_PROVIDERS:
        raise ValueError(
            "Enable external providers in Settings (or set FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=true) "
            f"before using {provider}"
        )
    if provider == "ollama" and effective_url and not is_loopback_url(effective_url):
        raise ValueError(
            "Enable external providers in Settings (or set FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=true) "
            "before using non-loopback Ollama endpoints"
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
    if provider == "none":
        raise ValueError("AI features are turned off (Offline mode).")
    preset = PROVIDER_PRESETS.get(provider, {})
    model = model or resolved.get("chat_model") or preset.get("default_model") or None
    base_url = base_url or resolved.get("chat_base_url") or preset.get("base_url") or None
    _enforce_external_policy(provider, resolved, base_url=base_url)

    if provider == "ollama":
        from crag.llm.ollama import OllamaChatModel
        return OllamaChatModel(model=model, base_url=base_url)

    if provider == "gemini":
        from crag.llm.openai_compat import OpenAICompatChatModel
        from crag.secret_store import get_api_key
        key = api_key if api_key is not None else get_api_key("gemini")
        return OpenAICompatChatModel(
            model=model or DEFAULT_GEMINI_MODEL,
            base_url=base_url or DEFAULT_GEMINI_BASE_URL,
            api_key=key,
        )

    if provider == "openai":
        from crag.llm.openai_compat import OpenAICompatChatModel
        from crag.secret_store import get_api_key
        key = api_key if api_key is not None else get_api_key("openai")
        return OpenAICompatChatModel(
            model=model or DEFAULT_OPENAI_MODEL,
            base_url=base_url or DEFAULT_OPENAI_BASE_URL,
            api_key=key,
        )

    if provider == "anthropic":
        from crag.llm.anthropic import AnthropicChatModel
        return AnthropicChatModel(
            model=model or DEFAULT_ANTHROPIC_MODEL,
            base_url=base_url or DEFAULT_ANTHROPIC_BASE_URL,
            api_key=api_key,
        )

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
    _enforce_external_policy(provider, resolved, base_url=base_url)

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


def probe_chat_connection(
    provider: str,
    config: Optional[Mapping[str, Any]] = None,
    *,
    api_key: Optional[str] = None,
    timeout: int = 10,
) -> tuple[bool, str]:
    """Perform a bounded probe returning ``(ok, friendly_message)``."""
    import requests

    if provider == "none":
        return True, "Offline mode is ready — no internet connection needed."
    resolved = dict(config) if config is not None else ConfigService().load()
    try:
        adapter = create_chat_model(
            provider=provider,
            model=resolved.get("chat_model") or None,
            base_url=resolved.get("chat_base_url") or None,
            api_key=api_key,
            config=resolved,
        )
        probe = getattr(adapter, "probe", None)
        if probe is None:
            return False, "Local model cannot run a quick connection test."
        ok = bool(probe(timeout=timeout))
        label = PROVIDER_PRESETS.get(provider, {}).get("label", provider)
        return ok, (f"Connected to {label}!" if ok else f"Could not reach {label}.")
    except (requests.RequestException, ValueError, KeyError) as exc:
        return False, friendly_connection_error(exc, provider)


def test_chat_connection(
    provider: str,
    config: Optional[Mapping[str, Any]] = None,
    *,
    timeout: int = 10,
) -> bool:
    """Perform a bounded probe via the selected chat adapter."""
    ok, _ = probe_chat_connection(provider, config=config, timeout=timeout)
    return ok


__all__ = [
    "CLOUD_PROVIDERS",
    "PROVIDER_PRESETS",
    "ChatModel",
    "EmbeddingModel",
    "LLMResponse",
    "create_chat_model",
    "create_embedding_model",
    "friendly_connection_error",
    "probe_chat_connection",
    "test_chat_connection",
]
