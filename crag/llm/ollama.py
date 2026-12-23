# crag/llm/ollama.py - Ollama provider adapter
#
# Supports both chat (reasoning) and embeddings via local Ollama.

from typing import Dict, List, Optional

import requests

from crag.llm.providers import ChatModel, EmbeddingModel

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_CHAT_MODEL = "qwen2.5-coder:7b"
DEFAULT_OLLAMA_EMBED_MODEL = "nomic-embed-text"


class OllamaChatModel(ChatModel):
    """Ollama chat model adapter (local inference)."""

    def __init__(self, model: Optional[str] = None, base_url: Optional[str] = None):
        self.model = model or DEFAULT_OLLAMA_CHAT_MODEL
        self.base_url = (base_url or DEFAULT_OLLAMA_BASE_URL).rstrip("/")

    async def complete(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Generate a chat completion via Ollama."""
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        options = {key: kwargs[key] for key in ("temperature", "top_p", "num_predict", "seed")
                   if key in kwargs}
        if "max_tokens" in kwargs and "num_predict" not in options:
            options["num_predict"] = kwargs["max_tokens"]
        if options:
            payload["options"] = options

        resp = requests.post(
            f"{self.base_url}/api/chat",
            json=payload,
            timeout=kwargs.get("timeout", 120),
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("message", {}).get("content", "")

    def probe(self, timeout: int = 10) -> bool:
        """Send a minimal bounded chat request to verify reachability."""
        resp = requests.post(
            f"{self.base_url}/api/chat",
            json={
                "model": self.model,
                "messages": [{"role": "user", "content": "Reply OK"}],
                "stream": False,
                "options": {"num_predict": 2},
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return True

    def max_tokens(self) -> int:
        """Return max context window. Ollama models vary; default 8192."""
        return 8192


class OllamaEmbeddingModel(EmbeddingModel):
    """Ollama embedding model adapter (local embeddings)."""

    def __init__(self, model_id: Optional[str] = None, base_url: Optional[str] = None):
        parts = (model_id or f"ollama:{DEFAULT_OLLAMA_EMBED_MODEL}:latest").split(":")
        self.model = parts[1] if len(parts) > 1 else DEFAULT_OLLAMA_EMBED_MODEL
        self.base_url = (base_url or DEFAULT_OLLAMA_BASE_URL).rstrip("/")

    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed texts via Ollama."""
        embeddings = []
        for text in texts:
            resp = requests.post(
                f"{self.base_url}/api/embeddings",
                json={"model": self.model, "prompt": text},
                timeout=60,
            )
            resp.raise_for_status()
            data = resp.json()
            embeddings.append(data["embedding"])
        return embeddings

    def dimensions(self) -> int:
        return 768

    def model_id(self) -> str:
        return f"ollama:{self.model}:latest"


__all__ = [
    "DEFAULT_OLLAMA_BASE_URL",
    "DEFAULT_OLLAMA_CHAT_MODEL",
    "DEFAULT_OLLAMA_EMBED_MODEL",
    "OllamaChatModel",
    "OllamaEmbeddingModel",
]
