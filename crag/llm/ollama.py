# crag/llm/ollama.py - Ollama provider adapter
#
# Supports both chat (reasoning) and embeddings via local Ollama.
# External provider opt-in is required — Ollama is the default local path.

from typing import Any, Dict, List, Optional

import requests

from crag.llm.providers import ChatModel, EmbeddingModel


class OllamaChatModel(ChatModel):
    """Ollama chat model adapter (local inference)."""

    def __init__(self, model: Optional[str] = None, base_url: Optional[str] = None):
        self.model = model or "qwen2.5-coder:7b"
        self.base_url = base_url or "http://127.0.0.1:11434"

    async def complete(
        self, messages: List[Dict[str, str]], **kwargs
    ) -> str:
        """Generate a chat completion via Ollama."""
        import json

        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        # Merge provider-specific options
        for key in ("temperature", "top_p", "num_predict", "seed"):
            if key in kwargs:
                payload[key] = kwargs[key]

        resp = requests.post(
            f"{self.base_url}/api/chat",
            json=payload,
            timeout=kwargs.get("timeout", 120),
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("message", {}).get("content", "")

    def max_tokens(self) -> int:
        """Return max context window. Ollama models vary; default 8192."""
        return 8192


class OllamaEmbeddingModel(EmbeddingModel):
    """Ollama embedding model adapter (local embeddings)."""

    def __init__(self, model_id: Optional[str] = None):
        # model_id format: "ollama:name:revision"
        parts = (model_id or "ollama:nomic-embed-text:latest").split(":")
        self.model = parts[1] if len(parts) > 1 else "nomic-embed-text"
        self.base_url = "http://127.0.0.1:11434"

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
        """Return embedding dimensionality."""
        return 768  # nomic-embed-text default

    def model_id(self) -> str:
        return f"ollama:{self.model}:latest"


__all__ = ["OllamaChatModel", "OllamaEmbeddingModel"]
