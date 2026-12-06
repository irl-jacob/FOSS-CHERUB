# crag/llm/openai_compat.py - OpenAI-compatible provider adapter
#
# Supports hosted OpenAI, local vLLM, and any OpenAI-compatible endpoint.
# External provider opt-in required (ENABLE_EXTERNAL_PROVIDER=true).

from typing import Any, Dict, List, Optional

import requests

from crag.llm.providers import ChatModel, EmbeddingModel


class OpenAICompatChatModel(ChatModel):
    """OpenAI-compatible chat model adapter."""

    def __init__(self, model: Optional[str] = None, base_url: Optional[str] = None):
        self.model = model or "gpt-3.5-turbo"
        self.base_url = base_url or "https://api.openai.com/v1"
        self.api_key = None  # Set via environment or kwargs

    async def complete(
        self, messages: List[Dict[str, str]], **kwargs
    ) -> str:
        """Generate a chat completion via OpenAI-compatible endpoint."""
        import json

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": messages,
        }
        for key in ("temperature", "top_p", "max_tokens", "seed"):
            if key in kwargs:
                payload[key] = kwargs[key]

        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json=payload,
            timeout=kwargs.get("timeout", 120),
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]

    def max_tokens(self) -> int:
        """Return max context window. Depends on model; default 4096."""
        return 4096


class OpenAICompatEmbeddingModel(EmbeddingModel):
    """OpenAI-compatible embedding model adapter."""

    def __init__(self, model_id: Optional[str] = None):
        # model_id format: "openai-compat:name:revision"
        parts = (model_id or "openai-compat:text-embedding-3-small:latest").split(":")
        self.model = parts[1] if len(parts) > 1 else "text-embedding-3-small"
        self.base_url = "https://api.openai.com/v1"
        self.api_key = None

    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed texts via OpenAI-compatible endpoint."""
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "input": texts,
        }
        resp = requests.post(
            f"{self.base_url}/embeddings",
            headers=headers,
            json=payload,
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()
        return [item["embedding"] for item in data["data"]]

    def dimensions(self) -> int:
        """Return embedding dimensionality."""
        return 1536  # text-embedding-3-small default

    def model_id(self) -> str:
        return f"openai-compat:{self.model}:latest"


__all__ = ["OpenAICompatChatModel", "OpenAICompatEmbeddingModel"]
