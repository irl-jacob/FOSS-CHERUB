# crag/llm/openai_compat.py - OpenAI-compatible provider adapter
#
# Supports hosted OpenAI, local vLLM, and any OpenAI-compatible endpoint.
# External provider opt-in is enforced in crag.llm.providers.

from typing import Any, Dict, List, Optional

import requests

from crag.llm.providers import ChatModel, EmbeddingModel, LLMResponse
from crag.provider_config import get_openai_api_key, validate_provider_url

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENAI_CHAT_MODEL = "gpt-4.1-mini"
DEFAULT_OPENAI_EMBED_MODEL = "text-embedding-3-small"


def _auth_headers(api_key: str) -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


class OpenAICompatChatModel(ChatModel):
    """OpenAI-compatible chat model adapter."""

    def __init__(
        self,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        self.model = model or DEFAULT_OPENAI_CHAT_MODEL
        self.base_url = (base_url or DEFAULT_OPENAI_BASE_URL).rstrip("/")
        validate_provider_url(self.base_url)
        self.api_key = api_key if api_key is not None else get_openai_api_key()

    async def complete(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Generate a chat completion via OpenAI-compatible endpoint."""
        resp = await self.complete_structured(messages, schema=None, **kwargs)
        return resp.content

    async def complete_structured(
        self,
        messages: List[Dict[str, str]],
        schema: Optional[Dict[str, Any]] = None,
        *,
        name: str = "structured_response",
        **kwargs,
    ) -> LLMResponse:
        """Generate a completion with optional strict JSON Schema and finish/refusal metadata."""
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
        }
        for key in ("temperature", "top_p", "max_tokens", "seed", "response_format"):
            if key in kwargs and kwargs[key] is not None:
                payload[key] = kwargs[key]
        if schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": name,
                    "strict": True,
                    "schema": schema,
                },
            }

        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers=_auth_headers(self.api_key),
            json=payload,
            timeout=kwargs.get("timeout", 120),
        )
        resp.raise_for_status()
        data = resp.json()
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        return LLMResponse(
            content=message.get("content") or "",
            finish_reason=choice.get("finish_reason"),
            refusal=message.get("refusal"),
            model=data.get("model", self.model),
        )

    def probe(self, timeout: int = 10) -> bool:
        """Send a minimal bounded chat request to verify reachability."""
        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers=_auth_headers(self.api_key),
            json={
                "model": self.model,
                "messages": [{"role": "user", "content": "Reply OK"}],
                "max_tokens": 2,
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return True

    def max_tokens(self) -> int:
        return 4096


class OpenAICompatEmbeddingModel(EmbeddingModel):
    """OpenAI-compatible embedding model adapter."""

    def __init__(
        self,
        model_id: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        parts = (model_id or f"openai-compat:{DEFAULT_OPENAI_EMBED_MODEL}:latest").split(":")
        self.model = parts[1] if len(parts) > 1 else DEFAULT_OPENAI_EMBED_MODEL
        self.base_url = (base_url or DEFAULT_OPENAI_BASE_URL).rstrip("/")
        validate_provider_url(self.base_url)
        self.api_key = api_key if api_key is not None else get_openai_api_key()

    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed texts via OpenAI-compatible endpoint."""
        resp = requests.post(
            f"{self.base_url}/embeddings",
            headers=_auth_headers(self.api_key),
            json={"model": self.model, "input": texts},
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()
        return [item["embedding"] for item in data["data"]]

    def dimensions(self) -> int:
        return 1536

    def model_id(self) -> str:
        return f"openai-compat:{self.model}:latest"


__all__ = [
    "DEFAULT_OPENAI_BASE_URL",
    "DEFAULT_OPENAI_CHAT_MODEL",
    "DEFAULT_OPENAI_EMBED_MODEL",
    "OpenAICompatChatModel",
    "OpenAICompatEmbeddingModel",
]
