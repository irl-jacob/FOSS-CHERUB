"""Native Anthropic Messages API adapter (x-api-key, top-level system, output_config.format)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests

from crag.llm.providers import ChatModel, LLMResponse
from crag.provider_config import validate_provider_url
from crag.secret_store import get_api_key

DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DEFAULT_ANTHROPIC_CHAT_MODEL = "claude-sonnet-4-5"
ANTHROPIC_API_VERSION = "2023-06-01"


def _anthropic_headers(api_key: str) -> Dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "anthropic-version": ANTHROPIC_API_VERSION,
    }
    if api_key:
        headers["x-api-key"] = api_key
    return headers


def _split_system_messages(messages: List[Dict[str, str]]) -> tuple[Optional[str], List[Dict[str, str]]]:
    system_parts: List[str] = []
    chat_messages: List[Dict[str, str]] = []
    for msg in messages:
        role = msg.get("role", "user")
        content = msg.get("content", "")
        if role == "system":
            if content:
                system_parts.append(content)
        elif role in ("user", "assistant"):
            chat_messages.append({"role": role, "content": content})
    return ("\n\n".join(system_parts) if system_parts else None), chat_messages


def _extract_text(data: Dict[str, Any]) -> str:
    blocks = data.get("content") or []
    parts = [
        str(block.get("text", ""))
        for block in blocks
        if isinstance(block, dict) and block.get("type") == "text"
    ]
    return "".join(parts)


class AnthropicChatModel(ChatModel):
    """Native Anthropic Messages API chat adapter with structured JSON schema outputs."""

    def __init__(
        self,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        self.model = model or DEFAULT_ANTHROPIC_CHAT_MODEL
        self.base_url = (base_url or DEFAULT_ANTHROPIC_BASE_URL).rstrip("/")
        validate_provider_url(self.base_url)
        self.api_key = api_key if api_key is not None else get_api_key("anthropic")

    def _build_payload(
        self,
        messages: List[Dict[str, str]],
        *,
        schema: Optional[Dict[str, Any]] = None,
        kwargs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        opts = kwargs or {}
        system_prompt, chat_messages = _split_system_messages(messages)
        if not chat_messages:
            chat_messages = [{"role": "user", "content": ""}]
        payload: Dict[str, Any] = {
            "model": self.model,
            "max_tokens": int(opts.get("max_tokens", 1500)),
            "messages": chat_messages,
        }
        if system_prompt:
            payload["system"] = system_prompt
        if "temperature" in opts and opts["temperature"] is not None:
            payload["temperature"] = opts["temperature"]
        if schema is not None:
            payload["output_config"] = {
                "format": {
                    "type": "json_schema",
                    "schema": schema,
                }
            }
        return payload

    async def complete(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Generate a chat completion via Anthropic Messages API."""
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
        """Generate a response using native Anthropic ``output_config.format`` JSON schema."""
        payload = self._build_payload(messages, schema=schema, kwargs=kwargs)
        resp = requests.post(
            f"{self.base_url}/messages",
            headers=_anthropic_headers(self.api_key),
            json=payload,
            timeout=kwargs.get("timeout", 120),
        )
        resp.raise_for_status()
        data = resp.json()
        stop_reason = data.get("stop_reason")
        refusal = "refusal" if stop_reason == "refusal" else None
        return LLMResponse(
            content=_extract_text(data),
            finish_reason=stop_reason,
            refusal=refusal,
            model=data.get("model", self.model),
        )

    def probe(self, timeout: int = 10) -> bool:
        """Send a minimal bounded request to verify Anthropic API reachability and auth."""
        resp = requests.post(
            f"{self.base_url}/messages",
            headers=_anthropic_headers(self.api_key),
            json={
                "model": self.model,
                "max_tokens": 4,
                "messages": [{"role": "user", "content": "Reply OK"}],
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        return True

    def max_tokens(self) -> int:
        return 200_000


__all__ = [
    "ANTHROPIC_API_VERSION",
    "DEFAULT_ANTHROPIC_BASE_URL",
    "DEFAULT_ANTHROPIC_CHAT_MODEL",
    "AnthropicChatModel",
]
