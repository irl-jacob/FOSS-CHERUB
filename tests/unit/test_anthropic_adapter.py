"""Unit tests for the native Anthropic Messages API adapter."""

import asyncio
import unittest
from unittest.mock import MagicMock, patch

from crag.llm.anthropic import (
    ANTHROPIC_API_VERSION,
    DEFAULT_ANTHROPIC_BASE_URL,
    AnthropicChatModel,
)


class TestAnthropicAdapter(unittest.TestCase):
    def test_headers_top_level_system_and_output_config_schema(self):
        schema = {
            "type": "object",
            "properties": {"verdict": {"type": "string"}},
            "required": ["verdict"],
            "additionalProperties": False,
        }
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {
            "model": "claude-sonnet-4-5",
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": '{"verdict":"likely_safe"}'}],
        }
        model = AnthropicChatModel(api_key="sk-ant-test")
        with patch("crag.llm.anthropic.requests.post", return_value=mock_resp) as post:
            result = asyncio.run(
                model.complete_structured(
                    [
                        {"role": "system", "content": "Be concise."},
                        {"role": "user", "content": "Check this snippet."},
                    ],
                    schema=schema,
                    temperature=0.0,
                    max_tokens=512,
                )
            )
        self.assertEqual(post.call_args.args[0], f"{DEFAULT_ANTHROPIC_BASE_URL}/messages")
        headers = post.call_args.kwargs["headers"]
        self.assertEqual(headers["x-api-key"], "sk-ant-test")
        self.assertEqual(headers["anthropic-version"], ANTHROPIC_API_VERSION)
        self.assertNotIn("Authorization", headers)

        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["system"], "Be concise.")
        self.assertEqual(payload["messages"], [{"role": "user", "content": "Check this snippet."}])
        self.assertEqual(payload["output_config"], {"format": {"type": "json_schema", "schema": schema}})
        self.assertEqual(result.content, '{"verdict":"likely_safe"}')
        self.assertEqual(result.finish_reason, "end_turn")
        self.assertIsNone(result.refusal)

    def test_refusal_and_truncation_stop_reasons(self):
        model = AnthropicChatModel(api_key="sk-ant-test")
        for stop_reason, expect_refusal in (("refusal", True), ("max_tokens", False)):
            mock_resp = MagicMock()
            mock_resp.raise_for_status.return_value = None
            mock_resp.json.return_value = {
                "model": "claude-sonnet-4-5",
                "stop_reason": stop_reason,
                "content": [{"type": "text", "text": "partial"}],
            }
            with patch("crag.llm.anthropic.requests.post", return_value=mock_resp):
                result = asyncio.run(model.complete_structured([{"role": "user", "content": "hi"}]))
            self.assertEqual(result.finish_reason, stop_reason)
            self.assertEqual(bool(result.refusal), expect_refusal)

    def test_probe_uses_minimal_budget(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        model = AnthropicChatModel(api_key="sk-ant-test")
        with patch("crag.llm.anthropic.requests.post", return_value=mock_resp) as post:
            self.assertTrue(model.probe(timeout=5))
        self.assertEqual(post.call_args.kwargs["timeout"], 5)
        self.assertEqual(post.call_args.kwargs["json"]["max_tokens"], 4)


if __name__ == "__main__":
    unittest.main()
