# crag/llm/qwen_adapter.py - Qwen local adapter
#
# Wraps the existing Qwen2.5-Coder model from scanner/foss_scanner.py.
# Loads lazily on first use — no crash at import if model directory missing.
# Local-only provider; no external network calls.

import os
from typing import Any, Dict, List, Optional

from crag.llm.providers import ChatModel


class QwenLocalChatModel(ChatModel):
    """Qwen2.5-Coder local model adapter (lazy loading)."""

    def __init__(self, model: Optional[str] = None):
        self.model_path = model or os.getenv("FOSS_CHERUB_MODEL_PATH")
        self._tokenizer: Optional[Any] = None
        self._model: Optional[Any] = None
        self._device: Optional[str] = None
        self._loaded: bool = False

    def _ensure_loaded(self) -> bool:
        """Lazy-load Qwen model on first use."""
        if self._loaded:
            return self._model is not None

        if not self.model_path or not os.path.isdir(self.model_path):
            self._loaded = True
            return False

        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer

            self._tokenizer = AutoTokenizer.from_pretrained(
                self.model_path,
                trust_remote_code=True,
            )
            self._model = AutoModelForCausalLM.from_pretrained(
                self.model_path,
                torch_dtype=torch.float16,
                device_map="auto",
                trust_remote_code=True,
            )
            self._device = "cuda" if torch.cuda.is_available() else "cpu"
        except Exception:
            self._model = None
            self._tokenizer = None
            self._device = None
        finally:
            self._loaded = True

        return self._model is not None

    async def complete(
        self, messages: List[Dict[str, str]], **kwargs
    ) -> str:
        """Generate a chat completion via Qwen (local)."""
        if not self._ensure_loaded():
            raise RuntimeError(
                f"Qwen model not available at {self.model_path}. "
                "Provide FOSS_CHERUB_MODEL_PATH or use a different provider."
            )

        # Build prompt from messages (simple concatenation for causal LM)
        prompt = self._build_prompt(messages)

        inputs = self._tokenizer(prompt, return_tensors="pt").to(self._device)

        import torch

        with torch.no_grad():
            outputs = self._model.generate(
                **inputs,
                max_new_tokens=kwargs.get("max_new_tokens", 1536),
                temperature=kwargs.get("temperature", 0.4),
                do_sample=kwargs.get("do_sample", True),
                top_p=kwargs.get("top_p", 0.85),
                num_beams=kwargs.get("num_beams", 1),
                pad_token_id=self._tokenizer.eos_token_id,
                use_cache=True,
            )

        response = self._tokenizer.decode(outputs[0], skip_special_tokens=True)
        # Extract only the response part after the prompt
        if "Response:" in response:
            response = response.split("Response:")[-1].strip()
        else:
            response = response[len(prompt):].strip()

        return response

    def max_tokens(self) -> int:
        """Return max context window. Qwen2.5-Coder: 32768."""
        return 32768

    def _build_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Build a prompt from chat messages."""
        parts = []
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role == "system":
                parts.append(f"系统: {content}")
            elif role == "user":
                parts.append(f"用户: {content}")
            elif role == "assistant":
                parts.append(f"助手: {content}")
        parts.append("助手:")
        return "\n".join(parts)


__all__ = ["QwenLocalChatModel"]
