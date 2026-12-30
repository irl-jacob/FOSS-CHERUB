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

            allow_remote_code = os.getenv("FOSS_CHERUB_TRUST_REMOTE_CODE", "").lower() in ("1", "true", "yes")
            self._tokenizer = AutoTokenizer.from_pretrained(
                self.model_path,
                trust_remote_code=allow_remote_code,
            )
            self._model = AutoModelForCausalLM.from_pretrained(
                self.model_path,
                torch_dtype=torch.float16,
                device_map="auto",
                trust_remote_code=allow_remote_code,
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

        # Build prompt using tokenizer chat template when available
        prompt = self._build_prompt(messages)

        inputs = self._tokenizer(prompt, return_tensors="pt").to(self._device)
        prompt_token_len = inputs["input_ids"].shape[1]

        import torch

        max_new = kwargs.get("max_new_tokens") or kwargs.get("max_tokens") or 1536
        with torch.no_grad():
            outputs = self._model.generate(
                **inputs,
                max_new_tokens=max_new,
                temperature=kwargs.get("temperature", 0.4),
                do_sample=kwargs.get("do_sample", True),
                top_p=kwargs.get("top_p", 0.85),
                num_beams=kwargs.get("num_beams", 1),
                pad_token_id=self._tokenizer.eos_token_id,
                use_cache=True,
            )

        generated_tokens = outputs[0][prompt_token_len:]
        return self._tokenizer.decode(generated_tokens, skip_special_tokens=True).strip()

    def max_tokens(self) -> int:
        """Return max context window. Qwen2.5-Coder: 32768."""
        return 32768

    def _build_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Build a prompt from chat messages."""
        if self._tokenizer is not None and hasattr(self._tokenizer, "apply_chat_template"):
            try:
                return self._tokenizer.apply_chat_template(
                    messages, tokenize=False, add_generation_prompt=True
                )
            except Exception:
                pass
        parts = []
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            parts.append(f"{role.capitalize()}: {content}")
        parts.append("Assistant:")
        return "\n".join(parts)


__all__ = ["QwenLocalChatModel"]
