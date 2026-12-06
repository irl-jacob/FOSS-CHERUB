# crag/llm/sentence_transformers_adapter.py - Sentence transformers embedding adapter
#
# Local embedding model (optional dependency). Used for semantic retrieval.

from typing import Any, Dict, List, Optional

from crag.llm.providers import EmbeddingModel


class SentenceTransformersEmbeddingModel(EmbeddingModel):
    """Sentence-transformers embedding model adapter (local embeddings)."""

    def __init__(self, model_id: Optional[str] = None):
        # model_id format: "sentence-transformers:name:revision"
        parts = (model_id or "sentence-transformers:all-MiniLM-L6-v2:latest").split(":")
        self.model_name = parts[1] if len(parts) > 1 else "all-MiniLM-L6-v2"
        self._model: Optional[Any] = None
        self._loaded: bool = False

    def _ensure_loaded(self) -> bool:
        """Lazy-load sentence-transformers model on first use."""
        if self._loaded:
            return self._model is not None

        try:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)
        except ImportError:
            self._model = None
        finally:
            self._loaded = True

        return self._model is not None

    def embed(self, texts: List[str]) -> List[List[float]]:
        """Embed texts via sentence-transformers."""
        if not self._ensure_loaded():
            raise RuntimeError(
                f"sentence-transformers model not available: {self.model_name}. "
                "Install sentence-transformers or use a different embedding provider."
            )
        embeddings = self._model.encode(texts)
        return embeddings.tolist() if hasattr(embeddings, "tolist") else embeddings

    def dimensions(self) -> int:
        """Return embedding dimensionality."""
        # all-MiniLM-L6-v2 default
        return 384

    def model_id(self) -> str:
        return f"sentence-transformers:{self.model_name}:latest"


__all__ = ["SentenceTransformersEmbeddingModel"]
