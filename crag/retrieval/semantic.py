# crag/retrieval/semantic.py - Independent semantic retrieval
#
# Retrieves candidates via exhaustive NumPy cosine similarity over ALL eligible
# embeddings for the active embedding model. Does NOT depend on lexical or
# structural results. Benchmark against sqlite-vec/FAISS before adding deps.

from typing import List

import numpy as np

from crag.db import CRAGDatabase
from crag.llm.providers import create_embedding_model
from crag.provider_config import ConfigService
from crag.retrieval.base import Retriever
from crag.schemas import CodeUnit, RetrievalCandidate
from crag.security import redact_secrets


class SemanticRetriever(Retriever):
    """Semantic retrieval using exhaustive cosine similarity over all embeddings.

    Loads all embeddings for the active embedding model into a NumPy matrix and
    computes cosine similarity against the query embedding. Independent path —
    does not depend on lexical or structural results.
    """

    name = "semantic"
    source_path = "embedding"

    def __init__(self, db: CRAGDatabase):
        self.db = db

    def retrieve(
        self,
        query_text: str,
        repository_id: str,
        top_k: int = 50,
        **kwargs,
    ) -> List[RetrievalCandidate]:
        """Retrieve candidates via exhaustive cosine similarity.

        Args:
            query_text: Natural language query (finding message + diff terms)
            repository_id: Repository to search within
            top_k: Maximum number of candidates to return
        """
        if not kwargs.get("enable_inference", True):
            return []

        snapshot_id = self.db.resolve_snapshot_id(repository_id, kwargs.get("snapshot_id"))
        if not snapshot_id:
            return []
        # Get the default embedding model
        model = self.db.get_default_embedding_model()
        if model is None:
            return []

        embedding_model_id = model["id"]

        # Get all embeddings for this model
        rows = self.db.get_all_embeddings_for_model(
            embedding_model_id=embedding_model_id,
            repository_id=repository_id, snapshot_id=snapshot_id,
            limit=100000,
        )
        if not rows:
            return []

        # Build query embedding
        query_embedding = self._embed_query(query_text)
        if query_embedding is None:
            raise ValueError("Query embedding is unavailable")

        # Exhaustive cosine similarity over ALL embeddings (NumPy)
        embeddings = []
        valid_rows = []
        for row in rows:
            emb_bytes = row["embedding"]
            if emb_bytes is None:
                continue
            try:
                emb = np.frombuffer(emb_bytes, dtype=np.float32)
                if emb.size == 0:
                    continue
                embeddings.append(emb)
                valid_rows.append(row)
            except (ValueError, TypeError):
                continue

        if not embeddings:
            return []

        # Stack into matrix: (N, dim)
        emb_matrix = np.stack(embeddings, axis=0)  # (N, dim)

        # Normalize query
        q = query_embedding.astype(np.float32)
        q_norm = np.linalg.norm(q)
        if q_norm == 0:
            return []
        q = q / q_norm

        # Normalize matrix rows: (N, dim) -> (N, dim)
        emb_norms = np.linalg.norm(emb_matrix, axis=1, keepdims=True)
        emb_norms = np.where(emb_norms == 0, 1.0, emb_norms)
        emb_normalized = emb_matrix / emb_norms

        # Cosine similarity: (N,)
        similarities = emb_normalized @ q  # dot product with normalized query

        # Get top-k indices
        k = min(top_k, len(similarities))
        top_indices = np.argsort(similarities)[::-1][:k]

        candidates: List[RetrievalCandidate] = []
        for idx in top_indices:
            row = valid_rows[idx]
            sim = float(similarities[idx])

            unit = CodeUnit(
                id=row["code_unit_id"],
                repository_id=row["repository_id"],
                snapshot_id=row.get("snapshot_id", ""),
                path=row["path"],
                language=row.get("language", ""),
                unit_type=row.get("unit_type", "file"),
                name=row.get("name"),
                qualified_name=row.get("qualified_name"),
                scope=row.get("scope"),
                start_line=row["start_line"],
                end_line=row["end_line"],
                content=row.get("content", ""),
                content_hash=row.get("content_hash", ""),
                file_hash=row.get("file_hash", ""),
                ast_type=row.get("ast_type"),
                parent_unit_id=row.get("parent_unit_id"),
            )

            candidates.append(
                RetrievalCandidate(
                    unit=unit,
                    score_semantic=sim,
                    match_reasons=[f"semantic:{embedding_model_id}:{sim:.3f}"],
                    source_path=self.source_path,
                )
            )

        return candidates

    def _embed_query(self, query_text: str):
        """Embed the query text via the policy-enforced embedding provider factory."""
        model = self.db.get_default_embedding_model()
        if model is None:
            return None

        provider = model["provider"]
        try:
            config = ConfigService().load()
            embedder = create_embedding_model(
                provider=provider,
                model_id=model.get("id") or model.get("name"),
                base_url=model.get("base_url") or None,
                config=config,
            )
            safe_query = redact_secrets(query_text)
            vectors = embedder.embed([safe_query])
            if not vectors:
                return None
            return np.asarray(vectors[0], dtype=np.float32)
        except Exception:
            return None


__all__ = ["SemanticRetriever"]
