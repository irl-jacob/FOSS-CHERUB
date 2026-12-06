# crag/retrieval/base.py - Retriever protocol and candidate types
#
# Defines the interface that all independent retrieval paths must implement.
# Each path retrieves its own candidate set; no path is gated on another.

from abc import ABC, abstractmethod
from typing import List

from crag.schemas import CodeUnit, RetrievalCandidate


class Retriever(ABC):
    """Abstract base for independent retrieval paths.

    Each concrete retriever:
    - Constructs its own query from the input (diff or finding)
    - Returns its own candidate set (not dependent on other paths)
    - Reports its source_path for RRF attribution
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable retriever name."""

    @property
    @abstractmethod
    def source_path(self) -> str:
        """Source path tag for RRF attribution (fts5 | embedding | ast | calls | git)."""

    @abstractmethod
    def retrieve(
        self,
        query_text: str,
        repository_id: str,
        top_k: int,
        **kwargs,
    ) -> List[RetrievalCandidate]:
        """Retrieve candidates for the given query.

        Returns an independent candidate set. Must not depend on other
        retrievers' results.
        """


__all__ = ["Retriever"]
