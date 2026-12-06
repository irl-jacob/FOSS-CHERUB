# crag/schemas.py - Pydantic schemas for CRAG subsystem
#
# All mutable defaults use default_factory to avoid shared-state bugs.

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CodeUnit(BaseModel):
    """AST-aware code unit extracted from a repository snapshot."""

    id: Optional[int] = None
    repository_id: str
    snapshot_id: str
    path: str
    language: str
    unit_type: str  # function | class | method | import_block | doc | test | file
    name: Optional[str] = None
    qualified_name: Optional[str] = None
    scope: Optional[str] = None
    start_line: int
    end_line: int
    content: str
    content_hash: str
    file_hash: str
    ast_type: Optional[str] = None
    parent_unit_id: Optional[int] = None
    indexed_at: Optional[datetime] = None


class Symbol(BaseModel):
    """Symbol with qualified name and scope."""

    id: Optional[int] = None
    repository_id: str
    code_unit_id: int
    symbol_name: str
    qualified_name: str
    symbol_type: str  # function | class | method | variable | import
    language: str
    scope: Optional[str] = None
    defined_in: str
    defined_line: int


class ImportEdge(BaseModel):
    """Import / dependency relationship."""

    id: Optional[int] = None
    repository_id: str
    snapshot_id: str
    source_file: str
    imported_module: str
    imported_names: List[str] = Field(default_factory=list)
    line: int


class CallEdge(BaseModel):
    """Call graph edge with unit references."""

    id: Optional[int] = None
    repository_id: str
    caller_unit_id: Optional[int] = None
    caller_file: str
    caller_unit: Optional[str] = None
    callee_unit_id: Optional[int] = None
    callee_name: str
    callee_file: Optional[str] = None
    line: int
    resolved: int = 0


class EmbeddingModel(BaseModel):
    """Embedding model identity (composite id = provider:name:revision)."""

    id: str
    name: str
    provider: str  # ollama | openai-compat | sentence-transformers
    dimensions: int
    revision: str
    is_default: int = 0


class CodeEmbedding(BaseModel):
    """Stored embedding for a code unit under a specific model."""

    id: Optional[int] = None
    code_unit_id: int
    embedding_model_id: str
    embedding: List[float]
    indexed_at: Optional[datetime] = None


class RetrievalCandidate(BaseModel):
    """A single candidate retrieved by one of the independent paths."""

    unit: CodeUnit
    score_lexical: float = 0.0
    score_semantic: float = 0.0
    score_structural: float = 0.0
    score_historical: float = 0.0
    rank_rrf: float = 0.0
    match_reasons: List[str] = Field(default_factory=list)
    source_path: str  # fts5 | embedding | ast | calls | git


class RetrievalEvaluation(BaseModel):
    """3-state retrieval evaluation result."""

    state: str  # CORRECT | AMBIGUOUS | INCORRECT | NOT_RETRIEVED
    confidence: float = 0.0
    rationale: str = ""
    signals: Dict[str, float] = Field(default_factory=dict)
    coverage_ratio: float = 0.0
    provenance_complete: bool = False
    recommended_action: str = "proceed"  # proceed | expand | switch | abstain


class FindingContext(BaseModel):
    """Bridge from scanner finding to CRAG context."""

    finding_id: str
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    code_snippet: str
    source: str  # semgrep | ast | taint | llm
    taint_flow: Optional[str] = None
    retrieved_units: List[CodeUnit] = Field(default_factory=list)
    retrieval_state: str = "NOT_RETRIEVED"
    retrieval_score: float = 0.0
    correction_rounds: int = 0
    evidence_citations: List[str] = Field(default_factory=list)


class SnapshotInfo(BaseModel):
    """Git snapshot metadata."""

    id: str
    repository_id: str
    snapshot_type: str  # HEAD | INDEX | WORKING_TREE | UNTRACKED
    head_commit: Optional[str] = None
    index_tree_sha: Optional[str] = None
    working_tree_sha: Optional[str] = None
    is_dirty: int = 0
    indexed_at: Optional[datetime] = None


class RetrievalEvalLog(BaseModel):
    """Logged retrieval evaluation for threshold calibration."""

    id: Optional[int] = None
    repository_id: str
    query_type: str  # diff | finding
    query_hash: str  # SHA-256 of normalized query (no raw source)
    query_metadata: Optional[Dict[str, Any]] = None
    state: str
    confidence: Optional[float] = None
    signals: Optional[Dict[str, Any]] = None
    correction_rounds: int = 0
    retrieved_count: int = 0
    created_at: Optional[datetime] = None


__all__ = [
    "CodeUnit",
    "Symbol",
    "ImportEdge",
    "CallEdge",
    "EmbeddingModel",
    "CodeEmbedding",
    "RetrievalCandidate",
    "RetrievalEvaluation",
    "FindingContext",
    "SnapshotInfo",
    "RetrievalEvalLog",
]
