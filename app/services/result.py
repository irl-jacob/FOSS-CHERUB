"""Shared result dataclasses for the application service layer.

These plain dataclasses are the contract between the service layer and
the presentation layers (CLI and TUI). They have no FastAPI, web, or
GUI dependencies.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class CodeUnitResult:
    """A single unit of retrieved code context, with citation metadata."""

    id: Optional[int] = None
    repository_id: str = ""
    snapshot_id: str = ""
    path: str = ""
    language: str = ""
    unit_type: str = ""
    name: Optional[str] = None
    qualified_name: Optional[str] = None
    scope: Optional[str] = None
    start_line: int = 0
    end_line: int = 0
    content: str = ""
    content_hash: str = ""
    file_hash: str = ""
    selection_reasons: List[str] = field(default_factory=list)
    source_path: str = ""
    score_lexical: float = 0.0
    score_semantic: float = 0.0
    score_structural: float = 0.0
    score_historical: float = 0.0
    rank_rrf: float = 0.0


@dataclass
class LLMReviewResult:
    """LLM review output, kept separate from scanner evidence."""

    verdict: str = "uncertain"          # vulnerable | false_positive | uncertain
    confidence: float = 0.0
    reasoning: str = ""
    evidence_citations: List[str] = field(default_factory=list)
    conclusion: str = ""
    is_supported_by_evidence: bool = False
    verification_status: str = "unverified"

    def __post_init__(self):
        # Model assertions cannot establish independent verification.
        self.is_supported_by_evidence = False
        self.verification_status = "unverified"


@dataclass
class ReviewResult:
    """End-to-end review output (Workflow A: diff, Workflow B: finding)."""

    review_id: str = ""
    repository_id: str = ""
    repository_path: str = ""
    workflow: str = ""                  # "diff" | "finding"
    query_terms: List[str] = field(default_factory=list)
    retrieval_state: str = "NOT_RETRIEVED"
    retrieval_score: float = 0.0
    correction_rounds: int = 0
    context: List[CodeUnitResult] = field(default_factory=list)
    llm_review: LLMReviewResult = field(default_factory=LLMReviewResult)
    evidence_citations: List[str] = field(default_factory=list)
    evaluation: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    @classmethod
    def now(cls) -> "ReviewResult":
        return cls(created_at=datetime.now(timezone.utc).isoformat())


@dataclass
class FindingResult:
    """A single scanner finding, normalized for presentation."""

    id: str = ""
    scan_id: Optional[str] = None
    repository_id: str = ""
    source: str = ""
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    severity: Optional[str] = None
    file_path: str = ""
    line_number: int = 0
    code_snippet: Optional[str] = None
    taint_flow: Optional[str] = None
    primary_language: Optional[str] = None
    retrieval_state: str = "NOT_RETRIEVED"
    retrieval_score: Optional[float] = None
    evidence_ids: List[str] = field(default_factory=list)
    llm_conclusion: Optional[str] = None
    verification_status: str = "unverified"
    message: Optional[str] = None


@dataclass
class ScanResult:
    """Output of a repository scan."""

    scan_id: str = ""
    repository_id: str = ""
    status: str = "running"
    findings: List[FindingResult] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=dict)
    engine: str = "unknown"
    warnings: List[str] = field(default_factory=list)
    coverage: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IndexResult:
    """Output of a repository indexing run."""

    repository_id: str = ""
    snapshot_id: str = ""
    snapshot_type: str = ""
    files_total: int = 0
    files_indexed: int = 0
    files_skipped: int = 0
    files_deleted: int = 0
    units_created: int = 0
    symbols_created: int = 0
    imports_created: int = 0
    calls_created: int = 0
    fts_rows: int = 0


@dataclass
class ReviewRecord:
    """A persisted review session, for history listing."""

    id: str = ""
    repository_id: str = ""
    repository_path: str = ""
    workflow: str = ""                  # "diff" | "finding"
    status: str = ""                    # running | completed | failed
    verdict: Optional[str] = None       # vulnerable | false_positive | uncertain | unverified
    confidence: Optional[float] = None
    severity: Optional[str] = None
    cwe_id: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    created_at: str = ""
    completed_at: Optional[str] = None
