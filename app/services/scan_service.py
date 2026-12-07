"""Scan service: orchestrates the static scanner and persists findings.

Wraps ``scanner.foss_scanner.FOSSCHERUBScanner`` and writes findings to the
database. Neither the CLI nor the TUI instantiates the scanner directly.
"""

from typing import Any, Dict, List, Optional

from scanner.foss_scanner import FOSSCHERUBScanner

from .result import FindingResult, ScanResult


class ScanService:
    """Scan orchestration with progress reporting for the TUI."""

    def __init__(self, model_path: str):
        self.model_path = model_path
        self._scanner: Optional[FOSSCHERUBScanner] = None

    @property
    def scanner(self) -> FOSSCHERUBScanner:
        """Lazy-load the scanner on first use."""
        if self._scanner is None:
            self._scanner = FOSSCHERUBScanner(None, self.model_path)
        return self._scanner

    def scan_path(
        self,
        repository_id: str,
        repository_path: str,
        model_path: Optional[str] = None,
    ) -> ScanResult:
        """Run the scanner over a repository path and persist findings."""
        model_path = model_path or self.model_path
        scanner = FOSSCHERUBScanner(None, model_path)

        df = scanner.scan_path(repository_path)

        findings: List[FindingResult] = []
        if df is not None and not df.empty:
            for _, row in df.iterrows():
                finding = FindingResult(
                    id=str(row.get("id", "")),
                    repository_id=repository_id,
                    source=row.get("source", "semgrep"),
                    cwe_id=row.get("cwe_id"),
                    severity=row.get("severity"),
                    file_path=row.get("file_path", ""),
                    line_number=int(row.get("line_number", 0) or 0),
                    code_snippet=row.get("code_snippet"),
                    taint_flow=row.get("taint_flow"),
                    primary_language=row.get("primary_language"),
                    retrieval_state=row.get("retrieval_state", "NOT_RETRIEVED"),
                    retrieval_score=row.get("retrieval_score"),
                    evidence_ids=row.get("evidence_ids", []) or [],
                    llm_conclusion=row.get("llm_conclusion"),
                    verification_status=row.get("verification_status", "unverified"),
                )
                findings.append(finding)

        stats = {
            "total": len(findings),
            "critical": sum(1 for f in findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in findings if f.severity == "HIGH"),
            "medium": sum(1 for f in findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in findings if f.severity == "LOW"),
        }

        return ScanResult(
            scan_id="",
            repository_id=repository_id,
            status="completed",
            findings=findings,
            stats=stats,
        )
