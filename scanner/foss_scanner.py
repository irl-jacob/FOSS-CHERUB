#!/usr/bin/env python3
"""Deep static-analysis facade backed by ``scanner.rules`` and ``scanner.native_python``."""

from __future__ import annotations

import argparse
from datetime import datetime
import logging
import os
from typing import Any, Dict, List, Optional

from scanner.languages import language_for_path
from scanner.native_python import scan_python
from scanner.rules import scan_repository

try:
    import pandas as pd
except ImportError:  # pragma: no cover - optional for rule-only scans
    pd = None

logger = logging.getLogger(__name__)

_CWE_SEVERITY_MAP: Dict[str, str] = {
    "CWE-78": "CRITICAL",
    "CWE-89": "CRITICAL",
    "CWE-94": "CRITICAL",
    "CWE-95": "CRITICAL",
    "CWE-120": "HIGH",
    "CWE-134": "HIGH",
    "CWE-284": "HIGH",
    "CWE-295": "MEDIUM",
    "CWE-502": "HIGH",
    "CWE-79": "HIGH",
    "CWE-798": "HIGH",
}


class _RecordsFrame:
    """Minimal DataFrame-compatible fallback when pandas is unavailable."""

    def __init__(self, records: List[Dict[str, Any]]):
        self._records = list(records)

    @property
    def empty(self) -> bool:
        return not self._records

    def to_dict(self, orient: str = "records") -> List[Dict[str, Any]]:
        return list(self._records)

    def __len__(self) -> int:
        return len(self._records)


def _to_frame(records: List[Dict[str, Any]]):
    if pd is not None:
        return pd.DataFrame.from_records(records)
    return _RecordsFrame(records)


class FOSSCHERUBScanner:
    """Deterministic multi-language SAST scanner with clean optional ChatModel seam."""

    def __init__(
        self,
        db_config=None,
        model_path: Optional[str] = None,
        *,
        enable_multilang: bool = True,
        chat_model: Optional[Any] = None,
    ):
        self.model_path = model_path
        self.enable_multilang = enable_multilang
        self.chat_model = chat_model
        self.db_conn = None
        self.last_scan_engine = "native-multilang" if enable_multilang else "native-python"
        self.last_scan_warning: Optional[str] = None
        self.scan_coverage: Dict[str, Any] = {}

    def run_native_scan(self, target_path: str) -> List[Dict[str, Any]]:
        """Run deterministic static analysis rules and collect coverage details."""
        if self.enable_multilang:
            findings, self.scan_coverage, warnings = scan_repository(target_path, python_only=False)
            self.last_scan_engine = "native-multilang"
        else:
            findings, self.scan_coverage, warnings = scan_python(target_path)
            self.last_scan_engine = "native-python"
        self.last_scan_warning = " ".join(warnings) if warnings else None
        for warning in warnings:
            logger.warning(warning)
        logger.info("%s scanner found %d findings", self.last_scan_engine, len(findings))
        return findings

    def extract_cwe(self, finding: Dict[str, Any]) -> Optional[str]:
        """Read the CWE assigned by a built-in native rule."""
        return finding.get("extra", {}).get("metadata", {}).get("cwe")

    def query_cve_database(self, cwe_id: str, language: Optional[str] = None) -> List[Dict[str, Any]]:
        """Source scanning never fabricates or infers CVE identifiers."""
        return []

    def calculate_severity(self, cwe_id: str, cvss_score: Optional[float] = None) -> str:
        """Calculate normalized severity from CWE or CVSS."""
        cwe_clean = cwe_id.split(":")[0].strip().upper() if ":" in cwe_id else str(cwe_id).strip().upper()
        if cwe_clean in _CWE_SEVERITY_MAP:
            return _CWE_SEVERITY_MAP[cwe_clean]
        if cvss_score is not None:
            try:
                score = float(cvss_score)
                if score >= 9.0:
                    return "CRITICAL"
                if score >= 7.0:
                    return "HIGH"
                if score >= 4.0:
                    return "MEDIUM"
                return "LOW"
            except (TypeError, ValueError):
                pass
        return "MEDIUM"

    def scan_records(self, target_path: str) -> List[Dict[str, Any]]:
        """Scan target_path and return normalized finding records without DataFrame overhead."""
        target = os.path.abspath(target_path)
        native_findings = self.run_native_scan(target)
        records: List[Dict[str, Any]] = []
        for index, finding in enumerate(native_findings, start=1):
            extra = finding["extra"]
            cwe = extra["metadata"]["cwe"]
            sev = extra["metadata"].get("severity") or self.calculate_severity(cwe)
            lang = language_for_path(finding["path"]) or "unknown"
            records.append({
                "sno": index,
                "source": self.last_scan_engine,
                "primary_language": lang.capitalize() if lang != "unknown" else "Unknown",
                "vulnerability": extra["message"],
                "severity": sev,
                "cwe_id": cwe,
                "cve_id": None,
                "file_path": finding["path"],
                "line_number": finding["start"]["line"],
                "code_snippet": extra["line"],
                "taint_flow": None,
                "retrieval_state": "NOT_RETRIEVED",
                "retrieval_score": None,
                "evidence_ids": [],
                "llm_conclusion": None,
                "verification_status": "unverified",
            })
        return records

    def scan_path(self, target_path: str):
        """Scan target_path and return a DataFrame (or _RecordsFrame if pandas is absent)."""
        return _to_frame(self.scan_records(target_path))


def main():
    parser = argparse.ArgumentParser(description="FOSS-CHERUB Static Security Scanner")
    parser.add_argument("--target", required=True, help="Path to scan")
    parser.add_argument("--model-path", default="", help="Optional model path")
    parser.add_argument("--out", default=None, help="Output CSV")
    args = parser.parse_args()

    if not os.path.exists(args.target):
        raise SystemExit(f"Target does not exist: {args.target}")

    scanner = FOSSCHERUBScanner(None, args.model_path or None)
    df = scanner.scan_path(args.target)
    if df.empty:
        print("No vulnerabilities found.")
        return

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = args.out or f"foss_cherub_results_{ts}.csv"
    df.to_csv(out_file, index=False)
    print(f"Scan complete. Results: {out_file}")


__all__ = ["FOSSCHERUBScanner", "main"]


if __name__ == "__main__":
    main()
