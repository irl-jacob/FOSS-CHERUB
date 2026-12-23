"""Portable exports shared by the CLI and workspace."""
from dataclasses import asdict


def to_json(result):
    data = asdict(result)
    if "llm_review" in data:
        data["llm_review"].update(verification_status="unverified", is_supported_by_evidence=False)
    return data


def to_sarif(result):
    results = []
    properties = {}
    if hasattr(result, "comparison_sha"):
        for finding in result.findings:
            level = {"high": "error", "medium": "warning"}.get(finding.severity, "note")
            results.append({
                "ruleId": finding.rule or finding.category,
                "level": level,
                "message": {"text": ("AI suggestion (unverified): " if finding.origin == "llm" else "") + finding.evidence},
                "properties": {"origin": finding.origin, "verification_status": "unverified"},
                "locations": [location(finding.path, finding.line)],
            })
        properties = {
            "base_sha": result.base_sha,
            "head_sha": result.head_sha,
            "comparison_sha": result.comparison_sha,
            "coverage": asdict(result.coverage),
        }
    elif hasattr(result, "findings"):
        for finding in result.findings:
            level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(finding.severity, "note")
            results.append({
                "ruleId": finding.cwe_id or finding.source,
                "level": level,
                "message": {"text": finding.code_snippet or finding.source},
                "locations": [location(finding.file_path, finding.line_number)],
            })
        if hasattr(result, "coverage"):
            properties = {"engine": result.engine, "coverage": result.coverage, "warnings": result.warnings}
    else:
        properties = {
            "verification_status": "unverified",
            "snapshot_id": result.evaluation.get("snapshot_id", ""),
            "retrieval_errors": result.evaluation.get("retrieval_errors", {}),
        }
        for citation in result.evidence_citations:
            parts = citation.rsplit(":", 1)
            if len(parts) != 2:
                continue
            path = parts[0]
            if path.startswith(result.repository_id + ":"):
                path = path[len(result.repository_id) + 1:]
            start = parts[1].split("-")[0]
            if not start.isdigit():
                continue
            results.append({
                "ruleId": result.llm_review.verdict or "uncertain",
                "level": "warning",
                "message": {"text": "AI review (unverified): " + (result.llm_review.reasoning or "No model reasoning")},
                "properties": {"origin": "llm", "verification_status": "unverified"},
                "locations": [location(path, int(start))],
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "properties": properties,
                "tool": {"driver": {"name": "FOSS-CHERUB", "version": "1.0.0"}},
                "results": results,
            }
        ],
    }


def location(path, line):
    return {"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": max(1, line)}}}
