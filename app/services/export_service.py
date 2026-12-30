"""Portable exports shared by the CLI and workspace."""
from dataclasses import asdict
import hashlib

from crag.security import redact_secrets

_RULE_METADATA = {
    "CWE-78": ("OS Command Injection", "Dynamic command execution may allow arbitrary OS commands.", "9.0"),
    "CWE-79": ("Cross-site Scripting (XSS)", "Untrusted input concatenated into HTML or DOM sink.", "7.5"),
    "CWE-89": ("SQL Injection", "Dynamic SQL query built without bound parameters.", "9.0"),
    "CWE-94": ("Code Injection", "Untrusted input evaluated as executable script or workflow command.", "9.0"),
    "CWE-95": ("Dynamic Code Execution", "Untrusted expression passed to eval/exec/Function.", "9.0"),
    "CWE-120": ("Buffer Copy without Checking Size", "Unbounded C/C++ buffer copy function.", "8.5"),
    "CWE-134": ("Format String Vulnerability", "Non-literal format string passed to printf/fprintf.", "8.0"),
    "CWE-284": ("Improper Access Control", "Untrusted PR context used in privileged workflow.", "8.0"),
    "CWE-295": ("Improper Certificate Validation", "TLS certificate verification disabled.", "6.5"),
    "CWE-502": ("Deserialization of Untrusted Data", "Unsafe deserialization of untrusted input.", "8.5"),
    "CWE-798": ("Use of Hard-coded Credentials", "Potential hardcoded secret or credential in source.", "8.0"),
    "security": ("AI Security Suggestion", "Unverified AI security observation requiring human review.", "5.0"),
    "correctness": ("AI Correctness Suggestion", "Unverified AI correctness observation requiring human review.", "4.0"),
    "test_gap": ("AI Test Gap Suggestion", "Unverified AI test-coverage suggestion.", "2.0"),
}


def _rule_descriptor(rule_id: str) -> dict:
    title, desc, sev_score = _RULE_METADATA.get(
        rule_id,
        (rule_id, f"FOSS-CHERUB rule {rule_id}", "5.0"),
    )
    tags = ["security"]
    if rule_id.upper().startswith("CWE-") and rule_id[4:].isdigit():
        tags.append(f"external/cwe/cwe-{rule_id[4:]}")
    return {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": title},
        "fullDescription": {"text": desc},
        "help": {"text": f"{desc} Review manually before remediating."},
        "properties": {
            "tags": tags,
            "security-severity": sev_score,
        },
    }


def _fingerprint(rule_id: str, path: str, line: int) -> str:
    digest = hashlib.sha256(f"{rule_id}:{path}:{line}".encode("utf-8")).hexdigest()
    return digest[:16]


def to_json(result):
    data = asdict(result)
    if "llm_review" in data:
        data["llm_review"].update(verification_status="unverified", is_supported_by_evidence=False)
    return data


def _sarif_record(
    rule_id: str,
    level: str,
    text: str,
    path: str,
    line: int,
    origin: str,
    verification_status: str,
) -> dict:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": redact_secrets(text)},
        "partialFingerprints": {"primaryLocationLineHash/v1": _fingerprint(rule_id, path, line)},
        "properties": {"origin": origin, "verification_status": verification_status},
        "locations": [location(path, line)],
    }


def to_sarif(result):
    results = []
    properties = {}
    rule_ids: list[str] = []

    def track_rule(rule_id: str) -> str:
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        return rule_id

    if hasattr(result, "comparison_sha"):
        for finding in result.findings:
            rule_id = track_rule(finding.rule or finding.category)
            level = {"high": "error", "medium": "warning"}.get(finding.severity, "note")
            text = ("AI suggestion (unverified): " if finding.origin == "llm" else "") + finding.evidence
            results.append(_sarif_record(rule_id, level, text, finding.path, finding.line, finding.origin, "unverified"))
        properties = {
            "base_sha": result.base_sha,
            "head_sha": result.head_sha,
            "comparison_sha": result.comparison_sha,
            "coverage": asdict(result.coverage),
        }
    elif hasattr(result, "findings"):
        for finding in result.findings:
            rule_id = track_rule(finding.cwe_id or finding.source)
            level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(finding.severity, "note")
            desc = getattr(finding, "message", None) or (
                f"{finding.cwe_id} detected by {finding.source}" if finding.cwe_id else f"Finding from {finding.source}"
            )
            results.append(
                _sarif_record(rule_id, level, desc, finding.file_path, finding.line_number, "scanner", finding.verification_status)
            )
        if hasattr(result, "coverage"):
            properties = {"engine": result.engine, "coverage": result.coverage, "warnings": result.warnings}
    else:
        properties = {
            "verification_status": "unverified",
            "snapshot_id": result.evaluation.get("snapshot_id", ""),
            "retrieval_errors": result.evaluation.get("retrieval_errors", {}),
        }
        citations = (result.llm_review.evidence_citations or result.evidence_citations)
        seen_locs = set()
        for citation in citations:
            parts = citation.rsplit(":", 1)
            if len(parts) != 2:
                continue
            path = parts[0]
            if path.startswith(result.repository_id + ":"):
                path = path[len(result.repository_id) + 1:]
            start = parts[1].split("-")[0]
            if not start.isdigit():
                continue
            line_num = int(start)
            loc_key = (path, line_num)
            if loc_key in seen_locs:
                continue
            seen_locs.add(loc_key)
            rule_id = track_rule(result.llm_review.verdict or "uncertain")
            text = "AI review (unverified): " + (result.llm_review.reasoning or "No model reasoning")
            results.append(_sarif_record(rule_id, "warning", text, path, line_num, "llm", "unverified"))
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "properties": properties,
                "tool": {
                    "driver": {
                        "name": "FOSS-CHERUB",
                        "version": "1.0.0",
                        "semanticVersion": "1.0.0",
                        "informationUri": "https://github.com/irl-jacob/FOSS-CHERUB",
                        "rules": [_rule_descriptor(rid) for rid in rule_ids],
                    }
                },
                "results": results,
            }
        ],
    }


def location(path, line):
    line_num = max(1, int(line))
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": line_num, "endLine": line_num},
        }
    }
