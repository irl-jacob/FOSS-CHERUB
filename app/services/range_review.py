"""Read-only commit-range reviews shared by CLI, TUI, and CI."""
import ast
from dataclasses import asdict, dataclass, field
import html
import io
from pathlib import Path
import re
import tokenize
from typing import Callable, Optional

from crag.db import CRAGDatabase
from crag.git_reader import (
    changed_lines,
    diff_file_patch,
    diff_name_status,
    git as git,
    merge_base,
    read_blob,
    resolve_commit,
)
from crag.review import Reviewer, resolve_chat_model
from crag.security import escape_prompt_delimiters, redact_secrets
from scanner.languages import EXTENSION_TO_LANGUAGE, PYTHON_SUFFIXES
from scanner.rules import is_workflow_file, scan_source, supports_path


@dataclass(frozen=True)
class RangeFinding:
    category: str
    severity: str
    path: str
    line: int
    evidence: str
    origin: str
    rule: Optional[str] = None
    verification_status: str = "unverified"


@dataclass
class RangeCoverage:
    scanned: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    inference_errors: dict[str, str] = field(default_factory=dict)
    inference_enabled: bool = False
    model_calls: int = 0


@dataclass
class RangeReviewResult:
    base_sha: str
    head_sha: str
    comparison_sha: str
    summary: str
    coverage: RangeCoverage
    findings: list[RangeFinding] = field(default_factory=list)
    changes: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


# Preserve helper aliases for existing callers and tests.
commit = resolve_commit
blob = read_blob
configured_model = resolve_chat_model


def _crag_context_for_file(repo_path: str | Path, path: str, added: set[int]) -> list[dict]:
    """Read-only lookup of CRAG structural/import context if a repo snapshot exists."""
    try:
        db = CRAGDatabase()
        try:
            repo_row = db.get_repository_by_path(str(Path(repo_path).resolve()))
            if not repo_row:
                return []
            snapshot_id = db.resolve_snapshot_id(repo_row["id"])
            if not snapshot_id:
                return []
            units = db.get_code_units_by_path(snapshot_id, path, limit=25)
            extra_units: list[dict] = []
            seen = set()
            for u in units:
                if u["unit_type"] == "file":
                    continue
                if any(u["start_line"] <= n <= u["end_line"] for n in added):
                    for neighbor in db.get_call_neighbor_units(repo_row["id"], u["id"], snapshot_id):
                        if neighbor["id"] not in seen and neighbor["path"] != path:
                            seen.add(neighbor["id"])
                            extra_units.append({
                                "path": neighbor["path"],
                                "start": neighbor["start_line"],
                                "end": neighbor["end_line"],
                                "source": escape_prompt_delimiters(redact_secrets(neighbor.get("content", ""))),
                            })
            for imp_unit in db.get_imported_units_for_file(repo_row["id"], path, snapshot_id):
                if imp_unit["id"] not in seen and imp_unit["path"] != path:
                    seen.add(imp_unit["id"])
                    extra_units.append({
                        "path": imp_unit["path"],
                        "start": imp_unit["start_line"],
                        "end": imp_unit["end_line"],
                        "source": escape_prompt_delimiters(redact_secrets(imp_unit.get("content", ""))),
                    })
            return extra_units[:6]
        finally:
            db.close()
    except Exception:
        return []


def model_findings(model, path, lines, added, indexed, *, scanner_findings=None, crag_context=None):
    """Delegate changed-line LLM review to Reviewer and normalize into RangeFinding."""
    rows = Reviewer(chat_model=model).review_changed_file(
        path,
        lines,
        added,
        indexed["units"],
        scanner_findings=scanner_findings,
        crag_context=crag_context,
    )
    return {
        RangeFinding(
            row["category"],
            row["severity"],
            path,
            row["line"],
            row["evidence"],
            "llm",
            rule=row.get("rule"),
        )
        for row in rows
    }


def review_range(
    repo_path,
    base_sha,
    head_sha,
    enable_inference: bool = True,
    *,
    checkpoint: Optional[Callable[[], None]] = None,
):
    base, head = resolve_commit(repo_path, base_sha), resolve_commit(repo_path, head_sha)
    ancestor = merge_base(repo_path, base, head)
    result = RangeReviewResult(base, head, ancestor, "", RangeCoverage())
    try:
        model = configured_model(enable_inference)
    except ValueError as exc:
        model = None
        result.coverage.inference_errors["configuration"] = str(exc) or "Invalid model or endpoint configuration"
    result.coverage.inference_enabled = model is not None
    extractor = None
    indexed_by_hash = {}
    if model:
        from crag.indexing.tree_sitter_extractor import TreeSitterExtractor
        extractor = TreeSitterExtractor()

    for change in diff_name_status(repo_path, ancestor, head):
        if checkpoint:
            checkpoint()
        path = change["path"]
        status = change["status"]
        old_path = change["previous_path"]
        result.changes.append(change)
        if status == "D":
            result.coverage.skipped[path] = "deleted file"
            continue
        if not supports_path(path):
            result.coverage.skipped[path] = "unsupported language"
            continue
        suffix = Path(path).suffix.lower()
        tree = None
        try:
            data = read_blob(repo_path, head, path)
            if suffix in PYTHON_SUFFIXES:
                source = data.decode(tokenize.detect_encoding(io.BytesIO(data).readline)[0])
                tree = ast.parse(source)
            else:
                source = data.decode("utf-8", errors="strict")
        except (ValueError, SyntaxError, RecursionError, LookupError, UnicodeDecodeError) as exc:
            result.coverage.skipped[path] = str(exc) if type(exc) is ValueError else type(exc).__name__
            continue
        added = changed_lines(diff_file_patch(repo_path, ancestor, head, path, old_path))
        lines = source.split("\n")
        added.intersection_update(range(1, len(lines) + 1))
        result.coverage.scanned.append(path)
        file_scanner_findings = []
        for finding in scan_source(path, source, python_tree=tree):
            sev = (finding.severity or "HIGH").lower()
            if sev not in ("high", "medium", "low"):
                sev = "high"
            if finding.line in added:
                rf = RangeFinding("security", sev, path, finding.line, finding.message, "scanner", finding.cwe)
                result.findings.append(rf)
                file_scanner_findings.append({"line": finding.line, "cwe": finding.cwe, "message": finding.message})
            else:
                result.notes.append(f"{path}:{finding.line} — {finding.message} (outside changed lines)")
        if model and added:
            if checkpoint:
                checkpoint()
            try:
                lang = EXTENSION_TO_LANGUAGE.get(suffix) or ("yaml" if is_workflow_file(path) else "unknown")
                digest = CRAGDatabase.sha256(source)
                if digest not in indexed_by_hash:
                    if lang in EXTENSION_TO_LANGUAGE.values() and extractor is not None:
                        indexed_by_hash[digest] = extractor.extract_from_file(path, source, lang)
                    else:
                        indexed_by_hash[digest] = {"units": []}
                crag_ctx = _crag_context_for_file(repo_path, path, added)
                result.coverage.model_calls += 1
                result.findings.extend(
                    model_findings(
                        model,
                        path,
                        lines,
                        added,
                        indexed_by_hash[digest],
                        scanner_findings=file_scanner_findings,
                        crag_context=crag_ctx,
                    )
                )
            except Exception as exc:
                result.coverage.inference_errors[path] = type(exc).__name__

    rank = {"high": 0, "medium": 1, "low": 2}
    result.findings = sorted(
        set(result.findings),
        key=lambda f: (rank[f.severity], f.path, f.line, f.origin, f.evidence),
    )
    result.summary = (
        f"{len(result.changes)} changed files, {len(result.coverage.scanned)} source files scanned, "
        f"{len(result.coverage.skipped)} skipped. {len(result.findings)} findings on changed lines."
    )
    if result.coverage.inference_errors:
        count = len(result.coverage.inference_errors)
        result.summary += f" Inference incomplete for {count} item{'s' if count != 1 else ''}; see coverage."
    return result


def markdown_report(result):
    def escape(value):
        escaped = html.escape(str(value)).replace("@", "@\u200b").replace("\n", " ").replace("\r", " ")
        return re.sub(r"([\\`*_{\[\]}|!~])", r"\\\1", escaped)

    lines = [
        "## FOSS-CHERUB review",
        "",
        f"Base: `{result.base_sha}` · Head: `{result.head_sha}`",
        "",
        result.summary,
        "",
        "### Changed files",
        "",
    ]
    lines.extend(
        f"- {escape(c['status'])} {escape(c['path'])}"
        + (f" (from {escape(c['previous_path'])})" if c["previous_path"] else "")
        for c in result.changes
    )
    lines += ["", "### Findings", ""]
    if not result.findings:
        lines.append("No findings on changed lines in the completed checks.")
    for f in result.findings:
        lines.append(
            f"- **{f.severity.upper()} · {escape(f.category)}** — {escape(f.path)}:{f.line} "
            f"({escape(f.rule or f.origin)} · {escape(f.verification_status)}) — {escape(f.evidence)}"
        )
    lines += ["", "### Coverage", "", f"- Inference: {'enabled' if result.coverage.inference_enabled else 'disabled'}"]
    lines.extend(f"- Scanned {escape(p)}" for p in result.coverage.scanned)
    lines.extend(f"- Skipped {escape(p)}: {escape(reason)}" for p, reason in result.coverage.skipped.items())
    lines.extend(
        f"- Inference incomplete for {escape(p)}: {escape(reason)}"
        for p, reason in result.coverage.inference_errors.items()
    )
    if result.notes:
        lines += ["", "### Context outside changed lines", ""] + ["- " + escape(n) for n in result.notes]
    return "\n".join(lines) + "\n"
