"""Review command: diff-driven and finding-driven code review."""

import json
import subprocess
import sys
from typing import Any, Dict, List, Optional

import typer
from rich.console import Console

from app.services.review_service import ReviewService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

review_app = typer.Typer(help="Review code for security findings")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


def _render_review_tty(result: Any) -> None:
    console.print(f"[bold]Review {result.review_id}[/bold]")
    console.print(f"Workflow: {result.workflow}")
    console.print(f"Retrieval state: {result.retrieval_state}")
    console.print(f"Retrieval score: {result.retrieval_score:.2f}")
    console.print(f"Correction rounds: {result.correction_rounds}")
    console.print(f"Context chunks: {len(result.context)}")
    console.print("")
    console.print("[bold cyan]LLM Review[/bold cyan]")
    lr = result.llm_review
    console.print(f"Verdict: {lr.verdict}")
    console.print(f"Confidence: {lr.confidence:.2f}")
    console.print(f"Reasoning: {lr.reasoning}")
    console.print(f"Evidence citations: {', '.join(lr.evidence_citations) if lr.evidence_citations else 'none'}")
    console.print(f"Supported by evidence: {lr.is_supported_by_evidence}")
    console.print("")
    console.print(f"Scanner evidence:")
    se = result.evidence_citations
    console.print(f"  Evidence citations: {', '.join(result.evidence_citations) if result.evidence_citations else 'none'}")


def _get_git_diff(repo_path: str, staged: bool, worktree: bool, base: Optional[str]) -> str:
    if base:
        cmd = ["git", "diff", base, "HEAD"]
    elif staged:
        cmd = ["git", "diff", "--cached"]
    elif worktree:
        cmd = ["git", "diff"]
    else:
        cmd = ["git", "diff", "HEAD"]
    result = subprocess.run(cmd, cwd=repo_path, capture_output=True, text=True)
    return result.stdout


def _extract_changed_files(diff_text: str) -> List[str]:
    import re

    files: List[str] = []
    for line in diff_text.splitlines():
        m = re.match(r"^(?:\+\+\+|---) (?:a/|b/)?(.+)$", line)
        if m:
            path = m.group(1)
            if path != "/dev/null" and path not in files:
                files.append(path)
    return files


@review_app.command()
def diff(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    staged: bool = typer.Option(False, "--staged", help="Review staged git changes"),
    worktree: bool = typer.Option(False, "--worktree", help="Review working tree changes"),
    base: Optional[str] = typer.Option(None, "--base", help="Review changes against base ref"),
    diff_text: Optional[str] = typer.Option(None, "--diff-text", help="Diff text inline"),
    diff_file: Optional[str] = typer.Option(None, "--diff-file", help="Path to diff file"),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Scanner-only, skip LLM reasoning"),
) -> None:
    """Review changed code via diff (Workflow A)."""
    service = _build_review_service(repo_path)

    # Build diff text
    if diff_text:
        diff_content = diff_text
    elif diff_file:
        with open(diff_file, "r") as f:
            diff_content = f.read()
    else:
        diff_content = _get_git_diff(repo_path, staged, worktree, base)

    changed_files = _extract_changed_files(diff_content)

    result = service.review_diff_by_path(
        repo_path=repo_path,
        diff_text=diff_content,
        changed_files=changed_files,
    )

    if _is_piped() or output == "json":
        _render_json(
            {
                "review_id": result.review_id,
                "repository_id": result.repository_id,
                "workflow": result.workflow,
                "retrieval_state": result.retrieval_state,
                "retrieval_score": result.retrieval_score,
                "correction_rounds": result.correction_rounds,
                "context": [
                    {
                        "path": c.path,
                        "unit_type": c.unit_type,
                        "name": c.name,
                        "start_line": c.start_line,
                        "end_line": c.end_line,
                        "selection_reasons": c.selection_reasons,
                        "source_path": c.source_path,
                        "rank_rrf": c.rank_rrf,
                    }
                    for c in result.context
                ],
                "llm_review": {
                    "verdict": result.llm_review.verdict,
                    "confidence": result.llm_review.confidence,
                    "reasoning": result.llm_review.reasoning,
                    "evidence_citations": result.llm_review.evidence_citations,
                    "is_supported_by_evidence": result.llm_review.is_supported_by_evidence,
                },
                "evidence_citations": result.evidence_citations,
                "evaluation": result.evaluation,
            }
        )
    else:
        _render_review_tty(result)


@review_app.command()
def finding(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    finding_file: str = typer.Argument(..., help="Path to finding JSON file"),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
) -> None:
    """Review a scanner finding (Workflow B)."""
    service = _build_review_service(repo_path)

    with open(finding_file, "r") as f:
        finding = json.load(f)

    result = service.review_finding_by_path(
        repo_path=repo_path,
        finding=finding,
    )

    if _is_piped() or output == "json":
        _render_json(
            {
                "review_id": result.review_id,
                "repository_id": result.repository_id,
                "workflow": result.workflow,
                "retrieval_state": result.retrieval_state,
                "retrieval_score": result.retrieval_score,
                "correction_rounds": result.correction_rounds,
                "context": [
                    {
                        "path": c.path,
                        "unit_type": c.unit_type,
                        "name": c.name,
                        "start_line": c.start_line,
                        "end_line": c.end_line,
                        "selection_reasons": c.selection_reasons,
                        "source_path": c.source_path,
                        "rank_rrf": c.rank_rrf,
                    }
                    for c in result.context
                ],
                "llm_review": {
                    "verdict": result.llm_review.verdict,
                    "confidence": result.llm_review.confidence,
                    "reasoning": result.llm_review.reasoning,
                    "evidence_citations": result.llm_review.evidence_citations,
                    "is_supported_by_evidence": result.llm_review.is_supported_by_evidence,
                },
                "evidence_citations": result.evidence_citations,
                "evaluation": result.evaluation,
            }
        )
    else:
        _render_review_tty(result)
