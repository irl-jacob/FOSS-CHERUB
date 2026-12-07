"""Findings command: list and filter security findings."""

import json
import sys
from typing import Any, List, Optional

import typer
from rich.console import Console
from rich.table import Table

from app.services.review_service import ReviewService
from crag.db import CRAGDatabase
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

findings_app = typer.Typer(help="List and filter security findings")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


@findings_app.command()
def findings(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    severity: Optional[str] = typer.Option(
        None, "--severity", help="Filter by severity: CRITICAL, HIGH, MEDIUM, LOW"
    ),
    verdict: Optional[str] = typer.Option(
        None,
        "--verdict",
        help="Filter by verdict: vulnerable, false_positive, uncertain, unverified",
    ),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
) -> None:
    """List security findings for a repository."""
    from crag.db import CRAGDatabase

    if not is_authorized_root(repo_path):
        console.print(f"[red]Repository path not authorized: {repo_path}[/red]")
        console.print(f"Authorized roots: {AUTHORIZED_ROOTS}")
        raise typer.Exit(1)

    ok, canon_path = validate_path(repo_path)
    if not ok:
        console.print(f"[red]Path validation failed: {canon_path}[/red]")
        raise typer.Exit(1)

    db = CRAGDatabase()
    repository_id = db.get_or_create_repository(canon_path)
    service = ReviewService(db, None)  # pipeline not needed for listing

    try:
        reviews = service.list_reviews(repository_id=repository_id)

        findings_list = []
        for r in reviews:
            if severity and r.llm_review and r.llm_review.verdict != severity:
                continue
            if verdict and r.llm_review and r.llm_review.verdict != verdict:
                continue
            findings_list.append(
                {
                    "review_id": r.review_id,
                    "workflow": r.workflow,
                    "verdict": r.llm_review.verdict,
                    "confidence": r.llm_review.confidence,
                    "created_at": r.created_at,
                    "evidence_citations": r.evidence_citations,
                }
            )

        if _is_piped() or output == "json":
            _render_json({"findings": findings_list})
        else:
            table = Table(title="Security Findings")
            table.add_column("Review ID", style="cyan")
            table.add_column("Workflow")
            table.add_column("Verdict", style="magenta")
            table.add_column("Confidence", style="green")
            table.add_column("Created", style="blue")
            for f in findings_list:
                table.add_row(
                    f["review_id"],
                    f["workflow"],
                    f["verdict"] or "uncertain",
                    f"{f['confidence']:.2f}" if f["confidence"] else "N/A",
                    f["created_at"],
                )
            console.print(table)
    except Exception as e:
        import traceback

        console.print(f"[red]Findings list failed: {e}[/red]")
        console.print(traceback.format_exc())
        raise typer.Exit(1)
