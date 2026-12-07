"""Export command: export a review to JSON or SARIF format."""

import json
import sys
from typing import Any, Dict, List, Optional

import typer
from rich.console import Console

from app.services.review_service import ReviewService
from app.services.history_service import HistoryService
from crag.db import CRAGDatabase
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

export_app = typer.Typer(help="Export a review to JSON or SARIF format")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


def _to_sarif(review: Any) -> Dict[str, Any]:
    """Convert a review result to SARIF format."""
    runs = []
    results = []

    llm = review.llm_review
    level = "warning"
    if llm.verdict == "vulnerable":
        level = "error"
    elif llm.verdict == "false_positive":
        level = "none"

    for citation in review.evidence_citations:
        # citation format: repo_id:path:start_line-end_line
        parts = citation.split(":")
        if len(parts) >= 3:
            path = parts[1]
            line_parts = parts[2].split("-")
            start_line = int(line_parts[0]) if line_parts[0].isdigit() else 1
            end_line = int(line_parts[1]) if len(line_parts) > 1 and line_parts[1].isdigit() else start_line

            results.append(
                {
                    "ruleId": review.llm_review.verdict or "uncertain",
                    "level": level,
                    "message": {
                        "text": review.llm_review.reasoning or "No reasoning provided"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": path},
                                "region": {
                                    "startLine": start_line,
                                    "endLine": end_line,
                                },
                            }
                        }
                    ],
                }
            )

    runs.append(
        {
            "tool": {"driver": {"name": "FOSS-CHERUB", "version": "2.0.0"}},
            "results": results,
        }
    )

    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif-2.1.0/csprd01/schemas/sarif-2.1.0-rschema.json",
        "version": "2.1.0",
        "runs": runs,
    }


@export_app.command()
def export(
    review_id: str = typer.Argument(..., help="Review ID to export"),
    format: str = typer.Option("json", "--format", help="Output format: json|sarif"),
    output: Optional[str] = typer.Option(None, "--output", help="Output file path"),
) -> None:
    """Export a review to JSON or SARIF format."""
    from app.services.history_service import HistoryService
    from crag.db import CRAGDatabase

    db = CRAGDatabase()
    service = HistoryService(db)

    review = service.get_review(review_id)
    if not review:
        console.print(f"[red]Review {review_id} not found[/red]")
        raise typer.Exit(1)

    if format == "sarif":
        data = _to_sarif(review)
    else:
        data = {
            "review_id": review.review_id,
            "repository_id": review.repository_id,
            "repository_path": review.repository_path,
            "workflow": review.workflow,
            "retrieval_state": review.retrieval_state,
            "retrieval_score": review.retrieval_score,
            "correction_rounds": review.correction_rounds,
            "llm_review": {
                "verdict": review.llm_review.verdict,
                "confidence": review.llm_review.confidence,
                "reasoning": review.llm_review.reasoning,
                "evidence_citations": review.llm_review.evidence_citations,
                "conclusion": review.llm_review.conclusion,
                "is_supported_by_evidence": review.llm_review.is_supported_by_evidence,
            },
            "evidence_citations": review.evidence_citations,
            "evaluation": review.evaluation,
            "created_at": review.created_at,
        }

    if output:
        with open(output, "w") as f:
            json.dump(data, f, indent=2, default=str)
        console.print(f"[green]Exported to {output}[/green]")
    else:
        if _is_piped():
            _render_json(data)
        else:
            console.print(json.dumps(data, indent=2))
