"""Export command: export a review to JSON or SARIF format."""

import json
from typing import Optional

import typer

from app.cli.output import console, emit_error, render_json
from app.services.export_service import to_json, to_sarif
from app.services.review_service import ReviewService
from crag.db import CRAGDatabase

export_app = typer.Typer(help="Export a review to JSON or SARIF format")


@export_app.command()
def export(
    review_id: str = typer.Argument(..., help="Review ID to export"),
    format: str = typer.Option("json", "--format", help="Output format: json|sarif"),
    output: Optional[str] = typer.Option(None, "--output", help="Output file path"),
) -> None:
    """Export a review to JSON or SARIF format."""
    with CRAGDatabase() as db:
        review = ReviewService(db, None).get_review(review_id)
    if not review:
        emit_error(f"[red]Review {review_id} not found[/red]")
        raise typer.Exit(1)

    data = to_sarif(review) if format == "sarif" else to_json(review)
    if output:
        with open(output, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, default=str)
        console.print(f"[green]Exported to {output}[/green]")
    else:
        render_json(data)
