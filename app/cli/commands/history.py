"""History command: list and show review sessions."""

import typer
from rich.table import Table

from app.cli.output import authorize_or_exit, console, emit_error, is_piped, render_json
from app.services.review_service import ReviewService
from crag.db import CRAGDatabase

history_app = typer.Typer(help="List and show review sessions")


@history_app.command()
def list(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    limit: int = typer.Option(50, "--limit", help="Maximum number of reviews"),
) -> None:
    """List review sessions for a repository."""
    canon_path = authorize_or_exit(repo_path)
    with CRAGDatabase() as db:
        repository_id = db.get_or_create_repository(canon_path)
        reviews = ReviewService(db, None).list_reviews(repository_id=repository_id, limit=limit)

    if is_piped():
        render_json(
            {
                "repository_id": repository_id,
                "reviews": [
                    {
                        "id": r.review_id,
                        "workflow": r.workflow,
                        "verdict": r.llm_review.verdict,
                        "confidence": r.llm_review.confidence,
                        "verification_status": "unverified",
                        "created_at": r.created_at,
                    }
                    for r in reviews
                ],
            }
        )
    else:
        console.print(f"[bold]Review History for {repo_path}[/bold]")
        table = Table()
        table.add_column("Review ID", style="cyan")
        table.add_column("Workflow")
        table.add_column("AI verdict (unverified)", style="magenta")
        table.add_column("Confidence", style="green")
        table.add_column("Created", style="blue")
        for r in reviews:
            table.add_row(
                r.review_id,
                r.workflow,
                r.llm_review.verdict or "uncertain",
                f"{r.llm_review.confidence:.2f}" if r.llm_review.confidence else "N/A",
                r.created_at,
            )
        console.print(table)


@history_app.command()
def show(
    review_id: str = typer.Argument(..., help="Review ID to show"),
) -> None:
    """Show details of a specific review."""
    with CRAGDatabase() as db:
        review = ReviewService(db, None).get_review(review_id)
    if not review:
        emit_error(f"[red]Review {review_id} not found[/red]")
        raise typer.Exit(1)

    if is_piped():
        render_json(
            {
                "review_id": review.review_id,
                "repository_id": review.repository_id,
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
                    "is_supported_by_evidence": False,
                    "verification_status": "unverified",
                },
                "evidence_citations": review.evidence_citations,
                "evaluation": review.evaluation,
                "created_at": review.created_at,
            }
        )
    else:
        console.print(f"[bold]Review {review.review_id}[/bold]")
        console.print(f"Repository: {review.repository_path}")
        console.print(f"Workflow: {review.workflow}")
        console.print(f"Retrieval state: {review.retrieval_state}")
        console.print(f"Correction rounds: {review.correction_rounds}")
        console.print("")
        console.print("[bold cyan]AI review · unverified[/bold cyan]")
        lr = review.llm_review
        console.print(f"Verdict: {lr.verdict}")
        console.print(f"Model confidence: {lr.confidence:.2f}")
        console.print(f"Reasoning: {lr.reasoning}")
        console.print(f"Evidence citations: {', '.join(lr.evidence_citations) if lr.evidence_citations else 'none'}")
        console.print("Verification: unverified (model suggestions require human review)")
        console.print(f"Conclusion: {lr.conclusion}")
