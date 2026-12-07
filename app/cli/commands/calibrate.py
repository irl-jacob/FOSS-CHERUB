"""Calibrate command: calibrate evaluator thresholds from beta logs."""

import sys
from typing import Any, Optional

import typer
from rich.console import Console

from app.services.review_service import ReviewService
from app.services.history_service import HistoryService
from crag.db import CRAGDatabase
from crag.evaluation.calibration import calibrate_thresholds
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

calibrate_app = typer.Typer(help="Calibrate evaluator thresholds from beta logs")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    import json

    console.print(json.dumps(data, indent=2, default=str))


@calibrate_app.command()
def calibrate(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    target_recall: float = typer.Option(0.80, "--target-recall", help="Target recall for calibration"),
) -> None:
    """Calibrate evaluator thresholds from beta evaluation logs."""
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

    try:
        calibrated = calibrate_thresholds(
            db, repository_id=repository_id, target_recall=target_recall
        )

        if _is_piped():
            _render_json({"calibrated_thresholds": calibrated})
        else:
            console.print(f"[bold]Calibration Complete[/bold]")
            console.print(f"Repository: {repo_path}")
            console.print(f"Target recall: {target_recall}")
            console.print("")
            for key, value in calibrated.items():
                console.print(f"  {key}: {value}")
            console.print("")
            console.print("Apply these thresholds to the RetrievalEvaluator constructor.")
    except Exception as e:
        import traceback

        console.print(f"[red]Calibration failed: {e}[/red]")
        console.print(traceback.format_exc())
        raise typer.Exit(1)
