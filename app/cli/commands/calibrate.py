"""Calibrate command: calibrate evaluator thresholds from beta logs."""

import traceback

import typer

from app.cli.output import authorize_or_exit, console, emit_error, is_piped, render_json
from crag.db import CRAGDatabase
from crag.evaluation.calibration import calibrate_thresholds

calibrate_app = typer.Typer(help="Calibrate evaluator thresholds from beta logs")


@calibrate_app.command()
def calibrate(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    target_recall: float = typer.Option(0.80, "--target-recall", help="Target recall for calibration"),
) -> None:
    """Calibrate evaluator thresholds from beta evaluation logs."""
    canon_path = authorize_or_exit(repo_path)
    try:
        with CRAGDatabase() as db:
            repository_id = db.get_or_create_repository(canon_path)
            calibrated = calibrate_thresholds(
                db, repository_id=repository_id, target_recall=target_recall
            )

        if is_piped():
            render_json({"calibrated_thresholds": calibrated})
        else:
            console.print("[bold]Calibration Complete[/bold]")
            console.print(f"Repository: {repo_path}")
            console.print(f"Target recall: {target_recall}")
            console.print("")
            for key, value in calibrated.items():
                console.print(f"  {key}: {value}")
            console.print("")
            console.print("Apply these thresholds to the RetrievalEvaluator constructor.")
    except Exception as exc:
        emit_error(f"[red]Calibration failed: {exc}[/red]")
        emit_error(traceback.format_exc(), markup=False)
        raise typer.Exit(1)
