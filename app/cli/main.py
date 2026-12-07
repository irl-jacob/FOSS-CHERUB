"""FOSS-CHERUB terminal CLI entry point.

Non-interactive commands for scripting and CI. When stdout is piped,
output is machine-readable (JSON/SARIF); when attached to a TTY, Rich
formatting is used.

When invoked with no arguments in an interactive terminal, launches the
Textual TUI instead.
"""

import sys
from typing import Any, Optional

import typer
from rich.console import Console

from app.services.review_service import ReviewService
from app.services.scan_service import ScanService
from app.services.index_service import IndexService
from app.services.history_service import HistoryService
from app.services.model_service import ModelService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS, MODEL_PATH

app = typer.Typer(
    help="FOSS-CHERUB — AI-powered code review platform",
    no_args_is_help=True,
)
console = Console()


def _is_piped() -> bool:
    """Return True if stdout is not connected to a TTY."""
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    import json as _json

    console.print(_json.dumps(data, indent=2, default=str))


def _render_text(text: str) -> None:
    console.print(text)


def _build_review_service(repo_path: str) -> ReviewService:
    """Build a ReviewService for a repository path (shared by CLI commands).

    Neither presentation layer instantiates the scanner, CRAG pipeline, or
    database adapter directly — they go through this service.
    """
    if not is_authorized_root(repo_path):
        console.print(f"[red]Repository path not authorized: {repo_path}[/red]")
        console.print(f"Authorized roots: {AUTHORIZED_ROOTS}")
        raise typer.Exit(1)

    ok, canon_path = validate_path(repo_path)
    if not ok:
        console.print(f"[red]Path validation failed: {canon_path}[/red]")
        raise typer.Exit(1)

    db = CRAGDatabase()
    pipeline = CRAGPipeline(
        db=db,
        retrievers=_build_default_retrievers(db, canon_path),
        repo_path=canon_path,
    )
    return ReviewService(db, pipeline)


def _build_scan_service(model_path: str) -> ScanService:
    return ScanService(model_path=model_path)


def _build_index_service(db: CRAGDatabase) -> IndexService:
    return IndexService(db)


def _build_history_service(db: CRAGDatabase) -> HistoryService:
    return HistoryService(db)


def _build_model_service() -> ModelService:
    return ModelService()


# Register sub-commands (imported here to avoid circular imports)
from app.cli.commands.review import review_app  # noqa: E402
from app.cli.commands.scan import scan_app  # noqa: E402
from app.cli.commands.index import index_app  # noqa: E402
from app.cli.commands.findings import findings_app  # noqa: E402
from app.cli.commands.models import models_app  # noqa: E402
from app.cli.commands.config import config_app  # noqa: E402
from app.cli.commands.history import history_app  # noqa: E402
from app.cli.commands.export import export_app  # noqa: E402
from app.cli.commands.calibrate import calibrate_app  # noqa: E402

app.add_typer(review_app, name="review")
app.add_typer(scan_app, name="scan")
app.add_typer(index_app, name="index")
app.add_typer(findings_app, name="findings")
app.add_typer(models_app, name="models")
app.add_typer(config_app, name="config")
app.add_typer(history_app, name="history")
app.add_typer(export_app, name="export")
app.add_typer(calibrate_app, name="calibrate")


def main() -> None:
    """Entry point for the CLI.

    When invoked with no arguments in an interactive terminal, launches the
    Textual TUI. Otherwise, runs the Typer CLI with subcommands.
    """
    if len(sys.argv) == 1 and sys.stdout.isatty():
        from app.tui.app import FossCherubApp

        FossCherubApp().run()
        return
    app()


if __name__ == "__main__":
    main()
