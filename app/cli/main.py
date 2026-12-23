"""FOSS-CHERUB terminal CLI entry point.

Non-interactive commands for scripting and CI. When stdout is piped,
output is machine-readable (JSON/SARIF); when attached to a TTY, Rich
formatting is used.

When invoked with no arguments in an interactive terminal, launches the
Textual TUI instead.
"""

import sys

import typer

from app.cli.output import authorize_or_exit
from app.services.model_service import ModelService
from app.services.review_service import ReviewService
from app.services.scan_service import ScanService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers

app = typer.Typer(
    help="FOSS-CHERUB — Local Python security and optional LLM diff reviewer",
    no_args_is_help=True,
)


def _build_review_service(repo_path: str) -> ReviewService:
    """Build a ReviewService for an authorized repository path."""
    canon_path = authorize_or_exit(repo_path)
    db = CRAGDatabase()
    pipeline = CRAGPipeline(
        db=db,
        retrievers=_build_default_retrievers(db, canon_path),
        repo_path=canon_path,
    )
    return ReviewService(db, pipeline)


def _build_scan_service(model_path: str) -> ScanService:
    return ScanService(model_path=model_path)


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


@app.command()
def tui(repo_path: str = typer.Argument(".", help="Repository directory")) -> None:
    """Open the interactive terminal workspace."""
    from app.tui.app import main as tui_main
    tui_main(repo_path)


def main() -> None:
    """Entry point for the CLI."""
    if len(sys.argv) == 1 and sys.stdout.isatty():
        from app.tui.app import main as tui_main
        tui_main(".")
        return
    app()


if __name__ == "__main__":
    main()
