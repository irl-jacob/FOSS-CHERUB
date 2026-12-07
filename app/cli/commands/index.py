"""Index command: index a repository for CRAG retrieval."""

import json
import sys
from typing import Any, Optional

import typer
from rich.console import Console

from app.services.index_service import IndexService
from crag.db import CRAGDatabase
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

index_app = typer.Typer(help="Index a repository for CRAG retrieval")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


@index_app.command()
def index(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    snapshot_type: str = typer.Option(
        "HEAD",
        "--snapshot-type",
        help="Snapshot type: HEAD, INDEX, WORKING_TREE, UNTRACKED",
    ),
    force_full: bool = typer.Option(False, "--force-full", help="Force full reindex"),
) -> None:
    """Index a repository for CRAG retrieval."""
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
    service = IndexService(db)

    try:
        result = service.index_repository(
            repo_path=canon_path,
            snapshot_type=snapshot_type,
            force_full=force_full,
        )

        if _is_piped():
            _render_json(
                {
                    "repository_id": result.repository_id,
                    "snapshot_id": result.snapshot_id,
                    "snapshot_type": result.snapshot_type,
                    "files_total": result.files_total,
                    "files_indexed": result.files_indexed,
                    "files_skipped": result.files_skipped,
                    "files_deleted": result.files_deleted,
                    "units_created": result.units_created,
                    "symbols_created": result.symbols_created,
                    "imports_created": result.imports_created,
                    "calls_created": result.calls_created,
                    "fts_rows": result.fts_rows,
                }
            )
        else:
            console.print(f"[bold]Index {result.snapshot_id}[/bold]")
            console.print(f"Repository: {result.repository_id}")
            console.print(f"Snapshot type: {result.snapshot_type}")
            console.print(f"Files indexed: {result.files_indexed}/{result.files_total}")
            console.print(f"Files skipped: {result.files_skipped}")
            console.print(f"Files deleted: {result.files_deleted}")
            console.print(f"Units created: {result.units_created}")
            console.print(f"Symbols created: {result.symbols_created}")
            console.print(f"Imports created: {result.imports_created}")
            console.print(f"Calls created: {result.calls_created}")
            console.print(f"FTS rows: {result.fts_rows}")
    except Exception as e:
        import traceback

        console.print(f"[red]Index failed: {e}[/red]")
        console.print(traceback.format_exc())
        raise typer.Exit(1)
