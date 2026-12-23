"""Index command: index a repository for CRAG retrieval."""

import traceback

import typer

from app.cli.output import (
    authorize_or_exit,
    console,
    emit_error,
    is_piped,
    render_result_json,
)

index_app = typer.Typer(help="Index a repository for CRAG retrieval")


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
    canon_path = authorize_or_exit(repo_path, must_exist_dir=True)
    try:
        from app.services.workspace import Task, Workspace
        result = Workspace(canon_path).run(
            Task("index"),
            {"snapshot_type": snapshot_type, "force_full": force_full},
        )
        if is_piped():
            render_result_json(result)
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
    except Exception as exc:
        emit_error(f"[red]Index failed: {exc}[/red]")
        emit_error(traceback.format_exc(), markup=False)
        raise typer.Exit(1)
