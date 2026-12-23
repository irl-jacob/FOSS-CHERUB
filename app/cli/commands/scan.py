"""Scan command: run vulnerability scanner over a repository."""

import traceback
from typing import Any, Optional

import typer

from app.cli.output import (
    authorize_or_exit,
    console,
    emit_error,
    is_piped,
    render_result_json,
    render_sarif,
)

scan_app = typer.Typer(help="Run vulnerability scanner over a repository")


def _render_scan_tty(result: Any) -> None:
    console.print(f"[bold]Scan {result.scan_id}[/bold]")
    console.print(f"Repository: {result.repository_id}")
    console.print(f"Status: {result.status}")
    console.print(f"Engine: {result.engine}")
    console.print(f"Coverage: {result.coverage}")
    for warning in result.warnings:
        console.print(f"[yellow]Warning: {warning}[/yellow]")
    console.print("")
    console.print("[bold cyan]Findings[/bold cyan]")
    stats = result.stats
    console.print(f"Total: {stats.get('total', 0)}")
    console.print(f"Critical: {stats.get('critical', 0)}")
    console.print(f"High: {stats.get('high', 0)}")
    console.print(f"Medium: {stats.get('medium', 0)}")
    console.print(f"Low: {stats.get('low', 0)}")
    console.print("")
    for f in result.findings[:20]:
        console.print(
            f"  {f.severity or 'UNKNOWN'}  {f.cwe_id or 'N/A'}  "
            f"{f.file_path}:{f.line_number}  {f.source}"
        )
    if len(result.findings) > 20:
        console.print(f"  ... and {len(result.findings) - 20} more")


@scan_app.command()
def scan(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    model_path: Optional[str] = typer.Option(None, "--model-path", help="Path to Qwen model"),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
) -> None:
    """Scan a repository for vulnerabilities."""
    canon_path = authorize_or_exit(repo_path, must_exist_dir=True)
    try:
        from app.services.workspace import Task, Workspace
        result = Workspace(canon_path).run(Task("scan"), {"model_path": model_path})

        if output == "sarif":
            render_sarif(result)
        elif is_piped() or output == "json":
            render_result_json(result)
        else:
            _render_scan_tty(result)
    except Exception as exc:
        emit_error(f"[red]Scan failed: {exc}[/red]")
        emit_error(traceback.format_exc(), markup=False)
        raise typer.Exit(1)
