"""Scan command: run vulnerability scanner over a repository."""

import json
import sys
from typing import Any, List, Optional

import typer
from rich.console import Console

from app.services.scan_service import ScanService
from crag.db import CRAGDatabase
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS

scan_app = typer.Typer(help="Run vulnerability scanner over a repository")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


def _render_scan_tty(result: Any) -> None:
    console.print(f"[bold]Scan {result.scan_id}[/bold]")
    console.print(f"Repository: {result.repository_id}")
    console.print(f"Status: {result.status}")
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
    from crag.db import CRAGDatabase
    from crag.security import is_authorized_root, validate_path
    from crag.config import AUTHORIZED_ROOTS, MODEL_PATH

    if not is_authorized_root(repo_path):
        console.print(f"[red]Repository path not authorized: {repo_path}[/red]")
        console.print(f"Authorized roots: {AUTHORIZED_ROOTS}")
        raise typer.Exit(1)

    ok, canon_path = validate_path(repo_path)
    if not ok:
        console.print(f"[red]Path validation failed: {canon_path}[/red]")
        raise typer.Exit(1)

    db = CRAGDatabase()
    service = ScanService(model_path=model_path or MODEL_PATH)

    try:
        result = service.scan_path(
            repository_id=db.get_or_create_repository(canon_path),
            repository_path=canon_path,
            model_path=model_path,
        )

        if _is_piped() or output == "json":
            _render_json(
                {
                    "scan_id": result.scan_id,
                    "repository_id": result.repository_id,
                    "status": result.status,
                    "stats": result.stats,
                    "findings": [
                        {
                            "id": f.id,
                            "source": f.source,
                            "cwe_id": f.cwe_id,
                            "severity": f.severity,
                            "file_path": f.file_path,
                            "line_number": f.line_number,
                            "code_snippet": f.code_snippet,
                            "taint_flow": f.taint_flow,
                            "primary_language": f.primary_language,
                            "retrieval_state": f.retrieval_state,
                            "verification_status": f.verification_status,
                        }
                        for f in result.findings
                    ],
                }
            )
        else:
            _render_scan_tty(result)
    except Exception as e:
        import traceback

        console.print(f"[red]Scan failed: {e}[/red]")
        console.print(traceback.format_exc())
        raise typer.Exit(1)
