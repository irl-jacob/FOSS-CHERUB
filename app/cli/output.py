"""Shared CLI output formatting and repository authorization helpers."""
import json
import sys
from typing import Any

from rich.console import Console
import typer

from app.services.export_service import to_json, to_sarif
from crag.security import authorize_repo_path

console = Console()
err_console = Console(stderr=True)


def is_piped() -> bool:
    """Return True when stdout is not attached to a TTY."""
    return not sys.stdout.isatty()


def render_json(data: Any) -> None:
    """Print deterministic JSON for any serializable object."""
    print(json.dumps(data, indent=2, default=str))


def render_sarif(result: Any) -> None:
    """Print SARIF 2.1.0 representation of a scan, review, or range result."""
    render_json(to_sarif(result))


def render_result_json(result: Any) -> None:
    """Print JSON representation of a dataclass result via ``export_service``."""
    render_json(to_json(result))


def emit_error(message: str, *, markup: bool = True) -> None:
    """Write a diagnostic message to stderr without polluting stdout."""
    err_console.print(message, markup=markup)


def authorize_or_exit(repo_path: str, *, must_exist_dir: bool = False) -> str:
    """Authorize ``repo_path`` through ``crag.security`` or exit with code 1."""
    try:
        return authorize_repo_path(repo_path, must_exist_dir=must_exist_dir)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc


__all__ = [
    "console",
    "err_console",
    "is_piped",
    "render_json",
    "render_sarif",
    "render_result_json",
    "emit_error",
    "authorize_or_exit",
]
