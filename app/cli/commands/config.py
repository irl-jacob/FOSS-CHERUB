"""Config command: view and modify configuration."""

import json
import sys
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from crag.config import (
    API_HOST,
    API_PORT,
    AUTHORIZED_ROOTS,
    ENABLE_EXTERNAL_PROVIDER,
    EMBEDDING_MODEL_ID,
    EMBEDDING_PROVIDER,
    LOG_LEVEL,
    MODEL_PATH,
    TOKEN_BUDGET,
    WEB_SEARCH_ENABLED,
    CHAT_PROVIDER,
    CHAT_MODEL,
    CHAT_BASE_URL,
)

config_app = typer.Typer(help="View and modify configuration")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


@config_app.command()
def show() -> None:
    """Show current configuration."""
    config = {
        "api_host": API_HOST,
        "api_port": API_PORT,
        "authorized_roots": AUTHORIZED_ROOTS,
        "model_path": MODEL_PATH,
        "embedding_provider": EMBEDDING_PROVIDER,
        "embedding_model": EMBEDDING_MODEL_ID,
        "embedding_dimensions": 384,
        "chat_provider": CHAT_PROVIDER,
        "chat_model": CHAT_MODEL,
        "chat_base_url": CHAT_BASE_URL,
        "token_budget": TOKEN_BUDGET,
        "external_provider_enabled": ENABLE_EXTERNAL_PROVIDER,
        "web_search_enabled": WEB_SEARCH_ENABLED,
        "log_level": LOG_LEVEL,
    }

    if _is_piped():
        _render_json(config)
    else:
        table = Table(title="FOSS-CHERUB Configuration")
        table.add_column("Setting", style="cyan")
        table.add_column("Value", style="green")
        for k, v in config.items():
            table.add_row(k, str(v))
        console.print(table)


@config_app.command()
def set(
    key: str = typer.Argument(..., help="Configuration key"),
    value: str = typer.Argument(..., help="Configuration value"),
) -> None:
    """Set a configuration value (stored in environment for current session)."""
    import os

    os.environ[key.upper()] = value
    console.print(f"[green]Set {key.upper()}={value}[/green]")


@config_app.command()
def roots() -> None:
    """Manage authorized repository roots."""
    if _is_piped():
        _render_json({"authorized_roots": AUTHORIZED_ROOTS})
    else:
        console.print("[bold]Authorized Repository Roots[/bold]")
        for r in AUTHORIZED_ROOTS:
            console.print(f"  {r}")
