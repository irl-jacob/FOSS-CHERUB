"""Models command: manage LLM model providers."""

import json
import sys
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from app.services.model_service import ModelService

models_app = typer.Typer(help="Manage LLM model providers")
console = Console()


def _is_piped() -> bool:
    return not sys.stdout.isatty()


def _render_json(data: Any) -> None:
    console.print(json.dumps(data, indent=2, default=str))


@models_app.command()
def list() -> None:
    """List available model providers."""
    service = ModelService()
    providers = service.list_providers()

    if _is_piped():
        _render_json({"providers": providers})
    else:
        table = Table(title="Model Providers")
        table.add_column("Provider", style="cyan")
        table.add_column("Type")
        table.add_column("External")
        table.add_column("Active Chat")
        table.add_column("Active Embedding")
        for p in providers:
            table.add_row(
                p["name"],
                p["type"],
                "yes" if p["external"] else "no",
                "yes" if p["active_chat"] else "no",
                "yes" if p["active_embedding"] else "no",
            )
        console.print(table)


@models_app.command()
def switch(
    provider: str = typer.Argument(..., help="Provider: ollama, openai-compat, qwen-local"),
    model: Optional[str] = typer.Option(None, "--model", help="Model name"),
    base_url: Optional[str] = typer.Option(None, "--base-url", help="Provider base URL"),
) -> None:
    """Switch the active chat provider."""
    service = ModelService()
    try:
        service.switch_provider(provider=provider, model=model, base_url=base_url)
        console.print(f"[green]Switched to provider: {provider}[/green]")
        if model:
            console.print(f"Model: {model}")
        if base_url:
            console.print(f"Base URL: {base_url}")
    except Exception as e:
        console.print(f"[red]Failed to switch provider: {e}[/red]")
        raise typer.Exit(1)


@models_app.command()
def status() -> None:
    """Show active model and execution mode."""
    service = ModelService()

    if _is_piped():
        _render_json(
            {
                "chat_provider": service.chat_provider,
                "chat_model": service.chat_model,
                "chat_base_url": service.chat_base_url,
                "embedding_provider": service.embedding_provider,
                "embedding_model": service.embedding_model,
                "external_provider_enabled": service.external_provider_enabled,
            }
        )
    else:
        console.print(f"[bold]Model Configuration[/bold]")
        console.print(f"Chat provider: {service.chat_provider}")
        console.print(f"Chat model: {service.chat_model or 'default'}")
        console.print(f"Embedding provider: {service.embedding_provider}")
        console.print(f"Embedding model: {service.embedding_model or 'default'}")
        console.print(f"External provider: {'enabled' if service.external_provider_enabled else 'disabled'}")
