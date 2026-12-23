"""Models command: manage LLM model providers."""

from typing import Optional

import typer
from rich.table import Table

from app.cli.output import console, emit_error, is_piped, render_json
from app.services.model_service import ModelService

models_app = typer.Typer(help="Manage LLM model providers")


@models_app.command()
def list() -> None:
    """List available model providers."""
    providers = ModelService().list_providers()
    if is_piped():
        render_json({"providers": providers})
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
    """Switch and persist the active chat provider."""
    service = ModelService()
    try:
        resolved = service.switch_provider(provider=provider, model=model, base_url=base_url, persist=True)
        console.print(f"[green]Switched to provider: {resolved['chat_provider']}[/green]")
        if model is not None:
            console.print(f"Model: {model}")
        if base_url is not None:
            console.print(f"Base URL: {base_url}")
    except Exception as exc:
        emit_error(f"[red]Failed to switch provider: {exc}[/red]")
        raise typer.Exit(1)


@models_app.command()
def status() -> None:
    """Show active model and execution mode."""
    cfg = ModelService().current_config()
    if is_piped():
        render_json(
            {
                "chat_provider": cfg["chat_provider"],
                "chat_model": cfg["chat_model"] or None,
                "chat_base_url": cfg["chat_base_url"] or None,
                "embedding_provider": cfg["embedding_provider"],
                "embedding_model": cfg["embedding_model"] or None,
                "external_provider_enabled": cfg["external_provider_enabled"],
            }
        )
    else:
        console.print("[bold]Model Configuration[/bold]")
        console.print(f"Chat provider: {cfg['chat_provider']}")
        console.print(f"Chat model: {cfg['chat_model'] or 'default'}")
        console.print(f"Embedding provider: {cfg['embedding_provider']}")
        console.print(f"Embedding model: {cfg['embedding_model'] or 'default'}")
        console.print(f"External provider: {'enabled' if cfg['external_provider_enabled'] else 'disabled'}")
