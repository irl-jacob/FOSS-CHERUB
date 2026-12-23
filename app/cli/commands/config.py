"""Config command: view and modify configuration."""

import typer
from rich.table import Table

from app.cli.output import console, emit_error, is_piped, render_json
from crag.provider_config import ConfigService, DEFAULTS, ENV
from crag.security import get_authorized_roots

config_app = typer.Typer(help="View and modify configuration")


@config_app.command()
def show() -> None:
    """Show current live configuration."""
    from crag.config import (
        API_HOST,
        API_PORT,
        EMBEDDING_DIMENSIONS,
        LOG_LEVEL,
        MODEL_PATH,
        TOKEN_BUDGET,
        WEB_SEARCH_ENABLED,
    )

    config = {
        "api_host": API_HOST,
        "api_port": API_PORT,
        "authorized_roots": get_authorized_roots(),
        "model_path": MODEL_PATH,
        "embedding_dimensions": EMBEDDING_DIMENSIONS,
        "token_budget": TOKEN_BUDGET,
        "web_search_enabled": WEB_SEARCH_ENABLED,
        "log_level": LOG_LEVEL,
    }
    config.update(ConfigService().load())
    if is_piped():
        render_json(config)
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
    """Persist a nonsecret preference. Environment values take precedence."""
    service = ConfigService()
    key = next((k for k, env in ENV.items() if env == key.upper()), key.lower())
    if key not in DEFAULTS:
        raise typer.BadParameter("Unsupported preference")
    values = service.load_saved()
    if isinstance(DEFAULTS[key], bool):
        if value.lower() not in ("true", "false"):
            raise typer.BadParameter("Use true or false")
        parsed_value: object = value.lower() == "true"
    else:
        parsed_value = value
    values[key] = parsed_value
    try:
        service.save(values)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    emit_error("Preference saved; environment overrides remain active.", markup=False)


@config_app.command()
def roots() -> None:
    """List authorized repository roots."""
    roots_list = get_authorized_roots()
    if is_piped():
        render_json({"authorized_roots": roots_list})
    else:
        console.print("[bold]Authorized Repository Roots[/bold]")
        for r in roots_list:
            console.print(f"  {r}")
