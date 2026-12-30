"""Interactive menu launcher so users never need to memorize CLI or Docker flags."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from app.services.export_service import to_sarif
from app.services.range_review import review_range
from app.tui.range_data import VERSION, default_range_refs, _load_workflow_template
from crag.provider_config import ConfigService
from crag.secret_store import get_api_key
from crag.security import authorize_repo_path

console = Console()


def _detect_inference_summary() -> tuple[str, bool]:
    cfg = ConfigService().load()
    provider = str(cfg.get("chat_provider") or "none")
    if provider == "none":
        return "[yellow]Offline fallback (no AI configured)[/yellow]", False
    if provider in ("gemini", "openai", "anthropic"):
        if not cfg.get("external_provider_enabled"):
            return f"[yellow]{provider} disabled in settings (fallback active)[/yellow]", False
        if not get_api_key(provider):
            return f"[yellow]{provider} (no API key found — fallback active)[/yellow]", False
    return f"[green]{provider} ({cfg.get('chat_model') or 'default'})[/green]", True


def _render_menu(repo_path: str, base_ref: str, head_ref: str, status_line: str) -> None:
    table = Table(show_header=False, box=None, padding=(0, 1))
    table.add_column("Key", style="bold cyan", width=4)
    table.add_column("Action", style="bold white")
    table.add_column("Description", style="dim")
    table.add_row("[1]", "PR & Commit-Range Review", f"4-view TUI ({base_ref}..{head_ref})")
    table.add_row("[2]", "Security Health Dashboard", "Full workspace TUI + AI setup wizard")
    table.add_row("[3]", "Quick Folder Scan", "Static SAST table in terminal (offline)")
    table.add_row("[4]", "Export SARIF Report", "Write foss-cherub.sarif safely")
    table.add_row("[5]", "Export GitHub Action", "Write .github/workflows/foss-cherub.yml")
    table.add_row("[6]", "Fallback & Scanner Suite", "Open View 4 (scanner status + YAML preview)")
    table.add_row("[q]", "Quit", "Exit FOSS-CHERUB")

    body = (
        f"[bold cyan]Repo:[/bold cyan] {repo_path}    "
        f"[bold cyan]Range:[/bold cyan] {base_ref}..{head_ref}\n"
        f"[bold cyan]AI:[/bold cyan]   {status_line}\n"
    )
    console.print()
    console.print(Panel(body, title=f"[bold cyan]◈ FOSS-CHERUB v{VERSION}[/bold cyan]", border_style="cyan", padding=(0, 1)))
    console.print(Panel(table, title="[bold]Choose an action (no flags needed)[/bold]", border_style="cyan", padding=(0, 1)))


def _prompt_range(repo_path: str) -> tuple[str, str]:
    def_base, def_head = default_range_refs(repo_path)
    base = Prompt.ask("  Base ref/SHA", default=def_base).strip() or def_base
    head = Prompt.ask("  Head ref/SHA", default=def_head).strip() or def_head
    return base, head


def _quick_scan(repo_path: str) -> None:
    from scanner.foss_scanner import FOSSCHERUBScanner

    scanner = FOSSCHERUBScanner(None, None)
    records = scanner.scan_records(repo_path)
    if not records:
        console.print(Panel("[bold green][OK] No static vulnerabilities detected.[/bold green]", border_style="green"))
        return
    table = Table(title=f"Static Scan Findings ({len(records)})", border_style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("CWE", style="cyan")
    table.add_column("Location")
    table.add_column("Message")
    for r in records[:50]:
        sev = str(r.get("severity") or "MEDIUM").upper()
        style = "red" if sev in ("CRITICAL", "HIGH") else ("yellow" if sev == "MEDIUM" else "cyan")
        table.add_row(f"[{style}]{sev}[/{style}]", str(r.get("cwe_id") or "—"), f"{r.get('file_path')}:{r.get('line_number')}", str(r.get("vulnerability") or ""))
    console.print(table)
    if len(records) > 50:
        console.print(f"[dim]… showing first 50 of {len(records)} findings.[/dim]")


def _export_sarif(repo_path: str, base_ref: str, head_ref: str) -> None:
    target = Path(repo_path) / "foss-cherub.sarif"
    if target.exists() and not Confirm.ask(f"  Overwrite existing [yellow]{target}[/yellow]?", default=False):
        console.print("[yellow]Cancelled SARIF export.[/yellow]")
        return
    try:
        result = review_range(repo_path, base_ref, head_ref, enable_inference=False)
        target.write_text(json.dumps(to_sarif(result), indent=2) + "\n", encoding="utf-8")
        console.print(f"[bold green][OK] Exported SARIF to {target}[/bold green] ({len(result.findings)} finding(s))")
    except Exception as exc:
        console.print(f"[bold red]Export failed:[/bold red] {exc}")


def _write_workflow(repo_path: str) -> None:
    target = Path(repo_path) / ".github" / "workflows" / "foss-cherub.yml"
    if target.exists() and not Confirm.ask(f"  Overwrite existing [yellow]{target}[/yellow]?", default=False):
        console.print("[yellow]Cancelled workflow write.[/yellow]")
        return
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_load_workflow_template(), encoding="utf-8")
        console.print(f"[bold green][OK] Wrote GitHub Action workflow to {target}[/bold green]")
    except OSError as exc:
        console.print(f"[bold red]Write failed:[/bold red] {exc}")


def run_menu(repo_path: str = ".") -> None:
    """Launch the interactive numbered menu (prints help automatically if non-TTY)."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        console.print("[yellow]Non-interactive terminal detected.[/yellow] Pass a subcommand like: [cyan]review range --base HEAD~1 --head HEAD[/cyan] or run with [cyan]docker run -it[/cyan].")
        return

    canon = authorize_repo_path(repo_path, must_exist_dir=True)
    os.chdir(canon)
    base_ref, head_ref = default_range_refs(canon)

    while True:
        status_line, llm_ready = _detect_inference_summary()
        _render_menu(canon, base_ref, head_ref, status_line)
        choice = Prompt.ask(
            "  Select option",
            choices=["1", "2", "3", "4", "5", "6", "q"],
            default="1",
        ).strip().lower()

        if choice == "q":
            console.print("[dim]Bye.[/dim]")
            return
        if choice == "1":
            b, h = _prompt_range(canon)
            base_ref, head_ref = b, h
            use_llm = False
            if llm_ready:
                use_llm = Confirm.ask("  Enable optional AI review for this range?", default=False)
            from app.tui.range_app import main as range_tui_main
            range_tui_main(canon, base=base_ref, head=head_ref, enable_inference=use_llm)
        elif choice == "2":
            from app.tui.app import main as workspace_tui_main
            workspace_tui_main(canon)
        elif choice == "3":
            _quick_scan(canon)
            Prompt.ask("\n  [dim]Press Enter to return to menu[/dim]", default="")
        elif choice == "4":
            b, h = _prompt_range(canon)
            base_ref, head_ref = b, h
            _export_sarif(canon, base_ref, head_ref)
            Prompt.ask("\n  [dim]Press Enter to return to menu[/dim]", default="")
        elif choice == "5":
            _write_workflow(canon)
            Prompt.ask("\n  [dim]Press Enter to return to menu[/dim]", default="")
        elif choice == "6":
            b, h = _prompt_range(canon)
            base_ref, head_ref = b, h
            from app.tui.range_app import main as range_tui_main
            range_tui_main(canon, base=base_ref, head=head_ref, enable_inference=False, initial_view="fallback")


def main(repo_path: Optional[str] = None) -> None:
    run_menu(repo_path or ".")


__all__ = ["main", "run_menu"]
