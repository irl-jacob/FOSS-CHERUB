"""Repository-scoped scanner findings, distinct from review history."""

import typer
from rich.table import Table

from app.cli.output import console, emit_error, is_piped, render_json, render_sarif
from app.services.result import FindingResult, ScanResult
from app.services.workspace import Workspace

findings_app = typer.Typer(help="List and filter security findings")


@findings_app.command()
def findings(
    repo_path: str = typer.Argument(...),
    severity: str = typer.Option(None, "--severity"),
    verdict: str = typer.Option(None, "--verdict", help="Verification status filter"),
    output: str = typer.Option(None, "--output", help="json|sarif"),
):
    """List persisted scanner findings for a repository."""
    try:
        rows = Workspace(repo_path).read()["findings"]
        rows = [
            r for r in rows
            if (not severity or (r.get("severity") or "").upper() == severity.upper())
            and (not verdict or r.get("verification_status") == verdict)
        ]
        if output == "sarif":
            fields = FindingResult.__dataclass_fields__
            scan_result = ScanResult(
                findings=[FindingResult(**{k: v for k, v in row.items() if k in fields}) for row in rows]
            )
            render_sarif(scan_result)
        elif output == "json" or is_piped():
            render_json({"findings": rows})
        else:
            table = Table(title="Security Findings")
            keys = ("severity", "file_path", "line_number", "cwe_id", "source", "verification_status")
            for key in keys:
                table.add_column(key.replace("_", " ").title())
            for row in rows:
                table.add_row(*(str(row.get(key) or "—") for key in keys))
            console.print(table)
    except Exception as exc:
        emit_error(str(exc), markup=False)
        raise typer.Exit(1) from exc
