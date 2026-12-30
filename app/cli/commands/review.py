"""Review command: diff-driven, finding-driven, and commit-range code review."""

import json
import subprocess
from typing import Any, Optional

import typer
from rich.markdown import Markdown

from app.cli.output import (
    authorize_or_exit,
    console,
    emit_error,
    is_piped,
    render_json,
    render_result_json,
    render_sarif,
)
from crag.git_reader import diff_text as git_diff_text, extract_changed_files

review_app = typer.Typer(help="Review code for security findings")


def _build_review_service(repo_path: str):
    from app.cli.main import _build_review_service as build
    return build(repo_path)


def _render_review_tty(result: Any) -> None:
    console.print(f"[bold]Review {result.review_id}[/bold]")
    console.print(f"Workflow: {result.workflow}")
    console.print(f"Retrieval state: {result.retrieval_state}")
    console.print(f"Retrieval score: {result.retrieval_score:.2f}")
    console.print(f"Correction rounds: {result.correction_rounds}")
    console.print(f"Context chunks: {len(result.context)}")
    errors = result.evaluation.get("retrieval_errors", {})
    if errors:
        console.print("Retrieval incomplete: " + ", ".join(sorted(errors)))
    console.print("")
    console.print("[bold cyan]AI review · unverified[/bold cyan]")
    lr = result.llm_review
    console.print(f"Verdict: {lr.verdict}")
    console.print(f"Model confidence: {lr.confidence:.2f}")
    console.print(f"Reasoning: {lr.reasoning}")
    console.print(f"Evidence citations: {', '.join(lr.evidence_citations) if lr.evidence_citations else 'none'}")
    console.print("Verification: unverified (model suggestions require human review)")
    console.print("")
    console.print("Retrieved snapshot evidence:")
    console.print(f"  Evidence citations: {', '.join(result.evidence_citations) if result.evidence_citations else 'none'}")


def _emit_review_result(result: Any, output: Optional[str]) -> None:
    if output == "sarif":
        render_sarif(result)
    elif is_piped() or output == "json":
        render_result_json(result)
    else:
        _render_review_tty(result)


@review_app.command()
def diff(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    staged: bool = typer.Option(False, "--staged", help="Review staged git changes"),
    worktree: bool = typer.Option(False, "--worktree", help="Review working tree changes"),
    base: Optional[str] = typer.Option(None, "--base", help="Review changes against base ref"),
    diff_text: Optional[str] = typer.Option(None, "--diff-text", help="Diff text inline"),
    diff_file: Optional[str] = typer.Option(None, "--diff-file", help="Path to diff file"),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
    no_llm: bool = typer.Option(True, "--no-llm/--llm", help="Experimental AI review is disabled by default"),
) -> None:
    """Review changed code via diff (Workflow A)."""
    service = _build_review_service(repo_path)
    try:
        with service.db.transaction():
            if diff_text:
                diff_content = diff_text
            elif diff_file:
                with open(diff_file, "r", encoding="utf-8") as handle:
                    diff_content = handle.read()
            else:
                diff_content = git_diff_text(repo_path, staged=staged, worktree=worktree, base=base)

            changed_files = extract_changed_files(diff_content)
            result = service.review_diff_by_path(
                repo_path=repo_path,
                diff_text=diff_content,
                changed_files=changed_files,
                enable_inference=not no_llm,
            )
            service.persist_review(result)
    finally:
        service.db.close()

    _emit_review_result(result, output)


@review_app.command()
def finding(
    repo_path: str = typer.Argument(..., help="Path to repository"),
    finding_file: str = typer.Argument(..., help="Path to finding JSON file"),
    output: Optional[str] = typer.Option(None, "--output", help="Output format: json|sarif"),
    no_llm: bool = typer.Option(True, "--no-llm/--llm", help="Experimental AI review is disabled by default"),
) -> None:
    """Review a scanner finding (Workflow B)."""
    service = _build_review_service(repo_path)
    try:
        with service.db.transaction():
            with open(finding_file, "r", encoding="utf-8") as handle:
                finding_payload = json.load(handle)
            result = service.review_finding_by_path(
                repo_path=repo_path,
                finding=finding_payload,
                enable_inference=not no_llm,
            )
            service.persist_review(result)
    finally:
        service.db.close()

    _emit_review_result(result, output)


@review_app.command("range")
def review_commit_range(
    base: str = typer.Option(...),
    head: str = typer.Option(...),
    repo_path: str = typer.Argument("."),
    output: str = typer.Option("terminal"),
    no_llm: bool = typer.Option(True, "--no-llm/--llm"),
    fallback: bool = typer.Option(False, "--fallback", help="Force deterministic static-only fallback view"),
    tui: bool = typer.Option(False, "--tui", help="Launch the interactive 4-view commit-range TUI"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on"),
):
    """Review immutable changes between two Git commits."""
    from app.services.range_review import markdown_report, review_range

    path = authorize_or_exit(repo_path, must_exist_dir=True)
    if tui:
        from app.tui.range_app import main as range_tui_main
        range_tui_main(
            path,
            base=base,
            head=head,
            enable_inference=(not no_llm and not fallback),
            initial_view="fallback" if fallback else None,
        )
        return
    if output not in {"json", "markdown", "sarif", "terminal"}:
        raise typer.BadParameter("Output must be json, markdown, sarif or terminal")
    if fail_on not in {None, "high", "medium", "low"}:
        raise typer.BadParameter("Fail-on must be high, medium or low")
    try:
        result = review_range(path, base, head, enable_inference=(not no_llm and not fallback))
        if output == "json":
            render_json(result.to_dict())
        elif output == "sarif":
            render_sarif(result)
        elif output == "markdown":
            typer.echo(markdown_report(result), nl=False)
        else:
            console.print(Markdown(markdown_report(result)))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        emit_error(str(exc), markup=False)
        raise typer.Exit(1)
    rank = {"high": 0, "medium": 1, "low": 2}
    if fail_on and any(rank[f.severity] <= rank[fail_on] for f in result.findings):
        raise typer.Exit(2)
