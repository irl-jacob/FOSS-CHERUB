"""Review screen — code review interface.

Supports two workflows:
- Diff-driven general review (Workflow A): user provides a diff
- Finding-driven investigation (Workflow B): user selects a finding

The LLM review result is displayed with clear separation between:
- Scanner evidence (Semgrep/AST/taint)
- Retrieved repository context (with citations)
- LLM conclusions (clearly labeled as LLM-generated, not proof)
"""

from typing import Any, Dict, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    Markdown,
    Select,
    Static,
    Tabs,
    Tab,
)
from textual.binding import Binding

from app.services.review_service import ReviewService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from crag.config import MODEL_PATH


class ReviewScreen(Vertical):
    """Code review screen — diff-driven and finding-driven review."""

    BINDINGS = [
        Binding("ctrl+q", "app.quit", "Quit", show=True),
        Binding("ctrl+k", "app.command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "app.action_new_review", "New Review", show=True),
        Binding("f1", "app.action_help", "Help", show=True),
        Binding("ctrl+h", "app.switch_screen('home')", "Home", show=False),
        Binding("ctrl+f", "app.switch_screen('findings')", "Findings", show=False),
        Binding("ctrl+i", "app.switch_screen('intelligence')", "Intelligence", show=False),
        Binding("ctrl+s", "app.switch_screen('settings')", "Settings", show=False),
        Binding("ctrl+e", "expand_evidence", "Expand Evidence", show=True),
    ]

    def __init__(self, repo_path: str = ".", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.repo_path = repo_path
        self._db: Optional[CRAGDatabase] = None
        self._review_service: Optional[ReviewService] = None

    @property
    def db(self) -> CRAGDatabase:
        if self._db is None:
            self._db = CRAGDatabase()
        return self._db

    @property
    def review_service(self) -> ReviewService:
        if self._review_service is None:
            self._review_service = ReviewService(
                db=self.db,
                pipeline=CRAGPipeline(
                    db=self.db,
                    retrievers=_build_default_retrievers(self.db, self.repo_path),
                    repo_path=self.repo_path,
                ),
            )
        return self._review_service

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="review-container"):
            yield Label("Code Review", id="review-title", classes="screen-title")
            yield Label(
                f"Repository: {self.repo_path}", id="review-repo-label"
            )

            with Tabs(initial="diff"):
                yield Tab("Diff Review", id="tab-diff")
                yield Tab("Finding Review", id="tab-finding")
                yield Tab("Review History", id="tab-history")

            # Diff review panel
            with Vertical(id="diff-panel", classes="review-panel active"):
                yield Label("Diff Input", id="diff-label")
                yield Input(
                    placeholder="Paste a unified diff here...",
                    id="diff-input",
                    multiline=True,
                )
                yield Label("Changed Files (comma-separated)", id="changed-files-label")
                yield Input(
                    placeholder="e.g. app.py,lib/utils.py",
                    id="changed-files-input",
                )
                yield Button(
                    "Review Diff",
                    id="review-diff-button",
                    variant="primary",
                )

            # Finding review panel (hidden by default)
            with Vertical(id="finding-panel", classes="review-panel hidden"):
                yield Label("Finding JSON", id="finding-label")
                yield Input(
                    placeholder="Paste finding JSON or path to finding file...",
                    id="finding-input",
                    multiline=True,
                )
                yield Button(
                    "Review Finding",
                    id="review-finding-button",
                    variant="primary",
                )

            # Review results
            with Vertical(id="results-panel", classes="results-panel hidden"):
                yield Label("Review Results", id="results-label")

                yield Label("Verdict", id="verdict-label")
                yield Static("—", id="verdict-value", classes="result-value")

                yield Label("Confidence", id="confidence-label")
                yield Static("—", id="confidence-value", classes="result-value")

                yield Label("Reasoning", id="reasoning-label")
                yield Static("—", id="reasoning-value", classes="result-value")

                yield Label("Evidence Citations", id="citations-label")
                yield Static("—", id="citations-value", classes="result-value")

                yield Label("Supported by Evidence", id="supported-label")
                yield Static("—", id="supported-value", classes="result-value")

                yield Label("LLM Conclusion", id="conclusion-label")
                yield Static("—", id="conclusion-value", classes="result-value")

                yield Button(
                    "Expand Evidence",
                    id="expand-evidence-button",
                    variant="default",
                )

            yield Footer()

    def on_mount(self) -> None:
        """Focus the diff input on mount."""
        self.query_one("#diff-input", Input).focus()

    def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        """Switch between diff and finding review panels."""
        tab_id = event.tab.id
        diff_panel = self.query_one("#diff-panel")
        finding_panel = self.query_one("#finding-panel")
        results_panel = self.query_one("#results-panel")

        if tab_id == "tab-diff":
            diff_panel.remove_class("hidden")
            diff_panel.add_class("active")
            finding_panel.remove_class("active")
            finding_panel.add_class("hidden")
            results_panel.remove_class("active")
            results_panel.add_class("hidden")
        elif tab_id == "tab-finding":
            finding_panel.remove_class("hidden")
            finding_panel.add_class("active")
            diff_panel.remove_class("active")
            diff_panel.add_class("hidden")
            results_panel.remove_class("active")
            results_panel.add_class("hidden")
        elif tab_id == "tab-history":
            # TODO: implement history view
            self.app.notify("History view coming soon", timeout=3)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        button_id = event.button.id

        if button_id == "review-diff-button":
            self._run_diff_review()
        elif button_id == "review-finding-button":
            self._run_finding_review()
        elif button_id == "expand-evidence-button":
            self.action_expand_evidence()

    def _run_diff_review(self) -> None:
        """Run a diff-driven review."""
        diff_input = self.query_one("#diff-input", Input)
        changed_files_input = self.query_one("#changed-files-input", Input)

        diff_text = diff_input.value.strip()
        changed_files_str = changed_files_input.value.strip()
        changed_files = (
            [f.strip() for f in changed_files_str.split(",") if f.strip()]
            if changed_files_str
            else []
        )

        if not diff_text:
            self.app.notify("Please enter a diff to review", severity="warning", timeout=3)
            return

        self._run_review(
            diff_text=diff_text,
            changed_files=changed_files,
        )

    def _run_finding_review(self) -> None:
        """Run a finding-driven review."""
        finding_input = self.query_one("#finding-input", Input)
        finding_text = finding_input.value.strip()

        if not finding_text:
            self.app.notify(
                "Please enter finding JSON or a path to a finding file",
                severity="warning",
                timeout=3,
            )
            return

        # Try to parse as JSON or load from file
        import json
        import os

        finding: Dict[str, Any]
        try:
            finding = json.loads(finding_text)
        except json.JSONDecodeError:
            # Try loading from file
            if os.path.exists(finding_text):
                with open(finding_text, "r") as f:
                    finding = json.load(f)
            else:
                self.app.notify(
                    "Invalid JSON and file not found",
                    severity="error",
                    timeout=3,
                )
                return

        self._run_review_finding(finding=finding)

    def _run_review(
        self,
        diff_text: str,
        changed_files: List[str],
    ) -> None:
        """Run the review pipeline and display results."""
        # Show loading state
        self.app.notify("Running review...", timeout=0)

        try:
            result = self.review_service.review_diff_by_path(
                repo_path=self.repo_path,
                diff_text=diff_text,
                changed_files=changed_files,
            )

            # Persist the review
            self.review_service.persist_review(result)

            # Display results
            self._display_review_result(result)

        except Exception as e:
            import traceback

            self.app.notify(f"Review failed: {e}", severity="error", timeout=5)
            self.app.console.print(traceback.format_exc())

    def _run_review_finding(self, finding: Dict[str, Any]) -> None:
        """Run a finding-driven review and display results."""
        self.app.notify("Running finding review...", timeout=0)

        try:
            result = self.review_service.review_finding_by_path(
                repo_path=self.repo_path,
                finding=finding,
            )

            # Persist the review
            self.review_service.persist_review(result)

            # Display results
            self._display_review_result(result)

        except Exception as e:
            import traceback

            self.app.notify(f"Review failed: {e}", severity="error", timeout=5)
            self.app.console.print(traceback.format_exc())

    def _display_review_result(self, result: Any) -> None:
        """Display review results in the results panel."""
        results_panel = self.query_one("#results-panel")
        results_panel.remove_class("hidden")
        results_panel.add_class("active")

        # Hide input panels
        diff_panel = self.query_one("#diff-panel")
        finding_panel = self.query_one("#finding-panel")
        diff_panel.remove_class("active")
        diff_panel.add_class("hidden")
        finding_panel.remove_class("active")
        finding_panel.add_class("hidden")

        # Update result values
        verdict = self.query_one("#verdict-value", Static)
        confidence = self.query_one("#confidence-value", Static)
        reasoning = self.query_one("#reasoning-value", Static)
        citations = self.query_one("#citations-value", Static)
        supported = self.query_one("#supported-value", Static)
        conclusion = self.query_one("#conclusion-value", Static)

        llm = review = result.llm_review
        verdict.update(llm.verdict)
        confidence.update(f"{llm.confidence:.2f}")
        reasoning.update(llm.reasoning[:200] + "..." if len(llm.reasoning) > 200 else llm.reasoning)
        citations.update(", ".join(llm.evidence_citations) if llm.evidence_citations else "none")
        supported.update(str(llm.is_supported_by_evidence))
        conclusion.update(llm.conclusion)

        # Color-code the verdict
        if llm.verdict == "vulnerable":
            verdict.styles.color = "red"
        elif llm.verdict == "false_positive":
            verdict.styles.color = "green"
        else:
            verdict.styles.color = "yellow"

        self.app.notify("Review complete", severity="information", timeout=3)

    def action_expand_evidence(self) -> None:
        """Expand/collapse the evidence panel."""
        results_panel = self.query_one("#results-panel")
        if results_panel.has_class("hidden"):
            results_panel.remove_class("hidden")
            results_panel.add_class("active")
