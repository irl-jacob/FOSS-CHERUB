"""Findings screen — security findings list with filters."""

from typing import Any, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    Table,
)
from textual.binding import Binding

from app.tui.screens.review import ReviewScreen


class FindingsScreen(Vertical):
    """Security findings screen — list and filter findings."""

    BINDINGS = [
        Binding("ctrl+q", "app.quit", "Quit", show=True),
        Binding("ctrl+k", "app.command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "app.action_new_review", "New Review", show=True),
        Binding("f1", "app.action_help", "Help", show=True),
        Binding("ctrl+h", "app.switch_screen('home')", "Home", show=False),
        Binding("ctrl+r", "app.switch_screen('review')", "Review", show=False),
        Binding("ctrl+i", "app.switch_screen('intelligence')", "Intelligence", show=False),
        Binding("ctrl+s", "app.switch_screen('settings')", "Settings", show=False),
    ]

    def __init__(self, repo_path: str = ".", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.repo_path = repo_path
        self._findings: List[dict] = []

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="findings-container"):
            yield Label("Security Findings", id="findings-title", classes="screen-title")
            yield Label(
                f"Repository: {self.repo_path}", id="findings-repo-label"
            )

            with Horizontal(id="filter-bar"):
                yield Label("Severity:", id="filter-severity-label")
                yield Select(
                    [
                        ("All", "all"),
                        ("Critical", "CRITICAL"),
                        ("High", "HIGH"),
                        ("Medium", "MEDIUM"),
                        ("Low", "LOW"),
                    ],
                    value="all",
                    id="filter-severity",
                )
                yield Label("Verdict:", id="filter-verdict-label")
                yield Select(
                    [
                        ("All", "all"),
                        ("Vulnerable", "vulnerable"),
                        ("False Positive", "false_positive"),
                        ("Uncertain", "uncertain"),
                        ("Unverified", "unverified"),
                    ],
                    value="all",
                    id="filter-verdict",
                )
                yield Button(
                    "Refresh",
                    id="refresh-button",
                    variant="primary",
                )

            yield Label("Findings", id="findings-label")
            yield Table(id="findings-table")

            yield Footer()

    def on_mount(self) -> None:
        """Initialize the findings table on mount."""
        table = self.query_one("#findings-table", Table)
        table.add_column("Review ID", key="review_id")
        table.add_column("Workflow", key="workflow")
        table.add_column("Verdict", key="verdict")
        table.add_column("Confidence", key="confidence")
        table.add_column("Created", key="created_at")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "refresh-button":
            self._load_findings()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Handle filter changes."""
        self._apply_filters()

    def on_table_row_selected(self, event: Table.RowSelected) -> None:
        """Handle row selection — open the review in the Review screen."""
        row = event.row
        review_id = row[0] if row else None
        if review_id:
            self.app.push_screen(ReviewScreen(repo_path=self.repo_path))

    def _load_findings(self) -> None:
        """Load findings from the repository."""
        # TODO: connect to HistoryService to load actual reviews
        # For now, show placeholder data
        table = self.query_one("#findings-table", Table)
        table.clear()

        # Placeholder — replace with real data from HistoryService
        sample_findings = [
            ("rev-001", "diff", "vulnerable", "0.92", "2026-12-07T10:00:00"),
            ("rev-002", "finding", "false_positive", "0.85", "2026-12-07T09:30:00"),
            ("rev-003", "diff", "uncertain", "0.60", "2026-12-07T08:15:00"),
        ]
        for finding in sample_findings:
            table.add_row(*finding)

        self.app.notify(f"Loaded {len(sample_findings)} findings", timeout=2)

    def _apply_filters(self) -> None:
        """Apply severity and verdict filters to the findings table."""
        severity_select = self.query_one("#filter-severity", Select)
        verdict_select = self.query_one("#filter-verdict", Select)
        table = self.query_one("#findings-table", Table)

        severity_filter = severity_select.value
        verdict_filter = verdict_select.value

        for row in table.rows:
            row_label = row.label if hasattr(row, 'label') else ""
            # Simple filtering — in production, filter the underlying data
            table.refresh()

        self.app.notify("Filters applied", timeout=1)
