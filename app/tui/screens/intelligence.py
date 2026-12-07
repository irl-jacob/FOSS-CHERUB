"""Intelligence screen — repository intelligence and CRAG trace."""

from typing import Any, Dict, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button,
    Footer,
    Header,
    Label,
    Static,
)
from textual.binding import Binding

from crag.db import CRAGDatabase


class IntelligenceScreen(Vertical):
    """Repository intelligence and CRAG trace screen.

    Shows retrieval trace information for the last review, including which
    retrieval paths were used, RRF fusion results, and evaluation signals.
    """

    BINDINGS = [
        Binding("ctrl+q", "app.quit", "Quit", show=True),
        Binding("ctrl+k", "app.command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "app.action_new_review", "New Review", show=True),
        Binding("f1", "app.action_help", "Help", show=True),
        Binding("ctrl+h", "app.switch_screen('home')", "Home", show=False),
        Binding("ctrl+r", "app.switch_screen('review')", "Review", show=False),
        Binding("ctrl+f", "app.switch_screen('findings')", "Findings", show=False),
        Binding("ctrl+s", "app.switch_screen('settings')", "Settings", show=False),
    ]

    def __init__(self, repo_path: str = ".", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.repo_path = repo_path
        self._db: Optional[CRAGDatabase] = None

    @property
    def db(self) -> CRAGDatabase:
        if self._db is None:
            self._db = CRAGDatabase()
        return self._db

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="intelligence-container"):
            yield Label(
                "Repository Intelligence", id="intelligence-title",
                classes="screen-title",
            )
            yield Label(
                f"Repository: {self.repo_path}", id="intelligence-repo-label"
            )

            # Repository status
            with Vertical(id="repo-status-panel"):
                yield Label("Index Status", id="index-status-label")
                yield Static("—", id="index-status-value")
                yield Label("Files Indexed", id="files-indexed-label")
                yield Static("—", id="files-indexed-value")
                yield Label("Code Units", id="code-units-label")
                yield Static("—", id="code-units-value")

            # Retrieval trace
            with Vertical(id="retrieval-trace-panel"):
                yield Label("Last Retrieval Trace", id="retrieval-trace-label")
                yield Static("No retrieval trace available.", id="retrieval-trace-value")

            yield Footer()

    def on_mount(self) -> None:
        """Load repository intelligence on mount."""
        self._load_intelligence()

    def _load_intelligence(self) -> None:
        """Load repository intelligence data."""
        # TODO: connect to IndexService and HistoryService for real data
        # For now, show placeholder
        status = self.query_one("#index-status-value", Static)
        files = self.query_one("#files-indexed-value", Static)
        units = self.query_one("#code-units-value", Static)

        status.update("Not indexed")
        files.update("0")
        units.update("0")

        self.app.notify(
            "Repository intelligence — index repository to see data",
            severity="information",
            timeout=3,
        )
