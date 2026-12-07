"""Home screen — conversational agent interface.

The home screen is the default entry point. Users can enter natural language
or slash commands to start reviews, scans, index repositories, or change
settings. No unrestricted autonomous shell execution is permitted.
"""

from typing import Any, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, ScrollableContainer, Vertical
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    Markdown,
    Static,
)
from textual.binding import Binding

from app.tui.screens.review import ReviewScreen
from app.tui.screens.findings import FindingsScreen
from app.tui.screens.intelligence import IntelligenceScreen
from app.tui.screens.settings import SettingsScreen


class HomeScreen(Static):
    """Home/conversational agent screen.

    Provides a task-oriented conversational interface using existing supported
    application services. Slash commands launch the corresponding workflows.
    """

    BINDINGS = [
        Binding("ctrl+q", "app.quit", "Quit", show=True),
        Binding("ctrl+k", "app.command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "app.action_new_review", "New Review", show=True),
        Binding("f1", "app.action_help", "Help", show=True),
        Binding("ctrl+r", "app.switch_screen('review')", "Review", show=False),
        Binding("ctrl+f", "app.switch_screen('findings')", "Findings", show=False),
        Binding("ctrl+i", "app.switch_screen('intelligence')", "Intelligence", show=False),
        Binding("ctrl+s", "app.switch_screen('settings')", "Settings", show=False),
    ]

    def compose(self) -> ComposeResult:
        yield Container(
            Header(),
            Static("FOSS-CHERUB", id="title", classes="title"),
            Static("AI Code Review — Terminal Interface", id="subtitle"),
            Label("Repository: /home/jam/Projects/myapp", id="repo-label"),
            Static(
                "What would you like to do?\n"
                "Type a slash command or describe your task in plain language.",
                id="prompt",
            ),
            Input(
                placeholder="/review /scan /index /findings /config /history /help",
                id="command-input",
            ),
            ScrollableContainer(
                Static("Recent reviews:\n  No reviews yet.", id="recent-reviews"),
                id="recent-container",
            ),
            id="home-container",
        )
        yield Footer()

    def on_mount(self) -> None:
        """Focus the input on mount."""
        self.query_one("#command-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle command input submission."""
        text = event.value.strip()
        event.input.value = ""

        if not text:
            return

        # Parse slash commands
        if text.startswith("/"):
            self._handle_slash_command(text[1:].strip())
        else:
            # Natural language — treat as a review request for the current repo
            self._handle_natural_language(text)

    def _handle_slash_command(self, cmd: str) -> None:
        """Handle a slash command."""
        parts = cmd.split()
        command = parts[0].lower() if parts else ""
        args = parts[1:]

        if command in ("review", "r"):
            self.app.push_screen(ReviewScreen(repo_path=self.app.repo_path))
        elif command in ("scan", "s"):
            self.app.push_screen(ReviewScreen(repo_path=self.app.repo_path))
        elif command in ("index", "i"):
            self.app.push_screen(IntelligenceScreen(repo_path=self.app.repo_path))
        elif command in ("findings", "f"):
            self.app.push_screen(FindingsScreen(repo_path=self.app.repo_path))
        elif command in ("config", "c"):
            self.app.push_screen(SettingsScreen())
        elif command in ("history", "h"):
            self.app.push_screen(FindingsScreen(repo_path=self.app.repo_path))
        elif command in ("help", "?"):
            self.app.action_help()
        elif command in ("quit", "q", "exit"):
            self.app.action_quit()
        else:
            self.notify(f"Unknown command: /{command}", severity="warning", timeout=3)

    def _handle_natural_language(self, text: str) -> None:
        """Handle natural language input as a review request."""
        # Treat natural language as a diff review request for the current repo
        self.notify(
            f"Starting review for: {text[:60]}...",
            severity="information",
            timeout=3,
        )
        self.app.push_screen(ReviewScreen(repo_path=self.app.repo_path))


# Backward-compatible alias
Home = HomeScreen
