"""FOSS-CHERUB terminal UI application.

Full-screen interactive AI code review harness built with Textual.
Both CLI and TUI call into the shared application service layer;
neither presentation layer instantiates the scanner, CRAG pipeline,
or database adapter directly.
"""

from typing import Any, Dict, List, Optional

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container
from textual.widgets import Footer, Header

from app.services.history_service import HistoryService
from app.services.index_service import IndexService
from app.services.model_service import ModelService
from app.services.review_service import ReviewService
from app.services.scan_service import ScanService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from crag.security import is_authorized_root, validate_path
from crag.config import AUTHORIZED_ROOTS, MODEL_PATH

from app.tui.screens.home import HomeScreen
from app.tui.screens.review import ReviewScreen
from app.tui.screens.findings import FindingsScreen
from app.tui.screens.intelligence import IntelligenceScreen
from app.tui.screens.settings import SettingsScreen


class FossCherubApp(App[None]):
    """FOSS-CHERUB terminal AI code review application.

    Full-screen interactive application with five screens:
    - Home: conversational agent interface
    - Review: diff-driven and finding-driven code review
    - Findings: security findings list with filters
    - Intelligence: repository intelligence & CRAG trace
    - Settings: model & application configuration

    Both CLI and TUI call into shared application services.
    """

    TITLE = "FOSS-CHERUB — AI Code Review"
    SUB_TITLE = "Terminal-native code review harness"

    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit", show=True),
        Binding("ctrl+k", "command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "new_review", "New Review", show=True),
        Binding("f1", "help", "Help", show=True),
        Binding("ctrl+l", "switch_screen('home')", "Home", show=False),
        Binding("ctrl+r", "switch_screen('review')", "Review", show=False),
        Binding("ctrl+f", "switch_screen('findings')", "Findings", show=False),
        Binding("ctrl+i", "switch_screen('intelligence')", "Intelligence", show=False),
        Binding("ctrl+s", "switch_screen('settings')", "Settings", show=False),
    ]

    def __init__(self, repo_path: str = ".", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.repo_path = repo_path
        self._db: Optional[CRAGDatabase] = None
        self._review_service: Optional[ReviewService] = None
        self._scan_service: Optional[ScanService] = None
        self._index_service: Optional[IndexService] = None
        self._history_service: Optional[HistoryService] = None
        self._model_service: Optional[ModelService] = None

    @property
    def db(self) -> CRAGDatabase:
        """Lazy-initialize the database adapter (one per app instance)."""
        if self._db is None:
            self._db = CRAGDatabase()
        return self._db

    @property
    def review_service(self) -> ReviewService:
        """Lazy-initialize the review service."""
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

    @property
    def scan_service(self) -> ScanService:
        """Lazy-initialize the scan service."""
        if self._scan_service is None:
            self._scan_service = ScanService(model_path=MODEL_PATH or "")
        return self._scan_service

    @property
    def index_service(self) -> IndexService:
        """Lazy-initialize the index service."""
        if self._index_service is None:
            self._index_service = IndexService(db=self.db)
        return self._index_service

    @property
    def history_service(self) -> HistoryService:
        """Lazy-initialize the history service."""
        if self._history_service is None:
            self._history_service = HistoryService(db=self.db)
        return self._history_service

    @property
    def model_service(self) -> ModelService:
        """Lazy-initialize the model service."""
        if self._model_service is None:
            self._model_service = ModelService()
        return self._model_service

    def compose(self) -> ComposeResult:
        """Compose the application layout."""
        yield Header()
        yield Container(id="main-container")
        yield Footer()

    def on_mount(self) -> None:
        """Initialize the application on mount."""
        # Validate the repository path
        if not is_authorized_root(self.repo_path):
            self.notify(
                f"Repository path not authorized: {self.repo_path}",
                severity="error",
                timeout=10,
            )
            self.exit(1)
            return

        ok, canon_path = validate_path(self.repo_path)
        if not ok:
            self.notify(
                f"Path validation failed: {canon_path}",
                severity="error",
                timeout=10,
            )
            self.exit(1)
            return

        self.repo_path = canon_path

        # Start on the home screen
        self.push_screen(HomeScreen())

    def action_quit(self) -> None:
        """Quit the application."""
        self.exit()

    def action_command_palette(self) -> None:
        """Open the command palette."""
        # Command palette is handled by the focused screen or a modal
        self.notify("Command palette: use slash commands in Home screen", timeout=3)

    def action_new_review(self) -> None:
        """Start a new diff-driven review."""
        self.push_screen(ReviewScreen(repo_path=self.repo_path))

    def action_help(self) -> None:
        """Show help information."""
        self.notify(
            "Ctrl+K: Command Palette  |  Ctrl+N: New Review  |  Ctrl+Q: Quit  |  F1: Help",
            timeout=5,
        )

    def action_switch_screen(self, screen_name: str) -> None:
        """Switch to a named screen."""
        screen_map: Dict[str, Any] = {
            "home": HomeScreen(),
            "review": ReviewScreen(repo_path=self.repo_path),
            "findings": FindingsScreen(repo_path=self.repo_path),
            "intelligence": IntelligenceScreen(repo_path=self.repo_path),
            "settings": SettingsScreen(),
        }
        screen = screen_map.get(screen_name)
        if screen is not None:
            self.push_screen(screen)


def main(repo_path: str = ".") -> None:
    """Entry point for the TUI application."""
    app = FossCherubApp(repo_path=repo_path)
    app.run()
