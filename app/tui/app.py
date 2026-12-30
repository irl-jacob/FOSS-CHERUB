"""Persistent, beginner-first security dashboard & optional Neovim review workspace."""
from dataclasses import asdict
import json
import os
import time
from typing import Optional

from textual import work
from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Key
from textual.message import Message
from textual.suggester import SuggestFromList
from textual.theme import Theme
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Footer,
    Input,
    Label,
    Markdown,
    ProgressBar,
    RichLog,
    Select,
    Sparkline,
    Static,
    Switch,
    TextArea,
)

from app.services.advisory_lookup import AdvisoryLookupService
from app.services.correction_service import CorrectionService
from app.services.result import ReviewResult, ScanResult
from app.services.workspace import Task, Workspace
from app.tui.commands import COLON_COMMANDS, COMMANDS, COMMAND_LOOKUP, SLASH_COMMANDS
from app.tui.screens.onboarding import OnboardingModal
from app.tui.widgets.finding_card import FindingCard
from app.tui.widgets.kpi_card import KpiCard
from crag.provider_config import CHAT_PROVIDERS, ENV, ConfigService


BUFFER_SPECS = (
    ("home", "0:home"),
    ("review", "1:review.md"),
    ("findings", "2:findings.qf"),
    ("correction", "3:patch.diff"),
    ("history", "4:history.log"),
    ("intelligence", "5:crag.graph"),
    ("settings", "6:init.conf"),
)
BUFFER_LABELS = dict(BUFFER_SPECS)
BUFFER_ORDER = [name for name, _ in BUFFER_SPECS]
NUMBERED_BUFFERS = BUFFER_ORDER[1:]

SEVERITY_BADGES = {
    "CRITICAL": "[!] CRITICAL",
    "HIGH": "[▲] HIGH",
    "MEDIUM": "[•] MEDIUM",
    "LOW": "[i] LOW",
}

PROVIDER_LABELS = {
    "none": "Offline only (no AI)",
    "gemini": "Google Gemini",
    "openai": "OpenAI",
    "anthropic": "Anthropic Claude",
    "ollama": "Ollama (local)",
    "openai-compat": "OpenAI-compatible",
    "qwen-local": "Qwen (local weights)",
}

THEME_CHOICES = (
    ("Tokyo Night (default)", "tokyo-night"),
    ("Cherub Dark", "cherub"),
    ("Catppuccin Mocha", "catppuccin-mocha"),
    ("Dracula", "dracula"),
    ("Nord", "nord"),
    ("Gruvbox", "gruvbox"),
    ("Monokai", "monokai"),
    ("Solarized Dark", "solarized-dark"),
    ("Textual Dark", "textual-dark"),
    ("Textual Light", "textual-light"),
)


class Dispatch(Message):
    def __init__(self, callback, args, kwargs):
        super().__init__()
        self.callback, self.args, self.kwargs = callback, args, kwargs


class FossCherubApp(App):
    TITLE = "FOSS-CHERUB"
    CSS_PATH = "workspace.tcss"
    COMMAND_PALETTE_BINDING = "ctrl+k"
    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit"),
        Binding("ctrl+k", "command_palette", "Commands"),
        Binding("ctrl+b", "toggle_nav", "Sidebar"),
        Binding("ctrl+e", "evidence", "Source"),
        Binding("escape", "cancel_or_normal", "Back/Cancel"),
        Binding("f1", "help", "Help"),
    ]

    def __init__(
        self,
        repo_path=".",
        *,
        skip_onboarding: bool = False,
        vim_mode: Optional[bool] = None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.workspace = Workspace(repo_path)
        self.repo_path = self.workspace.repo_path
        self.config = ConfigService()
        self.skip_onboarding = skip_onboarding
        self._vim_mode_override = vim_mode
        self.vim_mode_enabled = False
        self.active_task = None
        self.started = 0
        self.data = {"findings": [], "reviews": [], "files": 0, "units": 0}
        self.selected = None
        self.citations = []
        self.last_applied = None
        self.correction_preview = None
        self.vim_mode = "READY"
        self._advisory_offline = AdvisoryLookupService(enable_network=False)

    def dispatch(self, callback, *args, **kwargs):
        self.post_message(Dispatch(callback, args, kwargs))

    def on_dispatch(self, event):
        event.callback(*event.args, **event.kwargs)

    def compose(self) -> ComposeResult:
        with Horizontal(id="header-bar"):
            yield Static("◈ FOSS-CHERUB", id="brand")
            yield Static(self.repo_path, id="repo-status", markup=False)
        with Horizontal(id="workspace"):
            with Vertical(id="navigation"):
                yield Label("NAVIGATION", classes="explorer-title")
                for command in COMMANDS:
                    if command.sidebar:
                        button_id = "nav-" + command.key if command.page else command.key
                        yield Button(command.title, id=button_id, classes="nav-button")
                yield Label(
                    "Ctrl+K commands · Ctrl+B sidebar\nCtrl+E source · F1 help",
                    id="explorer-footer",
                    classes="explorer-footer",
                )
            with Vertical(id="primary"):
                with Horizontal(id="bufferline"):
                    for idx, (page, label) in enumerate(BUFFER_SPECS):
                        classes = "buffer-tab active" if idx == 0 else "buffer-tab"
                        yield Button(label, id=f"buf-{page}", classes=classes)
                with ContentSwitcher(initial="home", id="pages"):
                    with VerticalScroll(id="home"):
                        yield Label("Security health overview", classes="page-title")
                        yield Static(
                            "Scan this folder to spot common security mistakes locally, then optionally ask AI for a plain-English check.",
                            classes="muted",
                        )
                        with Horizontal(id="kpi-row"):
                            yield KpiCard("Critical", "0", "Fix first", symbol="[!]", card_id="kpi-critical", classes="kpi-critical")
                            yield KpiCard("High", "0", "Review soon", symbol="[▲]", card_id="kpi-high", classes="kpi-high")
                            yield KpiCard("Medium", "0", "Worth a look", symbol="[•]", card_id="kpi-medium", classes="kpi-medium")
                            yield KpiCard("AI-checked", "0", "Unverified triage", symbol="[✓]", card_id="kpi-verified", classes="kpi-verified")
                        with Horizontal(classes="actions", id="home-actions"):
                            yield Button("Scan this folder", id="home-scan", variant="primary")
                            yield Button("Check with AI", id="home-verify")
                            yield Button("Setup AI", id="home-setup")
                        yield ProgressBar(total=None, show_eta=False, id="scan-progress")
                        yield Label("RECENT SCAN TREND", classes="muted")
                        yield Sparkline([], summary_function=max, id="trend-sparkline")
                        yield Label("TOP ISSUES IN PLAIN ENGLISH", classes="muted")
                        yield Static(
                            "No scan results yet. Click 'Scan this folder' to inspect this project.",
                            id="top-issues",
                            markup=False,
                        )
                    with VerticalScroll(id="review"):
                        yield Label("Review your changes", classes="page-title")
                        yield Static(
                            "Run /scan to check source files across supported languages, then open Findings to inspect each result. For diff review, leave the diff empty to review changes against HEAD.",
                            classes="muted",
                        )
                        yield Select(
                            [
                                ("Review changes", "diff"),
                                ("Investigate finding", "finding"),
                                ("Scan repository", "scan"),
                                ("Index repository", "index"),
                            ],
                            value="diff",
                            allow_blank=False,
                            id="workflow",
                        )
                        yield TextArea(id="task-input")
                        yield Input(placeholder="Review instructions (optional)", id="instructions")
                        with Horizontal(classes="actions", id="inference-controls"):
                            yield Label("Experimental AI (unverified)")
                            yield Switch(False, id="enable-inference")
                        with Horizontal(classes="actions"):
                            yield Button("Run task", id="run", variant="primary")
                            yield Button("Load staged diff", id="staged")
                        yield Label("REVIEW RESULT", classes="muted")
                        yield Markdown(
                            "Choose a workflow to begin. Results and evidence remain available while you navigate.",
                            id="result",
                        )
                    with VerticalScroll(id="findings"):
                        yield Label("Security findings", classes="page-title")
                        with Horizontal(classes="filters"):
                            yield Select(
                                [(s.title(), s) for s in ("all", "CRITICAL", "HIGH", "MEDIUM", "LOW")],
                                value="all",
                                allow_blank=False,
                                id="severity",
                            )
                            yield Input(placeholder="Filter file, CWE, source, verification…", id="finding-search")
                        yield DataTable(id="findings-table", cursor_type="row")
                        yield Static(
                            "No scans yet. Run Scan repository to populate findings.",
                            id="findings-empty",
                            classes="muted",
                        )
                        yield Button("Investigate selected finding", id="investigate", variant="primary")
                        yield FindingCard(id="finding-card")
                    with VerticalScroll(id="correction"):
                        yield Label("Code correction", classes="page-title")
                        yield Static(
                            "Select a finding, then edit a replacement for its exact source snippet. Preview the diff before applying.",
                            classes="muted",
                        )
                        yield Static("No finding selected", id="correction-target", markup=False)
                        yield TextArea(id="replacement")
                        with Horizontal(classes="actions"):
                            yield Button("Preview diff", id="preview-correction", variant="primary")
                            yield Button("Apply reviewed diff", id="apply-correction", disabled=True)
                            yield Button("Undo last apply", id="undo-correction", disabled=True)
                        yield Markdown("Select a scanner finding to begin.", id="correction-diff")
                    with Vertical(id="history"):
                        yield Label("Review history", classes="page-title")
                        yield DataTable(id="history-table", cursor_type="row")
                        yield Static("No saved reviews yet.", id="history-empty", classes="muted")
                        yield Button("Export selected review · JSON", id="export")
                        yield Input(placeholder="Export destination, e.g. review.json", id="export-path")
                    with VerticalScroll(id="intelligence"):
                        yield Label("Repository intelligence", classes="page-title")
                        yield Markdown("Loading repository statistics…", id="intelligence-content")
                        yield Button("Index repository", id="index-now", variant="primary")
                    with VerticalScroll(id="settings"):
                        yield Label("Model and application settings", classes="page-title")
                        yield Static(
                            "Edit saved preferences here. Environment variables override them at runtime. API keys are never written to this file or your project folder.",
                            classes="muted",
                        )
                        yield Static("", id="settings-overrides", classes="muted", markup=False)
                        yield Label("Chat provider")
                        yield Select(
                            [(PROVIDER_LABELS.get(s, s), s) for s in CHAT_PROVIDERS],
                            allow_blank=False,
                            id="chat-provider",
                        )
                        yield Input(placeholder="Chat model (blank uses provider default)", id="chat-model")
                        yield Input(placeholder="Chat base URL (blank uses provider default)", id="chat-base-url")
                        yield Label("Embedding provider")
                        yield Select(
                            [(s, s) for s in ("sentence-transformers", "ollama", "openai-compat")],
                            allow_blank=False,
                            id="embedding-provider",
                        )
                        yield Input(placeholder="Embedding model ID", id="embedding-model")
                        yield Label("Allow cloud / OpenAI-compatible AI providers")
                        yield Switch(id="external-provider")
                        yield Label("Look up official MITRE/NVD references online")
                        yield Switch(True, id="cve-lookup-enabled")
                        yield Label("Theme")
                        yield Select(list(THEME_CHOICES), value="tokyo-night", allow_blank=False, id="theme-select")
                        yield Label("Enable Vim-style single-key shortcuts (optional)")
                        yield Switch(False, id="vim-mode")
                        with Horizontal(classes="actions"):
                            yield Button("Save", id="save", variant="primary")
                            yield Button("Reset", id="reset")
                            yield Button("Test chat connection", id="test-provider")
                            yield Button("Setup wizard", id="open-wizard")
                yield RichLog(id="activity", wrap=True, markup=False, max_lines=100)
                with Horizontal(id="lualine"):
                    yield Static("READY", id="mode-badge")
                    yield Static("0:home", id="lualine-buffer")
                    yield Static("Ready", id="task-status", markup=False)
                    yield Static("Ln 1, Col 1", id="cursor-pos", markup=False)
                with Horizontal(id="cmdline"):
                    yield Static(":", id="cmdline-prompt")
                    yield Input(
                        placeholder="review /scan /verify /index /findings /range BASE HEAD /help (or :q)",
                        id="command-input",
                        suggester=SuggestFromList(SLASH_COMMANDS + COLON_COMMANDS),
                    )
            with Vertical(id="inspector"):
                yield Label("SOURCE & EVIDENCE", classes="inspector-title")
                yield Select([("No citations selected", "none")], value="none", allow_blank=False, id="citations")
                yield Static("Select a finding or review to inspect its source.", id="source-label", markup=False)
                yield TextArea(read_only=True, show_line_numbers=True, id="source")
                with VerticalScroll(id="evidence-details"):
                    yield Markdown(
                        "Scanner evidence, retrieved context, and AI conclusions are shown separately. AI conclusions are unverified.",
                        id="evidence",
                    )
        yield Footer()

    def _apply_theme(self, theme_name: str) -> None:
        if os.getenv("NO_COLOR"):
            return
        if theme_name in self.available_themes:
            self.theme = theme_name
        elif "tokyo-night" in self.available_themes:
            self.theme = "tokyo-night"
        else:
            self.theme = "cherub"

    def _resolve_vim_mode(self, cfg: dict) -> bool:
        if self._vim_mode_override is not None:
            return bool(self._vim_mode_override)
        env_val = os.getenv("FOSS_CHERUB_VIM_KEYS", "").strip().lower()
        if env_val in ("1", "true", "yes", "on"):
            return True
        if env_val in ("0", "false", "no", "off"):
            return False
        return bool(cfg.get("vim_mode", False))

    def on_mount(self):
        self.register_theme(
            Theme(
                name="cherub",
                primary="#7aa2f7",
                secondary="#9ece6a",
                accent="#7dcfff",
                background="#1a1b26",
                surface="#16161e",
                panel="#292e42",
                foreground="#c0caf5",
                dark=True,
            )
        )
        self.query_one("#findings-table", DataTable).add_columns(
            "Severity", "File", "Line", "CWE", "Source", "Verification"
        )
        self.query_one("#history-table", DataTable).add_columns(
            "Workflow", "AI verdict (unverified)", "Model confidence", "Created", "ID"
        )
        self.load_settings()
        cfg = self.config.load()
        self._apply_theme(str(cfg.get("theme", "tokyo-night")))
        self.vim_mode_enabled = self._resolve_vim_mode(cfg)
        self.query_one("#scan-progress", ProgressBar).display = False
        self.refresh_data()
        self.set_interval(1, self.tick)
        self.resize_layout()
        self.set_focus(None)
        self.update_mode_ui()
        if (
            not cfg.get("onboarding_completed", False)
            and not self.skip_onboarding
            and not os.getenv("FOSS_CHERUB_SKIP_ONBOARDING")
        ):
            self.call_after_refresh(self.open_onboarding)

    def open_onboarding(self) -> None:
        if any(isinstance(s, OnboardingModal) for s in self.screen_stack):
            return
        self.push_screen(OnboardingModal(self.config), self._on_onboarding_done)

    def _on_onboarding_done(self, result: Optional[dict]) -> None:
        self.load_settings()
        cfg = self.config.load()
        self._apply_theme(str(cfg.get("theme", "tokyo-night")))
        self.vim_mode_enabled = self._resolve_vim_mode(cfg)
        self.update_mode_ui()
        self.refresh_data()
        if result and result.get("scan_now") and not self.active_task:
            self.execute_command("scan")

    def get_system_commands(self, screen):
        yield from super().get_system_commands(screen)
        for command in COMMANDS:
            yield SystemCommand(
                command.title,
                command.description,
                lambda key=command.key: self.execute_command(key),
            )

    def execute_command(self, key):
        command = COMMAND_LOOKUP.get(key)
        if command is None:
            self.notify("Unknown command. Use Ctrl+K to find an action.", severity="warning")
        elif command.page:
            self.show_page(command.page)
        elif command.workflow:
            self.show_page("review")
            self.query_one("#workflow", Select).value = command.workflow
            self.start_task()
        else:
            getattr(self, command.action)()

    def action_command_palette(self):
        self.search_commands()

    def search_commands(self):
        super().action_command_palette()

    def action_switch_screen(self, name):
        self.show_page(name)

    def show_page(self, name):
        self.query_one("#pages", ContentSwitcher).current = name
        for button in self.query(".nav-button"):
            button.set_class(button.id == "nav-" + name, "selected")
        for button in self.query(".buffer-tab"):
            button.set_class(button.id == f"buf-{name}", "active")
        self.query_one("#lualine-buffer", Static).update(BUFFER_LABELS.get(name, name))
        self.query_one("#primary").display = True
        if self.size.width < 90:
            self.query_one("#inspector").display = False

    def cycle_buffer(self, delta: int) -> None:
        current = str(self.query_one("#pages", ContentSwitcher).current or "home")
        idx = BUFFER_ORDER.index(current) if current in BUFFER_ORDER else 0
        self.show_page(BUFFER_ORDER[(idx + delta) % len(BUFFER_ORDER)])

    def update_mode_ui(self) -> None:
        if not self.is_mounted:
            return
        badge = self.query_one("#mode-badge", Static)
        prompt = self.query_one("#cmdline-prompt", Static)
        footer = self.query_one("#explorer-footer", Label)
        focused = self.focused
        if self.active_task:
            mode = "RUNNING"
        elif focused is not None and focused.id == "command-input":
            mode = "COMMAND"
        elif isinstance(focused, (Input, TextArea)):
            mode = "INSERT"
        else:
            mode = "NORMAL" if self.vim_mode_enabled else "READY"
        self.vim_mode = mode
        badge.update(mode)
        badge.set_class(mode == "INSERT", "mode-insert")
        badge.set_class(mode == "COMMAND", "mode-command")
        badge.set_class(mode == "RUNNING", "mode-running")
        if mode != "COMMAND":
            prompt.update(":")
        footer.update(
            "NORMAL: j/k H/L i : /\n0-6 buffers · Esc normal"
            if self.vim_mode_enabled
            else "Ctrl+K commands · Ctrl+B sidebar\nCtrl+E source · F1 help"
        )
        self._update_cursor_pos()

    def _update_cursor_pos(self) -> None:
        if not self.is_mounted:
            return
        target = self.focused if isinstance(self.focused, TextArea) else self.query_one("#source", TextArea)
        row, col = target.cursor_location
        self.query_one("#cursor-pos", Static).update(f"Ln {row + 1}, Col {col + 1}")

    def on_descendant_focus(self, _event) -> None:
        self.update_mode_ui()

    def on_descendant_blur(self, _event) -> None:
        self.call_after_refresh(self.update_mode_ui)

    def on_text_area_selection_changed(self, _event) -> None:
        self._update_cursor_pos()

    def action_cancel_or_normal(self):
        if self.active_task:
            self.action_cancel_task()
        elif len(self.screen_stack) == 1 and self.focused is not None:
            self.set_focus(None)
            self.update_mode_ui()

    def on_key(self, event: Key) -> None:
        if not self.vim_mode_enabled:
            return
        if len(self.screen_stack) > 1:
            return
        if isinstance(self.focused, (Input, TextArea, Select)):
            return
        char = event.character
        if char == ":":
            composer = self.query_one("#command-input", Input)
            self.query_one("#cmdline-prompt", Static).update(":")
            composer.value = ""
            composer.focus()
            event.stop()
            event.prevent_default()
        elif char == "/":
            composer = self.query_one("#command-input", Input)
            self.query_one("#cmdline-prompt", Static).update("/")
            composer.value = "/"
            composer.focus()
            composer.cursor_position = 1
            event.stop()
            event.prevent_default()
        elif char == "i":
            self._focus_insert_target()
            event.stop()
            event.prevent_default()
        elif char in ("j", "k"):
            self._vim_move(1 if char == "j" else -1)
            event.stop()
            event.prevent_default()
        elif char in ("g", "G"):
            self._vim_jump_edge(top=(char == "g"))
            event.stop()
            event.prevent_default()
        elif char in ("H", "L"):
            self.cycle_buffer(-1 if char == "H" else 1)
            event.stop()
            event.prevent_default()
        elif char == "0":
            self.show_page("home")
            event.stop()
            event.prevent_default()
        elif char in ("1", "2", "3", "4", "5", "6"):
            self.show_page(NUMBERED_BUFFERS[int(char) - 1])
            event.stop()
            event.prevent_default()
        elif char == "e":
            self.action_evidence()
            event.stop()
            event.prevent_default()
        elif char == "b":
            self.action_toggle_nav()
            event.stop()
            event.prevent_default()

    def _focus_insert_target(self) -> None:
        page = str(self.query_one("#pages", ContentSwitcher).current or "home")
        targets = {
            "review": "#task-input",
            "findings": "#finding-search",
            "correction": "#replacement",
            "history": "#export-path",
            "settings": "#chat-model",
        }
        selector = targets.get(page)
        if selector:
            widget = self.query_one(selector)
            if widget.display:
                widget.focus()
                return
        self.query_one("#command-input", Input).focus()

    def _vim_move(self, delta: int) -> None:
        page = str(self.query_one("#pages", ContentSwitcher).current or "home")
        if page in ("findings", "history"):
            table_id = "#findings-table" if page == "findings" else "#history-table"
            table = self.query_one(table_id, DataTable)
            if table.row_count > 0:
                new_row = max(0, min(table.row_count - 1, table.cursor_row + delta))
                table.move_cursor(row=new_row)
            return
        scroll = self.query_one(f"#{page}")
        if isinstance(scroll, VerticalScroll):
            scroll.scroll_relative(y=delta * 3, animate=False)

    def _vim_jump_edge(self, *, top: bool) -> None:
        page = str(self.query_one("#pages", ContentSwitcher).current or "home")
        if page in ("findings", "history"):
            table_id = "#findings-table" if page == "findings" else "#history-table"
            table = self.query_one(table_id, DataTable)
            if table.row_count > 0:
                table.move_cursor(row=0 if top else table.row_count - 1)
            return
        scroll = self.query_one(f"#{page}")
        if isinstance(scroll, VerticalScroll):
            if top:
                scroll.scroll_home(animate=False)
            else:
                scroll.scroll_end(animate=False)

    def action_new_review(self):
        self.show_page("review")

    def action_toggle_nav(self):
        nav = self.query_one("#navigation")
        nav.display = not nav.display

    def action_evidence(self):
        inspector = self.query_one("#inspector")
        inspector.display = not inspector.display
        if self.size.width < 90:
            self.query_one("#primary").display = not inspector.display

    def prompt_range(self):
        composer = self.query_one("#command-input", Input)
        composer.value = "/range "
        composer.focus()
        composer.cursor_position = len(composer.value)

    def action_help(self):
        if self.vim_mode_enabled:
            msg = "NORMAL: j/k move · H/L or 0-6 tabs · i insert · : or / cmdline · Ctrl+K Commands · Ctrl+B Sidebar · Ctrl+E Source · Esc Back/Cancel"
        else:
            msg = "Click the tabs above or press Ctrl+K for commands · Ctrl+B Sidebar · Ctrl+E Source · Esc Back/Cancel · Enable Vim keys in Settings if you prefer."
        self.notify(msg, timeout=12)

    def action_cancel_task(self):
        if self.active_task:
            self.active_task.cancel.set()
            self.log_event("Cancellation requested; waiting for current operation to return")

    def action_quit(self):
        if self.active_task:
            self.action_cancel_task()
            self.notify("Waiting for task to stop safely. Quit again after it finishes.")
        else:
            self.exit()

    def on_resize(self, event):
        if self.is_mounted:
            self.call_after_refresh(self.resize_layout)

    def resize_layout(self):
        self.query_one("#navigation").display = self.size.width >= 120
        self.query_one("#inspector").display = self.size.width >= 90
        self.query_one("#primary").display = True

    def tick(self):
        if self.active_task:
            state = "Cancellation pending" if self.active_task.cancel.is_set() else "Running"
            self.query_one("#task-status", Static).update(
                f"{state} · {self.active_task.kind} · {int(time.monotonic() - self.started)}s · {self.active_task.id[:8]}"
            )

    def log_event(self, message):
        self.query_one("#activity", RichLog).write(message)

    @work(thread=True, group="refresh", exclusive=True)
    def refresh_data(self):
        try:
            data = self.workspace.read()
            self.dispatch(self.apply_data, data)
        except Exception as exc:
            self.dispatch(self.notify, str(exc), severity="error")

    def apply_data(self, data):
        self.data = data
        self.filter_findings()
        findings = data.get("findings", [])
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        verified_count = 0
        for row in findings:
            sev = str(row.get("severity") or "").upper()
            if sev in counts:
                counts[sev] += 1
            if isinstance(row.get("ai_review"), dict):
                verified_count += 1
        self.query_one("#kpi-critical", KpiCard).update_value(counts["CRITICAL"], "Fix first")
        self.query_one("#kpi-high", KpiCard).update_value(counts["HIGH"], "Review soon")
        self.query_one("#kpi-medium", KpiCard).update_value(counts["MEDIUM"], "Worth a look")
        self.query_one("#kpi-verified", KpiCard).update_value(verified_count, "Unverified triage")

        # Simple severity distribution trend line for visual overview
        spark_data = [
            counts["LOW"],
            counts["MEDIUM"],
            counts["HIGH"],
            counts["CRITICAL"],
        ]
        self.query_one("#trend-sparkline", Sparkline).data = spark_data if any(spark_data) else [0, 0, 0, 0]

        if findings:
            lines = []
            for row in findings[:5]:
                sev = str(row.get("severity") or "MEDIUM").upper()
                badge = SEVERITY_BADGES.get(sev, sev)
                cwe_info = self._advisory_offline.get_cwe_info(row.get("cwe_id"), fetch_examples=False)
                ai = row.get("ai_review") if isinstance(row.get("ai_review"), dict) else None
                summary = (
                    ai.get("one_line_summary")
                    if ai and ai.get("one_line_summary")
                    else (cwe_info.one_line_summary if cwe_info else "Potential security issue.")
                )
                lines.append(f"{badge}  {row.get('file_path')}:{row.get('line_number')} — {summary}")
            self.query_one("#top-issues", Static).update("\n".join(lines))
        else:
            self.query_one("#top-issues", Static).update(
                "No scan results yet. Click 'Scan this folder' to inspect this project."
            )

        table = self.query_one("#history-table", DataTable)
        table.clear()
        for review in data["reviews"]:
            table.add_row(
                review.workflow,
                review.llm_review.verdict,
                f"{review.llm_review.confidence:.0%}",
                review.created_at,
                review.review_id[:8],
                key=review.review_id,
            )
        self.query_one("#history-empty").display = not data["reviews"]
        trace = self.selected if isinstance(self.selected, ReviewResult) else next(iter(data["reviews"]), None)
        text = f"**Files indexed:** {data['files']}  \n**Code units:** {data['units']}\n\n"
        text += "Counts include stored snapshots.\n\n"
        if trace:
            text += (
                f"**Selected/latest review:** {trace.review_id}\n\n"
                f"Retrieval: {trace.retrieval_state or 'unavailable for older review'} · "
                f"correction rounds: {trace.correction_rounds}\n\n"
                f"```json\n{json.dumps(trace.evaluation, indent=2)}\n```"
            )
        else:
            text += "No retrieval trace yet. Index the repository, then run a review."
        self.query_one("#intelligence-content", Markdown).update(text)
        cfg = self.config.load()
        provider_label = PROVIDER_LABELS.get(cfg["chat_provider"], cfg["chat_provider"])
        ai_status = f"{provider_label} (unverified)" if cfg["chat_provider"] != "none" else "Offline only"
        self.query_one("#repo-status", Static).update(
            f"{self.repo_path}  |  AI: {ai_status}  |  {data['files']} indexed files"
        )

    def filter_findings(self):
        severity = self.query_one("#severity", Select).value
        search = self.query_one("#finding-search", Input).value.lower()
        table = self.query_one("#findings-table", DataTable)
        table.clear()
        for row in self.data["findings"]:
            if severity != "all" and str(row.get("severity", "")).upper() != severity:
                continue
            if search and search not in " ".join(str(v) for v in row.values()).lower():
                continue
            sev = str(row.get("severity") or "").upper()
            sev_cell = SEVERITY_BADGES.get(sev, str(row.get("severity") or "—"))
            verif_cell = "ai-checked (unverified)" if isinstance(row.get("ai_review"), dict) else str(row.get("verification_status") or "—")
            table.add_row(
                sev_cell,
                str(row.get("file_path") or "—"),
                str(row.get("line_number") or "—"),
                str(row.get("cwe_id") or "—"),
                str(row.get("source") or "—"),
                verif_cell,
                key=row["id"],
            )
        self.query_one("#findings-empty", Static).update("No findings match. Run a scan or adjust filters.")
        self.query_one("#findings-empty").display = table.row_count == 0

    def on_input_changed(self, event):
        if event.input.id == "finding-search":
            self.filter_findings()

    def on_select_changed(self, event):
        if event.select.id == "severity" and self.is_mounted:
            self.filter_findings()
        elif event.select.id == "citations" and isinstance(event.value, str) and event.value.isdecimal():
            index = int(event.value)
            if index < len(self.citations):
                unit = self.citations[index]
                self.inspect_source(unit.path, unit.start_line, unit.content, snapshot_id=unit.snapshot_id)
        elif event.select.id == "workflow":
            self.query_one("#task-input").display = event.value in ("diff", "finding")
            self.query_one("#instructions").display = event.value in ("diff", "finding")
            self.query_one("#staged").display = event.value == "diff"
            self.query_one("#inference-controls").display = event.value in ("diff", "finding")

    def on_input_submitted(self, event):
        if event.input.id != "command-input":
            return
        text = event.value.strip()
        event.input.value = ""
        if text.startswith(("/", ":")):
            raw = text[1:].strip()
            command = raw.split()[0] if raw else "help"
            if command == "0":
                self.show_page("home")
            elif command in ("1", "2", "3", "4", "5", "6"):
                self.show_page(NUMBERED_BUFFERS[int(command) - 1])
            elif command == "range":
                parts = raw.split()
                if (
                    len(parts) not in (3, 4)
                    or (len(parts) == 4 and parts[3] not in ("--llm", "--no-llm"))
                    or self.active_task
                ):
                    self.notify("Use /range BASE HEAD [--llm|--no-llm] while the workspace is idle")
                    return
                self.show_page("review")
                self.active_task = Task("range")
                self.started = time.monotonic()
                self.query_one("#run", Button).disabled = True
                self._set_progress_visible(True)
                self.update_mode_ui()
                self.execute_task(
                    self.active_task,
                    {
                        "base": parts[1],
                        "head": parts[2],
                        "enable_inference": len(parts) == 4 and parts[3] == "--llm",
                    },
                )
            else:
                self.execute_command(command)
        elif text:
            self.query_one("#instructions", Input).value = text
            self.show_page("review")
        self.set_focus(None)
        self.update_mode_ui()

    def _set_progress_visible(self, visible: bool) -> None:
        bar = self.query_one("#scan-progress", ProgressBar)
        bar.display = visible
        if visible:
            bar.update(total=None)

    def start_verify(self, finding_ids: Optional[list[str]] = None) -> None:
        if self.active_task:
            self.notify("A task is already running", severity="warning")
            return
        cfg = self.config.load()
        if cfg.get("chat_provider") == "none":
            self.notify("Pick an AI helper in Setup wizard first to run plain-English AI checks.", severity="warning")
            self.open_onboarding()
            return
        if not self.data.get("findings"):
            self.notify("Scan this folder first before running AI checks.", severity="warning")
            return
        task = Task("verify")
        self.active_task = task
        self.started = time.monotonic()
        self.query_one("#run", Button).disabled = True
        self._set_progress_visible(True)
        self.update_mode_ui()
        self.execute_task(task, {"finding_ids": finding_ids or []})

    def on_button_pressed(self, event):
        key = event.button.id or ""
        if key.startswith("nav-"):
            self.execute_command(key[4:])
        elif key.startswith("buf-"):
            self.show_page(key[4:])
        elif key == "refresh":
            self.execute_command("refresh")
        elif key == "run":
            self.start_task()
        elif key == "home-scan":
            self.execute_command("scan")
        elif key == "home-verify":
            self.start_verify()
        elif key in ("home-setup", "open-wizard"):
            self.open_onboarding()
        elif key == "fc-verify":
            if isinstance(self.selected, dict) and self.selected.get("id"):
                self.start_verify([str(self.selected["id"])])
            else:
                self.notify("Select a finding first")
        elif key == "fc-fix":
            if isinstance(self.selected, dict):
                ai = self.selected.get("ai_review") if isinstance(self.selected.get("ai_review"), dict) else None
                suggested = (ai.get("suggested_fix_code") if ai else None) or self.selected.get("code_snippet") or ""
                self.query_one("#correction-target", Static).update(
                    f"{self.selected['file_path']}:{self.selected['line_number']} · {self.selected.get('cwe_id') or 'CWE unknown'} · CVE unassigned"
                )
                self.query_one("#replacement", TextArea).load_text(suggested)
                self.preview_correction()
            else:
                self.notify("Select a finding first")
        elif key == "index-now":
            self.execute_command("index")
        elif key == "staged":
            self.load_staged()
        elif key == "save":
            try:
                self.config.save(self.settings_values())
                self.load_settings()
                cfg = self.config.load()
                self._apply_theme(str(cfg.get("theme", "tokyo-night")))
                self.vim_mode_enabled = self._resolve_vim_mode(cfg)
                self.update_mode_ui()
                self.notify("Preferences saved. Environment overrides remain active.")
            except Exception as exc:
                self.notify(str(exc), severity="error")
        elif key == "reset":
            self.config.reset()
            self.load_settings()
            cfg = self.config.load()
            self._apply_theme(str(cfg.get("theme", "tokyo-night")))
            self.vim_mode_enabled = self._resolve_vim_mode(cfg)
            self.update_mode_ui()
        elif key == "test-provider":
            self.test_provider(self.config.resolve(self.settings_values()))
        elif key == "investigate":
            if isinstance(self.selected, dict):
                self.query_one("#workflow", Select).value = "finding"
                self.query_one("#task-input", TextArea).load_text(json.dumps(self.selected, indent=2))
                self.show_page("review")
            else:
                self.notify("Select a finding first")
        elif key == "export":
            self.export_review()
        elif key == "preview-correction":
            self.preview_correction()
        elif key == "undo-correction" and self.last_applied:
            try:
                CorrectionService(self.repo_path).undo(self.last_applied)
                self.log_event(f"Undid correction to {self.last_applied.path}")
                self.last_applied = None
                self.query_one("#undo-correction", Button).disabled = True
            except (ValueError, OSError) as exc:
                self.notify(str(exc), severity="error")
        elif key == "apply-correction":
            self.apply_correction()

    @work(thread=True)
    def load_staged(self):
        try:
            from crag.git_reader import diff_text

            staged = diff_text(self.repo_path, staged=True, timeout=15)
            self.dispatch(self.query_one("#task-input", TextArea).load_text, staged)
        except Exception as exc:
            self.dispatch(self.notify, str(exc), severity="error")

    def start_task(self):
        if self.active_task:
            self.notify("A task is already running", severity="warning")
            return
        task = Task(str(self.query_one("#workflow", Select).value))
        self.active_task = task
        self.started = time.monotonic()
        self.query_one("#run", Button).disabled = True
        self._set_progress_visible(True)
        self.update_mode_ui()
        text = self.query_one("#task-input", TextArea).text
        payload = {
            "diff": text,
            "finding": text,
            "instructions": self.query_one("#instructions", Input).value,
            "enable_inference": self.query_one("#enable-inference", Switch).value,
        }
        self.execute_task(task, payload)

    @work(thread=True, group="task")
    def execute_task(self, task, payload):
        try:
            result = self.workspace.run(task, payload, lambda message: self.dispatch(self.log_event, message))
            self.dispatch(self.task_done, task, result, None)
        except Exception as exc:
            task.status = "cancelled" if task.cancel.is_set() else "failed"
            self.dispatch(self.task_done, task, None, str(exc))

    def task_done(self, task, result, error):
        self.active_task = None
        self.query_one("#run", Button).disabled = False
        self._set_progress_visible(False)
        self.update_mode_ui()
        self.query_one("#task-status", Static).update(
            f"{task.status.title()} · {task.kind} · {int(time.monotonic() - self.started)}s"
        )
        if error:
            self.log_event(error)
            self.notify(error, severity="warning" if task.status == "cancelled" else "error", timeout=10)
        elif task.kind == "range":
            from app.services.range_review import markdown_report

            self.query_one("#result", Markdown).update(markdown_report(result))
        elif task.kind == "verify":
            self.notify(f"AI check finished for {len(result)} issue(s). All AI results are unverified.")
            self.show_page("findings")
        elif isinstance(result, ReviewResult):
            self.display_review(result)
        else:
            self.query_one("#result", Markdown).update(
                "```json\n" + json.dumps(result if isinstance(result, dict) else asdict(result), indent=2, default=str) + "\n```"
            )
            if isinstance(result, ScanResult):
                for warning in result.warnings:
                    self.log_event(warning)
                    self.notify(warning, severity="warning", timeout=10)
        self.refresh_data()

    def on_data_table_row_selected(self, event):
        key = str(event.row_key.value)
        if event.data_table.id == "history-table":
            review = next((r for r in self.data["reviews"] if r.review_id == key), None)
            if review:
                self.display_review(review)
                self.show_page("review")
        else:
            row = next((r for r in self.data["findings"] if r["id"] == key), None)
            if row:
                self.selected = row
                self.correction_preview = None
                self.query_one("#apply-correction", Button).disabled = True
                self.query_one("#correction-target", Static).update(
                    f"{row['file_path']}:{row['line_number']} · {row.get('cwe_id') or 'CWE unknown'} · CVE unassigned"
                )
                self.query_one("#replacement", TextArea).load_text(row.get("code_snippet") or "")
                self.inspect_source(row["file_path"], row["line_number"], row.get("code_snippet") or "")
                self.query_one("#evidence", Markdown).update(
                    "**Scanner evidence**\n\n```json\n" + json.dumps(row, indent=2) + "\n```\n\nAI interpretation is unverified."
                )
                cwe_info = self._advisory_offline.get_cwe_info(row.get("cwe_id"), fetch_examples=False)
                self.query_one("#finding-card", FindingCard).show_finding(row, cwe_info=cwe_info)
                if row.get("cwe_id") and self.config.load().get("cve_lookup_enabled", True):
                    self._enrich_finding_cwe(row["id"], row.get("cwe_id"))

    @work(thread=True, group="advisory", exclusive=True)
    def _enrich_finding_cwe(self, finding_id: str, cwe_id: str) -> None:
        from crag.db import CRAGDatabase

        try:
            with CRAGDatabase() as db:
                svc = AdvisoryLookupService(db=db, enable_network=True)
                info = svc.get_cwe_info(cwe_id, fetch_examples=True)
            if info is not None:
                self.dispatch(self._apply_enriched_cwe, finding_id, info)
        except Exception:
            pass

    def _apply_enriched_cwe(self, finding_id: str, cwe_info) -> None:
        if isinstance(self.selected, dict) and self.selected.get("id") == finding_id:
            self.query_one("#finding-card", FindingCard).show_finding(self.selected, cwe_info=cwe_info)

    def display_review(self, review):
        self.selected = review
        llm = review.llm_review
        self.query_one("#result", Markdown).update(
            f"## {llm.verdict.replace('_', ' ').title()}\n\n"
            f"**Model confidence:** {llm.confidence:.0%} · **AI conclusion · unverified**\n\n"
            f"{llm.reasoning or 'Reasoning unavailable for this older review.'}\n\n"
            f"{llm.conclusion}"
        )
        errors = review.evaluation.get("retrieval_errors", {})
        if errors:
            self.log_event("Retrieval incomplete: " + ", ".join(sorted(errors)))
        self.citations = review.context
        options = [(f"{u.path}:{u.start_line}–{u.end_line}", str(i)) for i, u in enumerate(review.context)]
        select = self.query_one("#citations", Select)
        select.set_options(options or [("Context unavailable", "none")])
        select.value = "0" if options else "none"
        self.query_one("#evidence", Markdown).update(
            "**Retrieved repository context**\n\n"
            + (
                "\n\n".join(
                    f"`{u.path}:{u.start_line}` — {', '.join(u.selection_reasons)}" for u in review.context
                )
                or "Full context unavailable for this older review."
            )
            + "\n\n**Retrieval evaluation**\n\n```json\n"
            + json.dumps(review.evaluation, indent=2)
            + "\n```"
        )
        if not options:
            self.query_one("#source", TextArea).load_text("")
        else:
            unit = self.citations[0]
            self.inspect_source(unit.path, unit.start_line, unit.content, snapshot_id=unit.snapshot_id)
        self.apply_data(self.data)

    def inspect_source(self, path, line, fallback="", *, snapshot_id=None):
        if snapshot_id is not None:
            text, row = fallback, 0
            label = f"{path}:{line} · saved snapshot {snapshot_id or 'unavailable (legacy)'}"
        else:
            try:
                text, row = self.workspace.source(path, line)
                label = f"{path}:{line} · current working tree"
            except (OSError, ValueError):
                text, row = fallback, 0
                label = f"{path}:{line} · saved evidence (source unavailable)"
        area = self.query_one("#source", TextArea)
        from scanner.languages import language_for_path

        language = language_for_path(path)
        area.language = language if language in area.available_languages else None
        area.load_text(text)
        area.move_cursor((min(row, max(0, area.document.line_count - 1)), 0))
        self.query_one("#source-label", Static).update(label)

    def preview_correction(self):
        if not isinstance(self.selected, dict):
            self.notify("Select a scanner finding first", severity="warning")
            return
        try:
            finding = self.selected
            self.correction_preview = CorrectionService(self.repo_path).preview(
                finding["file_path"],
                finding.get("code_snippet") or "",
                self.query_one("#replacement", TextArea).text,
            )
            self.query_one("#correction-diff", Markdown).update(
                "```diff\n" + self.correction_preview.diff + "\n```"
            )
            self.query_one("#apply-correction", Button).disabled = False
            self.show_page("correction")
        except (OSError, UnicodeError, ValueError) as exc:
            self.correction_preview = None
            self.query_one("#apply-correction", Button).disabled = True
            self.notify(str(exc), severity="error")

    def apply_correction(self):
        if self.correction_preview is None:
            return
        try:
            CorrectionService(self.repo_path).apply(self.correction_preview)
            self.last_applied = self.correction_preview
            self.query_one("#undo-correction", Button).disabled = False
            self.log_event(f"Applied correction to {self.last_applied.path}")
            self.notify("Reviewed correction applied; run your tests and rescan")
            self.correction_preview = None
            self.query_one("#apply-correction", Button).disabled = True
        except (OSError, UnicodeError, ValueError) as exc:
            self.notify(str(exc), severity="error")

    def settings_values(self):
        existing = self.config.load_saved()
        values = {
            "onboarding_completed": bool(existing.get("onboarding_completed", False)),
        }
        for key in ("chat_provider", "chat_model", "chat_base_url", "embedding_provider", "embedding_model"):
            widget = self.query_one("#" + key.replace("_", "-"))
            values[key] = str(widget.value).strip()
        values["external_provider_enabled"] = self.query_one("#external-provider", Switch).value
        values["cve_lookup_enabled"] = self.query_one("#cve-lookup-enabled", Switch).value
        values["vim_mode"] = self.query_one("#vim-mode", Switch).value
        values["theme"] = str(self.query_one("#theme-select", Select).value)
        return values

    def load_settings(self):
        values = self.config.load_saved()
        overridden = [key for key, env in ENV.items() if env in os.environ]
        self.query_one("#settings-overrides", Static).update(
            "Runtime environment overrides: " + ", ".join(overridden)
            if overridden
            else "No runtime environment overrides."
        )
        for key in ("chat_provider", "chat_model", "chat_base_url", "embedding_provider", "embedding_model"):
            self.query_one("#" + key.replace("_", "-")).value = values[key]
        self.query_one("#external-provider", Switch).value = bool(values["external_provider_enabled"])
        self.query_one("#cve-lookup-enabled", Switch).value = bool(values["cve_lookup_enabled"])
        self.query_one("#vim-mode", Switch).value = bool(values["vim_mode"])
        theme_val = str(values.get("theme") or "tokyo-night")
        valid_themes = {val for _, val in THEME_CHOICES}
        self.query_one("#theme-select", Select).value = theme_val if theme_val in valid_themes else "tokyo-night"

    @work(thread=True)
    def test_provider(self, values):
        try:
            from app.services.model_service import ModelService

            self.config.validate(values)
            success = ModelService().test_connection(values["chat_provider"], values=values)
            self.dispatch(
                self.notify,
                "Chat connection successful" if success else "Chat connection failed. Check endpoint, model and credentials.",
                severity="information" if success else "error",
            )
        except Exception as exc:
            self.dispatch(self.notify, str(exc), severity="error")

    def export_review(self):
        if not isinstance(self.selected, ReviewResult):
            self.notify("Select a saved review first")
            return
        destination = self.query_one("#export-path", Input).value.strip()
        if not destination:
            self.notify("Enter an export destination")
            return
        try:
            with open(destination, "x") as output:
                from app.services.export_service import to_json

                json.dump(to_json(self.selected), output, indent=2)
            self.notify("Review exported")
        except OSError as exc:
            self.notify(str(exc), severity="error")


def main(repo_path="."):
    FossCherubApp(repo_path=repo_path).run()
