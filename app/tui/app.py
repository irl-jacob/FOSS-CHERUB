"""Persistent, keyboard-first terminal review workspace."""
import json
import time
from dataclasses import asdict
from pathlib import Path
import subprocess

from textual import work
from textual.message import Message
from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button, ContentSwitcher, DataTable, Footer, Input, Label, Markdown,
    Select, Static, Switch, TextArea, RichLog,
)
from textual.theme import Theme
from textual.suggester import SuggestFromList

from app.services.config_service import ConfigService, ENV
from app.tui.commands import COMMANDS, COMMAND_LOOKUP, SLASH_COMMANDS
from app.services.workspace import Workspace, Task, TaskCancelled
from app.services.result import ReviewResult, ScanResult
from app.services.correction_service import CorrectionService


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
        Binding("ctrl+k", "command_palette", "Commands", priority=True),
        Binding("ctrl+n", "new_review", "New review"),
        Binding("ctrl+b", "toggle_nav", "Navigation"),
        Binding("ctrl+e", "evidence", "Evidence"),
        Binding("escape", "cancel_task", "Cancel task"),
        Binding("f1", "help", "Help"),
    ]

    def __init__(self, repo_path=".", **kwargs):
        super().__init__(**kwargs)
        self.workspace = Workspace(repo_path)
        self.repo_path = self.workspace.repo_path
        self.config = ConfigService()
        self.active_task = None
        self.started = 0
        self.data = {"findings": [], "reviews": [], "files": 0, "units": 0}
        self.selected = None
        self.citations = []
        self.last_applied = None
        self.correction_preview = None

    def dispatch(self, callback, *args, **kwargs):
        self.post_message(Dispatch(callback, args, kwargs))

    def on_dispatch(self, event):
        event.callback(*event.args, **event.kwargs)

    def compose(self) -> ComposeResult:
        yield Static("FOSS-CHERUB", id="brand")
        yield Static(self.repo_path, id="repo-status", markup=False)
        with Horizontal(id="workspace"):
            with Vertical(id="navigation"):
                yield Label("WORKSPACE", classes="muted")
                for command in COMMANDS:
                    if command.sidebar:
                        button_id = "nav-" + command.key if command.page else command.key
                        yield Button(command.title, id=button_id, classes="nav-button")
                yield Label("Local-first\nEvidence-led reviews", classes="muted")
            with Vertical(id="primary"):
                with ContentSwitcher(initial="review", id="pages"):
                    with VerticalScroll(id="review"):
                        yield Label("Review your changes", classes="page-title")
                        yield Static("Type /scan to check Python files, then open Findings to inspect a result. For diff review, leave the diff empty to review changes against HEAD.", classes="muted")
                        yield Select([("Review changes", "diff"), ("Investigate finding", "finding"),
                                      ("Scan repository", "scan"), ("Index repository", "index")],
                                     value="diff", allow_blank=False, id="workflow")
                        yield TextArea(id="task-input")
                        yield Input(placeholder="Review instructions (optional)", id="instructions")
                        with Horizontal(classes="actions", id="inference-controls"):
                            yield Label("Experimental AI (unverified)")
                            yield Switch(False, id="enable-inference")
                        with Horizontal(classes="actions"):
                            yield Button("Run task", id="run", variant="primary")
                            yield Button("Load staged diff", id="staged")
                        yield Label("REVIEW RESULT", classes="muted")
                        yield Markdown("Choose a workflow to begin. Results and evidence remain available while you navigate.", id="result")
                    with Vertical(id="findings"):
                        yield Label("Security findings", classes="page-title")
                        with Horizontal(classes="filters"):
                            yield Select([(s.title(), s) for s in ("all", "CRITICAL", "HIGH", "MEDIUM", "LOW")], value="all", allow_blank=False, id="severity")
                            yield Input(placeholder="Filter file, CWE, source, verification…", id="finding-search")
                        yield DataTable(id="findings-table", cursor_type="row")
                        yield Static("No scans yet. Run Scan repository to populate findings.", id="findings-empty", classes="muted")
                        yield Button("Investigate selected finding", id="investigate", variant="primary")
                    with VerticalScroll(id="correction"):
                        yield Label("Code correction", classes="page-title")
                        yield Static("Select a finding, then edit a replacement for its exact source snippet. Preview the diff before applying.", classes="muted")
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
                        yield Static("Edit saved preferences here. Environment variables override them at runtime. Credentials stay in environment variables.", classes="muted")
                        yield Static("", id="settings-overrides", classes="muted", markup=False)
                        yield Label("Chat provider")
                        yield Select([(s, s) for s in ("ollama", "openai-compat", "qwen-local")], allow_blank=False, id="chat-provider")
                        yield Input(placeholder="Chat model (blank uses provider default)", id="chat-model")
                        yield Input(placeholder="Chat base URL (blank uses provider default)", id="chat-base-url")
                        yield Label("Embedding provider")
                        yield Select([(s, s) for s in ("sentence-transformers", "ollama", "openai-compat")], allow_blank=False, id="embedding-provider")
                        yield Input(placeholder="Embedding model ID", id="embedding-model")
                        yield Label("Allow OpenAI-compatible providers")
                        yield Switch(id="external-provider")
                        with Horizontal(classes="actions"):
                            yield Button("Save", id="save", variant="primary")
                            yield Button("Reset", id="reset")
                            yield Button("Test chat connection", id="test-provider")
                yield Static("Ready", id="task-status", markup=False)
                yield RichLog(id="activity", wrap=True, markup=False, max_lines=100)
                yield Input(placeholder="/review /scan /index /findings /history /settings /help", id="command-input", suggester=SuggestFromList(SLASH_COMMANDS))
            with Vertical(id="inspector"):
                yield Label("EVIDENCE INSPECTOR", classes="muted")
                yield Select([("No citations selected", "none")], value="none", allow_blank=False, id="citations")
                yield Static("Select a finding or review to inspect its source.", id="source-label", markup=False)
                yield TextArea(read_only=True, show_line_numbers=True, id="source")
                with VerticalScroll(id="evidence-details"):
                    yield Markdown("Scanner evidence, retrieved context, and AI conclusions are shown separately. AI conclusions are unverified.", id="evidence")
        yield Footer()

    def on_mount(self):
        self.register_theme(Theme(name="cherub", primary="#67d4df", secondary="#99aabd",
                                  accent="#67d4df", background="#101820", surface="#17232e",
                                  panel="#1d2d3a", foreground="#e0e8ef", dark=True))
        self.theme = "cherub"
        self.query_one("#findings-table", DataTable).add_columns("Severity", "File", "Line", "CWE", "Source", "Verification")
        self.query_one("#history-table", DataTable).add_columns("Workflow", "AI verdict (unverified)", "Model confidence", "Created", "ID")
        self.load_settings()
        self.refresh_data()
        self.set_interval(1, self.tick)
        self.resize_layout()
        self.query_one("#command-input", Input).focus()

    def get_system_commands(self, screen):
        yield from super().get_system_commands(screen)
        for command in COMMANDS:
            yield SystemCommand(command.title, command.description,
                                lambda key=command.key: self.execute_command(key))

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
        # Delegate to Textual's actual command palette.
        super().action_command_palette()

    def action_switch_screen(self, name):
        self.show_page("review" if name == "home" else name)

    def show_page(self, name):
        self.query_one("#pages", ContentSwitcher).current = name
        for button in self.query(".nav-button"):
            button.set_class(button.id == "nav-" + name, "selected")
        self.query_one("#primary").display = True
        if self.size.width < 90:
            self.query_one("#inspector").display = False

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
        self.notify("Ctrl+K commands · Ctrl+B navigation · Ctrl+E evidence · Escape requests cancellation. /scan and /index start tasks immediately.", timeout=12)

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
            self.query_one("#task-status", Static).update(f"{state} · {self.active_task.kind} · {int(time.monotonic() - self.started)}s · {self.active_task.id[:8]}")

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
        table = self.query_one("#history-table", DataTable)
        table.clear()
        for review in data["reviews"]:
            table.add_row(review.workflow, review.llm_review.verdict, f"{review.llm_review.confidence:.0%}", review.created_at, review.review_id[:8], key=review.review_id)
        self.query_one("#history-empty").display = not data["reviews"]
        trace = self.selected if isinstance(self.selected, ReviewResult) else next(iter(data["reviews"]), None)
        text = f"**Files indexed:** {data['files']}  \n**Code units:** {data['units']}\n\n"
        text += "Counts include stored snapshots.\n\n"
        if trace:
            text += f"**Selected/latest review:** {trace.review_id}\n\nRetrieval: {trace.retrieval_state or 'unavailable for older review'} · correction rounds: {trace.correction_rounds}\n\n```json\n{json.dumps(trace.evaluation, indent=2)}\n```"
        else:
            text += "No retrieval trace yet. Index the repository, then run a review."
        self.query_one("#intelligence-content", Markdown).update(text)
        cfg = self.config.load()
        self.query_one("#repo-status", Static).update(f"{self.repo_path}  |  {cfg['chat_provider']} · {cfg['chat_model'] or 'default model'}  |  {data['files']} indexed files")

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
            table.add_row(*[str(row.get(k) or "—") for k in ("severity", "file_path", "line_number", "cwe_id", "source", "verification_status")], key=row["id"])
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
        if text.startswith("/"):
            command = text[1:].split()[0] if text[1:] else "help"
            if command == "range":
                parts = text.split()
                if len(parts) not in (3,4) or (len(parts)==4 and parts[3] not in ("--llm", "--no-llm")) or self.active_task:
                    self.notify("Use /range BASE HEAD [--llm|--no-llm] while the workspace is idle")
                    return
                self.show_page("review")
                self.active_task = Task("range")
                self.started = time.monotonic()
                self.query_one("#run", Button).disabled = True
                self.execute_task(self.active_task, {"base":parts[1], "head":parts[2], "enable_inference":len(parts)==4 and parts[3]=="--llm"})
            else:
                self.execute_command(command)
        elif text:
            self.query_one("#instructions", Input).value = text
            self.show_page("review")

    def on_button_pressed(self, event):
        key = event.button.id
        if key.startswith("nav-"):
            self.execute_command(key[4:])
        elif key == "refresh":
            self.execute_command("refresh")
        elif key == "run":
            self.start_task()
        elif key == "index-now":
            self.execute_command("index")
        elif key == "staged":
            self.load_staged()
        elif key == "save":
            try:
                self.config.save(self.settings_values())
                self.load_settings()
                self.notify("Preferences saved. Environment overrides remain active.")
            except Exception as exc:
                self.notify(str(exc), severity="error")
        elif key == "reset":
            self.config.reset()
            self.load_settings()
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
        text = self.query_one("#task-input", TextArea).text
        payload = {"diff": text, "finding": text, "instructions": self.query_one("#instructions", Input).value,
                   "enable_inference": self.query_one("#enable-inference", Switch).value}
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
        self.query_one("#task-status", Static).update(f"{task.status.title()} · {task.kind} · {int(time.monotonic() - self.started)}s")
        if error:
            self.log_event(error)
            self.notify(error, severity="warning" if task.status == "cancelled" else "error", timeout=10)
        elif task.kind == "range":
            from app.services.range_review import markdown_report
            self.query_one("#result", Markdown).update(markdown_report(result))
        elif isinstance(result, ReviewResult):
            self.display_review(result)
        else:
            self.query_one("#result", Markdown).update("```json\n" + json.dumps(result if isinstance(result,dict) else asdict(result), indent=2, default=str) + "\n```")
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
                self.query_one("#correction-target", Static).update(f"{row['file_path']}:{row['line_number']} · {row.get('cwe_id') or 'CWE unknown'} · CVE unassigned")
                self.query_one("#replacement", TextArea).load_text(row.get("code_snippet") or "")
                self.inspect_source(row["file_path"], row["line_number"], row.get("code_snippet") or "")
                self.query_one("#evidence", Markdown).update("**Scanner evidence**\n\n```json\n" + json.dumps(row, indent=2) + "\n```\n\nAI interpretation is unverified.")

    def display_review(self, review):
        self.selected = review
        llm = review.llm_review
        self.query_one("#result", Markdown).update(f"## {llm.verdict.replace('_', ' ').title()}\n\n**Model confidence:** {llm.confidence:.0%} · **AI conclusion · unverified**\n\n{llm.reasoning or 'Reasoning unavailable for this older review.'}\n\n{llm.conclusion}")
        errors = review.evaluation.get("retrieval_errors", {})
        if errors:
            self.log_event("Retrieval incomplete: " + ", ".join(sorted(errors)))
        self.citations = review.context
        options = [(f"{u.path}:{u.start_line}–{u.end_line}", str(i)) for i, u in enumerate(review.context)]
        select = self.query_one("#citations", Select)
        select.set_options(options or [("Context unavailable", "none")])
        select.value = "0" if options else "none"
        self.query_one("#evidence", Markdown).update("**Retrieved repository context**\n\n" + ("\n\n".join(f"`{u.path}:{u.start_line}` — {', '.join(u.selection_reasons)}" for u in review.context) or "Full context unavailable for this older review.") + "\n\n**Retrieval evaluation**\n\n```json\n" + json.dumps(review.evaluation, indent=2) + "\n```")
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
                finding["file_path"], finding.get("code_snippet") or "",
                self.query_one("#replacement", TextArea).text)
            self.query_one("#correction-diff", Markdown).update(
                "```diff\n" + self.correction_preview.diff + "\n```")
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
        values = {}
        for key in ("chat_provider", "chat_model", "chat_base_url", "embedding_provider", "embedding_model"):
            widget = self.query_one("#" + key.replace("_", "-"))
            values[key] = str(widget.value).strip()
        values["external_provider_enabled"] = self.query_one("#external-provider", Switch).value
        return values

    def load_settings(self):
        import os
        values = self.config.load_saved()
        overridden = [key for key, env in ENV.items() if env in os.environ]
        self.query_one("#settings-overrides", Static).update(
            "Runtime environment overrides: " + ", ".join(overridden)
            if overridden else "No runtime environment overrides.")
        for key, value in values.items():
            if key == "external_provider_enabled":
                self.query_one("#external-provider", Switch).value = value
            else:
                self.query_one("#" + key.replace("_", "-")).value = value

    @work(thread=True)
    def test_provider(self, values):
        try:
            from app.services.model_service import ModelService
            self.config.validate(values)
            success = ModelService().test_connection(values["chat_provider"], values=values)
            self.dispatch(self.notify, "Chat connection successful" if success else "Chat connection failed. Check endpoint, model and credentials.", severity="information" if success else "error")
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
